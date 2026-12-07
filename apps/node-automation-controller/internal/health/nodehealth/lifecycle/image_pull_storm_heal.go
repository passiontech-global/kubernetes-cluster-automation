// image_pull_storm_heal.go — recoverable ImagePullBackOff/ErrImagePull pod
// deletion and registry 429 deployment rollout pause/auto-unpause for
// image-pull-storm.
package lifecycle

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

var (
	permanentPullErrorMarkers = []string{
		"manifest unknown",
		"not found",
		"invalid reference",
		"repository does not exist",
	}
	authPullErrorMarkers = []string{
		"401 unauthorized", "403 forbidden", "http 401", "http 403",
		"status: 401", "status: 403", "status code 401", "status code 403",
		"unauthorized", "denied", "authentication required",
	}
	transientPullErrorMarkers = []string{
		"500 internal server error", "internal server error", "http 500", "status: 500", "status code 500",
		"502 bad gateway", "bad gateway", "http 502", "status: 502", "status code 502",
		"503 service unavailable", "service unavailable", "http 503", "status: 503", "status code 503",
		"504 gateway timeout", "gateway timeout", "http 504", "status: 504", "status code 504",
		"eof", "timeout", "timed out", "connection reset", "connection refused",
		"tls handshake",
	}
)

func (p *imagePullStormCheck) recoverTransientImagePullBackOff(
	ctx context.Context,
	log logr.Logger,
	pods []corev1.Pod,
	now time.Time,
) {
	p.recoveryHeals.PruneExpired(now, imagePullRecoveryCooldown)

	type candidate struct {
		pod       *corev1.Pod
		key       string
		transient bool
		auth      bool
		baseline  time.Time
	}
	var cands []candidate
	recoveryLive := map[string]bool{}

	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, pod.UID) ||
			pod.Status.Phase == corev1.PodSucceeded ||
			probefw.IsProtectedSystemNamespace(pod.Namespace) ||
			probefw.IsK0smotronHostedCPNamespace(pod.Namespace) ||
			metav1.GetControllerOf(pod) == nil {
			continue
		}
		var hasTransient, hasAuth, hasRateLimit bool
		checkStatuses := func(statuses []corev1.ContainerStatus) {
			for _, cs := range statuses {
				w := cs.State.Waiting
				if w == nil || (w.Reason != "ImagePullBackOff" && w.Reason != "ErrImagePull") {
					continue
				}
				if isRateLimitPullMessage(w.Message) {
					hasRateLimit = true
					continue
				}
				tr, au := classifyRecoverablePullMessage(w.Message)
				if tr {
					hasTransient = true
				}
				if au {
					hasAuth = true
				}
			}
		}
		checkStatuses(pod.Status.InitContainerStatuses)
		checkStatuses(pod.Status.ContainerStatuses)
		checkStatuses(pod.Status.EphemeralContainerStatuses)
		if hasRateLimit || (!hasTransient && !hasAuth) {
			continue
		}
		key := "recov/" + pod.Namespace + "/" + pod.Name
		recoveryLive[key] = true
		firstSeen, _ := p.recoverySeen.Observe(key, now)
		cands = append(cands, candidate{
			pod:       pod,
			key:       key,
			transient: hasTransient,
			auth:      hasAuth,
			baseline:  podPullFailureBaseline(pod, firstSeen),
		})
	}
	p.recoverySeen.Prune(func(k string) bool { return recoveryLive[k] })
	if len(cands) == 0 {
		return
	}

	// Lazily load events & cache Secrets only when recoverable candidates exist.
	latestFailedPullByPod := map[string]time.Time{}
	events, evErr := p.deps.AllEvents(ctx)
	eventsOK := evErr == nil
	if !eventsOK {
		log.V(1).Info("WARN: event list failed — skipping transient_cleared image-pull recovery (fail closed)",
			"error", evErr)
	} else {
		for i := range events {
			ev := &events[i]
			if ev.InvolvedObject.Kind != "Pod" || ev.Reason != "Failed" {
				continue
			}
			msgLower := strings.ToLower(ev.Message)
			if !strings.Contains(msgLower, "pull") && !strings.Contains(msgLower, "image") {
				continue
			}
			ns := ev.InvolvedObject.Namespace
			if ns == "" {
				ns = ev.Namespace
			}
			pk := ns + "/" + ev.InvolvedObject.Name
			t := k8sevents.EventTime(ev)
			if prev, ok := latestFailedPullByPod[pk]; !ok || t.After(prev) {
				latestFailedPullByPod[pk] = t
			}
		}
	}

	deletes := 0
	for _, cand := range cands {
		if deletes >= imagePullRecoveryMaxDeletes {
			log.Info("SKIP rest: image-pull recovery delete cap reached", "cap", imagePullRecoveryMaxDeletes)
			break
		}
		pod := cand.pod
		reason := ""
		for _, ref := range pod.Spec.ImagePullSecrets {
			if ref.Name == "" {
				continue
			}
			if sec, err := p.deps.GetSecret(ctx, pod.Namespace, ref.Name); err == nil && sec != nil && secretUpdatedSince(sec, cand.baseline) {
				reason = "secret_rotated"
				break
			}
		}
		if reason == "" && cand.transient && eventsOK && now.Sub(cand.baseline) >= imagePullTransientClearAge {
			pk := pod.Namespace + "/" + pod.Name
			if latestEv, hasEv := latestFailedPullByPod[pk]; !hasEv || now.Sub(latestEv) >= imagePullRecentEventGrace {
				reason = "transient_cleared"
			}
		}
		if reason == "" {
			continue
		}

		ck := probefw.SelfHealKey(CheckNameImagePullStorm, kube.PodControllerKey(pod))
		proceed, unverifiable := p.deps.HealAllowed(ctx, log, heal.GateOpts{Heals: &p.recoveryHeals, Key: ck, Cooldown: imagePullRecoveryCooldown, Now: now})
		if unverifiable {
			p.deps.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		deleted, err := heal.DeletePod(heal.WithPolicy(ctx, p.deps.Policy), p.deps.CS, &p.recoveryHeals, ck, pod, now)
		if err != nil {
			if apierrors.IsForbidden(err) {
				p.deps.RefundGrant(ctx, now)
				kube.ReleaseWorkloadDisruption(ctx, pod)
				log.V(1).Info("WARN: image-pull recovery pod delete forbidden",
					"pod", pod.Namespace+"/"+pod.Name, "error", err)
				continue
			}
			p.deps.IncError(ctx)
			log.Error(err, "image-pull recovery pod delete failed", "pod", pod.Namespace+"/"+pod.Name)
			continue
		}
		if !deleted {
			p.deps.RefundGrant(ctx, now)
			continue
		}
		p.deps.Census.MarkPodDeleted(pod.UID)
		deletes++
		imagePullRecoveryDeletesTotal.WithLabelValues(pod.Namespace, reason).Inc()
		log.Info("ACTION: deleted ImagePullBackOff pod for fast recovery",
			"pod", pod.Namespace+"/"+pod.Name, "reason", reason)
	}
}

var rateLimitPullErrorMarkers = []string{
	"429 too many requests",
	"too many requests",
	"toomanyrequests",
	"rate limit",
	"http 429",
	"status: 429",
	"status code 429",
}

func isRateLimitPullMessage(msg string) bool {
	if msg == "" {
		return false
	}
	lower := strings.ToLower(msg)
	for _, perm := range permanentPullErrorMarkers {
		if strings.Contains(lower, perm) {
			return false
		}
	}
	for _, m := range rateLimitPullErrorMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func (p *imagePullStormCheck) handleRegistryRateLimits(
	ctx context.Context,
	log logr.Logger,
	rateLimitPods []*corev1.Pod,
	now time.Time,
) {
	var rlRep probefw.SweepReport
	if len(rateLimitPods) == 0 && !p.recoveryEnabled {
		rlRep.Close(&p.rateLimitEmitted, imagePullRateLimitGauge.DeleteLabelValues)
		return
	}

	var deps []appsv1.Deployment
	var depsErr error
	depByKey := map[string]*appsv1.Deployment{}
	var rsOwners map[string]metav1.OwnerReference
	var rssErr error

	if len(rateLimitPods) > 0 || p.recoveryEnabled {
		deps, depsErr = p.deps.AllDeployments(ctx)
		if depsErr != nil {
			if !apierrors.IsForbidden(depsErr) {
				p.deps.IncError(ctx)
				log.Error(depsErr, "list deployments for 429 image-pull guard failed")
			}
		} else {
			for i := range deps {
				d := &deps[i]
				depByKey[d.Namespace+"/"+d.Name] = d
			}
		}
	}

	if len(rateLimitPods) > 0 {
		rss, err := p.deps.AllReplicaSets(ctx)
		rssErr = err
		if err != nil {
			if !apierrors.IsForbidden(err) {
				p.deps.IncError(ctx)
				log.Error(err, "list replicasets for 429 image-pull guard failed")
			}
		} else {
			rsOwners = probefw.IndexReplicaSetOwners(rss)
		}
	}

	rateLimitedDeps := map[string]*appsv1.Deployment{}
	seenWorkloads := map[string]bool{}
	for _, pod := range rateLimitPods {
		workload := "Pod/" + pod.Name
		var ownerDep *appsv1.Deployment
		if ref := metav1.GetControllerOf(pod); ref != nil && ref.Name != "" {
			if ref.Kind == "ReplicaSet" {
				if owner, ok := rsOwners[pod.Namespace+"/"+ref.Name]; ok && owner.Kind == "Deployment" && owner.Name != "" {
					workload = "Deployment/" + owner.Name
					ownerDep = depByKey[pod.Namespace+"/"+owner.Name]
				} else {
					workload = "ReplicaSet/" + ref.Name
				}
			} else {
				workload = ref.Kind + "/" + ref.Name
			}
		}
		if ownerDep != nil {
			rateLimitedDeps[ownerDep.Namespace+"/"+ownerDep.Name] = ownerDep
		}

		wk := pod.Namespace + "/" + workload
		if seenWorkloads[wk] {
			continue
		}
		seenWorkloads[wk] = true
		rlRep.Flag(imagePullRateLimitGauge, wk, []string{pod.Namespace, workload})

		regarding := corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  pod.Namespace,
			Name:       pod.Name,
			UID:        pod.UID,
		}
		if ownerDep != nil {
			regarding = corev1.ObjectReference{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Namespace:  ownerDep.Namespace,
				Name:       ownerDep.Name,
				UID:        ownerDep.UID,
			}
		}
		probefw.EmitWarningDeduped(ctx, p.deps.CS, log, &p.rateLimitEvents,
			"ratelimit/"+wk, rateLimitEventCooldown, now, k8sevents.WarningEvent{
				Name:              k8sevents.TruncatedEventName("image-ratelimit."+workload, wk, now),
				Namespace:         pod.Namespace,
				Regarding:         regarding,
				Reason:            "ImageRegistryRateLimited",
				Note:              fmt.Sprintf("Workload %s/%s is experiencing container registry 429 rate-limiting (ImagePullBackOff/ErrImagePull)", pod.Namespace, workload),
				ReportingInstance: CheckNameImagePullStorm,
				Now:               now,
			})
	}
	rlRep.Close(&p.rateLimitEmitted, imagePullRateLimitGauge.DeleteLabelValues)

	if !p.recoveryEnabled || depsErr != nil {
		return
	}

	// Pause opt-in rolling Deployments hitting 429 to stop kubelet pull storms.
	pauseKeys := make([]string, 0, len(rateLimitedDeps))
	for k := range rateLimitedDeps {
		pauseKeys = append(pauseKeys, k)
	}
	slices.Sort(pauseKeys)
	for _, dk := range pauseKeys {
		dep := rateLimitedDeps[dk]
		if dep.DeletionTimestamp != nil || dep.Spec.Paused {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, dep, annoImagePull429Pause)), "true") {
			continue
		}
		p.patchDeploymentPause429(ctx, log, dep, true, now)
	}

	// Auto-unpause Deployments we previously paused once 429 clears.
	if rssErr != nil {
		return // fail closed: cannot confirm 429 cleared without RS ownership map
	}
	for i := range deps {
		dep := &deps[i]
		if dep.DeletionTimestamp != nil || !dep.Spec.Paused {
			continue
		}
		if kube.EffectiveAnno(ctx, dep, annoImagePull429PausedAt) == "" {
			continue
		}
		if rateLimitedDeps[dep.Namespace+"/"+dep.Name] != nil {
			continue
		}
		p.patchDeploymentPause429(ctx, log, dep, false, now)
	}
}

func (p *imagePullStormCheck) patchDeploymentPause429(
	ctx context.Context,
	log logr.Logger,
	dep *appsv1.Deployment,
	pause bool,
	now time.Time,
) {
	action := "unpause-deployment-429"
	fluxKey := "unpause429/" + dep.Namespace + "/" + dep.Name
	ck := probefw.SelfHealKey(CheckNameImagePullStorm, fluxKey)
	var pausedAtVal any
	if pause {
		action = "pause-deployment-429"
		fluxKey = "pause429/" + dep.Namespace + "/" + dep.Name
		ck = probefw.SelfHealKey(CheckNameImagePullStorm, fluxKey)
		pausedAtVal = now.UTC().Format(time.RFC3339)
	}
	proceed, unverifiable := p.deps.HealAllowed(ctx, log, heal.GateOpts{Heals: &p.recoveryHeals, Key: ck, Cooldown: imagePullRecoveryCooldown, Now: now})
	if unverifiable {
		p.deps.IncError(ctx)
		return
	}
	if !proceed {
		return
	}
	payload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{
				annoImagePull429PausedAt: pausedAtVal,
			},
		},
		"spec": map[string]any{
			"paused": pause,
		},
	})
	if err != nil {
		p.deps.RefundGrant(ctx, now)
		p.deps.IncError(ctx)
		return
	}
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            p.deps.CS,
		Obj:           dep,
		Action:        action,
		Now:           now,
		BudgetGranted: true,
		FluxKind:      "deployment",
		FluxKey:       fluxKey,
		Policy:        p.deps.Policy,
	}, func(ctx context.Context) error {
		_, err := p.deps.CS.AppsV1().Deployments(dep.Namespace).Patch(
			ctx, dep.Name, types.MergePatchType, payload, metav1.PatchOptions{})
		return err
	})
	if perr != nil {
		if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) {
			p.deps.IncError(ctx)
		}
		log.Error(perr, "deployment 429 pause/unpause patch failed",
			"deployment", dep.Namespace+"/"+dep.Name, "pause", pause)
		return
	}
	if !executed {
		return
	}
	p.recoveryHeals.Stamp(ck, now)
	p.deps.InvalidateDeployments(ctx)
	if pause {
		log.Info("ACTION: paused Deployment rollout due to registry 429 rate-limit",
			"deployment", dep.Namespace+"/"+dep.Name)
	} else {
		log.Info("ACTION: auto-unpaused Deployment rollout after registry 429 cleared",
			"deployment", dep.Namespace+"/"+dep.Name)
	}
}

const (
	registryAuthFreezeMinWorkloads  = 2
	registryAuthFreezeMinNamespaces = 2
)

type registryAuthPullHit struct {
	pod      *corev1.Pod
	registry string
}

func containerImageFromPodSpec(containers []corev1.Container, cs corev1.ContainerStatus) string {
	for i := range containers {
		if containers[i].Name == cs.Name && containers[i].Image != "" {
			return containers[i].Image
		}
	}
	return cs.Image
}

func ephemeralContainerImageFromPodSpec(containers []corev1.EphemeralContainer, cs corev1.ContainerStatus) string {
	for i := range containers {
		if containers[i].Name == cs.Name && containers[i].Image != "" {
			return containers[i].Image
		}
	}
	return cs.Image
}

func isRegistryAuthFailureMessage(msg string) bool {
	if msg == "" {
		return false
	}
	lower := strings.ToLower(msg)
	for _, perm := range permanentPullErrorMarkers {
		if strings.Contains(lower, perm) {
			return false
		}
	}
	for _, m := range authPullErrorMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return containsAuthCodeBoundary(lower, "401") || containsAuthCodeBoundary(lower, "403")
}

func containsAuthCodeBoundary(lower, code string) bool {
	for start := 0; start < len(lower); {
		idx := strings.Index(lower[start:], code)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(code)
		beforeOK := pos == 0 || isAuthBoundaryChar(lower[pos-1])
		afterOK := end == len(lower) || isAuthBoundaryChar(lower[end])
		if beforeOK && afterOK {
			return true
		}
		start = pos + 1
	}
	return false
}

func isAuthBoundaryChar(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', '(', ')', '[', ']', ',', ';', ':', '=', '!':
		return true
	default:
		return false
	}
}

func (p *imagePullStormCheck) reconcileRegistryAuthFreeze(
	ctx context.Context,
	log logr.Logger,
	hits []registryAuthPullHit,
	now time.Time,
) {
	pol := heal.ResolvePolicy(ctx, p.deps.Policy)
	var freezeRep probefw.SweepReport
	if !p.registryAuthFreezeEnabled || len(hits) == 0 {
		pol.SetRegistryAuthDegraded(nil, now)
		freezeRep.Close(&p.authFreezeEmitted, registryAuthFreezeGauge.DeleteLabelValues)
		return
	}

	var rsOwners map[string]metav1.OwnerReference
	if rss, err := p.deps.AllReplicaSets(ctx); err == nil {
		rsOwners = probefw.IndexReplicaSetOwners(rss)
	}

	workloadsByReg := make(map[string]map[string]bool)
	nsByReg := make(map[string]map[string]bool)
	for _, h := range hits {
		wk := authPullWorkloadKey(h.pod, rsOwners)
		if workloadsByReg[h.registry] == nil {
			workloadsByReg[h.registry] = make(map[string]bool)
			nsByReg[h.registry] = make(map[string]bool)
		}
		workloadsByReg[h.registry][wk] = true
		nsByReg[h.registry][h.pod.Namespace] = true
	}

	var degraded []string
	for reg := range workloadsByReg {
		if len(workloadsByReg[reg]) >= registryAuthFreezeMinWorkloads &&
			len(nsByReg[reg]) >= registryAuthFreezeMinNamespaces {
			degraded = append(degraded, reg)
		}
	}
	slices.Sort(degraded)

	pol.SetRegistryAuthDegraded(degraded, now)
	for _, reg := range degraded {
		freezeRep.Flag(registryAuthFreezeGauge, reg, []string{reg})
	}
	freezeRep.Close(&p.authFreezeEmitted, registryAuthFreezeGauge.DeleteLabelValues)

	if len(degraded) > 0 {
		log.Info("WARN: cluster-wide 401/403 registry-auth drain freeze active",
			"registries", degraded)
	}
}

func authPullWorkloadKey(pod *corev1.Pod, rsOwners map[string]metav1.OwnerReference) string {
	if ref := metav1.GetControllerOf(pod); ref != nil && ref.Name != "" {
		if ref.Kind == "ReplicaSet" && rsOwners != nil {
			if owner, ok := rsOwners[pod.Namespace+"/"+ref.Name]; ok && owner.Kind == "Deployment" && owner.Name != "" {
				return pod.Namespace + "/Deployment/" + owner.Name
			}
		}
		return pod.Namespace + "/" + ref.Kind + "/" + ref.Name
	}
	return pod.Namespace + "/Pod/" + pod.Name
}
