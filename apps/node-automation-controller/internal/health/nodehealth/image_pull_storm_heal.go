// image_pull_storm_heal.go — transient PullBackOff pod recovery and 429 rate-limit Deployment pause helpers for image-pull-storm.
// Split from image_pull_storm.go.
package nodehealth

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

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
		"429 too many requests", "too many requests", "toomanyrequests",
		"http 429", "status: 429", "status code 429",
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
			metav1.GetControllerOf(pod) == nil {
			continue
		}
		var hasTransient, hasAuth bool
		checkStatuses := func(statuses []corev1.ContainerStatus) {
			for _, cs := range statuses {
				w := cs.State.Waiting
				if w == nil || (w.Reason != "ImagePullBackOff" && w.Reason != "ErrImagePull") {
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
		if !hasTransient && !hasAuth {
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
	events, evErr := p.AllEvents(ctx)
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
			t := kube.EventTime(ev)
			if prev, ok := latestFailedPullByPod[pk]; !ok || t.After(prev) {
				latestFailedPullByPod[pk] = t
			}
		}
	}

	secretCache := map[string]*corev1.Secret{}
	getSecret := func(ns, name string) *corev1.Secret {
		sk := ns + "/" + name
		if s, cached := secretCache[sk]; cached {
			return s
		}
		s, err := p.CS.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			secretCache[sk] = nil
			return nil
		}
		secretCache[sk] = s
		return s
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
			if sec := getSecret(pod.Namespace, ref.Name); sec != nil && secretUpdatedSince(sec, cand.baseline) {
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
		proceed, unverifiable := p.HealAllowed(ctx, log, &p.recoveryHeals, ck, imagePullRecoveryCooldown, now)
		if unverifiable {
			metrics.IncError(p.Name)
			return
		}
		if !proceed {
			continue
		}
		deleted, err := heal.DeletePod(ctx, p.CS, &p.recoveryHeals, ck, pod, now)
		if err != nil {
			if apierrors.IsForbidden(err) {
				heal.RefundGrant(now)
				kube.ReleaseWorkloadDisruption(ctx, pod)
				log.V(1).Info("WARN: image-pull recovery pod delete forbidden",
					"pod", pod.Namespace+"/"+pod.Name, "error", err)
				continue
			}
			metrics.IncError(p.Name)
			log.Error(err, "image-pull recovery pod delete failed", "pod", pod.Namespace+"/"+pod.Name)
			continue
		}
		if !deleted {
			heal.RefundGrant(now)
			continue
		}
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
	rsToDep := map[string]string{}
	var rssErr error

	if len(rateLimitPods) > 0 || p.recoveryEnabled {
		deps, depsErr = p.AllDeployments(ctx)
		if depsErr != nil {
			if !apierrors.IsForbidden(depsErr) {
				metrics.IncError(p.Name)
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
		rss, err := p.AllReplicaSets(ctx)
		rssErr = err
		if err != nil {
			if !apierrors.IsForbidden(err) {
				metrics.IncError(p.Name)
				log.Error(err, "list replicasets for 429 image-pull guard failed")
			}
		} else {
			for i := range rss {
				rs := &rss[i]
				if owner := metav1.GetControllerOf(rs); owner != nil && owner.Kind == "Deployment" && owner.Name != "" {
					rsToDep[rs.Namespace+"/"+rs.Name] = owner.Name
				}
			}
		}
	}

	rateLimitedDeps := map[string]*appsv1.Deployment{}
	seenWorkloads := map[string]bool{}
	for _, pod := range rateLimitPods {
		workload := "Pod/" + pod.Name
		var ownerDep *appsv1.Deployment
		if ref := metav1.GetControllerOf(pod); ref != nil && ref.Name != "" {
			if ref.Kind == "ReplicaSet" {
				if depName := rsToDep[pod.Namespace+"/"+ref.Name]; depName != "" {
					workload = "Deployment/" + depName
					ownerDep = depByKey[pod.Namespace+"/"+depName]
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
		probefw.EmitWarningDeduped(ctx, p.CS, log, &p.rateLimitEvents,
			"ratelimit/"+wk, rateLimitEventCooldown, now, kube.WarningEvent{
				Name:              kube.TruncatedEventName("image-ratelimit."+workload, wk, now),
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
	proceed, unverifiable := p.HealAllowed(ctx, log, &p.recoveryHeals, ck, 0, now)
	if unverifiable {
		metrics.IncError(p.Name)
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
		heal.RefundGrant(now)
		metrics.IncError(p.Name)
		return
	}
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            p.CS,
		Obj:           dep,
		Action:        action,
		Now:           now,
		BudgetGranted: true,
		FluxKind:      "Deployment",
		FluxKey:       fluxKey,
	}, func(ctx context.Context) error {
		_, err := p.CS.AppsV1().Deployments(dep.Namespace).Patch(
			ctx, dep.Name, types.MergePatchType, payload, metav1.PatchOptions{})
		return err
	})
	if perr != nil {
		if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) {
			metrics.IncError(p.Name)
		}
		log.Error(perr, "deployment 429 pause/unpause patch failed",
			"deployment", dep.Namespace+"/"+dep.Name, "pause", pause)
		return
	}
	if !executed {
		return
	}
	p.InvalidateDeployments(ctx)
	if pause {
		log.Info("ACTION: paused Deployment rollout due to registry 429 rate-limit",
			"deployment", dep.Namespace+"/"+dep.Name)
	} else {
		log.Info("ACTION: auto-unpaused Deployment rollout after registry 429 cleared",
			"deployment", dep.Namespace+"/"+dep.Name)
	}
}
