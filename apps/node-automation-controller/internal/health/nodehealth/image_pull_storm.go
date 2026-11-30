// image_pull_storm.go — the image-pull-storm check (image-pull-storm):
// containers waiting in ImagePullBackOff/ErrImagePull/
// RegistryUnavailable past the window — single-namespace vs
// cluster-registry-outage classification.
package nodehealth

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// imagePullStormCheck is the image-pull-storm watchdog.
type imagePullStormCheck struct {
	*probefw.Deps

	recoveryEnabled bool

	// seen tracks each container's first sweep inside a pull-failure
	// waiting state — the >=10m persistence window; pruned when the
	// container leaves the state so a resolved pull re-arms.
	seen state.FirstSeenLedger
	// emitted is the emitted-gauge ledger — a tuple that stops
	// being reported gets DeleteLabelValues'd rather than leaking a
	// stale 1 (zero value usable; the serial sweep needs no lock).
	emitted state.GaugeLedger[string]

	recoverySeen  state.FirstSeenLedger
	recoveryHeals state.CooldownSet
}

// NewImagePullStormCheck builds the image-pull-storm check.
func NewImagePullStormCheck(d *probefw.Deps) probefw.Check {
	return &imagePullStormCheck{
		Deps:            d,
		recoveryEnabled: envx.Gate("NODE_AUTOMATION_IMAGE_PULL_RECOVERY_ENABLED", false),
	}
}

const (
	CheckNameImagePullStorm = "image-pull-storm"

	// image-pull-storm — image-pull-storm knobs.
	imagePullMinAge = 10 * time.Minute

	imagePullRecoveryMaxDeletes = 5
	imagePullRecoveryCooldown   = 15 * time.Minute
	imagePullTransientClearAge  = 3 * time.Minute
	imagePullRecentEventGrace   = 6 * time.Minute
)

// pullWaitingReasons are the container waiting reasons that
// mean "the image cannot be pulled".
var pullWaitingReasons = map[string]bool{
	"ImagePullBackOff":    true,
	"ErrImagePull":        true,
	"RegistryUnavailable": true,
}

// registryOutageMarkers are message substrings that flip a
// pull failure from "one bad tag" to "the registry path is down" —
// rate-limit and proxy signatures. The rate-limit markers are matched
// as full phrases: a lone "429" would false-positive on any message
// carrying the number, and "harbor" matched every URL of a healthy
// self-hosted Harbor — installing Harbor is not a registry outage.
var registryOutageMarkers = []string{
	"toomanyrequests", "429 too many requests", "proxyconnect tcp",
}

var (
	// image-pull-storm — per-pod image-pull backoff.
	imagePullBackoffPodsGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_image_pull_backoff",
		Help: "1 while the pod has a container waiting in an image-pull failure >10m — image-pull-storm.",
	}, []string{"namespace", "pod"})

	// image-pull-storm — cluster-wide registry/pull outage latch.
	registryPullOutageGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_registry_pull_outage",
		Help: "1 while image-pull failures span >=2 namespaces or carry a registry-outage signature — image-pull-storm.",
	})

	imagePullRecoveryDeletesTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_image_pull_recovery_deletes_total",
		Help: "Total pods deleted for transient or secret-rotated ImagePullBackOff fast recovery.",
	}, []string{"namespace", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		imagePullBackoffPodsGauge,
		registryPullOutageGauge,
		imagePullRecoveryDeletesTotal)
}

// checkImagePullStorm scans all non-Succeeded pods for containers
// waiting in an image-pull failure persisting >10m (first-seen
// ledger — the waiting state carries no timestamp of its own). One
// affected namespace is a workload problem
// (workload_image_pull_backoff); >=2 namespaces or a
// registry-outage message marker is a cluster pull outage
// (cluster_registry_pull_outage → ClusterImagePullStorm alert).
func (p *imagePullStormCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	p.recoveryHeals.PruneExpired(now, imagePullRecoveryCooldown)
	pods, err := p.AllPods(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
	}
	type offender struct {
		ns, name, reason, message string
	}
	var offenders []offender
	namespaces := map[string]bool{}
	outage := false
	live := map[string]bool{} // container keys still storming this sweep
	for i := range pods {
		pod := &pods[i]
		if pod.Status.Phase == corev1.PodSucceeded ||
			pod.DeletionTimestamp != nil {
			continue
		}
		checkState := func(cs corev1.ContainerStatus) {
			w := cs.State.Waiting
			if w == nil || !pullWaitingReasons[w.Reason] {
				return
			}
			// ContainerStateWaiting carries no timestamp in the
			// Kubernetes API (the plan's waiting.startedAt does not
			// exist) — the first-seen ledger is the age source: the
			// container must hold the pull-failure state across
			// imagePullMinAge of observed sweeps before it counts.
			// Pod creation time cannot stand in — an hours-old pod
			// that only just started storming would flag instantly.
			key := "imgpull/" + pod.Namespace + "/" + pod.Name + "/" + cs.Name
			live[key] = true
			// Quiet site: the first-seen window needs no "tracking"
			// log line — Discard keeps the shared helper silent.
			if !probefw.Persisted(&p.seen, key, now, imagePullMinAge,
				logr.Discard()) {
				return
			}
			offenders = append(offenders, offender{
				ns: pod.Namespace, name: pod.Name,
				reason: w.Reason, message: w.Message,
			})
			namespaces[pod.Namespace] = true
			lower := strings.ToLower(w.Message)
			for _, marker := range registryOutageMarkers {
				if strings.Contains(lower, marker) {
					outage = true
					break
				}
			}
		}
		for _, s := range pod.Status.InitContainerStatuses {
			checkState(s)
		}
		for _, s := range pod.Status.ContainerStatuses {
			checkState(s)
		}
		for _, s := range pod.Status.EphemeralContainerStatuses {
			checkState(s)
		}
	}
	// Resolved/removed containers re-arm — a later storm restarts
	// the window instead of inheriting the stale stamp.
	p.seen.Prune(func(k string) bool { return live[k] })

	var rep probefw.SweepReport
	for _, o := range offenders {
		rep.Flag(imagePullBackoffPodsGauge, o.ns+"/"+o.name,
			[]string{o.ns, o.name})
	}
	rep.Close(&p.emitted, imagePullBackoffPodsGauge.DeleteLabelValues)
	if len(namespaces) >= 2 {
		outage = true
	}
	if outage {
		registryPullOutageGauge.Set(1)
	} else {
		registryPullOutageGauge.Set(0)
	}
	if p.recoveryEnabled {
		p.recoverTransientImagePullBackOff(ctx, log, pods, now)
	}
	if len(offenders) == 0 {
		return probefw.Result{Pass: true}
	}
	slices.SortFunc(offenders, func(a, b offender) int {
		if c := strings.Compare(a.ns, b.ns); c != 0 {
			return c
		}
		return strings.Compare(a.name, b.name)
	})
	var summary []string
	for i, o := range offenders {
		if i >= 10 {
			summary = append(summary, "...")
			break
		}
		summary = append(summary, fmt.Sprintf("%s/%s:%s", o.ns, o.name, o.reason))
	}
	detail := "workload_image_pull_backoff"
	if outage {
		detail = "cluster_registry_pull_outage"
	}
	// offenders counts container-level waiting states — report the
	// distinct pod count instead.
	podSet := map[string]bool{}
	for _, o := range offenders {
		podSet[o.ns+"/"+o.name] = true
	}
	log.Info("image pull storm detected", "detail", detail,
		"namespaces", len(namespaces), "pods", len(podSet))
	return probefw.WhyFold(probefw.Section(
		"%s: %d pod(s) across %d namespace(s) waiting >%s: %s",
		summary, detail, len(podSet), len(namespaces), imagePullMinAge))
}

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

func classifyRecoverablePullMessage(msg string) (transient, auth bool) {
	lower := strings.ToLower(msg)
	for _, perm := range permanentPullErrorMarkers {
		if strings.Contains(lower, perm) {
			return false, false
		}
	}
	for _, m := range authPullErrorMarkers {
		if strings.Contains(lower, m) {
			auth = true
			break
		}
	}
	for _, m := range transientPullErrorMarkers {
		if strings.Contains(lower, m) {
			transient = true
			break
		}
	}
	return transient, auth
}

func podPullFailureBaseline(pod *corev1.Pod, firstSeen time.Time) time.Time {
	baseline := firstSeen
	if !pod.CreationTimestamp.IsZero() && pod.CreationTimestamp.Time.Before(baseline) {
		baseline = pod.CreationTimestamp.Time
	}
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionFalse &&
			!c.LastTransitionTime.IsZero() && c.LastTransitionTime.Time.After(baseline) {
			baseline = c.LastTransitionTime.Time
		}
	}
	return baseline
}

func secretUpdatedSince(sec *corev1.Secret, since time.Time) bool {
	if !sec.CreationTimestamp.IsZero() && sec.CreationTimestamp.Time.After(since) {
		return true
	}
	for _, mf := range sec.ManagedFields {
		if mf.Time != nil && mf.Time.After(since) {
			return true
		}
	}
	return false
}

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
