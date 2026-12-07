// image_pull_storm.go — the image-pull-storm check (image-pull-storm):
// containers waiting in ImagePullBackOff/ErrImagePull/
// RegistryUnavailable past the window — single-namespace vs
// cluster-registry-outage classification.
package lifecycle

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// imagePullStormCheck is the image-pull-storm watchdog.
type imagePullStormCheck struct {
	*probefw.Deps

	recoveryEnabled           bool
	registryAuthFreezeEnabled bool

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

	rateLimitEmitted  state.GaugeLedger[string]
	rateLimitEvents   state.CooldownSet
	authFreezeEmitted state.GaugeLedger[string]
}

// NewImagePullStormCheck builds the image-pull-storm check.
func NewImagePullStormCheck(d *probefw.Deps) probefw.Check {
	return &imagePullStormCheck{
		Deps:                      d,
		recoveryEnabled:           envx.Gate("NODE_AUTOMATION_IMAGE_PULL_RECOVERY_ENABLED", false),
		registryAuthFreezeEnabled: envx.Gate(envRegistryAuthFreezeEnabled, true),
	}
}

const (
	CheckNameImagePullStorm = "image-pull-storm"

	envRegistryAuthFreezeEnabled = "NODE_AUTOMATION_REGISTRY_AUTH_FREEZE_ENABLED"

	// image-pull-storm — image-pull-storm knobs.
	imagePullMinAge = 10 * time.Minute

	imagePullRecoveryMaxDeletes = 5
	imagePullRecoveryCooldown   = 15 * time.Minute
	imagePullTransientClearAge  = 3 * time.Minute
	imagePullRecentEventGrace   = 6 * time.Minute

	rateLimitEventCooldown   = time.Hour
	annoImagePull429Pause    = "passiontech.dev/image-pull-429-pause"
	annoImagePull429PausedAt = "passiontech.dev/image-pull-429-paused-at"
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

	imagePullRateLimitGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_image_pull_ratelimit",
		Help: "1 while a workload has pods waiting in ImagePullBackOff/ErrImagePull due to registry 429 rate-limiting.",
	}, []string{"namespace", "workload"})

	registryAuthFreezeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_registry_auth_freeze",
		Help: "1 while cluster-wide 401/403 registry-auth drain/bounce freeze is active for the registry (>=2 workloads across >=2 namespaces) — image-pull-storm.",
	}, []string{"registry"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		imagePullBackoffPodsGauge,
		registryPullOutageGauge,
		imagePullRecoveryDeletesTotal,
		imagePullRateLimitGauge,
		registryAuthFreezeGauge)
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
	p.rateLimitEvents.PruneExpired(now, 2*rateLimitEventCooldown)
	pods, err := p.AllPods(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
	}
	type offender struct {
		ns, name, reason, message string
	}
	var offenders []offender
	var rateLimitPods []*corev1.Pod
	var authPullHits []registryAuthPullHit
	namespaces := map[string]bool{}
	outage := false
	live := map[string]bool{} // container keys still storming this sweep
	for i := range pods {
		pod := &pods[i]
		if pod.Status.Phase == corev1.PodSucceeded ||
			pod.DeletionTimestamp != nil {
			continue
		}
		podRateLimited := false
		checkState := func(cs corev1.ContainerStatus, image string) {
			w := cs.State.Waiting
			if w == nil || !pullWaitingReasons[w.Reason] {
				return
			}
			if (w.Reason == "ImagePullBackOff" || w.Reason == "ErrImagePull") &&
				isRateLimitPullMessage(w.Message) {
				podRateLimited = true
			}
			if p.registryAuthFreezeEnabled && isRegistryAuthFailureMessage(w.Message) {
				if reg := kube.NormalizedRegistryHost(image); reg != "" {
					authPullHits = append(authPullHits, registryAuthPullHit{
						pod:      pod,
						registry: reg,
					})
				}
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
			checkState(s, containerImageFromPodSpec(pod.Spec.InitContainers, s))
		}
		for _, s := range pod.Status.ContainerStatuses {
			checkState(s, containerImageFromPodSpec(pod.Spec.Containers, s))
		}
		for _, s := range pod.Status.EphemeralContainerStatuses {
			checkState(s, ephemeralContainerImageFromPodSpec(pod.Spec.EphemeralContainers, s))
		}
		if podRateLimited {
			rateLimitPods = append(rateLimitPods, pod)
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
	p.reconcileRegistryAuthFreeze(ctx, log, authPullHits, now)
	p.handleRegistryRateLimits(ctx, log, rateLimitPods, now)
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
