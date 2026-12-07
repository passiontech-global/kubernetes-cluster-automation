// init_container_wedge_guard_heal.go — O2H-2 default-ON single-pod EvictPodHeal
// auto-remediation for controller-owned pods stuck in Init:CrashLoopBackOff or
// Init:Error sustained >15m.
//
// Strict exclusions:
//   - NEVER touch ImagePullBackOff, ErrImagePull, CreateContainerConfigError,
//     or CreateContainerError (ConfigMap/Secret missing / image pull errors).
//   - NEVER touch unowned pods.
//   - NEVER touch probefw.IsProtectedSystemNamespace or
//     probefw.IsK0smotronHostedCPNamespace (kmc-*).
//   - NEVER touch K8s 1.29+ native sidecar initContainers or opted-out pods.
//   - Requires ReadySiblings >= 1, TargetBreaker, d.Maintenance, and cooldown.
package rollout

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	initWedgeEvictEnv      = "NODE_AUTOMATION_INIT_WEDGE_EVICT_ENABLED"
	initWedgeHealMinAge    = 15 * time.Minute
	initWedgeEvictCooldown = 15 * time.Minute
)

var initWedgeEvictsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_init_container_wedge_evictions_total",
	Help: "Cumulative single-pod EvictPodHeal actions on controller-owned pods wedged >15m in Init:CrashLoopBackOff or Init:Error.",
}, []string{"namespace", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(initWedgeEvictsTotal)
}

type initWedgeHealCandidate struct {
	pod    *corev1.Pod
	since  time.Time
	reason string
}

func (c *initWedgeGuardCheck) reconcileInitWedgeAutoHeal(
	ctx context.Context,
	sc *probefw.SweepContext,
	pods []corev1.Pod,
) {
	deps := sc.Deps
	log := sc.Log
	now := sc.Now
	em := sc.Events
	ctx = heal.WithModuleIfUnset(ctx, CheckNameInitContainerWedgeGuard)
	c.evictCooldown.PruneExpired(now, initWedgeEvictCooldown)
	if !c.evictEnabled {
		return
	}

	var candidates []initWedgeHealCandidate
	for i := range pods {
		pod := &pods[i]
		reason, since, ok := initWedgeEligibleForEvict(pod, now)
		if !ok {
			continue
		}
		candidates = append(candidates, initWedgeHealCandidate{
			pod:    pod,
			since:  since,
			reason: reason,
		})
	}
	if len(candidates) == 0 {
		return
	}

	// Deterministic oldest-first selection.
	slices.SortFunc(candidates, func(a, b initWedgeHealCandidate) int {
		if !a.since.Equal(b.since) {
			if a.since.Before(b.since) {
				return -1
			}
			return 1
		}
		if d := cmp.Compare(a.pod.Namespace, b.pod.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})

	byOwner := probefw.ReadyByOwner(pods)
	for _, cand := range candidates {
		pod := cand.pod
		if probefw.ReadySiblings(byOwner, pod) < 1 {
			log.Info("skip heal: no Ready sibling replica for init-wedge eviction",
				"pod", pod.Namespace+"/"+pod.Name)
			continue
		}

		targetKey := kube.PodControllerKey(pod)
		out := deps.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
			Check:            CheckNameInitContainerWedgeGuard,
			HealKey:          "init-wedge/" + targetKey,
			TargetKey:        targetKey,
			Pod:              pod,
			Heals:            &c.evictCooldown,
			Cooldown:         initWedgeEvictCooldown,
			Now:              now,
			Scope:            heal.ScopeAny,
			UseTargetBreaker: true,
		})
		switch out {
		case probefw.EvictApplied:
			initWedgeEvictsTotal.WithLabelValues(pod.Namespace, cand.reason).Inc()
			if em != nil {
				_ = em.Emit(ctx, "init-evict/"+pod.Namespace+"/"+pod.Name, k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("init-wedge-evict", pod.Name, now),
					Namespace: pod.Namespace,
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Pod",
						Namespace:  pod.Namespace,
						Name:       pod.Name,
						UID:        pod.UID,
					},
					Reason: "InitContainerWedgeEvict",
					Note: fmt.Sprintf("Evicted pod %s/%s stuck >%s in %s",
						pod.Namespace, pod.Name, initWedgeHealMinAge, cand.reason),
				})
			}
			return
		case probefw.EvictTargetCircuitOpen:
			heal.ResolvePolicy(ctx, deps.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameInitContainerWedgeGuard,
				Severity:          "warning",
				GuardrailReason:   "init_container_wedge_breaker_open",
				TargetKind:        "Pod",
				TargetNamespace:   pod.Namespace,
				TargetName:        pod.Name,
				EvidenceSummary:   fmt.Sprintf("Pod %s/%s keeps wedging in %s (>15m); TargetBreaker tripped for controller %s", pod.Namespace, pod.Name, cand.reason, targetKey),
				ManualRunbookHint: "Inspect initContainer logs and upstream dependencies (DB/schema migrations/init scripts); pod bounces did not resolve the init failure.",
			})
			continue
		case probefw.EvictDryRun, probefw.EvictUnverifiable:
			return
		case probefw.EvictDeferred:
			continue
		}
	}
}

func initWedgeEligibleForEvict(pod *corev1.Pod, now time.Time) (reason string, since time.Time, ok bool) {
	if pod == nil || pod.DeletionTimestamp != nil || pod.Spec.NodeName == "" {
		return "", time.Time{}, false
	}
	if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		return "", time.Time{}, false
	}
	if strings.EqualFold(strings.TrimSpace(pod.Annotations[initWedgeIgnoreAnnotation]), "true") {
		return "", time.Time{}, false
	}
	if metav1.GetControllerOf(pod) == nil {
		return "", time.Time{}, false
	}
	if probefw.IsProtectedSystemNamespace(pod.Namespace) || probefw.IsK0smotronHostedCPNamespace(pod.Namespace) {
		return "", time.Time{}, false
	}
	if !initWedgePodInInitPhase(pod) || initWedgeAnyRegularRunning(pod) {
		return "", time.Time{}, false
	}

	nativeSidecars := make(map[string]bool)
	for _, c := range pod.Spec.InitContainers {
		if kube.IsNativeSidecarContainer(c) {
			nativeSidecars[c.Name] = true
		}
	}

	podSince := initWedgePodSince(pod)
	// Advance past any earlier succeeded initContainer so a pod whose first init
	// ran 16m before init-2 failed 10s ago is never evicted prematurely.
	for _, st := range pod.Status.InitContainerStatuses {
		if nativeSidecars[st.Name] {
			continue
		}
		if st.State.Terminated != nil && st.State.Terminated.ExitCode == 0 && !st.State.Terminated.FinishedAt.IsZero() {
			if st.State.Terminated.FinishedAt.Time.After(podSince) {
				podSince = st.State.Terminated.FinishedAt.Time
			}
		}
	}
	// Strictly > 15m so <= 15m remains observe-only.
	if podSince.IsZero() || now.Sub(podSince) <= initWedgeHealMinAge {
		return "", time.Time{}, false
	}

	matchedReason := ""
	for _, st := range pod.Status.InitContainerStatuses {
		if nativeSidecars[st.Name] {
			continue
		}
		if w := st.State.Waiting; w != nil {
			switch w.Reason {
			case "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError":
				return "", time.Time{}, false
			case "CrashLoopBackOff", "Init:CrashLoopBackOff":
				matchedReason = "Init:CrashLoopBackOff"
			case "Error", "Init:Error":
				matchedReason = "Init:Error"
			}
		}
		if t := st.State.Terminated; t != nil && matchedReason == "" {
			if t.Reason == "Error" || t.Reason == "Init:Error" || t.ExitCode != 0 {
				matchedReason = "Init:Error"
			}
		}
	}
	if matchedReason == "" && (pod.Status.Reason == "Init:CrashLoopBackOff" || pod.Status.Reason == "Init:Error") {
		matchedReason = pod.Status.Reason
	}
	if matchedReason == "" {
		return "", time.Time{}, false
	}
	return matchedReason, podSince, true
}
