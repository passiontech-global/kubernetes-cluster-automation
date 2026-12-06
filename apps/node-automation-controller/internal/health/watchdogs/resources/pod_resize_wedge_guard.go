// pod_resize_wedge_guard.go — health check "pod-resize-wedge-guard" (K7):
// detects Pods wedged in an in-place resource resize state
// (PodResizePending=True or PodResizeInProgress=True) past min age
// (default 15m via NODE_AUTOMATION_POD_RESIZE_MIN_AGE).
//
// Emits node_automation_pod_resize_wedged{namespace,pod,reason} and a
// cooldown-deduped Warning Event (PodResizeWedged). With default-on eviction
// (NODE_AUTOMATION_POD_RESIZE_EVICT_ENABLED, default true; opt-out with "false"),
// PDB-safely evicts eligible PodResizePending/Deferred pods so the
// controller can reschedule them onto a node with headroom.
package resources

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNamePodResizeWedgeGuard is the registry check name for K7.
	CheckNamePodResizeWedgeGuard = "pod-resize-wedge-guard"

	podResizeDefaultMinAge     = 15 * time.Minute
	podResizeEventCooldown     = 30 * time.Minute
	podResizeEvictCooldown     = 30 * time.Minute
	podResizeEventReason       = "PodResizeWedged"
	podResizeMaxEvictsPerSweep = 4
	podResizeMaxEventsPerSweep = 20

	podResizeReasonPendingDeferred   = "pending_deferred"
	podResizeReasonPendingInfeasible = "pending_infeasible"
	podResizeReasonPending           = "pending"
	podResizeReasonInProgressError   = "in_progress_error"
	podResizeReasonInProgress        = "in_progress"
)

var podResizeWedgedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_pod_resize_wedged",
	Help: "1 while a Pod has a stuck PodResizePending or PodResizeInProgress condition past min age.",
}, []string{"namespace", "pod", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(podResizeWedgedGauge)
}

type podResizeWedgeGuardCheck struct {
	*probefw.Deps

	minAge       time.Duration
	evictEnabled bool

	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
	healedTargets map[string]bool
}

// NewPodResizeWedgeGuardCheck constructs the pod-resize-wedge-guard check.
func NewPodResizeWedgeGuardCheck(d *probefw.Deps) probefw.Check {
	return &podResizeWedgeGuardCheck{
		Deps:         d,
		minAge:       envx.GetenvDuration("NODE_AUTOMATION_POD_RESIZE_MIN_AGE", podResizeDefaultMinAge),
		evictEnabled: envx.Gate("NODE_AUTOMATION_POD_RESIZE_EVICT_ENABLED", true),
	}
}

func (c *podResizeWedgeGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, podResizeEventCooldown)

	pods, err := c.AllPods(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
	}

	var rep probefw.SweepReport
	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, podResizeEventCooldown, podResizeMaxEventsPerSweep, c.Name, now)
	liveFirstSeen := map[string]bool{}
	activeTargets := map[string]bool{}
	var evictCandidates []*corev1.Pod
	seenEvict := map[string]bool{}

	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil ||
			pod.Status.Phase == corev1.PodSucceeded ||
			pod.Status.Phase == corev1.PodFailed {
			continue
		}
		for _, cond := range pod.Status.Conditions {
			reason, matched := classifyPodResizeCondition(cond)
			if !matched {
				continue
			}

			if ctrl := metav1.GetControllerOf(pod); ctrl != nil {
				activeTargets[pod.Namespace+"."+ctrl.Name] = true
			}

			persisted := false
			if !cond.LastTransitionTime.IsZero() {
				persisted = now.Sub(cond.LastTransitionTime.Time) >= c.minAge
			} else {
				fsKey := pod.Namespace + "/" + pod.Name + "/" + string(pod.UID) + "/" + string(cond.Type) + "/" + reason
				liveFirstSeen[fsKey] = true
				persisted = probefw.Persisted(&c.firstSeen, fsKey, now, c.minAge, log)
			}
			if !persisted {
				continue
			}

			podKey := pod.Namespace + "/" + pod.Name
			tupleKey := podKey + "/" + reason
			rep.Emit(podResizeWedgedGauge, tupleKey,
				[]string{pod.Namespace, pod.Name, reason},
				fmt.Sprintf("%s (%s)", podKey, reason))

			cooldownKey := "podresize." + pod.Namespace + "." + pod.Name + "." + reason
			note := fmt.Sprintf("Pod %s stuck in resize (%s/%s): %s",
				podKey, cond.Type, cond.Reason, cond.Message)
			if !em.Capped() {
				em.Emit(ctx, cooldownKey, k8sevents.WarningEvent{
					Namespace: pod.Namespace,
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Pod",
						Namespace:  pod.Namespace,
						Name:       pod.Name,
						UID:        pod.UID,
					},
					Reason: podResizeEventReason,
					Note:   note,
				})
			}

			if c.evictEnabled && cond.Type == corev1.PodResizePending &&
				cond.Reason == corev1.PodReasonDeferred && !seenEvict[podKey] {
				seenEvict[podKey] = true
				evictCandidates = append(evictCandidates, pod)
			}
		}
	}

	c.firstSeen.Prune(func(k string) bool { return liveFirstSeen[k] })

	for prev := range c.healedTargets {
		if !activeTargets[prev] {
			c.RecordTargetHealthy(ctx, CheckNamePodResizeWedgeGuard, prev)
			delete(c.healedTargets, prev)
		}
	}

	if c.evictEnabled && len(evictCandidates) > 0 {
		c.evictDeferredPods(ctx, pods, evictCandidates, now)
	}

	return rep.Result(&c.emitted, podResizeWedgedGauge.DeleteLabelValues,
		"pod resize wedged: ", ", ")
}

func (c *podResizeWedgeGuardCheck) evictDeferredPods(
	ctx context.Context,
	allPods []corev1.Pod,
	candidates []*corev1.Pod,
	now time.Time,
) {
	log := logf.FromContext(ctx)
	readyByOwner := probefw.ReadyByOwner(allPods)

	eligible := make([]*corev1.Pod, 0, len(candidates))
	for _, pod := range candidates {
		if probefw.IsProtectedSystemNamespace(pod.Namespace) ||
			probefw.IsK0smotronHostedCPNamespace(pod.Namespace) {
			continue
		}
		if pod.Annotations["kubernetes.io/config.mirror"] != "" {
			continue
		}
		ctrl := metav1.GetControllerOf(pod)
		if ctrl == nil || ctrl.Kind == "DaemonSet" {
			continue
		}
		if probefw.ReadySiblings(readyByOwner, pod) < 1 {
			continue
		}
		eligible = append(eligible, pod)
	}

	slices.SortFunc(eligible, func(a, b *corev1.Pod) int {
		if c := cmp.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})

	attempted := 0
	for _, pod := range eligible {
		if attempted >= podResizeMaxEvictsPerSweep {
			log.Info("SKIP rest: pod-resize eviction cap reached",
				"cap", podResizeMaxEvictsPerSweep)
			break
		}
		podKey := pod.Namespace + "/" + pod.Name
		ck := probefw.SelfHealKey(CheckNamePodResizeWedgeGuard, kube.PodControllerKey(pod))
		ctrl := metav1.GetControllerOf(pod)
		targetKey := pod.Namespace + "." + ctrl.Name
		outcome := c.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
			Check:            CheckNamePodResizeWedgeGuard,
			HealKey:          ck,
			TargetKey:        targetKey,
			Pod:              pod,
			Cooldown:         podResizeEvictCooldown,
			Now:              now,
			UseTargetBreaker: true,
		})
		switch outcome {
		case probefw.EvictUnverifiable:
			return
		case probefw.EvictTargetCircuitOpen:
			log.Info("DEFER: pod-resize target circuit open",
				"pod", podKey, "target", targetKey)
		case probefw.EvictError:
			attempted++
			log.Error(nil, "pod-resize eviction failed", "pod", podKey)
		case probefw.EvictDeferred, probefw.EvictNotFound, probefw.EvictDryRun, probefw.EvictForbidden:
			if outcome == probefw.EvictNotFound {
				log.V(1).Info("DEFER: pod-resize target vanished before eviction", "pod", podKey)
			} else {
				log.Info("DEFER: pod-resize eviction refused (PDB/hold/quorum)", "pod", podKey)
			}
		case probefw.EvictApplied:
			attempted++
			if c.healedTargets == nil {
				c.healedTargets = map[string]bool{}
			}
			c.healedTargets[targetKey] = true
			log.Info("EVICT: wedged PodResizePending(Deferred) pod evicted for reschedule", "pod", podKey)
		}
	}
}

func classifyPodResizeCondition(cond corev1.PodCondition) (string, bool) {
	if cond.Status != corev1.ConditionTrue {
		return "", false
	}
	switch cond.Type {
	case corev1.PodResizePending:
		switch cond.Reason {
		case corev1.PodReasonDeferred:
			return podResizeReasonPendingDeferred, true
		case corev1.PodReasonInfeasible:
			return podResizeReasonPendingInfeasible, true
		default:
			return podResizeReasonPending, true
		}
	case corev1.PodResizeInProgress:
		switch cond.Reason {
		case corev1.PodReasonError:
			return podResizeReasonInProgressError, true
		default:
			return podResizeReasonInProgress, true
		}
	default:
		return "", false
	}
}
