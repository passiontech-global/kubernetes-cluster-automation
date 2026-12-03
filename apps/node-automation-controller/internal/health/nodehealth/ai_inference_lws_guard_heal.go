// ai_inference_lws_guard_heal.go — Warning Event emission and opt-in bounded
// degraded LWS group leader pod eviction for ai-inference-lws-guard.
package nodehealth

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *aiInfGuardCheck) emitWarning(ctx context.Context, log logr.Logger, now time.Time, f aiInfFinding) {
	cdKey := "aiinf." + f.kind + "." + f.ns + "." + f.name + "." + f.reason
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, aiInfEventCooldown, now, kube.WarningEvent{
		Namespace: f.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: f.apiVersion,
			Kind:       f.kind,
			Namespace:  f.ns,
			Name:       f.name,
			UID:        f.uid,
		},
		Reason:            aiInfEventReason,
		Note:              f.detail,
		ReportingInstance: cmp.Or(c.Name, CheckNameAIInferenceLWSGuard),
	})
}

func (c *aiInfGuardCheck) evictOneDegradedLeader(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	candidates []aiInfHealCandidate,
) {
	slices.SortFunc(candidates, func(a, b aiInfHealCandidate) int {
		if x := cmp.Compare(a.leaderPod.Namespace, b.leaderPod.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.leaderPod.Name, b.leaderPod.Name)
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameAIInferenceLWSGuard)
	for _, cand := range candidates {
		pod := cand.leaderPod
		if pod.DeletionTimestamp != nil || pod.Spec.NodeName == "" {
			continue
		}
		if probefw.IsProtectedSystemNamespace(pod.Namespace) || probefw.IsCoreSystemNamespace(pod.Namespace) {
			continue
		}

		healKey := probefw.SelfHealKey(CheckNameAIInferenceLWSGuard, cand.lwsKey)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: aiInfHealCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		if allowed, reason := heal.TryAcquireTarget(CheckNameAIInferenceLWSGuard, cand.lwsKey, now); !allowed {
			heal.RefundGrant(now)
			log.Info("DEFER: ai inference LWS evict target circuit open",
				"lws", cand.lwsKey, "pod", pod.Namespace+"/"+pod.Name, "reason", reason)
			continue
		}

		evicted, refused, notFound, err := heal.EvictPodNotFound(ctx, c.CS, &c.Heals, healKey, pod, now)
		if err != nil {
			if apierrors.IsForbidden(err) {
				kube.ReleaseWorkloadDisruption(ctx, pod)
				heal.RefundGrant(now)
				heal.RefundTarget(CheckNameAIInferenceLWSGuard, cand.lwsKey, now)
				log.Info("SKIP: ai inference LWS leader evict forbidden (403)",
					"lws", cand.lwsKey, "pod", pod.Namespace+"/"+pod.Name, "error", err)
				continue
			}
			c.IncError(ctx)
			log.Error(err, "ai inference LWS leader evict failed",
				"lws", cand.lwsKey, "pod", pod.Namespace+"/"+pod.Name)
			continue
		}
		if refused {
			heal.RefundGrant(now)
			heal.RefundTarget(CheckNameAIInferenceLWSGuard, cand.lwsKey, now)
			if notFound {
				continue
			}
			if heal.IsDryRunContext(ctx) {
				return
			}
			if heal.ObjectSelfHealMode(ctx, pod) != "" {
				continue
			}
			continue
		}
		if evicted {
			metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameAIInferenceLWSGuard).Inc()
			log.Info("EVICT: evicted degraded LWS group leader pod",
				"lws", cand.lwsKey, "pod", pod.Namespace+"/"+pod.Name)
			return
		}
	}
}
