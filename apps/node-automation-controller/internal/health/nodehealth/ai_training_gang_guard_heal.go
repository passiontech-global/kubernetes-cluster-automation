// ai_training_gang_guard_heal.go — Warning Event emission and opt-in wedged rank
// pod eviction for ai-training-gang-guard.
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

func (c *aiGangGuardCheck) emitWarning(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	f aiGangFinding,
) bool {
	cr := f.cr
	cdKey := "aigang." + cr.ns + "." + cr.kind + "." + cr.name + "." + f.reason
	return probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, aiGangEventCooldown, now, kube.WarningEvent{
		Namespace: cr.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: cr.gvr.GroupVersion().String(),
			Kind:       cr.kind,
			Namespace:  cr.ns,
			Name:       cr.name,
			UID:        cr.uid,
		},
		Reason:            aiGangEventReason,
		Note:              f.detail,
		ReportingInstance: cmp.Or(c.Name, CheckNameAITrainingGangGuard),
	})
}

func (c *aiGangGuardCheck) evictOneWedgedRank(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	findings []aiGangFinding,
) {
	type evictCandidate struct {
		gangKey string
		pod     *corev1.Pod
	}
	var candidates []evictCandidate
	for _, f := range findings {
		if probefw.IsProtectedSystemNamespace(f.cr.ns) {
			continue
		}
		gangKey := f.cr.ns + "/" + f.cr.kind + "/" + f.cr.name
		for _, p := range f.wedgedPods {
			if p.DeletionTimestamp != nil || kube.PodReadyCond(p) || p.Spec.NodeName == "" {
				continue
			}
			candidates = append(candidates, evictCandidate{gangKey: gangKey, pod: p})
		}
	}
	if len(candidates) == 0 {
		return
	}

	// Oldest wedged non-Ready rank pod first.
	slices.SortFunc(candidates, func(a, b evictCandidate) int {
		if !a.pod.CreationTimestamp.Time.Equal(b.pod.CreationTimestamp.Time) {
			if a.pod.CreationTimestamp.Before(&b.pod.CreationTimestamp) {
				return -1
			}
			return 1
		}
		if x := cmp.Compare(a.pod.Namespace, b.pod.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameAITrainingGangGuard)
	for _, cand := range candidates {
		pod := cand.pod
		healKey := probefw.SelfHealKey(CheckNameAITrainingGangGuard, cand.gangKey)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: aiGangEvictCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		if allowed, reason := heal.TryAcquireTarget(CheckNameAITrainingGangGuard, cand.gangKey, now); !allowed {
			heal.RefundGrant(now)
			log.Info("DEFER: ai training gang evict target circuit open",
				"gang", cand.gangKey, "pod", pod.Namespace+"/"+pod.Name, "reason", reason)
			continue
		}

		evicted, refused, notFound, err := heal.EvictPodNotFound(ctx, c.CS, &c.Heals, healKey, pod, now)
		if err != nil {
			if apierrors.IsForbidden(err) {
				kube.ReleaseWorkloadDisruption(ctx, pod)
				heal.RefundGrant(now)
				heal.RefundTarget(CheckNameAITrainingGangGuard, cand.gangKey, now)
				log.Info("SKIP: ai training gang rank pod evict forbidden (403)",
					"gang", cand.gangKey, "pod", pod.Namespace+"/"+pod.Name, "error", err)
				continue
			}
			c.IncError(ctx)
			log.Error(err, "ai training gang rank pod evict failed",
				"gang", cand.gangKey, "pod", pod.Namespace+"/"+pod.Name)
			continue
		}
		if refused {
			heal.RefundGrant(now)
			heal.RefundTarget(CheckNameAITrainingGangGuard, cand.gangKey, now)
			if notFound {
				log.V(1).Info("ai training gang rank pod already gone before eviction",
					"gang", cand.gangKey, "pod", pod.Namespace+"/"+pod.Name)
				continue
			}
			if heal.IsDryRunContext(ctx) || heal.ObjectSelfHealMode(ctx, pod) != "" {
				return
			}
			continue
		}
		if evicted {
			metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameAITrainingGangGuard).Inc()
			log.Info("EVICT: evicted wedged AI training rank pod",
				"gang", cand.gangKey, "pod", pod.Namespace+"/"+pod.Name)
			return
		}
	}
}
