// liveness_probe_cascade_guard_heal.go — Warning Event emission, cascade hold breaker, and hold-clear helpers for liveness-probe-cascade-guard.
// Split from liveness_probe_cascade_guard.go.
package resources

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *livenessCascadeGuardCheck) emitWarning(
	ctx context.Context,
	sc *probefw.SweepContext,
	f livenessCascadeFinding,
) {
	if sc.Events == nil {
		return
	}
	w := f.workload
	cdKey := "livenesscascade." + w.ns + "." + w.kind + "." + w.name
	cLabel := "unknown"
	if len(f.containers) > 0 {
		cLabel = strings.Join(f.containers, ",")
	}
	note := fmt.Sprintf("Liveness probe cascade on %s %s/%s: %d/%d pods failed liveness and restarted in 5m (containers=%s)",
		w.kind, w.ns, w.name, f.affectedPods, f.totalPods, cLabel)
	sc.Events.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: w.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: w.apiVersion,
			Kind:       w.kind,
			Namespace:  w.ns,
			Name:       w.name,
			UID:        w.uid,
		},
		Reason: livenessCascadeEventReason,
		Note:   note,
	})
}

func (c *livenessCascadeGuardCheck) shouldBreakWorkload(ctx context.Context, ns string, obj metav1.Object) bool {
	if obj == nil {
		return false
	}
	val := strings.TrimSpace(kube.EffectiveAnno(ctx, obj, kube.AnnoLivenessCascadeBreakOptIn))
	if strings.EqualFold(val, "false") {
		return false
	}
	if strings.EqualFold(val, "true") {
		return true
	}
	if !c.breakEnabled {
		return false
	}
	return !probefw.IsProtectedSystemNamespace(ns) && !probefw.IsK0smotronHostedCPNamespace(ns)
}

func (c *livenessCascadeGuardCheck) applyCascadeBreak(
	ctx context.Context,
	sc *probefw.SweepContext,
	f livenessCascadeFinding,
) {
	deps := sc.Deps
	log := sc.Log
	now := sc.Now
	w := f.workload
	if kube.EffectiveAnno(ctx, w.obj, kube.AnnoLivenessCascadeHold) != "" {
		return
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameLivenessProbeCascadeGuard)
	healKey := probefw.SelfHealKey(CheckNameLivenessProbeCascadeGuard, w.ns+"/"+w.kind+"/"+w.name)
	proceed, unverifiable := deps.HealAllowed(ctx, log, heal.GateOpts{Heals: &deps.Heals, Key: healKey, Cooldown: livenessCascadeHealCooldown, Now: now})
	if unverifiable {
		deps.IncError(ctx)
		return
	}
	if !proceed {
		return
	}

	annos := map[string]any{
		kube.AnnoLivenessCascadeHold: now.UTC().Format(time.RFC3339),
	}
	patchDoc := map[string]any{
		"metadata": map[string]any{
			"annotations": annos,
		},
	}
	if w.kind == "Deployment" && w.dep != nil && !w.dep.Spec.Paused {
		annos[kube.AnnoLivenessCascadePausedBy] = CheckNameLivenessProbeCascadeGuard
		patchDoc["spec"] = map[string]any{
			"paused": true,
		}
	}
	payload, err := json.Marshal(patchDoc)
	if err != nil {
		deps.RefundGrant(ctx, now)
		deps.IncError(ctx)
		return
	}

	patched, attempted, perr := deps.PatchWorkloadAndStamp(ctx, log, probefw.WorkloadPatchOpts{
		Kind:            w.kind,
		Namespace:       w.ns,
		Name:            w.name,
		Obj:             w.obj,
		Action:          "liveness-cascade-break",
		PatchType:       types.MergePatchType,
		Payload:         payload,
		Now:             now,
		FluxGateKey:     w.ns + "/" + w.name,
		WorkloadKey:     w.ns + "/" + w.kind + "/" + w.name,
		BudgetGranted:   true,
		Heals:           &deps.Heals,
		HealKey:         healKey,
		RecordAnnoPatch: true,
	})
	if perr != nil {
		if attempted {
			deps.IncError(ctx)
		}
		log.Error(perr, "liveness cascade break patch failed",
			"workload", w.ns+"/"+w.kind+"/"+w.name)
		return
	}
	if patched {
		log.Info("ACTION: applied liveness cascade storm hold",
			"workload", w.ns+"/"+w.kind+"/"+w.name)
	}
}

func (c *livenessCascadeGuardCheck) maybeClearRecoveredHolds(
	ctx context.Context,
	sc *probefw.SweepContext,
	workloads map[string]livenessCascadeWorkload,
	cascading map[string]bool,
	podsByWorkload map[string][]*corev1.Pod,
	livenessFailPods map[string][]string,
) {
	deps := sc.Deps
	log := sc.Log
	now := sc.Now
	wKeys := make([]string, 0, len(workloads))
	for wk := range workloads {
		wKeys = append(wKeys, wk)
	}
	slices.Sort(wKeys)
	ctx = heal.WithModuleIfUnset(ctx, CheckNameLivenessProbeCascadeGuard)

	for _, wk := range wKeys {
		if cascading[wk] {
			continue
		}
		w := workloads[wk]
		holdVal := kube.EffectiveAnno(ctx, w.obj, kube.AnnoLivenessCascadeHold)
		pausedBy := kube.EffectiveAnno(ctx, w.obj, kube.AnnoLivenessCascadePausedBy)
		if holdVal == "" && !(w.kind == "Deployment" && pausedBy == CheckNameLivenessProbeCascadeGuard) {
			continue
		}
		// Require zero active liveness-failure events on pods and ready replicas >= desired (when desired > 0).
		if w.desired > 0 && w.ready < w.desired {
			continue
		}
		hasActiveLivenessFail := false
		for _, pod := range podsByWorkload[wk] {
			if _, bad := livenessFailPods[pod.Namespace+"/"+pod.Name]; bad {
				hasActiveLivenessFail = true
				break
			}
		}
		if hasActiveLivenessFail {
			continue
		}

		proceed, unverifiable := deps.HealAllowed(ctx, log, heal.GateOpts{
			Scope:              heal.ScopeClusterWideOnly,
			SkipBudget:         true,
			SkipPartitionGuard: true,
			Key:                probefw.SelfHealKey(CheckNameLivenessProbeCascadeGuard, "restore/"+wk),
			Now:                now,
		})
		if unverifiable {
			deps.IncError(ctx)
			return
		}
		if !proceed {
			return
		}

		annos := map[string]any{}
		if holdVal != "" {
			annos[kube.AnnoLivenessCascadeHold] = nil
		}
		patchDoc := map[string]any{
			"metadata": map[string]any{
				"annotations": annos,
			},
		}
		if w.kind == "Deployment" && pausedBy == CheckNameLivenessProbeCascadeGuard {
			annos[kube.AnnoLivenessCascadePausedBy] = nil
			patchDoc["spec"] = map[string]any{
				"paused": false,
			}
		}
		payload, err := json.Marshal(patchDoc)
		if err != nil {
			deps.IncError(ctx)
			continue
		}
		patched, attempted, perr := deps.PatchWorkloadAndStamp(ctx, log, probefw.WorkloadPatchOpts{
			Kind:            w.kind,
			Namespace:       w.ns,
			Name:            w.name,
			Obj:             w.obj,
			Action:          "liveness-cascade-clear",
			PatchType:       types.MergePatchType,
			Payload:         payload,
			Now:             now,
			FluxGateKey:     w.ns + "/" + w.name,
			WorkloadKey:     w.ns + "/" + w.kind + "/" + w.name,
			BudgetGranted:   false,
			RecordAnnoPatch: true,
		})
		if perr != nil {
			if attempted {
				deps.IncError(ctx)
			}
			log.Error(perr, "liveness cascade hold clear failed",
				"workload", w.ns+"/"+w.kind+"/"+w.name)
			continue
		}
		if patched {
			log.Info("ACTION: cleared liveness cascade storm hold after recovery",
				"workload", w.ns+"/"+w.kind+"/"+w.name)
		}
	}
}
