// ssa_field_manager_war_guard_heal.go — Warning Event emission, opt-in Flux
// reconcile pause breaker with TTL, and TTL auto-clear for ssa-field-manager-war-guard.
package apiserver

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *ssaWarCheck) emitWarning(
	ctx context.Context,
	em *k8sevents.EventEmitter,
	f ssaWarFinding,
) bool {
	w := f.workload
	cdKey := "ssawar." + w.ns + "." + w.kind + "." + w.name
	note := fmt.Sprintf("SSA field-manager war on %s %s/%s (managers=%s): %s",
		w.kind, w.ns, w.name, f.managers, f.detail)
	apiVer := "apps/v1"
	if w.kind == "Rollout" {
		apiVer = "argoproj.io/v1alpha1"
	}
	return em.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: w.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: apiVer,
			Kind:       w.kind,
			Namespace:  w.ns,
			Name:       w.name,
			UID:        w.uid,
		},
		Reason: ssaWarEventReason,
		Note:   note,
	})
}

func (c *ssaWarCheck) reconcilePauseBreakers(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	workloads []ssaWarWorkload,
	findings []ssaWarFinding,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameSSAFieldManagerWarGuard)

	// Always auto-clear expired TTL pauses stamped by this guard, even if the
	// pause gate was subsequently flipped off.
	c.clearExpiredPauses(ctx, d, log, now, workloads)

	if !c.pauseEnabled {
		return
	}
	for _, f := range findings {
		c.maybeApplyPause(ctx, d, log, now, f)
	}
}

func (c *ssaWarCheck) maybeApplyPause(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	f ssaWarFinding,
) {
	w := f.workload
	objKey := ssaWarObjKey(w.kind, w.ns, w.name)
	if c.flaggedSweeps[objKey] < ssaWarMinSustainedSweeps {
		return
	}
	if probefw.IsProtectedSystemNamespace(w.ns) ||
		probefw.IsK0smotronHostedCPNamespace(w.ns) {
		return
	}
	pauseAnnoKey := ssaWarFluxPauseAnnoKey(w.obj)
	if pauseAnnoKey == "" {
		return
	}
	// Never overwrite a manual operator pause or re-stamp an active guard pause.
	if kube.EffectiveAnno(ctx, w.obj, ssaWarAnnoPausedBy) != "" ||
		strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, w.obj, pauseAnnoKey)), "disabled") {
		return
	}

	targetKey := w.ns + "/" + w.kind + "/" + w.name
	healKey := probefw.SelfHealKey(CheckNameSSAFieldManagerWarGuard, "pause/"+targetKey)
	proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Heals: &d.Heals, Key: healKey, Cooldown: ssaWarHealCooldown, Now: now})
	if unverifiable {
		d.IncError(ctx)
		return
	}
	if !proceed {
		return
	}
	if allowed, reason := d.TryAcquireTarget(ctx, CheckNameSSAFieldManagerWarGuard, targetKey, now); !allowed {
		d.RefundGrant(ctx, now)
		log.Info("DEFER: ssa war pause target circuit open", "workload", targetKey, "reason", reason)
		return
	}

	until := now.Add(ssaWarPauseTTL).UTC().Format(time.RFC3339)
	payload, err := kube.MergePatchAnnos(map[string]any{
		pauseAnnoKey:         "disabled",
		ssaWarAnnoPausedBy:   CheckNameSSAFieldManagerWarGuard,
		ssaWarAnnoPauseUntil: until,
	})
	if err != nil {
		d.RefundGrant(ctx, now)
		d.RefundTarget(ctx, CheckNameSSAFieldManagerWarGuard, targetKey, now)
		d.IncError(ctx)
		return
	}

	executed, perr := c.patchWorkloadMerge(ctx, d, heal.MutationOpts{
		CS:            d.CS,
		Obj:           w.obj,
		Action:        "ssa-war-flux-pause",
		Now:           now,
		BudgetGranted: true,
		TargetModule:  CheckNameSSAFieldManagerWarGuard,
		TargetKey:     targetKey,
		Policy:        d.Policy,
	}, w, payload)
	if perr != nil {
		if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
			d.IncError(ctx)
		}
		log.Error(perr, "ssa war Flux pause patch failed", "workload", targetKey)
		return
	}
	if !executed {
		return
	}
	kube.RecordAnnoPatch(ctx, w.obj, payload)
	c.invalidateWorkloadKind(ctx, d, w.kind)
	d.Heals.Stamp(healKey, now)
	log.Info("ACTION: paused Flux reconcile on SSA field-manager war workload",
		"workload", targetKey, "pauseAnno", pauseAnnoKey, "until", until, "managers", f.managers)
}

func (c *ssaWarCheck) clearExpiredPauses(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	workloads []ssaWarWorkload,
) {
	for _, w := range workloads {
		pausedBy := kube.EffectiveAnno(ctx, w.obj, ssaWarAnnoPausedBy)
		if pausedBy != CheckNameSSAFieldManagerWarGuard {
			continue
		}
		untilStr := kube.EffectiveAnno(ctx, w.obj, ssaWarAnnoPauseUntil)
		until, ok := kube.ParseAnnoTime(untilStr)
		if ok && now.Before(until) {
			continue
		}

		targetKey := w.ns + "/" + w.kind + "/" + w.name
		healKey := probefw.SelfHealKey(CheckNameSSAFieldManagerWarGuard, "clear/"+targetKey)
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Scope: heal.ScopeClusterWideOnly, SkipBudget: true, SkipPartitionGuard: true, Key: healKey, Now: now})
		if unverifiable {
			d.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}

		annos := map[string]any{
			ssaWarAnnoPausedBy:   nil,
			ssaWarAnnoPauseUntil: nil,
		}
		if strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, w.obj, ssaWarAnnoKustomize)), "disabled") {
			annos[ssaWarAnnoKustomize] = nil
		}
		if strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, w.obj, ssaWarAnnoHelm)), "disabled") {
			annos[ssaWarAnnoHelm] = nil
		}
		payload, err := kube.MergePatchAnnos(annos)
		if err != nil {
			d.IncError(ctx)
			continue
		}

		executed, perr := c.patchWorkloadMerge(ctx, d, heal.MutationOpts{
			CS:     d.CS,
			Obj:    w.obj,
			Action: "ssa-war-flux-pause-clear",
			Now:    now,
			Policy: d.Policy,
		}, w, payload)
		if perr != nil {
			if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				d.IncError(ctx)
			}
			log.Error(perr, "ssa war Flux pause clear failed", "workload", targetKey)
			continue
		}
		if executed {
			kube.RecordAnnoPatch(ctx, w.obj, payload)
			c.invalidateWorkloadKind(ctx, d, w.kind)
			log.Info("ACTION: cleared expired SSA field-manager war Flux pause", "workload", targetKey)
		}
	}
}

func (c *ssaWarCheck) patchWorkloadMerge(ctx context.Context, d *probefw.Deps, opts heal.MutationOpts, w ssaWarWorkload, payload []byte) (bool, error) {
	if opts.Policy == nil {
		opts.Policy = d.Policy
	}
	return heal.PatchObject(ctx, opts, func(pctx context.Context) error {
		if w.kind == "Rollout" {
			if d.Dyn == nil {
				return nil
			}
			_, err := d.Dyn.Resource(k8smeta.GVRArgoRollout).Namespace(w.ns).Patch(
				pctx, w.name, types.MergePatchType, payload, metav1.PatchOptions{})
			return err
		}
		return probefw.PatchTypedWorkload(pctx, d.CS, w.kind, w.ns, w.name, types.MergePatchType, payload, nil)
	})
}

func (c *ssaWarCheck) invalidateWorkloadKind(ctx context.Context, d *probefw.Deps, kind string) {
	switch kind {
	case "Deployment":
		d.InvalidateDeployments(ctx)
	case "StatefulSet":
		d.InvalidateStatefulSets(ctx)
	case "Rollout":
		d.InvalidateUnstructuredGVR(ctx, k8smeta.GVRArgoRollout)
	}
}

func ssaWarFluxPauseAnnoKey(obj metav1.Object) string {
	if obj == nil {
		return ""
	}
	labels := obj.GetLabels()
	mgr := strings.ToLower(heal.FluxManagerOf(obj))
	if strings.Contains(mgr, "helm-controller") || labels[ssaWarLabelHelm] != "" {
		return ssaWarAnnoHelm
	}
	if strings.Contains(mgr, "kustomize-controller") || labels[ssaWarLabelKustomize] != "" {
		return ssaWarAnnoKustomize
	}
	return ""
}
