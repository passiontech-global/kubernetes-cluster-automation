// subpath_config_drift_heal.go — subPath mount object extraction, fresh-pod
// detection, restart-template nudge, and Warning Event emission for
// subpath-config-drift.
// Split from subpath_config_drift.go.
package resources

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func subPathWorkloadForbiddenReason(w subPathWorkload, forbiddenCMs, forbiddenSecs map[string]bool) string {
	if len(forbiddenCMs) == 0 && len(forbiddenSecs) == 0 {
		return ""
	}
	for _, s := range w.refs.subPathSecs {
		if forbiddenSecs[w.ns+"/"+s] {
			return "secret get forbidden (403)"
		}
	}
	for _, cm := range w.refs.subPathCMs {
		if forbiddenCMs[w.ns+"/"+cm] {
			return "configmap get forbidden (403)"
		}
	}
	return ""
}

func subPathFreshPods(w subPathWorkload, pods []*corev1.Pod,
	driftStart time.Time) (bool, int) {

	if len(w.template) == 0 {
		return false, 0
	}
	sel := labels.SelectorFromSet(w.template)
	total, fresh := 0, 0
	for _, p := range pods {
		if p.Namespace != w.ns || p.DeletionTimestamp != nil ||
			p.Status.Phase == corev1.PodSucceeded ||
			p.Status.Phase == corev1.PodFailed {
			continue
		}
		if !sel.Matches(labels.Set(p.Labels)) {
			continue
		}
		total++
		if !p.Status.StartTime.IsZero() &&
			p.Status.StartTime.Time.After(driftStart) {
			fresh++
		}
	}
	return total > 0 && fresh == total, total
}

func (p *subpathConfigDriftCheck) reloadWorkload(ctx context.Context,
	log logr.Logger, w subPathWorkload, pods []*corev1.Pod,
	driftStart, now time.Time, mayPatch bool) (bool, bool) {

	key := w.kind + "/" + w.ns + "/" + w.name
	if fresh, total := subPathFreshPods(w, pods, driftStart); fresh {
		log.Info("subpath drift self-resolved — all pods restarted post-drift",
			"workload", key, "pods", total)
		return true, false
	}
	if !mayPatch {
		return false, false
	}
	ck := probefw.SelfHealKey(CheckNameSubPathConfigDrift, key)
	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Obj: w.obj, AnnoKey: kube.AnnoLastSubPathReload, Heals: &p.reloadHeals, Key: ck, Cooldown: subPathReloadCooldown, Now: now})
	if unverifiable {
		p.IncError(ctx)
		return false, false
	}
	if !proceed {
		return false, false
	}
	wKey := w.ns + "/" + w.kind + "/" + w.name
	patched, attempted, err := p.PatchWorkloadAndStamp(ctx, log, probefw.WorkloadPatchOpts{
		Kind:          w.kind,
		Namespace:     w.ns,
		Name:          w.name,
		Obj:           w.obj,
		Action:        "restart-template",
		PatchType:     types.StrategicMergePatchType,
		Payload:       kube.RestartTemplatePatch(now),
		Now:           now,
		FluxGateKey:   CheckNameSubPathConfigDrift + ":" + key,
		WorkloadKey:   wKey,
		BudgetGranted: true,
		Heals:         &p.reloadHeals,
		HealKey:       ck,
		StampAnno:     kube.AnnoLastSubPathReload,
	})
	if err != nil {
		if !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			p.IncError(ctx)
		}
		log.Error(err, "subpath drift restart-template patch failed",
			"workload", key)
		return false, attempted
	}
	if !patched {
		return false, false
	}
	log.Info("ACTION: subpath config drift — restart template nudge",
		"workload", key)
	return true, true
}

func (p *subpathConfigDriftCheck) emitDriftEvent(ctx context.Context,
	log logr.Logger, findings []string, now time.Time) {

	if len(findings) == 0 {
		return
	}
	ck := probefw.SelfHealKey(CheckNameSubPathConfigDrift, "event")
	em := k8sevents.NewEventEmitter(p.CS, log, &p.eventHealed, subPathEventCooldown, subPathMaxEventsSweep, p.Name, now)
	em.OnError = func() { p.IncError(ctx) }
	em.Emit(ctx, ck, k8sevents.WarningEvent{
		Name:      "subpath-config-drift-" + now.Format("20060102-150405"),
		Namespace: metav1.NamespaceDefault,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Namespace",
			Name:       "kube-system",
		},
		Reason: "SubPathConfigDrift",
		Note: fmt.Sprintf("subpath config drift: %d workload(s) (%s)",
			len(findings), findings[0]),
	})
}
