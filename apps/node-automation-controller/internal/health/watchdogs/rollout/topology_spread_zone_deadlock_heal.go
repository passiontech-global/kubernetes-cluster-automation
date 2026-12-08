// topology_spread_zone_deadlock_heal.go — merge-patch builders and
// cluster-wide-only relax/restore actuation for
// topology-spread-zone-deadlock.
// Split from topology_spread_zone_deadlock.go.
package rollout

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func zoneConstraintsPatch(updated []corev1.TopologySpreadConstraint, annoVal any) ([]byte, bool) {
	doc := map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{
				kube.AnnoTopologyRelaxedBy: annoVal,
			},
		},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"topologySpreadConstraints": updated,
				},
			},
		},
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		return nil, false
	}
	return payload, true
}

func relaxZoneConstraintsPatch(tscs []corev1.TopologySpreadConstraint,
	deadZones []string) (payload []byte, rec topologyRelaxRecord, ok bool) {

	updated := make([]corev1.TopologySpreadConstraint, len(tscs))
	rec = topologyRelaxRecord{
		By:    topologyRelaxedMarkerValue,
		Zones: slices.Clone(deadZones),
	}
	for i := range tscs {
		updated[i] = tscs[i]
		if tscs[i].TopologyKey != topologyZoneKey ||
			tscs[i].WhenUnsatisfiable != corev1.DoNotSchedule {
			continue
		}
		rec.Relaxed = append(rec.Relaxed, topologyRelaxEntry{
			Index: i, MinDomains: tscs[i].MinDomains,
		})
		updated[i].WhenUnsatisfiable = corev1.ScheduleAnyway
		updated[i].MinDomains = nil
	}
	if len(rec.Relaxed) == 0 {
		return nil, rec, false
	}
	anno, err := json.Marshal(rec)
	if err != nil {
		return nil, rec, false
	}
	payload, ok = zoneConstraintsPatch(updated, string(anno))
	return payload, rec, ok
}

func hasMatchingDoNotScheduleConstraint(tscs []corev1.TopologySpreadConstraint,
	skipIdx int, topologyKey string) bool {

	for i := range tscs {
		if i == skipIdx {
			continue
		}
		if tscs[i].TopologyKey == topologyKey &&
			tscs[i].WhenUnsatisfiable == corev1.DoNotSchedule {
			return true
		}
	}
	return false
}

func restoreZoneConstraintsPatch(tscs []corev1.TopologySpreadConstraint,
	anno string, healthyZoneCount int) ([]byte, bool) {

	rec, valid := parseTopologyRelaxRecord(anno)
	if !valid {
		return nil, false
	}
	updated := make([]corev1.TopologySpreadConstraint, len(tscs))
	copy(updated, tscs)
	removed := make([]bool, len(updated))
	deferred := make([]topologyRelaxEntry, 0, len(rec.Relaxed))
	restored := 0
	for _, e := range rec.Relaxed {
		if e.Index < 0 || e.Index >= len(updated) || removed[e.Index] {
			continue
		}
		c := &updated[e.Index]
		if c.TopologyKey != topologyZoneKey || c.WhenUnsatisfiable != corev1.ScheduleAnyway {
			continue
		}
		// If GitOps SSA already re-added a matching (topologyKey, DoNotSchedule)
		// constraint in tscs alongside the relaxed ScheduleAnyway entry, drop the
		// redundant relaxed entry instead of mutating it into a duplicate.
		if hasMatchingDoNotScheduleConstraint(tscs, e.Index, c.TopologyKey) {
			removed[e.Index] = true
			restored++
			continue
		}
		if e.MinDomains != nil && *e.MinDomains > int32(healthyZoneCount) {
			deferred = append(deferred, e)
			continue
		}
		c.WhenUnsatisfiable = corev1.DoNotSchedule
		c.MinDomains = e.MinDomains
		restored++
	}
	if restored == 0 {
		if len(deferred) == 0 {
			return dropTopologyRelaxAnno()
		}
		return nil, false
	}
	removedBefore := make([]int, len(updated))
	removedCount := 0
	compacted := make([]corev1.TopologySpreadConstraint, 0, len(updated))
	for i := range updated {
		removedBefore[i] = removedCount
		if removed[i] {
			removedCount++
			continue
		}
		compacted = append(compacted, updated[i])
	}
	for i := range deferred {
		deferred[i].Index -= removedBefore[deferred[i].Index]
	}
	var annoVal any
	if len(deferred) > 0 {
		rec.Relaxed = deferred
		kept, err := json.Marshal(rec)
		if err != nil {
			return nil, false
		}
		annoVal = string(kept)
	}
	return zoneConstraintsPatch(compacted, annoVal)
}

func dropTopologyRelaxAnno() ([]byte, bool) {
	payload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{kube.AnnoTopologyRelaxedBy: nil},
		},
	})
	if err != nil {
		return nil, false
	}
	return payload, true
}

func (c *topologySpreadZoneDeadlockCheck) restorePatchFor(tscs []corev1.TopologySpreadConstraint,
	anno string, healthyZoneCount int) ([]byte, bool) {

	rec, valid := parseTopologyRelaxRecord(anno)
	if valid && len(rec.Relaxed) > 0 && hasZoneScheduleAnywayConstraint(tscs) {
		return restoreZoneConstraintsPatch(tscs, anno, healthyZoneCount)
	}
	return dropTopologyRelaxAnno()
}

func (c *topologySpreadZoneDeadlockCheck) applyTopologyPatch(
	ctx context.Context,
	log interface {
		Info(string, ...any)
		Error(error, string, ...any)
	},
	rep *probefw.SweepReport,
	kind, ns, name string,
	obj metav1.Object,
	payload []byte,
	verb, actionLog string,
	now time.Time,
) {
	wKey := ns + "/" + kind + "/" + name
	proceed, unverifiable := c.deps.HealAllowed(ctx, logf.FromContext(ctx), heal.GateOpts{Scope: heal.ScopeClusterWideOnly, Heals: &c.healCooldowns, Key: wKey, Cooldown: topologyPatchCooldown, Now: now})
	if !proceed {
		if unverifiable {
			infraErr := fmt.Errorf("maintenance mutex unverifiable — %s %s deferred", verb, strings.ToLower(kind))
			rep.InfraErr(infraErr)
			log.Error(infraErr, "skip "+verb, "workload", wKey)
		}
		return
	}
	patched, _, err := c.deps.PatchWorkloadAndStamp(ctx, logf.FromContext(ctx), probefw.WorkloadPatchOpts{
		Kind:            kind,
		Namespace:       ns,
		Name:            name,
		Obj:             obj,
		Action:          verb + "-topology-zone",
		PatchType:       types.MergePatchType,
		Payload:         payload,
		Now:             now,
		FluxGateKey:     CheckNameTopologyZoneDeadlock + ":" + wKey,
		WorkloadKey:     wKey,
		BudgetGranted:   true,
		Heals:           &c.healCooldowns,
		HealKey:         wKey,
		RecordAnnoPatch: true,
	})
	if err != nil {
		if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
			log.Info("SKIP: topology zone "+verb+" patch rejected/gone", "workload", wKey, "error", err)
			return
		}
		rep.InfraErr(fmt.Errorf("topology zone %s %s %s: %w", verb, kind, wKey, err))
		log.Error(err, "topology zone "+verb+" patch failed", "workload", wKey)
		return
	}
	if patched {
		log.Info(actionLog, "workload", wKey)
	}
}

func (c *topologySpreadZoneDeadlockCheck) relaxDeployment(ctx context.Context, log interface {
	Info(string, ...any)
	Error(error, string, ...any)
}, rep *probefw.SweepReport, dep *appsv1.Deployment, deadZones []string, now time.Time) {
	payload, _, ok := relaxZoneConstraintsPatch(dep.Spec.Template.Spec.TopologySpreadConstraints, deadZones)
	if !ok {
		return
	}
	c.applyTopologyPatch(ctx, log, rep, "Deployment", dep.Namespace, dep.Name, dep, payload,
		"relax",
		"ACTION: relaxed zone TopologySpreadConstraints DoNotSchedule -> ScheduleAnyway during dead zone",
		now)
}

func (c *topologySpreadZoneDeadlockCheck) relaxStatefulSet(ctx context.Context, log interface {
	Info(string, ...any)
	Error(error, string, ...any)
}, rep *probefw.SweepReport, sts *appsv1.StatefulSet, deadZones []string, now time.Time) {
	payload, _, ok := relaxZoneConstraintsPatch(sts.Spec.Template.Spec.TopologySpreadConstraints, deadZones)
	if !ok {
		return
	}
	c.applyTopologyPatch(ctx, log, rep, "StatefulSet", sts.Namespace, sts.Name, sts, payload,
		"relax",
		"ACTION: relaxed zone TopologySpreadConstraints DoNotSchedule -> ScheduleAnyway during dead zone",
		now)
}

func (c *topologySpreadZoneDeadlockCheck) restoreRelaxedWorkloads(ctx context.Context, log interface {
	Info(string, ...any)
	Error(error, string, ...any)
}, rep *probefw.SweepReport, deploys []appsv1.Deployment, stss []appsv1.StatefulSet, healthyZoneCount int, now time.Time) {
	const restoreLog = "ACTION: restored zone TopologySpreadConstraints ScheduleAnyway -> DoNotSchedule after zone recovery"
	for i := range deploys {
		dep := &deploys[i]
		anno := kube.EffectiveAnno(ctx, dep, kube.AnnoTopologyRelaxedBy)
		if anno == "" || dep.Spec.Paused {
			continue
		}
		payload, ok := c.restorePatchFor(dep.Spec.Template.Spec.TopologySpreadConstraints, anno, healthyZoneCount)
		if !ok {
			continue
		}
		c.applyTopologyPatch(ctx, log, rep, "Deployment", dep.Namespace, dep.Name, dep, payload,
			"restore", restoreLog, now)
	}
	for i := range stss {
		sts := &stss[i]
		anno := kube.EffectiveAnno(ctx, sts, kube.AnnoTopologyRelaxedBy)
		if anno == "" {
			continue
		}
		payload, ok := c.restorePatchFor(sts.Spec.Template.Spec.TopologySpreadConstraints, anno, healthyZoneCount)
		if !ok {
			continue
		}
		c.applyTopologyPatch(ctx, log, rep, "StatefulSet", sts.Namespace, sts.Name, sts, payload,
			"restore", restoreLog, now)
	}
}
