// cilium_dataplane_gray_failure_heal.go — graduated taint, cordon, stale
// precordon cleanup, and auto-recovery passes for Cilium dataplane gray failure.
package cilium

import (
	"context"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func (g *ciliumDataplaneGrayFailure) taintWorkerNode(
	ctx context.Context,
	sc *probefw.SweepContext,
	n *corev1.Node,
	inDeg float64,
	age time.Duration,
	now time.Time,
) bool {
	if sc.Deps.CS == nil {
		return false
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCiliumDatapathMapGuard)
	healKey := probefw.SelfHealKey(CheckNameCiliumDatapathMapGuard, "gray-failure-taint/"+n.Name)
	proceed, unverifiable := sc.Deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
		Scope:    heal.ScopeNode,
		NodeName: n.Name,
		Obj:      n,
		Action:   "taint-cilium-dataplane-gray-failure",
		Heals:    &g.heals,
		Key:      healKey,
		Cooldown: ciliumGrayFailureActionCooldown,
		Now:      now,
	})
	if unverifiable {
		sc.Deps.IncError(ctx)
		return false
	}
	if !proceed {
		return false
	}

	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            sc.Deps.CS,
		Obj:           n,
		Action:        "taint-cilium-dataplane-gray-failure",
		Now:           now,
		BudgetGranted: true,
		Policy:        sc.Deps.Policy,
	}, func(pctx context.Context) error {
		return kube.TaintNode(pctx, sc.Deps.CS, n.Name,
			ciliumGrayFailureTaintKey, ciliumGrayFailureTaintValue, corev1.TaintEffectPreferNoSchedule)
	})
	if err != nil {
		if !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			sc.Deps.IncError(ctx)
			sc.Log.Error(err, "cilium dataplane gray-failure taint failed", "node", n.Name)
		}
		return false
	}
	if !executed {
		return false
	}

	g.heals.Stamp(healKey, now)
	ciliumGrayFailureActionsTotal.WithLabelValues(n.Name, "taint").Inc()
	sc.Log.Info("TAINT: applied PreferNoSchedule taint for sustained Cilium dataplane gray failure",
		"node", n.Name, "inDegree", inDeg, "age", age.Round(time.Second))

	probefw.EmitWarningDeduped(ctx, sc.Deps.CS, sc.Log, &g.eventCooldown,
		"cilium.dataplane.taint."+n.Name, ciliumGrayFailureEventCooldown, now,
		k8sevents.WarningEvent{
			Namespace: metav1.NamespaceDefault,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       n.Name,
				UID:        n.UID,
			},
			Reason: ciliumGrayFailureEventTainted,
			Note: fmt.Sprintf("Applied %s=true:PreferNoSchedule taint on %s after %s of quorum-triangulated Cilium dataplane gray failure (inDegree=%.2f)",
				ciliumGrayFailureTaintKey, n.Name, age.Round(time.Second), inDeg),
			ReportingInstance: CheckNameCiliumDatapathMapGuard,
			Now:               now,
		})
	return true
}

func (g *ciliumDataplaneGrayFailure) cordonWorkerNode(
	ctx context.Context,
	sc *probefw.SweepContext,
	n *corev1.Node,
	inDeg float64,
	age time.Duration,
	now time.Time,
) bool {
	if sc.Deps.CS == nil || n.Spec.Unschedulable {
		return false
	}
	if ciliumNodeLocalRemediationActive(ctx, n, now) {
		sc.Log.Info("YIELD: node-host-agent local remediation in flight — cilium gray-failure cordon deferred",
			"node", n.Name)
		return false
	}

	ctx = heal.WithModuleIfUnset(ctx, CheckNameCiliumDatapathMapGuard)
	healKey := probefw.SelfHealKey(CheckNameCiliumDatapathMapGuard, "gray-failure-cordon/"+n.Name)
	proceed, unverifiable := sc.Deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
		Scope:    heal.ScopeNode,
		NodeName: n.Name,
		Obj:      n,
		Action:   "cordon-cilium-dataplane-gray-failure",
		Heals:    &g.heals,
		Key:      healKey,
		Cooldown: ciliumGrayFailureActionCooldown,
		Now:      now,
	})
	if unverifiable {
		sc.Deps.IncError(ctx)
		return false
	}
	if !proceed {
		return false
	}

	payload, merr := kube.MergePatchAnnos(map[string]any{
		kube.AnnoPreCordonedBy: ciliumGrayFailurePreCordonedValue,
	})
	if merr != nil {
		sc.Deps.RefundGrantForAction(ctx, "cordon-cilium-dataplane-gray-failure", now)
		sc.Deps.IncError(ctx)
		sc.Log.Error(merr, "cilium gray-failure cordon patch marshal failed", "node", n.Name)
		return false
	}
	payload = append([]byte(`{"spec":{"unschedulable":true},`), payload[1:]...)

	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            sc.Deps.CS,
		Obj:           n,
		Action:        "cordon-cilium-dataplane-gray-failure",
		Now:           now,
		BudgetGranted: true,
		Policy:        sc.Deps.Policy,
	}, func(pctx context.Context) error {
		_, perr := sc.Deps.CS.CoreV1().Nodes().Patch(pctx, n.Name, types.MergePatchType, payload, metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		if !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			sc.Deps.IncError(ctx)
			sc.Log.Error(err, "cilium dataplane gray-failure cordon failed", "node", n.Name)
		}
		return false
	}
	if !executed {
		return false
	}

	kube.RecordAnnoPatch(ctx, n, payload)
	g.heals.Stamp(healKey, now)
	ciliumGrayFailureActionsTotal.WithLabelValues(n.Name, "cordon").Inc()
	sc.Log.Info("CORDON: cordoned node after sustained Cilium dataplane gray failure",
		"node", n.Name, "inDegree", inDeg, "age", age.Round(time.Second))

	probefw.EmitWarningDeduped(ctx, sc.Deps.CS, sc.Log, &g.eventCooldown,
		"cilium.dataplane.cordon."+n.Name, ciliumGrayFailureEventCooldown, now,
		k8sevents.WarningEvent{
			Namespace: metav1.NamespaceDefault,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       n.Name,
				UID:        n.UID,
			},
			Reason: ciliumGrayFailureEventCordoned,
			Note: fmt.Sprintf("Cordoned node %s after %s of continuous quorum-triangulated Cilium dataplane gray failure (inDegree=%.2f)",
				n.Name, age.Round(time.Second), inDeg),
			ReportingInstance: CheckNameCiliumDatapathMapGuard,
			Now:               now,
		})
	return true
}

func (g *ciliumDataplaneGrayFailure) clearStalePrecordonStamps(
	ctx context.Context,
	sc *probefw.SweepContext,
	staleNodes []*corev1.Node,
	now time.Time,
) bool {
	if sc.Deps.CS == nil {
		return false
	}
	payload, merr := kube.MergePatchAnnos(map[string]any{
		kube.AnnoPreCordonedBy: nil,
	})
	if merr != nil {
		return false
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCiliumDatapathMapGuard)
	dirty := false
	for _, n := range staleNodes {
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     sc.Deps.CS,
			Obj:    n,
			Action: "cilium-gray-failure-clear-stale-stamp",
			Now:    now,
			Policy: sc.Deps.Policy,
		}, func(pctx context.Context) error {
			_, perr := sc.Deps.CS.CoreV1().Nodes().Patch(pctx, n.Name, types.MergePatchType, payload, metav1.PatchOptions{})
			return perr
		})
		if err == nil && executed {
			kube.RecordAnnoPatch(ctx, n, payload)
			dirty = true
		}
	}
	return dirty
}

func (g *ciliumDataplaneGrayFailure) recoverNodes(
	ctx context.Context,
	sc *probefw.SweepContext,
	nodes []corev1.Node,
	candidates []*corev1.Node,
	now time.Time,
) bool {
	if sc.Deps.CS == nil || len(candidates) == 0 {
		return false
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCiliumDatapathMapGuard)

	ds, dsErr := sc.Deps.DaemonSet(ctx, ciliumGrayFailureKuredNS, ciliumGrayFailureKuredName)
	if dsErr != nil {
		sc.Log.Info("WARN: kured DaemonSet lookup failed — deferring cilium gray-failure auto-recovery",
			"error", dsErr)
		sc.Deps.IncError(ctx)
		return false
	}
	var dsLockRaw string
	if ds != nil {
		dsLockRaw = ds.Annotations[nodecond.KuredLockAnno]
	}

	eligible := make([]string, 0, len(candidates))
	byName := make(map[string]*corev1.Node, len(candidates))
	for _, target := range candidates {
		if target == nil || target.DeletionTimestamp != nil ||
			!kube.NodeReady(target) ||
			kube.HasRemediationOrFenceTaint(target) ||
			ciliumNodeLocalRemediationActive(ctx, target, now) ||
			nodecond.EvaluateCoord(kube.EffectiveAnnos(ctx, target), ciliumNodeTaintKeys(target), now).Active ||
			ciliumKuredLockBlocksNode(dsLockRaw, target.Name) {
			sc.Log.V(1).Info("DEFER: skip cilium gray-failure auto-recovery while node not ready or remediation/coord lock active",
				"node", target.Name)
			continue
		}
		eligible = append(eligible, target.Name)
		byName[target.Name] = target
	}
	if len(eligible) == 0 {
		return false
	}
	slices.Sort(eligible)

	workerFleet, readySchedulable := heal.FleetCapacityFromNodes(nodes)
	if workerFleet == 0 {
		workerFleet = len(eligible)
		readySchedulable = len(eligible)
	}
	paceRes := g.pacer(sc.Deps).Plan(ctx, sc.Log, heal.RecoveryPaceInput{
		Eligible:         eligible,
		WorkerFleet:      workerFleet,
		ReadySchedulable: readySchedulable,
	})

	nodesDirty := false
	for _, name := range paceRes.Allowed {
		target := byName[name]
		if target == nil {
			continue
		}
		proceed, unverifiable := sc.Deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
			Key:                probefw.SelfHealKey(CheckNameCiliumDatapathMapGuard, "gray-failure-recover/"+name),
			Now:                now,
			Scope:              heal.ScopeNode,
			NodeName:           name,
			Obj:                target,
			Action:             "recover-cilium-dataplane-gray-failure",
			SkipBudget:         true,
			SkipPartitionGuard: true,
		})
		if unverifiable {
			sc.Deps.IncError(ctx)
			return nodesDirty
		}
		if !proceed {
			continue
		}

		allCleared := true
		mutated := false

		if kube.HasTaint(target.Spec.Taints, ciliumGrayFailureTaintKey) {
			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     sc.Deps.CS,
				Obj:    target,
				Action: "untaint-cilium-dataplane-gray-failure",
				Now:    now,
				Policy: sc.Deps.Policy,
			}, func(pctx context.Context) error {
				return kube.UntaintNode(pctx, sc.Deps.CS, name, ciliumGrayFailureTaintKey)
			})
			if err != nil {
				allCleared = false
				if !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
					sc.Deps.IncError(ctx)
					sc.Log.Error(err, "cilium gray-failure untaint failed", "node", name)
				}
			} else if !executed {
				allCleared = false
			} else {
				mutated = true
			}
		}

		if target.Spec.Unschedulable && kube.EffectiveAnno(ctx, target, kube.AnnoPreCordonedBy) == ciliumGrayFailurePreCordonedValue {
			payload, merr := kube.MergePatchAnnos(map[string]any{
				kube.AnnoPreCordonedBy: nil,
			})
			if merr != nil {
				allCleared = false
				sc.Deps.IncError(ctx)
				sc.Log.Error(merr, "cilium gray-failure uncordon patch marshal failed", "node", name)
			} else {
				payload = append([]byte(`{"spec":{"unschedulable":false},`), payload[1:]...)
				executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
					CS:     sc.Deps.CS,
					Obj:    target,
					Action: "uncordon-cilium-dataplane-gray-failure",
					Now:    now,
					Policy: sc.Deps.Policy,
				}, func(pctx context.Context) error {
					_, err := sc.Deps.CS.CoreV1().Nodes().Patch(pctx, name, types.MergePatchType, payload, metav1.PatchOptions{})
					return err
				})
				if perr != nil {
					allCleared = false
					if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
						sc.Deps.IncError(ctx)
						sc.Log.Error(perr, "cilium gray-failure uncordon patch failed", "node", name)
					}
				} else if !executed {
					allCleared = false
				} else {
					kube.RecordAnnoPatch(ctx, target, payload)
					mutated = true
				}
			}
		}

		if mutated {
			nodesDirty = true
		}
		if allCleared && mutated {
			g.recoverySince.Forget(name)
			g.heals.Forget(probefw.SelfHealKey(CheckNameCiliumDatapathMapGuard, "gray-failure-taint/"+name))
			g.heals.Forget(probefw.SelfHealKey(CheckNameCiliumDatapathMapGuard, "gray-failure-cordon/"+name))
			ciliumGrayFailureActionsTotal.WithLabelValues(name, "recover").Inc()
			sc.Log.Info("RECOVER: Cilium dataplane gray failure clean >=10m — untainted/uncordoned node", "node", name)

			if evErr := k8sevents.EmitNormalEvent(ctx, sc.Deps.CS, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("cilium-gray-recover", name, now),
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Node",
					Name:       name,
					UID:        target.UID,
				},
				Reason:            ciliumGrayFailureEventRecovered,
				Note:              fmt.Sprintf("Auto-recovered node %s after >=10m clean Cilium peer reachability (untainted and uncordoned)", name),
				ReportingInstance: CheckNameCiliumDatapathMapGuard,
				Now:               now,
			}); evErr != nil {
				sc.Log.Info("WARN: cilium gray-failure recovery normal event failed (RBAC?)",
					"node", name, "error", evErr)
			}
		}
	}
	return nodesDirty
}
