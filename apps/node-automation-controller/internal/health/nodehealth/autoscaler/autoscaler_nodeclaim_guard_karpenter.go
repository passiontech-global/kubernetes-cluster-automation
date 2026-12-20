// autoscaler_nodeclaim_guard_karpenter.go — W10-7 Karpenter NodePool limit
// saturation and consolidation thrash detection + opt-in anti-thrash
// karpenter.sh/do-not-disrupt TTL annotation management.
// Split out of autoscaler_nodeclaim_guard.go.
package autoscaler

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	nodeClaimPoolLimitRatio         = 0.95
	nodeClaimConsolidationWindow    = 30 * time.Minute
	nodeClaimConsolidationThrashMin = 5
	nodeClaimAntiThrashTTL          = 30 * time.Minute
	nodeClaimAntiThrashCooldown     = 30 * time.Minute

	nodeClaimPoolSaturatedEventReason = "KarpenterNodePoolLimitSaturated"
	nodeClaimThrashEventReason        = "KarpenterConsolidationThrash"

	nodeClaimAnnoDoNotDisrupt    = "karpenter.sh/do-not-disrupt"
	nodeClaimAnnoAntiThrashUntil = "passiontech.dev/karpenter-antithrash-until"
	nodeClaimLabelNodePool       = "karpenter.sh/nodepool"
)

var nodeClaimGVRNodePool = schema.GroupVersionResource{
	Group:    "karpenter.sh",
	Version:  "v1",
	Resource: "nodepools",
}

type karpenterThrashTarget struct {
	ns       string
	kind     string // "NodePool", "Deployment", "StatefulSet", "DaemonSet", etc.
	workload string
	count    int
}

func (t *karpenterThrashTarget) displayName() string {
	if t.ns == "" {
		return t.kind + "/" + t.workload
	}
	return t.kind + " " + t.ns + "/" + t.workload
}

func (c *nodeClaimGuardCheck) scanKarpenterNodePoolsAndThrash(
	ctx context.Context,
	sc *probefw.SweepContext,
	claims []unstructured.Unstructured,
) bool {
	d := sc.Deps
	rep := &sc.Report
	var poolRep probefw.SweepReport
	var thrashRep probefw.SweepReport
	var budgetRep probefw.SweepReport

	pools, poolGVR, err := kube.ListFirstGVR(ctx, []schema.GroupVersionResource{
		nodeClaimGVRNodePool,
		{Group: "karpenter.sh", Version: "v1beta1", Resource: "nodepools"},
	}, d.SafeAllUnstructured)
	if err != nil {
		if kube.IsCRDAbsent(err) {
			poolRep.Close(&c.emittedPoolSat, nodeClaimPoolSaturatedGauge.DeleteLabelValues)
			thrashRep.Close(&c.emittedThrash, nodeClaimConsolidationThrashGauge.DeleteLabelValues)
			budgetRep.Close(&c.emittedBudgetRisk, nodeClaimDisruptionBudgetRiskGauge.DeleteLabelValues)
			return false
		}
		if apierrors.IsForbidden(err) {
			poolRep.CarryLedgerTo(&c.emittedPoolSat, "nodepool list forbidden (403)", rep, nil)
			thrashRep.CarryLedgerTo(&c.emittedThrash, "nodepool list forbidden (403)", rep, nil)
			budgetRep.CarryLedgerTo(&c.emittedBudgetRisk, "nodepool list forbidden (403)", rep, nil)
			poolRep.Close(&c.emittedPoolSat, nodeClaimPoolSaturatedGauge.DeleteLabelValues)
			thrashRep.Close(&c.emittedThrash, nodeClaimConsolidationThrashGauge.DeleteLabelValues)
			budgetRep.Close(&c.emittedBudgetRisk, nodeClaimDisruptionBudgetRiskGauge.DeleteLabelValues)
			return false
		}
		poolRep.CarryLedgerTo(&c.emittedPoolSat, "nodepool list error", rep, nil)
		thrashRep.CarryLedgerTo(&c.emittedThrash, "nodepool list error", rep, nil)
		budgetRep.CarryLedgerTo(&c.emittedBudgetRisk, "nodepool list error", rep, nil)
		poolRep.Close(&c.emittedPoolSat, nodeClaimPoolSaturatedGauge.DeleteLabelValues)
		thrashRep.Close(&c.emittedThrash, nodeClaimConsolidationThrashGauge.DeleteLabelValues)
		budgetRep.Close(&c.emittedBudgetRisk, nodeClaimDisruptionBudgetRiskGauge.DeleteLabelValues)
		rep.InfraErr(fmt.Errorf("list karpenter nodepools: %w", err))
		return false
	}

	pods, podErr := d.AllPods(ctx)
	if podErr != nil {
		poolRep.CarryLedgerTo(&c.emittedPoolSat, "pods list error", rep, nil)
		if !apierrors.IsForbidden(podErr) {
			rep.InfraErr(fmt.Errorf("list pods: %w", podErr))
		}
	} else {
		c.scanNodePoolLimits(ctx, sc, poolGVR, pools, pods, &poolRep)
	}
	poolRep.Close(&c.emittedPoolSat, nodeClaimPoolSaturatedGauge.DeleteLabelValues)

	c.scanConsolidationThrash(ctx, sc, pools, claims, pods, podErr, &thrashRep)
	thrashRep.Close(&c.emittedThrash, nodeClaimConsolidationThrashGauge.DeleteLabelValues)

	c.scanKarpenterDisruptionBudgetsDue(ctx, sc, poolGVR, pools, &budgetRep)
	budgetRep.Close(&c.emittedBudgetRisk, nodeClaimDisruptionBudgetRiskGauge.DeleteLabelValues)
	return len(pools) > 0
}

func (c *nodeClaimGuardCheck) scanNodePoolLimits(
	ctx context.Context,
	sc *probefw.SweepContext,
	poolGVR schema.GroupVersionResource,
	pools []unstructured.Unstructured,
	pods []corev1.Pod,
	poolRep *probefw.SweepReport,
) {
	if !hasUnschedulablePendingPod(pods) {
		return
	}
	rep := &sc.Report

	for i := range pools {
		np := &pools[i]
		if np.GetDeletionTimestamp() != nil {
			continue
		}
		limits, _ := k8smeta.NestedMap(np.Object, "spec", "limits")
		resources, _ := k8smeta.NestedMap(np.Object, "status", "resources")
		if len(limits) == 0 || len(resources) == 0 {
			continue
		}
		for _, resName := range []string{"cpu", "memory"} {
			limitVal, okL := parseUnstructuredQuantity(limits[resName])
			usedVal, okU := parseUnstructuredQuantity(resources[resName])
			if !okL || !okU || limitVal <= 0 {
				continue
			}
			ratio := usedVal / limitVal
			if ratio < nodeClaimPoolLimitRatio {
				continue
			}
			key := np.GetName() + "/" + resName
			poolRep.Flag(nodeClaimPoolSaturatedGauge, key, []string{np.GetName(), resName})
			rep.Find(fmt.Sprintf("NodePool/%s %s limit %.0f%% saturated with Unschedulable Pending pods",
				np.GetName(), resName, ratio*100))

			if sc.Events == nil {
				continue
			}
			cdKey := "nodepool.sat." + np.GetName() + "." + resName
			sc.Events.Emit(ctx, cdKey, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: poolGVR.GroupVersion().String(),
					Kind:       "NodePool",
					Name:       np.GetName(),
					UID:        np.GetUID(),
				},
				Reason:            nodeClaimPoolSaturatedEventReason,
				Note:              fmt.Sprintf("Karpenter NodePool %s %s usage at %.1f%% of spec.limits while Pending pods are Unschedulable", np.GetName(), resName, ratio*100),
				ReportingInstance: cmp.Or(sc.Check.CheckName(), CheckNameAutoscalerNodeClaimGuard),
			})
		}
	}
}

func hasUnschedulablePendingPod(pods []corev1.Pod) bool {
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil ||
			pod.Status.Phase != corev1.PodPending ||
			pod.Spec.NodeName != "" ||
			len(pod.Spec.SchedulingGates) > 0 {
			continue
		}
		for _, cond := range pod.Status.Conditions {
			if cond.Type == corev1.PodScheduled &&
				cond.Status == corev1.ConditionFalse &&
				cond.Reason == corev1.PodReasonUnschedulable {
				return true
			}
		}
	}
	return false
}

func parseUnstructuredQuantity(raw any) (float64, bool) {
	if raw == nil {
		return 0, false
	}
	switch v := raw.(type) {
	case string:
		q, err := resource.ParseQuantity(strings.TrimSpace(v))
		if err != nil {
			return 0, false
		}
		return q.AsApproximateFloat64(), true
	case int64:
		return float64(v), true
	case int32:
		return float64(v), true
	case int:
		return float64(v), true
	case float64:
		return v, true
	default:
		q, err := resource.ParseQuantity(fmt.Sprint(v))
		if err != nil {
			return 0, false
		}
		return q.AsApproximateFloat64(), true
	}
}

func (c *nodeClaimGuardCheck) scanConsolidationThrash(
	ctx context.Context,
	sc *probefw.SweepContext,
	pools []unstructured.Unstructured,
	claims []unstructured.Unstructured,
	pods []corev1.Pod,
	podErr error,
	thrashRep *probefw.SweepReport,
) {
	d := sc.Deps
	log := sc.Log
	now := sc.Now
	rep := &sc.Report
	events, evErr := d.AllEvents(ctx)
	if evErr != nil {
		if apierrors.IsForbidden(evErr) {
			thrashRep.CarryLedgerTo(&c.emittedThrash, "events list forbidden (403)", rep, nil)
		} else {
			thrashRep.CarryLedgerTo(&c.emittedThrash, "events list error", rep, nil)
			rep.InfraErr(fmt.Errorf("list events: %w", evErr))
		}
		return
	}

	var recent []corev1.Event
	for i := range events {
		ev := &events[i]
		if ev.Reason != "Disrupted" && ev.Reason != "Consolidated" {
			continue
		}
		d := now.Sub(k8sevents.EventTime(ev))
		if d < 0 || d > nodeClaimConsolidationWindow {
			continue
		}
		recent = append(recent, *ev)
	}

	poolByName := make(map[string]*unstructured.Unstructured, len(pools))
	for i := range pools {
		poolByName[pools[i].GetName()] = &pools[i]
	}

	var deps []appsv1.Deployment
	depByKey := make(map[string]*appsv1.Deployment)
	if len(recent) > 0 || c.antiThrashEnabled {
		var depErr error
		deps, depErr = d.AllDeployments(ctx)
		if depErr != nil {
			log.Info("WARN: deployments list failed during Karpenter consolidation check", "error", depErr)
		} else {
			for i := range deps {
				depByKey[deps[i].Namespace+"/"+deps[i].Name] = &deps[i]
			}
		}
	}

	var rsOwners map[string]metav1.OwnerReference
	if len(recent) > 0 || (c.antiThrashEnabled && len(pods) > 0) {
		if rss, rsErr := d.AllReplicaSets(ctx); rsErr == nil {
			rsOwners = probefw.IndexReplicaSetOwners(rss)
		}
	}

	if len(recent) == 0 {
		if c.antiThrashEnabled {
			reconcileAntiThrashRemovals(ctx, d, log, now, pools, deps, pods, rsOwners, map[string]bool{})
		}
		return
	}

	podByKey := make(map[string]*corev1.Pod, len(pods))
	if podErr == nil {
		for i := range pods {
			podByKey[pods[i].Namespace+"/"+pods[i].Name] = &pods[i]
		}
	}
	nodePoolByNode := map[string]string{}
	nodes, nErr := d.AllNodes(ctx)
	if nErr != nil {
		log.Info("WARN: nodes list failed during Karpenter consolidation check", "error", nErr)
	} else {
		for i := range nodes {
			if np := nodes[i].Labels[nodeClaimLabelNodePool]; np != "" {
				nodePoolByNode[nodes[i].Name] = np
			}
		}
	}
	nodePoolByClaim := map[string]string{}
	for i := range claims {
		if np := claims[i].GetLabels()[nodeClaimLabelNodePool]; np != "" {
			nodePoolByClaim[claims[i].GetName()] = np
		}
	}

	counts := make(map[string]*karpenterThrashTarget)
	for i := range recent {
		ev := &recent[i]
		ns, kind, workload := resolveKarpenterThrashTarget(ev, podByKey, rsOwners, depByKey, nodePoolByNode, nodePoolByClaim)
		if workload == "" {
			continue
		}
		cnt := 1
		if ev.Count > 1 && !ev.FirstTimestamp.IsZero() {
			fd := now.Sub(ev.FirstTimestamp.Time)
			if fd >= 0 && fd <= nodeClaimConsolidationWindow {
				cnt = int(ev.Count)
			}
		}
		k := ns + "/" + kind + "/" + workload
		t, ok := counts[k]
		if !ok {
			t = &karpenterThrashTarget{ns: ns, kind: kind, workload: workload}
			counts[k] = t
		}
		t.count += cnt
	}

	var thrashing []*karpenterThrashTarget
	thrashingKeys := make(map[string]bool)
	for k, t := range counts {
		if t.count < nodeClaimConsolidationThrashMin {
			continue
		}
		thrashing = append(thrashing, t)
		thrashingKeys[k] = true
	}
	slices.SortFunc(thrashing, func(a, b *karpenterThrashTarget) int {
		if d := cmp.Compare(a.ns, b.ns); d != 0 {
			return d
		}
		if d := cmp.Compare(a.kind, b.kind); d != 0 {
			return d
		}
		return cmp.Compare(a.workload, b.workload)
	})

	for _, t := range thrashing {
		thrashRep.Flag(nodeClaimConsolidationThrashGauge, t.ns+"/"+t.workload, []string{t.ns, t.workload})
		rep.Find(fmt.Sprintf("%s consolidation thrash (%d events in %s)",
			t.displayName(), t.count, nodeClaimConsolidationWindow))

		if sc.Events == nil {
			continue
		}
		eventNS := t.ns
		if eventNS == "" {
			eventNS = metav1.NamespaceDefault
		}
		regarding := thrashRegardingRef(t, poolByName, depByKey)
		cdKey := "nodeclaim.thrash." + t.ns + "." + t.kind + "." + t.workload
		sc.Events.Emit(ctx, cdKey, k8sevents.WarningEvent{
			Namespace:         eventNS,
			Regarding:         regarding,
			Reason:            nodeClaimThrashEventReason,
			Note:              fmt.Sprintf("Karpenter consolidation thrashing on %s: %d Disrupted/Consolidated events in %s", t.displayName(), t.count, nodeClaimConsolidationWindow),
			ReportingInstance: cmp.Or(sc.Check.CheckName(), CheckNameAutoscalerNodeClaimGuard),
		})
	}

	if podErr != nil {
		thrashRep.CarryLedgerTo(&c.emittedThrash, "pods list error", rep, nil)
	}
	if nErr != nil {
		thrashRep.CarryLedgerTo(&c.emittedThrash, "nodes list error", rep, nil)
	}

	if !c.antiThrashEnabled {
		return
	}
	reconcileAntiThrashRemovals(ctx, d, log, now, pools, deps, pods, rsOwners, thrashingKeys)
	applyAntiThrashStamps(ctx, d, log, now, thrashing, poolByName, depByKey, pods, rsOwners)
}

func resolveKarpenterThrashTarget(
	ev *corev1.Event,
	podByKey map[string]*corev1.Pod,
	rsOwners map[string]metav1.OwnerReference,
	depByKey map[string]*appsv1.Deployment,
	nodePoolByNode map[string]string,
	nodePoolByClaim map[string]string,
) (ns, kind, workload string) {
	ref := ev.InvolvedObject
	switch ref.Kind {
	case "NodePool":
		return "", "NodePool", ref.Name
	case "Node":
		if np := nodePoolByNode[ref.Name]; np != "" {
			return "", "NodePool", np
		}
	case "NodeClaim":
		if np := nodePoolByClaim[ref.Name]; np != "" {
			return "", "NodePool", np
		}
	case "Pod":
		evNS := cmp.Or(ref.Namespace, ev.Namespace)
		if pod := podByKey[evNS+"/"+ref.Name]; pod != nil {
			if ctrl := metav1.GetControllerOf(pod); ctrl != nil && ctrl.Name != "" {
				if ctrl.Kind == "ReplicaSet" {
					if owner, ok := rsOwners[evNS+"/"+ctrl.Name]; ok && owner.Name != "" {
						return evNS, owner.Kind, owner.Name
					}
					if depName := kube.DeploymentFromReplicaSetName(ctrl.Name); depName != "" {
						return evNS, "Deployment", depName
					}
					return evNS, "ReplicaSet", ctrl.Name
				}
				return evNS, ctrl.Kind, ctrl.Name
			}
			for _, k := range []string{"app.kubernetes.io/name", "app"} {
				if v := pod.Labels[k]; v != "" {
					return evNS, "Pod", v
				}
			}
			return "", "", ""
		}
		// Evicted/consolidated pod may already be deleted from AllPods; match RS/pod hash shape.
		if rsName := kube.DeploymentFromReplicaSetName(ref.Name); rsName != "" {
			if owner, ok := rsOwners[evNS+"/"+rsName]; ok && owner.Kind == "Deployment" && owner.Name != "" {
				return evNS, "Deployment", owner.Name
			}
			if depName := kube.DeploymentFromReplicaSetName(rsName); depName != "" && depByKey[evNS+"/"+depName] != nil {
				podHash := strings.TrimPrefix(ref.Name, rsName+"-")
				rsHash := strings.TrimPrefix(rsName, depName+"-")
				if len(rsHash) >= 5 && len(podHash) >= 3 && !karpenterIsAllDigits(podHash) {
					return evNS, "Deployment", depName
				}
			}
		}
	}
	return "", "", ""
}

func karpenterIsAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func thrashRegardingRef(
	t *karpenterThrashTarget,
	poolByName map[string]*unstructured.Unstructured,
	depByKey map[string]*appsv1.Deployment,
) corev1.ObjectReference {
	switch t.kind {
	case "NodePool":
		if np := poolByName[t.workload]; np != nil {
			return corev1.ObjectReference{
				APIVersion: nodeClaimGVRNodePool.GroupVersion().String(),
				Kind:       "NodePool",
				Name:       np.GetName(),
				UID:        np.GetUID(),
			}
		}
		return corev1.ObjectReference{
			APIVersion: nodeClaimGVRNodePool.GroupVersion().String(),
			Kind:       "NodePool",
			Name:       t.workload,
		}
	case "Deployment":
		if dep := depByKey[t.ns+"/"+t.workload]; dep != nil {
			return corev1.ObjectReference{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Namespace:  dep.Namespace,
				Name:       dep.Name,
				UID:        dep.UID,
			}
		}
	}
	return corev1.ObjectReference{
		Kind:      t.kind,
		Namespace: t.ns,
		Name:      t.workload,
	}
}
