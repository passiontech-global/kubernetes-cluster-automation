// autoscaler_nodeclaim_guard_karpenter.go — W10-7 Karpenter NodePool limit
// saturation and consolidation thrash detection + opt-in anti-thrash
// karpenter.sh/do-not-disrupt TTL annotation management.
// Split out of autoscaler_nodeclaim_guard.go.
package nodehealth

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
	log logr.Logger,
	now time.Time,
	claims []unstructured.Unstructured,
	rep *probefw.SweepReport,
) {
	var poolRep probefw.SweepReport
	var thrashRep probefw.SweepReport

	pools, err := c.safeAllUnstructured(ctx, nodeClaimGVRNodePool)
	if err != nil {
		if kube.IsCRDAbsent(err) || apierrors.IsForbidden(err) {
			poolRep.Close(&c.emittedPoolSat, nodeClaimPoolSaturatedGauge.DeleteLabelValues)
			thrashRep.Close(&c.emittedThrash, nodeClaimConsolidationThrashGauge.DeleteLabelValues)
			return
		}
		poolRep.CarryLedgerTo(&c.emittedPoolSat, "nodepool list error", rep, nil)
		thrashRep.CarryLedgerTo(&c.emittedThrash, "nodepool list error", rep, nil)
		poolRep.Close(&c.emittedPoolSat, nodeClaimPoolSaturatedGauge.DeleteLabelValues)
		thrashRep.Close(&c.emittedThrash, nodeClaimConsolidationThrashGauge.DeleteLabelValues)
		rep.InfraErr(fmt.Errorf("list karpenter nodepools: %w", err))
		return
	}

	pods, podErr := c.AllPods(ctx)
	if podErr != nil {
		poolRep.CarryLedgerTo(&c.emittedPoolSat, "pods list error", rep, nil)
		rep.InfraErr(fmt.Errorf("list pods: %w", podErr))
	} else {
		c.scanNodePoolLimits(ctx, log, now, pools, pods, &poolRep, rep)
	}
	poolRep.Close(&c.emittedPoolSat, nodeClaimPoolSaturatedGauge.DeleteLabelValues)

	c.scanConsolidationThrash(ctx, log, now, pools, claims, pods, podErr, &thrashRep, rep)
	thrashRep.Close(&c.emittedThrash, nodeClaimConsolidationThrashGauge.DeleteLabelValues)
}

func (c *nodeClaimGuardCheck) scanNodePoolLimits(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pools []unstructured.Unstructured,
	pods []corev1.Pod,
	poolRep *probefw.SweepReport,
	rep *probefw.SweepReport,
) {
	if !hasUnschedulablePendingPod(pods) {
		return
	}

	for i := range pools {
		np := &pools[i]
		if np.GetDeletionTimestamp() != nil {
			continue
		}
		limits, _, _ := unstructured.NestedMap(np.Object, "spec", "limits")
		resources, _, _ := unstructured.NestedMap(np.Object, "status", "resources")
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

			cdKey := "nodepool.sat." + np.GetName() + "." + resName
			probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, nodeClaimEventCooldown, now, kube.WarningEvent{
				Namespace: "kube-system",
				Regarding: corev1.ObjectReference{
					APIVersion: nodeClaimGVRNodePool.GroupVersion().String(),
					Kind:       "NodePool",
					Name:       np.GetName(),
					UID:        np.GetUID(),
				},
				Reason:            nodeClaimPoolSaturatedEventReason,
				Note:              fmt.Sprintf("Karpenter NodePool %s %s usage at %.1f%% of spec.limits while Pending pods are Unschedulable", np.GetName(), resName, ratio*100),
				ReportingInstance: cmp.Or(c.Name, CheckNameAutoscalerNodeClaimGuard),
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
	log logr.Logger,
	now time.Time,
	pools []unstructured.Unstructured,
	claims []unstructured.Unstructured,
	pods []corev1.Pod,
	podErr error,
	thrashRep *probefw.SweepReport,
	rep *probefw.SweepReport,
) {
	events, evErr := c.AllEvents(ctx)
	if evErr != nil {
		if !apierrors.IsForbidden(evErr) {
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
		d := now.Sub(kube.EventTime(ev))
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
		deps, depErr = c.AllDeployments(ctx)
		if depErr != nil {
			log.Info("WARN: deployments list failed during Karpenter consolidation check", "error", depErr)
		} else {
			for i := range deps {
				depByKey[deps[i].Namespace+"/"+deps[i].Name] = &deps[i]
			}
		}
	}

	if len(recent) == 0 {
		if c.antiThrashEnabled {
			c.reconcileAntiThrashRemovals(ctx, log, now, pools, deps, map[string]bool{})
		}
		return
	}

	podByKey := make(map[string]*corev1.Pod, len(pods))
	if podErr == nil {
		for i := range pods {
			podByKey[pods[i].Namespace+"/"+pods[i].Name] = &pods[i]
		}
	}
	rsOwners := map[string]metav1.OwnerReference{}
	if rss, rsErr := c.AllReplicaSets(ctx); rsErr == nil {
		for i := range rss {
			if ctrl := metav1.GetControllerOf(&rss[i]); ctrl != nil {
				rsOwners[rss[i].Namespace+"/"+rss[i].Name] = *ctrl
			}
		}
	}
	nodePoolByNode := map[string]string{}
	nodes, nErr := c.AllNodes(ctx)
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

		eventNS := t.ns
		if eventNS == "" {
			eventNS = "kube-system"
		}
		regarding := thrashRegardingRef(t, poolByName, depByKey)
		cdKey := "nodeclaim.thrash." + t.ns + "." + t.kind + "." + t.workload
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, nodeClaimEventCooldown, now, kube.WarningEvent{
			Namespace:         eventNS,
			Regarding:         regarding,
			Reason:            nodeClaimThrashEventReason,
			Note:              fmt.Sprintf("Karpenter consolidation thrashing on %s: %d Disrupted/Consolidated events in %s", t.displayName(), t.count, nodeClaimConsolidationWindow),
			ReportingInstance: cmp.Or(c.Name, CheckNameAutoscalerNodeClaimGuard),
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
	c.reconcileAntiThrashRemovals(ctx, log, now, pools, deps, thrashingKeys)
	c.applyAntiThrashStamps(ctx, log, now, thrashing, poolByName, depByKey)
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

func (c *nodeClaimGuardCheck) applyAntiThrashStamps(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	thrashing []*karpenterThrashTarget,
	poolByName map[string]*unstructured.Unstructured,
	depByKey map[string]*appsv1.Deployment,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerNodeClaimGuard)
	until := now.Add(nodeClaimAntiThrashTTL).UTC().Format(time.RFC3339)

	for _, t := range thrashing {
		switch t.kind {
		case "Deployment":
			dep := depByKey[t.ns+"/"+t.workload]
			if dep == nil || dep.DeletionTimestamp != nil || probefw.IsProtectedSystemNamespace(dep.Namespace) {
				continue
			}
			tmplAnnos := kube.EffectiveTemplateAnnos(ctx, dep, dep.Spec.Template.Annotations)
			if tmplAnnos[nodeClaimAnnoDoNotDisrupt] == "true" {
				continue
			}
			wKey := dep.Namespace + "/Deployment/" + dep.Name
			if !kube.TryReserveWorkloadKey(ctx, wKey) {
				continue
			}
			healKey := probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "antithrash-deploy/"+dep.Namespace+"/"+dep.Name)
			proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, healKey, nodeClaimAntiThrashCooldown, now)
			if unverifiable {
				kube.ReleaseWorkloadKey(ctx, wKey)
				metrics.IncError(c.Name)
				return
			}
			if !proceed {
				kube.ReleaseWorkloadKey(ctx, wKey)
				continue
			}
			targetKey := "Deployment/" + dep.Namespace + "/" + dep.Name
			allowed, _ := heal.TryAcquireTarget(CheckNameAutoscalerNodeClaimGuard, targetKey, now)
			if !allowed {
				kube.ReleaseWorkloadKey(ctx, wKey)
				heal.RefundGrant(now)
				continue
			}

			patch, err := kube.MergePatchAnnosWithFields(
				map[string]any{nodeClaimAnnoAntiThrashUntil: until},
				map[string]any{
					"spec": map[string]any{
						"template": map[string]any{
							"metadata": map[string]any{
								"annotations": map[string]any{
									nodeClaimAnnoDoNotDisrupt: "true",
								},
							},
						},
					},
				},
			)
			if err != nil {
				kube.ReleaseWorkloadKey(ctx, wKey)
				heal.RefundGrant(now)
				heal.RefundTarget(CheckNameAutoscalerNodeClaimGuard, targetKey, now)
				metrics.IncError(c.Name)
				continue
			}
			executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
				CS:            c.CS,
				Obj:           dep,
				Action:        "karpenter-antithrash-deployment",
				Now:           now,
				BudgetGranted: true,
				FluxKind:      "deployment",
				FluxKey:       "deployment/" + dep.Namespace + "/" + dep.Name,
				TargetModule:  CheckNameAutoscalerNodeClaimGuard,
				TargetKey:     targetKey,
			}, func(pctx context.Context) error {
				_, err := c.CS.AppsV1().Deployments(dep.Namespace).Patch(
					pctx, dep.Name, types.MergePatchType, patch, metav1.PatchOptions{},
				)
				return err
			})
			if perr != nil {
				kube.ReleaseWorkloadKey(ctx, wKey)
				if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
					metrics.IncError(c.Name)
				}
				log.Error(perr, "Karpenter anti-thrash Deployment patch failed", "deployment", dep.Namespace+"/"+dep.Name)
				continue
			}
			if executed {
				c.Heals.Stamp(healKey, now)
				kube.RecordAnnoPatch(ctx, dep, patch)
				kube.RecordTemplateAnnos(ctx, dep, map[string]string{nodeClaimAnnoDoNotDisrupt: "true"})
				c.InvalidateDeployments(ctx)
				log.Info("ACTION: stamped karpenter.sh/do-not-disrupt on thrashing Deployment",
					"deployment", dep.Namespace+"/"+dep.Name, "until", until)
			} else {
				kube.ReleaseWorkloadKey(ctx, wKey)
			}

		case "NodePool":
			np := poolByName[t.workload]
			if np == nil || np.GetDeletionTimestamp() != nil {
				continue
			}
			if kube.EffectiveAnno(ctx, np, nodeClaimAnnoDoNotDisrupt) == "true" {
				continue
			}
			healKey := probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "antithrash-nodepool/"+np.GetName())
			proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, healKey, nodeClaimAntiThrashCooldown, now)
			if unverifiable {
				metrics.IncError(c.Name)
				return
			}
			if !proceed {
				continue
			}
			targetKey := "NodePool/" + np.GetName()
			allowed, _ := heal.TryAcquireTarget(CheckNameAutoscalerNodeClaimGuard, targetKey, now)
			if !allowed {
				heal.RefundGrant(now)
				continue
			}

			patch, err := kube.MergePatchAnnos(map[string]any{
				nodeClaimAnnoDoNotDisrupt:    "true",
				nodeClaimAnnoAntiThrashUntil: until,
			})
			if err != nil {
				heal.RefundGrant(now)
				heal.RefundTarget(CheckNameAutoscalerNodeClaimGuard, targetKey, now)
				metrics.IncError(c.Name)
				continue
			}
			executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
				CS:            c.CS,
				Obj:           np,
				Action:        "karpenter-antithrash-nodepool",
				Now:           now,
				BudgetGranted: true,
				FluxKind:      "nodepool",
				FluxKey:       "nodepool/" + np.GetName(),
				TargetModule:  CheckNameAutoscalerNodeClaimGuard,
				TargetKey:     targetKey,
			}, func(pctx context.Context) error {
				_, err := c.Dyn.Resource(nodeClaimGVRNodePool).Patch(
					pctx, np.GetName(), types.MergePatchType, patch, metav1.PatchOptions{},
				)
				return err
			})
			if perr != nil {
				if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
					metrics.IncError(c.Name)
				}
				log.Error(perr, "Karpenter anti-thrash NodePool patch failed", "nodepool", np.GetName())
				continue
			}
			if executed {
				c.Heals.Stamp(healKey, now)
				kube.RecordAnnoPatch(ctx, np, patch)
				c.InvalidateUnstructuredGVR(ctx, nodeClaimGVRNodePool)
				log.Info("ACTION: stamped karpenter.sh/do-not-disrupt on thrashing NodePool",
					"nodepool", np.GetName(), "until", until)
			}
		}
	}
}

func (c *nodeClaimGuardCheck) reconcileAntiThrashRemovals(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pools []unstructured.Unstructured,
	deps []appsv1.Deployment,
	thrashingKeys map[string]bool,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerNodeClaimGuard)

	dirtyDeps := false
	for i := range deps {
		dep := &deps[i]
		if dep.DeletionTimestamp != nil {
			continue
		}
		untilStr := kube.EffectiveAnno(ctx, dep, nodeClaimAnnoAntiThrashUntil)
		if untilStr == "" {
			continue
		}
		key := dep.Namespace + "/Deployment/" + dep.Name
		if thrashingKeys[key] {
			continue
		}
		until, ok := kube.ParseAnnoTime(untilStr)
		if !ok || now.Before(until) {
			continue
		}
		if !kube.TryReserveWorkloadKey(ctx, key) {
			continue
		}
		proceed, unverifiable := c.HealAllowed(ctx, log, nil,
			probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "antithrash-clear-deploy/"+dep.Namespace+"/"+dep.Name), 0, now)
		if unverifiable {
			kube.ReleaseWorkloadKey(ctx, key)
			metrics.IncError(c.Name)
			return
		}
		if !proceed {
			kube.ReleaseWorkloadKey(ctx, key)
			continue
		}
		targetKey := "Deployment/" + dep.Namespace + "/" + dep.Name
		allowed, _ := heal.TryAcquireTarget(CheckNameAutoscalerNodeClaimGuard, targetKey, now)
		if !allowed {
			kube.ReleaseWorkloadKey(ctx, key)
			heal.RefundGrant(now)
			continue
		}

		patch, err := kube.MergePatchAnnosWithFields(
			map[string]any{nodeClaimAnnoAntiThrashUntil: nil},
			map[string]any{
				"spec": map[string]any{
					"template": map[string]any{
						"metadata": map[string]any{
							"annotations": map[string]any{
								nodeClaimAnnoDoNotDisrupt: nil,
							},
						},
					},
				},
			},
		)
		if err != nil {
			kube.ReleaseWorkloadKey(ctx, key)
			heal.RefundGrant(now)
			heal.RefundTarget(CheckNameAutoscalerNodeClaimGuard, targetKey, now)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           dep,
			Action:        "clear-karpenter-antithrash-deployment",
			Now:           now,
			BudgetGranted: true,
			TargetModule:  CheckNameAutoscalerNodeClaimGuard,
			TargetKey:     targetKey,
		}, func(pctx context.Context) error {
			_, err := c.CS.AppsV1().Deployments(dep.Namespace).Patch(
				pctx, dep.Name, types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			kube.ReleaseWorkloadKey(ctx, key)
			if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				metrics.IncError(c.Name)
			}
			log.Error(perr, "clear Karpenter anti-thrash Deployment patch failed", "deployment", dep.Namespace+"/"+dep.Name)
			continue
		}
		if executed {
			kube.RecordAnnoPatch(ctx, dep, patch)
			dirtyDeps = true
			heal.RecordTargetHealthy(CheckNameAutoscalerNodeClaimGuard, targetKey)
			log.Info("ACTION: removed karpenter.sh/do-not-disrupt after 30m calm", "deployment", dep.Namespace+"/"+dep.Name)
		} else {
			kube.ReleaseWorkloadKey(ctx, key)
		}
	}
	if dirtyDeps {
		c.InvalidateDeployments(ctx)
	}

	dirtyPools := false
	for i := range pools {
		np := &pools[i]
		if np.GetDeletionTimestamp() != nil {
			continue
		}
		untilStr := kube.EffectiveAnno(ctx, np, nodeClaimAnnoAntiThrashUntil)
		if untilStr == "" {
			continue
		}
		key := "/NodePool/" + np.GetName()
		if thrashingKeys[key] {
			continue
		}
		until, ok := kube.ParseAnnoTime(untilStr)
		if !ok || now.Before(until) {
			continue
		}
		proceed, unverifiable := c.HealAllowed(ctx, log, nil,
			probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "antithrash-clear-nodepool/"+np.GetName()), 0, now)
		if unverifiable {
			metrics.IncError(c.Name)
			return
		}
		if !proceed {
			continue
		}
		targetKey := "NodePool/" + np.GetName()
		allowed, _ := heal.TryAcquireTarget(CheckNameAutoscalerNodeClaimGuard, targetKey, now)
		if !allowed {
			heal.RefundGrant(now)
			continue
		}

		patch, err := kube.MergePatchAnnos(map[string]any{
			nodeClaimAnnoDoNotDisrupt:    nil,
			nodeClaimAnnoAntiThrashUntil: nil,
		})
		if err != nil {
			heal.RefundGrant(now)
			heal.RefundTarget(CheckNameAutoscalerNodeClaimGuard, targetKey, now)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           np,
			Action:        "clear-karpenter-antithrash-nodepool",
			Now:           now,
			BudgetGranted: true,
			TargetModule:  CheckNameAutoscalerNodeClaimGuard,
			TargetKey:     targetKey,
		}, func(pctx context.Context) error {
			_, err := c.Dyn.Resource(nodeClaimGVRNodePool).Patch(
				pctx, np.GetName(), types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				metrics.IncError(c.Name)
			}
			log.Error(perr, "clear Karpenter anti-thrash NodePool patch failed", "nodepool", np.GetName())
			continue
		}
		if executed {
			kube.RecordAnnoPatch(ctx, np, patch)
			dirtyPools = true
			heal.RecordTargetHealthy(CheckNameAutoscalerNodeClaimGuard, targetKey)
			log.Info("ACTION: removed karpenter.sh/do-not-disrupt after 30m calm", "nodepool", np.GetName())
		}
	}
	if dirtyPools {
		c.InvalidateUnstructuredGVR(ctx, nodeClaimGVRNodePool)
	}
}
