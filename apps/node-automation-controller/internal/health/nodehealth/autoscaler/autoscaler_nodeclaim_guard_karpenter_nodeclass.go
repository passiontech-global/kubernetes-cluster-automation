// autoscaler_nodeclaim_guard_karpenter_thrash.go — pod-level Karpenter do-not-disrupt anti-thrash stamping and TTL cleanup.
// Split from autoscaler_nodeclaim_guard_karpenter.go.
package autoscaler

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func karpenterPodOwnerDeployment(pod *corev1.Pod, rsOwners map[string]metav1.OwnerReference) string {
	ctrl := metav1.GetControllerOf(pod)
	if ctrl == nil || ctrl.Kind != "ReplicaSet" {
		return ""
	}
	if owner, ok := rsOwners[pod.Namespace+"/"+ctrl.Name]; ok && owner.Kind == "Deployment" {
		return owner.Name
	}
	return kube.DeploymentFromReplicaSetName(ctrl.Name)
}

func (c *nodeClaimGuardCheck) applyAntiThrashStamps(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	thrashing []*karpenterThrashTarget,
	poolByName map[string]*unstructured.Unstructured,
	depByKey map[string]*appsv1.Deployment,
	pods []corev1.Pod,
	rsOwners map[string]metav1.OwnerReference,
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
			var livePods []*corev1.Pod
			for i := range pods {
				p := &pods[i]
				if p.Namespace != dep.Namespace || p.DeletionTimestamp != nil {
					continue
				}
				if karpenterPodOwnerDeployment(p, rsOwners) != dep.Name {
					continue
				}
				if kube.EffectiveAnno(ctx, p, nodeClaimAnnoDoNotDisrupt) == "true" {
					continue
				}
				livePods = append(livePods, p)
			}
			if len(livePods) == 0 {
				continue
			}
			healKey := probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "antithrash-deploy/"+dep.Namespace+"/"+dep.Name)
			proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: nodeClaimAntiThrashCooldown, Now: now})
			if unverifiable {
				c.IncError(ctx)
				return
			}
			if !proceed {
				continue
			}
			targetKey := "Deployment/" + dep.Namespace + "/" + dep.Name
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
				c.IncError(ctx)
				continue
			}
			patchedPods := 0
			anyNon403Err := false
			for _, p := range livePods {
				executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
					CS:     c.CS,
					Obj:    p,
					Action: "karpenter-antithrash-pod",
					Now:    now,
				}, func(pctx context.Context) error {
					_, err := c.CS.CoreV1().Pods(p.Namespace).Patch(
						pctx, p.Name, types.MergePatchType, patch, metav1.PatchOptions{},
					)
					return err
				})
				if perr != nil {
					if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
						c.IncError(ctx)
						anyNon403Err = true
					}
					log.Error(perr, "Karpenter anti-thrash Pod patch failed", "pod", p.Namespace+"/"+p.Name)
					continue
				}
				if executed {
					kube.RecordAnnoPatch(ctx, p, patch)
					patchedPods++
				}
			}
			if patchedPods > 0 {
				c.Heals.Stamp(healKey, now)
				log.Info("ACTION: stamped karpenter.sh/do-not-disrupt on live Pods of thrashing Deployment",
					"deployment", dep.Namespace+"/"+dep.Name, "pods", patchedPods, "until", until)
			} else if !anyNon403Err {
				heal.RefundGrant(now)
				heal.RefundTarget(CheckNameAutoscalerNodeClaimGuard, targetKey, now)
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
			proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: nodeClaimAntiThrashCooldown, Now: now})
			if unverifiable {
				c.IncError(ctx)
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
				c.IncError(ctx)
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
					c.IncError(ctx)
				}
				log.Error(perr, "Karpenter anti-thrash NodePool patch failed", "nodepool", np.GetName())
				continue
			}
			if executed {
				c.Heals.Stamp(healKey, now)
				kube.RecordAnnoPatch(ctx, np, patch)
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
	pods []corev1.Pod,
	rsOwners map[string]metav1.OwnerReference,
	thrashingKeys map[string]bool,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerNodeClaimGuard)

	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		untilStr := kube.EffectiveAnno(ctx, p, nodeClaimAnnoAntiThrashUntil)
		if untilStr == "" {
			continue
		}
		depName := karpenterPodOwnerDeployment(p, rsOwners)
		if depName != "" && thrashingKeys[p.Namespace+"/Deployment/"+depName] {
			continue
		}
		until, ok := kube.ParseAnnoTime(untilStr)
		if !ok || now.Before(until) {
			continue
		}
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Key: probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "antithrash-clear-pod/"+p.Namespace+"/"+p.Name), Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		targetKey := kube.PodControllerKey(p)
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
			Obj:           p,
			Action:        "clear-karpenter-antithrash-pod",
			Now:           now,
			BudgetGranted: true,
			TargetModule:  CheckNameAutoscalerNodeClaimGuard,
			TargetKey:     targetKey,
		}, func(pctx context.Context) error {
			_, err := c.CS.CoreV1().Pods(p.Namespace).Patch(
				pctx, p.Name, types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				c.IncError(ctx)
			}
			log.Error(perr, "clear Karpenter anti-thrash Pod patch failed", "pod", p.Namespace+"/"+p.Name)
			continue
		}
		if executed {
			kube.RecordAnnoPatch(ctx, p, patch)
			heal.RecordTargetHealthy(CheckNameAutoscalerNodeClaimGuard, targetKey)
			log.Info("ACTION: removed pod karpenter.sh/do-not-disrupt after 30m calm", "pod", p.Namespace+"/"+p.Name)
		}
	}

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
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Key: probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "antithrash-clear-deploy/"+dep.Namespace+"/"+dep.Name), Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		targetKey := "Deployment/" + dep.Namespace + "/" + dep.Name
		allowed, _ := heal.TryAcquireTarget(CheckNameAutoscalerNodeClaimGuard, targetKey, now)
		if !allowed {
			heal.RefundGrant(now)
			continue
		}

		// Clean only legacy Deployment metadata TTL annotation without touching spec.template.
		patch, err := kube.MergePatchAnnos(map[string]any{nodeClaimAnnoAntiThrashUntil: nil})
		if err != nil {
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
			if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				c.IncError(ctx)
			}
			log.Error(perr, "clear Karpenter anti-thrash Deployment patch failed", "deployment", dep.Namespace+"/"+dep.Name)
			continue
		}
		if executed {
			kube.RecordAnnoPatch(ctx, dep, patch)
			heal.RecordTargetHealthy(CheckNameAutoscalerNodeClaimGuard, targetKey)
			log.Info("ACTION: cleared legacy Deployment anti-thrash annotation without rolling pods", "deployment", dep.Namespace+"/"+dep.Name)
		}
	}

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
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Key: probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "antithrash-clear-nodepool/"+np.GetName()), Now: now})
		if unverifiable {
			c.IncError(ctx)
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
				c.IncError(ctx)
			}
			log.Error(perr, "clear Karpenter anti-thrash NodePool patch failed", "nodepool", np.GetName())
			continue
		}
		if executed {
			kube.RecordAnnoPatch(ctx, np, patch)
			heal.RecordTargetHealthy(CheckNameAutoscalerNodeClaimGuard, targetKey)
			log.Info("ACTION: removed karpenter.sh/do-not-disrupt after 30m calm", "nodepool", np.GetName())
		}
	}
}

const (
	nodeClaimNodeClassMinAge      = 10 * time.Minute
	nodeClaimDriftedMinAge        = 24 * time.Hour
	nodeClaimNodeClassEventReason = "KarpenterNodeClassDegraded"

	nodeClaimReasonNodeClassNotReady  = "nodeclass_not_ready"
	nodeClaimReasonNodePoolValidation = "nodepool_validation_failed"
	nodeClaimReasonNodePoolNotReady   = "nodepool_not_ready"
	nodeClaimReasonNodeClaimDrifted   = "nodeclaim_drifted"
)

var (
	nodeClaimNodeClassTargets = []struct {
		kind string
		gvr  schema.GroupVersionResource
	}{
		{
			kind: "EC2NodeClass",
			gvr:  schema.GroupVersionResource{Group: "karpenter.k8s.aws", Version: "v1", Resource: "ec2nodeclasses"},
		},
		{
			kind: "AKSNodeClass",
			gvr:  schema.GroupVersionResource{Group: "karpenter.azure.com", Version: "v1beta1", Resource: "aksnodeclasses"},
		},
		{
			kind: "GCENodeClass",
			gvr:  schema.GroupVersionResource{Group: "karpenter.k8s.gcp", Version: "v1alpha1", Resource: "gcenodeclasses"},
		},
	}

	nodeClaimNodeClassDriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_karpenter_nodeclass_drift",
		Help: "1 while a Karpenter EC2/AKS/GCE NodeClass is Ready=False >=10m, a NodePool is ValidationSucceeded=False/Ready=False >=10m, or a NodeClaim is Drifted=True >24h.",
	}, []string{"kind", "name", "reason"})
)

func (c *nodeClaimGuardCheck) scanKarpenterNodeClassAndDrift(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	claims []unstructured.Unstructured,
	ncOK bool,
	rep *probefw.SweepReport,
	ncRep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) (bool, map[string]bool) {
	hasObjs := false
	failedKinds := map[string]bool{}

	for _, target := range nodeClaimNodeClassTargets {
		items, err := c.SafeAllUnstructured(ctx, target.gvr)
		if err != nil {
			if kube.IsCRDAbsent(err) {
				continue
			}
			failedKinds[target.kind] = true
			if apierrors.IsForbidden(err) {
				ncRep.CarryLedgerTo(&c.emittedNodeClass, target.kind+" list forbidden (403)", rep, func(_ string, lv []string) bool {
					return len(lv) > 0 && lv[0] == target.kind
				})
				continue
			}
			ncRep.CarryLedgerTo(&c.emittedNodeClass, target.kind+" list error", rep, func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == target.kind
			})
			rep.InfraErr(fmt.Errorf("list %s: %w", target.gvr.Resource, err))
			continue
		}
		if len(items) > 0 {
			hasObjs = true
		}
		for i := range items {
			obj := &items[i]
			if obj.GetDeletionTimestamp() != nil {
				continue
			}
			c.evalNodeClassReady(ctx, log, now, target.gvr, target.kind, obj, rep, ncRep, liveFirstSeen)
		}
	}

	pools, err := c.SafeAllUnstructured(ctx, nodeClaimGVRNodePool)
	switch {
	case err == nil:
		if len(pools) > 0 {
			hasObjs = true
		}
		for i := range pools {
			np := &pools[i]
			if np.GetDeletionTimestamp() != nil {
				continue
			}
			c.evalNodePoolHealth(ctx, log, now, np, rep, ncRep, liveFirstSeen)
		}
	case kube.IsCRDAbsent(err):
	case apierrors.IsForbidden(err):
		failedKinds["NodePool"] = true
		ncRep.CarryLedgerTo(&c.emittedNodeClass, "NodePool list forbidden (403)", rep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "NodePool"
		})
	default:
		failedKinds["NodePool"] = true
		ncRep.CarryLedgerTo(&c.emittedNodeClass, "NodePool list error", rep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "NodePool"
		})
		rep.InfraErr(fmt.Errorf("list karpenter nodepools: %w", err))
	}

	if !ncOK {
		failedKinds["NodeClaim"] = true
		ncRep.CarryLedgerTo(&c.emittedNodeClass, "NodeClaim list error", rep, func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "NodeClaim"
		})
	} else {
		for i := range claims {
			nc := &claims[i]
			if nc.GetDeletionTimestamp() != nil {
				continue
			}
			c.evalNodeClaimDrifted(ctx, log, now, nc, rep, ncRep, liveFirstSeen)
		}
	}

	return hasObjs, failedKinds
}

func (c *nodeClaimGuardCheck) evalNodeClassReady(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	gvr schema.GroupVersionResource,
	kind string,
	obj *unstructured.Unstructured,
	rep *probefw.SweepReport,
	ncRep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) {
	cond, hasReady := nodeClaimFindCond(obj, "Ready")
	if !hasReady || !strings.EqualFold(cond.Status, "False") {
		return
	}
	since := cond.LastTransitionTime
	if since.IsZero() {
		since = obj.GetCreationTimestamp().Time
	}
	name := obj.GetName()
	fsKey := "nodeclass/" + kind + "/" + name
	if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, nodeClaimNodeClassMinAge, liveFirstSeen, log) {
		return
	}
	tk := kind + "/" + name + "/" + nodeClaimReasonNodeClassNotReady
	ncRep.Flag(nodeClaimNodeClassDriftGauge, tk, []string{kind, name, nodeClaimReasonNodeClassNotReady})
	detail := fmt.Sprintf("%s/%s Ready=False >=%s (%s)", kind, name, nodeClaimNodeClassMinAge, cond.Message)
	rep.Find(detail)
	c.emitNodeClassWarning(ctx, log, now, gvr.GroupVersion().String(), kind, name, obj.GetUID(), detail)
}

func (c *nodeClaimGuardCheck) evalNodePoolHealth(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	np *unstructured.Unstructured,
	rep *probefw.SweepReport,
	ncRep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) {
	name := np.GetName()
	for _, spec := range []struct {
		condType string
		reason   string
	}{
		{"ValidationSucceeded", nodeClaimReasonNodePoolValidation},
		{"Ready", nodeClaimReasonNodePoolNotReady},
	} {
		cond, ok := nodeClaimFindCond(np, spec.condType)
		if !ok || !strings.EqualFold(cond.Status, "False") {
			continue
		}
		since := cond.LastTransitionTime
		if since.IsZero() {
			since = np.GetCreationTimestamp().Time
		}
		fsKey := "nodepool/" + name + "/" + spec.condType
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, nodeClaimNodeClassMinAge, liveFirstSeen, log) {
			continue
		}
		tk := "NodePool/" + name + "/" + spec.reason
		ncRep.Flag(nodeClaimNodeClassDriftGauge, tk, []string{"NodePool", name, spec.reason})
		detail := fmt.Sprintf("NodePool/%s %s=False >=%s (%s)", name, spec.condType, nodeClaimNodeClassMinAge, cond.Message)
		rep.Find(detail)
		c.emitNodeClassWarning(ctx, log, now, nodeClaimGVRNodePool.GroupVersion().String(), "NodePool", name, np.GetUID(), detail)
	}
}

func (c *nodeClaimGuardCheck) evalNodeClaimDrifted(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	nc *unstructured.Unstructured,
	rep *probefw.SweepReport,
	ncRep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) {
	cond, ok := nodeClaimFindCond(nc, "Drifted")
	if !ok || !strings.EqualFold(cond.Status, "True") {
		return
	}
	name := nc.GetName()
	driftedLong := false
	if !cond.LastTransitionTime.IsZero() {
		driftedLong = now.Sub(cond.LastTransitionTime) > nodeClaimDriftedMinAge
	} else {
		fsKey := "nc-drift/" + name
		liveFirstSeen[fsKey] = true
		if first, tracked := c.firstSeen.Observe(fsKey, now); tracked && now.Sub(first) > nodeClaimDriftedMinAge {
			driftedLong = true
		}
		_ = log
	}
	if !driftedLong {
		return
	}
	tk := "NodeClaim/" + name + "/" + nodeClaimReasonNodeClaimDrifted
	ncRep.Flag(nodeClaimNodeClassDriftGauge, tk, []string{"NodeClaim", name, nodeClaimReasonNodeClaimDrifted})
	detail := fmt.Sprintf("NodeClaim/%s Drifted=True >%s", name, nodeClaimDriftedMinAge)
	rep.Find(detail)
	c.emitNodeClassWarning(ctx, log, now, k8smeta.GVRKarpenterNodeClaim.GroupVersion().String(), "NodeClaim", name, nc.GetUID(), detail)
}

func (c *nodeClaimGuardCheck) emitNodeClassWarning(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	apiVersion, kind, name string,
	uid types.UID,
	note string,
) {
	cdKey := "nodeclass." + kind + "." + name
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, nodeClaimEventCooldown, now, k8sevents.WarningEvent{
		Namespace: "kube-system",
		Regarding: corev1.ObjectReference{
			APIVersion: apiVersion,
			Kind:       kind,
			Name:       name,
			UID:        uid,
		},
		Reason:            nodeClaimNodeClassEventReason,
		Note:              note,
		ReportingInstance: cmp.Or(c.Name, CheckNameAutoscalerNodeClaimGuard),
	})
}
