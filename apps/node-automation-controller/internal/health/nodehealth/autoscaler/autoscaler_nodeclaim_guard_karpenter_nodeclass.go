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

func applyAntiThrashStamps(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	thrashing []*karpenterThrashTarget,
	_ map[string]*unstructured.Unstructured,
	depByKey map[string]*appsv1.Deployment,
	pods []corev1.Pod,
	rsOwners map[string]metav1.OwnerReference,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerNodeClaimGuard)
	until := now.Add(nodeClaimAntiThrashTTL).UTC().Format(time.RFC3339)

	for _, t := range thrashing {
		if t.kind != "Deployment" {
			continue
		}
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
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Heals: &d.Heals, Key: healKey, Cooldown: nodeClaimAntiThrashCooldown, Now: now})
		if unverifiable {
			d.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		targetKey := "Deployment/" + dep.Namespace + "/" + dep.Name
		allowed, _ := d.TryAcquireTarget(ctx, CheckNameAutoscalerNodeClaimGuard, targetKey, now)
		if !allowed {
			d.RefundGrant(ctx, now)
			continue
		}

		patch, err := kube.MergePatchAnnos(map[string]any{
			nodeClaimAnnoDoNotDisrupt:    "true",
			nodeClaimAnnoAntiThrashUntil: until,
		})
		if err != nil {
			d.RefundGrant(ctx, now)
			d.RefundTarget(ctx, CheckNameAutoscalerNodeClaimGuard, targetKey, now)
			d.IncError(ctx)
			continue
		}
		patchedPods := 0
		anyNon403Err := false
		for _, p := range livePods {
			executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     d.CS,
				Obj:    p,
				Action: "karpenter-antithrash-pod",
				Now:    now,
				Policy: d.Policy,
			}, func(pctx context.Context) error {
				_, err := d.CS.CoreV1().Pods(p.Namespace).Patch(
					pctx, p.Name, types.MergePatchType, patch, metav1.PatchOptions{},
				)
				return err
			})
			if perr != nil {
				if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
					d.IncError(ctx)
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
			d.Heals.Stamp(healKey, now)
			log.Info("ACTION: stamped karpenter.sh/do-not-disrupt on live Pods of thrashing Deployment",
				"deployment", dep.Namespace+"/"+dep.Name, "pods", patchedPods, "until", until)
		} else if !anyNon403Err {
			d.RefundGrant(ctx, now)
			d.RefundTarget(ctx, CheckNameAutoscalerNodeClaimGuard, targetKey, now)
		}
	}
}

func reconcileAntiThrashRemovals(
	ctx context.Context,
	d *probefw.Deps,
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
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Key: probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "antithrash-clear-pod/"+p.Namespace+"/"+p.Name), SkipBudget: true, Now: now})
		if unverifiable {
			d.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		targetKey := kube.PodControllerKey(p)
		if depName != "" {
			targetKey = "Deployment/" + p.Namespace + "/" + depName
		}
		allowed, _ := d.TryAcquireTarget(ctx, CheckNameAutoscalerNodeClaimGuard, targetKey, now)
		if !allowed {
			continue
		}
		patch, err := kube.MergePatchAnnos(map[string]any{
			nodeClaimAnnoDoNotDisrupt:    nil,
			nodeClaimAnnoAntiThrashUntil: nil,
		})
		if err != nil {
			d.RefundTarget(ctx, CheckNameAutoscalerNodeClaimGuard, targetKey, now)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:           d.CS,
			Obj:          p,
			Action:       "clear-karpenter-antithrash-pod",
			Now:          now,
			TargetModule: CheckNameAutoscalerNodeClaimGuard,
			TargetKey:    targetKey,
			Policy:       d.Policy,
		}, func(pctx context.Context) error {
			_, err := d.CS.CoreV1().Pods(p.Namespace).Patch(
				pctx, p.Name, types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				d.IncError(ctx)
			}
			log.Error(perr, "clear Karpenter anti-thrash Pod patch failed", "pod", p.Namespace+"/"+p.Name)
			continue
		}
		if executed {
			kube.RecordAnnoPatch(ctx, p, patch)
			d.RecordTargetHealthy(ctx, CheckNameAutoscalerNodeClaimGuard, targetKey)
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
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Key: probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "antithrash-clear-deploy/"+dep.Namespace+"/"+dep.Name), SkipBudget: true, Now: now})
		if unverifiable {
			d.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		targetKey := "Deployment/" + dep.Namespace + "/" + dep.Name
		allowed, _ := d.TryAcquireTarget(ctx, CheckNameAutoscalerNodeClaimGuard, targetKey, now)
		if !allowed {
			continue
		}

		// Clean only legacy Deployment metadata TTL annotation without touching spec.template.
		patch, err := kube.MergePatchAnnos(map[string]any{nodeClaimAnnoAntiThrashUntil: nil})
		if err != nil {
			d.RefundTarget(ctx, CheckNameAutoscalerNodeClaimGuard, targetKey, now)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:           d.CS,
			Obj:          dep,
			Action:       "clear-karpenter-antithrash-deployment",
			Now:          now,
			TargetModule: CheckNameAutoscalerNodeClaimGuard,
			TargetKey:    targetKey,
			Policy:       d.Policy,
		}, func(pctx context.Context) error {
			_, err := d.CS.AppsV1().Deployments(dep.Namespace).Patch(
				pctx, dep.Name, types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				d.IncError(ctx)
			}
			log.Error(perr, "clear Karpenter anti-thrash Deployment patch failed", "deployment", dep.Namespace+"/"+dep.Name)
			continue
		}
		if executed {
			kube.RecordAnnoPatch(ctx, dep, patch)
			d.RecordTargetHealthy(ctx, CheckNameAutoscalerNodeClaimGuard, targetKey)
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
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{Key: probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "antithrash-clear-nodepool/"+np.GetName()), SkipBudget: true, Now: now})
		if unverifiable {
			d.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		targetKey := "NodePool/" + np.GetName()
		allowed, _ := d.TryAcquireTarget(ctx, CheckNameAutoscalerNodeClaimGuard, targetKey, now)
		if !allowed {
			continue
		}

		patch, err := kube.MergePatchAnnos(map[string]any{
			nodeClaimAnnoDoNotDisrupt:    nil,
			nodeClaimAnnoAntiThrashUntil: nil,
		})
		if err != nil {
			d.RefundTarget(ctx, CheckNameAutoscalerNodeClaimGuard, targetKey, now)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:           d.CS,
			Obj:          np,
			Action:       "clear-karpenter-antithrash-nodepool",
			Now:          now,
			TargetModule: CheckNameAutoscalerNodeClaimGuard,
			TargetKey:    targetKey,
			Policy:       d.Policy,
		}, func(pctx context.Context) error {
			_, err := d.Dyn.Resource(nodePoolGVRFor(np)).Patch(
				pctx, np.GetName(), types.MergePatchType, patch, metav1.PatchOptions{},
			)
			return err
		})
		if perr != nil {
			if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
				d.IncError(ctx)
			}
			log.Error(perr, "clear Karpenter anti-thrash NodePool patch failed", "nodepool", np.GetName())
			continue
		}
		if executed {
			kube.RecordAnnoPatch(ctx, np, patch)
			d.RecordTargetHealthy(ctx, CheckNameAutoscalerNodeClaimGuard, targetKey)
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
	sc *probefw.SweepContext,
	claims []unstructured.Unstructured,
	ncOK bool,
	ncRep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) (bool, map[string]bool) {
	d := sc.Deps
	log := sc.Log
	rep := &sc.Report
	hasObjs := false
	failedKinds := map[string]bool{}

	for _, target := range nodeClaimNodeClassTargets {
		items, avail, blocked := d.ListOptionalCRD(ctx, log, target.gvr, probefw.OptionalCRDOpts{
			Kind:       target.kind,
			Rep:        ncRep,
			SummaryRep: rep,
			Ledger:     &c.emittedNodeClass,
			CarryPred:  func(_ string, lv []string) bool { return len(lv) > 0 && lv[0] == target.kind },
		})
		if blocked {
			failedKinds[target.kind] = true
			continue
		}
		if !avail {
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
			evalNodeClassReady(ctx, sc, target.gvr, target.kind, obj, ncRep, liveFirstSeen)
		}
	}

	pools, poolGVR, err := kube.ListFirstGVR(ctx, []schema.GroupVersionResource{
		nodeClaimGVRNodePool,
		nodeClaimGVRNodePoolV1Beta1,
	}, d.SafeAllUnstructured)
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
			evalNodePoolHealth(ctx, sc, poolGVR, np, ncRep, liveFirstSeen)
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
			evalNodeClaimDrifted(ctx, sc, nc, ncRep, liveFirstSeen)
		}
	}

	return hasObjs, failedKinds
}

func evalNodeClassReady(
	ctx context.Context,
	sc *probefw.SweepContext,
	gvr schema.GroupVersionResource,
	kind string,
	obj *unstructured.Unstructured,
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
	if !probefw.ConditionAgeOrPersisted(sc.Check.FirstSeen(), fsKey, since, sc.Now, nodeClaimNodeClassMinAge, liveFirstSeen, sc.Log) {
		return
	}
	tk := kind + "/" + name + "/" + nodeClaimReasonNodeClassNotReady
	ncRep.Flag(nodeClaimNodeClassDriftGauge, tk, []string{kind, name, nodeClaimReasonNodeClassNotReady})
	detail := fmt.Sprintf("%s/%s Ready=False >=%s (%s)", kind, name, nodeClaimNodeClassMinAge, cond.Message)
	sc.Report.Find(detail)
	emitNodeClassWarning(ctx, sc, gvr.GroupVersion().String(), kind, name, obj.GetUID(), detail)
}

var nodeClaimGVRNodePoolV1Beta1 = schema.GroupVersionResource{
	Group:    "karpenter.sh",
	Version:  "v1beta1",
	Resource: "nodepools",
}

func nodePoolGVRFor(np *unstructured.Unstructured) schema.GroupVersionResource {
	if np != nil && np.GetAPIVersion() == nodeClaimGVRNodePoolV1Beta1.GroupVersion().String() {
		return nodeClaimGVRNodePoolV1Beta1
	}
	return nodeClaimGVRNodePool
}

func evalNodePoolHealth(
	ctx context.Context,
	sc *probefw.SweepContext,
	poolGVR schema.GroupVersionResource,
	np *unstructured.Unstructured,
	ncRep *probefw.SweepReport,
	liveFirstSeen map[string]bool,
) {
	name := np.GetName()
	apiVer := cmp.Or(np.GetAPIVersion(), poolGVR.GroupVersion().String(), nodeClaimGVRNodePool.GroupVersion().String())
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
		if !probefw.ConditionAgeOrPersisted(sc.Check.FirstSeen(), fsKey, since, sc.Now, nodeClaimNodeClassMinAge, liveFirstSeen, sc.Log) {
			continue
		}
		tk := "NodePool/" + name + "/" + spec.reason
		ncRep.Flag(nodeClaimNodeClassDriftGauge, tk, []string{"NodePool", name, spec.reason})
		detail := fmt.Sprintf("NodePool/%s %s=False >=%s (%s)", name, spec.condType, nodeClaimNodeClassMinAge, cond.Message)
		sc.Report.Find(detail)
		emitNodeClassWarning(ctx, sc, apiVer, "NodePool", name, np.GetUID(), detail)
	}
}

func evalNodeClaimDrifted(
	ctx context.Context,
	sc *probefw.SweepContext,
	nc *unstructured.Unstructured,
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
		driftedLong = sc.Now.Sub(cond.LastTransitionTime) > nodeClaimDriftedMinAge
	} else {
		fsKey := "nc-drift/" + name
		liveFirstSeen[fsKey] = true
		if first, tracked := sc.Check.FirstSeen().Observe(fsKey, sc.Now); tracked && sc.Now.Sub(first) > nodeClaimDriftedMinAge {
			driftedLong = true
		}
	}
	if !driftedLong {
		return
	}
	tk := "NodeClaim/" + name + "/" + nodeClaimReasonNodeClaimDrifted
	ncRep.Flag(nodeClaimNodeClassDriftGauge, tk, []string{"NodeClaim", name, nodeClaimReasonNodeClaimDrifted})
	detail := fmt.Sprintf("NodeClaim/%s Drifted=True >%s", name, nodeClaimDriftedMinAge)
	sc.Report.Find(detail)
	emitNodeClassWarning(ctx, sc, k8smeta.GVRKarpenterNodeClaim.GroupVersion().String(), "NodeClaim", name, nc.GetUID(), detail)
}

func emitNodeClassWarning(
	ctx context.Context,
	sc *probefw.SweepContext,
	apiVersion, kind, name string,
	uid types.UID,
	note string,
) {
	if sc.Events == nil {
		return
	}
	cdKey := "nodeclass." + kind + "." + name
	sc.Events.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: metav1.NamespaceDefault,
		Regarding: corev1.ObjectReference{
			APIVersion: apiVersion,
			Kind:       kind,
			Name:       name,
			UID:        uid,
		},
		Reason:            nodeClaimNodeClassEventReason,
		Note:              note,
		ReportingInstance: cmp.Or(sc.Check.CheckName(), CheckNameAutoscalerNodeClaimGuard),
	})
}
