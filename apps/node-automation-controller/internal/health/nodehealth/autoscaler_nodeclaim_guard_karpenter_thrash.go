// autoscaler_nodeclaim_guard_karpenter_thrash.go — pod-level Karpenter do-not-disrupt anti-thrash stamping and TTL cleanup.
// Split from autoscaler_nodeclaim_guard_karpenter.go.
package nodehealth

import (
	"context"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
			proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, healKey, nodeClaimAntiThrashCooldown, now)
			if unverifiable {
				metrics.IncError(c.Name)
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
				metrics.IncError(c.Name)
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
						metrics.IncError(c.Name)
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
				c.InvalidatePods(ctx)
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
	pods []corev1.Pod,
	rsOwners map[string]metav1.OwnerReference,
	thrashingKeys map[string]bool,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerNodeClaimGuard)

	dirtyPods := false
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
		proceed, unverifiable := c.HealAllowed(ctx, log, nil,
			probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "antithrash-clear-pod/"+p.Namespace+"/"+p.Name), 0, now)
		if unverifiable {
			metrics.IncError(c.Name)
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
				metrics.IncError(c.Name)
			}
			log.Error(perr, "clear Karpenter anti-thrash Pod patch failed", "pod", p.Namespace+"/"+p.Name)
			continue
		}
		if executed {
			kube.RecordAnnoPatch(ctx, p, patch)
			dirtyPods = true
			heal.RecordTargetHealthy(CheckNameAutoscalerNodeClaimGuard, targetKey)
			log.Info("ACTION: removed pod karpenter.sh/do-not-disrupt after 30m calm", "pod", p.Namespace+"/"+p.Name)
		}
	}
	if dirtyPods {
		c.InvalidatePods(ctx)
	}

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
		proceed, unverifiable := c.HealAllowed(ctx, log, nil,
			probefw.SelfHealKey(CheckNameAutoscalerNodeClaimGuard, "antithrash-clear-deploy/"+dep.Namespace+"/"+dep.Name), 0, now)
		if unverifiable {
			metrics.IncError(c.Name)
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
				metrics.IncError(c.Name)
			}
			log.Error(perr, "clear Karpenter anti-thrash Deployment patch failed", "deployment", dep.Namespace+"/"+dep.Name)
			continue
		}
		if executed {
			kube.RecordAnnoPatch(ctx, dep, patch)
			dirtyDeps = true
			heal.RecordTargetHealthy(CheckNameAutoscalerNodeClaimGuard, targetKey)
			log.Info("ACTION: cleared legacy Deployment anti-thrash annotation without rolling pods", "deployment", dep.Namespace+"/"+dep.Name)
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
