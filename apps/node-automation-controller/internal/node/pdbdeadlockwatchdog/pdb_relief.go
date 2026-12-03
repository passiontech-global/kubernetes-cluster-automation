// pdb_relief.go — cordoned-node PDB block relief (P2-#10): patches
// unhealthyPodEvictionPolicy=AlwaysAllow when safe or falls back to
// deleting a long-wedged, non-quorum pod on the cordoned node.
// Split from pdb_deadlock_watchdog.go.
package pdbdeadlockwatchdog

import (
	"context"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

var pdbReliefErrReasons = map[string]bool{
	"CrashLoopBackOff":           true,
	"ImagePullBackOff":           true,
	"ErrImagePull":               true,
	"CreateContainerConfigError": true,
	"CreateContainerError":       true,
	"InvalidImageName":           true,
}

var pdbDBQuorumLabels = kube.DBQuorumLabels

func (w *pdbDeadlockWatchdog) relieveCordonedBlock(ctx context.Context,
	log logr.Logger, now time.Time, pdb *policyv1.PodDisruptionBudget,
	cordoned map[string]bool) {
	w.relieveCordonedBlockWithPods(ctx, log, now, pdb, cordoned, nil, false)
}

func (w *pdbDeadlockWatchdog) relieveCordonedBlockWithPods(ctx context.Context,
	log logr.Logger, now time.Time, pdb *policyv1.PodDisruptionBudget,
	cordoned map[string]bool, pods []corev1.Pod, podsFetched bool) {

	if !w.cfg.cordonedUnhealthyRelief {
		return
	}
	pod := w.failingPodOnCordonedNodeWithPods(ctx, now, pdb, cordoned, pods, podsFetched)
	if pod == nil {
		return
	}

	policy := pdb.Spec.UnhealthyPodEvictionPolicy
	if w.cfg.unhealthyEvictionPolicyPatch &&
		(policy == nil || *policy == policyv1.IfHealthyBudget) {

		key := pdb.Namespace + "/" + pdb.Name
		if w.heals.CooledDown(key, pdbReliefCooldown, now) {
			return
		}
		proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{Scope: heal.ScopeClusterWideOnly, SkipBudget: true, Verdict: w.maintenance, CS: w.cs, Dyn: w.dyn, Key: "pdb/" + key, Now: now})
		switch {
		case unverifiable:
			metrics.IncError(w.queue)
			return
		case proceed:
			if heal.FluxPatchGate("pdb", pdb, "pdb/"+key, now) {
				if w.patchUnhealthyEvictionPolicy(ctx, log, now, pdb, key) {
					return
				}
			}
		default:
			return
		}
	}

	if unreadyFor, ok := kube.PodUnreadyFor(pod, now); !ok ||
		unreadyFor < pdbReliefDeleteMinAge {
		return
	}
	if podHasDBQuorumLabel(pod) {
		log.Info("PDB relief: skipping pod delete — DB quorum member",
			"pdb", pdb.Namespace+"/"+pdb.Name,
			"pod", pod.Namespace+"/"+pod.Name)
		return
	}
	key := pdb.Namespace + "/" + pdb.Name + "/" + pod.Name
	proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{Scope: heal.ScopeClusterWideOnly, Verdict: w.maintenance, CS: w.cs, Dyn: w.dyn, Heals: &w.heals, Key: key, Cooldown: pdbReliefCooldown, Now: now})
	switch {
	case unverifiable:
		metrics.IncError(w.queue)
		return
	case !proceed:
		return
	}
	deleted, err := heal.DeletePod(ctx, w.cs, &w.heals, key, pod, now)
	if err != nil {
		metrics.IncError(w.queue)
		log.Error(err, "PDB relief pod delete failed",
			"pdb", pdb.Namespace+"/"+pdb.Name,
			"pod", pod.Namespace+"/"+pod.Name)
		return
	}
	if !deleted {
		heal.RefundGrant(now)
		return
	}
	w.census.MarkPodDeleted(pod.UID)
	log.Info("ACTION: deleted wedged pod to unblock cordoned drain",
		"pdb", pdb.Namespace+"/"+pdb.Name,
		"pod", pod.Namespace+"/"+pod.Name)
}

func (w *pdbDeadlockWatchdog) failingPodOnCordonedNodeWithPods(ctx context.Context,
	now time.Time, pdb *policyv1.PodDisruptionBudget,
	cordoned map[string]bool, pods []corev1.Pod, podsFetched bool) *corev1.Pod {

	if !podsFetched {
		if pdb.Spec.Selector == nil {
			return nil
		}
		sel, err := metav1.LabelSelectorAsSelector(pdb.Spec.Selector)
		if err != nil {
			return nil
		}
		if w.census != nil {
			allPods, err := w.census.Pods(ctx, w.cs)
			if err != nil {
				metrics.IncError(w.queue)
				logf.FromContext(ctx).Error(err, "PDB relief pod list failed",
					"pdb", pdb.Namespace+"/"+pdb.Name)
				return nil
			}
			for i := range allPods {
				p := &allPods[i]
				if p.Namespace != pdb.Namespace ||
					p.Status.Phase == corev1.PodSucceeded ||
					p.Status.Phase == corev1.PodFailed ||
					!sel.Matches(labels.Set(p.Labels)) {
					continue
				}
				pods = append(pods, *p)
			}
		} else {
			var listErr error
			pods, listErr = kube.ListAll(ctx, metav1.ListOptions{
				FieldSelector: "status.phase!=Succeeded,status.phase!=Failed",
				Limit:         kube.DefaultListPageSize,
				LabelSelector: sel.String(),
			}, kube.Pods(w.cs, pdb.Namespace))
			if listErr != nil {
				metrics.IncError(w.queue)
				logf.FromContext(ctx).Error(listErr, "PDB relief pod list failed",
					"pdb", pdb.Namespace+"/"+pdb.Name)
				return nil
			}
		}
	}
	for i := range pods {
		pod := &pods[i]
		if pod.Spec.NodeName == "" || !cordoned[pod.Spec.NodeName] {
			continue
		}
		if pod.Status.Phase == corev1.PodSucceeded ||
			pod.Status.Phase == corev1.PodFailed {
			continue
		}
		unreadyFor, ok := kube.PodUnreadyFor(pod, now)
		if !ok || unreadyFor < pdbReliefPodMinAge {
			continue
		}
		if !podInReliefErrorState(pod) {
			continue
		}
		return pod
	}
	return nil
}

func podInReliefErrorState(pod *corev1.Pod) bool {
	for _, cs := range pod.Status.InitContainerStatuses {
		if cs.State.Waiting != nil && pdbReliefErrReasons[cs.State.Waiting.Reason] {
			return true
		}
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.State.Waiting != nil && pdbReliefErrReasons[cs.State.Waiting.Reason] {
			return true
		}
	}
	for _, cs := range pod.Status.EphemeralContainerStatuses {
		if cs.State.Waiting != nil && pdbReliefErrReasons[cs.State.Waiting.Reason] {
			return true
		}
	}
	return false
}

func podHasDBQuorumLabel(pod *corev1.Pod) bool {
	return kube.HasDBQuorumLabel(pod.Labels)
}

func (w *pdbDeadlockWatchdog) patchUnhealthyEvictionPolicy(ctx context.Context,
	log logr.Logger, now time.Time, pdb *policyv1.PodDisruptionBudget,
	key string) bool {

	patch := []byte(`{"spec":{"unhealthyPodEvictionPolicy":"AlwaysAllow"}}`)
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     w.cs,
		Obj:    pdb,
		Action: "patch-pdb-unhealthy-eviction-policy",
		Now:    now,
	}, func(ctx context.Context) error {
		_, perr := w.cs.PolicyV1().PodDisruptionBudgets(pdb.Namespace).Patch(
			ctx, pdb.Name, types.MergePatchType, patch, metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.Info("WARN: PDB unhealthyPodEvictionPolicy patch forbidden (RBAC) — falling back to pod delete",
				"pdb", pdb.Namespace+"/"+pdb.Name)
			return false
		}
		metrics.IncError(w.queue)
		log.Error(err, "PDB unhealthyPodEvictionPolicy patch failed",
			"pdb", pdb.Namespace+"/"+pdb.Name)
		return true
	}
	if !executed {
		// Suppressed by dry-run / self-heal; do not fall through to pod delete.
		return true
	}
	w.heals.Stamp(key, now)
	metrics.PDBUnhealthyPolicyPatchedTotal.Inc()
	log.Info("ACTION: patched PDB unhealthyPodEvictionPolicy=AlwaysAllow",
		"pdb", pdb.Namespace+"/"+pdb.Name)
	return true
}
