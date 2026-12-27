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
	cordoned map[string]bool, pods []*corev1.Pod, podsFetched bool) {

	if !w.cfg.cordonedUnhealthyRelief {
		return
	}
	patchCand, deleteCand := w.selectReliefCandidates(ctx, now, pdb, cordoned, pods, podsFetched)
	if patchCand == nil && deleteCand == nil {
		return
	}
	if heal.ObjectSelfHealMode(ctx, pdb) != "" {
		heal.ResolvePolicy(ctx, nil).CheckDryRunAt(ctx, w.cs, pdb, "relieve-cordoned-pdb", now)
		return
	}

	policy := pdb.Spec.UnhealthyPodEvictionPolicy
	if patchCand != nil && w.cfg.unhealthyEvictionPolicyPatch &&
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
			if w.patchUnhealthyEvictionPolicy(ctx, log, now, pdb, key) {
				return
			}
		default:
			return
		}
	}

	pod := deleteCand
	if pod == nil {
		return
	}
	key := pdb.Namespace + "/" + pdb.Name + "/" + pod.Name
	proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{
		Scope:    heal.ScopeClusterWideOnly,
		Pod:      pod,
		Action:   "delete-pdb-wedged-pod",
		Verdict:  w.maintenance,
		CS:       w.cs,
		Dyn:      w.dyn,
		Heals:    &w.heals,
		Key:      key,
		Cooldown: pdbReliefCooldown,
		Now:      now,
	})
	switch {
	case unverifiable:
		metrics.IncError(w.queue)
		return
	case !proceed:
		return
	}

	// Live-GET confirmation (H31): verify the pod, its cordoned node, and
	// the blocking PDB against live apiserver state before raw DeletePod.
	livePod, err := w.cs.CoreV1().Pods(pod.Namespace).Get(ctx, pod.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "pdb-relief", now)
		if w.census != nil {
			w.census.MarkPodDeleted(pod.UID)
		}
		return
	}
	if err != nil {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "pdb-relief", now)
		metrics.IncError(w.queue)
		log.Error(err, "PDB relief live pod confirm failed",
			"pdb", pdb.Namespace+"/"+pdb.Name,
			"pod", pod.Namespace+"/"+pod.Name)
		return
	}
	if livePod.UID != pod.UID || livePod.DeletionTimestamp != nil ||
		metav1.GetControllerOf(livePod) == nil || podHasDBQuorumLabel(livePod) ||
		livePod.Spec.NodeName == "" || !podInReliefErrorState(livePod) {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "pdb-relief", now)
		return
	}
	if unreadyFor, ok := kube.PodUnreadyFor(livePod, now); !ok || unreadyFor < pdbReliefDeleteMinAge {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "pdb-relief", now)
		return
	}
	liveNode, err := w.cs.CoreV1().Nodes().Get(ctx, livePod.Spec.NodeName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "pdb-relief", now)
		return
	}
	if err != nil {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "pdb-relief", now)
		metrics.IncError(w.queue)
		log.Error(err, "PDB relief live node confirm failed",
			"pdb", pdb.Namespace+"/"+pdb.Name,
			"node", livePod.Spec.NodeName)
		return
	}
	if !liveNode.Spec.Unschedulable {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "pdb-relief", now)
		log.Info("PDB relief: node no longer cordoned live — skipping pod delete",
			"pdb", pdb.Namespace+"/"+pdb.Name,
			"node", liveNode.Name)
		return
	}
	livePDB, err := w.cs.PolicyV1().PodDisruptionBudgets(pdb.Namespace).Get(ctx, pdb.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "pdb-relief", now)
		return
	}
	if err != nil {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "pdb-relief", now)
		metrics.IncError(w.queue)
		log.Error(err, "PDB relief live PDB confirm failed",
			"pdb", pdb.Namespace+"/"+pdb.Name)
		return
	}
	if livePDB.DeletionTimestamp != nil ||
		livePDB.Status.ExpectedPods <= 0 ||
		livePDB.Status.DisruptionsAllowed != 0 ||
		livePDB.Spec.Selector == nil {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "pdb-relief", now)
		log.Info("PDB relief: PDB no longer blocking live — skipping pod delete",
			"pdb", pdb.Namespace+"/"+pdb.Name,
			"disruptionsAllowed", livePDB.Status.DisruptionsAllowed,
			"expectedPods", livePDB.Status.ExpectedPods)
		return
	}
	liveSel, selErr := metav1.LabelSelectorAsSelector(livePDB.Spec.Selector)
	if selErr != nil || !liveSel.Matches(labels.Set(livePod.Labels)) {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "pdb-relief", now)
		log.Info("PDB relief: live PDB selector no longer matches pod — skipping pod delete",
			"pdb", pdb.Namespace+"/"+pdb.Name,
			"pod", livePod.Namespace+"/"+livePod.Name)
		return
	}

	deleted, err := heal.DeletePod(ctx, w.cs, &w.heals, key, livePod, now)
	if err != nil {
		metrics.IncError(w.queue)
		log.Error(err, "PDB relief pod delete failed",
			"pdb", pdb.Namespace+"/"+pdb.Name,
			"pod", livePod.Namespace+"/"+livePod.Name)
		return
	}
	if !deleted {
		heal.ResolvePolicy(ctx, nil).RefundGrantForAction(ctx, "pdb-relief", now)
		return
	}
	if w.census != nil {
		w.census.MarkPodDeleted(livePod.UID)
	}
	log.Info("ACTION: deleted wedged pod to unblock cordoned drain",
		"pdb", pdb.Namespace+"/"+pdb.Name,
		"pod", livePod.Namespace+"/"+livePod.Name)
}

// selectReliefCandidates scans matching pods in a single pass and returns:
//   - patchCand: oldest non-terminating, non-quorum failing pod >=5m unready
//     (eligible to justify patching unhealthyPodEvictionPolicy=AlwaysAllow).
//   - deleteCand: oldest non-terminating, controller-owned, non-quorum failing
//     pod >=30m unready that is not currently cooled down.
func (w *pdbDeadlockWatchdog) selectReliefCandidates(ctx context.Context,
	now time.Time, pdb *policyv1.PodDisruptionBudget,
	cordoned map[string]bool, pods []*corev1.Pod, podsFetched bool) (patchCand, deleteCand *corev1.Pod) {

	if !podsFetched {
		if pdb.Spec.Selector == nil {
			return nil, nil
		}
		sel, err := metav1.LabelSelectorAsSelector(pdb.Spec.Selector)
		if err != nil {
			return nil, nil
		}
		if w.census != nil {
			allPods, err := w.census.Pods(ctx, w.cs)
			if err != nil {
				metrics.IncError(w.queue)
				logf.FromContext(ctx).Error(err, "PDB relief pod list failed",
					"pdb", pdb.Namespace+"/"+pdb.Name)
				return nil, nil
			}
			for i := range allPods {
				p := &allPods[i]
				if p.Namespace != pdb.Namespace ||
					p.Status.Phase == corev1.PodSucceeded ||
					p.Status.Phase == corev1.PodFailed ||
					!sel.Matches(labels.Set(p.Labels)) {
					continue
				}
				pods = append(pods, p)
			}
		} else {
			listed, listErr := kube.ListAll(ctx, metav1.ListOptions{
				FieldSelector: "status.phase!=Succeeded,status.phase!=Failed",
				Limit:         kube.DefaultListPageSize,
				LabelSelector: sel.String(),
			}, kube.Pods(w.cs, pdb.Namespace))
			if listErr != nil {
				metrics.IncError(w.queue)
				logf.FromContext(ctx).Error(listErr, "PDB relief pod list failed",
					"pdb", pdb.Namespace+"/"+pdb.Name)
				return nil, nil
			}
			pods = make([]*corev1.Pod, 0, len(listed))
			for i := range listed {
				pods = append(pods, &listed[i])
			}
		}
	}
	var oldestPatchAge, oldestDeleteAge time.Duration
	for _, pod := range pods {
		if pod.DeletionTimestamp != nil || pod.Spec.NodeName == "" || !cordoned[pod.Spec.NodeName] {
			continue
		}
		if pod.Status.Phase == corev1.PodSucceeded ||
			pod.Status.Phase == corev1.PodFailed {
			continue
		}
		if podHasDBQuorumLabel(pod) {
			continue
		}
		unreadyFor, ok := kube.PodUnreadyFor(pod, now)
		if !ok || unreadyFor < pdbReliefPodMinAge {
			continue
		}
		if !podInReliefErrorState(pod) {
			continue
		}
		if patchCand == nil || unreadyFor > oldestPatchAge {
			patchCand = pod
			oldestPatchAge = unreadyFor
		}
		if unreadyFor >= pdbReliefDeleteMinAge && metav1.GetControllerOf(pod) != nil {
			key := pdb.Namespace + "/" + pdb.Name + "/" + pod.Name
			if !w.heals.CooledDown(key, pdbReliefCooldown, now) &&
				(deleteCand == nil || unreadyFor > oldestDeleteAge) {
				deleteCand = pod
				oldestDeleteAge = unreadyFor
			}
		}
	}
	return patchCand, deleteCand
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
		CS:             w.cs,
		Obj:            pdb,
		Action:         "patch-pdb-unhealthy-eviction-policy",
		Now:            now,
		DisruptionKind: heal.DisruptionKindWorkload,
		FluxKind:       "pdb",
		FluxKey:        "pdb/" + key,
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
