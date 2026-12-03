// orphaned_run_helpers.go — pod, PVC/PV affinity, and CustomRun child
// inspection helpers for healOrphanedRuns (split from orphaned_run_heal.go).
package failedjobsjanitor

import (
	"context"
	"errors"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func deadNodeReason(n *corev1.Node) string {
	if n == nil {
		return "missing_node"
	}
	if kube.HasTaint(n.Spec.Taints, corev1.TaintNodeOutOfService) {
		return "out_of_service"
	}
	return ""
}

func podOnDeadNodeFor(p *corev1.Pod, n *corev1.Node, now time.Time) time.Duration {
	if kube.PodReadyCond(p) {
		return 0
	}
	if n != nil {
		for _, t := range n.Spec.Taints {
			if t.Key == corev1.TaintNodeOutOfService && t.TimeAdded != nil && !t.TimeAdded.IsZero() {
				return now.Sub(t.TimeAdded.Time)
			}
		}
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionFalse && !c.LastTransitionTime.IsZero() {
			return now.Sub(c.LastTransitionTime.Time)
		}
	}
	if !p.CreationTimestamp.IsZero() {
		return now.Sub(p.CreationTimestamp.Time)
	}
	return 0
}

func podUnschedulableFor(p *corev1.Pod, now time.Time) time.Duration {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse && !c.LastTransitionTime.IsZero() {
			return now.Sub(c.LastTransitionTime.Time)
		}
	}
	return 0
}

func pendingPodDeadNodePVCReason(
	p *corev1.Pod,
	nodesByName map[string]*corev1.Node,
	pvcsByKey map[string]*corev1.PersistentVolumeClaim,
	pvsByName map[string]*corev1.PersistentVolume,
) string {
	if len(pvcsByKey) == 0 || len(pvsByName) == 0 {
		return ""
	}
	for _, cn := range kube.PodClaimedPVCs(p) {
		pvc := pvcsByKey[p.Namespace+"/"+cn]
		if pvc == nil || pvc.Status.Phase != corev1.ClaimBound || pvc.Spec.VolumeName == "" {
			continue
		}
		pv := pvsByName[pvc.Spec.VolumeName]
		if pv == nil || pv.Spec.NodeAffinity == nil || pv.Spec.NodeAffinity.Required == nil {
			continue
		}
		pinnedCount := 0
		allDead := true
		firstDeadReason := ""
		for _, term := range pv.Spec.NodeAffinity.Required.NodeSelectorTerms {
			for _, expr := range term.MatchExpressions {
				if expr.Key != corev1.LabelHostname || expr.Operator != corev1.NodeSelectorOpIn {
					continue
				}
				for _, nodeName := range expr.Values {
					pinnedCount++
					if r := deadNodeReason(nodesByName[nodeName]); r == "" {
						allDead = false
					} else if firstDeadReason == "" {
						firstDeadReason = r
					}
				}
			}
		}
		if pinnedCount > 0 && allDead {
			return firstDeadReason
		}
	}
	return ""
}

func hasActiveCustomRunChild(ctx context.Context, dyn dynamic.Interface, ns string, r *unstructured.Unstructured) bool {
	refs, found := k8smeta.NestedSlice(r.Object, "status", "childReferences")
	if !found {
		return false
	}
	for _, raw := range refs {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		kind, _ := m["kind"].(string)
		if !strings.EqualFold(kind, "CustomRun") {
			continue
		}
		name, _ := m["name"].(string)
		if name == "" {
			return true
		}
		gvr := schema.GroupVersionResource{Group: "tekton.dev", Version: "v1beta1", Resource: "customruns"}
		if apiVer, _ := m["apiVersion"].(string); apiVer != "" {
			if gv, perr := schema.ParseGroupVersion(apiVer); perr == nil && gv.Group != "" && gv.Version != "" {
				gvr = schema.GroupVersionResource{Group: gv.Group, Version: gv.Version, Resource: "customruns"}
			}
		}
		cr, gerr := dyn.Resource(gvr).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
		if gerr != nil {
			var statusErr *apierrors.StatusError
			if apierrors.IsNotFound(gerr) && !meta.IsNoMatchError(gerr) &&
				errors.As(gerr, &statusErr) &&
				statusErr.ErrStatus.Details != nil &&
				statusErr.ErrStatus.Details.Name != "" {
				continue
			}
			// Fail closed on API/CRD read errors so active CustomRuns are not falsely cancelled.
			return true
		}
		if cr.GetDeletionTimestamp() == nil && !runTerminal(cr) {
			return true
		}
	}
	return false
}

func terminalPodFinishedAt(p *corev1.Pod) (time.Time, bool) {
	var latest time.Time
	record := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if latest.IsZero() || t.After(latest) {
			latest = t
		}
	}
	for _, csList := range [][]corev1.ContainerStatus{
		p.Status.ContainerStatuses,
		p.Status.InitContainerStatuses,
		p.Status.EphemeralContainerStatuses,
	} {
		for i := range csList {
			if csList[i].State.Terminated != nil {
				record(csList[i].State.Terminated.FinishedAt.Time)
			}
		}
	}
	if !latest.IsZero() {
		return latest, true
	}
	for _, c := range p.Status.Conditions {
		if (c.Type == corev1.PodReady || c.Type == corev1.ContainersReady) &&
			c.Status == corev1.ConditionFalse {
			record(c.LastTransitionTime.Time)
		}
	}
	if !latest.IsZero() {
		return latest, true
	}
	return time.Time{}, false
}
