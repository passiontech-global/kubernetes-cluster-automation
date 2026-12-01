// orphaned_run_heal.go — P1 tekton-orphaned-run-healer inside
// failed-jobs-janitor: detects active (!runTerminal, DeletionTimestamp == nil)
// Tekton PipelineRuns/TaskRuns (tekton.dev/v1) and Shipwright BuildRuns
// (shipwright.io/v1beta1) whose status.startTime is >= 20m old and have
// zero active backing pods (missing, terminal, or unschedulable/stranded
// on a confirmed missing_node / out_of_service node >= 20m), confirms on
// live Get, and cancels them via merge patch (spec.status="Cancelled" on
// Tekton, spec.state="Cancelled" on Shipwright) behind heal.AllowedV +
// cooldown + dry-run/self-heal checks.
package failedjobsjanitor

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	orphanedRunMinAge   = 20 * time.Minute
	orphanedRunCooldown = 2 * time.Hour
	orphanedRunHealCap  = 20
)

var orphanedRunsCancelledTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_orphaned_runs_cancelled_total",
	Help: "Active Tekton PipelineRuns/TaskRuns and Shipwright BuildRuns cancelled after losing all active backing pods >=20m.",
}, []string{"kind", "namespace"})

func init() {
	ctrlmetrics.Registry.MustRegister(orphanedRunsCancelledTotal)
}

type orphanRunCandidate struct {
	gvr  schema.GroupVersionResource
	kind string
	ns   string
	name string
	uid  types.UID
	obj  *unstructured.Unstructured
}

func (j *failedJobsJanitor) healOrphanedRuns(ctx context.Context) error {
	if j.dyn == nil || j.cs == nil {
		return nil
	}
	log := logf.FromContext(ctx)
	now := j.now.Now()
	j.orphanHeals.PruneExpired(now, orphanedRunCooldown)

	var candidates []orphanRunCandidate
	var listErrs []error
	for _, rk := range runTTLKinds {
		err := kube.ListEach(ctx,
			metav1.ListOptions{Limit: kube.DefaultListPageSize},
			kube.DynamicPage(j.dyn.Resource(rk.gvr)),
			func(page []unstructured.Unstructured) error {
				for i := range page {
					r := &page[i]
					if r.GetDeletionTimestamp() != nil || runTerminal(r) || runAlreadyCancelled(r, rk.kind) {
						continue
					}
					startAt, ok := kube.NestedTime(r.Object, "status", "startTime")
					if !ok || !kube.AgeAtLeast(startAt, now, orphanedRunMinAge) {
						continue
					}
					cp := r.DeepCopy()
					candidates = append(candidates, orphanRunCandidate{
						gvr:  rk.gvr,
						kind: rk.kind,
						ns:   cp.GetNamespace(),
						name: cp.GetName(),
						uid:  cp.GetUID(),
						obj:  cp,
					})
				}
				return nil
			})
		if err != nil {
			if kube.IsCRDAbsent(err) {
				continue
			}
			listErrs = append(listErrs, fmt.Errorf("list %ss for orphan check: %w", rk.kind, err))
		}
	}
	if len(candidates) == 0 {
		if len(listErrs) == 0 {
			j.orphanFirstSeen.Prune(func(string) bool { return false })
		}
		return errors.Join(listErrs...)
	}

	nodes, err := kube.ListNodes(ctx, j.cs)
	if err != nil {
		return errors.Join(append(listErrs, fmt.Errorf("list nodes for orphan run check: %w", err))...)
	}
	nodesByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodesByName[nodes[i].Name] = &nodes[i]
	}

	podsByNS := map[string][]corev1.Pod{}
	var pvcsByKey map[string]*corev1.PersistentVolumeClaim
	var pvsByName map[string]*corev1.PersistentVolume
	storageLoaded := false
	var storageErr error
	ensureStorage := func() error {
		if storageLoaded {
			return nil
		}
		if storageErr != nil {
			return storageErr
		}
		pvcs, perr := kube.ListAll(ctx, metav1.ListOptions{Limit: kube.DefaultListPageSize},
			kube.PersistentVolumeClaims(j.cs, metav1.NamespaceAll))
		if perr != nil {
			storageErr = fmt.Errorf("list pvcs for orphan run check: %w", perr)
			return storageErr
		}
		pvcsByKey = make(map[string]*corev1.PersistentVolumeClaim, len(pvcs))
		for i := range pvcs {
			pvcsByKey[pvcs[i].Namespace+"/"+pvcs[i].Name] = &pvcs[i]
		}
		pvs, verr := kube.ListAll(ctx, metav1.ListOptions{Limit: kube.DefaultListPageSize},
			kube.PersistentVolumes(j.cs))
		if verr != nil {
			storageErr = fmt.Errorf("list pvs for orphan run check: %w", verr)
			return storageErr
		}
		pvsByName = make(map[string]*corev1.PersistentVolume, len(pvs))
		for i := range pvs {
			pvsByName[pvs[i].Name] = &pvs[i]
		}
		storageLoaded = true
		return nil
	}

	healed := 0
	capReached := false
	seenOrphanKeys := make(map[string]struct{}, len(candidates))
	for _, c := range candidates {
		if healed >= orphanedRunHealCap {
			capReached = true
			log.Info("SKIP rest: orphaned run cancel cap reached", "cap", orphanedRunHealCap)
			break
		}
		ledgerKey := c.kind + "/" + c.ns + "/" + c.name
		seenOrphanKeys[ledgerKey] = struct{}{}
		if j.orphanHeals.CooledDown(ledgerKey, orphanedRunCooldown, now) {
			continue
		}

		if c.kind == "pipelinerun" && hasActiveCustomRunChild(ctx, j.dyn, c.ns, c.obj) {
			j.orphanFirstSeen.Forget(ledgerKey)
			continue
		}

		nsPods, ok := podsByNS[c.ns]
		if !ok {
			listed, perr := kube.ListAll(ctx, metav1.ListOptions{Limit: kube.DefaultListPageSize}, kube.Pods(j.cs, c.ns))
			if perr != nil {
				listErrs = append(listErrs, fmt.Errorf("list pods in %s: %w", c.ns, perr))
				continue
			}
			podsByNS[c.ns] = listed
			nsPods = listed
		}

		backing := matchingRunBackingPods(c.kind, c.name, nsPods)
		if hasPendingPVC(backing) {
			if serr := ensureStorage(); serr != nil {
				listErrs = append(listErrs, serr)
				continue
			}
		}
		orphaned, reason := runIsOrphaned(backing, nodesByName, pvcsByKey, pvsByName, now)
		if !orphaned {
			j.orphanFirstSeen.Forget(ledgerKey)
			continue
		}

		firstSeen, seen := j.orphanFirstSeen.Observe(ledgerKey, now)
		if !seen || !kube.AgeAtLeast(firstSeen, now, orphanedRunMinAge) {
			continue
		}

		// Live Get confirmation of the run object + backing pods before cancelling.
		liveRun, err := j.dyn.Resource(c.gvr).Namespace(c.ns).Get(ctx, c.name, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				listErrs = append(listErrs, fmt.Errorf("live get %s %s/%s: %w", c.kind, c.ns, c.name, err))
			}
			continue
		}
		if liveRun.GetUID() != c.uid || liveRun.GetDeletionTimestamp() != nil ||
			runTerminal(liveRun) || runAlreadyCancelled(liveRun, c.kind) {
			j.orphanFirstSeen.Forget(ledgerKey)
			continue
		}
		liveStart, ok := kube.NestedTime(liveRun.Object, "status", "startTime")
		if !ok || !kube.AgeAtLeast(liveStart, now, orphanedRunMinAge) {
			j.orphanFirstSeen.Forget(ledgerKey)
			continue
		}
		if c.kind == "pipelinerun" && hasActiveCustomRunChild(ctx, j.dyn, c.ns, liveRun) {
			j.orphanFirstSeen.Forget(ledgerKey)
			continue
		}

		livePods, err := kube.ListAll(ctx, metav1.ListOptions{Limit: kube.DefaultListPageSize}, kube.Pods(j.cs, c.ns))
		if err != nil {
			listErrs = append(listErrs, fmt.Errorf("live list pods in %s: %w", c.ns, err))
			continue
		}
		liveBacking := matchingRunBackingPods(c.kind, c.name, livePods)
		if hasPendingPVC(liveBacking) {
			if serr := ensureStorage(); serr != nil {
				listErrs = append(listErrs, serr)
				continue
			}
		}
		liveOrphaned, liveReason := runIsOrphaned(liveBacking, nodesByName, pvcsByKey, pvsByName, now)
		if !liveOrphaned {
			j.orphanFirstSeen.Forget(ledgerKey)
			continue
		}
		if liveReason != "" {
			reason = liveReason
		}

		proceed, unverifiable := heal.AllowedV(ctx, log, j.verdict, j.cs, j.dyn,
			&j.orphanHeals, ledgerKey, orphanedRunCooldown, now)
		if unverifiable {
			metrics.IncError(j.queue)
			continue
		}
		if !proceed {
			continue
		}

		patchBytes, err := buildCancelRunPatch(c.kind, liveRun.GetResourceVersion())
		if err != nil {
			heal.RefundGrant(now)
			listErrs = append(listErrs, err)
			continue
		}
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            j.cs,
			Obj:           liveRun,
			Action:        "cancel-orphaned-run",
			Now:           now,
			BudgetGranted: true,
		}, func(ctx context.Context) error {
			_, perr := j.dyn.Resource(c.gvr).Namespace(c.ns).Patch(
				ctx, c.name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
			return perr
		})
		if err != nil {
			if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
				continue
			}
			metrics.IncError(j.queue)
			log.Error(err, "cancel orphaned run patch failed", "kind", c.kind, "run", c.ns+"/"+c.name)
			continue
		}
		if !executed {
			continue
		}

		j.orphanHeals.Stamp(ledgerKey, now)
		j.orphanFirstSeen.Forget(ledgerKey)
		healed++
		orphanedRunsCancelledTotal.WithLabelValues(c.kind, c.ns).Inc()
		_ = kube.EmitWarningEvent(ctx, j.cs, kube.WarningEvent{
			Name:      kube.TruncatedEventName("orphan-run-cancel."+c.name, ledgerKey, now),
			Namespace: c.ns,
			Regarding: corev1.ObjectReference{
				APIVersion: liveRun.GetAPIVersion(),
				Kind:       liveRun.GetKind(),
				Namespace:  c.ns,
				Name:       c.name,
				UID:        liveRun.GetUID(),
			},
			Reason:            "OrphanedRunCancelled",
			Note:              fmt.Sprintf("Cancelled orphaned %s %s/%s (%s >=20m)", c.kind, c.ns, c.name, reason),
			ReportingInstance: j.queue,
			Now:               now,
		})
		log.Info("ACTION: cancelled orphaned run",
			"kind", c.kind, "run", c.ns+"/"+c.name, "reason", reason)
	}
	if len(listErrs) == 0 && !capReached {
		j.orphanFirstSeen.Prune(func(k string) bool {
			_, ok := seenOrphanKeys[k]
			return ok
		})
	}
	return errors.Join(listErrs...)
}

func runAlreadyCancelled(r *unstructured.Unstructured, kind string) bool {
	if kind == "buildrun" {
		state, _ := kube.NestedString(r.Object, "spec", "state")
		return state == "Cancelled"
	}
	status, _ := kube.NestedString(r.Object, "spec", "status")
	return status == "Cancelled" || status == "CancelledRunFinally" || status == "StoppedRunFinally"
}

func buildCancelRunPatch(kind, rv string) ([]byte, error) {
	specPatch := map[string]any{"status": "Cancelled"}
	if kind == "buildrun" {
		specPatch = map[string]any{"state": "Cancelled"}
	}
	doc := map[string]any{
		"metadata": map[string]any{"resourceVersion": rv},
		"spec":     specPatch,
	}
	return json.Marshal(doc)
}

func matchingRunBackingPods(kind, name string, pods []corev1.Pod) []*corev1.Pod {
	var out []*corev1.Pod
	for i := range pods {
		p := &pods[i]
		if podBelongsToRun(kind, name, p) {
			out = append(out, p)
		}
	}
	return out
}

func podBelongsToRun(kind, name string, p *corev1.Pod) bool {
	switch kind {
	case "taskrun":
		if p.Labels["tekton.dev/taskRun"] == name {
			return true
		}
		for _, or := range p.OwnerReferences {
			if or.Kind == "TaskRun" && or.Name == name {
				return true
			}
		}
	case "pipelinerun":
		if p.Labels["tekton.dev/pipelineRun"] == name {
			return true
		}
		for _, or := range p.OwnerReferences {
			if or.Kind == "PipelineRun" && or.Name == name {
				return true
			}
		}
	case "buildrun":
		if p.Labels["buildrun.shipwright.io/name"] == name || p.Labels["shipwright.io/buildRun"] == name {
			return true
		}
		for _, or := range p.OwnerReferences {
			if or.Kind == "BuildRun" && or.Name == name {
				return true
			}
		}
	}
	return false
}

func hasPendingPVC(pods []*corev1.Pod) bool {
	for _, p := range pods {
		if p.Status.Phase == corev1.PodPending && len(kube.PodClaimedPVCs(p)) > 0 {
			return true
		}
	}
	return false
}

func runIsOrphaned(
	backing []*corev1.Pod,
	nodesByName map[string]*corev1.Node,
	pvcsByKey map[string]*corev1.PersistentVolumeClaim,
	pvsByName map[string]*corev1.PersistentVolume,
	now time.Time,
) (bool, string) {
	if len(backing) == 0 {
		return true, "missing_backing_pods"
	}
	lastReason := "terminal_backing_pods"
	for _, p := range backing {
		if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			if finishedAt, ok := terminalPodFinishedAt(p); ok && !kube.AgeAtLeast(finishedAt, now, orphanedRunMinAge) {
				// Terminal backing pod just finished (<20m): PipelineRun may be between sequential Tasks.
				return false, ""
			}
			continue
		}
		if p.DeletionTimestamp != nil {
			if !kube.AgeAtLeast(p.DeletionTimestamp.Time, now, orphanedRunMinAge) {
				return false, ""
			}
			continue
		}
		if p.Spec.NodeName != "" {
			if deadReason := deadNodeReason(nodesByName[p.Spec.NodeName]); deadReason != "" {
				if podOnDeadNodeFor(p, nodesByName[p.Spec.NodeName], now) >= orphanedRunMinAge {
					lastReason = "pod_on_" + deadReason
					continue
				}
			}
		}
		if p.Status.Phase == corev1.PodPending && kube.AgeAtLeast(p.CreationTimestamp.Time, now, orphanedRunMinAge) {
			if pvcDeadReason := pendingPodDeadNodePVCReason(p, nodesByName, pvcsByKey, pvsByName); pvcDeadReason != "" {
				lastReason = "pending_pvc_on_" + pvcDeadReason
				continue
			}
			if podUnschedulableFor(p, now) >= orphanedRunMinAge {
				lastReason = "unschedulable_backing_pod"
				continue
			}
		}
		// This backing pod is active and viable.
		return false, ""
	}
	return true, lastReason
}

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
	refs, found, err := unstructured.NestedSlice(r.Object, "status", "childReferences")
	if err != nil || !found {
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
			if apierrors.IsNotFound(gerr) && !kube.IsCRDAbsent(gerr) {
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
