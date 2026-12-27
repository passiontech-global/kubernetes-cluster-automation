// scheduler_fragmentation_guard.go — health check "scheduler-fragmentation-guard"
// (Wave 19, #16): strictly observe-only, zero-extra-API-call HeavyCadence guard
// that detects bin-packing / resource fragmentation where Pending pods (>=15m,
// PodScheduled=False / Unschedulable / Insufficient cpu|memory|nvidia.com/gpu|amd.com/gpu)
// cannot fit on any single eligible Ready node, YET aggregate free allocatable
// capacity across >=2 eligible Ready nodes is >= 2.0x the pod's request.
//
// Candidate nodes are strictly filtered per Pending pod by:
//   - !node.Spec.Unschedulable
//   - NodeReady == True
//   - pod.Spec.NodeSelector label match
//   - toleration of all NoSchedule / NoExecute taints on the node
//
// so tainted GPU/control-plane/system pools never cause false stranding alerts.
//
// SYMBOL HYGIENE: package-private symbols use the schedFrag* prefix.
package resources

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameSchedulerFragmentationGuard is the registry check name for
	// scheduler-fragmentation-guard.
	CheckNameSchedulerFragmentationGuard = "scheduler-fragmentation-guard"

	schedFragPendingMinAge    = 15 * time.Minute
	schedFragEventCooldown    = 6 * time.Hour
	schedFragMaxEventsSweep   = 20
	schedFragEventReason      = "SchedulerFragmentationStranded"
	schedFragMinNodesWithFree = 2
	schedFragAggregateFactor  = 2.0

	schedFragResCPU    = corev1.ResourceCPU
	schedFragResMemory = corev1.ResourceMemory
	schedFragResNvidia = corev1.ResourceName("nvidia.com/gpu")
	schedFragResAMD    = corev1.ResourceName("amd.com/gpu")
)

var schedFragTrackedResources = []corev1.ResourceName{
	schedFragResCPU,
	schedFragResMemory,
	schedFragResNvidia,
	schedFragResAMD,
}

var schedFragStrandedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_scheduler_fragmentation_stranded",
	Help: "1 while a Pending workload (>=15m) is stranded by resource fragmentation across >=2 matching Ready nodes with >=2.0x aggregate free capacity.",
}, []string{"namespace", "workload", "resource"})

func init() {
	ctrlmetrics.Registry.MustRegister(schedFragStrandedGauge)
}

type schedFragNodeFree struct {
	node *corev1.Node
	free map[corev1.ResourceName]int64
}

type schedulerFragmentationGuardCheck struct {
	*probefw.Deps
}

// NewSchedulerFragmentationGuardCheck constructs the strictly observe-only
// scheduler-fragmentation-guard check (Wave 19, #16).
func NewSchedulerFragmentationGuardCheck(d *probefw.Deps) probefw.Check {
	c := &schedulerFragmentationGuardCheck{Deps: d}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameSchedulerFragmentationGuard,
		Gauge:         schedFragStrandedGauge,
		WhyPrefix:     "scheduler fragmentation stranding: ",
		JoinSep:       ", ",
		EventCooldown: schedFragEventCooldown,
		EventMaxSweep: schedFragMaxEventsSweep,
		HeavyCadence: &probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameSchedulerFragmentationGuard,
		},
		Run: c.run,
	})
}

func (c *schedulerFragmentationGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	c.Deps = sc.Deps
	now := sc.Now

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("node list forbidden (403)")
		}
		return sc.CarryInfraFinish("node list error", fmt.Errorf("list nodes: %w", err))
	}
	pods, err := c.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("pod list forbidden (403)")
		}
		return sc.CarryInfraFinish("pod list error", fmt.Errorf("list pods: %w", err))
	}

	// Quick pre-scan: find Pending pods aged >=15m with Unschedulable Insufficient <res>.
	type pendingCand struct {
		pod       *corev1.Pod
		resources []corev1.ResourceName
	}
	var pending []pendingCand
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodPending || p.Spec.NodeName != "" {
			continue
		}
		if p.CreationTimestamp.IsZero() || now.Sub(p.CreationTimestamp.Time) < schedFragPendingMinAge {
			continue
		}
		insuff := schedFragInsufficientResources(p)
		if len(insuff) == 0 {
			continue
		}
		pending = append(pending, pendingCand{pod: p, resources: insuff})
	}
	if len(pending) == 0 {
		return sc.Finish()
	}

	// Compute per-node remaining allocatable for eligible Ready schedulable nodes.
	nodeFreeByName := make(map[string]*schedFragNodeFree, len(nodes))
	eligibleNodes := make([]*schedFragNodeFree, 0, len(nodes))
	for i := range nodes {
		n := &nodes[i]
		if n.DeletionTimestamp != nil || n.Spec.Unschedulable || !kube.NodeReady(n) {
			continue
		}
		free := make(map[corev1.ResourceName]int64, len(schedFragTrackedResources))
		for _, r := range schedFragTrackedResources {
			free[r] = schedFragQuantityValue(n.Status.Allocatable, r)
		}
		nf := &schedFragNodeFree{node: n, free: free}
		nodeFreeByName[n.Name] = nf
		eligibleNodes = append(eligibleNodes, nf)
	}
	if len(eligibleNodes) < schedFragMinNodesWithFree {
		return sc.Finish()
	}

	// Subtract effective requests of all non-terminal pods assigned to each eligible node.
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName == "" || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		nf := nodeFreeByName[p.Spec.NodeName]
		if nf == nil {
			continue
		}
		for _, r := range schedFragTrackedResources {
			req := schedFragPodEffectiveRequest(p, r)
			if req > 0 {
				nf.free[r] -= req
				if nf.free[r] < 0 {
					nf.free[r] = 0
				}
			}
		}
	}

	var rsOwners map[string]metav1.OwnerReference
	if rsList, rerr := c.AllReplicaSets(ctx); rerr == nil {
		rsOwners = probefw.IndexReplicaSetOwners(rsList)
	}

	slices.SortFunc(pending, func(a, b pendingCand) int {
		if x := cmp.Compare(a.pod.Namespace, b.pod.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})

	emittedTuples := map[string]bool{}
	for _, cand := range pending {
		p := cand.pod
		for _, res := range cand.resources {
			podReq := schedFragPodEffectiveRequest(p, res)
			if podReq <= 0 {
				continue
			}

			canFitSingle := false
			nodesWithFree := 0
			var totalFree float64
			for _, nf := range eligibleNodes {
				if !schedFragNodeMatchesPod(nf.node, p) {
					continue
				}
				avail := nf.free[res]
				if avail >= podReq {
					canFitSingle = true
					break
				}
				if avail > 0 {
					nodesWithFree++
					totalFree += float64(avail)
				}
			}
			if canFitSingle || nodesWithFree < schedFragMinNodesWithFree || totalFree < schedFragAggregateFactor*float64(podReq) {
				continue
			}

			workload := schedFragWorkloadName(p, rsOwners)
			resName := string(res)
			tupleKey := p.Namespace + "/" + workload + "/" + resName
			detail := fmt.Sprintf("%s/%s stranded on %s (req=%s, aggregate_free=%s across %d matching Ready nodes, 0 single nodes fit)",
				p.Namespace, workload, resName,
				schedFragFormatAmount(res, podReq),
				schedFragFormatAmount(res, int64(totalFree)),
				nodesWithFree)

			if !emittedTuples[tupleKey] {
				emittedTuples[tupleKey] = true
				sc.Emit(tupleKey, []string{p.Namespace, workload, resName}, detail)
			}

			if sc.Events != nil && !sc.Events.Capped() {
				sc.Events.Emit(ctx, "schedfrag:"+tupleKey, k8sevents.WarningEvent{
					Namespace: p.Namespace,
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Pod",
						Namespace:  p.Namespace,
						Name:       p.Name,
						UID:        p.UID,
					},
					Reason: schedFragEventReason,
					Note:   fmt.Sprintf("Pod %s/%s (workload=%s) Pending >=%s due to resource fragmentation: %s", p.Namespace, p.Name, workload, schedFragPendingMinAge, detail),
				})
			}
		}
	}

	return sc.Finish()
}

func schedFragInsufficientResources(p *corev1.Pod) []corev1.ResourceName {
	var cond *corev1.PodCondition
	for i := range p.Status.Conditions {
		if p.Status.Conditions[i].Type == corev1.PodScheduled {
			cond = &p.Status.Conditions[i]
			break
		}
	}
	if cond == nil || cond.Status != corev1.ConditionFalse || cond.Reason != corev1.PodReasonUnschedulable {
		return nil
	}
	msg := strings.ToLower(cond.Message)
	var out []corev1.ResourceName
	for _, r := range schedFragTrackedResources {
		if strings.Contains(msg, "insufficient "+strings.ToLower(string(r))) {
			out = append(out, r)
		}
	}
	return out
}

func schedFragQuantityValue(rl corev1.ResourceList, r corev1.ResourceName) int64 {
	q, ok := rl[r]
	if !ok {
		return 0
	}
	if r == schedFragResCPU {
		return q.MilliValue()
	}
	return q.Value()
}

func schedFragContainerRequest(c *corev1.Container, r corev1.ResourceName) int64 {
	if v := schedFragQuantityValue(c.Resources.Requests, r); v > 0 {
		return v
	}
	// Extended GPU resources default request == limit in Kubernetes.
	if r == schedFragResNvidia || r == schedFragResAMD {
		return schedFragQuantityValue(c.Resources.Limits, r)
	}
	return 0
}

func schedFragPodEffectiveRequest(p *corev1.Pod, r corev1.ResourceName) int64 {
	var steady int64
	for i := range p.Spec.Containers {
		steady += schedFragContainerRequest(&p.Spec.Containers[i], r)
	}
	var maxInit int64
	var sidecars int64
	for i := range p.Spec.InitContainers {
		ic := &p.Spec.InitContainers[i]
		v := schedFragContainerRequest(ic, r)
		if kube.IsNativeSidecarContainer(*ic) {
			sidecars += v
			continue
		}
		if v+sidecars > maxInit {
			maxInit = v + sidecars
		}
	}
	eff := max(steady+sidecars, maxInit)
	if p.Spec.Overhead != nil {
		eff += schedFragQuantityValue(p.Spec.Overhead, r)
	}
	return eff
}

func schedFragNodeMatchesPod(n *corev1.Node, p *corev1.Pod) bool {
	// 1) Basic pod.Spec.NodeSelector match.
	for k, want := range p.Spec.NodeSelector {
		if n.Labels[k] != want {
			return false
		}
	}
	// 2) Required NodeAffinity terms (OR across terms; AND within a term).
	if aff := p.Spec.Affinity; aff != nil && aff.NodeAffinity != nil &&
		aff.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution != nil {
		terms := aff.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
		if len(terms) > 0 && !schedFragMatchesAnyNodeSelectorTerm(n, terms) {
			return false
		}
	}
	// 3) Every NoSchedule / NoExecute taint on the node must be tolerated by the pod.
	for i := range n.Spec.Taints {
		t := &n.Spec.Taints[i]
		if t.Effect != corev1.TaintEffectNoSchedule && t.Effect != corev1.TaintEffectNoExecute {
			continue
		}
		if !schedFragPodToleratesTaint(p.Spec.Tolerations, t) {
			return false
		}
	}
	return true
}

func schedFragMatchesAnyNodeSelectorTerm(n *corev1.Node, terms []corev1.NodeSelectorTerm) bool {
	for i := range terms {
		if schedFragMatchesNodeSelectorTerm(n, &terms[i]) {
			return true
		}
	}
	return false
}

func schedFragMatchesNodeSelectorTerm(n *corev1.Node, term *corev1.NodeSelectorTerm) bool {
	for i := range term.MatchExpressions {
		if !schedFragMatchesNodeSelectorRequirement(n.Labels, &term.MatchExpressions[i]) {
			return false
		}
	}
	for i := range term.MatchFields {
		req := &term.MatchFields[i]
		val := ""
		exists := false
		if req.Key == "metadata.name" {
			val = n.Name
			exists = true
		}
		switch req.Operator {
		case corev1.NodeSelectorOpIn:
			if !exists || !slices.Contains(req.Values, val) {
				return false
			}
		case corev1.NodeSelectorOpNotIn:
			if exists && slices.Contains(req.Values, val) {
				return false
			}
		}
	}
	return true
}

func schedFragMatchesNodeSelectorRequirement(lbls map[string]string, req *corev1.NodeSelectorRequirement) bool {
	val, exists := lbls[req.Key]
	switch req.Operator {
	case corev1.NodeSelectorOpIn:
		return exists && slices.Contains(req.Values, val)
	case corev1.NodeSelectorOpNotIn:
		return !exists || !slices.Contains(req.Values, val)
	case corev1.NodeSelectorOpExists:
		return exists
	case corev1.NodeSelectorOpDoesNotExist:
		return !exists
	case corev1.NodeSelectorOpGt, corev1.NodeSelectorOpLt:
		if !exists || len(req.Values) != 1 {
			return false
		}
		lhs, lerr := strconv.ParseInt(val, 10, 64)
		rhs, rerr := strconv.ParseInt(req.Values[0], 10, 64)
		if lerr != nil || rerr != nil {
			return false
		}
		if req.Operator == corev1.NodeSelectorOpGt {
			return lhs > rhs
		}
		return lhs < rhs
	default:
		return false
	}
}

func schedFragPodToleratesTaint(tols []corev1.Toleration, t *corev1.Taint) bool {
	for i := range tols {
		tol := &tols[i]
		if tol.Effect != "" && tol.Effect != t.Effect {
			continue
		}
		if tol.Key == "" && tol.Operator == corev1.TolerationOpExists {
			return true
		}
		if tol.Key != t.Key {
			continue
		}
		switch tol.Operator {
		case corev1.TolerationOpExists:
			return true
		case "", corev1.TolerationOpEqual:
			if tol.Value == t.Value {
				return true
			}
		}
	}
	return false
}

func schedFragWorkloadName(p *corev1.Pod, rsOwners map[string]metav1.OwnerReference) string {
	if _, ownerName := probefw.ResolvePodWorkloadOwner(p, rsOwners); ownerName != "" {
		return ownerName
	}
	for _, k := range []string{"app.kubernetes.io/name", "app"} {
		if v := p.Labels[k]; v != "" {
			return v
		}
	}
	if gen := strings.TrimRight(p.GenerateName, "-"); gen != "" {
		return gen
	}
	return "_standalone"
}

func schedFragFormatAmount(r corev1.ResourceName, v int64) string {
	switch r {
	case schedFragResCPU:
		return fmt.Sprintf("%dm", v)
	case schedFragResMemory:
		return fmt.Sprintf("%dMi", v/(1024*1024))
	default:
		return strconv.FormatInt(v, 10)
	}
}
