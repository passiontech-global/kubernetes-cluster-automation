// node_hang_precordon_numa.go — G2 opt-in NUMA TopologyAffinityError
// burst detection and short-lived PreferNoSchedule taint remediation.
//
// Detects bursts of Failed pods with status.Reason=="TopologyAffinityError"
// on (node, owner) in a recent window. When NODE_AUTOMATION_NUMA_TOPOLOGY_TAINT_ENABLED
// is true (opt-in, default false), stamps a short-lived PreferNoSchedule taint
// with an explicit auto-expire annotation on the fragmented node to break
// scheduler retry storms, never evicting running pods and bounded by
// PartitionGuard + <30% eligible worker pool + d.Maintenance + dry-run.
// Automatically untaints on burst recovery or TTL expiry.
package hang

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	numaTopologyTaintEnv       = "NODE_AUTOMATION_NUMA_TOPOLOGY_TAINT_ENABLED"
	numaTopologyTaintKey       = "passiontech.dev/numa-topology-pressure"
	numaTopologyTaintValue     = "true"
	numaTopologyTaintUntilAnno = "passiontech.dev/numa-topology-taint-until"
	numaTopologyTaintOwnerAnno = "passiontech.dev/numa-topology-taint-owner"
	numaTopologyReason         = "TopologyAffinityError"

	numaBurstMinFailures  = 3
	numaBurstWindow       = 15 * time.Minute
	numaTaintTTL          = 30 * time.Minute
	numaTaintCooldown     = 10 * time.Minute
	numaEventCooldown     = 15 * time.Minute
	numaMaxEventsPerSweep = 10
	numaMaxTaintedPoolPct = 30
)

var (
	nodeHangNUMABurstGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_node_hang_numa_topology_burst",
		Help: "1 while a worker node has a recent burst of Failed TopologyAffinityError pods for an owner.",
	}, []string{"node", "owner"})

	nodeHangNUMATaintsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_node_hang_numa_taints_total",
		Help: "Cumulative NUMA TopologyAffinityError PreferNoSchedule taint/untaint actions.",
	}, []string{"action"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(nodeHangNUMABurstGauge, nodeHangNUMATaintsTotal)
}

type numaBurstKey struct {
	node  string
	owner string
}

type numaBurstOwner struct {
	owner string
	count int
}

// reconcileNUMATopologyTaints runs after cordonLatched so NUMA findings never
// trigger hard node cordoning; only short-lived PreferNoSchedule taints are
// managed here.
func (p *nodeHangCheck) reconcileNUMATopologyTaints(
	ctx context.Context, log logr.Logger, nodes []corev1.Node, now time.Time,
) string {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameNodeHang)
	p.numaTaintCooldown.PruneExpired(now, numaTaintCooldown)
	p.numaEventCooldown.PruneExpired(now, numaEventCooldown)
	var rep probefw.SweepReport

	pods, err := p.deps.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("list pods forbidden (numa topology check)", "err", err)
		} else {
			p.deps.IncError(ctx)
			log.Error(err, "list pods for NUMA topology burst check failed")
		}
		rep.CarryLedger(&p.numaEmitted, "pod_list_failed")
		rep.Close(&p.numaEmitted, nodeHangNUMABurstGauge.DeleteLabelValues)
		return ""
	}

	bursts := collectNUMATopologyBursts(pods, now)
	burstNodes := make(map[string][]numaBurstOwner)
	keys := make([]numaBurstKey, 0, len(bursts))
	for k, n := range bursts {
		if n >= numaBurstMinFailures {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b numaBurstKey) int {
		if c := cmp.Compare(a.node, b.node); c != 0 {
			return c
		}
		return cmp.Compare(a.owner, b.owner)
	})
	for _, k := range keys {
		cnt := bursts[k]
		burstNodes[k.node] = append(burstNodes[k.node], numaBurstOwner{owner: k.owner, count: cnt})
		detail := fmt.Sprintf("%s(%s:%d)", k.node, k.owner, cnt)
		rep.Emit(nodeHangNUMABurstGauge, k.node+"/"+k.owner, []string{k.node, k.owner}, detail)
	}
	rep.Close(&p.numaEmitted, nodeHangNUMABurstGauge.DeleteLabelValues)

	nodeByName := make(map[string]*corev1.Node, len(nodes))
	eligibleCount := 0
	for i := range nodes {
		n := &nodes[i]
		nodeByName[n.Name] = n
		if kube.IsWorkerNode(n) && !kube.IsVirtualNode(n) {
			eligibleCount++
		}
	}

	em := k8sevents.NewEventEmitter(p.deps.CS, log, &p.numaEventCooldown, numaEventCooldown,
		numaMaxEventsPerSweep, cmp.Or(p.deps.Name, CheckNameNodeHang), now)

	// Step 1: auto-untaint any node whose burst cleared or whose TTL expired.
	untaintedNow := p.reconcileNUMAUntaints(ctx, log, em, nodes, burstNodes, now)

	// Recompute tainted worker count after auto-untaints before considering new taints.
	taintedCount := 0
	for i := range nodes {
		n := &nodes[i]
		if !kube.IsWorkerNode(n) || kube.IsVirtualNode(n) {
			continue
		}
		if untaintedNow[n.Name] {
			continue
		}
		if kube.HasTaint(n.Spec.Taints, numaTopologyTaintKey) {
			taintedCount++
		}
	}

	// Step 2: opt-in short-lived PreferNoSchedule taint on newly fragmented nodes.
	nodesDirty := len(untaintedNow) > 0
	if len(burstNodes) > 0 {
		candidateNodes := make([]string, 0, len(burstNodes))
		for nodeName := range burstNodes {
			candidateNodes = append(candidateNodes, nodeName)
		}
		slices.Sort(candidateNodes)

		for _, nodeName := range candidateNodes {
			owners := burstNodes[nodeName]
			ownerSummary := formatNUMABurstOwners(owners)
			n := nodeByName[nodeName]

			em.Emit(ctx, "numa-burst/"+nodeName, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("numa-burst", nodeName, now),
				Namespace: corev1.NamespaceDefault,
				Regarding: numaNodeObjRef(n, nodeName),
				Reason:    "NUMATopologyAffinityBurst",
				Note:      fmt.Sprintf("Detected Failed %s burst on node %s (%s)", numaTopologyReason, nodeName, ownerSummary),
			})

			if !p.numaTaintEnabled {
				continue
			}
			if n == nil || !kube.IsWorkerNode(n) || kube.IsVirtualNode(n) {
				continue
			}
			if untaintedNow[nodeName] || kube.HasTaint(n.Spec.Taints, numaTopologyTaintKey) {
				continue
			}

			nextTainted := p.tryApplyNUMATaint(ctx, log, em, n, ownerSummary, eligibleCount, taintedCount, now)
			if nextTainted > taintedCount {
				nodesDirty = true
			}
			taintedCount = nextTainted
		}
	}

	if nodesDirty {
		p.deps.InvalidateNodes(ctx)
	}
	if len(rep.Findings()) == 0 {
		return ""
	}
	return "nodes with NUMA TopologyAffinityError bursts: " + strings.Join(rep.Sorted(), ", ")
}

func (p *nodeHangCheck) reconcileNUMAUntaints(
	ctx context.Context, log logr.Logger, em *k8sevents.EventEmitter,
	nodes []corev1.Node, burstNodes map[string][]numaBurstOwner, now time.Time,
) map[string]bool {
	untainted := make(map[string]bool)
	for i := range nodes {
		n := &nodes[i]
		if !kube.HasTaint(n.Spec.Taints, numaTopologyTaintKey) {
			continue
		}
		_, hasBurst := burstNodes[n.Name]
		expired := numaTaintExpired(ctx, n, now)
		if hasBurst && !expired {
			continue
		}

		action := "untaint_recovered"
		why := "NUMA TopologyAffinityError burst cleared"
		if expired {
			action = "untaint_expired"
			why = "NUMA TopologyAffinityError taint TTL expired"
		}

		breakerKey := "numa-taint/" + n.Name
		proceed, unverifiable := p.deps.HealAllowed(ctx, log, heal.GateOpts{
			Scope:              heal.ScopeAny,
			NodeName:           n.Name,
			Obj:                n,
			SkipBudget:         true,
			SkipPartitionGuard: true,
			Now:                now,
		})
		if unverifiable {
			p.deps.IncError(ctx)
		}
		if unverifiable || !proceed {
			log.Info("DEFER: maintenance hold deferred NUMA topology untaint",
				"node", n.Name, "reason", action)
			continue
		}

		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     p.deps.CS,
			Obj:    n,
			Action: action,
			Now:    now,
			Policy: p.deps.Policy,
		}, func(pctx context.Context) error {
			if err := kube.UntaintNode(pctx, p.deps.CS, n.Name, numaTopologyTaintKey); err != nil {
				return err
			}
			patch, mErr := json.Marshal(map[string]any{
				"metadata": map[string]any{
					"annotations": map[string]any{
						numaTopologyTaintUntilAnno: nil,
						numaTopologyTaintOwnerAnno: nil,
					},
				},
			})
			if mErr != nil {
				return mErr
			}
			_, pErr := p.deps.CS.CoreV1().Nodes().Patch(pctx, n.Name, types.MergePatchType, patch, metav1.PatchOptions{})
			return pErr
		})
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.V(1).Info("untaint node forbidden (numa topology)", "node", n.Name, "err", err)
			} else if !apierrors.IsNotFound(err) {
				p.deps.IncError(ctx)
				log.Error(err, "NUMA topology untaint failed", "node", n.Name)
			}
			continue
		}
		if !executed {
			continue
		}

		untainted[n.Name] = true
		nodeHangNUMATaintsTotal.WithLabelValues(action).Inc()
		if !hasBurst {
			p.deps.RecordTargetHealthy(ctx, CheckNameNodeHang, breakerKey)
		} else if expired {
			// Prevent immediate same-window re-taint right after TTL expiry.
			p.numaTaintCooldown.Stamp(probefw.SelfHealKey(CheckNameNodeHang, breakerKey), now)
		}
		_ = em.Emit(ctx, "numa-untaint/"+n.Name, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("numa-untaint", n.Name, now),
			Namespace: corev1.NamespaceDefault,
			Regarding: numaNodeObjRef(n, n.Name),
			Reason:    "NUMATopologyTaintRemoved",
			Note:      fmt.Sprintf("Removed PreferNoSchedule taint %s from node %s (%s)", numaTopologyTaintKey, n.Name, why),
		})
	}
	return untainted
}

func (p *nodeHangCheck) tryApplyNUMATaint(
	ctx context.Context, log logr.Logger, em *k8sevents.EventEmitter,
	n *corev1.Node, ownerSummary string, eligibleCount, taintedCount int, now time.Time,
) int {
	if frozen, freezeReason := heal.ResolvePolicy(ctx, p.deps.Policy).PartitionFrozen(); frozen {
		log.Info("DEFER: PartitionGuard froze NUMA topology taint",
			"node", n.Name, "reason", freezeReason)
		return taintedCount
	}
	if eligibleCount == 0 || (taintedCount+1)*100 >= numaMaxTaintedPoolPct*eligibleCount {
		log.Info("DEFER: NUMA topology taint pool cap reached (<30%)",
			"node", n.Name, "tainted", taintedCount, "eligible", eligibleCount)
		return taintedCount
	}

	breakerKey := "numa-taint/" + n.Name
	cooldownKey := probefw.SelfHealKey(CheckNameNodeHang, breakerKey)
	proceed, unverifiable := p.deps.HealAllowed(ctx, log, heal.GateOpts{
		Scope:    heal.ScopeAny,
		NodeName: n.Name,
		Obj:      n,
		Action:   "numa-topology-taint",
		Heals:    &p.numaTaintCooldown,
		Key:      cooldownKey,
		Cooldown: numaTaintCooldown,
		Now:      now,
	})
	if unverifiable {
		p.deps.IncError(ctx)
	}
	if unverifiable || !proceed {
		return taintedCount
	}
	if allowed, reason := p.deps.TryAcquireTarget(ctx, CheckNameNodeHang, breakerKey, now); !allowed {
		p.deps.RefundGrantForAction(ctx, "numa-topology-taint", now)
		log.Info("DEFER: heal target circuit open — NUMA topology taint skipped",
			"node", n.Name, "reason", reason)
		return taintedCount
	}

	until := now.Add(numaTaintTTL).UTC().Format(time.RFC3339)
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            p.deps.CS,
		Obj:           n,
		Action:        "numa-topology-taint",
		Now:           now,
		BudgetGranted: true,
		TargetModule:  CheckNameNodeHang,
		TargetKey:     breakerKey,
		Policy:        p.deps.Policy,
	}, func(pctx context.Context) error {
		patch, mErr := json.Marshal(map[string]any{
			"metadata": map[string]any{
				"annotations": map[string]any{
					numaTopologyTaintUntilAnno: until,
					numaTopologyTaintOwnerAnno: ownerSummary,
				},
			},
		})
		if mErr != nil {
			return mErr
		}
		if _, pErr := p.deps.CS.CoreV1().Nodes().Patch(pctx, n.Name, types.MergePatchType, patch, metav1.PatchOptions{}); pErr != nil {
			return pErr
		}
		return kube.TaintNode(pctx, p.deps.CS, n.Name, numaTopologyTaintKey, numaTopologyTaintValue,
			corev1.TaintEffectPreferNoSchedule)
	})
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("taint node forbidden (numa topology)", "node", n.Name, "err", err)
		} else if !apierrors.IsNotFound(err) {
			p.deps.IncError(ctx)
			log.Error(err, "NUMA topology taint failed", "node", n.Name)
		}
		return taintedCount
	}
	if !executed {
		return taintedCount
	}

	p.numaTaintCooldown.Stamp(cooldownKey, now)
	nodeHangNUMATaintsTotal.WithLabelValues("taint").Inc()
	_ = em.Emit(ctx, "numa-taint/"+n.Name, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("numa-taint", n.Name, now),
		Namespace: corev1.NamespaceDefault,
		Regarding: numaNodeObjRef(n, n.Name),
		Reason:    "NUMATopologyTaintApplied",
		Note: fmt.Sprintf("Applied short-lived PreferNoSchedule taint %s on node %s until %s (%s)",
			numaTopologyTaintKey, n.Name, until, ownerSummary),
	})
	return taintedCount + 1
}

func collectNUMATopologyBursts(pods []corev1.Pod, now time.Time) map[numaBurstKey]int {
	bursts := make(map[numaBurstKey]int)
	for i := range pods {
		pod := &pods[i]
		if pod.Status.Phase != corev1.PodFailed || pod.Status.Reason != numaTopologyReason {
			continue
		}
		nodeName := pod.Spec.NodeName
		if nodeName == "" {
			nodeName = pod.Status.NominatedNodeName
		}
		if nodeName == "" {
			continue
		}
		ts := numaPodFailureTime(pod)
		if !ts.IsZero() && now.Sub(ts) > numaBurstWindow {
			continue
		}
		owner := numaBurstOwnerKey(pod)
		if owner == "" {
			continue
		}
		bursts[numaBurstKey{node: nodeName, owner: owner}]++
	}
	return bursts
}

func numaPodFailureTime(pod *corev1.Pod) time.Time {
	var best time.Time
	pick := func(t time.Time) {
		if !t.IsZero() && (best.IsZero() || t.After(best)) {
			best = t
		}
	}
	if pod.Status.StartTime != nil {
		pick(pod.Status.StartTime.Time)
	}
	for i := range pod.Status.Conditions {
		pick(pod.Status.Conditions[i].LastTransitionTime.Time)
	}
	for i := range pod.Status.ContainerStatuses {
		if st := pod.Status.ContainerStatuses[i].State.Terminated; st != nil {
			pick(st.FinishedAt.Time)
		}
	}
	for i := range pod.Status.InitContainerStatuses {
		if st := pod.Status.InitContainerStatuses[i].State.Terminated; st != nil {
			pick(st.FinishedAt.Time)
		}
	}
	if best.IsZero() {
		pick(pod.CreationTimestamp.Time)
	}
	return best
}

func numaBurstOwnerKey(pod *corev1.Pod) string {
	if ref := metav1.GetControllerOf(pod); ref != nil && ref.Name != "" {
		kind, name := kube.NormalizeOwnerWorkload(ref.Kind, ref.Name)
		return pod.Namespace + "/" + kind + "/" + name
	}
	if jobName := pod.Labels["job-name"]; jobName != "" {
		return pod.Namespace + "/Job/" + jobName
	}
	return ""
}

func numaTaintExpired(ctx context.Context, n *corev1.Node, now time.Time) bool {
	if n == nil {
		return false
	}
	raw := kube.EffectiveAnno(ctx, n, numaTopologyTaintUntilAnno)
	if raw == "" {
		return false
	}
	until, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return true
	}
	return !now.Before(until)
}

func formatNUMABurstOwners(owners []numaBurstOwner) string {
	parts := make([]string, 0, len(owners))
	for _, o := range owners {
		parts = append(parts, fmt.Sprintf("%s(%d)", o.owner, o.count))
	}
	return strings.Join(parts, ",")
}

func numaNodeObjRef(n *corev1.Node, name string) corev1.ObjectReference {
	ref := corev1.ObjectReference{Kind: "Node", Name: name}
	if n != nil {
		ref.UID = n.UID
	}
	return ref
}
