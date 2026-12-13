// cilium_dataplane_gray_failure.go — quorum-triangulated single-node Cilium
// pod-dataplane gray-failure detector and graduated healer (W17-P2-2):
//
// Detects asymmetric or silent single-node Cilium pod-dataplane failures where
// cilium-agent stays Ready/alive while peer health probes fail to reach the
// victim node. Queries Prometheus `cilium_unreachable_health_endpoints` and
// constructs a directed peer reachability graph across Ready worker nodes:
//   - inDegree(node):  fraction of reporting Ready worker peers that cannot
//     reach node (isolated victim signal).
//   - outDegree(node): fraction of Ready worker peers that node cannot reach.
//
// Safety / Partition Breaker (mandatory):
//   - Requires >=3 Ready worker nodes in the fleet before taking any
//     remediation action (observe-only on <3-worker fleets).
//   - Hard Aborts all taint/cordon actions if >20% of the Ready worker fleet
//     shows unreachable triangulation (inDegree >= 0.60 or outDegree >= 0.60),
//     emitting a deduped Warning Event + heal.Escalate and clearing onset
//     timers so a backbone/switch/mesh partition never taints or cordons nodes.
//
// Graduated Remediation (single-node outlier: inDegree >= 0.60, <=20% fleet,
// >=3 Ready workers, gated by HealAllowed / freeze / maintenance / dry-run /
// passiontech.dev/self-heal and opt-out NODE_AUTOMATION_CILIUM_GRAY_FAILURE_HEAL_ENABLED):
//  1. Sustained >=5m  -> apply passiontech.dev/cilium-dataplane-gray-failure=true:PreferNoSchedule
//  2. Sustained >=10m -> cordon node (spec.unschedulable=true + passiontech.dev/precordoned-by)
//  3. Auto-recovery   -> once inDegree drops clean (== 0) for >=10m
//     continuously, automatically untaint + uncordon (respecting H7 uncordon
//     safety gates: NodeReady, no fence/remediation taint, no local
//     remediation or coord lock active, kured lock clear, HealAllowed, and
//     RecoveryPacer when multiple nodes recover).
package cilium

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// EnvCiliumGrayFailureHealEnabled controls graduated taint/cordon remediation
	// for verified single-node Cilium dataplane gray failure (default true).
	EnvCiliumGrayFailureHealEnabled = "NODE_AUTOMATION_CILIUM_GRAY_FAILURE_HEAL_ENABLED"

	ciliumGrayFailureTaintKey         = "passiontech.dev/cilium-dataplane-gray-failure"
	ciliumGrayFailureTaintValue       = "true"
	ciliumGrayFailurePreCordonedValue = "cilium-dataplane-gray-failure"
	ciliumGrayFailurePromQuery        = `cilium_unreachable_health_endpoints`

	ciliumGrayFailureInDegreeThreshold     = 0.60
	ciliumGrayFailureMaxAffectedPct        = 20
	ciliumGrayFailureMinReadyWorkers       = 3
	ciliumGrayFailureTaintMinAge           = 5 * time.Minute
	ciliumGrayFailureCordonMinAge          = 10 * time.Minute
	ciliumGrayFailureRecoverMinAge         = 10 * time.Minute
	ciliumGrayFailureActionCooldown        = 30 * time.Minute
	ciliumGrayFailureEventCooldown         = 30 * time.Minute
	ciliumGrayFailureLocalRemediationLease = 3 * time.Minute

	ciliumGrayFailureEventPartition = "CiliumDataplanePartitionDetected"
	ciliumGrayFailureEventDetected  = "CiliumDataplaneGrayFailureDetected"
	ciliumGrayFailureEventTainted   = "CiliumDataplaneGrayFailureTainted"
	ciliumGrayFailureEventCordoned  = "CiliumDataplaneGrayFailureCordoned"
	ciliumGrayFailureEventRecovered = "CiliumDataplaneGrayFailureRecovered"

	ciliumGrayFailureKuredNS   = "kube-system"
	ciliumGrayFailureKuredName = "kured"
)

var (
	ciliumGrayFailureGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cilium_dataplane_gray_failure",
		Help: "1 while a Ready worker node exhibits quorum-triangulated Cilium pod-dataplane gray failure (inDegree >= 0.60).",
	}, []string{"node"})

	ciliumGrayFailureShedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cilium_dataplane_gray_failure_shed",
		Help: "1 while a worker node carries Cilium dataplane gray-failure taint or cordon remediation.",
	}, []string{"node", "stage"})

	ciliumGrayFailurePartitionGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_cilium_dataplane_gray_failure_partition",
		Help: "1 while >20% of Ready workers show Cilium unreachable triangulation, aborting gray-failure remediation.",
	})

	ciliumGrayFailureActionsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_cilium_dataplane_gray_failure_actions_total",
		Help: "Total Cilium dataplane gray-failure remediation and partition-abort actions.",
	}, []string{"node", "action"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		ciliumGrayFailureGauge,
		ciliumGrayFailureShedGauge,
		ciliumGrayFailurePartitionGauge,
		ciliumGrayFailureActionsTotal,
	)
}

type ciliumDataplaneGrayFailure struct {
	healEnabled   bool
	failureSince  state.FirstSeenLedger
	recoverySince state.FirstSeenLedger
	heals         state.CooldownSet
	eventCooldown state.CooldownSet
	grayEmitted   state.GaugeLedger[string]
	shedEmitted   state.GaugeLedger[string]
	recoveryPacer *heal.RecoveryPacer
}

func newCiliumDataplaneGrayFailure(d *probefw.Deps) *ciliumDataplaneGrayFailure {
	return &ciliumDataplaneGrayFailure{
		healEnabled: envx.Gate(EnvCiliumGrayFailureHealEnabled, true),
		recoveryPacer: heal.NewRecoveryPacer(heal.RecoveryPacerConfig{
			Clock: func() time.Time {
				if d != nil {
					return d.Now.Now()
				}
				return time.Now()
			},
			StormCheck: heal.ActiveStormSignals,
		}),
	}
}

func (g *ciliumDataplaneGrayFailure) pacer(d *probefw.Deps) *heal.RecoveryPacer {
	if g.recoveryPacer == nil {
		g.recoveryPacer = heal.NewRecoveryPacer(heal.RecoveryPacerConfig{
			Clock: func() time.Time {
				if d != nil {
					return d.Now.Now()
				}
				return time.Now()
			},
			StormCheck: heal.ActiveStormSignals,
		})
	}
	return g.recoveryPacer
}

func (g *ciliumDataplaneGrayFailure) reset() {
	g.failureSince.Clear()
	g.recoverySince.Clear()
	ciliumGrayFailurePartitionGauge.Set(0)
	var grayRep, shedRep probefw.SweepReport
	grayRep.Close(&g.grayEmitted, ciliumGrayFailureGauge.DeleteLabelValues)
	shedRep.Close(&g.shedEmitted, ciliumGrayFailureShedGauge.DeleteLabelValues)
}

func (g *ciliumDataplaneGrayFailure) handlePromUnavailable(sc *probefw.SweepContext, err error) {
	if err == nil {
		err = errors.New("prometheus unconfigured")
	}
	sc.Report.InfraErr(fmt.Errorf("cilium dataplane gray failure query: %w", err))
	var grayRep, shedRep probefw.SweepReport
	grayRep.CarryLedgerTo(&g.grayEmitted, "cilium unreachable health endpoints unavailable", &sc.Report, nil)
	shedRep.CarryLedgerTo(&g.shedEmitted, "cilium unreachable health endpoints unavailable", nil, nil)
	grayRep.Close(&g.grayEmitted, ciliumGrayFailureGauge.DeleteLabelValues)
	shedRep.Close(&g.shedEmitted, ciliumGrayFailureShedGauge.DeleteLabelValues)
}

func (g *ciliumDataplaneGrayFailure) run(ctx context.Context, sc *probefw.SweepContext) {
	now := sc.Now
	if now.IsZero() {
		now = time.Now()
	}
	g.heals.PruneExpired(now, ciliumGrayFailureActionCooldown)
	g.eventCooldown.PruneExpired(now, ciliumGrayFailureEventCooldown)

	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{
			Name:     "unreachable_health_graph",
			Query:    ciliumGrayFailurePromQuery,
			Optional: true,
		}},
	})
	if sw.Skipped() {
		g.handlePromUnavailable(sc, sw.Err)
		return
	}
	res := sw.At(0)
	if res.Err != nil {
		sc.Log.Info("WARN: cilium dataplane gray-failure query failed — state carried forward",
			"error", res.Err)
		g.handlePromUnavailable(sc, res.Err)
		return
	}

	nodes, nerr := sc.Deps.AllNodes(ctx)
	if nerr != nil {
		sc.Log.Info("WARN: list nodes failed — carrying cilium dataplane gray-failure state", "error", nerr)
		g.handlePromUnavailable(sc, fmt.Errorf("list nodes: %w", nerr))
		return
	}
	pods, _ := sc.Deps.AllPods(ctx)

	var grayRep, shedRep probefw.SweepReport
	defer func() {
		grayRep.Close(&g.grayEmitted, ciliumGrayFailureGauge.DeleteLabelValues)
		shedRep.Close(&g.shedEmitted, ciliumGrayFailureShedGauge.DeleteLabelValues)
	}()

	graph := buildCiliumReachabilityGraph(res.Samples, nodes, pods)
	readyCount := len(graph.readyWorkers)

	if readyCount < ciliumGrayFailureMinReadyWorkers {
		g.failureSince.Clear()
		g.recoverySince.Clear()
		ciliumGrayFailurePartitionGauge.Set(0)
		recordGrayFailureShedGauges(ctx, &shedRep, nodes)
		return
	}

	var affectedNames []string
	var outlierNodes []*corev1.Node
	for _, n := range graph.readyWorkers {
		inDeg := graph.inDegree[n.Name]
		outDeg := graph.outDegree[n.Name]
		unattribOut := graph.unattribOutDegree[n.Name]
		if inDeg >= ciliumGrayFailureInDegreeThreshold ||
			outDeg >= ciliumGrayFailureInDegreeThreshold ||
			(graph.scalarPartitionSignal && unattribOut >= ciliumGrayFailureInDegreeThreshold) ||
			(graph.scalarMultiEndpointPartition && graph.unattribCount[n.Name] >= 2) {
			affectedNames = append(affectedNames, n.Name)
		}
		if inDeg >= ciliumGrayFailureInDegreeThreshold {
			outlierNodes = append(outlierNodes, n)
		}
	}

	// Hard Abort / Partition Breaker: >20% of the Ready worker fleet shows
	// unreachable triangulation -> abort all taint/cordon actions and escalate.
	if len(affectedNames)*100 > readyCount*ciliumGrayFailureMaxAffectedPct {
		slices.Sort(affectedNames)
		g.failureSince.Clear()
		g.recoverySince.Clear()
		ciliumGrayFailurePartitionGauge.Set(1)
		ciliumGrayFailureActionsTotal.WithLabelValues("cluster", "partition_abort").Inc()

		summary := fmt.Sprintf("Cilium dataplane partition detected across %d/%d Ready workers (>%d%% threshold: %s) — hard-aborting gray-failure taint/cordon actions",
			len(affectedNames), readyCount, ciliumGrayFailureMaxAffectedPct, strings.Join(affectedNames, ","))
		sc.Report.Find(summary)
		sc.Log.Info("HARD ABORT: "+summary,
			"affected", affectedNames, "readyWorkers", readyCount)

		probefw.EmitWarningDeduped(ctx, sc.Deps.CS, sc.Log, &g.eventCooldown,
			"cilium.dataplane.partition", ciliumGrayFailureEventCooldown, now,
			k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       "kube-system",
				},
				Reason:            ciliumGrayFailureEventPartition,
				Note:              summary,
				ReportingInstance: CheckNameCiliumDatapathMapGuard,
				Now:               now,
			})

		heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameCiliumDatapathMapGuard,
			Severity:          "critical",
			GuardrailReason:   "cilium_dataplane_partition_abort",
			TargetKind:        "Cluster",
			TargetName:        "cilium-dataplane",
			EvidenceSummary:   summary,
			ManualRunbookHint: "Investigate switch/TOR/backbone or cluster-wide Cilium CNI mesh partition; single-node gray-failure taint/cordon actions were hard-aborted.",
		})

		recordGrayFailureShedGauges(ctx, &shedRep, nodes)
		return
	}

	ciliumGrayFailurePartitionGauge.Set(0)

	liveFail := make(map[string]bool, len(outlierNodes))
	liveRecover := make(map[string]bool)
	var recoverCandidates []*corev1.Node
	var staleStamps []*corev1.Node
	nodesDirty := false

	outlierSet := make(map[string]bool, len(outlierNodes))
	for _, n := range outlierNodes {
		outlierSet[n.Name] = true
	}

	for _, n := range graph.readyWorkers {
		inDeg := graph.inDegree[n.Name]
		outDeg := graph.outDegree[n.Name]
		unattribOut := graph.unattribOutDegree[n.Name]

		if outlierSet[n.Name] {
			liveFail[n.Name] = true
			g.recoverySince.Forget(n.Name)

			firstSeen, _ := g.failureSince.Observe(n.Name, now)
			age := now.Sub(firstSeen)

			grayRep.Flag(ciliumGrayFailureGauge, n.Name, []string{n.Name})
			detail := fmt.Sprintf("cilium dataplane gray failure on %s (inDegree=%.2f, outDegree=%.2f, age=%s)",
				n.Name, inDeg, max(outDeg, unattribOut), age.Round(time.Second))
			sc.Report.Find(detail)

			probefw.EmitWarningDeduped(ctx, sc.Deps.CS, sc.Log, &g.eventCooldown,
				"cilium.dataplane.gray."+n.Name, ciliumGrayFailureEventCooldown, now,
				k8sevents.WarningEvent{
					Namespace: metav1.NamespaceDefault,
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Node",
						Name:       n.Name,
						UID:        n.UID,
					},
					Reason:            ciliumGrayFailureEventDetected,
					Note:              detail,
					ReportingInstance: CheckNameCiliumDatapathMapGuard,
					Now:               now,
				})

			if g.healEnabled && age >= ciliumGrayFailureTaintMinAge && !kube.HasTaint(n.Spec.Taints, ciliumGrayFailureTaintKey) {
				if g.taintWorkerNode(ctx, sc, n, inDeg, age, now) {
					nodesDirty = true
				}
			} else if g.healEnabled && age >= ciliumGrayFailureCordonMinAge && kube.HasTaint(n.Spec.Taints, ciliumGrayFailureTaintKey) && !n.Spec.Unschedulable {
				if g.cordonWorkerNode(ctx, sc, n, inDeg, age, now) {
					nodesDirty = true
				}
			}
			continue
		}

		// Not an outlier (`inDegree < 0.60`): reset onset timer.
		hasRemediated := hasGrayFailureRemediation(ctx, n)
		if !hasRemediated {
			if !n.Spec.Unschedulable && kube.EffectiveAnno(ctx, n, kube.AnnoPreCordonedBy) == ciliumGrayFailurePreCordonedValue {
				staleStamps = append(staleStamps, n)
			}
			continue
		}

		if inDeg == 0 && outDeg == 0 && unattribOut == 0 {
			liveRecover[n.Name] = true
			recFirst, _ := g.recoverySince.Observe(n.Name, now)
			if now.Sub(recFirst) >= ciliumGrayFailureRecoverMinAge {
				recoverCandidates = append(recoverCandidates, n)
			}
		}
	}

	g.failureSince.Prune(func(k string) bool { return liveFail[k] })
	g.recoverySince.Prune(func(k string) bool { return liveRecover[k] })

	if len(staleStamps) > 0 && g.clearStalePrecordonStamps(ctx, sc, staleStamps, now) {
		nodesDirty = true
	}

	if len(recoverCandidates) > 0 {
		if g.recoverNodes(ctx, sc, nodes, recoverCandidates, now) {
			nodesDirty = true
		}
	}

	if nodesDirty {
		sc.Deps.InvalidateNodes(ctx)
		if updated, uerr := sc.Deps.AllNodes(ctx); uerr == nil {
			nodes = updated
		}
	}
	recordGrayFailureShedGauges(ctx, &shedRep, nodes)
}

func hasGrayFailureRemediation(ctx context.Context, n *corev1.Node) bool {
	if kube.HasTaint(n.Spec.Taints, ciliumGrayFailureTaintKey) {
		return true
	}
	return n.Spec.Unschedulable && kube.EffectiveAnno(ctx, n, kube.AnnoPreCordonedBy) == ciliumGrayFailurePreCordonedValue
}

func recordGrayFailureShedGauges(ctx context.Context, shedRep *probefw.SweepReport, nodes []corev1.Node) {
	for i := range nodes {
		n := &nodes[i]
		if !kube.IsWorkerNode(n) {
			continue
		}
		switch {
		case n.Spec.Unschedulable && kube.EffectiveAnno(ctx, n, kube.AnnoPreCordonedBy) == ciliumGrayFailurePreCordonedValue:
			shedRep.Flag(ciliumGrayFailureShedGauge, n.Name+"/cordoned", []string{n.Name, "cordoned"})
		case kube.HasTaint(n.Spec.Taints, ciliumGrayFailureTaintKey):
			shedRep.Flag(ciliumGrayFailureShedGauge, n.Name+"/tainted", []string{n.Name, "tainted"})
		}
	}
}

func (g *ciliumDataplaneGrayFailure) taintWorkerNode(
	ctx context.Context,
	sc *probefw.SweepContext,
	n *corev1.Node,
	inDeg float64,
	age time.Duration,
	now time.Time,
) bool {
	if sc.Deps.CS == nil {
		return false
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCiliumDatapathMapGuard)
	healKey := probefw.SelfHealKey(CheckNameCiliumDatapathMapGuard, "gray-failure-taint/"+n.Name)
	proceed, unverifiable := sc.Deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
		Scope:    heal.ScopeNode,
		NodeName: n.Name,
		Obj:      n,
		Action:   "taint-cilium-dataplane-gray-failure",
		Heals:    &g.heals,
		Key:      healKey,
		Cooldown: ciliumGrayFailureActionCooldown,
		Now:      now,
	})
	if unverifiable {
		sc.Deps.IncError(ctx)
		return false
	}
	if !proceed {
		return false
	}

	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            sc.Deps.CS,
		Obj:           n,
		Action:        "taint-cilium-dataplane-gray-failure",
		Now:           now,
		BudgetGranted: true,
		Policy:        sc.Deps.Policy,
	}, func(pctx context.Context) error {
		return kube.TaintNode(pctx, sc.Deps.CS, n.Name,
			ciliumGrayFailureTaintKey, ciliumGrayFailureTaintValue, corev1.TaintEffectPreferNoSchedule)
	})
	if err != nil {
		if !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			sc.Deps.IncError(ctx)
			sc.Log.Error(err, "cilium dataplane gray-failure taint failed", "node", n.Name)
		}
		return false
	}
	if !executed {
		return false
	}

	g.heals.Stamp(healKey, now)
	ciliumGrayFailureActionsTotal.WithLabelValues(n.Name, "taint").Inc()
	sc.Log.Info("TAINT: applied PreferNoSchedule taint for sustained Cilium dataplane gray failure",
		"node", n.Name, "inDegree", inDeg, "age", age.Round(time.Second))

	probefw.EmitWarningDeduped(ctx, sc.Deps.CS, sc.Log, &g.eventCooldown,
		"cilium.dataplane.taint."+n.Name, ciliumGrayFailureEventCooldown, now,
		k8sevents.WarningEvent{
			Namespace: metav1.NamespaceDefault,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       n.Name,
				UID:        n.UID,
			},
			Reason: ciliumGrayFailureEventTainted,
			Note: fmt.Sprintf("Applied %s=true:PreferNoSchedule taint on %s after %s of quorum-triangulated Cilium dataplane gray failure (inDegree=%.2f)",
				ciliumGrayFailureTaintKey, n.Name, age.Round(time.Second), inDeg),
			ReportingInstance: CheckNameCiliumDatapathMapGuard,
			Now:               now,
		})
	return true
}

func (g *ciliumDataplaneGrayFailure) cordonWorkerNode(
	ctx context.Context,
	sc *probefw.SweepContext,
	n *corev1.Node,
	inDeg float64,
	age time.Duration,
	now time.Time,
) bool {
	if sc.Deps.CS == nil || n.Spec.Unschedulable {
		return false
	}
	if ciliumNodeLocalRemediationActive(ctx, n, now) {
		sc.Log.Info("YIELD: node-host-agent local remediation in flight — cilium gray-failure cordon deferred",
			"node", n.Name)
		return false
	}

	ctx = heal.WithModuleIfUnset(ctx, CheckNameCiliumDatapathMapGuard)
	healKey := probefw.SelfHealKey(CheckNameCiliumDatapathMapGuard, "gray-failure-cordon/"+n.Name)
	proceed, unverifiable := sc.Deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
		Scope:    heal.ScopeNode,
		NodeName: n.Name,
		Obj:      n,
		Action:   "cordon-cilium-dataplane-gray-failure",
		Heals:    &g.heals,
		Key:      healKey,
		Cooldown: ciliumGrayFailureActionCooldown,
		Now:      now,
	})
	if unverifiable {
		sc.Deps.IncError(ctx)
		return false
	}
	if !proceed {
		return false
	}

	payload, merr := kube.MergePatchAnnos(map[string]any{
		kube.AnnoPreCordonedBy: ciliumGrayFailurePreCordonedValue,
	})
	if merr != nil {
		sc.Deps.RefundGrant(ctx, now)
		sc.Deps.IncError(ctx)
		sc.Log.Error(merr, "cilium gray-failure cordon patch marshal failed", "node", n.Name)
		return false
	}
	payload = append([]byte(`{"spec":{"unschedulable":true},`), payload[1:]...)

	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            sc.Deps.CS,
		Obj:           n,
		Action:        "cordon-cilium-dataplane-gray-failure",
		Now:           now,
		BudgetGranted: true,
		Policy:        sc.Deps.Policy,
	}, func(pctx context.Context) error {
		_, perr := sc.Deps.CS.CoreV1().Nodes().Patch(pctx, n.Name, types.MergePatchType, payload, metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		if !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			sc.Deps.IncError(ctx)
			sc.Log.Error(err, "cilium dataplane gray-failure cordon failed", "node", n.Name)
		}
		return false
	}
	if !executed {
		return false
	}

	kube.RecordAnnoPatch(ctx, n, payload)
	g.heals.Stamp(healKey, now)
	ciliumGrayFailureActionsTotal.WithLabelValues(n.Name, "cordon").Inc()
	sc.Log.Info("CORDON: cordoned node after sustained Cilium dataplane gray failure",
		"node", n.Name, "inDegree", inDeg, "age", age.Round(time.Second))

	probefw.EmitWarningDeduped(ctx, sc.Deps.CS, sc.Log, &g.eventCooldown,
		"cilium.dataplane.cordon."+n.Name, ciliumGrayFailureEventCooldown, now,
		k8sevents.WarningEvent{
			Namespace: metav1.NamespaceDefault,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       n.Name,
				UID:        n.UID,
			},
			Reason: ciliumGrayFailureEventCordoned,
			Note: fmt.Sprintf("Cordoned node %s after %s of continuous quorum-triangulated Cilium dataplane gray failure (inDegree=%.2f)",
				n.Name, age.Round(time.Second), inDeg),
			ReportingInstance: CheckNameCiliumDatapathMapGuard,
			Now:               now,
		})
	return true
}

func (g *ciliumDataplaneGrayFailure) clearStalePrecordonStamps(
	ctx context.Context,
	sc *probefw.SweepContext,
	staleNodes []*corev1.Node,
	now time.Time,
) bool {
	if sc.Deps.CS == nil {
		return false
	}
	payload, merr := kube.MergePatchAnnos(map[string]any{
		kube.AnnoPreCordonedBy: nil,
	})
	if merr != nil {
		return false
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCiliumDatapathMapGuard)
	dirty := false
	for _, n := range staleNodes {
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     sc.Deps.CS,
			Obj:    n,
			Action: "cilium-gray-failure-clear-stale-stamp",
			Now:    now,
			Policy: sc.Deps.Policy,
		}, func(pctx context.Context) error {
			_, perr := sc.Deps.CS.CoreV1().Nodes().Patch(pctx, n.Name, types.MergePatchType, payload, metav1.PatchOptions{})
			return perr
		})
		if err == nil && executed {
			kube.RecordAnnoPatch(ctx, n, payload)
			dirty = true
		}
	}
	return dirty
}

func (g *ciliumDataplaneGrayFailure) recoverNodes(
	ctx context.Context,
	sc *probefw.SweepContext,
	nodes []corev1.Node,
	candidates []*corev1.Node,
	now time.Time,
) bool {
	if sc.Deps.CS == nil || len(candidates) == 0 {
		return false
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCiliumDatapathMapGuard)

	ds, dsErr := sc.Deps.DaemonSet(ctx, ciliumGrayFailureKuredNS, ciliumGrayFailureKuredName)
	if dsErr != nil {
		sc.Log.Info("WARN: kured DaemonSet lookup failed — deferring cilium gray-failure auto-recovery",
			"error", dsErr)
		sc.Deps.IncError(ctx)
		return false
	}
	var dsLockRaw string
	if ds != nil {
		dsLockRaw = ds.Annotations[nodecond.KuredLockAnno]
	}

	eligible := make([]string, 0, len(candidates))
	byName := make(map[string]*corev1.Node, len(candidates))
	for _, target := range candidates {
		if target == nil || target.DeletionTimestamp != nil ||
			!kube.NodeReady(target) ||
			kube.HasRemediationOrFenceTaint(target) ||
			ciliumNodeLocalRemediationActive(ctx, target, now) ||
			nodecond.EvaluateCoord(kube.EffectiveAnnos(ctx, target), ciliumNodeTaintKeys(target), now).Active ||
			ciliumKuredLockBlocksNode(dsLockRaw, target.Name) {
			sc.Log.V(1).Info("DEFER: skip cilium gray-failure auto-recovery while node not ready or remediation/coord lock active",
				"node", target.Name)
			continue
		}
		eligible = append(eligible, target.Name)
		byName[target.Name] = target
	}
	if len(eligible) == 0 {
		return false
	}
	slices.Sort(eligible)

	workerFleet, readySchedulable := heal.FleetCapacityFromNodes(nodes)
	if workerFleet == 0 {
		workerFleet = len(eligible)
		readySchedulable = len(eligible)
	}
	paceRes := g.pacer(sc.Deps).Plan(ctx, sc.Log, heal.RecoveryPaceInput{
		Eligible:         eligible,
		WorkerFleet:      workerFleet,
		ReadySchedulable: readySchedulable,
	})

	nodesDirty := false
	for _, name := range paceRes.Allowed {
		target := byName[name]
		if target == nil {
			continue
		}
		proceed, unverifiable := sc.Deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
			Key:                probefw.SelfHealKey(CheckNameCiliumDatapathMapGuard, "gray-failure-recover/"+name),
			Now:                now,
			Scope:              heal.ScopeNode,
			NodeName:           name,
			Obj:                target,
			Action:             "recover-cilium-dataplane-gray-failure",
			SkipBudget:         true,
			SkipPartitionGuard: true,
		})
		if unverifiable {
			sc.Deps.IncError(ctx)
			return nodesDirty
		}
		if !proceed {
			continue
		}

		allCleared := true
		mutated := false

		if kube.HasTaint(target.Spec.Taints, ciliumGrayFailureTaintKey) {
			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     sc.Deps.CS,
				Obj:    target,
				Action: "untaint-cilium-dataplane-gray-failure",
				Now:    now,
				Policy: sc.Deps.Policy,
			}, func(pctx context.Context) error {
				return kube.UntaintNode(pctx, sc.Deps.CS, name, ciliumGrayFailureTaintKey)
			})
			if err != nil {
				allCleared = false
				if !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
					sc.Deps.IncError(ctx)
					sc.Log.Error(err, "cilium gray-failure untaint failed", "node", name)
				}
			} else if !executed {
				allCleared = false
			} else {
				mutated = true
			}
		}

		if target.Spec.Unschedulable && kube.EffectiveAnno(ctx, target, kube.AnnoPreCordonedBy) == ciliumGrayFailurePreCordonedValue {
			payload, merr := kube.MergePatchAnnos(map[string]any{
				kube.AnnoPreCordonedBy: nil,
			})
			if merr != nil {
				allCleared = false
				sc.Deps.IncError(ctx)
				sc.Log.Error(merr, "cilium gray-failure uncordon patch marshal failed", "node", name)
			} else {
				payload = append([]byte(`{"spec":{"unschedulable":false},`), payload[1:]...)
				executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
					CS:     sc.Deps.CS,
					Obj:    target,
					Action: "uncordon-cilium-dataplane-gray-failure",
					Now:    now,
					Policy: sc.Deps.Policy,
				}, func(pctx context.Context) error {
					_, err := sc.Deps.CS.CoreV1().Nodes().Patch(pctx, name, types.MergePatchType, payload, metav1.PatchOptions{})
					return err
				})
				if perr != nil {
					allCleared = false
					if !apierrors.IsForbidden(perr) && !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) {
						sc.Deps.IncError(ctx)
						sc.Log.Error(perr, "cilium gray-failure uncordon patch failed", "node", name)
					}
				} else if !executed {
					allCleared = false
				} else {
					kube.RecordAnnoPatch(ctx, target, payload)
					mutated = true
				}
			}
		}

		if mutated {
			nodesDirty = true
		}
		if allCleared && mutated {
			g.recoverySince.Forget(name)
			g.heals.Forget(probefw.SelfHealKey(CheckNameCiliumDatapathMapGuard, "gray-failure-taint/"+name))
			g.heals.Forget(probefw.SelfHealKey(CheckNameCiliumDatapathMapGuard, "gray-failure-cordon/"+name))
			ciliumGrayFailureActionsTotal.WithLabelValues(name, "recover").Inc()
			sc.Log.Info("RECOVER: Cilium dataplane gray failure clean >=10m — untainted/uncordoned node", "node", name)

			if evErr := k8sevents.EmitNormalEvent(ctx, sc.Deps.CS, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("cilium-gray-recover", name, now),
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Node",
					Name:       name,
					UID:        target.UID,
				},
				Reason:            ciliumGrayFailureEventRecovered,
				Note:              fmt.Sprintf("Auto-recovered node %s after >=10m clean Cilium peer reachability (untainted and uncordoned)", name),
				ReportingInstance: CheckNameCiliumDatapathMapGuard,
				Now:               now,
			}); evErr != nil {
				sc.Log.Info("WARN: cilium gray-failure recovery normal event failed (RBAC?)",
					"node", name, "error", evErr)
			}
		}
	}
	return nodesDirty
}

type ciliumReachabilityGraph struct {
	readyWorkers                 []*corev1.Node
	inDegree                     map[string]float64
	outDegree                    map[string]float64
	unattribOutDegree            map[string]float64
	unattribCount                map[string]float64
	scalarPartitionSignal        bool
	scalarMultiEndpointPartition bool
}

func buildCiliumReachabilityGraph(
	samples []promq.Sample,
	nodes []corev1.Node,
	pods []corev1.Pod,
) ciliumReachabilityGraph {
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	ipToNode := make(map[string]string, len(nodes)*2)
	readyWorkerSet := make(map[string]bool, len(nodes))
	readyWorkers := make([]*corev1.Node, 0, len(nodes))

	for i := range nodes {
		n := &nodes[i]
		nodeByName[n.Name] = n
		for _, addr := range n.Status.Addresses {
			if addr.Address == "" {
				continue
			}
			switch addr.Type {
			case corev1.NodeInternalIP, corev1.NodeExternalIP, corev1.NodeHostName:
				ipToNode[addr.Address] = n.Name
			}
		}
		if n.DeletionTimestamp == nil && kube.IsWorkerNode(n) && kube.NodeReady(n) {
			readyWorkerSet[n.Name] = true
			readyWorkers = append(readyWorkers, n)
		}
	}
	slices.SortFunc(readyWorkers, func(a, b *corev1.Node) int {
		return cmp.Compare(a.Name, b.Name)
	})

	out := ciliumReachabilityGraph{
		readyWorkers:      readyWorkers,
		inDegree:          make(map[string]float64, len(readyWorkers)),
		outDegree:         make(map[string]float64, len(readyWorkers)),
		unattribOutDegree: make(map[string]float64, len(readyWorkers)),
		unattribCount:     make(map[string]float64, len(readyWorkers)),
	}
	if len(readyWorkers) < 2 {
		return out
	}

	agentPodToNode := make(map[string]string, len(pods))
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName == "" || !isCiliumAgentPod(p) {
			continue
		}
		agentPodToNode[p.Name] = p.Spec.NodeName
		agentPodToNode[p.Namespace+"/"+p.Name] = p.Spec.NodeName
	}

	inPeers := make(map[string]map[string]bool, len(readyWorkers))
	outPeers := make(map[string]map[string]bool, len(readyWorkers))
	unattribMax := make(map[string]float64, len(readyWorkers))

	hasDirectedEdges := false
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
			continue
		}
		src := extractGrayFailureSourceNode(s, nodeByName, ipToNode, agentPodToNode)
		if !readyWorkerSet[src] {
			continue
		}
		dst := extractGrayFailureTargetNode(s, nodeByName, ipToNode)
		if dst == "" {
			if s.Value > unattribMax[src] {
				unattribMax[src] = s.Value
			}
			continue
		}
		if !readyWorkerSet[dst] || src == dst {
			continue
		}
		hasDirectedEdges = true
		if inPeers[dst] == nil {
			inPeers[dst] = make(map[string]bool)
		}
		inPeers[dst][src] = true
		if outPeers[src] == nil {
			outPeers[src] = make(map[string]bool)
		}
		outPeers[src][dst] = true
	}

	peerCount := float64(len(readyWorkers) - 1)
	var scalarHighOut []string
	scalarMultiEndpoint := 0
	for _, n := range readyWorkers {
		out.inDegree[n.Name] = float64(len(inPeers[n.Name])) / peerCount
		out.outDegree[n.Name] = float64(len(outPeers[n.Name])) / peerCount
		if u := unattribMax[n.Name]; u > 0 {
			out.unattribCount[n.Name] = u
			deg := u / peerCount
			if deg > 1.0 {
				deg = 1.0
			}
			out.unattribOutDegree[n.Name] = deg
			if deg >= ciliumGrayFailureInDegreeThreshold {
				scalarHighOut = append(scalarHighOut, n.Name)
			}
			if u >= 2 {
				scalarMultiEndpoint++
			}
		}
	}

	// Stock cilium-agent exports cilium_unreachable_health_endpoints as a
	// per-agent scalar gauge with no target_node/peer label. When no directed
	// edges are present, triangulate a single isolated Ready worker if it alone
	// has unattribOut >= 0.60 and >= 60% of the remaining peers corroborate
	// with >= 1 unreachable endpoint (and <= 20% of peers report >= 2).
	if !hasDirectedEdges && len(readyWorkers) >= ciliumGrayFailureMinReadyWorkers {
		multiExceeds := scalarMultiEndpoint*100 > len(readyWorkers)*ciliumGrayFailureMaxAffectedPct
		if multiExceeds {
			out.scalarMultiEndpointPartition = true
		}
		if len(scalarHighOut) > 1 || multiExceeds {
			out.scalarPartitionSignal = true
		} else if len(scalarHighOut) == 1 {
			victim := scalarHighOut[0]
			corroborating := 0
			for _, n := range readyWorkers {
				if n.Name == victim {
					continue
				}
				if unattribMax[n.Name] >= 1 && out.unattribOutDegree[n.Name] < ciliumGrayFailureInDegreeThreshold {
					corroborating++
				}
			}
			if float64(corroborating)/peerCount >= ciliumGrayFailureInDegreeThreshold {
				out.inDegree[victim] = float64(corroborating) / peerCount
				out.outDegree[victim] = out.unattribOutDegree[victim]
				out.scalarPartitionSignal = true
			}
		}
	}
	return out
}

func extractGrayFailureSourceNode(
	s promq.Sample,
	nodeByName map[string]*corev1.Node,
	ipToNode map[string]string,
	agentPodToNode map[string]string,
) string {
	for _, raw := range []string{
		s.Label("source_node", "src_node", "reporter", "reporter_node"),
		s.Node(),
	} {
		if n := resolveGrayFailureNodeRef(raw, nodeByName, ipToNode); n != "" {
			return n
		}
	}
	if pod := strings.TrimSpace(s.Pod()); pod != "" {
		if ns := strings.TrimSpace(s.Namespace()); ns != "" {
			if n := agentPodToNode[ns+"/"+pod]; n != "" && nodeByName[n] != nil {
				return n
			}
		}
		if n := agentPodToNode[pod]; n != "" && nodeByName[n] != nil {
			return n
		}
	}
	if inst := s.Label("instance"); inst != "" {
		return resolveGrayFailureNodeRef(inst, nodeByName, ipToNode)
	}
	return ""
}

func extractGrayFailureTargetNode(
	s promq.Sample,
	nodeByName map[string]*corev1.Node,
	ipToNode map[string]string,
) string {
	raw := s.Label(
		"target_node",
		"destination_node",
		"dst_node",
		"peer_node",
		"remote_node",
		"peer",
		"target",
		"destination",
		"remote",
		"endpoint",
	)
	return resolveGrayFailureNodeRef(raw, nodeByName, ipToNode)
}

func resolveGrayFailureNodeRef(
	raw string,
	nodeByName map[string]*corev1.Node,
	ipToNode map[string]string,
) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if nodeByName[raw] != nil {
		return raw
	}
	if n := ipToNode[raw]; n != "" {
		return n
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			raw = u.Host
		}
	}
	if host, _, err := net.SplitHostPort(raw); err == nil && host != "" {
		raw = host
	}
	if nodeByName[raw] != nil {
		return raw
	}
	return ipToNode[raw]
}

func ciliumNodeLocalRemediationActive(ctx context.Context, n *corev1.Node, now time.Time) bool {
	if until, ok := kube.AnnoTimeCtx(ctx, n, nodecond.AnnoLocalRemediationUntil); ok && until.After(now) {
		return true
	}
	if c := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.CondLocalRemediation)); c != nil &&
		c.Status == corev1.ConditionTrue &&
		kube.CondHeartbeatLive(c, ciliumGrayFailureLocalRemediationLease, now) {
		return true
	}
	return false
}

func ciliumNodeTaintKeys(n *corev1.Node) []string {
	if len(n.Spec.Taints) == 0 {
		return nil
	}
	keys := make([]string, 0, len(n.Spec.Taints))
	for _, t := range n.Spec.Taints {
		keys = append(keys, t.Key)
	}
	return keys
}

func ciliumKuredLockBlocksNode(raw, nodeName string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	if strings.HasPrefix(raw, "{") {
		var lock struct {
			NodeID string `json:"nodeID,case:ignore"`
		}
		if err := json.Unmarshal([]byte(raw), &lock); err != nil || lock.NodeID == "" {
			return true
		}
		return lock.NodeID == nodeName
	}
	if strings.ContainsAny(raw, " \t\n\r\"'{}[](),:;") {
		return true
	}
	return raw == nodeName
}
