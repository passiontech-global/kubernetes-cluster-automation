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
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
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

	// Hard Abort / Partition Breaker: >20% of the Ready worker fleet (and at
	// least 2 nodes so a single failing node on a 3–4 worker cluster does not
	// false-trigger a multi-node partition abort) shows unreachable
	// triangulation -> abort all taint/cordon actions and escalate.
	if len(affectedNames) >= 2 && len(affectedNames)*100 > readyCount*ciliumGrayFailureMaxAffectedPct {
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
