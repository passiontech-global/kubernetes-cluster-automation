// cilium_ct_gc_guard.go — Wave 19 (#1) Cilium BPF Conntrack GC linear-scan
// stall detector (Adyen 2026 pattern) and bpf-lb-sock long-lived connection
// pinning posture auditor, wired into cilium-bpf-map-pressure.
//
// Detection:
//  1. PromQL histogram_quantile(0.99, sum by (node, le)
//     (rate(cilium_datapath_conntrack_gc_duration_seconds_bucket[10m]))):
//     >5s = warn, >15s = crit; correlates with recent (<=15m)
//     FailedCreatePodSandBox CNI timeout Events on the affected node.
//  2. HeavyCadence audit of kube-system/cilium-config: flags bpf-lb-sock=true
//     with bpf-lb-sock-terminate-pod-connections unset/false (and hostns-only
//     not true) on clusters running stateful/gRPC Services (CNPG, Percona, gRPC).
//
// Remediation boundary:
//   - NEVER auto-flushes CT during a live GC lock (flushing under churn
//     worsens the scan stall; active CT GC stall nodes are also excluded from
//     maybeAuthorizeCTFlush).
//   - Opt-in (NODE_AUTOMATION_CILIUM_CT_GC_TAINT_ENABLED, default false):
//     applies soft passiontech.dev/cilium-ct-gc-stall=true:PreferNoSchedule
//     taint on crit (>15s) or warn+CNI-timeout nodes, strictly gated by
//     PartitionFrozen, >=3 Ready workers, <=20% fleet cap, HealAllowed
//     (maintenance/budget/30m cooldown), TargetBreaker, and dry-run parity;
//     auto-untaints on clean recovery.
package cilium

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// EnvCiliumCTGCTaintEnabled opts into applying a soft PreferNoSchedule taint
	// on worker nodes suffering Cilium BPF CT GC linear-scan stalls (default false).
	EnvCiliumCTGCTaintEnabled = "NODE_AUTOMATION_CILIUM_CT_GC_TAINT_ENABLED"

	ciliumCTGCDurationQuery = `histogram_quantile(0.99, sum by (node, le) (rate(cilium_datapath_conntrack_gc_duration_seconds_bucket[10m])))`
	ciliumCTGCWarnSeconds   = 5.0
	ciliumCTGCCritSeconds   = 15.0

	ciliumCTGCStallTaintKey      = "passiontech.dev/cilium-ct-gc-stall"
	ciliumCTGCStallTaintVal      = "true"
	ciliumCTGCMinReadyWorkers    = 3
	ciliumCTGCMaxFleetPct        = 20
	ciliumCTGCTaintOnsetSweeps   = 2
	ciliumCTGCUntaintCleanSweeps = 2
	ciliumCTGCTaintCooldown      = 30 * time.Minute
	ciliumCTGCEventReason        = "CiliumCTGCStallDetected"
	ciliumCNITimeoutMaxAge       = 15 * time.Minute
	ciliumSockLBCfgNS            = "kube-system"
	ciliumSockLBCfgName          = "cilium-config"
	ciliumSockLBEventReason      = "CiliumSockLBPinningRisk"
	ciliumSockLBEventCooldown    = 6 * time.Hour
	ciliumCTGCWarnSeverity       = "warn"
	ciliumCTGCCritSeverity       = "crit"
	ciliumCTGCStallModuleLabel   = CheckNameCiliumBPFMapPressure
)

var (
	ciliumCTGCStallSecondsGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cilium_ct_gc_stall_seconds",
		Help: "Observed p99 Cilium BPF conntrack GC duration in seconds on stalling nodes (>5s warn, >15s crit).",
	}, []string{"node", "severity"})

	ciliumSockLBPinningRiskGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_cilium_socklb_pinning_risk",
		Help: "1 while kube-system/cilium-config enables bpf-lb-sock without bpf-lb-sock-terminate-pod-connections on a cluster running stateful or gRPC Services.",
	})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		ciliumCTGCStallSecondsGauge,
		ciliumSockLBPinningRiskGauge,
	)
}

type ciliumCTGCNodeStall struct {
	node          string
	p99Seconds    float64
	severity      string
	cniTimeouts   int
	taintEligible bool
}

// evaluateCiliumCTGCAndSockLB runs the Wave 19 Cilium CT GC stall detector and
// HeavyCadence bpf-lb-sock pinning audit. Returns the set of node names
// currently experiencing a CT GC stall so maybeAuthorizeCTFlush never flushes
// conntrack during a live GC lock.
func (c *ciliumBPFMapPressureCheck) evaluateCiliumCTGCAndSockLB(
	ctx context.Context, sc *probefw.SweepContext,
) map[string]bool {
	c.auditCiliumSockLBPinning(ctx, sc)

	var gcRep probefw.SweepReport
	stalledNodes := map[string]bool{}

	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{
			Name:     "ct_gc_duration",
			Query:    ciliumCTGCDurationQuery,
			Optional: true,
		}},
	})
	if sw.Skipped() || !sw.OK() {
		// Prom unavailable or optional query errored: carry prior CT GC series
		// without tainting or untainting blindly.
		gcRep.CarryLedgerTo(&c.ctGCEmitted, "ct gc duration promql unavailable", &sc.Report, nil)
		gcRep.Close(&c.ctGCEmitted, ciliumCTGCStallSecondsGauge.DeleteLabelValues)
		return stalledNodes
	}

	stallsByNode := map[string]*ciliumCTGCNodeStall{}
	for _, s := range sw.At(0).Samples {
		// Ignore catch-all test fixtures returning bpf_map_pressure samples.
		if s.Metric["map_name"] != "" {
			continue
		}
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= ciliumCTGCWarnSeconds {
			continue
		}
		node := s.Node()
		if node == "" {
			node = s.Label("instance")
		}
		if node == "" {
			continue
		}
		sev := ciliumCTGCWarnSeverity
		if s.Value > ciliumCTGCCritSeconds {
			sev = ciliumCTGCCritSeverity
		}
		if prev, ok := stallsByNode[node]; !ok || s.Value > prev.p99Seconds {
			stallsByNode[node] = &ciliumCTGCNodeStall{
				node:       node,
				p99Seconds: s.Value,
				severity:   sev,
			}
		}
	}

	var cniTimeoutsByNode map[string]int
	if len(stallsByNode) > 0 {
		cniTimeoutsByNode = countRecentCNISandboxTimeoutsByNode(ctx, sc)
	}

	sortedNodes := make([]string, 0, len(stallsByNode))
	for node := range stallsByNode {
		sortedNodes = append(sortedNodes, node)
		stalledNodes[node] = true
	}
	slices.Sort(sortedNodes)

	for _, node := range sortedNodes {
		st := stallsByNode[node]
		st.cniTimeouts = cniTimeoutsByNode[node]
		st.taintEligible = st.severity == ciliumCTGCCritSeverity || st.cniTimeouts > 0

		key := node + "/" + st.severity
		detail := fmt.Sprintf("cilium_ct_gc_p99=%.1fs (%s)", st.p99Seconds, st.severity)
		if st.cniTimeouts > 0 {
			detail += fmt.Sprintf(" with %d FailedCreatePodSandBox CNI timeouts", st.cniTimeouts)
		}
		gcRep.Set(ciliumCTGCStallSecondsGauge, st.p99Seconds, key, []string{node, st.severity})
		sc.Report.Find(node + ": " + detail)

		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "cilium.ct-gc."+key, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Node",
					Name:       node,
				},
				Reason: ciliumCTGCEventReason,
				Note: fmt.Sprintf("Node %s Cilium BPF conntrack GC p99=%s (threshold warn>%gs crit>%gs, FailedCreatePodSandBox CNI timeouts=%d)",
					node, fmt.Sprintf("%.1fs", st.p99Seconds), ciliumCTGCWarnSeconds, ciliumCTGCCritSeconds, st.cniTimeouts),
			})
		}

		if st.taintEligible {
			sevStr := "warning"
			if st.severity == ciliumCTGCCritSeverity {
				sevStr = "critical"
			}
			heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      ciliumCTGCStallModuleLabel,
				Severity:          sevStr,
				GuardrailReason:   "cilium_ct_gc_linear_scan_stall",
				TargetKind:        "Node",
				TargetName:        node,
				EvidenceSummary:   detail,
				ManualRunbookHint: "Inspect Cilium BPF conntrack GC interval/table size (bpf-ct-global-tcp-max / conntrack-gc-interval) and high-churn pod workloads; avoid flushing CT during an active GC lock.",
			})
		}
	}

	gcRep.Close(&c.ctGCEmitted, ciliumCTGCStallSecondsGauge.DeleteLabelValues)

	if c.ctGCTaintEnabled {
		c.reconcileCiliumCTGCTaints(ctx, sc, stallsByNode)
	}
	return stalledNodes
}

func countRecentCNISandboxTimeoutsByNode(ctx context.Context, sc *probefw.SweepContext) map[string]int {
	events, err := sc.Deps.AllEvents(ctx)
	if err != nil {
		sc.Log.V(1).Info("cilium CT GC CNI timeout event correlation skipped", "error", err)
		return nil
	}
	if len(events) == 0 {
		return nil
	}
	var podNodeByKey map[string]string
	if pods, perr := sc.Deps.AllPods(ctx); perr == nil {
		podNodeByKey = make(map[string]string, len(pods))
		for i := range pods {
			if pods[i].Spec.NodeName != "" {
				podNodeByKey[pods[i].Namespace+"/"+pods[i].Name] = pods[i].Spec.NodeName
			}
		}
	}
	cutoff := sc.Now.Add(-ciliumCNITimeoutMaxAge)
	counts := map[string]int{}
	for i := range events {
		ev := &events[i]
		if ev.Reason != "FailedCreatePodSandBox" {
			continue
		}
		ts := ciliumEventTimestamp(ev)
		if !ts.IsZero() && ts.Before(cutoff) {
			continue
		}
		msgLow := strings.ToLower(ev.Message)
		if !strings.Contains(msgLow, "timeout") && !strings.Contains(msgLow, "timed out") &&
			!strings.Contains(msgLow, "deadline exceeded") {
			continue
		}
		node := strings.TrimSpace(ev.Source.Host)
		if node == "" && ev.InvolvedObject.Kind == "Pod" && podNodeByKey != nil {
			node = podNodeByKey[ev.InvolvedObject.Namespace+"/"+ev.InvolvedObject.Name]
		}
		if node != "" {
			counts[node]++
		}
	}
	return counts
}

func ciliumEventTimestamp(ev *corev1.Event) time.Time {
	if !ev.LastTimestamp.IsZero() {
		return ev.LastTimestamp.Time
	}
	if !ev.EventTime.IsZero() {
		return ev.EventTime.Time
	}
	if !ev.FirstTimestamp.IsZero() {
		return ev.FirstTimestamp.Time
	}
	return ev.CreationTimestamp.Time
}

func (c *ciliumBPFMapPressureCheck) reconcileCiliumCTGCTaints(
	ctx context.Context, sc *probefw.SweepContext, stallsByNode map[string]*ciliumCTGCNodeStall,
) {
	if sc.Deps.CS == nil {
		return
	}
	pol := heal.ResolvePolicy(ctx, sc.Deps.Policy)
	if frozen, why := pol.PartitionFrozen(); frozen {
		sc.Log.Info("skip cilium CT GC soft taint: partition guard frozen", "reason", why)
		return
	}
	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		sc.Log.Error(err, "list nodes for cilium CT GC soft taint")
		return
	}

	// Update onset hysteresis streaks (>=2 consecutive taint-eligible sweeps).
	for node, st := range stallsByNode {
		if st != nil && st.taintEligible {
			c.ctGCStallStreaks.Hit(node)
		}
	}
	c.ctGCStallStreaks.Prune(func(node string) bool {
		st := stallsByNode[node]
		return st != nil && st.taintEligible
	})

	readyWorkers := 0
	affectedWorkers := 0
	taintEligibleWorkers := 0
	taintedClean := map[string]bool{}
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		n := &nodes[i]
		nodeByName[n.Name] = n
		if n.DeletionTimestamp != nil || kube.IsControlPlane(n) {
			continue
		}
		hasTaint := kube.HasTaint(n.Spec.Taints, ciliumCTGCStallTaintKey)
		st := stallsByNode[n.Name]
		if hasTaint && st == nil {
			taintedClean[n.Name] = true
			c.ctGCCleanStreaks.Hit(n.Name)
		}
		if kube.NodeReady(n) {
			readyWorkers++
			eligible := st != nil && st.taintEligible
			if eligible {
				taintEligibleWorkers++
			}
			// Count BOTH already-tainted nodes and newly taint-eligible nodes
			// against the <=20% fleet cap so a tainted worker dipping into the
			// 5s..15s warn band cannot free a fleet-cap slot.
			if hasTaint || eligible {
				affectedWorkers++
			}
		}
	}
	c.ctGCCleanStreaks.Prune(func(node string) bool { return taintedClean[node] })

	nodesDirty := false
	if taintEligibleWorkers > 0 {
		switch {
		case readyWorkers < ciliumCTGCMinReadyWorkers:
			sc.Log.Info("skip cilium CT GC soft taint: ready worker fleet below minimum",
				"readyWorkers", readyWorkers, "min", ciliumCTGCMinReadyWorkers)
		case affectedWorkers >= 2 && affectedWorkers*100 > readyWorkers*ciliumCTGCMaxFleetPct:
			sc.Log.Info("VETO: cilium CT GC soft taint aborted — >20% of ready worker fleet stalling or tainted",
				"affectedWorkers", affectedWorkers, "readyWorkers", readyWorkers)
			pol.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      ciliumCTGCStallModuleLabel,
				Severity:          "critical",
				GuardrailReason:   "cilium_ct_gc_fleet_cap_exceeded",
				TargetKind:        "Cluster",
				TargetName:        "cilium-ct-gc",
				EvidenceSummary:   fmt.Sprintf("%d/%d ready workers stalling/tainted on Cilium CT GC (>%d%% cap)", affectedWorkers, readyWorkers, ciliumCTGCMaxFleetPct),
				ManualRunbookHint: "Cluster-wide Cilium conntrack GC stall detected; tune Cilium conntrack-gc-interval / map sizing rather than tainting fleet.",
			})
		default:
			c.ctGCTaintHeals.PruneExpired(sc.Now, ciliumCTGCTaintCooldown)
			cands := make([]*ciliumCTGCNodeStall, 0, taintEligibleWorkers)
			for _, st := range stallsByNode {
				if st.taintEligible && c.ctGCStallStreaks.Count(st.node) >= ciliumCTGCTaintOnsetSweeps {
					cands = append(cands, st)
				}
			}
			slices.SortFunc(cands, func(a, b *ciliumCTGCNodeStall) int {
				if d := cmp.Compare(b.p99Seconds, a.p99Seconds); d != 0 {
					return d
				}
				return cmp.Compare(a.node, b.node)
			})
			for _, st := range cands {
				n := nodeByName[st.node]
				if n == nil || n.DeletionTimestamp != nil || kube.IsControlPlane(n) || !kube.NodeReady(n) {
					continue
				}
				if kube.HasTaint(n.Spec.Taints, ciliumCTGCStallTaintKey) {
					continue
				}
				healKey := CheckNameCiliumBPFMapPressure + "/ct-gc-taint/" + n.Name
				proceed, unverifiable := sc.Deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
					Scope:    heal.ScopeAny,
					NodeName: n.Name,
					Obj:      n,
					Action:   "taint-cilium-ct-gc-stall",
					Heals:    &c.ctGCTaintHeals,
					Key:      healKey,
					Cooldown: ciliumCTGCTaintCooldown,
					CS:       sc.Deps.CS,
					Dyn:      sc.Deps.Dyn,
					Now:      sc.Now,
					Policy:   sc.Deps.Policy,
				})
				if unverifiable {
					sc.Deps.IncError(ctx)
					continue
				}
				if !proceed {
					continue
				}
				targetKey := "ct-gc/" + n.Name
				if allowed, reason := sc.Deps.TryAcquireTarget(ctx, CheckNameCiliumBPFMapPressure, targetKey, sc.Now); !allowed {
					sc.Deps.RefundGrantForAction(ctx, "taint-cilium-ct-gc-stall", sc.Now)
					sc.Log.Info("DEFER: cilium CT GC soft taint target circuit open", "node", n.Name, "reason", reason)
					continue
				}
				executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
					CS:            sc.Deps.CS,
					Obj:           n,
					Action:        "taint-cilium-ct-gc-stall",
					Now:           sc.Now,
					BudgetGranted: true,
					TargetModule:  CheckNameCiliumBPFMapPressure,
					TargetKey:     targetKey,
					Policy:        sc.Deps.Policy,
				}, func(pctx context.Context) error {
					return kube.TaintNode(pctx, sc.Deps.CS, n.Name, ciliumCTGCStallTaintKey, ciliumCTGCStallTaintVal, corev1.TaintEffectPreferNoSchedule)
				})
				if perr != nil {
					if apierrors.IsForbidden(perr) {
						sc.Log.Info("SKIP: cilium CT GC soft taint forbidden (403)", "node", n.Name, "error", perr)
						continue
					}
					sc.Deps.IncError(ctx)
					sc.Log.Error(perr, "cilium CT GC soft taint failed", "node", n.Name)
					continue
				}
				if !executed {
					continue
				}
				nodesDirty = true
				c.ctGCTaintHeals.Stamp(healKey, sc.Now)
				sc.Log.Info("TAINT: node tainted PreferNoSchedule due to Cilium CT GC stall",
					"node", n.Name, "p99Seconds", st.p99Seconds)
			}
		}
	}

	// Auto-untaint nodes whose CT GC p99 has recovered cleanly for >=2 consecutive sweeps.
	for i := range nodes {
		n := &nodes[i]
		if n.DeletionTimestamp != nil || kube.IsControlPlane(n) {
			continue
		}
		if stallsByNode[n.Name] != nil {
			continue
		}
		targetKey := "ct-gc/" + n.Name
		if !kube.HasTaint(n.Spec.Taints, ciliumCTGCStallTaintKey) {
			sc.Deps.RecordTargetHealthy(ctx, CheckNameCiliumBPFMapPressure, targetKey)
			continue
		}
		if c.ctGCCleanStreaks.Count(n.Name) < ciliumCTGCUntaintCleanSweeps {
			continue
		}
		proceed, unverifiable := sc.Deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
			Scope:      heal.ScopeClusterWideOnly,
			SkipBudget: true,
			Key:        CheckNameCiliumBPFMapPressure + "/ct-gc-untaint/" + n.Name,
			Now:        sc.Now,
		})
		if unverifiable {
			sc.Deps.IncError(ctx)
			continue
		}
		if !proceed {
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     sc.Deps.CS,
			Obj:    n,
			Action: "untaint-cilium-ct-gc-stall",
			Now:    sc.Now,
			Policy: sc.Deps.Policy,
		}, func(pctx context.Context) error {
			return kube.UntaintNode(pctx, sc.Deps.CS, n.Name, ciliumCTGCStallTaintKey)
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				sc.Log.Info("SKIP: cilium CT GC untaint forbidden (403)", "node", n.Name, "error", perr)
				continue
			}
			sc.Deps.IncError(ctx)
			sc.Log.Error(perr, "cilium CT GC untaint failed", "node", n.Name)
			continue
		}
		if !executed {
			continue
		}
		nodesDirty = true
		c.ctGCCleanStreaks.Reset(n.Name)
		sc.Deps.RecordTargetHealthy(ctx, CheckNameCiliumBPFMapPressure, targetKey)
		sc.Log.Info("UNTAINT: node recovered from Cilium CT GC stall — removed PreferNoSchedule taint", "node", n.Name)
	}

	if nodesDirty {
		sc.Deps.InvalidateNodes(ctx)
	}
}

// auditCiliumSockLBPinning performs a HeavyCadence ConfigMap audit of
// kube-system/cilium-config for bpf-lb-sock=true without
// bpf-lb-sock-terminate-pod-connections=true on clusters hosting stateful or
// gRPC Services. Strictly observe-only.
func (c *ciliumBPFMapPressureCheck) auditCiliumSockLBPinning(ctx context.Context, sc *probefw.SweepContext) {
	if c.sockLBCadence.Interval <= 0 {
		c.sockLBCadence = probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: "cilium-socklb-pinning",
		}
	}
	due, cached := c.sockLBCadence.DueIn(ctx, sc.Now)
	if !due {
		if !cached.Pass && cached.Why != "" {
			sc.Report.Find(cached.Why)
		}
		return
	}

	res := probefw.Result{Pass: true}
	cm, err := sc.Deps.GetConfigMap(ctx, ciliumSockLBCfgNS, ciliumSockLBCfgName)
	switch {
	case apierrors.IsNotFound(err):
		ciliumSockLBPinningRiskGauge.Set(0)
		c.sockLBCadence.Record(sc.Now, res)
		return
	case err != nil:
		if !apierrors.IsForbidden(err) {
			sc.Log.Info("WARN: cilium-config get failed — socklb pinning audit inconclusive", "error", err)
			sc.Report.InfraErr(fmt.Errorf("get configmap %s/%s: %w", ciliumSockLBCfgNS, ciliumSockLBCfgName, err))
		}
		return
	}

	if !ciliumSockLBPinningHazardous(cm.Data) {
		ciliumSockLBPinningRiskGauge.Set(0)
		c.sockLBCadence.Record(sc.Now, res)
		return
	}

	svcs, serr := sc.Deps.AllServices(ctx)
	if serr != nil {
		sc.Report.InfraErr(fmt.Errorf("list services for socklb pinning audit: %w", serr))
		return
	}
	sampleSvc, hasTarget := findStatefulOrGRPCService(svcs)
	if !hasTarget {
		ciliumSockLBPinningRiskGauge.Set(0)
		c.sockLBCadence.Record(sc.Now, res)
		return
	}

	ciliumSockLBPinningRiskGauge.Set(1)
	why := fmt.Sprintf("cilium-config bpf-lb-sock=true without bpf-lb-sock-terminate-pod-connections=true (e.g. %s)", sampleSvc)
	res = probefw.Result{Pass: false, Why: why}
	sc.Report.Find(why)
	c.sockLBCadence.Record(sc.Now, res)

	c.sockLBEventCooldown.PruneExpired(sc.Now, ciliumSockLBEventCooldown)
	probefw.EmitWarningDeduped(ctx, sc.Deps.CS, sc.Log, &c.sockLBEventCooldown,
		probefw.SelfHealKey(CheckNameCiliumBPFMapPressure, "socklb-pinning"),
		ciliumSockLBEventCooldown, sc.Now, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("cilium-socklb-pinning", ciliumSockLBCfgName, sc.Now),
			Namespace: ciliumSockLBCfgNS,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "ConfigMap",
				Namespace:  ciliumSockLBCfgNS,
				Name:       ciliumSockLBCfgName,
				UID:        cm.UID,
			},
			Reason: ciliumSockLBEventReason,
			Note: fmt.Sprintf("kube-system/cilium-config enables bpf-lb-sock=true without bpf-lb-sock-terminate-pod-connections=true while stateful/gRPC Services (e.g. %s) exist; long-lived connections can stay pinned to terminated backends after failover",
				sampleSvc),
			ReportingInstance: CheckNameCiliumBPFMapPressure,
		})
}

func ciliumSockLBPinningHazardous(data map[string]string) bool {
	if data["bpf-lb-sock"] != "true" {
		return false
	}
	if data["bpf-lb-sock-hostns-only"] == "true" {
		return false
	}
	return data["bpf-lb-sock-terminate-pod-connections"] != "true"
}

func findStatefulOrGRPCService(svcs []corev1.Service) (string, bool) {
	var best string
	for i := range svcs {
		svc := &svcs[i]
		if svc.DeletionTimestamp != nil || svc.Spec.Type == corev1.ServiceTypeExternalName {
			continue
		}
		if isStatefulOrGRPCService(svc) {
			cand := svc.Namespace + "/" + svc.Name
			if best == "" || cand < best {
				best = cand
			}
		}
	}
	return best, best != ""
}

func isStatefulOrGRPCService(svc *corev1.Service) bool {
	if svc.Labels["cnpg.io/cluster"] != "" ||
		strings.HasSuffix(svc.Name, "-rw") ||
		strings.HasSuffix(svc.Name, "-r") ||
		strings.HasSuffix(svc.Name, "-pgbouncer") ||
		strings.HasSuffix(svc.Name, "-haproxy") ||
		strings.HasSuffix(svc.Name, "-pxc") {
		return true
	}
	if svc.Labels["app.kubernetes.io/managed-by"] == "percona-xtradb-cluster-operator" ||
		svc.Labels["app.kubernetes.io/managed-by"] == "percona-postgresql-operator" {
		return true
	}
	for _, p := range svc.Spec.Ports {
		if strings.Contains(strings.ToLower(p.Name), "grpc") {
			return true
		}
		if p.AppProtocol != nil && strings.Contains(strings.ToLower(*p.AppProtocol), "grpc") {
			return true
		}
	}
	return false
}
