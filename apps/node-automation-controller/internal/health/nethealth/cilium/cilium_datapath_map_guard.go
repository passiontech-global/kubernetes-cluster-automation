// cilium_datapath_map_guard.go — the cilium-datapath-map-guard check:
// a cilium-agent can stay process-alive while its datapath silently
// degrades — BPF map update failures (policy/identity maps
// desyncing), endpoint regeneration failures (pods running stale
// programs), unreachable health endpoints (the agent's own
// connectivity probe failing), and drops stamped "Invalid identity"
// or "Unknown L3 target address" (stale ipcache entries dropping
// legitimate traffic — the classic post-mortem shape where the
// datapath lies while every readiness probe stays green). Each
// signature is a Prometheus query; any breached one emits
// node_automation_cilium_datapath_degraded{reason} and fails the
// check.
package cilium

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameCiliumDatapathMapGuard is the registry check name for cilium-datapath-map-guard.
	CheckNameCiliumDatapathMapGuard = "cilium-datapath-map-guard"

	// EnvCiliumDatapathHealEnabled opts into graceful single-node cilium-agent
	// pod restart when sustained single-worker datapath errors occur.
	EnvCiliumDatapathHealEnabled = "NODE_AUTOMATION_CILIUM_DATAPATH_HEAL_ENABLED"

	ciliumDatapathSustainedSweeps = 3
	ciliumDatapathMaxPctNodes     = 15
	ciliumDatapathHealCooldown    = 1 * time.Hour
	ciliumDatapathEventCooldown   = 30 * time.Minute
	ciliumDatapathMaxEventsSweep  = 20
	ciliumDatapathEventVeto       = "CiliumDatapathHealVetoed"
	ciliumDatapathEventSoleVIP    = "CiliumDatapathSoleVIPVeto"
	ciliumDatapathEventHealed     = "CiliumDatapathAgentRestarted"
)

type ciliumDatapathGuard struct {
	healEnabled     bool
	datapathStreaks state.StreakLedger
	grayFailure     *ciliumDataplaneGrayFailure
}

// NewCiliumDatapathMapGuardCheck builds the
// cilium-datapath-map-guard check, resolving
// NODE_AUTOMATION_CILIUM_DATAPATH_HEAL_ENABLED (default false) once at construction.
func NewCiliumDatapathMapGuardCheck(d *probefw.Deps) probefw.Check {
	chk := &ciliumDatapathGuard{
		healEnabled: envx.Gate(EnvCiliumDatapathHealEnabled, false),
		grayFailure: newCiliumDataplaneGrayFailure(d),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameCiliumDatapathMapGuard,
		Gauge:         ciliumDatapathDegradedGauge,
		WhyPrefix:     "cilium datapath degraded: ",
		EventCooldown: ciliumDatapathEventCooldown,
		EventMaxSweep: ciliumDatapathMaxEventsSweep,
		Run:           chk.run,
	})
}

// ciliumDatapathQueries is the degraded-signature table: each reason
// is the gauge label value, the query is a Prometheus instant query
// whose non-empty result means the signature is live (the >threshold
// comparison rides inside the query, same convention as
// cilium-bpf-map-pressure).
var ciliumDatapathQueries = []struct {
	reason string
	query  string
	desc   string
}{
	{"bpf_map_ops_fail",
		`sum by (node) (rate(cilium_bpf_map_ops_total{outcome="fail"}[5m])) > 0`,
		"BPF map operations failing"},
	{"endpoint_regeneration_fail",
		`sum by (node) (rate(cilium_endpoint_regeneration_total{outcome="fail"}[5m])) > 0`,
		"endpoint regenerations failing"},
	{"unreachable_health_endpoints",
		`sum(cilium_unreachable_health_endpoints) > 0`,
		"cilium health endpoints unreachable"},
}

var (
	// natCTReasonRe enforces word-boundary matching so unrelated
	// substrings ("select", "packet", "rejected", "sctp", "direction")
	// never trigger nat_ct_map_exhaustion.
	natCTReasonRe = regexp.MustCompile(`(?i)\b(nat|snat|ct|conntrack)\b`)

	// cilium-datapath-map-guard — 1 while a datapath-degraded
	// signature is live, by reason.
	ciliumDatapathDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cilium_datapath_degraded",
		Help: "1 while the cilium datapath shows a degraded signature, by reason.",
	}, []string{"reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		ciliumDatapathDegradedGauge)
}

// runCiliumDatapathMapGuard runs each signature query against
// Prometheus. A query failure is inconclusive, not clear — the
// reason's last-verdict tuple is carried forward so one scrape flap
// cannot flap a live degraded series off (the carry-forward contract
// every emitted-gauge check holds).
func (c *ciliumDatapathGuard) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	last := sc.Last()

	if !ciliumClusterPresent(ctx, sc.Deps) {
		c.datapathStreaks.Clear()
		if c.grayFailure != nil {
			c.grayFailure.reset()
		}
		return sc.Finish()
	}

	// cilium_drop_count_total serves TWO signatures — merged into
	// one wire call (same metric family): sum by (node,reason) over
	// the union reason-set, then each signature re-filters rows
	// client-side with the same matchers its old standalone query
	// carried. invalid_identity_drops totals the two exact reasons
	// cluster-wide (>1); nat_ct_map_exhaustion flags any
	// (node,reason) row whose reason matches word-bounded
	// nat/snat/ct/conntrack case-insensitively (>1) — identical
	// verdicts, half the round-trips.
	queries := make([]probefw.PromSweepQuery, 0, len(ciliumDatapathQueries)+1)
	for _, q := range ciliumDatapathQueries {
		queries = append(queries, probefw.PromSweepQuery{Name: q.reason, Query: q.query, Optional: true})
	}
	queries = append(queries, probefw.PromSweepQuery{
		Name:     "drop_count",
		Query:    `sum by (node, reason) (rate(cilium_drop_count_total{reason=~"Invalid identity|Unknown L3 target address|(?i).*\\b(nat|snat|ct|conntrack)\\b.*"}[5m]))`,
		Optional: true,
	})
	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: queries,
		Limit:   4,
	})
	if sw.Skipped() {
		epErr := sw.Err
		if epErr == nil {
			epErr = errors.New("prometheus unconfigured")
		}
		for _, q := range ciliumDatapathQueries {
			sc.Report.InfraErr(epErr)
			if lv, held := last[q.reason]; held {
				sc.Report.Carry(q.reason, lv)
			}
		}
		for _, reason := range []string{"invalid_identity_drops", "nat_ct_map_exhaustion"} {
			sc.Report.InfraErr(epErr)
			if lv, held := last[reason]; held {
				sc.Report.Carry(reason, lv)
			}
		}
		checkPodAPIServerBlackhole(ctx, sc, last)
		if c.grayFailure != nil {
			c.grayFailure.handlePromUnavailable(sc, epErr)
		}
		return sc.Finish()
	}

	errorNodes := map[string]bool{}
	healTargetNodes := map[string]bool{}
	regenQueryErr := false
	mapOpsQueryErr := false

	for i, q := range ciliumDatapathQueries {
		res := sw.At(i)
		if res.Err != nil {
			if q.reason == "endpoint_regeneration_fail" {
				regenQueryErr = true
			}
			if q.reason == "bpf_map_ops_fail" {
				mapOpsQueryErr = true
			}
			sc.Log.Info("WARN: cilium datapath query failed — signature inconclusive",
				"reason", q.reason, "error", res.Err)
			sc.Report.InfraErr(res.Err)
			if lv, held := last[q.reason]; held {
				sc.Report.Carry(q.reason, lv)
			}
			continue
		}
		var positive bool
		for _, s := range res.Samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
				continue
			}
			positive = true
			if q.reason == "bpf_map_ops_fail" || q.reason == "endpoint_regeneration_fail" {
				if n := ciliumDatapathSampleNode(s); n != "" {
					errorNodes[n] = true
					if q.reason == "endpoint_regeneration_fail" {
						healTargetNodes[n] = true
					}
				}
			}
		}
		if !positive {
			continue
		}
		sc.Emit(q.reason, []string{q.reason}, fmt.Sprintf("%s (%s)", q.reason, q.desc))
	}

	dropRes := sw.At(len(ciliumDatapathQueries))
	dropSeries, dropErr := dropRes.Samples, dropRes.Err
	if dropErr != nil {
		for _, reason := range []string{"invalid_identity_drops", "nat_ct_map_exhaustion"} {
			sc.Log.Info("WARN: cilium datapath query failed — signature inconclusive",
				"reason", reason, "error", dropErr)
			sc.Report.InfraErr(dropErr)
			if lv, held := last[reason]; held {
				sc.Report.Carry(reason, lv)
			}
		}
	} else {
		identityTotal := 0.0
		idByNode := map[string]float64{}
		natBreached := false
		for _, s := range dropSeries {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
				continue
			}
			reason := s.Label("reason")
			isIdentity := reason == "Invalid identity" ||
				reason == "Unknown L3 target address"
			isNatCT := natCTReasonRe.MatchString(reason)
			if isIdentity && s.Value > 0 {
				identityTotal += s.Value
				if n := ciliumDatapathSampleNode(s); n != "" {
					idByNode[n] += s.Value
				}
			}
			if isNatCT && s.Value > 1 {
				natBreached = true
			}
		}
		if identityTotal > 1 {
			sc.Emit("invalid_identity_drops", []string{"invalid_identity_drops"},
				"invalid_identity_drops (drops from stale ipcache identities)")
			for n, val := range idByNode {
				if val > 0 {
					errorNodes[n] = true
					healTargetNodes[n] = true
				}
			}
		}
		if natBreached {
			sc.Emit("nat_ct_map_exhaustion", []string{"nat_ct_map_exhaustion"},
				"nat_ct_map_exhaustion (drops from NAT/CT map exhaustion (SNAT port or conntrack table full))")
		}
	}

	if !regenQueryErr && !mapOpsQueryErr && dropErr == nil {
		c.evaluateDatapathHeal(ctx, sc, errorNodes, healTargetNodes)
	}

	checkPodAPIServerBlackhole(ctx, sc, last)
	if c.grayFailure != nil {
		c.grayFailure.run(ctx, sc)
	}
	return sc.Finish()
}

func ciliumDatapathSampleNode(s promq.Sample) string {
	if n := strings.TrimSpace(s.Node()); n != "" {
		return n
	}
	return strings.TrimSpace(s.Label("instance"))
}

func (c *ciliumDatapathGuard) evaluateDatapathHeal(
	ctx context.Context,
	sc *probefw.SweepContext,
	errorNodes map[string]bool,
	healTargetNodes map[string]bool,
) {
	if len(errorNodes) >= 2 {
		// Correlated multi-node datapath failures indicate cluster-wide/control-plane
		// pressure rather than a wedged single cilium-agent: veto restarts and escalate.
		c.datapathStreaks.Clear()
		nodes := make([]string, 0, len(errorNodes))
		for n := range errorNodes {
			nodes = append(nodes, n)
		}
		slices.Sort(nodes)
		summary := fmt.Sprintf("Cilium datapath errors active simultaneously on %d nodes (%s) — vetoing cilium-agent restarts",
			len(nodes), strings.Join(nodes, ","))
		sc.Log.Info("VETO: multi-node cilium datapath degradation — restarting agents suppressed",
			"nodes", nodes)
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "cilium.datapath.multi-node-veto", k8sevents.WarningEvent{
				Namespace: "default",
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       "kube-system",
				},
				Reason: ciliumDatapathEventVeto,
				Note:   summary,
			})
		}
		heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameCiliumDatapathMapGuard,
			Severity:          "error",
			GuardrailReason:   "cilium_datapath_multi_node_veto",
			TargetKind:        "Cluster",
			TargetName:        "cilium-datapath",
			EvidenceSummary:   summary,
			ManualRunbookHint: "Investigate cluster-wide Cilium datapath/BPF/CRD pressure across affected nodes before restarting individual cilium-agent pods.",
		})
		return
	}

	var targetNode string
	if len(errorNodes) == 1 && len(healTargetNodes) == 1 {
		for n := range healTargetNodes {
			if errorNodes[n] {
				targetNode = n
			}
		}
	}

	if targetNode == "" {
		c.datapathStreaks.Clear()
		return
	}

	streak := c.datapathStreaks.Hit(targetNode)
	c.datapathStreaks.Prune(func(k string) bool { return k == targetNode })

	if !c.healEnabled || streak < ciliumDatapathSustainedSweeps {
		return
	}

	nodes, nerr := sc.Deps.AllNodes(ctx)
	if nerr != nil {
		sc.Log.Info("WARN: list nodes failed — skipping single-node cilium datapath heal", "error", nerr)
		return
	}
	pods, perr := sc.Deps.AllPods(ctx)
	if perr != nil {
		sc.Log.Info("WARN: list pods failed — skipping single-node cilium datapath heal", "error", perr)
		return
	}

	nodeByName := make(map[string]*corev1.Node, len(nodes))
	readyNodes := make(map[string]bool, len(nodes))
	for i := range nodes {
		n := &nodes[i]
		nodeByName[n.Name] = n
		if n.DeletionTimestamp == nil && kube.NodeReady(n) {
			readyNodes[n.Name] = true
		}
	}

	agentsByNode := ciliumAgentPodsByNode(pods)
	totalCiliumNodes := len(agentsByNode)
	if totalCiliumNodes == 0 || 100 >= ciliumDatapathMaxPctNodes*totalCiliumNodes {
		sc.Log.Info("VETO: single-node cilium datapath heal exceeds blast-radius threshold (<15% required)",
			"node", targetNode, "totalCiliumNodes", totalCiliumNodes)
		return
	}

	targetNodeObj := nodeByName[targetNode]
	if targetNodeObj == nil || targetNodeObj.DeletionTimestamp != nil ||
		!kube.NodeReady(targetNodeObj) || kube.IsControlPlane(targetNodeObj) {
		sc.Log.Info("SKIP: single-node cilium datapath heal requires Ready worker node",
			"node", targetNode)
		return
	}

	agentPod := agentsByNode[targetNode]
	if agentPod == nil || agentPod.DeletionTimestamp != nil || agentPod.Status.Phase != corev1.PodRunning {
		return
	}

	if sole, why := nodeHoldsSoleActiveVIP(ctx, sc, targetNode, readyNodes); sole {
		note := fmt.Sprintf("Vetoed cilium-agent restart on %s (%s): node holds sole active VIP announcement (%s)",
			targetNode, CheckNameCiliumDatapathMapGuard, why)
		sc.Log.Info("VETO: "+note, "node", targetNode, "reason", why)
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "cilium.datapath.sole-vip."+targetNode, k8sevents.WarningEvent{
				Namespace: agentPod.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  agentPod.Namespace,
					Name:       agentPod.Name,
					UID:        agentPod.UID,
				},
				Reason: ciliumDatapathEventSoleVIP,
				Note:   note,
			})
		}
		return
	}

	if sc.Deps.DeletePodHeal(ctx, sc.Log, probefw.PodHealOpts{
		Check:     CheckNameCiliumDatapathMapGuard,
		TargetKey: "datapath/" + targetNode,
		Pod:       agentPod,
		Cooldown:  ciliumDatapathHealCooldown,
		Now:       sc.Now,
		Scope:     heal.ScopeNode,
	}) {
		c.datapathStreaks.Reset(targetNode)
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "cilium.datapath.healed."+targetNode, k8sevents.WarningEvent{
				Namespace: agentPod.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  agentPod.Namespace,
					Name:       agentPod.Name,
					UID:        agentPod.UID,
				},
				Reason: ciliumDatapathEventHealed,
				Note: fmt.Sprintf("Gracefully deleted wedged cilium-agent pod %s/%s on worker %s after %d consecutive sweeps of datapath errors",
					agentPod.Namespace, agentPod.Name, targetNode, streak),
			})
		}
	}
}

func nodeHoldsSoleActiveVIP(
	ctx context.Context,
	sc *probefw.SweepContext,
	targetNode string,
	readyNodes map[string]bool,
) (bool, string) {
	leases, lerr := sc.Deps.AllLeases(ctx)
	if lerr != nil {
		return true, fmt.Sprintf("l2_lease_list_error: %v", lerr)
	}
	for i := range leases {
		l := &leases[i]
		if l.Namespace != "kube-system" || l.DeletionTimestamp != nil ||
			!strings.HasPrefix(l.Name, ciliumL2LeasePrefix) {
			continue
		}
		if derefString(l.Spec.HolderIdentity) != targetNode {
			continue
		}
		if l.Spec.RenewTime != nil && l.Spec.LeaseDurationSeconds != nil && *l.Spec.LeaseDurationSeconds > 0 {
			exp := l.Spec.RenewTime.Add(time.Duration(*l.Spec.LeaseDurationSeconds) * time.Second)
			if sc.Now.After(exp) {
				continue
			}
		}
		return true, "l2_lease:" + l.Name
	}

	cfgs, _, berr := sc.Deps.AllUnstructuredFirst(ctx, k8smeta.CiliumBGPNodeConfigGVRs)
	switch {
	case kube.IsCRDAbsent(berr), apierrors.IsForbidden(berr):
		return false, ""
	case berr != nil:
		return true, fmt.Sprintf("bgp_config_list_error: %v", berr)
	}

	establishedNodes := map[string]bool{}
	for i := range cfgs {
		cfg := &cfgs[i]
		nodeName := cmp.Or(cfg.GetName(), "")
		if nodeName == "" {
			continue
		}
		if !readyNodes[nodeName] && nodeName != targetNode {
			continue
		}
		instances, ok := k8smeta.NestedSlice(cfg.Object, "status", "bgpInstances")
		if !ok {
			continue
		}
		for _, instRaw := range instances {
			inst, ok := instRaw.(map[string]any)
			if !ok {
				continue
			}
			peers, ok := k8smeta.NestedSlice(inst, "peers")
			if !ok {
				continue
			}
			for _, peerRaw := range peers {
				peerMap, ok := peerRaw.(map[string]any)
				if !ok {
					continue
				}
				stateStr, _ := k8smeta.NestedString(peerMap, "sessionState")
				if strings.EqualFold(stateStr, "established") {
					establishedNodes[nodeName] = true
				}
			}
		}
	}
	if establishedNodes[targetNode] && len(establishedNodes) == 1 {
		return true, "sole_active_bgp_speaker"
	}
	return false, ""
}
