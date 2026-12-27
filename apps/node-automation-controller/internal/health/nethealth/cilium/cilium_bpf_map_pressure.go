// cilium_bpf_map_pressure.go — the cilium-bpf-map-pressure check
// (cilium-bpf-map-pressure): Prometheus max by (node, map_name)
// (cilium_bpf_map_pressure) above the fill threshold means a BPF
// map is approaching max_entries — a full map blackholes the
// traffic class it serves (conntrack full = all new flows
// dropped).
package cilium

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	ciliumBPFMapPressureDefault = 0.85

	// EnvCiliumCTFlushEnabled opts in to fleet-gated Node annotation
	// stamping (nodecond.AnnoCiliumCTFlushUntil) for sustained high CT map
	// pressure. Off by default; opt-in fleet-wide safety first.
	EnvCiliumCTFlushEnabled        = "NODE_AUTOMATION_CILIUM_CT_FLUSH_ENABLED"
	ciliumCTFlushPressureThreshold = 0.90
	ciliumCTFlushSustainedSweeps   = 2
	ciliumCTFlushCooldown          = time.Hour
	ciliumCTFlushTTL               = 10 * time.Minute
	ciliumCTFlushMinHealthyPct     = 80
	ciliumCTFlushEventReason       = "CiliumCTFlushAuthorized"

	// Cilium Service ID uint16 65,535 ceiling (cilium#38727): warn at >=75%
	// (49,150 frontends) and critically escalate at >=90% (58,980 frontends).
	ciliumServiceIDLimit         = int(math.MaxUint16) // 65,535
	ciliumServiceIDWarnCount     = 49150
	ciliumServiceIDCriticalCount = 58980
	ciliumServiceIDEventReason   = "CiliumServiceIDPressure"
)

type ciliumBPFMapPressureCheck struct {
	thresholdStr        string
	ctFlushEnabled      bool
	ctGCTaintEnabled    bool
	ctStreaks           state.StreakLedger
	ctHeals             state.CooldownSet
	ctGCEmitted         state.GaugeLedger[string]
	ctGCStallStreaks    state.StreakLedger
	ctGCCleanStreaks    state.StreakLedger
	ctGCTaintHeals      state.CooldownSet
	sockLBCadence       probefw.HeavyCadence
	sockLBEventCooldown state.CooldownSet
}

// NewCiliumBPFMapPressureCheck builds the cilium-bpf-map-pressure check.
func NewCiliumBPFMapPressureCheck(d *probefw.Deps) probefw.Check {
	threshold := envx.GetenvFloat("CILIUM_BPF_MAP_PRESSURE_THRESHOLD", ciliumBPFMapPressureDefault)
	if threshold <= 0 {
		threshold = ciliumBPFMapPressureDefault
	}
	thresholdStr := strconv.FormatFloat(threshold, 'f', -1, 64)
	c := &ciliumBPFMapPressureCheck{
		thresholdStr:     thresholdStr,
		ctFlushEnabled:   envx.Gate(EnvCiliumCTFlushEnabled, false),
		ctGCTaintEnabled: envx.Gate(EnvCiliumCTGCTaintEnabled, false),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameCiliumBPFMapPressure,
		Gauge:         ciliumBPFMapPressureGauge,
		WhyPrefix:     fmt.Sprintf("cilium_bpf_map_pressure>%s: ", thresholdStr),
		EventCooldown: 30 * time.Minute,
		EventMaxSweep: 20,
		Run:           c.run,
	})
}

const (
	CheckNameCiliumBPFMapPressure = "cilium-bpf-map-pressure"
)

var (
	// cilium-bpf-map-pressure — Cilium BPF map fill ratio per node/map.
	ciliumBPFMapPressureGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cilium_bpf_map_pressure",
		Help: "Cilium BPF map fill ratio (used/max) per node and map_name — cilium-bpf-map-pressure.",
	}, []string{"node", "map_name"})

	// node_automation_cilium_service_id_pressure — fraction of Cilium's uint16
	// 65,535 Service ID limit consumed by cluster-wide active Service frontends
	// (cilium#38727).
	ciliumServiceIDPressureGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_cilium_service_id_pressure",
		Help: "Fraction of Cilium's uint16 65,535 Service ID limit consumed by active cluster Service frontends.",
	})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		ciliumBPFMapPressureGauge,
		ciliumServiceIDPressureGauge,
	)
}

// checkCiliumBPFMapPressure queries Prometheus for BPF maps whose fill
// ratio exceeds the threshold — a map at max_entries drops the traffic
// class it serves silently (full conntrack = every new flow refused).
// Prometheus-unreachable is inconclusive (http-content-check already
// owns Prometheus liveness) — the check passes with a WARN, never a
// false FAIL.
func (c *ciliumBPFMapPressureCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	if !ciliumClusterPresent(ctx, sc.Deps) {
		ciliumServiceIDPressureGauge.Set(0)
		ciliumSockLBPinningRiskGauge.Set(0)
		var gcRep probefw.SweepReport
		gcRep.Close(&c.ctGCEmitted, ciliumCTGCStallSecondsGauge.DeleteLabelValues)
		return sc.Finish()
	}
	checkCiliumServiceIDPressure(ctx, sc)
	c.gcExpiredCTFlushAnnotations(ctx, sc)
	ctGCStalled := c.evaluateCiliumCTGCAndSockLB(ctx, sc)

	query := `max by (node, map_name) (cilium_bpf_map_pressure) > ` + c.thresholdStr
	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{Name: "bpf_map_pressure", Query: query}},
	})
	if sw.Skipped() {
		epErr := sw.Err
		if epErr == nil {
			epErr = errors.New("prometheus unconfigured")
		}
		sc.Log.Info("WARN: cilium bpf map pressure endpoint unavailable — check inconclusive",
			"error", epErr)
		sc.Report.InfraErr(fmt.Errorf("cilium bpf map pressure endpoint: %w", epErr))
		for k, lv := range sc.Last() {
			sc.Report.Carry(k, lv)
		}
		return sc.Finish()
	}
	if !sw.OK() {
		sc.Log.Info("WARN: cilium bpf map pressure query failed — check inconclusive",
			"error", sw.Err)
		// Inconclusive, not clean: carry the held series AND report
		// the infra error — Pass:true here would claim healthy while
		// a red gauge stays live.
		sc.Report.InfraErr(fmt.Errorf("cilium bpf map pressure query: %w", sw.Err))
		for k, lv := range sc.Last() {
			sc.Report.Carry(k, lv)
		}
	} else {
		ctPressured := make(map[string]float64)
		for _, s := range sw.At(0).Samples {
			node := s.Node()
			if node == "" {
				node = s.Label("instance")
			}
			mapName := s.Metric["map_name"]
			if node == "" || mapName == "" {
				continue
			}
			sc.Set(s.Value, node+"/"+mapName, node, mapName)
			sc.Report.Find(fmt.Sprintf("%s/%s=%.2f", node, mapName, s.Value))
			if isCiliumCTMapName(mapName) && s.Value >= ciliumCTFlushPressureThreshold && !ctGCStalled[node] {
				if prev, ok := ctPressured[node]; !ok || s.Value > prev {
					ctPressured[node] = s.Value
				}
			}
		}
		c.maybeAuthorizeCTFlush(ctx, sc, ctPressured)
	}
	return sc.Finish()
}

func isCiliumCTMapName(mapName string) bool {
	lower := strings.ToLower(strings.TrimSpace(mapName))
	return strings.HasPrefix(lower, "ct") || strings.Contains(lower, "_ct")
}

func (c *ciliumBPFMapPressureCheck) maybeAuthorizeCTFlush(ctx context.Context, sc *probefw.SweepContext, ctPressured map[string]float64) {
	if !c.ctFlushEnabled {
		c.ctStreaks.Clear()
		return
	}

	c.ctStreaks.Prune(func(node string) bool {
		_, ok := ctPressured[node]
		return ok
	})
	if len(ctPressured) == 0 {
		return
	}

	var ctInsertFailed map[string]bool
	swDrop := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{
			Name:  "ct_map_insert_failed",
			Query: `max by (node) (increase(cilium_drop_count_total{reason=~"CT_MAP_INSERT_FAILED|.*Conntrack.*"}[10m])) > 0`,
		}},
	})
	if swDrop.OK() {
		for _, s := range swDrop.At(0).Samples {
			// Ignore bpf_map_pressure samples echoed by catch-all test Prom mocks.
			if s.Metric["map_name"] != "" || s.Value <= 0 {
				continue
			}
			node := s.Node()
			if node == "" {
				node = s.Label("instance")
			}
			if node != "" {
				if ctInsertFailed == nil {
					ctInsertFailed = make(map[string]bool)
				}
				ctInsertFailed[node] = true
			}
		}
	}

	var candidates []string
	for node := range ctPressured {
		streak := c.ctStreaks.Hit(node)
		if streak >= ciliumCTFlushSustainedSweeps || ctInsertFailed[node] {
			candidates = append(candidates, node)
		}
	}
	if len(candidates) == 0 {
		return
	}
	slices.SortFunc(candidates, func(a, b string) int {
		if d := cmp.Compare(ctPressured[b], ctPressured[a]); d != 0 {
			return d
		}
		return cmp.Compare(a, b)
	})

	pol := heal.ResolvePolicy(ctx, sc.Deps.Policy)
	if frozen, why := pol.PartitionFrozen(); frozen {
		sc.Log.Info("skip cilium CT flush authorization: partition guard frozen", "reason", why)
		return
	}
	if sc.Deps.CS == nil {
		return
	}
	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		sc.Log.Error(err, "list nodes for cilium CT flush authorization")
		return
	}
	if len(nodes) == 0 {
		return
	}
	healthyNodes := 0
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		n := &nodes[i]
		nodeByName[n.Name] = n
		if kube.NodeReady(n) && !n.Spec.Unschedulable && !kube.HasRemediationOrOutOfServiceTaint(n) {
			healthyNodes++
		}
	}
	if healthyNodes*100 < len(nodes)*ciliumCTFlushMinHealthyPct {
		sc.Log.Info("skip cilium CT flush authorization: fleet healthy ratio below minimum",
			"healthy", healthyNodes, "total", len(nodes), "minPct", ciliumCTFlushMinHealthyPct)
		return
	}

	c.ctHeals.PruneExpired(sc.Now, ciliumCTFlushCooldown)

	for _, nodeName := range candidates {
		n := nodeByName[nodeName]
		if n == nil || !kube.NodeReady(n) || n.Spec.Unschedulable || kube.HasRemediationOrOutOfServiceTaint(n) {
			continue
		}
		if untilTS, ok := kube.AnnoTimeCtx(ctx, n, nodecond.AnnoCiliumCTFlushUntil); ok && sc.Now.Before(untilTS) {
			continue
		}
		proceed, unverifiable := sc.Deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
			Scope:    heal.ScopeAny,
			NodeName: n.Name,
			Obj:      n,
			Heals:    &c.ctHeals,
			Key:      "ct-flush/" + n.Name,
			Cooldown: ciliumCTFlushCooldown,
			CS:       sc.Deps.CS,
			Dyn:      sc.Deps.Dyn,
			Now:      sc.Now,
			Policy:   sc.Deps.Policy,
		})
		if unverifiable {
			sc.Deps.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}

		until := sc.Now.UTC().Add(ciliumCTFlushTTL).Format(time.RFC3339)
		patchBytes, merr := kube.MergePatchAnnos(map[string]any{
			nodecond.AnnoCiliumCTFlushUntil: until,
		})
		if merr != nil {
			sc.Deps.RefundGrant(ctx, sc.Now)
			return
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            sc.Deps.CS,
			Obj:           n,
			Action:        "cilium_ct_flush_authorize",
			Now:           sc.Now,
			BudgetGranted: true,
			Policy:        sc.Deps.Policy,
		}, func(patchCtx context.Context) error {
			_, patchErr := sc.Deps.CS.CoreV1().Nodes().Patch(patchCtx, n.Name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
			return patchErr
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) || apierrors.IsNotFound(perr) || apierrors.IsConflict(perr) {
				sc.Log.Info("WARN: cilium CT flush authorization skipped", "node", n.Name, "error", perr)
				return
			}
			sc.Deps.IncError(ctx)
			sc.Log.Error(perr, "patch node for cilium CT flush authorization", "node", n.Name)
			return
		}
		if !executed {
			return
		}
		probefw.MergeAnnoPatchLocally(ctx, n, patchBytes)
		c.ctHeals.Stamp("ct-flush/"+n.Name, sc.Now)
		if sc.Deps.CS != nil {
			if evErr := k8sevents.EmitNormalEvent(ctx, sc.Deps.CS, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("cilium-ct-flush", n.Name, sc.Now),
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Node",
					Name:       n.Name,
					UID:        n.UID,
				},
				Reason: ciliumCTFlushEventReason,
				Note: fmt.Sprintf("Authorized Cilium conntrack emergency flush on node %s until %s (pressure=%.2f)",
					n.Name, until, ctPressured[nodeName]),
				ReportingInstance: CheckNameCiliumBPFMapPressure,
				Now:               sc.Now,
			}); evErr != nil {
				sc.Log.Info("WARN: cilium CT flush normal event failed (RBAC?)",
					"node", n.Name, "error", evErr)
			}
		}
		// Max 1 node per sweep.
		return
	}
}

// gcExpiredCTFlushAnnotations deletes expired (or invalid) AnnoCiliumCTFlushUntil
// stamps from Nodes via merge-patch null (respecting dry-run/Policy). L1
// node-host-agent holds nodes/status RBAC only, so L3 owns metadata cleanup.
func (c *ciliumBPFMapPressureCheck) gcExpiredCTFlushAnnotations(ctx context.Context, sc *probefw.SweepContext) {
	if sc.Deps.CS == nil {
		return
	}
	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		sc.Log.V(1).Info("list nodes for cilium CT flush annotation GC skipped", "error", err)
		return
	}
	if len(nodes) == 0 {
		return
	}
	now := sc.Now
	if now.IsZero() {
		now = time.Now()
	}
	clearPatch, merr := kube.MergePatchAnnos(map[string]any{
		nodecond.AnnoCiliumCTFlushUntil: nil,
	})
	if merr != nil {
		return
	}
	for i := range nodes {
		n := &nodes[i]
		annos := kube.EffectiveAnnos(ctx, n)
		raw, has := annos[nodecond.AnnoCiliumCTFlushUntil]
		if !has {
			continue
		}
		if until, valid := kube.ParseAnnoTime(raw); valid && until.After(now) {
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     sc.Deps.CS,
			Obj:    n,
			Action: "cilium_ct_flush_gc",
			Now:    now,
			Policy: sc.Deps.Policy,
		}, func(patchCtx context.Context) error {
			_, patchErr := sc.Deps.CS.CoreV1().Nodes().Patch(patchCtx, n.Name, types.MergePatchType, clearPatch, metav1.PatchOptions{})
			return patchErr
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) || apierrors.IsNotFound(perr) {
				sc.Log.Info("WARN: cilium CT flush annotation GC skipped", "node", n.Name, "error", perr)
				continue
			}
			sc.Log.Error(perr, "GC expired cilium CT flush annotation", "node", n.Name)
			continue
		}
		if executed {
			probefw.MergeAnnoPatchLocally(ctx, n, clearPatch)
		}
	}
}

func checkCiliumServiceIDPressure(ctx context.Context, sc *probefw.SweepContext) {
	svcs, err := sc.Deps.AllServices(ctx)
	if err != nil {
		sc.Report.InfraErr(fmt.Errorf("list services for service ID pressure: %w", err))
		return
	}
	frontends := ciliumServiceFrontendCount(svcs)
	ratio := float64(frontends) / float64(ciliumServiceIDLimit)
	ciliumServiceIDPressureGauge.Set(ratio)

	if frontends < ciliumServiceIDWarnCount {
		return
	}

	severity := "warning"
	thresholdDesc := fmt.Sprintf("warning >=%d (75%%)", ciliumServiceIDWarnCount)
	if frontends >= ciliumServiceIDCriticalCount {
		severity = "critical"
		thresholdDesc = fmt.Sprintf("critical >=%d (90%%)", ciliumServiceIDCriticalCount)
	}
	detail := fmt.Sprintf("cilium_service_id_pressure=%d/%d (%.1f%%, %s)",
		frontends, ciliumServiceIDLimit, ratio*100, thresholdDesc)
	sc.Report.Find(detail)

	if sc.Events != nil && !sc.Events.Capped() {
		sc.Events.Emit(ctx, "cilium.service-id."+severity, k8sevents.WarningEvent{
			Namespace: metav1.NamespaceDefault,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Namespace",
				Name:       "kube-system",
			},
			Reason: ciliumServiceIDEventReason,
			Note: fmt.Sprintf("Cluster-wide Cilium Service frontend count %d/%d (%.1f%%) hits %s of uint16 65,535 limit (cilium#38727)",
				frontends, ciliumServiceIDLimit, ratio*100, thresholdDesc),
		})
	}

	if frontends >= ciliumServiceIDCriticalCount {
		heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameCiliumBPFMapPressure,
			Severity:          "critical",
			GuardrailReason:   "cilium_service_id_ceiling_critical",
			TargetKind:        "Cluster",
			TargetName:        "cilium-services",
			EvidenceSummary:   detail,
			ManualRunbookHint: "Prune unused Services/ServicePorts or ExternalIPs/LoadBalancer ingresses immediately; exceeding 65,535 Service IDs overflows Cilium uint16 BPF service map IDs (cilium#38727).",
		})
	}
}

func ciliumServiceFrontendCount(svcs []corev1.Service) int {
	total := 0
	for i := range svcs {
		svc := &svcs[i]
		if svc.DeletionTimestamp != nil || svc.Spec.Type == corev1.ServiceTypeExternalName {
			continue
		}
		ports := len(svc.Spec.Ports)
		if ports == 0 {
			continue
		}

		clusterIPs := 0
		if len(svc.Spec.ClusterIPs) > 0 {
			for _, ip := range svc.Spec.ClusterIPs {
				if ip != "" && ip != corev1.ClusterIPNone {
					clusterIPs++
				}
			}
		} else if svc.Spec.ClusterIP != "" && svc.Spec.ClusterIP != corev1.ClusterIPNone {
			clusterIPs = 1
		}

		extIPs := len(svc.Spec.ExternalIPs)
		nodePorts := 0
		for _, p := range svc.Spec.Ports {
			if p.NodePort > 0 {
				nodePorts++
			}
		}
		if nodePorts == 0 && svc.Spec.Type == corev1.ServiceTypeNodePort {
			nodePorts = ports
		}

		lbIngresses := 0
		for _, ing := range svc.Status.LoadBalancer.Ingress {
			if ing.IP != "" || ing.Hostname != "" {
				lbIngresses++
			}
		}

		total += (clusterIPs+extIPs+lbIngresses)*ports + nodePorts
	}
	return total
}
