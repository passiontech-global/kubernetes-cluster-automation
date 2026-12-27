// kube_proxy_sync_guard.go — health check "kube-proxy-sync-guard":
// monitors kube-proxy rule synchronization health via PromQL and audits Services
// for >128-character nftables rule comments (<ns>/<svc>:<portname>,
// kubernetes#139515). Clean no-op on kube-proxy-less clusters (e.g. Cilium
// kube-proxy replacement) when no kube-proxy pods exist and PromQL returns empty.
//
// Emits:
//   - node_automation_kube_proxy_sync_degraded{node,reason}
//   - node_automation_kube_proxy_nft_comment_risk{namespace,service}
//
// plus deduped Warning Events.
//
// Default-ON safe remediation (opt-out NODE_AUTOMATION_KUBE_PROXY_HEAL_ENABLED,
// default true): when a kube-proxy DaemonSet pod on a Ready node has stale or
// failed sync sustained >=2 consecutive sweeps, bounces at most 1 wedged
// kube-proxy pod per sweep via DeletePodHeal (controller-owned check, 30m
// cooldown, maintenance mutex, target circuit breaker, dry-run).
//
// SYMBOL HYGIENE: package-private symbols use the kubeProxy* prefix.
package routing

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameKubeProxySyncGuard is the registry check name for
	// kube-proxy-sync-guard.
	CheckNameKubeProxySyncGuard = "kube-proxy-sync-guard"

	kubeProxyHealEnv = "NODE_AUTOMATION_KUBE_PROXY_HEAL_ENABLED"

	kubeProxyReasonSyncStale               = "sync_stale"
	kubeProxyReasonSyncSlow                = "sync_slow"
	kubeProxyReasonIptablesRestoreFailures = "iptables_restore_failures"
	kubeProxyReasonNftablesSyncFailures    = "nftables_sync_failures"
	kubeProxyReasonNFTSegfault             = "nft_segfault"
	kubeProxyReasonCNIDataplaneConflict    = "cni_dataplane_conflict"

	kubeProxyCNIConflictCond = corev1.NodeConditionType("CNIDataplaneConflict")

	kubeProxyNFTSegfaultMarker       = "failed to run nft: signal: segmentation fault"
	kubeProxyNFTSegfaultLogTailLines = int64(100)
	kubeProxyNFTSegfaultLogSinceSec  = int64(300)
	kubeProxyLogScanCooldown         = 5 * time.Minute
	kubeProxyLogScanWorkers          = 4

	// Aggregate across ip_family (dual-stack kube-proxy exports separate
	// IPv4/IPv6 series; an idle family's timestamp stays at process start
	// time while the active family syncs normally).
	kubeProxySyncStaleQuery           = `time() - max by (node, kubernetes_node, pod, exported_pod, namespace, exported_namespace, instance) (kubeproxy_sync_proxy_rules_last_timestamp_seconds) > 300`
	kubeProxySyncDurationQuery        = `histogram_quantile(0.99, sum by (node, kubernetes_node, pod, exported_pod, namespace, exported_namespace, instance, le) (rate(kubeproxy_sync_proxy_rules_duration_seconds_bucket[5m]))) > 30`
	kubeProxyIptablesRestoreFailQuery = `increase(kubeproxy_sync_proxy_rules_iptables_restore_failures_total[10m]) > 0`
	kubeProxyNftablesSyncFailQuery    = `increase(kubeproxy_sync_proxy_rules_nftables_sync_failures_total[10m]) > 0`

	kubeProxySyncStaleThresholdSec = 300.0
	kubeProxyDurationThresholdSec  = 30.0
	kubeProxyNFTCommentMaxLen      = 128
	kubeProxySustainedSweeps       = 2
	kubeProxyHealCooldown          = 30 * time.Minute
	kubeProxyEventCooldown         = 30 * time.Minute
	kubeProxyMaxEvents             = 20

	kubeProxyEventSyncDegraded         = "KubeProxySyncDegraded"
	kubeProxyEventNFTSegfault          = "KubeProxyNFTSegfault"
	kubeProxyEventNFTCommentRisk       = "KubeProxyNftCommentRisk"
	kubeProxyEventCNIDataplaneConflict = "CNIDataplaneConflict"
)

var (
	kubeProxySyncDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kube_proxy_sync_degraded",
		Help: "1 while a node's kube-proxy sync is stale, slow (>30s), or failing iptables/nftables rule sync.",
	}, []string{"node", "reason"})
	kubeProxyNFTCommentRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kube_proxy_nft_comment_risk",
		Help: "1 while a Service's generated nftables rule comment (<ns>/<svc>:<portname>) exceeds 128 characters (kubernetes#139515).",
	}, []string{"namespace", "service"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(kubeProxySyncDegradedGauge, kubeProxyNFTCommentRiskGauge)
}

type kubeProxyQuerySpec struct {
	query      string
	reason     string
	minValue   float64
	bounceable bool
}

var kubeProxyQueries = []kubeProxyQuerySpec{
	{
		query:      kubeProxySyncStaleQuery,
		reason:     kubeProxyReasonSyncStale,
		minValue:   0,
		bounceable: true,
	},
	{
		query:      kubeProxySyncDurationQuery,
		reason:     kubeProxyReasonSyncSlow,
		minValue:   kubeProxyDurationThresholdSec,
		bounceable: false,
	},
	{
		query:      kubeProxyIptablesRestoreFailQuery,
		reason:     kubeProxyReasonIptablesRestoreFailures,
		minValue:   0,
		bounceable: true,
	},
	{
		query:      kubeProxyNftablesSyncFailQuery,
		reason:     kubeProxyReasonNftablesSyncFailures,
		minValue:   0,
		bounceable: true,
	},
}

type kubeProxySyncGuardCheck struct {
	*probefw.Deps

	healEnabled bool

	// podLogFn is an optional test hook overriding kube.ReadPodLogText for
	// nft segfault log inspection (k8s#136786).
	podLogFn func(ctx context.Context, pod *corev1.Pod) (string, error)

	syncStreaks        state.StreakLedger
	syncEmitted        state.GaugeLedger[string]
	nftEmitted         state.GaugeLedger[string]
	lbExtIPEmitted     state.GaugeLedger[string]
	syncWarnEmitted    state.GaugeLedger[string]
	eventCooldown      state.CooldownSet
	nftLogScanCooldown state.CooldownSet
	nftSegfaultPods    state.SeenSet
}

// NewKubeProxySyncGuardCheck constructs the kube-proxy-sync-guard check backed
// by probefw.NewManagedCheck, resolving NODE_AUTOMATION_KUBE_PROXY_HEAL_ENABLED
// (default true) once at startup.
func NewKubeProxySyncGuardCheck(d *probefw.Deps) probefw.Check {
	c := &kubeProxySyncGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate(kubeProxyHealEnv, true),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameKubeProxySyncGuard,
		WhyPrefix: "kube-proxy sync degraded: ",
		Run:       c.run,
	})
}

func (c *kubeProxySyncGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	c.Deps = sc.Deps
	log := logf.FromContext(ctx)
	now := c.Now()
	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, kubeProxyEventCooldown, kubeProxyMaxEvents, cmp.Or(c.Name, CheckNameKubeProxySyncGuard), now)

	var syncRep, nftRep, lbExtRep, syncWarnRep probefw.SweepReport

	pods, err := c.AllPods(ctx)
	if err != nil {
		syncRep.CarryLedgerTo(&c.syncEmitted, "pod list error", &sc.Report, nil)
		nftRep.CarryLedgerTo(&c.nftEmitted, "pod list error", &sc.Report, nil)
		lbExtRep.CarryLedgerTo(&c.lbExtIPEmitted, "pod list error", &sc.Report, nil)
		syncWarnRep.CarryLedgerTo(&c.syncWarnEmitted, "pod list error", &sc.Report, nil)
		syncRep.Close(&c.syncEmitted, kubeProxySyncDegradedGauge.DeleteLabelValues)
		nftRep.Close(&c.nftEmitted, kubeProxyNFTCommentRiskGauge.DeleteLabelValues)
		lbExtRep.Close(&c.lbExtIPEmitted, kubeProxyLBExternalIPLocalRiskGauge.DeleteLabelValues)
		syncWarnRep.Close(&c.syncWarnEmitted, kubeProxySyncDurationWarnGauge.DeleteLabelValues)
		sc.Report.InfraErr(fmt.Errorf("list pods: %w", err))
		return sc.Finish()
	}

	var kubeProxyPods []*corev1.Pod
	podByNSName := map[string]*corev1.Pod{}
	podByNode := map[string]*corev1.Pod{}
	podByIP := map[string]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		if !kubeProxyIsPod(p) {
			continue
		}
		kubeProxyPods = append(kubeProxyPods, p)
		podByNSName[p.Namespace+"/"+p.Name] = p
		podByNSName[p.Name] = p
		if p.Spec.NodeName != "" {
			if cur := podByNode[p.Spec.NodeName]; cur == nil || kubeProxyPodRank(p) > kubeProxyPodRank(cur) {
				podByNode[p.Spec.NodeName] = p
			}
		}
		if p.Status.PodIP != "" {
			podByIP[p.Status.PodIP] = p
		}
	}

	nodes, nodesErr := c.auditCNIDataplaneConflict(ctx, em, &syncRep, &sc.Report)

	// Strict presence-gate: clean no-op on kube-proxy-less clusters (e.g.
	// Cilium kube-proxy replacement) BEFORE firing any PromQL queries.
	// CNIDataplaneConflict NodeConditions are still surfaced above if present.
	if len(kubeProxyPods) == 0 {
		c.syncStreaks.Clear()
		c.nftLogScanCooldown.Clear()
		c.nftSegfaultPods.Clear()
		syncRep.Close(&c.syncEmitted, kubeProxySyncDegradedGauge.DeleteLabelValues)
		nftRep.Close(&c.nftEmitted, kubeProxyNFTCommentRiskGauge.DeleteLabelValues)
		lbExtRep.Close(&c.lbExtIPEmitted, kubeProxyLBExternalIPLocalRiskGauge.DeleteLabelValues)
		syncWarnRep.Close(&c.syncWarnEmitted, kubeProxySyncDurationWarnGauge.DeleteLabelValues)
		return sc.Finish()
	}

	bounceNodes := map[string]bool{}
	nftFailPods := map[string]*corev1.Pod{}
	anyBounceQueryFailed := false
	anyNFTQueryFailed := false
	emittedSyncTuples := map[string]bool{}

	queries := make([]probefw.PromSweepQuery, len(kubeProxyQueries)+1)
	for i, q := range kubeProxyQueries {
		queries[i] = probefw.PromSweepQuery{Name: q.reason, Query: q.query, Optional: true}
	}
	queries[len(kubeProxyQueries)] = probefw.PromSweepQuery{
		Name:     kubeProxyReasonSyncDurationWarn,
		Query:    kubeProxySyncDurationWarnQuery,
		Optional: true,
	}
	sw := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{Queries: queries})
	switch {
	case sw.CircuitOpen:
		anyBounceQueryFailed = true
		anyNFTQueryFailed = true
		sc.Report.InfraErr(sw.Err)
		log.V(1).Info("kube-proxy-sync-guard promql circuit open, skipping sync queries", "error", sw.Err)
		syncRep.CarryLedgerTo(&c.syncEmitted, "prometheus circuit open", &sc.Report, nil)
		syncWarnRep.CarryLedgerTo(&c.syncWarnEmitted, "prometheus circuit open", &sc.Report, nil)
	case sw.Unconfigured:
		anyBounceQueryFailed = true
		anyNFTQueryFailed = true
		log.V(1).Info("kube-proxy-sync-guard promql unconfigured, skipping sync queries")
		syncRep.CarryLedgerTo(&c.syncEmitted, "prometheus unconfigured", &sc.Report, nil)
		syncWarnRep.CarryLedgerTo(&c.syncWarnEmitted, "prometheus unconfigured", &sc.Report, nil)
	case sw.Err != nil:
		anyBounceQueryFailed = true
		anyNFTQueryFailed = true
		sc.Report.InfraErr(sw.Err)
		log.V(1).Info("kube-proxy-sync-guard promql sweep failed, skipping sync queries", "error", sw.Err)
		syncRep.CarryLedgerTo(&c.syncEmitted, "prometheus error", &sc.Report, nil)
		syncWarnRep.CarryLedgerTo(&c.syncWarnEmitted, "prometheus error", &sc.Report, nil)
	default:
		for i, q := range kubeProxyQueries {
			qres := sw.At(i)
			if qerr := qres.Err; qerr != nil {
				if q.bounceable {
					anyBounceQueryFailed = true
				}
				if q.reason == kubeProxyReasonNftablesSyncFailures {
					anyNFTQueryFailed = true
				}
				sc.Report.InfraErr(fmt.Errorf("promql %s: %w", q.reason, qerr))
				syncRep.CarryLedgerTo(&c.syncEmitted, "promql error", &sc.Report, func(_ string, lv []string) bool {
					return len(lv) >= 2 && lv[1] == q.reason
				})
				if q.reason == kubeProxyReasonNftablesSyncFailures {
					syncRep.CarryLedgerTo(&c.syncEmitted, "promql error", &sc.Report, func(_ string, lv []string) bool {
						return len(lv) >= 2 && lv[1] == kubeProxyReasonNFTSegfault
					})
				}
				continue
			}
			samples := qres.Samples
			if q.reason == kubeProxyReasonSyncStale {
				samples = kubeProxyFilterDualStackStale(samples, podByNSName, podByIP)
			}
			for _, s := range samples {
				if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= q.minValue {
					continue
				}
				nodeName := kubeProxyResolveNode(s, podByNSName, podByIP)
				tupleKey := nodeName + "/" + q.reason
				if !emittedSyncTuples[tupleKey] {
					emittedSyncTuples[tupleKey] = true
					syncRep.Flag(kubeProxySyncDegradedGauge, tupleKey, []string{nodeName, q.reason})
					sc.Report.Find(fmt.Sprintf("node %s (%s)", nodeName, q.reason))
					if !em.Capped() {
						c.emitSyncWarningEvent(ctx, em, nodeName, q.reason, s.Value, podByNode[nodeName])
					}
				}
				if q.reason == kubeProxyReasonNftablesSyncFailures && nodeName != "unknown" {
					if _, exists := nftFailPods[nodeName]; !exists {
						nftFailPods[nodeName] = kubeProxyResolvePod(s, nodeName, podByNSName, podByNode, podByIP)
					}
				}
				if q.bounceable && nodeName != "unknown" {
					bounceNodes[nodeName] = true
				}
			}
		}

		// Wave 3 P2 #11: observe-only early warning when kube-proxy sync duration p99 > 10s.
		warnRes := sw.At(len(kubeProxyQueries))
		if warnRes.Err != nil {
			syncWarnRep.CarryLedgerTo(&c.syncWarnEmitted, "promql error", &sc.Report, nil)
		} else {
			emittedWarn := map[string]bool{}
			for _, s := range warnRes.Samples {
				if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= kubeProxyDurationWarnThresholdSec {
					continue
				}
				nodeName := kubeProxyResolveNode(s, podByNSName, podByIP)
				if emittedWarn[nodeName] {
					continue
				}
				emittedWarn[nodeName] = true
				syncWarnRep.Flag(kubeProxySyncDurationWarnGauge, nodeName, []string{nodeName})
				sc.Report.Find(fmt.Sprintf("node %s (%s=%.1fs>10s)", nodeName, kubeProxyReasonSyncDurationWarn, s.Value))
				if !em.Capped() {
					em.Emit(ctx, "kubeproxy.syncwarn."+nodeName, k8sevents.WarningEvent{
						Namespace: metav1.NamespaceDefault,
						Regarding: corev1.ObjectReference{
							APIVersion: "v1",
							Kind:       "Node",
							Name:       nodeName,
						},
						Reason: kubeProxyEventSyncDurationWarn,
						Note:   fmt.Sprintf("kube-proxy sync duration p99=%.1fs (>10s) on node %s (observe-only warning)", s.Value, nodeName),
					})
				}
			}
		}
	}

	// Detect kube-proxy nft segfaults (k8s#136786) and suppress useless pod
	// bounces on those nodes since bouncing does not resolve host nft crashes.
	segfaultNodes := c.inspectNFTSegfaults(ctx, log, now, em, kubeProxyPods, podByNode, nftFailPods, anyNFTQueryFailed, &syncRep, &sc.Report)
	for nodeName := range segfaultNodes {
		delete(bounceNodes, nodeName)
	}

	// Update sustained streaks & clear circuit breaker for healthy nodes.
	if !anyBounceQueryFailed {
		trackedNodes := map[string]bool{}
		for nodeName := range podByNode {
			trackedNodes[nodeName] = true
		}
		for nodeName := range bounceNodes {
			trackedNodes[nodeName] = true
		}
		for nodeName := range trackedNodes {
			if bounceNodes[nodeName] {
				c.syncStreaks.Hit(nodeName)
			} else {
				c.syncStreaks.Reset(nodeName)
				if pod := podByNode[nodeName]; pod != nil && !segfaultNodes[nodeName] {
					c.RecordTargetHealthy(ctx, CheckNameKubeProxySyncGuard, kubeProxyTargetKey(pod, nodeName))
				}
			}
		}
		c.syncStreaks.Prune(func(k string) bool { return trackedNodes[k] })
	}

	// Audit Services for >128-char nftables rule comments (kubernetes#139515)
	// and LoadBalancer + externalIPs + Local posture (kubernetes#131765).
	c.auditNFTComments(ctx, em, &nftRep, &lbExtRep, &sc.Report)

	// Default-ON safe heal: bounce at most 1 wedged kube-proxy DaemonSet pod
	// on a Ready node after >=2 consecutive sweeps of stale/failed sync.
	if c.healEnabled && len(bounceNodes) > 0 && nodesErr == nil {
		c.maybeBounceWedgedPod(ctx, log, now, bounceNodes, podByNode, nodes)
	}

	syncRep.Close(&c.syncEmitted, kubeProxySyncDegradedGauge.DeleteLabelValues)
	nftRep.Close(&c.nftEmitted, kubeProxyNFTCommentRiskGauge.DeleteLabelValues)
	lbExtRep.Close(&c.lbExtIPEmitted, kubeProxyLBExternalIPLocalRiskGauge.DeleteLabelValues)
	syncWarnRep.Close(&c.syncWarnEmitted, kubeProxySyncDurationWarnGauge.DeleteLabelValues)
	return sc.Finish()
}

func kubeProxyPodRank(p *corev1.Pod) int {
	if p.DeletionTimestamp == nil && p.Status.Phase == corev1.PodRunning {
		return 2
	}
	if p.DeletionTimestamp == nil {
		return 1
	}
	return 0
}

func kubeProxyIsPod(p *corev1.Pod) bool {
	if p.Labels["k8s-app"] == "kube-proxy" {
		return true
	}
	if p.Namespace != "kube-system" {
		return false
	}
	if p.Labels["app.kubernetes.io/name"] == "kube-proxy" || p.Labels["app"] == "kube-proxy" {
		return true
	}
	return p.Name == "kube-proxy" || strings.HasPrefix(p.Name, "kube-proxy-")
}

// kubeProxyFilterDualStackStale collapses per-ip_family staleness samples on
// dual-stack kube-proxy so an idle IPv6 (or IPv4) series frozen at startup
// does not trigger sync_stale while another ip_family on the same node is
// actively syncing (staleness <= kubeProxySyncStaleThresholdSec).
func kubeProxyFilterDualStackStale(
	samples []promq.Sample,
	podByNSName, podByIP map[string]*corev1.Pod,
) []promq.Sample {
	hasIPFamily := false
	for _, s := range samples {
		if s.Label("ip_family") != "" {
			hasIPFamily = true
			break
		}
	}
	if !hasIPFamily {
		return samples
	}

	type nodeStale struct {
		minVal  float64
		sample  promq.Sample
		hasGood bool
	}
	byNode := make(map[string]nodeStale, len(samples))
	order := make([]string, 0, len(samples))
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		nodeName := kubeProxyResolveNode(s, podByNSName, podByIP)
		cur, exists := byNode[nodeName]
		if !exists {
			order = append(order, nodeName)
			cur = nodeStale{minVal: s.Value, sample: s}
		} else if s.Value < cur.minVal {
			cur.minVal = s.Value
			cur.sample = s
		}
		if s.Value <= kubeProxySyncStaleThresholdSec {
			cur.hasGood = true
		}
		byNode[nodeName] = cur
	}

	out := make([]promq.Sample, 0, len(order))
	for _, nodeName := range order {
		st := byNode[nodeName]
		if st.hasGood {
			continue
		}
		out = append(out, st.sample)
	}
	return out
}

func kubeProxyResolveNode(s promq.Sample, podByNSName, podByIP map[string]*corev1.Pod) string {
	if node := s.Label("node", "kubernetes_node"); node != "" {
		return node
	}
	if podName := s.Label("pod", "exported_pod"); podName != "" {
		ns := s.Label("namespace", "exported_namespace")
		if ns != "" {
			if p := podByNSName[ns+"/"+podName]; p != nil && p.Spec.NodeName != "" {
				return p.Spec.NodeName
			}
		}
		if p := podByNSName[podName]; p != nil && p.Spec.NodeName != "" {
			return p.Spec.NodeName
		}
	}
	if inst := s.Metric["instance"]; inst != "" {
		host := inst
		if h, _, err := net.SplitHostPort(inst); err == nil && h != "" {
			host = h
		}
		if p := podByIP[host]; p != nil && p.Spec.NodeName != "" {
			return p.Spec.NodeName
		}
		return host
	}
	return "unknown"
}

func kubeProxyResolvePod(
	s promq.Sample,
	nodeName string,
	podByNSName, podByNode, podByIP map[string]*corev1.Pod,
) *corev1.Pod {
	if podName := s.Label("pod", "exported_pod"); podName != "" {
		ns := s.Label("namespace", "exported_namespace")
		if ns != "" {
			if p := podByNSName[ns+"/"+podName]; p != nil {
				return p
			}
		}
		if p := podByNSName[podName]; p != nil {
			return p
		}
	}
	if inst := s.Metric["instance"]; inst != "" {
		host := inst
		if h, _, err := net.SplitHostPort(inst); err == nil && h != "" {
			host = h
		}
		if p := podByIP[host]; p != nil {
			return p
		}
	}
	return podByNode[nodeName]
}

func (c *kubeProxySyncGuardCheck) auditCNIDataplaneConflict(
	ctx context.Context,
	em *k8sevents.EventEmitter,
	syncRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) ([]corev1.Node, error) {
	nodes, err := c.AllNodes(ctx)
	if err != nil {
		summaryRep.InfraErr(fmt.Errorf("list nodes: %w", err))
		syncRep.CarryLedgerTo(&c.syncEmitted, "node list error", summaryRep, func(_ string, lv []string) bool {
			return len(lv) >= 2 && lv[1] == kubeProxyReasonCNIDataplaneConflict
		})
		return nil, err
	}
	for i := range nodes {
		n := &nodes[i]
		for _, cond := range n.Status.Conditions {
			if cond.Type == kubeProxyCNIConflictCond && cond.Status == corev1.ConditionTrue {
				tupleKey := n.Name + "/" + kubeProxyReasonCNIDataplaneConflict
				syncRep.Flag(kubeProxySyncDegradedGauge, tupleKey, []string{n.Name, kubeProxyReasonCNIDataplaneConflict})
				detail := fmt.Sprintf("node %s (%s)", n.Name, kubeProxyReasonCNIDataplaneConflict)
				if cond.Message != "" {
					detail = fmt.Sprintf("node %s (%s: %s)", n.Name, kubeProxyReasonCNIDataplaneConflict, cond.Message)
				}
				summaryRep.Find(detail)
				if !em.Capped() {
					note := fmt.Sprintf("Node %s reports CNIDataplaneConflict", n.Name)
					if cond.Message != "" {
						note += ": " + cond.Message
					}
					em.Emit(ctx, "kubeproxy.cniconflict."+n.Name, k8sevents.WarningEvent{
						Namespace: metav1.NamespaceDefault,
						Regarding: corev1.ObjectReference{
							APIVersion: "v1",
							Kind:       "Node",
							Name:       n.Name,
							UID:        n.UID,
						},
						Reason: kubeProxyEventCNIDataplaneConflict,
						Note:   note,
					})
				}
				break
			}
		}
	}
	return nodes, nil
}
