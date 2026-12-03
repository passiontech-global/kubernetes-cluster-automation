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
package nethealth

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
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

	kubeProxyEventSyncDegraded   = "KubeProxySyncDegraded"
	kubeProxyEventNFTCommentRisk = "KubeProxyNftCommentRisk"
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

	syncStreaks   state.StreakLedger
	syncEmitted   state.GaugeLedger[string]
	nftEmitted    state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewKubeProxySyncGuardCheck constructs the kube-proxy-sync-guard check,
// resolving NODE_AUTOMATION_KUBE_PROXY_HEAL_ENABLED (default true) once at startup.
func NewKubeProxySyncGuardCheck(d *probefw.Deps) probefw.Check {
	return &kubeProxySyncGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate(kubeProxyHealEnv, true),
	}
}

func (c *kubeProxySyncGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, kubeProxyEventCooldown)

	var syncRep, nftRep, summaryRep probefw.SweepReport

	pods, err := c.AllPods(ctx)
	if err != nil {
		syncRep.CarryLedgerTo(&c.syncEmitted, "pod list error", &summaryRep, nil)
		nftRep.CarryLedgerTo(&c.nftEmitted, "pod list error", &summaryRep, nil)
		syncRep.Close(&c.syncEmitted, kubeProxySyncDegradedGauge.DeleteLabelValues)
		nftRep.Close(&c.nftEmitted, kubeProxyNFTCommentRiskGauge.DeleteLabelValues)
		summaryRep.InfraErr(fmt.Errorf("list pods: %w", err))
		return summaryRep.Verdict("kube-proxy sync degraded: ", ", ")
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

	// Strict presence-gate: clean no-op on kube-proxy-less clusters (e.g.
	// Cilium kube-proxy replacement) BEFORE firing any PromQL queries.
	if len(kubeProxyPods) == 0 {
		c.syncStreaks.Clear()
		syncRep.Close(&c.syncEmitted, kubeProxySyncDegradedGauge.DeleteLabelValues)
		nftRep.Close(&c.nftEmitted, kubeProxyNFTCommentRiskGauge.DeleteLabelValues)
		return probefw.Result{Pass: true}
	}

	eventsEmitted := 0
	bounceNodes := map[string]bool{}
	anyBounceQueryFailed := false
	emittedSyncTuples := map[string]bool{}

	queries := make([]probefw.PromSweepQuery, len(kubeProxyQueries))
	for i, q := range kubeProxyQueries {
		queries[i] = probefw.PromSweepQuery{Name: q.reason, Query: q.query, Optional: true}
	}
	sw := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{Queries: queries})
	switch {
	case sw.CircuitOpen:
		anyBounceQueryFailed = true
		summaryRep.InfraErr(sw.Err)
		log.V(1).Info("kube-proxy-sync-guard promql circuit open, skipping sync queries", "error", sw.Err)
		syncRep.CarryLedgerTo(&c.syncEmitted, "prometheus circuit open", &summaryRep, nil)
	case sw.Unconfigured:
		anyBounceQueryFailed = true
		log.V(1).Info("kube-proxy-sync-guard promql unconfigured, skipping sync queries")
		syncRep.CarryLedgerTo(&c.syncEmitted, "prometheus unconfigured", &summaryRep, nil)
	default:
		for i, q := range kubeProxyQueries {
			qres := sw.At(i)
			if qerr := qres.Err; qerr != nil {
				if q.bounceable {
					anyBounceQueryFailed = true
				}
				summaryRep.InfraErr(fmt.Errorf("promql %s: %w", q.reason, qerr))
				syncRep.CarryLedgerTo(&c.syncEmitted, "promql error", &summaryRep, func(_ string, lv []string) bool {
					return len(lv) >= 2 && lv[1] == q.reason
				})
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
					summaryRep.Find(fmt.Sprintf("node %s (%s)", nodeName, q.reason))
					if eventsEmitted < kubeProxyMaxEvents {
						if c.emitSyncWarningEvent(ctx, log, now, nodeName, q.reason, s.Value, podByNode[nodeName]) {
							eventsEmitted++
						}
					}
				}
				if q.bounceable && nodeName != "unknown" {
					bounceNodes[nodeName] = true
				}
			}
		}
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
				if pod := podByNode[nodeName]; pod != nil {
					heal.RecordTargetHealthy(CheckNameKubeProxySyncGuard, kubeProxyTargetKey(pod, nodeName))
				}
			}
		}
		c.syncStreaks.Prune(func(k string) bool { return trackedNodes[k] })
	}

	// Audit Services for >128-char nftables rule comments (kubernetes#139515).
	c.auditNFTComments(ctx, log, now, &nftRep, &summaryRep, &eventsEmitted)

	// Default-ON safe heal: bounce at most 1 wedged kube-proxy DaemonSet pod
	// on a Ready node after >=2 consecutive sweeps of stale/failed sync.
	if c.healEnabled && len(bounceNodes) > 0 {
		c.maybeBounceWedgedPod(ctx, log, now, bounceNodes, podByNode)
	}

	syncRep.Close(&c.syncEmitted, kubeProxySyncDegradedGauge.DeleteLabelValues)
	nftRep.Close(&c.nftEmitted, kubeProxyNFTCommentRiskGauge.DeleteLabelValues)
	return summaryRep.Verdict("kube-proxy sync degraded: ", ", ")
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

func kubeProxyTargetKey(pod *corev1.Pod, nodeName string) string {
	return kube.PodControllerKey(pod) + "/" + nodeName
}

func (c *kubeProxySyncGuardCheck) auditNFTComments(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	nftRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	eventsEmitted *int,
) {
	svcs, err := c.AllServices(ctx)
	if err != nil {
		summaryRep.InfraErr(fmt.Errorf("list services: %w", err))
		nftRep.CarryLedgerTo(&c.nftEmitted, "service list error", summaryRep, nil)
		return
	}

	type riskItem struct {
		svc     *corev1.Service
		comment string
	}
	var risks []riskItem
	for i := range svcs {
		svc := &svcs[i]
		if svc.DeletionTimestamp != nil || svc.Spec.Type == corev1.ServiceTypeExternalName {
			continue
		}
		if comment, exceeded := kubeProxyServiceExceedsNFTComment(svc); exceeded {
			risks = append(risks, riskItem{svc: svc, comment: comment})
		}
	}
	slices.SortFunc(risks, func(a, b riskItem) int {
		if x := cmp.Compare(a.svc.Namespace, b.svc.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.svc.Name, b.svc.Name)
	})

	for _, r := range risks {
		svc := r.svc
		key := svc.Namespace + "/" + svc.Name
		nftRep.Flag(kubeProxyNFTCommentRiskGauge, key, []string{svc.Namespace, svc.Name})
		summaryRep.Find(fmt.Sprintf("%s (nft_comment_len=%d>%d)", key, len(r.comment), kubeProxyNFTCommentMaxLen))

		if *eventsEmitted < kubeProxyMaxEvents {
			cdKey := "kubeproxy.nftcomment." + svc.Namespace + "." + svc.Name
			note := fmt.Sprintf("Service %s/%s generates nftables comment %q (%d chars > %d) risking kube-proxy truncation failure (kubernetes#139515)",
				svc.Namespace, svc.Name, r.comment, len(r.comment), kubeProxyNFTCommentMaxLen)
			if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, kubeProxyEventCooldown, now, kube.WarningEvent{
				Namespace: svc.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Service",
					Namespace:  svc.Namespace,
					Name:       svc.Name,
					UID:        svc.UID,
				},
				Reason:            kubeProxyEventNFTCommentRisk,
				Note:              note,
				ReportingInstance: cmp.Or(c.Name, CheckNameKubeProxySyncGuard),
			}) {
				*eventsEmitted++
			}
		}
	}
}

func kubeProxyServiceExceedsNFTComment(svc *corev1.Service) (string, bool) {
	base := svc.Namespace + "/" + svc.Name
	if len(svc.Spec.Ports) == 0 {
		return base, len(base) > kubeProxyNFTCommentMaxLen
	}
	longest := ""
	for _, p := range svc.Spec.Ports {
		comment := base
		if p.Name != "" {
			comment = base + ":" + p.Name
		}
		if len(comment) > len(longest) {
			longest = comment
		}
	}
	return longest, len(longest) > kubeProxyNFTCommentMaxLen
}

func (c *kubeProxySyncGuardCheck) emitSyncWarningEvent(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	nodeName string,
	reason string,
	val float64,
	pod *corev1.Pod,
) bool {
	cdKey := "kubeproxy.sync." + nodeName + "." + reason
	regarding := corev1.ObjectReference{
		APIVersion: "v1",
		Kind:       "Node",
		Name:       nodeName,
	}
	eventNS := "kube-system"
	if pod != nil {
		eventNS = pod.Namespace
		regarding = corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  pod.Namespace,
			Name:       pod.Name,
			UID:        pod.UID,
		}
	}
	note := fmt.Sprintf("kube-proxy sync degraded on node %s (%s, value=%.2f)", nodeName, reason, val)
	return probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, kubeProxyEventCooldown, now, kube.WarningEvent{
		Namespace:         eventNS,
		Regarding:         regarding,
		Reason:            kubeProxyEventSyncDegraded,
		Note:              note,
		ReportingInstance: cmp.Or(c.Name, CheckNameKubeProxySyncGuard),
	})
}

func (c *kubeProxySyncGuardCheck) maybeBounceWedgedPod(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	bounceNodes map[string]bool,
	podByNode map[string]*corev1.Pod,
) {
	nodes, err := c.AllNodes(ctx)
	if err != nil {
		log.Info("WARN: list nodes failed — kube-proxy bounce skipped", "error", err)
		return
	}
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}

	candidates := make([]string, 0, len(bounceNodes))
	for nodeName := range bounceNodes {
		if c.syncStreaks.Count(nodeName) >= kubeProxySustainedSweeps {
			candidates = append(candidates, nodeName)
		}
	}
	slices.Sort(candidates)

	for _, nodeName := range candidates {
		node := nodeByName[nodeName]
		if node == nil || !kube.NodeReady(node) {
			log.V(1).Info("skip kube-proxy bounce: node not Ready", "node", nodeName)
			continue
		}
		pod := podByNode[nodeName]
		if pod == nil || pod.DeletionTimestamp != nil || pod.Annotations["kubernetes.io/config.mirror"] != "" {
			continue
		}
		ctrl := metav1.GetControllerOf(pod)
		if ctrl == nil || ctrl.Kind != "DaemonSet" {
			log.V(1).Info("skip kube-proxy bounce: pod is not DaemonSet-owned",
				"pod", pod.Namespace+"/"+pod.Name, "node", nodeName)
			continue
		}

		targetKey := kubeProxyTargetKey(pod, nodeName)
		selfHealKey := probefw.SelfHealKey(CheckNameKubeProxySyncGuard, targetKey)
		if c.Heals.CooledDown(selfHealKey, kubeProxyHealCooldown, now) {
			continue
		}

		if allowed, reason := heal.TryAcquireTarget(CheckNameKubeProxySyncGuard, targetKey, now); !allowed {
			log.Info("DEFER: kube-proxy bounce target circuit open",
				"pod", pod.Namespace+"/"+pod.Name, "node", nodeName, "target", targetKey, "reason", reason)
			continue
		}

		deleted := c.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameKubeProxySyncGuard, TargetKey: targetKey, Pod: pod, Cooldown: kubeProxyHealCooldown, Now: now, Scope: heal.ScopeNode})
		if !deleted {
			heal.RefundTarget(CheckNameKubeProxySyncGuard, targetKey, now)
			// If dry-run suppressed the mutation, stop this sweep rather than
			// attempting a second pod.
			if heal.IsDryRunContext(heal.WithModuleIfUnset(ctx, CheckNameKubeProxySyncGuard)) {
				return
			}
			continue
		}
		// Bounce at most 1 wedged kube-proxy pod per sweep.
		return
	}
}
