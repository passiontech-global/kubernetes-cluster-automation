// vip_bgp_speaker_guard.go — health check "vip-bgp-speaker-guard" (13A.2):
// strictly presence-gated guard monitoring kube-vip and MetalLB speaker pods,
// kube-vip leader Leases, and MetalLB BGP/apiserver-sync health.
//
// Presence gate:
//   - Inspects AllPods for kube-vip or metallb-speaker pods.
//   - When neither exists, returns Pass=true immediately with ZERO PromQL
//     queries, ZERO Lease lists, and ZERO CRD lists.
//
// Detection:
//   - kube-vip: inspects kube-vip leader Leases (plndr-cp-lock, plndr-svcs-lock,
//     kube-vip-* or kube-vip label/annotation) whose holderIdentity points to a
//     missing/NotReady node or unready kube-vip pod, plus unready kube-vip pods.
//   - MetalLB: inspects metallb-speaker pod readiness (plus optional BGPPeer /
//     L2Advertisement CRDs) and, when PromEndpointCtx is configured, queries
//     metallb_bgp_session_up == 0 and
//     increase(metallb_k8s_client_update_errors_total[10m]) > 0 via
//     probefw.PromSweep.
//   - Emits node_automation_vip_speaker_degraded{component,node,reason} and
//     cooldown-deduped Warning Events (VIPSpeakerDegraded).
//
// Remediation (auto-heal ON by default, NODE_AUTOMATION_VIP_SPEAKER_HEAL_ENABLED=true):
//   - Evicts a wedged kube-vip or metallb-speaker pod ONLY after >= 2
//     consecutive sweeps (StreakLedger), strictly requiring
//     probefw.ReadySiblings >= 1, HealAllowed, TargetBreaker, and
//     heal.EvictPodNotFound (enforcing dry-run and passiontech.dev/self-heal).
//
// SYMBOL HYGIENE: every package-private symbol uses the vipBGP* prefix.
package routing

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameVIPBGPSpeakerGuard is the registry check name for 13A.2.
	CheckNameVIPBGPSpeakerGuard = "vip-bgp-speaker-guard"

	vipBGPComponentKubeVIP = "kube-vip"
	vipBGPComponentMetalLB = "metallb-speaker"

	vipBGPReasonLeaseUnhealthy = "lease_holder_unhealthy"
	vipBGPReasonPodUnready     = "pod_unready"
	vipBGPReasonBGPDown        = "bgp_session_down"
	vipBGPReasonK8sErr         = "k8s_client_update_errors"

	vipBGPQueryBGPDown = `metallb_bgp_session_up == 0`
	vipBGPQueryK8sErr  = `increase(metallb_k8s_client_update_errors_total[10m]) > 0`

	vipBGPMinWedgeStreak = 2
	vipBGPHealCooldown   = 30 * time.Minute
	vipBGPEventCooldown  = 30 * time.Minute
	vipBGPEventReason    = "VIPSpeakerDegraded"
)

var (
	vipBGPSpeakerDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_vip_speaker_degraded",
		Help: "1 while a kube-vip or metallb-speaker instance has an unhealthy leader lease, unready pod, down BGP session, or k8s update errors.",
	}, []string{"component", "node", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(vipBGPSpeakerDegradedGauge)
}

type vipBGPSpeakerGuardCheck struct {
	*probefw.Deps

	healEnabled   bool
	wedgeStreaks  state.StreakLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewVIPBGPSpeakerGuardCheck constructs the vip-bgp-speaker-guard check,
// resolving NODE_AUTOMATION_VIP_SPEAKER_HEAL_ENABLED (default true) once at construction.
func NewVIPBGPSpeakerGuardCheck(d *probefw.Deps) probefw.Check {
	return &vipBGPSpeakerGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate("NODE_AUTOMATION_VIP_SPEAKER_HEAL_ENABLED", true),
	}
}

func (c *vipBGPSpeakerGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, vipBGPEventCooldown)

	var rep probefw.SweepReport
	pods, err := c.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			rep.CarryLedger(&c.emitted, "pod list forbidden (403)")
			return rep.Result(&c.emitted, vipBGPSpeakerDegradedGauge.DeleteLabelValues,
				"vip/bgp speaker degraded: ", ", ")
		}
		rep.CarryAsInfra(&c.emitted, "pod list error", fmt.Errorf("list pods: %w", err))
		return rep.Result(&c.emitted, vipBGPSpeakerDegradedGauge.DeleteLabelValues,
			"vip/bgp speaker degraded: ", ", ")
	}

	var kubeVIPPods, metallbPods []*corev1.Pod
	for i := range pods {
		p := &pods[i]
		if vipBGPIsKubeVIPPod(p) {
			kubeVIPPods = append(kubeVIPPods, p)
		}
		if vipBGPIsMetalLBSpeakerPod(p) {
			metallbPods = append(metallbPods, p)
		}
	}

	// Strictly presence-gated: neither kube-vip nor metallb-speaker present -> clean Pass, zero PromQL/Lease calls.
	if len(kubeVIPPods) == 0 && len(metallbPods) == 0 {
		c.wedgeStreaks.Clear()
		return rep.Result(&c.emitted, vipBGPSpeakerDegradedGauge.DeleteLabelValues,
			"vip/bgp speaker degraded: ", ", ")
	}

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			rep.CarryLedger(&c.emitted, "node list forbidden (403)")
			return rep.Result(&c.emitted, vipBGPSpeakerDegradedGauge.DeleteLabelValues,
				"vip/bgp speaker degraded: ", ", ")
		}
		rep.CarryAsInfra(&c.emitted, "node list error", fmt.Errorf("list nodes: %w", err))
		return rep.Result(&c.emitted, vipBGPSpeakerDegradedGauge.DeleteLabelValues,
			"vip/bgp speaker degraded: ", ", ")
	}
	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}

	livePods := map[string]bool{}
	wedgedPods := map[string]*corev1.Pod{}
	metalLBPodKeys := make(map[string]bool, len(metallbPods))
	for _, p := range metallbPods {
		metalLBPodKeys[p.Namespace+"/"+p.Name] = true
	}
	metalLBPromUnreadable := false

	if len(kubeVIPPods) > 0 {
		c.inspectKubeVIP(ctx, log, now, &rep, kubeVIPPods, nodeByName, livePods, wedgedPods)
	}
	if len(metallbPods) > 0 {
		metalLBPromUnreadable = c.inspectMetalLB(ctx, log, now, &rep, metallbPods, nodeByName, livePods, wedgedPods)
	}

	var bounceCands []*corev1.Pod
	for podKey, pod := range findLiveVIPPods(kubeVIPPods, metallbPods) {
		if !livePods[podKey] {
			continue
		}
		if wedgedPods[podKey] != nil {
			if c.wedgeStreaks.Hit(podKey) >= vipBGPMinWedgeStreak {
				bounceCands = append(bounceCands, pod)
			}
		} else if metalLBPromUnreadable && metalLBPodKeys[podKey] {
			// Preserve MetalLB speaker wedge streaks when Prometheus is unreadable.
			continue
		} else {
			c.wedgeStreaks.Reset(podKey)
		}
	}
	c.wedgeStreaks.Prune(func(k string) bool { return livePods[k] })

	if c.healEnabled && len(bounceCands) > 0 {
		corr, _ := c.FleetFaultCorrelator(ctx)
		if corr.SharedNetworkFault {
			log.Info("VETO: correlated SharedNetworkFault freezes VIP/BGP speaker evictions",
				"evidence", corr.NetworkEvidence)
			heal.ResolvePolicy(ctx, c.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameVIPBGPSpeakerGuard,
				Severity:          "error",
				GuardrailReason:   "correlated_shared_network_fault",
				TargetKind:        "Cluster",
				TargetName:        "vip-bgp-speakers",
				EvidenceSummary:   corr.NetworkEvidence,
				ManualRunbookHint: "Inspect shared TOR/BGP/overlay connectivity across workers before evicting VIP/BGP speakers",
			})
		} else {
			readyByOwner := probefw.ReadyByOwner(pods)
			c.healWedgedSpeakers(ctx, log, bounceCands, nodeByName, corr, readyByOwner, now)
		}
	}

	return rep.Result(&c.emitted, vipBGPSpeakerDegradedGauge.DeleteLabelValues,
		"vip/bgp speaker degraded: ", ", ")
}

func (c *vipBGPSpeakerGuardCheck) inspectKubeVIP(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	kvPods []*corev1.Pod,
	nodeByName map[string]*corev1.Node,
	livePods map[string]bool,
	wedgedPods map[string]*corev1.Pod,
) {
	podByName := make(map[string]*corev1.Pod, len(kvPods))
	podByNode := make(map[string]*corev1.Pod, len(kvPods))
	for _, p := range kvPods {
		podByName[p.Name] = p
		if p.Spec.NodeName != "" {
			podByNode[p.Spec.NodeName] = p
		}
		if p.DeletionTimestamp != nil {
			continue
		}
		podKey := p.Namespace + "/" + p.Name
		livePods[podKey] = true
		if !kube.PodReadyCond(p) {
			nodeLabel := vipBGPPodNodeLabel(p)
			c.recordDegraded(ctx, log, now, rep, vipBGPComponentKubeVIP, nodeLabel, vipBGPReasonPodUnready, p)
			wedgedPods[podKey] = p
		}
	}

	leases, err := c.AllLeases(ctx)
	if err != nil {
		log.V(1).Info("vip-bgp-speaker-guard lease list unavailable", "error", err)
		rep.CarryLedgerWhere(&c.emitted, "lease list error", func(_ string, lv []string) bool {
			return len(lv) == 3 && lv[0] == vipBGPComponentKubeVIP && lv[2] == vipBGPReasonLeaseUnhealthy
		})
		if !apierrors.IsForbidden(err) {
			rep.InfraErr(fmt.Errorf("list leases: %w", err))
		}
		return
	}
	for i := range leases {
		lease := &leases[i]
		if !vipBGPIsKubeVIPLease(lease) || lease.Spec.HolderIdentity == nil {
			continue
		}
		holder := strings.TrimSpace(*lease.Spec.HolderIdentity)
		if holder == "" {
			continue
		}
		unhealthy, nodeLabel, holderPod := vipBGPEvalKubeVIPLeaseHolder(holder, nodeByName, podByName, podByNode)
		if !unhealthy {
			continue
		}
		c.recordDegraded(ctx, log, now, rep, vipBGPComponentKubeVIP, nodeLabel, vipBGPReasonLeaseUnhealthy, holderPod)
		if holderPod != nil && holderPod.DeletionTimestamp == nil {
			wedgedPods[holderPod.Namespace+"/"+holderPod.Name] = holderPod
		}
	}
}

func (c *vipBGPSpeakerGuardCheck) inspectMetalLB(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	speakerPods []*corev1.Pod,
	nodeByName map[string]*corev1.Node,
	livePods map[string]bool,
	wedgedPods map[string]*corev1.Pod,
) (promUnreadable bool) {
	podByName := make(map[string]*corev1.Pod, len(speakerPods))
	podByNode := make(map[string]*corev1.Pod, len(speakerPods))
	for _, p := range speakerPods {
		podByName[p.Name] = p
		if p.Spec.NodeName != "" {
			podByNode[p.Spec.NodeName] = p
		}
		if p.DeletionTimestamp != nil {
			continue
		}
		podKey := p.Namespace + "/" + p.Name
		livePods[podKey] = true
		if !kube.PodReadyCond(p) {
			nodeLabel := vipBGPPodNodeLabel(p)
			c.recordDegraded(ctx, log, now, rep, vipBGPComponentMetalLB, nodeLabel, vipBGPReasonPodUnready, p)
			wedgedPods[podKey] = p
		}
	}

	promRes := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "bgp_down", Query: vipBGPQueryBGPDown},
			{Name: "k8s_errors", Query: vipBGPQueryK8sErr},
		},
		Report:    rep,
		Ledger:    &c.emitted,
		CarryPred: vipBGPIsPromTuple,
	})
	if !promRes.OK() {
		return true
	}

	if q, ok := promRes.ByName("bgp_down"); ok {
		bgpDownNodes := map[string]bool{}
		var bgpDownPods []*corev1.Pod
		for _, s := range q.Samples {
			nodeLabel, pod := vipBGPResolveSampleSpeaker(s, nodeByName, podByName, podByNode, speakerPods)
			bgpDownNodes[nodeLabel] = true
			c.recordDegraded(ctx, log, now, rep, vipBGPComponentMetalLB, nodeLabel, vipBGPReasonBGPDown, pod)
			if pod != nil && pod.DeletionTimestamp == nil {
				bgpDownPods = append(bgpDownPods, pod)
			}
		}
		if len(bgpDownNodes) >= 2 {
			log.Info("VETO: >=2 nodes report MetalLB bgp_session_down — suppressing speaker eviction (correlated TOR/router outage)",
				"nodeCount", len(bgpDownNodes))
		} else {
			for _, pod := range bgpDownPods {
				wedgedPods[pod.Namespace+"/"+pod.Name] = pod
			}
		}
	}
	if q, ok := promRes.ByName("k8s_errors"); ok {
		for _, s := range q.Samples {
			if s.Value <= 0 {
				continue
			}
			nodeLabel, pod := vipBGPResolveSampleSpeaker(s, nodeByName, podByName, podByNode, speakerPods)
			c.recordDegraded(ctx, log, now, rep, vipBGPComponentMetalLB, nodeLabel, vipBGPReasonK8sErr, pod)
			if pod != nil && pod.DeletionTimestamp == nil {
				wedgedPods[pod.Namespace+"/"+pod.Name] = pod
			}
		}
	}
	return false
}

func (c *vipBGPSpeakerGuardCheck) recordDegraded(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	component, nodeLabel, reason string,
	pod *corev1.Pod,
) {
	key := component + "/" + nodeLabel + "/" + reason
	rep.Emit(vipBGPSpeakerDegradedGauge, key, []string{component, nodeLabel, reason},
		fmt.Sprintf("%s@%s (%s)", component, nodeLabel, reason))

	evNs := "default"
	ref := corev1.ObjectReference{APIVersion: "v1", Kind: "Node", Name: nodeLabel}
	if pod != nil {
		evNs = pod.Namespace
		ref = corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  pod.Namespace,
			Name:       pod.Name,
			UID:        pod.UID,
		}
	}
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown,
		probefw.SelfHealKey(CheckNameVIPBGPSpeakerGuard, "ev/"+key),
		vipBGPEventCooldown, now, k8sevents.WarningEvent{
			Name:              k8sevents.TruncatedEventName("vip-speaker-"+component, key, now),
			Namespace:         evNs,
			Reason:            vipBGPEventReason,
			Note:              fmt.Sprintf("VIP/BGP speaker %s on %s degraded: %s", component, nodeLabel, reason),
			Regarding:         ref,
			ReportingInstance: c.Name,
		})
}

func (c *vipBGPSpeakerGuardCheck) healWedgedSpeakers(
	ctx context.Context,
	log logr.Logger,
	cands []*corev1.Pod,
	nodeByName map[string]*corev1.Node,
	corr probefw.FleetFaultReport,
	readyByOwner map[types.UID]int,
	now time.Time,
) {
	slices.SortFunc(cands, func(a, b *corev1.Pod) int {
		if d := cmp.Compare(a.Namespace, b.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.Name, b.Name)
	})

	for _, pod := range cands {
		podKey := pod.Namespace + "/" + pod.Name
		if n := nodeByName[pod.Spec.NodeName]; n != nil {
			if zone, zf := corr.NodeInFaultedZone(n); zf {
				log.Info("VETO: ZoneFault freezes VIP/BGP speaker eviction in faulted zone",
					"pod", podKey, "node", pod.Spec.NodeName, "zone", zone)
				continue
			}
		}
		if probefw.ReadySiblings(readyByOwner, pod) < 1 {
			log.V(1).Info("SKIP: vip-bgp-speaker-guard refuses singleton eviction (ReadySiblings < 1)",
				"pod", podKey)
			continue
		}

		targetKey := kube.PodControllerKey(pod)
		if ctrl := metav1.GetControllerOf(pod); ctrl != nil && ctrl.Kind == "DaemonSet" {
			targetKey += "/" + pod.Spec.NodeName
		}
		healKey := probefw.SelfHealKey(CheckNameVIPBGPSpeakerGuard, targetKey)
		if c.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
			Check:            CheckNameVIPBGPSpeakerGuard,
			HealKey:          healKey,
			TargetKey:        targetKey,
			Pod:              pod,
			Heals:            &c.Heals,
			Cooldown:         vipBGPHealCooldown,
			Now:              now,
			Scope:            probefw.ScopeForPodOwner(pod),
			UseTargetBreaker: true,
		}) == probefw.EvictApplied {
			log.Info("ACTION: evicted wedged VIP/BGP speaker pod",
				"pod", podKey, "node", pod.Spec.NodeName)
		}
	}
}

func findLiveVIPPods(kvPods, metallbPods []*corev1.Pod) map[string]*corev1.Pod {
	out := make(map[string]*corev1.Pod, len(kvPods)+len(metallbPods))
	for _, p := range kvPods {
		if p.DeletionTimestamp == nil {
			out[p.Namespace+"/"+p.Name] = p
		}
	}
	for _, p := range metallbPods {
		if p.DeletionTimestamp == nil {
			out[p.Namespace+"/"+p.Name] = p
		}
	}
	return out
}

func vipBGPIsKubeVIPPod(p *corev1.Pod) bool {
	if p.Labels["app.kubernetes.io/name"] == "kube-vip" ||
		p.Labels["app"] == "kube-vip" ||
		p.Labels["k8s-app"] == "kube-vip" {
		return true
	}
	if p.Name == "kube-vip" || strings.HasPrefix(p.Name, "kube-vip-") {
		return true
	}
	for _, c := range p.Spec.Containers {
		if c.Name == "kube-vip" {
			return true
		}
	}
	return false
}

func vipBGPIsMetalLBSpeakerPod(p *corev1.Pod) bool {
	if p.Labels["app.kubernetes.io/name"] == "metallb" && p.Labels["app.kubernetes.io/component"] == "speaker" {
		return true
	}
	if p.Labels["app"] == "metallb-speaker" || p.Labels["component"] == "speaker" && p.Labels["app"] == "metallb" {
		return true
	}
	if strings.HasPrefix(p.Name, "metallb-speaker") {
		return true
	}
	return p.Namespace == "metallb-system" && strings.HasPrefix(p.Name, "speaker-")
}

func vipBGPIsKubeVIPLease(l *coordinationv1.Lease) bool {
	if l.Name == "plndr-cp-lock" || l.Name == "plndr-svcs-lock" || strings.HasPrefix(l.Name, "kube-vip-") {
		return true
	}
	for k, v := range l.Labels {
		if strings.Contains(strings.ToLower(k), "kube-vip") || strings.Contains(strings.ToLower(v), "kube-vip") {
			return true
		}
	}
	for k, v := range l.Annotations {
		if strings.Contains(strings.ToLower(k), "kube-vip") || strings.Contains(strings.ToLower(v), "kube-vip") {
			return true
		}
	}
	return false
}

func vipBGPEvalKubeVIPLeaseHolder(
	holder string,
	nodeByName map[string]*corev1.Node,
	podByName map[string]*corev1.Pod,
	podByNode map[string]*corev1.Pod,
) (unhealthy bool, nodeLabel string, pod *corev1.Pod) {
	if p := podByName[holder]; p != nil {
		nodeName := p.Spec.NodeName
		if nodeName == "" {
			nodeName = holder
		}
		n := nodeByName[p.Spec.NodeName]
		if !kube.PodReadyCond(p) || (p.Spec.NodeName != "" && !vipBGPNodeReady(n)) {
			return true, nodeName, p
		}
		return false, nodeName, p
	}
	n := nodeByName[holder]
	p := podByNode[holder]
	if n == nil || !vipBGPNodeReady(n) {
		return true, holder, p
	}
	if p != nil && !kube.PodReadyCond(p) {
		return true, holder, p
	}
	return false, holder, p
}

func vipBGPResolveSampleSpeaker(
	s promq.Sample,
	nodeByName map[string]*corev1.Node,
	podByName map[string]*corev1.Pod,
	podByNode map[string]*corev1.Pod,
	speakerPods []*corev1.Pod,
) (string, *corev1.Pod) {
	if podName := s.Label("pod", "exported_pod"); podName != "" {
		if p := podByName[podName]; p != nil {
			return vipBGPPodNodeLabel(p), p
		}
	}
	if nodeName := s.Label("node", "kubernetes_node"); nodeName != "" {
		return nodeName, podByNode[nodeName]
	}
	if inst := s.Label("instance"); inst != "" {
		var host string
		if h, _, err := net.SplitHostPort(inst); err == nil {
			host = h
		} else {
			host = strings.Trim(inst, "[]")
		}
		if nodeByName[host] != nil {
			return host, podByNode[host]
		}
		for _, p := range speakerPods {
			if p.Status.PodIP == host || p.Status.HostIP == host {
				return vipBGPPodNodeLabel(p), p
			}
		}
		return host, nil
	}
	return "unknown", nil
}

func vipBGPPodNodeLabel(p *corev1.Pod) string {
	if p.Spec.NodeName != "" {
		return p.Spec.NodeName
	}
	return p.Name
}

func vipBGPNodeReady(n *corev1.Node) bool {
	if n == nil || n.DeletionTimestamp != nil {
		return false
	}
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

func vipBGPIsPromTuple(_ string, lv []string) bool {
	return len(lv) == 3 && (lv[2] == vipBGPReasonBGPDown || lv[2] == vipBGPReasonK8sErr)
}
