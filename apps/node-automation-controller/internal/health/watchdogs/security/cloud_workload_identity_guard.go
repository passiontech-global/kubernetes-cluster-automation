// cloud_workload_identity_guard.go — health check "cloud-workload-identity-guard" (Wave 14B.2):
// presence-gated guard detecting local cloud workload identity proxy failures
// (EKS Pod Identity Agent / GKE Metadata Server) and IRSA/STS throttling:
//  1. NodeCondition WorkloadIdentityProxyDegraded (written by host-agent Wave 14A.1)
//     with live heartbeat.
//  2. DaemonSet proxy pods (eks-pod-identity-agent / gke-metadata-server) unready
//     or CrashLoopBackOff on Ready nodes sustained >= 5m.
//  3. PromQL STS throttling / 429 rate spikes when Prometheus is configured.
//
// Emits node_automation_cloud_workload_identity_degraded{component,node,reason} and
// cooldown-deduped Warning Event CloudWorkloadIdentityDegraded.
//
// Default-ON remediation (NODE_AUTOMATION_WORKLOAD_IDENTITY_HEAL_ENABLED, default true):
// bounces at most 1 wedged proxy pod per sweep via DeletePodHealOnNode on the degraded
// node when the condition/unready state persists >= 5m (30m cooldown, full dry-run,
// budget, TargetBreaker, node-scoped maintenance).
package security

import (
	"cmp"
	"context"
	"fmt"
	"math"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// CheckNameCloudWorkloadIdentityGuard is the registry check name for
	// cloud-workload-identity-guard.
	CheckNameCloudWorkloadIdentityGuard = "cloud-workload-identity-guard"

	cloudWIHealEnv             = "NODE_AUTOMATION_WORKLOAD_IDENTITY_HEAL_ENABLED"
	cloudWIComponentEKS        = "eks-pod-identity-agent"
	cloudWIComponentGKE        = "gke-metadata-server"
	cloudWIComponentSTS        = "sts"
	cloudWIReasonCondDegraded  = "proxy_condition_degraded"
	cloudWIReasonPodUnready    = "proxy_pod_unready"
	cloudWIReasonSTSThrottling = "sts_throttling"
	cloudWIEventReason         = "CloudWorkloadIdentityDegraded"

	cloudWIHeartbeatMaxAge = 10 * time.Minute
	cloudWIPersistMinAge   = 5 * time.Minute
	cloudWIHealCooldown    = 30 * time.Minute
	cloudWIEventCooldown   = 30 * time.Minute
	cloudWIMaxEventsSweep  = 20

	cloudWISTSThrottlePromQL = `sum by (node, instance) (rate(aws_sts_throttled_requests_total[5m]) > 0)`
)

var cloudWIDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_cloud_workload_identity_degraded",
	Help: "1 while a node workload identity proxy (EKS Pod Identity / GKE Metadata) or STS exchange is degraded.",
}, []string{"component", "node", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(cloudWIDegradedGauge)
}

type cloudWIFinding struct {
	component string
	node      string
	reason    string
	detail    string
	ns        string
	regarding corev1.ObjectReference
}

type cloudWIBounceCandidate struct {
	component string
	node      string
	pod       *corev1.Pod
}

type cloudWorkloadIdentityGuardCheck struct {
	*probefw.Deps

	healEnabled   bool
	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewCloudWorkloadIdentityGuardCheck constructs the cloud-workload-identity-guard
// check, resolving NODE_AUTOMATION_WORKLOAD_IDENTITY_HEAL_ENABLED (default true) once.
func NewCloudWorkloadIdentityGuardCheck(d *probefw.Deps) probefw.Check {
	return &cloudWorkloadIdentityGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate(cloudWIHealEnv, true),
	}
}

func (c *cloudWorkloadIdentityGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, cloudWIEventCooldown, cloudWIMaxEventsSweep, cmp.Or(c.Name, CheckNameCloudWorkloadIdentityGuard), now)

	var rep probefw.SweepReport
	var findings []cloudWIFinding
	var bounceCandidates []cloudWIBounceCandidate
	liveFirstSeen := map[string]bool{}

	nodes, nodeErr := c.AllNodes(ctx)
	if nodeErr != nil {
		rep.CarryLedgerWhere(&c.emitted, "node list error", func(_ string, lv []string) bool {
			return len(lv) > 2 && lv[2] == cloudWIReasonCondDegraded
		})
		rep.InfraErr(nodeErr)
	}
	pods, podErr := c.AllPods(ctx)
	if podErr != nil {
		rep.CarryLedgerWhere(&c.emitted, "pod list error", func(_ string, lv []string) bool {
			return len(lv) > 2 && lv[2] == cloudWIReasonPodUnready
		})
		rep.InfraErr(podErr)
	}

	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}

	proxyPodsByNode := map[string]map[string]*corev1.Pod{}
	if podErr == nil {
		proxyPodsByNode = collectCloudWIProxyPods(pods)
		findings, bounceCandidates = c.scanProxyPods(ctx, log, now, nodeByName, proxyPodsByNode, liveFirstSeen, findings, bounceCandidates)
	}

	if nodeErr == nil {
		findings, bounceCandidates = c.scanNodeConditions(ctx, log, now, nodes, proxyPodsByNode, liveFirstSeen, findings, bounceCandidates)
	}

	sw := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{Name: "sts_throttle", Query: cloudWISTSThrottlePromQL}},
		Report:  &rep,
		Ledger:  &c.emitted,
		CarryPred: func(_ string, lv []string) bool {
			return len(lv) > 2 && lv[2] == cloudWIReasonSTSThrottling
		},
		UnconfiguredReason: "prometheus unconfigured",
		QueryErrorReason:   "prometheus unavailable",
	})
	promOK := sw.OK()
	if promOK {
		findings = append(findings, c.scanSTSThrottling(log, now, sw.At(0).Samples, liveFirstSeen)...)
	} else if sw.Unconfigured {
		log.V(1).Info("cloud-workload-identity-guard: prometheus unconfigured — skipping STS throttle query")
	} else {
		log.V(1).Info("cloud-workload-identity-guard: prometheus query failed", "error", sw.Err)
	}

	c.firstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		if podErr != nil && strings.HasPrefix(k, "pod/") {
			return true
		}
		if nodeErr != nil && strings.HasPrefix(k, "cond/") {
			return true
		}
		if !promOK && strings.HasPrefix(k, "sts/") {
			return true
		}
		return false
	})

	slices.SortFunc(findings, func(a, b cloudWIFinding) int {
		if x := cmp.Compare(a.component, b.component); x != 0 {
			return x
		}
		if x := cmp.Compare(a.node, b.node); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})

	for _, f := range findings {
		key := f.component + "/" + f.node + "/" + f.reason
		rep.Emit(cloudWIDegradedGauge, key, []string{f.component, f.node, f.reason}, f.detail)
		if !em.Capped() {
			c.emitWarning(ctx, em, f)
		}
	}

	if c.healEnabled && len(bounceCandidates) > 0 && nodeErr == nil && podErr == nil {
		c.maybeBounceProxyPod(ctx, log, now, nodeByName, bounceCandidates)
	}

	return rep.Result(&c.emitted, cloudWIDegradedGauge.DeleteLabelValues,
		"cloud workload identity degraded: ", ", ")
}

func cloudWIComponentForPod(p *corev1.Pod) string {
	ctrl := metav1.GetControllerOf(p)
	if ctrl == nil || ctrl.Kind != "DaemonSet" {
		return ""
	}
	switch {
	case ctrl.Name == cloudWIComponentEKS || strings.HasPrefix(p.Name, cloudWIComponentEKS):
		return cloudWIComponentEKS
	case ctrl.Name == cloudWIComponentGKE || strings.HasPrefix(p.Name, cloudWIComponentGKE):
		return cloudWIComponentGKE
	default:
		return ""
	}
}

func collectCloudWIProxyPods(pods []corev1.Pod) map[string]map[string]*corev1.Pod {
	out := map[string]map[string]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || p.Spec.NodeName == "" {
			continue
		}
		comp := cloudWIComponentForPod(p)
		if comp == "" {
			continue
		}
		byComp := out[p.Spec.NodeName]
		if byComp == nil {
			byComp = map[string]*corev1.Pod{}
			out[p.Spec.NodeName] = byComp
		}
		if _, exists := byComp[comp]; !exists {
			byComp[comp] = p
		}
	}
	return out
}

func (c *cloudWorkloadIdentityGuardCheck) scanProxyPods(
	_ context.Context,
	log logr.Logger,
	now time.Time,
	nodeByName map[string]*corev1.Node,
	proxyPodsByNode map[string]map[string]*corev1.Pod,
	liveFirstSeen map[string]bool,
	findings []cloudWIFinding,
	bounces []cloudWIBounceCandidate,
) ([]cloudWIFinding, []cloudWIBounceCandidate) {
	for nodeName, byComp := range proxyPodsByNode {
		node := nodeByName[nodeName]
		if node != nil && !kube.NodeReady(node) {
			continue
		}
		for comp, pod := range byComp {
			if pod.Status.Phase == corev1.PodRunning && kube.PodReadyCond(pod) {
				continue
			}
			fsKey := "pod/" + comp + "/" + nodeName
			liveFirstSeen[fsKey] = true
			if !probefw.Persisted(&c.firstSeen, fsKey, now, cloudWIPersistMinAge, log) {
				continue
			}
			findings = append(findings, cloudWIFinding{
				component: comp,
				node:      nodeName,
				reason:    cloudWIReasonPodUnready,
				detail:    fmt.Sprintf("%s pod %s/%s on node %s unready >=%s", comp, pod.Namespace, pod.Name, nodeName, cloudWIPersistMinAge),
				ns:        pod.Namespace,
				regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  pod.Namespace,
					Name:       pod.Name,
					UID:        pod.UID,
				},
			})
			bounces = append(bounces, cloudWIBounceCandidate{
				component: comp,
				node:      nodeName,
				pod:       pod,
			})
		}
	}
	return findings, bounces
}

func (c *cloudWorkloadIdentityGuardCheck) scanNodeConditions(
	_ context.Context,
	log logr.Logger,
	now time.Time,
	nodes []corev1.Node,
	proxyPodsByNode map[string]map[string]*corev1.Pod,
	liveFirstSeen map[string]bool,
	findings []cloudWIFinding,
	bounces []cloudWIBounceCandidate,
) ([]cloudWIFinding, []cloudWIBounceCandidate) {
	condType := corev1.NodeConditionType(nodecond.WorkloadIdentityProxyDegraded)
	for i := range nodes {
		n := &nodes[i]
		cond := kube.NodeCondition(n, condType)
		if cond == nil || cond.Status != corev1.ConditionTrue ||
			!kube.CondHeartbeatLive(cond, cloudWIHeartbeatMaxAge, now) {
			continue
		}
		comp := cloudWIComponentEKS
		var proxyPod *corev1.Pod
		if byComp := proxyPodsByNode[n.Name]; len(byComp) > 0 {
			for _, candidateComp := range []string{cloudWIComponentEKS, cloudWIComponentGKE} {
				if p := byComp[candidateComp]; p != nil {
					comp = candidateComp
					proxyPod = p
					break
				}
			}
		}
		findings = append(findings, cloudWIFinding{
			component: comp,
			node:      n.Name,
			reason:    cloudWIReasonCondDegraded,
			detail:    fmt.Sprintf("node %s reports %s: %s", n.Name, nodecond.WorkloadIdentityProxyDegraded, cond.Message),
			ns:        metav1.NamespaceSystem,
			regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       n.Name,
				UID:        n.UID,
			},
		})
		fsKey := "cond/" + comp + "/" + n.Name
		liveFirstSeen[fsKey] = true
		if !cond.LastTransitionTime.IsZero() {
			c.firstSeen.Seed(fsKey, cond.LastTransitionTime.Time)
		}
		if proxyPod != nil && kube.NodeReady(n) &&
			probefw.Persisted(&c.firstSeen, fsKey, now, cloudWIPersistMinAge, log) {
			bounces = append(bounces, cloudWIBounceCandidate{
				component: comp,
				node:      n.Name,
				pod:       proxyPod,
			})
		}
	}
	return findings, bounces
}

func (c *cloudWorkloadIdentityGuardCheck) scanSTSThrottling(
	log logr.Logger,
	now time.Time,
	samples []promq.Sample,
	liveFirstSeen map[string]bool,
) []cloudWIFinding {
	var out []cloudWIFinding
	seenNode := map[string]bool{}
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
			continue
		}
		node := cmp.Or(strings.TrimSpace(s.Node()), strings.TrimSpace(s.Label("instance")), "cluster")
		if seenNode[node] {
			continue
		}
		seenNode[node] = true
		fsKey := "sts/" + node
		liveFirstSeen[fsKey] = true
		if !probefw.Persisted(&c.firstSeen, fsKey, now, cloudWIPersistMinAge, log) {
			continue
		}
		out = append(out, cloudWIFinding{
			component: cloudWIComponentSTS,
			node:      node,
			reason:    cloudWIReasonSTSThrottling,
			detail:    fmt.Sprintf("AWS STS throttling rate=%.2f/s on %s >=%s", s.Value, node, cloudWIPersistMinAge),
			ns:        metav1.NamespaceSystem,
			regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       node,
			},
		})
	}
	return out
}

func (c *cloudWorkloadIdentityGuardCheck) emitWarning(
	ctx context.Context,
	em *k8sevents.EventEmitter,
	f cloudWIFinding,
) bool {
	cdKey := "cloudwi." + f.component + "." + f.node + "." + f.reason
	evNS := cmp.Or(f.ns, metav1.NamespaceSystem)
	if f.regarding.Namespace == "" {
		evNS = metav1.NamespaceDefault
	}
	return em.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: evNS,
		Regarding: f.regarding,
		Reason:    cloudWIEventReason,
		Note:      f.detail,
	})
}

func (c *cloudWorkloadIdentityGuardCheck) maybeBounceProxyPod(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	nodeByName map[string]*corev1.Node,
	candidates []cloudWIBounceCandidate,
) {
	slices.SortFunc(candidates, func(a, b cloudWIBounceCandidate) int {
		if x := cmp.Compare(a.node, b.node); x != 0 {
			return x
		}
		return cmp.Compare(a.component, b.component)
	})
	seenPod := map[string]bool{}
	for _, cand := range candidates {
		pod := cand.pod
		if pod == nil || pod.DeletionTimestamp != nil || pod.Spec.NodeName == "" {
			continue
		}
		podKey := pod.Namespace + "/" + pod.Name
		if seenPod[podKey] {
			continue
		}
		seenPod[podKey] = true
		if node := nodeByName[pod.Spec.NodeName]; node == nil || !kube.NodeReady(node) {
			continue
		}
		targetKey := kube.PodControllerKey(pod) + "/" + cand.node
		selfHealKey := probefw.SelfHealKey(CheckNameCloudWorkloadIdentityGuard, targetKey)
		if c.Heals.CooledDown(selfHealKey, cloudWIHealCooldown, now) {
			continue
		}
		if allowed, reason := c.TryAcquireTarget(ctx, CheckNameCloudWorkloadIdentityGuard, targetKey, now); !allowed {
			log.Info("DEFER: workload identity proxy bounce target circuit open",
				"pod", podKey, "node", cand.node, "reason", reason)
			continue
		}
		if c.DeletePodHeal(ctx, log, probefw.PodHealOpts{Check: CheckNameCloudWorkloadIdentityGuard, TargetKey: targetKey, Pod: pod, Cooldown: cloudWIHealCooldown, Now: now, Scope: heal.ScopeNode}) {
			return
		}
		c.RefundTarget(ctx, CheckNameCloudWorkloadIdentityGuard, targetKey, now)
		if heal.ResolvePolicy(ctx, c.Policy).IsDryRunContext(heal.WithModuleIfUnset(ctx, CheckNameCloudWorkloadIdentityGuard)) {
			return
		}
	}
}
