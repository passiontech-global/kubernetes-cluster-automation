// cilium_egress_gateway_guard.go — health check "cilium-egress-gateway-guard" (13A.1):
// strictly presence-gated guard monitoring Cilium Egress Gateway policies
// (cilium.io/v2 CiliumEgressGatewayPolicy) against live Ready/schedulable
// gateway Nodes, optional CiliumNode IP sets, and cilium-agent pod readiness.
//
// Presence gate:
//   - Lists cilium.io/v2 CiliumEgressGatewayPolicy via c.SafeAllUnstructured.
//   - When the CRD is absent or 0 policies exist, returns Pass=true immediately
//     with ZERO extra API lists or PromQL queries.
//
// Detection:
//   - Resolves spec.egressGateway / spec.egressGateways[] nodeSelector against
//     live Ready/schedulable Nodes (and Cilium agent readiness when present).
//   - Emits node_automation_cilium_egress_gateway_degraded{policy,reason} and
//     deduped Warning Events (CiliumEgressGatewayDegraded) for:
//   - no_ready_gateway_node: 0 healthy Ready/schedulable gateway nodes match
//   - single_gateway_spof: exactly 1 healthy gateway node matches (SPOF)
//   - egress_ip_missing: explicit egressIP is not present on any healthy
//     gateway node (checked via Node.Status.Addresses, CiliumNode addresses,
//     and cilium-agent pod IPs/annotations)
//
// Remediation (default-on, opt-out with "false"):
//   - NODE_AUTOMATION_CILIUM_EGRESS_GW_HEAL_ENABLED (default true): bounces
//     the wedged cilium-agent pod on a gateway node ONLY when an alternate
//     healthy gateway/standby node exists (HealAllowed + TargetBreaker +
//     heal.EvictPodNotFound, enforcing dry-run and passiontech.dev/self-heal).
//
// SYMBOL HYGIENE: every package-private symbol uses the ciliumEgressGW* prefix.
package cilium

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameCiliumEgressGatewayGuard is the registry check name for 13A.1.
	CheckNameCiliumEgressGatewayGuard = "cilium-egress-gateway-guard"

	ciliumEgressGWReasonNoReady   = "no_ready_gateway_node"
	ciliumEgressGWReasonSPOF      = "single_gateway_spof"
	ciliumEgressGWReasonMissingIP = "egress_ip_missing"

	ciliumEgressGWEventReason   = "CiliumEgressGatewayDegraded"
	ciliumEgressGWEventCooldown = 30 * time.Minute
	ciliumEgressGWHealCooldown  = 30 * time.Minute
)

var (
	ciliumEgressGWPolicyGVR = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2", Resource: "ciliumegressgatewaypolicies",
	}
	ciliumEgressGWNodeGVR = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2", Resource: "ciliumnodes",
	}

	ciliumEgressGWDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cilium_egress_gateway_degraded",
		Help: "1 while a CiliumEgressGatewayPolicy has no ready gateway node, a single-gateway SPOF, or a missing explicit egressIP.",
	}, []string{"policy", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(ciliumEgressGWDegradedGauge)
}

type ciliumEgressGWGuardCheck struct {
	*probefw.Deps

	healEnabled   bool
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewCiliumEgressGatewayGuardCheck constructs the cilium-egress-gateway-guard
// check, resolving NODE_AUTOMATION_CILIUM_EGRESS_GW_HEAL_ENABLED once at construction.
func NewCiliumEgressGatewayGuardCheck(d *probefw.Deps) probefw.Check {
	return &ciliumEgressGWGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate("NODE_AUTOMATION_CILIUM_EGRESS_GW_HEAL_ENABLED", true),
	}
}

type ciliumEgressGWEntry struct {
	selector labels.Selector
	egressIP string
	validSel bool
}

type ciliumEgressGWHealCand struct {
	policy string
	node   string
	pod    *corev1.Pod
}

func (c *ciliumEgressGWGuardCheck) Run(ctx context.Context) probefw.Result {
	if r := c.RequireDyn("cilium egress gateway guard"); r != nil {
		return *r
	}
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, ciliumEgressGWEventCooldown)

	var rep probefw.SweepReport
	policies, err := c.SafeAllUnstructured(ctx, ciliumEgressGWPolicyGVR)
	switch {
	case kube.IsCRDAbsent(err):
		return rep.Result(&c.emitted, ciliumEgressGWDegradedGauge.DeleteLabelValues,
			"cilium egress gateway degraded: ", ", ")
	case apierrors.IsForbidden(err):
		rep.CarryLedger(&c.emitted, "ciliumegressgatewaypolicies list forbidden (403)")
		return rep.Result(&c.emitted, ciliumEgressGWDegradedGauge.DeleteLabelValues,
			"cilium egress gateway degraded: ", ", ")
	case err != nil:
		rep.CarryAsInfra(&c.emitted, "ciliumegressgatewaypolicies list error",
			fmt.Errorf("list CiliumEgressGatewayPolicy: %w", err))
		return rep.Result(&c.emitted, ciliumEgressGWDegradedGauge.DeleteLabelValues,
			"cilium egress gateway degraded: ", ", ")
	}
	if len(policies) == 0 {
		return rep.Result(&c.emitted, ciliumEgressGWDegradedGauge.DeleteLabelValues,
			"cilium egress gateway degraded: ", ", ")
	}

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			rep.CarryLedger(&c.emitted, "node list forbidden (403)")
			return rep.Result(&c.emitted, ciliumEgressGWDegradedGauge.DeleteLabelValues,
				"cilium egress gateway degraded: ", ", ")
		}
		rep.CarryAsInfra(&c.emitted, "node list error", fmt.Errorf("list nodes: %w", err))
		return rep.Result(&c.emitted, ciliumEgressGWDegradedGauge.DeleteLabelValues,
			"cilium egress gateway degraded: ", ", ")
	}

	pods, podsErr := c.AllPods(ctx)
	if podsErr != nil {
		log.V(1).Info("cilium-egress-gateway-guard pod list unavailable", "error", podsErr)
	}
	agentByNode := ciliumEgressGWAgentsByNode(pods)

	ciliumNodesByName := map[string]*unstructured.Unstructured{}
	if cns, cnErr := c.SafeAllUnstructured(ctx, ciliumEgressGWNodeGVR); cnErr == nil {
		for i := range cns {
			ciliumNodesByName[cns[i].GetName()] = &cns[i]
		}
	}

	slices.SortFunc(policies, func(a, b unstructured.Unstructured) int {
		if d := cmp.Compare(a.GetNamespace(), b.GetNamespace()); d != 0 {
			return d
		}
		return cmp.Compare(a.GetName(), b.GetName())
	})

	var healCands []ciliumEgressGWHealCand
	seenHealNode := map[string]bool{}

	for i := range policies {
		pol := &policies[i]
		polLabel := ciliumEgressGWPolicyLabel(pol)
		entries := ciliumEgressGWExtractEntries(pol)
		if len(entries) == 0 {
			continue
		}

		healthyNodes := map[string]*corev1.Node{}
		wedgedNodes := map[string]*corev1.Pod{}
		missingEgressIP := false

		for _, entry := range entries {
			if !entry.validSel {
				continue
			}
			entryHealthy := make([]*corev1.Node, 0)

			for j := range nodes {
				n := &nodes[j]
				if !entry.selector.Matches(labels.Set(n.Labels)) {
					continue
				}
				if !ciliumEgressGWNodeSchedulableReady(n) {
					continue
				}
				agent := agentByNode[n.Name]
				if agent != nil && !kube.PodReadyCond(agent) {
					if agent.DeletionTimestamp == nil {
						wedgedNodes[n.Name] = agent
					}
					continue
				}
				healthyNodes[n.Name] = n
				entryHealthy = append(entryHealthy, n)
			}

			if entry.egressIP != "" && !ciliumEgressGWIsWildcardIP(entry.egressIP) && len(entryHealthy) > 0 {
				ipFound := false
				for _, hn := range entryHealthy {
					if ciliumEgressGWNodeHasIP(hn, ciliumNodesByName[hn.Name], agentByNode[hn.Name], entry.egressIP) {
						ipFound = true
						break
					}
				}
				if !ipFound {
					missingEgressIP = true
				}
			}
		}

		var reasons []string
		switch {
		case len(healthyNodes) == 0:
			reasons = append(reasons, ciliumEgressGWReasonNoReady)
		case len(healthyNodes) == 1:
			reasons = append(reasons, ciliumEgressGWReasonSPOF)
		}
		if missingEgressIP {
			reasons = append(reasons, ciliumEgressGWReasonMissingIP)
		}

		for _, reason := range reasons {
			key := polLabel + "/" + reason
			rep.Emit(ciliumEgressGWDegradedGauge, key, []string{polLabel, reason},
				fmt.Sprintf("%s (%s)", polLabel, reason))
			c.emitWarning(ctx, log, now, pol, polLabel, reason)
		}

		// Collect wedged cilium-agent pods on gateway nodes ONLY when >=1 healthy
		// alternate gateway node exists for this policy. Never mark a healthy
		// standby gateway node (e.g. active-standby egressIP) as wedged.
		if len(healthyNodes) >= 1 && len(wedgedNodes) > 0 {
			for nodeName, agentPod := range wedgedNodes {
				if healthyNodes[nodeName] != nil {
					continue
				}
				if seenHealNode[nodeName] {
					continue
				}
				seenHealNode[nodeName] = true
				healCands = append(healCands, ciliumEgressGWHealCand{
					policy: polLabel,
					node:   nodeName,
					pod:    agentPod,
				})
			}
		}
	}

	if c.healEnabled && len(healCands) > 0 {
		c.healWedgedAgents(ctx, log, healCands, now)
	}

	return rep.Result(&c.emitted, ciliumEgressGWDegradedGauge.DeleteLabelValues,
		"cilium egress gateway degraded: ", ", ")
}

func (c *ciliumEgressGWGuardCheck) emitWarning(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pol *unstructured.Unstructured,
	polLabel, reason string,
) {
	evNs := pol.GetNamespace()
	if evNs == "" {
		evNs = "default"
	}
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown,
		probefw.SelfHealKey(CheckNameCiliumEgressGatewayGuard, "ev/"+polLabel+"/"+reason),
		ciliumEgressGWEventCooldown, now, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("cilium-egress-gw-"+pol.GetName(), pol.GetName()+"/"+reason, now),
			Namespace: evNs,
			Reason:    ciliumEgressGWEventReason,
			Note: fmt.Sprintf("CiliumEgressGatewayPolicy %s degraded: %s",
				polLabel, reason),
			Regarding: corev1.ObjectReference{
				APIVersion: "cilium.io/v2",
				Kind:       "CiliumEgressGatewayPolicy",
				Name:       pol.GetName(),
				Namespace:  pol.GetNamespace(),
				UID:        pol.GetUID(),
			},
			ReportingInstance: c.Name,
		})
}

func (c *ciliumEgressGWGuardCheck) healWedgedAgents(
	ctx context.Context,
	log logr.Logger,
	cands []ciliumEgressGWHealCand,
	now time.Time,
) {
	slices.SortFunc(cands, func(a, b ciliumEgressGWHealCand) int {
		return cmp.Compare(a.node, b.node)
	})
	ctx = heal.WithModuleIfUnset(ctx, CheckNameCiliumEgressGatewayGuard)

	for _, cand := range cands {
		pod := cand.pod
		podKey := pod.Namespace + "/" + pod.Name
		healKey := probefw.SelfHealKey(CheckNameCiliumEgressGatewayGuard, podKey)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: ciliumEgressGWHealCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}

		targetKey := pod.Namespace + "." + pod.Name
		if allowed, reason := heal.TryAcquireTarget(CheckNameCiliumEgressGatewayGuard, targetKey, now); !allowed {
			heal.RefundGrant(now)
			log.Info("DEFER: cilium-egress-gateway-guard target circuit open",
				"policy", cand.policy, "node", cand.node, "pod", podKey, "reason", reason)
			continue
		}

		evicted, refused, notFound, err := heal.EvictPodNotFound(ctx, c.CS, &c.Heals, healKey, pod, now)
		switch {
		case err != nil:
			if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
				kube.ReleaseWorkloadDisruption(ctx, pod)
				heal.RefundTarget(CheckNameCiliumEgressGatewayGuard, targetKey, now)
				heal.RefundGrant(now)
				log.V(1).Info("DEFER: cilium-agent eviction absorbed",
					"policy", cand.policy, "node", cand.node, "pod", podKey, "error", err)
				continue
			}
			c.IncError(ctx)
			log.Error(err, "cilium-agent eviction failed for egress gateway node",
				"policy", cand.policy, "node", cand.node, "pod", podKey)
		case refused:
			heal.RefundTarget(CheckNameCiliumEgressGatewayGuard, targetKey, now)
			heal.RefundGrant(now)
			if notFound {
				log.V(1).Info("DEFER: cilium-agent pod vanished before eviction",
					"policy", cand.policy, "node", cand.node, "pod", podKey)
			}
		case evicted:
			metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameCiliumEgressGatewayGuard).Inc()
			log.Info("ACTION: evicted wedged cilium-agent on egress gateway node",
				"policy", cand.policy, "node", cand.node, "pod", podKey)
		}
	}
}

func ciliumEgressGWPolicyLabel(u *unstructured.Unstructured) string {
	if ns := u.GetNamespace(); ns != "" {
		return ns + "/" + u.GetName()
	}
	return u.GetName()
}

func ciliumEgressGWExtractEntries(pol *unstructured.Unstructured) []ciliumEgressGWEntry {
	var out []ciliumEgressGWEntry
	if gwMap, ok := k8smeta.NestedMap(pol.Object, "spec", "egressGateway"); ok && len(gwMap) > 0 {
		out = append(out, ciliumEgressGWParseEntry(gwMap))
	}
	if gwList, ok := k8smeta.NestedSlice(pol.Object, "spec", "egressGateways"); ok {
		for _, item := range gwList {
			if m, ok := item.(map[string]any); ok && len(m) > 0 {
				out = append(out, ciliumEgressGWParseEntry(m))
			}
		}
	}
	return out
}

func ciliumEgressGWParseEntry(m map[string]any) ciliumEgressGWEntry {
	egressIP, _ := k8smeta.NestedString(m, "egressIP")
	egressIP = strings.TrimSpace(egressIP)

	rawSel, ok := m["nodeSelector"].(map[string]any)
	if !ok {
		return ciliumEgressGWEntry{egressIP: egressIP, validSel: false}
	}
	var ls metav1.LabelSelector
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(rawSel, &ls); err != nil {
		return ciliumEgressGWEntry{egressIP: egressIP, validSel: false}
	}
	sel, err := metav1.LabelSelectorAsSelector(&ls)
	if err != nil {
		return ciliumEgressGWEntry{egressIP: egressIP, validSel: false}
	}
	return ciliumEgressGWEntry{
		selector: sel,
		egressIP: egressIP,
		validSel: true,
	}
}

func ciliumEgressGWNodeSchedulableReady(n *corev1.Node) bool {
	if n == nil || n.DeletionTimestamp != nil || n.Spec.Unschedulable {
		return false
	}
	if kube.HasRemediationOrOutOfServiceTaint(n) {
		return false
	}
	return nodeReady(n)
}

func ciliumEgressGWAgentsByNode(pods []corev1.Pod) map[string]*corev1.Pod {
	out := map[string]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName == "" {
			continue
		}
		if p.Namespace != "kube-system" && p.Namespace != "cilium" {
			continue
		}
		isAgent := p.Labels["k8s-app"] == "cilium" ||
			p.Labels["app.kubernetes.io/name"] == "cilium-agent" ||
			(strings.HasPrefix(p.Name, "cilium-") &&
				!strings.HasPrefix(p.Name, "cilium-operator-") &&
				!strings.HasPrefix(p.Name, "cilium-envoy-"))
		if !isAgent {
			continue
		}
		if existing, ok := out[p.Spec.NodeName]; !ok || (kube.PodReadyCond(p) && !kube.PodReadyCond(existing)) {
			out[p.Spec.NodeName] = p
		}
	}
	return out
}

func ciliumEgressGWIsWildcardIP(ip string) bool {
	return ip == "0.0.0.0" || ip == "::"
}

func ciliumEgressGWNodeHasIP(
	node *corev1.Node,
	cn *unstructured.Unstructured,
	agent *corev1.Pod,
	egressIP string,
) bool {
	if node != nil {
		for _, addr := range node.Status.Addresses {
			if strings.TrimSpace(addr.Address) == egressIP {
				return true
			}
		}
	}
	if cn != nil {
		for _, path := range [][]string{{"spec", "addresses"}, {"status", "addresses"}} {
			if addrs, ok := k8smeta.NestedSlice(cn.Object, path...); ok {
				for _, item := range addrs {
					if m, ok := item.(map[string]any); ok {
						if ip, _ := k8smeta.NestedString(m, "ip"); strings.TrimSpace(ip) == egressIP {
							return true
						}
					}
				}
			}
		}
		for _, v := range cn.GetAnnotations() {
			if ciliumEgressGWAnnotationHasIP(v, egressIP) {
				return true
			}
		}
	}
	if agent != nil {
		if strings.TrimSpace(agent.Status.HostIP) == egressIP {
			return true
		}
		for _, pip := range agent.Status.PodIPs {
			if strings.TrimSpace(pip.IP) == egressIP {
				return true
			}
		}
	}
	return false
}

func ciliumEgressGWAnnotationHasIP(val, egressIP string) bool {
	targetAddr, targetErr := netip.ParseAddr(strings.TrimSpace(egressIP))
	tokens := strings.FieldsFunc(val, func(r rune) bool {
		if unicode.IsSpace(r) {
			return true
		}
		switch r {
		case ',', '"', '\'', '[', ']', '{', '}', ';', '(', ')', '=':
			return true
		}
		return false
	})
	for _, tok := range tokens {
		if targetErr == nil {
			if addr, err := netip.ParseAddr(tok); err == nil && addr == targetAddr {
				return true
			}
			continue
		}
		if tok == egressIP {
			return true
		}
	}
	return false
}
