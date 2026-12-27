// ipv6_dualstack_posture_audit.go — observe-only audit check
// "ipv6-dualstack-posture-audit" (Wave 3 P2 #12): presence-gated controller
// posture check for IPv6 and dual-stack clusters detecting:
//  1. Partial dual-stack node IPv6 assignment (some Ready nodes carry global/ULA
//     IPv6 addresses while peer Ready nodes lack IPv6).
//  2. Service / EndpointSlice IP family mismatch (Services declaring IPv6 /
//     RequireDualStack when no nodes carry IPv6, or dual-stack Services with
//     Ready IPv4 endpoints but zero Ready IPv6 endpoints — silent IPv6 blackhole).
//  3. Optional PromQL IPv6 drop/blackhole signals (Cilium IPv6 drops or host
//     IPv6 InNoRoutes spikes).
//
// Strictly observe-only: clean PASS no-op on IPv4-only clusters (zero PromQL
// queries). Never mutates Nodes, Services, or EndpointSlices.
package routing

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameIPv6DualStackPostureAudit is the registry check name for ipv6-dualstack-posture-audit.
	CheckNameIPv6DualStackPostureAudit = "ipv6-dualstack-posture-audit"

	ipv6ReasonNodeMissingIPv6          = "node_missing_ipv6"
	ipv6ReasonServiceFamilyMismatch    = "service_ipv6_family_mismatch"
	ipv6ReasonServiceEndpointBlackhole = "service_ipv6_endpoint_blackhole"
	ipv6ReasonPromDropSpike            = "ipv6_drop_spike"

	ipv6PostureEventReason   = "IPv6DualStackPostureRisk"
	ipv6PostureEventCooldown = 6 * time.Hour
	ipv6PostureMaxEvents     = 20

	ipv6DropPromQuery = `sum by (node, instance) (increase(node_netstat_Ip6_InNoRoutes[10m])) > 0 or sum by (node, instance) (increase(cilium_drop_count_total{reason=~".*IPv6.*|.*Unsupported L3.*"}[10m])) > 0`
)

var ipv6DualStackPostureRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_ipv6_dualstack_posture_risk",
	Help: "1 while an IPv6 or dual-stack cluster has partial node IPv6 assignment, Service/EndpointSlice IPv6 family mismatch or blackhole, or IPv6 drop spikes.",
}, []string{"target", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(ipv6DualStackPostureRiskGauge)
}

type ipv6DualStackPostureAuditCheck struct{}

type ipv6TieredCheck struct {
	*probefw.ManagedCheck
}

func (ipv6TieredCheck) ShedTier() probefw.ShedTier { return probefw.Tier2Posture }

// NewIPv6DualStackPostureAudit constructs the observe-only
// ipv6-dualstack-posture-audit check.
func NewIPv6DualStackPostureAudit(d *probefw.Deps) probefw.Check {
	c := &ipv6DualStackPostureAuditCheck{}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameIPv6DualStackPostureAudit,
		Gauge:         ipv6DualStackPostureRiskGauge,
		WhyPrefix:     "IPv6/dual-stack posture risk: ",
		EventCooldown: ipv6PostureEventCooldown,
		EventMaxSweep: ipv6PostureMaxEvents,
		Run:           c.run,
	})
	return ipv6TieredCheck{ManagedCheck: mc}
}

func (c *ipv6DualStackPostureAuditCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("node list forbidden (403)")
		}
		return sc.CarryInfraFinish("node list error", fmt.Errorf("list nodes: %w", err))
	}
	svcs, err := sc.Deps.AllServices(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("service list forbidden (403)")
		}
		return sc.CarryInfraFinish("service list error", fmt.Errorf("list services: %w", err))
	}
	epSlices, err := sc.Deps.AllEndpointSlices(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("endpointslice list forbidden (403)")
		}
		return sc.CarryInfraFinish("endpointslice list error", fmt.Errorf("list endpointslices: %w", err))
	}

	var readyNodesWithV6 []*corev1.Node
	var readyNodesMissingV6 []*corev1.Node
	for i := range nodes {
		n := &nodes[i]
		if n.DeletionTimestamp != nil || !kube.NodeReady(n) {
			continue
		}
		if nodeHasNonLinkLocalIPv6(n) {
			readyNodesWithV6 = append(readyNodesWithV6, n)
		} else {
			readyNodesMissingV6 = append(readyNodesMissingV6, n)
		}
	}

	var ipv6Svcs []*corev1.Service
	for i := range svcs {
		svc := &svcs[i]
		if svc.DeletionTimestamp != nil || svc.Spec.Type == corev1.ServiceTypeExternalName {
			continue
		}
		if serviceExpectsIPv6(svc) {
			ipv6Svcs = append(ipv6Svcs, svc)
		}
	}

	v4ReadyBySvc := map[string]int{}
	v6ReadyBySvc := map[string]int{}
	hasIPv6Slices := false
	for i := range epSlices {
		sl := &epSlices[i]
		if sl.DeletionTimestamp != nil {
			continue
		}
		if sl.AddressType == discoveryv1.AddressTypeIPv6 {
			hasIPv6Slices = true
		}
		svcName := sl.Labels[discoveryv1.LabelServiceName]
		if svcName == "" {
			continue
		}
		key := sl.Namespace + "/" + svcName
		readyCount := 0
		for j := range sl.Endpoints {
			ep := &sl.Endpoints[j]
			if len(ep.Addresses) == 0 {
				continue
			}
			if ptr.Deref(ep.Conditions.Ready, true) && !ptr.Deref(ep.Conditions.Terminating, false) {
				readyCount += len(ep.Addresses)
			}
		}
		switch sl.AddressType {
		case discoveryv1.AddressTypeIPv4:
			v4ReadyBySvc[key] += readyCount
		case discoveryv1.AddressTypeIPv6:
			v6ReadyBySvc[key] += readyCount
		}
	}

	// Presence gate: pure IPv4 cluster -> clean PASS no-op with zero PromQL.
	if len(readyNodesWithV6) == 0 && len(ipv6Svcs) == 0 && !hasIPv6Slices {
		return sc.Finish()
	}

	// 1. Partial dual-stack node IPv6 assignment.
	if len(readyNodesWithV6) > 0 && len(readyNodesMissingV6) > 0 {
		slices.SortFunc(readyNodesMissingV6, func(a, b *corev1.Node) int {
			return cmp.Compare(a.Name, b.Name)
		})
		for _, n := range readyNodesMissingV6 {
			key := n.Name + "/" + ipv6ReasonNodeMissingIPv6
			detail := fmt.Sprintf("node %s lacks global/ULA IPv6 address while %d peer Ready node(s) have IPv6", n.Name, len(readyNodesWithV6))
			sc.Emit(key, []string{n.Name, ipv6ReasonNodeMissingIPv6}, detail)
			if sc.Events != nil && !sc.Events.Capped() {
				sc.Events.Emit(ctx, "ipv6.node."+n.Name, k8sevents.WarningEvent{
					Namespace: metav1.NamespaceDefault,
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Node",
						Name:       n.Name,
						UID:        n.UID,
					},
					Reason: ipv6PostureEventReason,
					Note:   detail,
				})
			}
		}
	}

	// 2. Service / EndpointSlice IPv6 family mismatch and dual-stack IPv6 blackholes.
	slices.SortFunc(ipv6Svcs, func(a, b *corev1.Service) int {
		if d := cmp.Compare(a.Namespace, b.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.Name, b.Name)
	})
	for _, svc := range ipv6Svcs {
		svcKey := svc.Namespace + "/" + svc.Name
		wantsV4, wantsV6 := serviceIPFamilies(svc)
		if wantsV6 && len(readyNodesWithV6) == 0 {
			key := svcKey + "/" + ipv6ReasonServiceFamilyMismatch
			detail := fmt.Sprintf("Service %s requests IPv6 (%v) on a cluster with 0 Ready IPv6 nodes", svcKey, svc.Spec.IPFamilies)
			sc.Emit(key, []string{svcKey, ipv6ReasonServiceFamilyMismatch}, detail)
			emitIPv6ServiceEvent(ctx, sc, svc, "ipv6.mismatch."+svcKey, detail)
			continue
		}
		if wantsV4 && wantsV6 && v4ReadyBySvc[svcKey] > 0 && v6ReadyBySvc[svcKey] == 0 {
			key := svcKey + "/" + ipv6ReasonServiceEndpointBlackhole
			detail := fmt.Sprintf("dual-stack Service %s has %d Ready IPv4 endpoints but 0 Ready IPv6 endpoints (IPv6 blackhole)", svcKey, v4ReadyBySvc[svcKey])
			sc.Emit(key, []string{svcKey, ipv6ReasonServiceEndpointBlackhole}, detail)
			emitIPv6ServiceEvent(ctx, sc, svc, "ipv6.blackhole."+svcKey, detail)
		} else if !wantsV4 && wantsV6 && len(svc.Spec.Selector) > 0 && v4ReadyBySvc[svcKey] > 0 && v6ReadyBySvc[svcKey] == 0 {
			key := svcKey + "/" + ipv6ReasonServiceFamilyMismatch
			detail := fmt.Sprintf("IPv6-only Service %s has %d Ready IPv4 endpoints and 0 Ready IPv6 endpoints", svcKey, v4ReadyBySvc[svcKey])
			sc.Emit(key, []string{svcKey, ipv6ReasonServiceFamilyMismatch}, detail)
			emitIPv6ServiceEvent(ctx, sc, svc, "ipv6.v6only."+svcKey, detail)
		}
	}

	// 3. Optional PromQL IPv6 drop/blackhole signals.
	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{
			Name:     "ipv6_drops",
			Query:    ipv6DropPromQuery,
			Optional: true,
		}},
	})
	if sw.Skipped() || !sw.OK() || sw.At(0).Err != nil {
		sc.CarryLedgerWhere("ipv6 promql unavailable", func(_ string, lv []string) bool {
			return len(lv) >= 2 && lv[1] == ipv6ReasonPromDropSpike
		})
	} else {
		seenNode := map[string]bool{}
		for _, s := range sw.At(0).Samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
				continue
			}
			target := cmp.Or(strings.TrimSpace(s.Node()), strings.TrimSpace(s.Label("instance")), "cluster")
			if seenNode[target] {
				continue
			}
			seenNode[target] = true
			key := target + "/" + ipv6ReasonPromDropSpike
			detail := fmt.Sprintf("IPv6 drop/no-route spike on %s (+%.0f/10m)", target, s.Value)
			sc.Emit(key, []string{target, ipv6ReasonPromDropSpike}, detail)
		}
	}

	return sc.Finish()
}

func emitIPv6ServiceEvent(ctx context.Context, sc *probefw.SweepContext, svc *corev1.Service, cdKey, detail string) {
	if sc.Events == nil || sc.Events.Capped() {
		return
	}
	sc.Events.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: svc.Namespace,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Service",
			Namespace:  svc.Namespace,
			Name:       svc.Name,
			UID:        svc.UID,
		},
		Reason: ipv6PostureEventReason,
		Note:   detail,
	})
}

func nodeHasNonLinkLocalIPv6(n *corev1.Node) bool {
	for _, a := range n.Status.Addresses {
		if a.Type != corev1.NodeInternalIP && a.Type != corev1.NodeExternalIP {
			continue
		}
		if addr, err := netip.ParseAddr(strings.TrimSpace(a.Address)); err == nil &&
			addr.Is6() && !addr.Is4In6() && !addr.IsLinkLocalUnicast() && !addr.IsLoopback() {
			return true
		}
	}
	for _, cidr := range n.Spec.PodCIDRs {
		if pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil && pfx.Addr().Is6() {
			return true
		}
	}
	return false
}

func serviceIPFamilies(svc *corev1.Service) (wantsV4, wantsV6 bool) {
	for _, fam := range svc.Spec.IPFamilies {
		switch fam {
		case corev1.IPv4Protocol:
			wantsV4 = true
		case corev1.IPv6Protocol:
			wantsV6 = true
		}
	}
	if !wantsV4 && !wantsV6 {
		if svc.Spec.IPFamilyPolicy != nil && *svc.Spec.IPFamilyPolicy == corev1.IPFamilyPolicyRequireDualStack {
			return true, true
		}
		for _, ip := range append([]string{svc.Spec.ClusterIP}, svc.Spec.ClusterIPs...) {
			if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
				if addr.Is4() {
					wantsV4 = true
				} else if addr.Is6() {
					wantsV6 = true
				}
			}
		}
	}
	return wantsV4, wantsV6
}

func serviceExpectsIPv6(svc *corev1.Service) bool {
	_, wantsV6 := serviceIPFamilies(svc)
	return wantsV6
}
