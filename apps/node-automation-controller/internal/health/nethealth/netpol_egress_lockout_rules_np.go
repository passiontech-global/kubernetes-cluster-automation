// netpol_egress_lockout_rules_np.go — standard Kubernetes NetworkPolicy egress
// rule evaluators (DNS/APIServer allow matchers) split from
// netpol_egress_lockout_rules.go.
package nethealth

import (
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func netpolLockoutNPRuleAllowsDNS(rule *networkingv1.NetworkPolicyEgressRule, policyNS string, kubeSystemLabels map[string]string) bool {
	if !netpolLockoutNPPortsAllowDNS(rule.Ports) {
		return false
	}
	if len(rule.To) == 0 {
		return true
	}
	for i := range rule.To {
		if netpolLockoutNPPeerAllowsDNS(&rule.To[i], policyNS, kubeSystemLabels) {
			return true
		}
	}
	return false
}

func netpolLockoutNPPortsAllowDNS(ports []networkingv1.NetworkPolicyPort) bool {
	if len(ports) == 0 {
		return true
	}
	for i := range ports {
		p := &ports[i]
		if p.Protocol != nil && *p.Protocol == corev1.ProtocolSCTP {
			continue
		}
		if netpolLockoutNPPortMatches(p, 53, "dns", "dns-udp", "dns-tcp") {
			return true
		}
	}
	return false
}

func netpolLockoutIPBlockEffective(ib *networkingv1.IPBlock) bool {
	if ib == nil || ib.CIDR == "" {
		return false
	}
	return !slices.Contains(ib.Except, ib.CIDR)
}

func netpolLockoutNPPeerAllowsDNS(peer *networkingv1.NetworkPolicyPeer, policyNS string, kubeSystemLabels map[string]string) bool {
	if peer.IPBlock != nil {
		return netpolLockoutIPBlockEffective(peer.IPBlock)
	}
	if peer.NamespaceSelector != nil {
		if !netpolLockoutMatchesKubeSystem(peer.NamespaceSelector, kubeSystemLabels) {
			return false
		}
		if peer.PodSelector == nil {
			return true
		}
		return netpolLockoutPodSelectorAllowsDNS(peer.PodSelector)
	}
	if peer.PodSelector != nil {
		if policyNS == "kube-system" {
			return netpolLockoutPodSelectorAllowsDNS(peer.PodSelector)
		}
		return false
	}
	return false
}

func netpolLockoutMatchesKubeSystem(nsSel *metav1.LabelSelector, kubeSystemLabels map[string]string) bool {
	sel, err := metav1.LabelSelectorAsSelector(nsSel)
	if err != nil {
		return false
	}
	if sel.Empty() {
		return true
	}
	if len(kubeSystemLabels) > 0 && sel.Matches(labels.Set(kubeSystemLabels)) {
		return true
	}
	synthetic := labels.Set{
		"kubernetes.io/metadata.name": "kube-system",
		"name":                        "kube-system",
	}
	return sel.Matches(synthetic)
}

func netpolLockoutPodSelectorAllowsDNS(podSel *metav1.LabelSelector) bool {
	sel, err := metav1.LabelSelectorAsSelector(podSel)
	if err != nil {
		return false
	}
	if sel.Empty() {
		return true
	}
	for _, candidate := range []labels.Set{
		{"k8s-app": "kube-dns"},
		{"app.kubernetes.io/name": "coredns"},
		{"app": "coredns"},
		{"k8s-app": "coredns"},
	} {
		if sel.Matches(candidate) {
			return true
		}
	}
	return false
}

func netpolLockoutNPRuleAllowsAPIServer(rule *networkingv1.NetworkPolicyEgressRule) bool {
	if !netpolLockoutNPPortsAllowAPIServer(rule.Ports) {
		return false
	}
	if len(rule.To) == 0 {
		return true
	}
	for i := range rule.To {
		peer := &rule.To[i]
		if netpolLockoutIPBlockEffective(peer.IPBlock) {
			if pfx, err := netip.ParsePrefix(peer.IPBlock.CIDR); err == nil {
				nodeLocalAddr := netip.MustParseAddr(netpolLockoutNodeLocalDNSIP)
				if pfx.Bits() == 32 && pfx.Addr() == nodeLocalAddr {
					continue
				}
			}
			return true
		}
		if peer.NamespaceSelector != nil {
			if sel, err := metav1.LabelSelectorAsSelector(peer.NamespaceSelector); err == nil && sel.Empty() {
				if peer.PodSelector == nil {
					return true
				}
				if psel, err := metav1.LabelSelectorAsSelector(peer.PodSelector); err == nil && psel.Empty() {
					return true
				}
			}
		}
	}
	return false
}

func netpolLockoutNPPortsAllowAPIServer(ports []networkingv1.NetworkPolicyPort) bool {
	if len(ports) == 0 {
		return true
	}
	for i := range ports {
		p := &ports[i]
		if p.Protocol != nil && *p.Protocol == corev1.ProtocolUDP {
			continue
		}
		if netpolLockoutNPPortMatches(p, 443, "https", "apiserver") ||
			netpolLockoutNPPortMatches(p, 6443, "https", "apiserver") {
			return true
		}
	}
	return false
}

func netpolLockoutNPPortMatches(p *networkingv1.NetworkPolicyPort, target int32, named ...string) bool {
	if p.Port == nil {
		return true
	}
	if p.Port.Type == intstr.Int {
		start := p.Port.IntVal
		end := start
		if p.EndPort != nil && *p.EndPort >= start {
			end = *p.EndPort
		}
		return target >= start && target <= end
	}
	name := strings.ToLower(p.Port.StrVal)
	return slices.Contains(named, name)
}
