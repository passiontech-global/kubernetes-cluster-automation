package routing

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestIPv6DualStackPostureAuditPureIPv4Noop(t *testing.T) {
	ipv6DualStackPostureRiskGauge.Reset()
	t.Cleanup(ipv6DualStackPostureRiskGauge.Reset)

	n1 := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.1"}},
		},
	}
	cs := fake.NewSimpleClientset(n1)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewIPv6DualStackPostureAudit(d)

	if tier := probefw.ResolveShedTier(CheckNameIPv6DualStackPostureAudit, chk); tier != probefw.Tier2Posture {
		t.Fatalf("ShedTier = %v, want Tier2Posture", tier)
	}
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("pure IPv4 cluster must pass cleanly, got %+v", res)
	}
}

func TestIPv6DualStackPostureAuditDetectsPartialNodesAndBlackhole(t *testing.T) {
	ipv6DualStackPostureRiskGauge.Reset()
	t.Cleanup(ipv6DualStackPostureRiskGauge.Reset)

	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	nDual := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-dual", UID: "n-dual"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses: []corev1.NodeAddress{
				{Type: corev1.NodeInternalIP, Address: "10.0.0.1"},
				{Type: corev1.NodeInternalIP, Address: "2001:db8::1"},
			},
		},
	}
	nV4Only := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-v4only", UID: "n-v4only"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.2"}},
		},
	}
	svcDual := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web", UID: "svc-web"},
		Spec: corev1.ServiceSpec{
			IPFamilies: []corev1.IPFamily{corev1.IPv4Protocol, corev1.IPv6Protocol},
			Selector:   map[string]string{"app": "web"},
		},
	}
	esV4 := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "web-v4",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "web"},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.244.0.5"},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		}},
	}
	cs := fake.NewSimpleClientset(nDual, nV4Only, svcDual, esV4)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := NewIPv6DualStackPostureAudit(d)

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL for partial node IPv6 and dual-stack IPv6 blackhole, got %+v", res)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ipv6_dualstack_posture_risk", map[string]string{
		"target": "w-v4only", "reason": ipv6ReasonNodeMissingIPv6,
	}); !ok || v != 1 {
		t.Fatalf("expected node_missing_ipv6 gauge=1, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ipv6_dualstack_posture_risk", map[string]string{
		"target": "apps/web", "reason": ipv6ReasonServiceEndpointBlackhole,
	}); !ok || v != 1 {
		t.Fatalf("expected service_ipv6_endpoint_blackhole gauge=1, got (%v, %v)", v, ok)
	}
}
