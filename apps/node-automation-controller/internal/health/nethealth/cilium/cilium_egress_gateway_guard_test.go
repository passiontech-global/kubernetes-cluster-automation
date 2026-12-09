// cilium_egress_gateway_guard_test.go — coverage for cilium-egress-gateway-guard (13A.1):
// CRD-absent no-op, 0-policies no-op, healthy multi-gateway, no_ready_gateway_node,
// single_gateway_spof, egress_ip_missing, opt-in cilium-agent bounce, and dry-run.
package cilium

import (
	"errors"
	"maps"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeCiliumEgressGWPolicy(name string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumEgressGatewayPolicy",
		"metadata": map[string]any{
			"name": name,
			"uid":  "uid-" + name,
		},
		"spec": spec,
	}}
}

func makeCiliumNodeWithIPs(name string, ips ...string) *unstructured.Unstructured {
	addrs := make([]any, 0, len(ips))
	for _, ip := range ips {
		addrs = append(addrs, map[string]any{"ip": ip, "type": "InternalIP"})
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumNode",
		"metadata":   map[string]any{"name": name},
		"spec":       map[string]any{"addresses": addrs},
	}}
}

func makeCiliumEgressGWNode(name string, ready, unsched bool, labels map[string]string, ip string) *corev1.Node {
	status := corev1.ConditionTrue
	if !ready {
		status = corev1.ConditionFalse
	}
	var addrs []corev1.NodeAddress
	if ip != "" {
		addrs = append(addrs, corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: ip})
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: labels,
		},
		Spec: corev1.NodeSpec{Unschedulable: unsched},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: status}},
			Addresses:  addrs,
		},
	}
}

func makeCiliumAgentPod(name, nodeName string, ready bool, annos map[string]string) *corev1.Pod {
	status := corev1.ConditionTrue
	if !ready {
		status = corev1.ConditionFalse
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   "kube-system",
			UID:         types.UID("uid-" + name),
			Labels:      map[string]string{"k8s-app": "cilium"},
			Annotations: annos,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "DaemonSet",
				Name:       "cilium",
				UID:        "ds-cilium",
				Controller: ptr.To(true),
			}},
		},
		Spec: corev1.PodSpec{NodeName: nodeName},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: status}},
		},
	}
}

func egressGWListKinds() map[schema.GroupVersionResource]string {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[ciliumEgressGWPolicyGVR] = "CiliumEgressGatewayPolicyList"
	return kinds
}

func egressGWGaugeVal(t *testing.T, policy, reason string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_cilium_egress_gateway_degraded",
		map[string]string{"policy": policy, "reason": reason})
}

func TestCiliumEgressGatewayGuardPresenceGate(t *testing.T) {
	t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })

	t.Run("CRD absent returns Pass with zero extra lists", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		dyn := testutil.NewDynamicClient() // CiliumEgressGatewayPolicy not registered
		p := probetest.NewDeps(cs, dyn)
		chkPCiliumEgressGWGuardCheck := NewCiliumEgressGatewayGuardCheck(p)
		chk := chkPCiliumEgressGWGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected Pass=true on absent CRD, got %+v", res)
		}
		if len(cs.Actions()) != 0 {
			t.Fatalf("expected ZERO core clientset calls on absent CRD, got %v", cs.Actions())
		}
	})

	t.Run("zero policies returns Pass with zero extra lists", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		dyn := testutil.NewFakeDyn(egressGWListKinds())
		p := probetest.NewDeps(cs, dyn)
		chkPCiliumEgressGWGuardCheck := NewCiliumEgressGatewayGuardCheck(p)
		chk := chkPCiliumEgressGWGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected Pass=true on 0 policies, got %+v", res)
		}
		if len(cs.Actions()) != 0 {
			t.Fatalf("expected ZERO core clientset calls on 0 policies, got %v", cs.Actions())
		}
	})
}

func TestCiliumEgressGatewayGuardDetection(t *testing.T) {
	base := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)

	t.Run("healthy multi-gateway passes", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		pol := makeCiliumEgressGWPolicy("corp-egress", map[string]any{
			"egressGateways": []any{
				map[string]any{
					"nodeSelector": map[string]any{"matchLabels": map[string]any{"egress-gw": "true"}},
					"egressIP":     "10.20.0.10",
				},
			},
		})
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "10.20.0.10")
		n2 := makeCiliumEgressGWNode("gw-2", true, false, map[string]string{"egress-gw": "true"}, "10.20.0.11")
		cn1 := makeCiliumNodeWithIPs("gw-1", "10.20.0.10")
		cn2 := makeCiliumNodeWithIPs("gw-2", "10.20.0.10")
		a1 := makeCiliumAgentPod("cilium-1", "gw-1", true, nil)
		a2 := makeCiliumAgentPod("cilium-2", "gw-2", true, nil)

		cs := fake.NewSimpleClientset(n1, n2, a1, a2)
		dyn := testutil.NewFakeDyn(egressGWListKinds(), pol, cn1, cn2)
		p := probetest.NewDeps(cs, dyn)
		chkPCiliumEgressGWGuardCheck := NewCiliumEgressGatewayGuardCheck(p)
		probetest.FreezeNow(p, base)
		chk := chkPCiliumEgressGWGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected Pass=true for healthy multi-gateway, got %+v", res)
		}
	})

	t.Run("no_ready_gateway_node", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		pol := makeCiliumEgressGWPolicy("no-gw", map[string]any{
			"egressGateway": map[string]any{
				"nodeSelector": map[string]any{"matchLabels": map[string]any{"egress-gw": "true"}},
			},
		})
		n1 := makeCiliumEgressGWNode("gw-down", false, false, map[string]string{"egress-gw": "true"}, "10.0.0.1")
		n2 := makeCiliumEgressGWNode("gw-cordoned", true, true, map[string]string{"egress-gw": "true"}, "10.0.0.2")

		cs := fake.NewSimpleClientset(n1, n2)
		dyn := testutil.NewFakeDyn(egressGWListKinds(), pol)
		p := probetest.NewDeps(cs, dyn)
		chkPCiliumEgressGWGuardCheck := NewCiliumEgressGatewayGuardCheck(p)
		probetest.FreezeNow(p, base)
		chk := chkPCiliumEgressGWGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected Fail for no_ready_gateway_node")
		}
		if v, ok := egressGWGaugeVal(t, "no-gw", ciliumEgressGWReasonNoReady); !ok || v != 1 {
			t.Fatalf("expected %s gauge=1, got (%v, %v)", ciliumEgressGWReasonNoReady, v, ok)
		}
		evs, _ := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
		if len(evs.Items) != 1 || evs.Items[0].Reason != ciliumEgressGWEventReason {
			t.Fatalf("expected 1 %s event, got %+v", ciliumEgressGWEventReason, evs.Items)
		}
	})

	t.Run("single_gateway_spof", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		pol := makeCiliumEgressGWPolicy("spof-gw", map[string]any{
			"egressGateway": map[string]any{
				"nodeSelector": map[string]any{"matchLabels": map[string]any{"egress-gw": "true"}},
			},
		})
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.1")
		n2 := makeCiliumEgressGWNode("gw-2", false, false, map[string]string{"egress-gw": "true"}, "10.0.0.2")

		cs := fake.NewSimpleClientset(n1, n2)
		dyn := testutil.NewFakeDyn(egressGWListKinds(), pol)
		p := probetest.NewDeps(cs, dyn)
		chkPCiliumEgressGWGuardCheck := NewCiliumEgressGatewayGuardCheck(p)
		probetest.FreezeNow(p, base)
		chk := chkPCiliumEgressGWGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected Fail for single_gateway_spof")
		}
		if v, ok := egressGWGaugeVal(t, "spof-gw", ciliumEgressGWReasonSPOF); !ok || v != 1 {
			t.Fatalf("expected %s gauge=1, got (%v, %v)", ciliumEgressGWReasonSPOF, v, ok)
		}
	})

	t.Run("egress_ip_missing", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		pol := makeCiliumEgressGWPolicy("missing-ip-gw", map[string]any{
			"egressGateway": map[string]any{
				"nodeSelector": map[string]any{"matchLabels": map[string]any{"egress-gw": "true"}},
				"egressIP":     "10.99.99.99",
			},
		})
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.1")
		n2 := makeCiliumEgressGWNode("gw-2", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.2")
		cn1 := makeCiliumNodeWithIPs("gw-1", "10.0.0.1")
		cn2 := makeCiliumNodeWithIPs("gw-2", "10.0.0.2")

		cs := fake.NewSimpleClientset(n1, n2)
		dyn := testutil.NewFakeDyn(egressGWListKinds(), pol, cn1, cn2)
		p := probetest.NewDeps(cs, dyn)
		chkPCiliumEgressGWGuardCheck := NewCiliumEgressGatewayGuardCheck(p)
		probetest.FreezeNow(p, base)
		chk := chkPCiliumEgressGWGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected Fail for egress_ip_missing")
		}
		if v, ok := egressGWGaugeVal(t, "missing-ip-gw", ciliumEgressGWReasonMissingIP); !ok || v != 1 {
			t.Fatalf("expected %s gauge=1, got (%v, %v)", ciliumEgressGWReasonMissingIP, v, ok)
		}
	})
}

func TestCiliumEgressGatewayGuardOptInHealAndDryRun(t *testing.T) {
	base := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)

	t.Run("detect-only when opted out with false does not evict wedged cilium-agent", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		t.Setenv("NODE_AUTOMATION_CILIUM_EGRESS_GW_HEAL_ENABLED", "false")
		pol := makeCiliumEgressGWPolicy("heal-default-off", map[string]any{
			"egressGateway": map[string]any{
				"nodeSelector": map[string]any{"matchLabels": map[string]any{"egress-gw": "true"}},
			},
		})
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.1")
		n2 := makeCiliumEgressGWNode("gw-2", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.2")
		a1 := makeCiliumAgentPod("cilium-1", "gw-1", true, nil)
		a2 := makeCiliumAgentPod("cilium-2", "gw-2", false, nil)
		a2.CreationTimestamp = metav1.NewTime(base.Add(-10 * time.Minute))
		a2.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-10 * time.Minute))

		cs := fake.NewSimpleClientset(n1, n2, a1, a2)
		evicted := false
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicted = true
			}
			return false, nil, nil
		})
		dyn := testutil.NewFakeDyn(egressGWListKinds(), pol)
		p := probetest.NewDeps(cs, dyn)
		chkPCiliumEgressGWGuardCheck := NewCiliumEgressGatewayGuardCheck(p)
		probetest.FreezeNow(p, base)
		chk := chkPCiliumEgressGWGuardCheck
		if loadCiliumEgressGWHealEnabled() {
			t.Fatal("expected healEnabled=false when opted out")
		}

		_ = probetest.Drive(t, t.Context(), p, chk)
		if evicted {
			t.Fatal("detect-only mode with false opt-out must NOT evict cilium-agent")
		}
	})

	t.Run("default-on heal evicts wedged cilium-agent only when alternate healthy gateway exists", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })

		pol := makeCiliumEgressGWPolicy("heal-on", map[string]any{
			"egressGateway": map[string]any{
				"nodeSelector": map[string]any{"matchLabels": map[string]any{"egress-gw": "true"}},
			},
		})
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.1")
		n2 := makeCiliumEgressGWNode("gw-2", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.2")
		a1 := makeCiliumAgentPod("cilium-1", "gw-1", true, nil)
		a2 := makeCiliumAgentPod("cilium-2", "gw-2", false, nil)
		a2.CreationTimestamp = metav1.NewTime(base.Add(-10 * time.Minute))
		a2.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-10 * time.Minute))

		cs := fake.NewSimpleClientset(n1, n2, a1, a2)
		var evictedPods []string
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				ev := act.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
				evictedPods = append(evictedPods, ev.Name)
				return true, ev, nil
			}
			return false, nil, nil
		})
		dyn := testutil.NewFakeDyn(egressGWListKinds(), pol)
		p := probetest.NewDeps(cs, dyn)
		chkPCiliumEgressGWGuardCheck := NewCiliumEgressGatewayGuardCheck(p)
		probetest.FreezeNow(p, base)
		chk := chkPCiliumEgressGWGuardCheck
		if !loadCiliumEgressGWHealEnabled() {
			t.Fatal("expected NODE_AUTOMATION_CILIUM_EGRESS_GW_HEAL_ENABLED default true")
		}

		// Dry-run must NOT evict.
		_ = probetest.Drive(t, heal.WithForceDryRun(t.Context()), p, chk)
		if len(evictedPods) != 0 {
			t.Fatalf("dry-run must NOT evict pods, got %v", evictedPods)
		}

		// Live run with alternate healthy gateway node evicts cilium-2.
		_ = probetest.Drive(t, t.Context(), p, chk)
		if len(evictedPods) != 1 || evictedPods[0] != "cilium-2" {
			t.Fatalf("expected eviction of cilium-2, got %v", evictedPods)
		}
	})

	t.Run("opt-in heal never evicts when no alternate healthy gateway exists", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		t.Setenv("NODE_AUTOMATION_CILIUM_EGRESS_GW_HEAL_ENABLED", "true")

		pol := makeCiliumEgressGWPolicy("no-alt-gw", map[string]any{
			"egressGateway": map[string]any{
				"nodeSelector": map[string]any{"matchLabels": map[string]any{"egress-gw": "true"}},
			},
		})
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.1")
		a1 := makeCiliumAgentPod("cilium-1", "gw-1", false, nil)

		cs := fake.NewSimpleClientset(n1, a1)
		evicted := false
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicted = true
			}
			return false, nil, nil
		})
		dyn := testutil.NewFakeDyn(egressGWListKinds(), pol)
		p := probetest.NewDeps(cs, dyn)
		chkPCiliumEgressGWGuardCheck := NewCiliumEgressGatewayGuardCheck(p)
		probetest.FreezeNow(p, base)
		chk := chkPCiliumEgressGWGuardCheck
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evicted {
			t.Fatal("must NOT evict sole cilium-agent when no alternate healthy gateway exists")
		}
	})

	t.Run("self-heal disabled annotation on pod suppresses eviction", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		t.Setenv("NODE_AUTOMATION_CILIUM_EGRESS_GW_HEAL_ENABLED", "true")

		pol := makeCiliumEgressGWPolicy("opt-out-gw", map[string]any{
			"egressGateway": map[string]any{
				"nodeSelector": map[string]any{"matchLabels": map[string]any{"egress-gw": "true"}},
			},
		})
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.1")
		n2 := makeCiliumEgressGWNode("gw-2", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.2")
		a1 := makeCiliumAgentPod("cilium-1", "gw-1", true, nil)
		a2 := makeCiliumAgentPod("cilium-2", "gw-2", false, map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled})
		a2.CreationTimestamp = metav1.NewTime(base.Add(-10 * time.Minute))
		a2.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-10 * time.Minute))

		cs := fake.NewSimpleClientset(n1, n2, a1, a2)
		evicted := false
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicted = true
			}
			return false, nil, nil
		})
		dyn := testutil.NewFakeDyn(egressGWListKinds(), pol)
		p := probetest.NewDeps(cs, dyn)
		chkPCiliumEgressGWGuardCheck := NewCiliumEgressGatewayGuardCheck(p)
		probetest.FreezeNow(p, base)
		chk := chkPCiliumEgressGWGuardCheck
		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evicted {
			t.Fatal("self-heal=disabled annotation must suppress eviction")
		}
	})

	t.Run("active-standby healthy gateway lacking egressIP is never evicted", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		t.Setenv("NODE_AUTOMATION_CILIUM_EGRESS_GW_HEAL_ENABLED", "true")

		pol := makeCiliumEgressGWPolicy("active-standby", map[string]any{
			"egressGateway": map[string]any{
				"nodeSelector": map[string]any{"matchLabels": map[string]any{"egress-gw": "true"}},
				"egressIP":     "10.20.0.99",
			},
		})
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "10.20.0.10")
		n2 := makeCiliumEgressGWNode("gw-2", true, false, map[string]string{"egress-gw": "true"}, "10.20.0.11")
		cn1 := makeCiliumNodeWithIPs("gw-1", "10.20.0.10", "10.20.0.99")
		cn2 := makeCiliumNodeWithIPs("gw-2", "10.20.0.11")
		a1 := makeCiliumAgentPod("cilium-1", "gw-1", true, nil)
		a2 := makeCiliumAgentPod("cilium-2", "gw-2", true, nil)

		cs := fake.NewSimpleClientset(n1, n2, a1, a2)
		var evictedPods []string
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				ev := act.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
				evictedPods = append(evictedPods, ev.Name)
				return true, ev, nil
			}
			return false, nil, nil
		})
		dyn := testutil.NewFakeDyn(egressGWListKinds(), pol, cn1, cn2)
		p := probetest.NewDeps(cs, dyn)
		chkPCiliumEgressGWGuardCheck := NewCiliumEgressGatewayGuardCheck(p)
		probetest.FreezeNow(p, base)
		chk := chkPCiliumEgressGWGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected Pass=true for active-standby multi-gateway, got %+v", res)
		}
		if len(evictedPods) != 0 {
			t.Fatalf("healthy standby gateway cilium-agent must NEVER be evicted, got %v", evictedPods)
		}
	})
}

func TestCiliumEgressGatewayGuardAnnotationIPTokenMatch(t *testing.T) {
	base := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)

	t.Run("prefix IP 10.0.0.10 in CiliumNode annotation must not match 10.0.0.1", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		pol := makeCiliumEgressGWPolicy("exact-ip", map[string]any{
			"egressGateway": map[string]any{
				"nodeSelector": map[string]any{"matchLabels": map[string]any{"egress-gw": "true"}},
				"egressIP":     "10.0.0.1",
			},
		})
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "192.168.1.1")
		n2 := makeCiliumEgressGWNode("gw-2", true, false, map[string]string{"egress-gw": "true"}, "192.168.1.2")
		cn1 := makeCiliumNodeWithIPs("gw-1", "192.168.1.1")
		cn1.SetAnnotations(map[string]string{"io.cilium/egress-ips": `["10.0.0.10","10.0.0.100"]`})
		cn2 := makeCiliumNodeWithIPs("gw-2", "192.168.1.2")

		cs := fake.NewSimpleClientset(n1, n2)
		dyn := testutil.NewFakeDyn(egressGWListKinds(), pol, cn1, cn2)
		p := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(p, base)
		chk := NewCiliumEgressGatewayGuardCheck(p)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected egress_ip_missing when annotation only contains 10.0.0.10")
		}
		if v, ok := egressGWGaugeVal(t, "exact-ip", ciliumEgressGWReasonMissingIP); !ok || v != 1 {
			t.Fatalf("expected %s gauge=1, got (%v, %v)", ciliumEgressGWReasonMissingIP, v, ok)
		}
	})

	t.Run("exact IP token in comma or JSON annotation matches", func(t *testing.T) {
		if !ciliumEgressGWAnnotationHasIP(`["10.0.0.10","10.0.0.1"]`, "10.0.0.1") {
			t.Fatal("expected JSON array token 10.0.0.1 to match")
		}
		if !ciliumEgressGWAnnotationHasIP("10.0.0.2, 10.0.0.1", "10.0.0.1") {
			t.Fatal("expected comma-separated token 10.0.0.1 to match")
		}
		if ciliumEgressGWAnnotationHasIP("10.0.0.10, 10.0.0.11", "10.0.0.1") {
			t.Fatal("expected 10.0.0.10/10.0.0.11 not to match 10.0.0.1")
		}
		if !ciliumEgressGWAnnotationHasIP(`{"ip":"2001:db8::1"}`, "2001:0db8::1") {
			t.Fatal("expected IPv6 token canonicalization to match")
		}
	})

	t.Run("H2_H5_M15_pod_list_err_and_ds_target_key_and_no_slice_mutation", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		polB := makeCiliumEgressGWPolicy("pol-b", map[string]any{
			"egressGateway": map[string]any{"nodeSelector": map[string]any{"matchLabels": map[string]any{"egress-gw": "true"}}},
		})
		polA := makeCiliumEgressGWPolicy("pol-a", map[string]any{
			"egressGateway": map[string]any{"nodeSelector": map[string]any{"matchLabels": map[string]any{"egress-gw": "true"}}},
		})
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.1")
		cs := fake.NewSimpleClientset(n1)
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("pod list boom")
		})
		dyn := testutil.NewFakeDyn(egressGWListKinds(), polB, polA)
		dyn.PrependReactor("list", "ciliumegressgatewaypolicies", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, &unstructured.UnstructuredList{Items: []unstructured.Unstructured{*polB, *polA}}, nil
		})
		p := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(p, base)
		res := probetest.Drive(t, t.Context(), p, NewCiliumEgressGatewayGuardCheck(p))
		if res.Infra == nil {
			t.Fatalf("expected non-403 pod list failure to record InfraErr (M15), got %+v", res)
		}
		// Census slice in SafeAllUnstructured cache must preserve original order despite sorting policies.
		cached, _ := p.SafeAllUnstructured(t.Context(), ciliumEgressGWPolicyGVR)
		if len(cached) != 2 || cached[0].GetName() != "pol-b" {
			t.Fatalf("expected SafeAllUnstructured census slice order unmutated (pol-b first), got %v", cached)
		}
	})
}

func TestCiliumEgressGatewayGuardH11RolloutGuards(t *testing.T) {
	base := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)

	pol := makeCiliumEgressGWPolicy("rollout-gw", map[string]any{
		"egressGateway": map[string]any{
			"nodeSelector": map[string]any{"matchLabels": map[string]any{"egress-gw": "true"}},
		},
	})

	t.Run("freshly starting pod (<5m) is never evicted across sweeps", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.1")
		n2 := makeCiliumEgressGWNode("gw-2", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.2")
		a1 := makeCiliumAgentPod("cilium-1", "gw-1", true, nil)
		a2 := makeCiliumAgentPod("cilium-2", "gw-2", false, nil)
		a2.CreationTimestamp = metav1.NewTime(base.Add(-2 * time.Minute))
		a2.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-2 * time.Minute))

		cs := fake.NewSimpleClientset(n1, n2, a1, a2)
		var evictions int
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evictions++
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, testutil.NewFakeDyn(egressGWListKinds(), pol))
		probetest.FreezeNow(p, base)
		chk := NewCiliumEgressGatewayGuardCheck(p)

		_ = probetest.Drive(t, t.Context(), p, chk)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evictions != 0 {
			t.Fatalf("H11: young pod (<5m) must NOT be evicted, got %d", evictions)
		}
	})

	t.Run("PodPending (PodInitializing) pod is never evicted even past 5m", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.1")
		n2 := makeCiliumEgressGWNode("gw-2", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.2")
		a1 := makeCiliumAgentPod("cilium-1", "gw-1", true, nil)
		a2 := makeCiliumAgentPod("cilium-2", "gw-2", false, nil)
		a2.CreationTimestamp = metav1.NewTime(base.Add(-10 * time.Minute))
		a2.Status.Phase = corev1.PodPending
		a2.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-10 * time.Minute))

		cs := fake.NewSimpleClientset(n1, n2, a1, a2)
		var evictions int
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evictions++
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, testutil.NewFakeDyn(egressGWListKinds(), pol))
		probetest.FreezeNow(p, base)
		chk := NewCiliumEgressGatewayGuardCheck(p)

		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evictions != 0 {
			t.Fatalf("H11: PodPending cilium-agent must NOT be evicted, got %d", evictions)
		}
	})

	t.Run("recent Ready=False transition (<5m) on old pod is not evicted", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.1")
		n2 := makeCiliumEgressGWNode("gw-2", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.2")
		a1 := makeCiliumAgentPod("cilium-1", "gw-1", true, nil)
		a2 := makeCiliumAgentPod("cilium-2", "gw-2", false, nil)
		a2.CreationTimestamp = metav1.NewTime(base.Add(-30 * time.Minute))
		a2.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-2 * time.Minute))

		cs := fake.NewSimpleClientset(n1, n2, a1, a2)
		var evictions int
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evictions++
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, testutil.NewFakeDyn(egressGWListKinds(), pol))
		probetest.FreezeNow(p, base)
		chk := NewCiliumEgressGatewayGuardCheck(p)

		_ = probetest.Drive(t, t.Context(), p, chk)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evictions != 0 {
			t.Fatalf("H11: pod with <5m Ready=False transition must NOT be evicted, got %d", evictions)
		}
	})

	t.Run("mature PodRunning non-Ready requires >=2 consecutive sweeps before eviction", func(t *testing.T) {
		t.Cleanup(func() { ciliumEgressGWDegradedGauge.Reset() })
		n1 := makeCiliumEgressGWNode("gw-1", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.1")
		n2 := makeCiliumEgressGWNode("gw-2", true, false, map[string]string{"egress-gw": "true"}, "10.0.0.2")
		a1 := makeCiliumAgentPod("cilium-1", "gw-1", true, nil)
		a2 := makeCiliumAgentPod("cilium-2", "gw-2", false, nil)
		a2.CreationTimestamp = metav1.NewTime(base.Add(-10 * time.Minute))
		a2.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-10 * time.Minute))

		cs := fake.NewSimpleClientset(n1, n2, a1, a2)
		var evictedPods []string
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				ev := act.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
				evictedPods = append(evictedPods, ev.Name)
				return true, ev, nil
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, testutil.NewFakeDyn(egressGWListKinds(), pol))
		probetest.FreezeNow(p, base)
		chk := NewCiliumEgressGatewayGuardCheck(p)

		// Sweep 1 (live): streak=1 < 2 -> no eviction!
		_ = probetest.Drive(t, t.Context(), p, chk)
		if len(evictedPods) != 0 {
			t.Fatalf("H11: 1st sweep must NOT evict (requires >=2 consecutive sweeps), got %v", evictedPods)
		}

		// Sweep 2 (live): streak=2 >= 2 -> evicts cilium-2!
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if len(evictedPods) != 1 || evictedPods[0] != "cilium-2" {
			t.Fatalf("H11: 2nd consecutive sweep expected eviction of cilium-2, got %v", evictedPods)
		}
	})
}
