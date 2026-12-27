package cilium

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestCiliumHairpinPolicyAudit(t *testing.T) {
	ciliumHairpinPolicyRiskGauge.Reset()
	t.Cleanup(ciliumHairpinPolicyRiskGauge.Reset)

	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)

	svcBlockedCNP := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "solo-cnp", UID: "svc-cnp"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.10", Selector: map[string]string{"app": "solo-cnp"}},
	}
	podBlockedCNP := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "solo-cnp-0", Labels: map[string]string{"app": "solo-cnp"}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	esBlockedCNP := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: "apps", Name: "solo-cnp-es", Labels: map[string]string{discoveryv1.LabelServiceName: "solo-cnp"}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.244.0.10"},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "solo-cnp-0"},
		}},
	}
	cnpStrict := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "cilium.io/v2",
			"kind":       "CiliumNetworkPolicy",
			"metadata":   map[string]any{"namespace": "apps", "name": "solo-cnp-ingress"},
			"spec": map[string]any{
				"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "solo-cnp"}},
				"ingress": []any{
					map[string]any{
						"fromEndpoints": []any{
							map[string]any{"matchLabels": map[string]any{"app": "frontend"}},
						},
					},
				},
			},
		},
	}

	svcBlockedNP := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "solo-np", UID: "svc-np"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.11", Selector: map[string]string{"app": "solo-np"}},
	}
	podBlockedNP := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "solo-np-0", Labels: map[string]string{"app": "solo-np"}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	esBlockedNP := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: "apps", Name: "solo-np-es", Labels: map[string]string{discoveryv1.LabelServiceName: "solo-np"}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.244.0.11"},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "solo-np-0"},
		}},
	}
	npStrict := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "solo-np-ingress"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "solo-np"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{
					PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "frontend"}},
				}},
			}},
		},
	}

	// Safe multi-replica service must NOT flag.
	svcHA := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "ha-svc", UID: "svc-ha"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.12", Selector: map[string]string{"app": "solo-np"}},
	}
	esHA := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: "apps", Name: "ha-svc-es", Labels: map[string]string{discoveryv1.LabelServiceName: "ha-svc"}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"10.244.0.11"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "solo-np-0"}},
			{Addresses: []string{"10.244.0.12"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}, TargetRef: &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "solo-np-1"}},
		},
	}

	cs := fake.NewSimpleClientset(svcBlockedCNP, podBlockedCNP, esBlockedCNP, svcBlockedNP, podBlockedNP, esBlockedNP, npStrict, svcHA, esHA)
	d := probetest.NewDeps(cs, probetest.OpDyn(cnpStrict))
	probetest.FreezeNow(d, base)
	chk := NewCiliumHairpinPolicyAudit(d)

	if tier := probefw.ResolveShedTier(CheckNameCiliumHairpinPolicyAudit, chk); tier != probefw.Tier2Posture {
		t.Fatalf("ShedTier = %v, want Tier2Posture", tier)
	}

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL without InfraErr, got %+v", res)
	}
	for _, svcName := range []string{"solo-cnp", "solo-np"} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cilium_hairpin_policy_risk", map[string]string{
			"namespace": "apps", "service": svcName,
		}); !ok || v != 1 {
			t.Fatalf("expected gauge=1 for %s, got (%v, %v)", svcName, v, ok)
		}
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_cilium_hairpin_policy_risk", map[string]string{
		"namespace": "apps", "service": "ha-svc",
	}); ok {
		t.Fatal("multi-replica Service ha-svc must not emit hairpin risk")
	}
	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 2 {
		t.Fatalf("expected 2 ServiceHairpinPolicyDrop events, got %d (err=%v)", len(evs.Items), err)
	}
	for _, ev := range evs.Items {
		if ev.Reason != hairpinEventReason {
			t.Fatalf("unexpected event reason %q", ev.Reason)
		}
	}

	// Cilium CRD 403 must still audit K8s NetworkPolicies!
	dyn403 := probetest.OpDyn()
	dyn403.PrependReactor("list", "ciliumnetworkpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "cilium.io", Resource: "ciliumnetworkpolicies"}, "", nil)
	})
	d403 := probetest.NewDeps(cs, dyn403)
	probetest.FreezeNow(d403, base)
	chk403 := NewCiliumHairpinPolicyAudit(d403)
	res403 := probetest.Drive(t, t.Context(), d403, chk403)
	if res403.Pass || res403.Infra != nil {
		t.Fatalf("expected K8s NetworkPolicy hairpin detection to still work on CNP 403, got %+v", res403)
	}
	// Repeat sweep under CNP 403 must NOT duplicate freshly-emitted findings in Why.
	probetest.FreezeNow(d403, base.Add(time.Minute))
	res403b := probetest.Drive(t, t.Context(), d403, chk403)
	if cnt := strings.Count(res403b.Why, "apps/solo-np"); cnt != 1 {
		t.Fatalf("CarryLedgerWhere duplicated freshly-emitted finding in Why (count=%d): %q", cnt, res403b.Why)
	}

	// Self-namespace NetworkPolicy using kubernetes.io/metadata.name must be treated as allowing self!
	npSelfByMeta := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "allow-same-ns-meta"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{corev1.LabelMetadataName: "prod"},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{"app": "api"},
					},
				}},
			}},
		},
	}
	if !npIngressAllowsSelf(npSelfByMeta, "prod", nil, map[string]string{"app": "api"}) {
		t.Fatal("npIngressAllowsSelf must allow self when NamespaceSelector matches kubernetes.io/metadata.name")
	}
	if npIngressAllowsSelf(npSelfByMeta, "other-ns", nil, map[string]string{"app": "api"}) {
		t.Fatal("npIngressAllowsSelf must reject non-matching kubernetes.io/metadata.name")
	}

	// CiliumClusterwideNetworkPolicy strict ingress blocking single-replica Service must also flag.
	svcCCNP := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "solo-ccnp", UID: "svc-ccnp"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.15", Selector: map[string]string{"app": "solo-ccnp"}},
	}
	podCCNP := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "solo-ccnp-0", Labels: map[string]string{"app": "solo-ccnp"}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	esCCNP := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: "apps", Name: "solo-ccnp-es", Labels: map[string]string{discoveryv1.LabelServiceName: "solo-ccnp"}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.244.0.15"},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "solo-ccnp-0"},
		}},
	}
	ccnpStrict := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "cilium.io/v2",
			"kind":       "CiliumClusterwideNetworkPolicy",
			"metadata":   map[string]any{"name": "strict-clusterwide-ingress"},
			"spec": map[string]any{
				"endpointSelector": map[string]any{
					"matchLabels": map[string]any{
						"k8s:io.kubernetes.pod.namespace": "apps",
						"app":                             "solo-ccnp",
					},
				},
				"ingress": []any{
					map[string]any{
						"fromEndpoints": []any{
							map[string]any{"matchLabels": map[string]any{"app": "gateway"}},
						},
					},
				},
			},
		},
	}
	ciliumHairpinPolicyRiskGauge.Reset()
	csCCNP := fake.NewSimpleClientset(svcCCNP, podCCNP, esCCNP)
	dCCNP := probetest.NewDeps(csCCNP, probetest.OpDyn(ccnpStrict))
	probetest.FreezeNow(dCCNP, base)
	resCCNP := probetest.Drive(t, t.Context(), dCCNP, NewCiliumHairpinPolicyAudit(dCCNP))
	if resCCNP.Pass || resCCNP.Infra != nil || !strings.Contains(resCCNP.Why, "CiliumClusterwideNetworkPolicy/strict-clusterwide-ingress") {
		t.Fatalf("expected CiliumClusterwideNetworkPolicy hairpin FAIL, got %+v", resCCNP)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cilium_hairpin_policy_risk", map[string]string{
		"namespace": "apps", "service": "solo-ccnp",
	}); !ok || v != 1 {
		t.Fatalf("expected gauge=1 for solo-ccnp, got (%v, %v)", v, ok)
	}
}
