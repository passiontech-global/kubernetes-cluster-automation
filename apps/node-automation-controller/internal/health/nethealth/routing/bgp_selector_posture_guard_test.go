// bgp_selector_posture_guard_test.go — unit tests for P08 bgp-selector-posture-guard.
package routing

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	internaltestutil "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func bgpGuardTestDyn(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := maps.Clone(internaltestutil.DynListKinds())
	kinds[k8smeta.GVRCustomResourceDefinition] = "CustomResourceDefinitionList"
	kinds[gvrCiliumBGPClusterConfigV2] = "CiliumBGPClusterConfigList"
	kinds[gvrCiliumBGPClusterConfigV2Alpha1] = "CiliumBGPClusterConfigList"
	kinds[gvrCiliumBGPPeeringPolicyV2Alpha1] = "CiliumBGPPeeringPolicyList"
	kinds[gvrCalicoBGPPeerV1] = "BGPPeerList"
	return internaltestutil.NewFakeDyn(kinds, objs...)
}

func bgpCRDMarker(group, plural, kind string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata":   map[string]any{"name": plural + "." + group},
		"spec": map[string]any{
			"group": group,
			"names": map[string]any{
				"plural": plural,
				"kind":   kind,
			},
		},
	}}
}

func makeBGPReadyNode(name string, labels map[string]string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: labels,
		},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			},
		},
	}
}

func resetBGPPostureGauges(t *testing.T) {
	t.Helper()
	bgpSelectorIssueGauge.Reset()
	policySelectorOrphanGauge.Reset()
	t.Cleanup(func() {
		bgpSelectorIssueGauge.Reset()
		policySelectorOrphanGauge.Reset()
	})
}

func assertNoClusterMutations(t *testing.T, cs *fake.Clientset, dyn *dynamicfake.FakeDynamicClient) {
	t.Helper()
	for _, a := range cs.Actions() {
		v := a.GetVerb()
		if v == "create" && a.GetResource().Resource == "events" {
			continue
		}
		if v == "create" || v == "update" || v == "patch" || v == "delete" || v == "delete-collection" {
			t.Fatalf("unexpected mutating clientset action %s on %s", v, a.GetResource().Resource)
		}
	}
	for _, a := range dyn.Actions() {
		v := a.GetVerb()
		if v == "create" || v == "update" || v == "patch" || v == "delete" || v == "delete-collection" {
			t.Fatalf("unexpected mutating dynamic action %s on %s", v, a.GetResource().Resource)
		}
	}
}

func TestBGPSelectorPostureGuardPresenceGatedO1(t *testing.T) {
	resetBGPPostureGauges(t)

	cs := fake.NewClientset(makeBGPReadyNode("w1", map[string]string{"kubernetes.io/os": "linux"}))
	dyn := bgpGuardTestDyn()

	var dynLists []string
	dyn.PrependReactor("list", "*", func(a ktesting.Action) (bool, runtime.Object, error) {
		dynLists = append(dynLists, a.GetResource().Group+"/"+a.GetResource().Resource)
		return false, nil, nil
	})
	var nodeLists int
	cs.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		nodeLists++
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, dyn)
	d.Policy = heal.NewPolicy()
	probetest.FreezeNow(d, time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))

	chk := NewBGPSelectorPostureGuard(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass, got %+v", res)
	}
	if len(dynLists) != 1 || dynLists[0] != "apiextensions.k8s.io/customresourcedefinitions" {
		t.Fatalf("expected only CRD list call when BGP/CNP CRDs absent, got %v", dynLists)
	}
	if nodeLists != 0 {
		t.Fatalf("expected 0 node list calls when BGP CRDs absent, got %d", nodeLists)
	}
	assertNoClusterMutations(t, cs, dyn)
}

func TestBGPSelectorZeroMatchDeprecatedAndSuddenDrop(t *testing.T) {
	resetBGPPostureGauges(t)

	var mu sync.Mutex
	var escalations []heal.EscalationEvent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if err := json.UnmarshalRead(r.Body, &ev); err == nil {
			mu.Lock()
			escalations = append(escalations, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n1 := makeBGPReadyNode("w1", map[string]string{"rack": "a", "kubernetes.io/os": "linux"})
	n2 := makeBGPReadyNode("w2", map[string]string{"rack": "a", "kubernetes.io/os": "linux"})
	n3 := makeBGPReadyNode("w3", map[string]string{"rack": "a", "kubernetes.io/os": "linux"})
	n4 := makeBGPReadyNode("w4", map[string]string{"rack": "a", "kubernetes.io/os": "linux"})

	ciliumClusterCfg := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumBGPClusterConfig",
		"metadata":   map[string]any{"name": "bgp-rack-a"},
		"spec": map[string]any{
			"nodeSelector": map[string]any{
				"matchLabels": map[string]any{"rack": "a"},
			},
		},
	}}
	ciliumPeeringDeprecated := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2alpha1",
		"kind":       "CiliumBGPPeeringPolicy",
		"metadata":   map[string]any{"name": "legacy-master-bgp"},
		"spec": map[string]any{
			"nodeSelector": map[string]any{
				"matchLabels": map[string]any{
					"node-role.kubernetes.io/master": "",
					"beta.kubernetes.io/os":          "linux",
				},
			},
		},
	}}
	calicoPeer := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "crd.projectcalico.org/v1",
		"kind":       "BGPPeer",
		"metadata":   map[string]any{"name": "tor-rack-a"},
		"spec": map[string]any{
			"nodeSelector": "has(rack) && rack == 'a'",
		},
	}}

	cs := fake.NewClientset(n1, n2, n3, n4)
	dyn := bgpGuardTestDyn(
		bgpCRDMarker("cilium.io", "ciliumbgpclusterconfigs", "CiliumBGPClusterConfig"),
		bgpCRDMarker("cilium.io", "ciliumbgppeeringpolicies", "CiliumBGPPeeringPolicy"),
		bgpCRDMarker("crd.projectcalico.org", "bgppeers", "BGPPeer"),
		ciliumClusterCfg,
		ciliumPeeringDeprecated,
		calicoPeer,
	)

	d := probetest.NewDeps(cs, dyn)
	d.Policy = heal.NewPolicy()
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, base)
	if err := d.Policy.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL: srv.URL,
		Now:        func() time.Time { return d.Now() },
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.Policy.ShutdownEscalation(context.Background())
	})

	chk := NewBGPSelectorPostureGuard(d)

	// Sweep 1 (t=0): legacy-master-bgp has deprecated_label + zero_match pending (<5m).
	// bgp-rack-a and tor-rack-a match 4/4 Ready nodes.
	cs.ClearActions()
	dyn.ClearActions()
	res := probetest.Drive(t, context.Background(), d, chk)
	assertNoClusterMutations(t, cs, dyn)
	if res.Pass {
		t.Fatal("expected Pass=false for deprecated_label")
	}
	if got := testutil.ToFloat64(bgpSelectorIssueGauge.WithLabelValues("CiliumBGPPeeringPolicy", "legacy-master-bgp", bgpReasonDeprecated)); got != 1 {
		t.Fatalf("deprecated_label gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(bgpSelectorIssueGauge.WithLabelValues("CiliumBGPPeeringPolicy", "legacy-master-bgp", bgpReasonZeroMatch)); got != 0 {
		t.Fatalf("zero_match gauge must not fire at t=0 (<5m), got %v", got)
	}

	// Sweep 2 (t=5m): remove rack=a label from 3 of 4 nodes -> >=50% sudden_match_drop (4 -> 1)
	// AND legacy-master-bgp hits >=5m zero_match!
	for _, name := range []string{"w2", "w3", "w4"} {
		upd := makeBGPReadyNode(name, map[string]string{"kubernetes.io/os": "linux"})
		if _, err := cs.CoreV1().Nodes().Update(context.Background(), upd, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	cs.ClearActions()
	dyn.ClearActions()
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	res = probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected Pass=false at t=5m")
	}

	if got := testutil.ToFloat64(bgpSelectorIssueGauge.WithLabelValues("CiliumBGPPeeringPolicy", "legacy-master-bgp", bgpReasonZeroMatch)); got != 1 {
		t.Fatalf("zero_match gauge at t=5m = %v, want 1", got)
	}
	if got := testutil.ToFloat64(bgpSelectorIssueGauge.WithLabelValues("CiliumBGPClusterConfig", "bgp-rack-a", bgpReasonSuddenDrop)); got != 1 {
		t.Fatalf("CiliumBGPClusterConfig sudden_match_drop = %v, want 1", got)
	}
	if got := testutil.ToFloat64(bgpSelectorIssueGauge.WithLabelValues("BGPPeer", "tor-rack-a", bgpReasonSuddenDrop)); got != 1 {
		t.Fatalf("Calico BGPPeer sudden_match_drop = %v, want 1", got)
	}

	// Verify Warning Event for sudden_match_drop and critical escalation.
	evList, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var dropEvents int
	for i := range evList.Items {
		if evList.Items[i].Reason == "BGPSelectorSuddenMatchDrop" {
			dropEvents++
		}
	}
	if dropEvents < 2 {
		t.Fatalf("expected >=2 BGPSelectorSuddenMatchDrop Warning Events, got %d", dropEvents)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(escalations)
		mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	hasCriticalDrop := false
	for _, ev := range escalations {
		if ev.SourceModule != CheckNameBGPSelectorPostureGuard {
			t.Fatalf("SourceModule = %q, want %q", ev.SourceModule, CheckNameBGPSelectorPostureGuard)
		}
		if ev.GuardrailReason == "bgp_selector_sudden_match_drop" && ev.Severity == "critical" {
			hasCriticalDrop = true
			break
		}
	}
	mu.Unlock()
	if !hasCriticalDrop {
		t.Fatalf("expected critical bgp_selector_sudden_match_drop escalation, got %+v", escalations)
	}

	assertNoClusterMutations(t, cs, dyn)
}

func TestBGPSelectorHeavyNetworkPolicyBlastRadiusAudit(t *testing.T) {
	resetBGPPostureGauges(t)

	nsProd := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "prod"}}
	livePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "prod",
			Name:      "web-1",
			Labels:    map[string]string{"app": "web"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	scaledZeroDeploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "batch-worker"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(0)),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "batch"}},
			},
		},
	}
	npHealthy := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "allow-web"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
		},
	}
	npScaledZero := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "allow-batch-scaled-zero"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "batch"}},
		},
	}
	npOrphan := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "orphan-netpol"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "deleted-svc"}},
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{
					From: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{"kubernetes.io/metadata.name": "ghost-ns"},
							},
						},
					},
				},
			},
		},
	}
	cnpOrphan := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumNetworkPolicy",
		"metadata":   map[string]any{"namespace": "prod", "name": "orphan-cnp"},
		"spec": map[string]any{
			"endpointSelector": map[string]any{
				"matchLabels": map[string]any{"app": "gone"},
			},
			"egress": []any{
				map[string]any{
					"toEndpoints": []any{
						map[string]any{
							"matchLabels": map[string]any{"k8s:io.kubernetes.pod.namespace": "vanished-ns"},
						},
					},
				},
			},
		},
	}}

	cs := fake.NewClientset(nsProd, livePod, scaledZeroDeploy, npHealthy, npScaledZero, npOrphan)
	dyn := bgpGuardTestDyn(
		bgpCRDMarker("cilium.io", "ciliumnetworkpolicies", "CiliumNetworkPolicy"),
		cnpOrphan,
	)

	d := probetest.NewDeps(cs, dyn)
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, base)

	chk := NewBGPSelectorPostureGuard(d)

	// Sweep 1 (t=0): vanished_namespace fires immediately; zero_match_pods needs >=24h.
	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected vanished_namespace finding at t=0")
	}
	if got := testutil.ToFloat64(policySelectorOrphanGauge.WithLabelValues("NetworkPolicy", "prod", "orphan-netpol", netpolReasonVanishedN)); got != 1 {
		t.Fatalf("NetworkPolicy vanished_namespace gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(policySelectorOrphanGauge.WithLabelValues("CiliumNetworkPolicy", "prod", "orphan-cnp", netpolReasonVanishedN)); got != 1 {
		t.Fatalf("CiliumNetworkPolicy vanished_namespace gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(policySelectorOrphanGauge.WithLabelValues("NetworkPolicy", "prod", "orphan-netpol", netpolReasonZeroPods)); got != 0 {
		t.Fatalf("zero_match_pods must not fire at t=0 (<24h), got %v", got)
	}

	// Sweep 2 (t=10m): HeavyCadence skips (30m interval), carries vanished_namespace cleanly without extra list.
	probetest.FreezeNow(d, base.Add(10*time.Minute))
	res = probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected carried vanished_namespace finding at t=10m")
	}

	// Sweep 3 (t=24h): HeavyCadence runs -> zero_match_pods >=24h fires for orphan-netpol and orphan-cnp,
	// while allow-web and allow-batch-scaled-zero remain excluded!
	probetest.FreezeNow(d, base.Add(24*time.Hour))
	res = probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected Pass=false at t=24h")
	}
	if got := testutil.ToFloat64(policySelectorOrphanGauge.WithLabelValues("NetworkPolicy", "prod", "orphan-netpol", netpolReasonZeroPods)); got != 1 {
		t.Fatalf("NetworkPolicy zero_match_pods at t=24h = %v, want 1", got)
	}
	if got := testutil.ToFloat64(policySelectorOrphanGauge.WithLabelValues("CiliumNetworkPolicy", "prod", "orphan-cnp", netpolReasonZeroPods)); got != 1 {
		t.Fatalf("CiliumNetworkPolicy zero_match_pods at t=24h = %v, want 1", got)
	}
	if got := testutil.ToFloat64(policySelectorOrphanGauge.WithLabelValues("NetworkPolicy", "prod", "allow-batch-scaled-zero", netpolReasonZeroPods)); got != 0 {
		t.Fatalf("intentionally scaled-to-zero Deployment policy must be excluded, got %v", got)
	}
	if got := testutil.ToFloat64(policySelectorOrphanGauge.WithLabelValues("NetworkPolicy", "prod", "allow-web", netpolReasonZeroPods)); got != 0 {
		t.Fatalf("matched NetworkPolicy must stay 0, got %v", got)
	}

	// Verify Calico parser unit cases directly.
	ast, keys, err := parseCalicoSelector("has(rack) && (zone in {'a','b'} || !has(maintenance)) && node-role.kubernetes.io/worker != 'false'")
	if err != nil {
		t.Fatalf("parseCalicoSelector: %v", err)
	}
	if !slices.Contains(keys, "rack") || !slices.Contains(keys, "zone") || !slices.Contains(keys, "maintenance") {
		t.Fatalf("unexpected extracted keys: %v", keys)
	}
	if !ast.eval(map[string]string{"rack": "1", "zone": "a"}) {
		t.Fatal("expected Calico selector to match")
	}
	if ast.eval(map[string]string{"rack": "1", "zone": "c", "maintenance": "true"}) {
		t.Fatal("expected Calico selector not to match")
	}

	assertNoClusterMutations(t, cs, dyn)
}

func TestBGPSelectorCRD403AndPartialKindFailurePreservesState(t *testing.T) {
	resetBGPPostureGauges(t)

	n1 := makeBGPReadyNode("w1", map[string]string{"rack": "a"})
	n2 := makeBGPReadyNode("w2", map[string]string{"rack": "a"})

	zeroClusterCfg := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumBGPClusterConfig",
		"metadata":   map[string]any{"name": "bgp-zero-cfg"},
		"spec": map[string]any{
			"nodeSelector": map[string]any{"matchLabels": map[string]any{"rack": "missing"}},
		},
	}}
	healthyClusterCfg := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumBGPClusterConfig",
		"metadata":   map[string]any{"name": "bgp-ok-cfg"},
		"spec": map[string]any{
			"nodeSelector": map[string]any{"matchLabels": map[string]any{"rack": "a"}},
		},
	}}
	deprecatedPeer := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2alpha1",
		"kind":       "CiliumBGPPeeringPolicy",
		"metadata":   map[string]any{"name": "legacy-bgp"},
		"spec": map[string]any{
			"nodeSelector": map[string]any{"matchLabels": map[string]any{"node-role.kubernetes.io/master": ""}},
		},
	}}

	cs := fake.NewClientset(n1, n2)
	dyn := bgpGuardTestDyn(zeroClusterCfg, healthyClusterCfg, deprecatedPeer)
	var failClusterCfg bool
	dyn.PrependReactor("list", "*", func(a ktesting.Action) (bool, runtime.Object, error) {
		res := a.GetResource().Resource
		if res == "customresourcedefinitions" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"}, "", errors.New("forbidden"))
		}
		if failClusterCfg && res == "ciliumbgpclusterconfigs" {
			return true, nil, apierrors.NewInternalError(errors.New("apiserver timeout"))
		}
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, dyn)
	d.Policy = heal.NewPolicy()
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, base)
	chk := NewBGPSelectorPostureGuard(d)

	// Sweep 1 (t=0): AllCRDs returns 403 -> BGP audit MUST still run and seed prevMatches + FirstSeen!
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if res1.Pass {
		t.Fatal("expected deprecated_label finding even when AllCRDs returns 403")
	}
	if got := testutil.ToFloat64(bgpSelectorIssueGauge.WithLabelValues("CiliumBGPPeeringPolicy", "legacy-bgp", bgpReasonDeprecated)); got != 1 {
		t.Fatalf("expected CiliumBGPPeeringPolicy deprecated_label=1 despite AllCRDs 403, got %v", got)
	}

	// Sweep 2 (t=3m): CiliumBGPClusterConfig list errors (500) while CiliumBGPPeeringPolicy succeeds.
	// Must carry ONLY CiliumBGPClusterConfig (not double-report CiliumBGPPeeringPolicy),
	// and must preserve prevMatches + FirstSeen for CiliumBGPClusterConfig!
	failClusterCfg = true
	probetest.FreezeNow(d, base.Add(3*time.Minute))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if res2.Infra == nil {
		t.Fatal("expected Infra error when CiliumBGPClusterConfig list fails")
	}
	if strings.Contains(res2.Why, "legacy-bgp (CiliumBGPClusterConfig list error)") {
		t.Fatalf("partial list error must NOT carry sibling CiliumBGPPeeringPolicy findings: %q", res2.Why)
	}

	// Sweep 3 (t=6m): CiliumBGPClusterConfig recovers AND 1 of 2 nodes loses rack=a.
	// Preserved FirstSeen fires zero_match (>=5m), preserved prevMatches fires sudden_match_drop (2->1)!
	failClusterCfg = false
	upd := makeBGPReadyNode("w2", map[string]string{})
	if _, err := cs.CoreV1().Nodes().Update(context.Background(), upd, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(d, base.Add(6*time.Minute))
	res3 := probetest.Drive(t, context.Background(), d, chk)
	if res3.Pass || res3.Infra != nil {
		t.Fatalf("expected clean FAIL on recovery sweep, got %+v", res3)
	}
	if got := testutil.ToFloat64(bgpSelectorIssueGauge.WithLabelValues("CiliumBGPClusterConfig", "bgp-zero-cfg", bgpReasonZeroMatch)); got != 1 {
		t.Fatalf("expected preserved FirstSeen to fire zero_match=1 at t=6m, got %v", got)
	}
	if got := testutil.ToFloat64(bgpSelectorIssueGauge.WithLabelValues("CiliumBGPClusterConfig", "bgp-ok-cfg", bgpReasonSuddenDrop)); got != 1 {
		t.Fatalf("expected preserved prevMatches to fire sudden_match_drop=1 on recovery, got %v", got)
	}
}
