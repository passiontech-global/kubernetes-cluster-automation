// cilium_envoy_config_guard_test.go — unit tests for Wave 20 Cilium L7
// CiliumEnvoyConfig / CiliumClusterwideEnvoyConfig dangling-backend audit and
// cilium-envoy OOM/restart/memory/overload guard (W20-4).
package cilium

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func newEnvoyDynClient(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		gvrCiliumEnvoyConfig:            "CiliumEnvoyConfigList",
		gvrCiliumClusterwideEnvoyConfig: "CiliumClusterwideEnvoyConfigList",
		{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}:            "CiliumNetworkPolicyList",
		{Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"}: "CiliumClusterwideNetworkPolicyList",
		{Group: "cilium.io", Version: "v2", Resource: "ciliumbgpnodeconfigs"}:             "CiliumBGPNodeConfigList",
		{Group: "cilium.io", Version: "v2alpha1", Resource: "ciliumbgpnodeconfigs"}:       "CiliumBGPNodeConfigList",
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objs...)
}

func makeCEC(ns, name string, services, backends []any) *unstructured.Unstructured {
	spec := map[string]any{}
	if len(services) > 0 {
		spec["services"] = services
	}
	if len(backends) > 0 {
		spec["backendServices"] = backends
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumEnvoyConfig",
		"metadata": map[string]any{
			"namespace": ns,
			"name":      name,
		},
		"spec": spec,
	}}
}

func makeCCEC(name string, services, backends []any) *unstructured.Unstructured {
	spec := map[string]any{}
	if len(services) > 0 {
		spec["services"] = services
	}
	if len(backends) > 0 {
		spec["backendServices"] = backends
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumClusterwideEnvoyConfig",
		"metadata": map[string]any{
			"name": name,
		},
		"spec": spec,
	}}
}

func envoyIssueSeries(t *testing.T, kind, ns, name, reason string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_cilium_envoy_config_issue",
		map[string]string{"kind": kind, "namespace": ns, "name": name, "reason": reason})
}

func TestCiliumEnvoyConfigDanglingAndZeroReadyBackends(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	svcReady := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-ready"}}
	svcZero := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-zero"}}
	svcPayZero := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "payments", Name: "pay-zero"}}

	esReady := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "api-ready-abc",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "api-ready"},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.0.0.10"},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		}},
	}
	esNotReady := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "api-zero-abc",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "api-zero"},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.0.0.11"},
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)},
		}},
	}

	cecOK := makeCEC("apps", "cec-ok", []any{map[string]any{"name": "api-ready"}}, nil)
	cecBad := makeCEC("apps", "cec-bad",
		[]any{map[string]any{"name": "ghost-svc"}},
		[]any{map[string]any{"name": "api-zero"}},
	)
	ccecBad := makeCCEC("ccec-bad",
		[]any{map[string]any{"name": "missing-default-svc"}},
		[]any{map[string]any{"namespace": "payments", "name": "pay-zero"}},
	)

	var escCount atomic.Int32
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		escCount.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer escSrv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL:  escSrv.URL,
		Cooldown:    time.Minute,
		HTTPTimeout: 2 * time.Second,
		QueueSize:   16,
		Now:         func() time.Time { return now },
		HTTPClient:  escSrv.Client(),
	}); err != nil {
		t.Fatal(err)
	}
	defer pol.ShutdownEscalation(t.Context())

	cs := fake.NewSimpleClientset(svcReady, svcZero, svcPayZero, esReady, esNotReady)
	dyn := newEnvoyDynClient(cecOK, cecBad, ccecBad)
	p := probetest.NewDeps(cs, dyn)
	p.Policy = pol
	probetest.FreezeNow(p, now)
	chk := NewCiliumPolicyBGPGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected FAIL for dangling/zero-ready CEC/CCEC backends, got %+v", res)
	}
	for _, tc := range [][4]string{
		{"CiliumEnvoyConfig", "apps", "cec-bad", ciliumEnvoyReasonDanglingService},
		{"CiliumEnvoyConfig", "apps", "cec-bad", ciliumEnvoyReasonZeroReadyEndpoints},
		{"CiliumClusterwideEnvoyConfig", "", "ccec-bad", ciliumEnvoyReasonDanglingService},
		{"CiliumClusterwideEnvoyConfig", "", "ccec-bad", ciliumEnvoyReasonZeroReadyEndpoints},
	} {
		if v, ok := envoyIssueSeries(t, tc[0], tc[1], tc[2], tc[3]); !ok || v != 1 {
			t.Fatalf("missing envoy issue series %v: v=%v ok=%v", tc, v, ok)
		}
	}
	if _, ok := envoyIssueSeries(t, "CiliumEnvoyConfig", "apps", "cec-ok", ciliumEnvoyReasonDanglingService); ok {
		t.Fatal("healthy CEC emitted dangling_service gauge")
	}

	// Verify Warning Events landed in valid namespaces (apps for CEC, default for CCEC).
	appsEvs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(appsEvs.Items) != 2 {
		t.Fatalf("apps Warning Events = %d, want 2", len(appsEvs.Items))
	}
	defEvs, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(defEvs.Items) != 2 {
		t.Fatalf("default Warning Events = %d, want 2", len(defEvs.Items))
	}

	// Strictly observe-only: zero dynamic mutations.
	for _, act := range dyn.Actions() {
		if act.GetVerb() != "list" {
			t.Fatalf("unexpected mutating dynamic action: %s %s", act.GetVerb(), act.GetResource().Resource)
		}
	}

	pol.ShutdownEscalation(t.Context())
	if escCount.Load() == 0 {
		t.Fatal("expected at least one escalation webhook delivery for CEC/CCEC issues")
	}

	// Recovery: replace dyn with only cecOK -> stale gauge series must be pruned.
	p.Dyn = newEnvoyDynClient(cecOK)
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("expected Pass after CEC recovery, got %+v", res)
	}
	for _, tc := range [][4]string{
		{"CiliumEnvoyConfig", "apps", "cec-bad", ciliumEnvoyReasonDanglingService},
		{"CiliumEnvoyConfig", "apps", "cec-bad", ciliumEnvoyReasonZeroReadyEndpoints},
		{"CiliumClusterwideEnvoyConfig", "", "ccec-bad", ciliumEnvoyReasonDanglingService},
		{"CiliumClusterwideEnvoyConfig", "", "ccec-bad", ciliumEnvoyReasonZeroReadyEndpoints},
	} {
		if _, ok := envoyIssueSeries(t, tc[0], tc[1], tc[2], tc[3]); ok {
			t.Fatalf("stale envoy issue series not pruned for %v", tc)
		}
	}
}

func TestCiliumEnvoyConfig403GracefulCarryAndNilDynSafe(t *testing.T) {
	now := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)

	// Direct guard call with nil Dyn must be a safe no-op.
	var directGuard ciliumEnvoyConfigGuard
	var rep probefw.SweepReport
	sc := &probefw.SweepContext{Deps: &probefw.Deps{Now: func() time.Time { return now }}, Now: now}
	directGuard.run(t.Context(), sc, &rep)
	if rep.Flagged() != 0 || rep.Err() != nil {
		t.Fatalf("nil Dyn must be safe no-op, got flagged=%d err=%v", rep.Flagged(), rep.Err())
	}

	cecBad := makeCEC("apps", "cec-403", []any{map[string]any{"name": "ghost"}}, nil)
	cs := fake.NewSimpleClientset()
	dyn := newEnvoyDynClient(cecBad)
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, now)
	chk := NewCiliumPolicyBGPGuardCheck(p)

	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("expected initial FAIL for dangling CEC")
	}

	// Simulate 403 Forbidden on ciliumenvoyconfigs -> must carry series with Infra == nil.
	dyn403 := newEnvoyDynClient()
	dyn403.PrependReactor("list", "ciliumenvoyconfigs", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "cilium.io", Resource: "ciliumenvoyconfigs"}, "", nil)
	})
	p.Dyn = dyn403
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("403 must carry prior CEC issue and remain FAIL, got %+v", res)
	}
	if res.Infra != nil {
		t.Fatalf("403 must be graceful (Infra == nil), got %v", res.Infra)
	}
	if v, ok := envoyIssueSeries(t, "CiliumEnvoyConfig", "apps", "cec-403", ciliumEnvoyReasonDanglingService); !ok || v != 1 {
		t.Fatalf("expected carried series on 403, got v=%v ok=%v", v, ok)
	}

	// Clean up gauge series by simulating CRD absent.
	p.Dyn = newEnvoyDynClient()
	probetest.FreezeNow(p, now.Add(10*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("expected clean prune on recovery, got %+v", res)
	}
}

func TestCiliumEnvoyPodOOMAndRestartSpike(t *testing.T) {
	now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)

	oomPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      "cilium-envoy-oom1",
			Labels:    map[string]string{"k8s-app": "cilium-envoy"},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:         "cilium-envoy",
				RestartCount: 2,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						FinishedAt: metav1.NewTime(now.Add(-5 * time.Minute)),
					},
				},
			}},
		},
	}
	spikePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "cilium",
			Name:      "cilium-envoy-spk1",
			Labels:    map[string]string{"app.kubernetes.io/name": "cilium-envoy"},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:         "cilium-envoy",
				RestartCount: 1,
			}},
		},
	}

	cs := fake.NewSimpleClientset(oomPod, spikePod)
	p := probetest.NewDeps(cs, newEnvoyDynClient())
	probetest.FreezeNow(p, now)
	chk := NewCiliumPolicyBGPGuardCheck(p)

	// Sweep 1: oomPod triggers OOMKilled; spikePod establishes baseline RestartCount=1.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatal("expected FAIL for cilium-envoy OOMKilled")
	}
	if v, ok := envoyIssueSeries(t, "Pod", "kube-system", "cilium-envoy-oom1", ciliumEnvoyReasonOOMKilled); !ok || v != 1 {
		t.Fatalf("missing envoy_oom_killed series: v=%v ok=%v", v, ok)
	}
	if _, ok := envoyIssueSeries(t, "Pod", "cilium", "cilium-envoy-spk1", ciliumEnvoyReasonRestartSpike); ok {
		t.Fatal("baseline RestartCount=1 should not flag restart spike")
	}

	// Sweep 2: spikePod jumps from 1 -> 5 restarts (delta=4 >= 3).
	spikePod.Status.ContainerStatuses[0].RestartCount = 5
	if _, err := cs.CoreV1().Pods("cilium").UpdateStatus(t.Context(), spikePod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatal("expected FAIL for cilium-envoy restart spike")
	}
	if v, ok := envoyIssueSeries(t, "Pod", "cilium", "cilium-envoy-spk1", ciliumEnvoyReasonRestartSpike); !ok || v != 1 {
		t.Fatalf("missing envoy_restart_spike series: v=%v ok=%v", v, ok)
	}

	// Strictly observe-only: zero pod deletes or evictions.
	for _, act := range cs.Actions() {
		if act.GetVerb() == "delete" || (act.GetVerb() == "create" && act.GetSubresource() == "eviction") {
			t.Fatalf("observe-only guard performed pod mutation: %+v", act)
		}
	}

	// Recovery sweep: remove unhealthy pods -> stale series pruned.
	p.CS = fake.NewSimpleClientset()
	probetest.FreezeNow(p, now.Add(10*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("expected Pass after pod recovery, got %+v", res)
	}
	if _, ok := envoyIssueSeries(t, "Pod", "kube-system", "cilium-envoy-oom1", ciliumEnvoyReasonOOMKilled); ok {
		t.Fatal("stale envoy_oom_killed series not pruned")
	}
	if _, ok := envoyIssueSeries(t, "Pod", "cilium", "cilium-envoy-spk1", ciliumEnvoyReasonRestartSpike); ok {
		t.Fatal("stale envoy_restart_spike series not pruned")
	}
}

func TestCiliumEnvoyPromMemoryAndOverload(t *testing.T) {
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	var activeProm atomic.Bool
	activeProm.Store(true)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if !activeProm.Load() {
			return nil
		}
		switch {
		case strings.Contains(query, "container_memory_working_set_bytes"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "kube-system", "pod": "cilium-envoy-mem1"},
				Value:  0.92,
			}}
		case strings.Contains(query, "envoy_overload_envoy_overload_actions_"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "kube-system", "pod": "cilium-envoy-ov1"},
				Value:  1,
			}}
		}
		return nil
	})

	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, newEnvoyDynClient())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, now)
	chk := NewCiliumPolicyBGPGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected FAIL for cilium-envoy memory & overload, got %+v", res)
	}
	if v, ok := envoyIssueSeries(t, "Pod", "kube-system", "cilium-envoy-mem1", ciliumEnvoyReasonMemoryHigh); !ok || v != 1 {
		t.Fatalf("missing envoy_memory_high series: v=%v ok=%v", v, ok)
	}
	if v, ok := envoyIssueSeries(t, "Pod", "kube-system", "cilium-envoy-ov1", ciliumEnvoyReasonOverloadActive); !ok || v != 1 {
		t.Fatalf("missing envoy_overload_active series: v=%v ok=%v", v, ok)
	}

	// Recovery -> stale Prom series pruned cleanly.
	activeProm.Store(false)
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("expected Pass after Prom recovery, got %+v", res)
	}
	if _, ok := envoyIssueSeries(t, "Pod", "kube-system", "cilium-envoy-mem1", ciliumEnvoyReasonMemoryHigh); ok {
		t.Fatal("stale envoy_memory_high series not pruned")
	}
	if _, ok := envoyIssueSeries(t, "Pod", "kube-system", "cilium-envoy-ov1", ciliumEnvoyReasonOverloadActive); ok {
		t.Fatal("stale envoy_overload_active series not pruned")
	}
}

func TestCiliumEnvoyPromQLQueriesDeletingAndExternalName(t *testing.T) {
	now := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)

	// Verify PromQL aggregates both sides of memory ratio and scopes overload to cilium-envoy pods.
	var sawMemQuery, sawOverloadQuery bool
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if query == ciliumEnvoyMemoryPromQL {
			sawMemQuery = true
		}
		if query == ciliumEnvoyOverloadPromQL {
			sawOverloadQuery = true
		}
		return nil
	})
	if !strings.Contains(ciliumEnvoyMemoryPromQL, `max by (namespace, pod) (kube_pod_container_resource_limits{container="cilium-envoy",resource="memory"}) > 0`) {
		t.Fatalf("ciliumEnvoyMemoryPromQL missing aggregated positive limit denominator: %s", ciliumEnvoyMemoryPromQL)
	}
	if !strings.Contains(ciliumEnvoyOverloadPromQL, `pod=~"cilium-envoy.*"`) {
		t.Fatalf("ciliumEnvoyOverloadPromQL missing cilium-envoy pod scope: %s", ciliumEnvoyOverloadPromQL)
	}

	// Deleting CEC & CCEC with missing services + ExternalName Service (no EndpointSlices) must all pass cleanly.
	delTime := metav1.NewTime(now.Add(-time.Minute))
	cecDeleting := makeCEC("apps", "cec-deleting", []any{map[string]any{"name": "ghost-svc"}}, nil)
	cecDeleting.SetDeletionTimestamp(&delTime)
	ccecDeleting := makeCCEC("ccec-deleting", []any{map[string]any{"name": "ghost-svc"}}, nil)
	ccecDeleting.SetDeletionTimestamp(&delTime)

	extSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "external-api"},
		Spec: corev1.ServiceSpec{
			Type:         corev1.ServiceTypeExternalName,
			ExternalName: "api.example.com",
		},
	}
	cecExt := makeCEC("apps", "cec-external", []any{map[string]any{"name": "external-api"}}, nil)

	cs := fake.NewSimpleClientset(extSvc)
	dyn := newEnvoyDynClient(cecDeleting, ccecDeleting, cecExt)
	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, now)
	chk := NewCiliumPolicyBGPGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("deleting CEC/CCEC and ExternalName backend must pass, got %+v", res)
	}
	if !sawMemQuery || !sawOverloadQuery {
		t.Fatalf("expected both PromQL queries to run: mem=%v overload=%v", sawMemQuery, sawOverloadQuery)
	}
	for _, tc := range [][4]string{
		{"CiliumEnvoyConfig", "apps", "cec-deleting", ciliumEnvoyReasonDanglingService},
		{"CiliumClusterwideEnvoyConfig", "", "ccec-deleting", ciliumEnvoyReasonDanglingService},
		{"CiliumEnvoyConfig", "apps", "cec-external", ciliumEnvoyReasonZeroReadyEndpoints},
		{"CiliumEnvoyConfig", "apps", "cec-external", ciliumEnvoyReasonDanglingService},
	} {
		if _, ok := envoyIssueSeries(t, tc[0], tc[1], tc[2], tc[3]); ok {
			t.Fatalf("unexpected issue series emitted for %v", tc)
		}
	}
}
