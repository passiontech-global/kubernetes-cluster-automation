package linkerd

import (
	"context"
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestMeshRetryStormGuardNonMeshNoOp(t *testing.T) {
	meshRetryStormGauge.Reset()
	t.Cleanup(func() { meshRetryStormGauge.Reset() })

	var promHits atomic.Int32
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample {
		promHits.Add(1)
		return nil
	})

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-0", Namespace: "apps"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "nginx"}}},
	}
	cs := fake.NewSimpleClientset(pod)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

	chk := NewMeshRetryStormGuardCheck(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean pass on non-mesh cluster, got %+v", res)
	}
	if promHits.Load() != 0 {
		t.Fatalf("expected 0 PromQL queries on non-mesh cluster, got %d", promHits.Load())
	}
}

func TestMeshRetryStormGuardPromQLAllMeshSchemasAndEscalate(t *testing.T) {
	meshRetryStormGauge.Reset()
	t.Cleanup(func() { meshRetryStormGauge.Reset() })

	base := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "envoy_cluster_upstream_rq_retry"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "payments", "cluster_name": "outbound|8080||ledger.payments.svc.cluster.local"}, Value: 18},
				{Labels: map[string]string{"namespace": "payments", "cluster_name": "outbound|8080||healthy.payments.svc.cluster.local"}, Value: 1},
			}
		case strings.Contains(query, "envoy_cluster_upstream_rq_total"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "payments", "cluster_name": "outbound|8080||ledger.payments.svc.cluster.local"}, Value: 40},
				{Labels: map[string]string{"namespace": "payments", "cluster_name": "outbound|8080||healthy.payments.svc.cluster.local"}, Value: 40},
			}
		case strings.Contains(query, "outbound_http_route_retry_requests_total"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "checkout", "parent_name": "cart-svc", "route_name": "v2-route"}, Value: 15},
			}
		case strings.Contains(query, "outbound_http_route_requests_total"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "checkout", "parent_name": "cart-svc", "route_name": "v2-route"}, Value: 30},
			}
		case strings.Contains(query, "route_actual_response_total"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "legacy", "dst": "orders", "rt_route": "POST /orders"}, Value: 12},
			}
		case strings.Contains(query, "route_response_total"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "legacy", "dst": "orders", "rt_route": "POST /orders"}, Value: 25},
			}
		default:
			return nil
		}
	})

	var escMu sync.Mutex
	var escalations []heal.EscalationEvent
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
			escMu.Lock()
			escalations = append(escalations, ev)
			escMu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	meshedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "cart-0", Namespace: "checkout"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}, {Name: "linkerd-proxy"}}},
	}
	cs := fake.NewSimpleClientset(meshedPod)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}
	d.Policy = pol
	t.Cleanup(func() { pol.ShutdownEscalation(context.Background()) })

	chk := NewMeshRetryStormGuardCheck(d)

	// Sweep 1 at T0: warming up (<5m persistence), must pass.
	probetest.FreezeNow(d, base)
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if !res1.Pass {
		t.Fatalf("expected pass during <5m warmup, got %+v", res1)
	}

	// Sweep 2 at T+6m (>=5m): all 3 retry storms fire!
	probetest.FreezeNow(d, base.Add(6*time.Minute))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if res2.Pass {
		t.Fatalf("expected failure on sustained mesh retry storms")
	}

	if got := testutil.ToFloat64(meshRetryStormGauge.WithLabelValues(meshRetryMeshEnvoy, "payments", "outbound|8080||ledger.payments.svc.cluster.local", meshRetryReasonStormAmplification)); got != 1 {
		t.Fatalf("expected Envoy cluster_name retry storm gauge=1, got %v", got)
	}
	if m := probetest.FindMetric(t, "node_automation_mesh_retry_storm", map[string]string{
		"mesh": meshRetryMeshEnvoy, "target": "outbound|8080||healthy.payments.svc.cluster.local",
	}); m != nil {
		t.Fatalf("healthy Envoy cluster (2.5%% retry ratio) must not alert, got %+v", m)
	}
	if got := testutil.ToFloat64(meshRetryStormGauge.WithLabelValues(meshRetryMeshLinkerd, "checkout", "cart-svc/v2-route", meshRetryReasonStormAmplification)); got != 1 {
		t.Fatalf("expected Linkerd 2.15+ HTTPRoute retry storm gauge=1, got %v", got)
	}
	if got := testutil.ToFloat64(meshRetryStormGauge.WithLabelValues(meshRetryMeshLinkerd, "legacy", "orders/POST /orders", meshRetryReasonStormAmplification)); got != 1 {
		t.Fatalf("expected Linkerd legacy ServiceProfile retry storm gauge=1, got %v", got)
	}

	pol.ShutdownEscalation(context.Background())
	escMu.Lock()
	gotEsc := len(escalations)
	escMu.Unlock()
	if gotEsc != 3 {
		t.Fatalf("expected 3 heal.Escalate calls (Envoy + Linkerd HTTPRoute + Linkerd SP), got %d", gotEsc)
	}
}

func TestMeshRetryStormGuardCRDPostureAudit(t *testing.T) {
	meshRetryStormGauge.Reset()
	t.Cleanup(func() { meshRetryStormGauge.Reset() })

	scheme := runtime.NewScheme()

	makeCRD := func(name, group, ver, kind string) *unstructured.Unstructured {
		return &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "apiextensions.k8s.io/v1",
				"kind":       "CustomResourceDefinition",
				"metadata":   map[string]any{"name": name},
				"spec": map[string]any{
					"group": group,
					"names": map[string]any{"kind": kind, "plural": strings.Split(name, ".")[0]},
					"versions": []any{
						map[string]any{"name": ver, "served": true, "storage": true},
					},
				},
			},
		}
	}

	// Bad ServiceProfile: isRetryable=true, no retryBudget.
	badSPNoBudget := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "linkerd.io/v1alpha2",
			"kind":       "ServiceProfile",
			"metadata":   map[string]any{"name": "orders.apps.svc.cluster.local", "namespace": "apps"},
			"spec": map[string]any{
				"routes": []any{
					map[string]any{"name": "GET /items", "isRetryable": true},
				},
			},
		},
	}
	// Bad ServiceProfile: retryRatio > 0.30.
	badSPHighRatio := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "linkerd.io/v1alpha2",
			"kind":       "ServiceProfile",
			"metadata":   map[string]any{"name": "billing.apps.svc.cluster.local", "namespace": "apps"},
			"spec": map[string]any{
				"routes":      []any{map[string]any{"name": "POST /charge", "isRetryable": true}},
				"retryBudget": map[string]any{"retryRatio": 0.5},
			},
		},
	}
	// Good ServiceProfile: retryRatio = 0.2.
	goodSP := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "linkerd.io/v1alpha2",
			"kind":       "ServiceProfile",
			"metadata":   map[string]any{"name": "safe.apps.svc.cluster.local", "namespace": "apps"},
			"spec": map[string]any{
				"routes":      []any{map[string]any{"name": "GET /health", "isRetryable": true}},
				"retryBudget": map[string]any{"retryRatio": 0.2},
			},
		},
	}
	// Bad Istio VirtualService: attempts=5 without perTryTimeout.
	badVS := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "networking.istio.io/v1",
			"kind":       "VirtualService",
			"metadata":   map[string]any{"name": "api-vs", "namespace": "edge"},
			"spec": map[string]any{
				"http": []any{
					map[string]any{"retries": map[string]any{"attempts": int64(5)}},
				},
			},
		},
	}
	// Bad Gateway API HTTPRoute: retry.attempts=4 without backoff.
	badRoute := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "HTTPRoute",
			"metadata":   map[string]any{"name": "checkout-route", "namespace": "edge"},
			"spec": map[string]any{
				"rules": []any{
					map[string]any{"retry": map[string]any{"attempts": int64(4)}},
				},
			},
		},
	}

	// Safe Gateway API HTTPRoute: retry.attempts=1 without backoff must NOT false-flag.
	safeSingleRetryRoute := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "HTTPRoute",
			"metadata":   map[string]any{"name": "safe-retry-1", "namespace": "edge"},
			"spec": map[string]any{
				"rules": []any{
					map[string]any{"retry": map[string]any{"attempts": int64(1)}},
				},
			},
		},
	}

	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}: "CustomResourceDefinitionList",
		{Group: "linkerd.io", Version: "v1alpha2", Resource: "serviceprofiles"}:               "ServiceProfileList",
		{Group: "networking.istio.io", Version: "v1", Resource: "virtualservices"}:            "VirtualServiceList",
		{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"}:           "HTTPRouteList",
	},
		makeCRD(meshRetryCRDServiceProfile, "linkerd.io", "v1alpha2", "ServiceProfile"),
		makeCRD(meshRetryCRDVirtualService, "networking.istio.io", "v1", "VirtualService"),
		makeCRD(meshRetryCRDHTTPRoute, "gateway.networking.k8s.io", "v1", "HTTPRoute"),
		badSPNoBudget, badSPHighRatio, goodSP, badVS, badRoute, safeSingleRetryRoute,
	)

	cs := fake.NewSimpleClientset()
	d := probetest.NewDeps(cs, dyn)
	d.Cfg.HTTPContent.URL = ""
	probetest.FreezeNow(d, time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC))

	chk := NewMeshRetryStormGuardCheck(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatalf("expected failure on unsafe mesh retry CRD posture")
	}

	if got := testutil.ToFloat64(meshRetryStormGauge.WithLabelValues(meshRetryMeshLinkerd, "apps", "orders.apps.svc.cluster.local", meshRetryReasonMissingRetryBudget)); got != 1 {
		t.Fatalf("expected missing_retry_budget=1, got %v", got)
	}
	if got := testutil.ToFloat64(meshRetryStormGauge.WithLabelValues(meshRetryMeshLinkerd, "apps", "billing.apps.svc.cluster.local", meshRetryReasonExcessiveRetryBudget)); got != 1 {
		t.Fatalf("expected excessive_retry_budget=1, got %v", got)
	}
	if m := probetest.FindMetric(t, "node_automation_mesh_retry_storm", map[string]string{
		"target": "safe.apps.svc.cluster.local",
	}); m != nil {
		t.Fatalf("safe ServiceProfile must not alert, got %+v", m)
	}
	if got := testutil.ToFloat64(meshRetryStormGauge.WithLabelValues(meshRetryMeshIstio, "edge", "api-vs", meshRetryReasonUnboundedRetriesNoTO)); got != 1 {
		t.Fatalf("expected unbounded_retries_no_timeout=1, got %v", got)
	}
	if got := testutil.ToFloat64(meshRetryStormGauge.WithLabelValues(meshRetryMeshGatewayAPI, "edge", "checkout-route", meshRetryReasonHTTPRouteAggressive)); got != 1 {
		t.Fatalf("expected httproute_aggressive_retry=1, got %v", got)
	}
	if m := probetest.FindMetric(t, "node_automation_mesh_retry_storm", map[string]string{
		"mesh": meshRetryMeshGatewayAPI, "target": "safe-retry-1",
	}); m != nil {
		t.Fatalf("HTTPRoute with retry.attempts=1 without backoff must not false-flag, got %+v", m)
	}
}

func TestMeshRetryStormGuardTransientCRDErrorDoesNotCacheEmptyPosture(t *testing.T) {
	meshRetryStormGauge.Reset()
	t.Cleanup(func() { meshRetryStormGauge.Reset() })

	scheme := runtime.NewScheme()
	spCRD := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "apiextensions.k8s.io/v1",
			"kind":       "CustomResourceDefinition",
			"metadata":   map[string]any{"name": meshRetryCRDServiceProfile},
			"spec": map[string]any{
				"group": "linkerd.io",
				"names": map[string]any{"kind": "ServiceProfile", "plural": "serviceprofiles"},
				"versions": []any{
					map[string]any{"name": "v1alpha2", "served": true, "storage": true},
				},
			},
		},
	}
	badSP := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "linkerd.io/v1alpha2",
			"kind":       "ServiceProfile",
			"metadata":   map[string]any{"name": "orders.apps.svc.cluster.local", "namespace": "apps"},
			"spec": map[string]any{
				"routes": []any{map[string]any{"name": "GET /items", "isRetryable": true}},
			},
		},
	}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}: "CustomResourceDefinitionList",
		{Group: "linkerd.io", Version: "v1alpha2", Resource: "serviceprofiles"}:               "ServiceProfileList",
	}, spCRD, badSP)

	var failList atomic.Bool
	failList.Store(true)
	dyn.PrependReactor("list", "serviceprofiles", func(ktesting.Action) (bool, runtime.Object, error) {
		if failList.Load() {
			return true, nil, context.DeadlineExceeded
		}
		return false, nil, nil
	})

	base := time.Date(2026, 12, 20, 19, 0, 0, 0, time.UTC)
	d := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	d.Cfg.HTTPContent.URL = ""
	chk := NewMeshRetryStormGuardCheck(d)

	// Sweep 1: transient list error must NOT record HeavyCadence for 30m.
	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, context.Background(), d, chk)

	// Sweep 2 (only 2m later, well within 30m HeavyCadence): recovers and detects badSP immediately!
	failList.Store(false)
	probetest.FreezeNow(d, base.Add(2*time.Minute))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if res2.Pass {
		t.Fatal("expected bad ServiceProfile detected on next sweep after transient list error (must not cache empty posture for 30m)")
	}
	if got := testutil.ToFloat64(meshRetryStormGauge.WithLabelValues(meshRetryMeshLinkerd, "apps", "orders.apps.svc.cluster.local", meshRetryReasonMissingRetryBudget)); got != 1 {
		t.Fatalf("expected missing_retry_budget=1 after transient error recovery, got %v", got)
	}
}
