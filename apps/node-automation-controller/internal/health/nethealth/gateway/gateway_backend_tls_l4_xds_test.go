// gateway_backend_tls_l4_xds_test.go — unit tests for Wave 19 #11 Gateway API
// BackendTLSPolicy (v1 & v1alpha3), TCPRoute/UDPRoute (v1alpha2), and
// non-Istio Envoy Gateway xDS disconnect detection.
package gateway

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestGatewayBackendTLSPolicyL4RoutesAndNonIstioEnvoyXDS(t *testing.T) {
	gatewayRouteUnhealthyGauge.Reset()
	gatewayBackendTLSPolicyGauge.Reset()
	gatewayEnvoyXDSDisconnectedGauge.Reset()
	t.Cleanup(func() {
		gatewayRouteUnhealthyGauge.Reset()
		gatewayBackendTLSPolicyGauge.Reset()
		gatewayEnvoyXDSDisconnectedGauge.Reset()
	})

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	validCA, _ := makeTestCertPEM(t, base.Add(-24*time.Hour), base.Add(365*24*time.Hour))

	// 1. BackendTLSPolicy with Accepted=False >=5m + missing CA ConfigMap.
	btlsBad := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "BackendTLSPolicy",
		"metadata":   map[string]any{"namespace": "apps", "name": "api-btls", "uid": "btls-1"},
		"spec": map[string]any{
			"validation": map[string]any{
				"caCertificateRefs": []any{
					map[string]any{"group": "", "kind": "ConfigMap", "name": "missing-ca"},
				},
			},
		},
		"status": map[string]any{
			"ancestors": []any{
				map[string]any{
					"conditions": []any{
						map[string]any{
							"type":               "Accepted",
							"status":             "False",
							"message":            "invalid hostname",
							"lastTransitionTime": base.Add(-6 * time.Minute).Format(time.RFC3339),
						},
					},
				},
			},
		},
	}}

	// 2. BackendTLSPolicy with invalid PEM in CA ConfigMap.
	btlsInvalidPEM := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "BackendTLSPolicy",
		"metadata":   map[string]any{"namespace": "apps", "name": "bad-pem-btls", "uid": "btls-2"},
		"spec": map[string]any{
			"validation": map[string]any{
				"caCertificateRefs": []any{
					map[string]any{"group": "", "kind": "ConfigMap", "name": "bad-ca"},
				},
			},
		},
	}}

	// 3. Healthy BackendTLSPolicy with valid CA ConfigMap.
	btlsOK := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "BackendTLSPolicy",
		"metadata":   map[string]any{"namespace": "apps", "name": "ok-btls", "uid": "btls-3"},
		"spec": map[string]any{
			"validation": map[string]any{
				"caCertificateRefs": []any{
					map[string]any{"group": "", "kind": "ConfigMap", "name": "good-ca"},
				},
			},
		},
		"status": map[string]any{
			"ancestors": []any{
				map[string]any{
					"conditions": []any{
						map[string]any{"type": "Accepted", "status": "True", "lastTransitionTime": base.Add(-1 * time.Hour).Format(time.RFC3339)},
					},
				},
			},
		},
	}}

	// 4. TCPRoute (Accepted=False >=10m) and UDPRoute (ResolvedRefs=False >=10m).
	tcpRoute := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1alpha2",
		"kind":       "TCPRoute",
		"metadata":   map[string]any{"namespace": "apps", "name": "pg-tcp"},
		"status": map[string]any{
			"parents": []any{
				map[string]any{
					"conditions": []any{
						map[string]any{"type": "Accepted", "status": "False", "lastTransitionTime": base.Add(-15 * time.Minute).Format(time.RFC3339)},
					},
				},
			},
		},
	}}
	udpRoute := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1alpha2",
		"kind":       "UDPRoute",
		"metadata":   map[string]any{"namespace": "apps", "name": "dns-udp"},
		"status": map[string]any{
			"parents": []any{
				map[string]any{
					"conditions": []any{
						map[string]any{"type": "ResolvedRefs", "status": "False", "lastTransitionTime": base.Add(-15 * time.Minute).Format(time.RFC3339)},
					},
				},
			},
		},
	}}

	// 5. Non-Istio Envoy Gateway pod + PromQL envoy_control_plane_connected_state == 0.
	envoyPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "envoy-gateway-system",
			Name:      "envoy-default-edge-0",
			Labels:    map[string]string{"gateway.envoyproxy.io/owning-gateway-name": "edge"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "envoy_control_plane_connected_state") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "envoy-gateway-system", "pod": "envoy-default-edge-0"}, Value: 0},
				// Istio sample must be filtered out!
				{Labels: map[string]string{"namespace": "istio-system", "pod": "istio-ingressgateway-0"}, Value: 0},
			}
		}
		return nil
	})

	scheme := runtime.NewScheme()
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		k8smeta.GVRGatewayClass:             "GatewayClassList",
		k8smeta.GVRGateway:                  "GatewayList",
		k8smeta.GVRHTTPRoute:                "HTTPRouteList",
		k8smeta.GVRGRPCRoute:                "GRPCRouteList",
		k8smeta.GVRTLSRouteV1:               "TLSRouteList",
		gvrBackendTLSPolicyV1:               "BackendTLSPolicyList",
		gvrTCPRouteV1Alpha2:                 "TCPRouteList",
		gvrUDPRouteV1Alpha2:                 "UDPRouteList",
		k8smeta.GVRCustomResourceDefinition: "CustomResourceDefinitionList",
	}, btlsBad, btlsInvalidPEM, btlsOK, tcpRoute, udpRoute)

	cs := fake.NewSimpleClientset(
		envoyPod,
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "good-ca"}, Data: map[string]string{"ca.crt": string(validCA)}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "bad-ca"}, Data: map[string]string{"ca.crt": "not-a-valid-pem"}},
	)
	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, base)

	res := probetest.Drive(t, t.Context(), p, NewGatewayRouteHealthCheck(p))
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on BackendTLSPolicy/L4/xDS issues, got %+v", res)
	}

	for _, want := range []struct{ name, reason string }{
		{"api-btls", btlsReasonAcceptedFalse},
		{"api-btls", btlsReasonCAConfigMapMissing},
		{"bad-pem-btls", btlsReasonCAConfigMapInvalidCA},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_gateway_backend_tls_policy_unhealthy", map[string]string{
			"namespace": "apps", "name": want.name, "reason": want.reason,
		}); !ok || v != 1 {
			t.Fatalf("expected backend_tls_policy_unhealthy=1 for %+v, got (%v, %v)", want, v, ok)
		}
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_gateway_backend_tls_policy_unhealthy", map[string]string{
		"namespace": "apps", "name": "ok-btls",
	}); ok {
		t.Fatal("healthy ok-btls must not alert")
	}

	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_gateway_route_unhealthy", map[string]string{
		"kind": "TCPRoute", "namespace": "apps", "name": "pg-tcp", "reason": routeReasonAcceptedFalse,
	}); !ok || v != 1 {
		t.Fatalf("expected TCPRoute accepted_false=1, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_gateway_route_unhealthy", map[string]string{
		"kind": "UDPRoute", "namespace": "apps", "name": "dns-udp", "reason": routeReasonResolvedRefsFalse,
	}); !ok || v != 1 {
		t.Fatalf("expected UDPRoute resolved_refs_false=1, got (%v, %v)", v, ok)
	}

	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_gateway_envoy_xds_disconnected", map[string]string{
		"namespace": "envoy-gateway-system", "pod": "envoy-default-edge-0",
	}); !ok || v != 1 {
		t.Fatalf("expected non-Istio envoy xDS disconnect gauge=1, got (%v, %v)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_gateway_envoy_xds_disconnected", map[string]string{
		"namespace": "istio-system", "pod": "istio-ingressgateway-0",
	}); ok {
		t.Fatal("Istio proxy must be excluded from non-Istio Envoy xDS disconnect gauge")
	}
}

func TestGatewayRouteHealthEnvoyXDSWorksWithoutHTTPContentURL(t *testing.T) {
	gatewayEnvoyXDSDisconnectedGauge.Reset()
	t.Cleanup(gatewayEnvoyXDSDisconnectedGauge.Reset)

	base := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	envoyPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "envoy-gateway-system",
			Name:      "envoy-standalone-0",
			Labels:    map[string]string{"gateway.envoyproxy.io/owning-gateway-name": "edge"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "envoy_control_plane_connected_state") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "envoy-gateway-system", "pod": "envoy-standalone-0"},
				Value:  0,
			}}
		}
		return nil
	})
	t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", srv.URL+"/api/v1/query")

	scheme := runtime.NewScheme()
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		k8smeta.GVRGatewayClass:             "GatewayClassList",
		k8smeta.GVRGateway:                  "GatewayList",
		k8smeta.GVRHTTPRoute:                "HTTPRouteList",
		k8smeta.GVRGRPCRoute:                "GRPCRouteList",
		k8smeta.GVRTLSRouteV1:               "TLSRouteList",
		gvrBackendTLSPolicyV1:               "BackendTLSPolicyList",
		gvrTCPRouteV1Alpha2:                 "TCPRouteList",
		gvrUDPRouteV1Alpha2:                 "UDPRouteList",
		k8smeta.GVRCustomResourceDefinition: "CustomResourceDefinitionList",
	})
	cs := fake.NewSimpleClientset(envoyPod)
	p := probefw.NewDeps("cluster-health-probes", cs, dyn, nil, probefw.Config{
		Timeouts: probefw.TimeoutsConfig{Check: 5 * time.Second, PerCheck: time.Minute},
		// HTTPContent.URL intentionally empty — must still query Prometheus via HEALTH_PROMETHEUS_QUERY_URL!
	})
	p.HTTPClient = srv.Client()
	p.Prom.HTTP = srv.Client()
	probetest.FreezeNow(p, base)

	res := probetest.Drive(t, t.Context(), p, NewGatewayRouteHealthCheck(p))
	if res.Pass {
		t.Fatalf("expected FAIL when non-Istio Envoy xDS disconnected with HEALTH_PROMETHEUS_QUERY_URL set, got pass")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_gateway_envoy_xds_disconnected", map[string]string{
		"namespace": "envoy-gateway-system", "pod": "envoy-standalone-0",
	}); !ok || v != 1 {
		t.Fatalf("expected envoy xDS disconnect gauge=1 without HTTPContent.URL, got (%v, %v)", v, ok)
	}
}
