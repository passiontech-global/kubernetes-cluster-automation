package gateway

import (
	"context"
	"crypto/x509"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestGatewayTLSCertRefsChecksReferenceGrantBeforeReadingCrossNamespaceSecret(t *testing.T) {
	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)

	var secretGets atomic.Int32
	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "other-ns", Name: "private-tls"},
		Data:       map[string][]byte{"tls.crt": []byte("dummy")},
	})
	cs.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.GetNamespace() == "other-ns" {
			secretGets.Add(1)
		}
		return false, nil, nil
	})

	gw := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "Gateway",
			"metadata": map[string]any{
				"namespace":         "gw-ns",
				"name":              "edge-gw",
				"uid":               "gw-1",
				"creationTimestamp": base.Add(-time.Hour).Format(time.RFC3339),
			},
			"spec": map[string]any{
				"gatewayClassName": "cilium",
				"listeners": []any{
					map[string]any{
						"name":     "https",
						"protocol": "HTTPS",
						"port":     int64(443),
						"tls": map[string]any{
							"certificateRefs": []any{
								map[string]any{"namespace": "other-ns", "name": "private-tls"},
							},
						},
					},
				},
			},
		},
	}

	// No ReferenceGrant in other-ns -> GetSecret must NOT be called!
	d := probetest.NewDeps(cs, gwOpDyn(t, gw))
	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, t.Context(), d, NewGatewayRouteHealthCheck(d))
	if secretGets.Load() != 0 {
		t.Fatalf("ungranted cross-namespace Gateway certificateRef Secret must NOT be read, got %d GETs", secretGets.Load())
	}

	// With matching ReferenceGrant in other-ns -> GetSecret IS allowed.
	grant := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1beta1",
			"kind":       "ReferenceGrant",
			"metadata":   map[string]any{"namespace": "other-ns", "name": "allow-gw"},
			"spec": map[string]any{
				"from": []any{
					map[string]any{"group": "gateway.networking.k8s.io", "kind": "Gateway", "namespace": "gw-ns"},
				},
				"to": []any{
					map[string]any{"group": "", "kind": "Secret", "name": "private-tls"},
				},
			},
		},
	}
	dGranted := probetest.NewDeps(cs, gwOpDyn(t, gw, grant))
	probetest.FreezeNow(dGranted, base)
	_ = probetest.Drive(t, t.Context(), dGranted, NewGatewayRouteHealthCheck(dGranted))
	if secretGets.Load() == 0 {
		t.Fatal("expected granted cross-namespace Gateway certificateRef Secret to be read")
	}
}

func TestIngressTLSProbeRequiresExistingIngressClassBeforeAppFallback(t *testing.T) {
	victimPod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "victim",
			Name:      "payment-api-0",
			Labels:    map[string]string{"app": "payment-api"},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			PodIP: "10.244.0.42",
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: corev1.ConditionTrue,
			}},
		},
	}
	if got := matchIngressControllerPods([]corev1.Pod{victimPod}, "payment-api", "", false); len(got) != 0 {
		t.Fatalf("non-existent IngressClass must not match pods via app=<className>, got %d pods", len(got))
	}
	if got := matchIngressControllerPods([]corev1.Pod{victimPod}, "payment-api", "custom.io/ctrl", true); len(got) != 1 {
		t.Fatalf("verified IngressClass should match controller pod, got %d", len(got))
	}
}

func TestIngressHealthGuardPreservesGatewaySecretsInX509CacheOnNon15mSweeps(t *testing.T) {
	ingressUnhealthyGauge.Reset()
	ingressTLSServingDriftGauge.Reset()
	t.Cleanup(func() {
		ingressUnhealthyGauge.Reset()
		ingressTLSServingDriftGauge.Reset()
	})

	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	certPEM, keyPEM := makeTestCertPEM(t, base.Add(-time.Hour), base.Add(90*24*time.Hour))
	gwSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "gw-ns", Name: "gw-cert", UID: "sec-gw", ResourceVersion: "1"},
		Data:       map[string][]byte{"tls.crt": certPEM, "tls.key": keyPEM},
	}
	gwSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "gw-ns", Name: "gw-svc",
			Labels: map[string]string{"gateway.networking.k8s.io/gateway-name": "edge"},
		},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.0.50",
			Ports:     []corev1.ServicePort{{Name: "https", Port: 443}},
		},
	}
	gw := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "Gateway",
			"metadata":   map[string]any{"namespace": "gw-ns", "name": "edge", "uid": "gw-1"},
			"spec": map[string]any{
				"gatewayClassName": "cilium",
				"listeners": []any{
					map[string]any{
						"name": "https", "protocol": "HTTPS", "port": int64(443), "hostname": "app.example.com",
						"tls": map[string]any{
							"certificateRefs": []any{map[string]any{"name": "gw-cert"}},
						},
					},
				},
			},
		},
	}
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web"},
		Spec:       networkingv1.IngressSpec{IngressClassName: ptr.To("nginx")},
	}
	gc := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "GatewayClass",
			"metadata":   map[string]any{"name": "cilium"},
			"spec":       map[string]any{"controllerName": "io.cilium/gateway-controller"},
		},
	}
	cs := fake.NewSimpleClientset(gwSecret, gwSvc, ing)
	d := probetest.NewDeps(cs, gwOpDyn(t, gc, gw))
	probetest.FreezeNow(d, base)

	c := &ingressHealthGuardCheck{
		Deps: d,
		tlsDialFn: func(context.Context, string, string) (*x509.Certificate, error) {
			return &x509.Certificate{}, nil
		},
		tlsDriftCadence: probefw.HeavyCadence{Interval: ingressTLSDriftInterval},
	}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameIngressHealthGuard,
		Gauge:     ingressUnhealthyGauge,
		WhyPrefix: "ingress unhealthy: ",
		Run:       c.run,
	})

	// Sweep 1 (T0, 15m cadence due): populates x509Cache for gw-ns/gw-cert and records lastGWSecrets.
	_ = probetest.Drive(t, t.Context(), d, mc)
	if !c.lastGWSecrets[types.NamespacedName{Namespace: "gw-ns", Name: "gw-cert"}] {
		t.Fatal("expected lastGWSecrets to record gw-ns/gw-cert on 15m drift sweep")
	}

	// Sweep 2 (T+5m, non-15m sweep): Gateway TLS secret MUST stay cached in x509Cache!
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, mc)
	if c.x509Cache.Len() == 0 {
		t.Fatal("non-15m sweep must not evict Gateway TLS secret from x509Cache")
	}
}

func TestGatewayRouteHealthVerdicts403SuppressesIncError(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "services", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "services"}, "", nil)
	})
	cs.PrependReactor("list", "endpointslices", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "discovery.k8s.io", Resource: "endpointslices"}, "", nil)
	})
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Name = "test-gw-verdicts-403"
	before := testutil.QueueErrorCount(t, d.Name)

	c := &gatewayRouteHealthCheck{Deps: d}
	census := newGatewayRouteCensus()
	_, found := c.serviceBackendUnresolved(t.Context(), logr.Discard(), census, routeBackendRef{ns: "apps", name: "api"})
	if found || !census.svcErr {
		t.Fatalf("expected inconclusive svcErr=true on 403, got found=%v svcErr=%v", found, census.svcErr)
	}
	if err := c.loadEndpointCensus(t.Context(), census); err == nil || !census.esErr {
		t.Fatalf("expected error + esErr=true on 403 endpointslices, got err=%v esErr=%v", err, census.esErr)
	}
	after := testutil.QueueErrorCount(t, d.Name)
	if after != before {
		t.Fatalf("403 on Services/EndpointSlices must NOT call IncError, got delta=%v", after-before)
	}
}
