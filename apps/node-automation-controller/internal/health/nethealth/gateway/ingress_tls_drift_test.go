// ingress_tls_drift_test.go — tests for P2-3 live Ingress/Gateway TLS
// serving-cert drift audit: SSRF guardrail, fake_certificate,
// serving_cert_stale (>=2 consecutive 15m sweeps), 20-host sweep cap,
// RBAC 403 handling, Gateway TLS listener drift, and opt-in reload-healthy
// controller pod eviction.
package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeTestCertWithSerial(t *testing.T, serial int64, cn string, dnsNames []string, notBefore, notAfter time.Time) (*x509.Certificate, []byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return parsed, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func ingressNginxControllerFixtures(base time.Time) (*networkingv1.IngressClass, *corev1.Service, *corev1.Pod) {
	ic := &networkingv1.IngressClass{
		ObjectMeta: metav1.ObjectMeta{Name: "nginx"},
		Spec:       networkingv1.IngressClassSpec{Controller: "k8s.io/ingress-nginx"},
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ingress-nginx", Name: "ingress-nginx-controller"},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.10.20",
			Selector:  map[string]string{"app.kubernetes.io/name": "ingress-nginx", "app.kubernetes.io/component": "controller"},
			Ports:     []corev1.ServicePort{{Name: "https", Port: 443, Protocol: corev1.ProtocolTCP}},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "ingress-nginx",
			Name:              "ingress-nginx-controller-0",
			CreationTimestamp: metav1.NewTime(base.Add(-2 * time.Hour)),
			Labels:            map[string]string{"app.kubernetes.io/name": "ingress-nginx", "app.kubernetes.io/component": "controller"},
			OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "ingress-nginx-controller-rs", UID: "rs-nginx-uid", Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{NodeName: "worker-1"},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			PodIP:      "10.244.1.5",
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	return ic, svc, pod
}

func TestSSRFGuardrailBlocksExternalAndAllowsInternalIPs(t *testing.T) {
	allowed := []string{"10.96.0.10", "172.16.4.5", "192.168.10.2", "100.64.12.3", "fd00::1"}
	for _, s := range allowed {
		ip := netip.MustParseAddr(s)
		if !isInternalDialIP(ip) {
			t.Fatalf("expected internal IP %s to be allowed", s)
		}
	}
	blocked := []string{"8.8.8.8", "1.1.1.1", "203.0.113.5", "127.0.0.1", "::1", "169.254.169.254", "0.0.0.0", "224.0.0.1"}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if isInternalDialIP(ip) {
			t.Fatalf("expected external/special IP %s to be blocked by SSRF guardrail", s)
		}
		if _, err := defaultIngressTLSDial(t.Context(), net.JoinHostPort(s, "443"), "app.example.com"); err == nil || !strings.Contains(err.Error(), "ssrf guardrail") {
			t.Fatalf("defaultIngressTLSDial(%s) expected ssrf guardrail error, got %v", s, err)
		}
	}

	// Service with public ClusterIP or ExternalName must never produce a dial target.
	extSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ingress-nginx", Name: "ext"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "evil.example.com", ClusterIP: "8.8.8.8"},
	}
	if addr := internalServiceDialAddr(extSvc, 443); addr != "" {
		t.Fatalf("ExternalName service must not resolve dial addr, got %q", addr)
	}
	pubSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ingress-nginx", Name: "pub"},
		Spec:       corev1.ServiceSpec{ClusterIP: "203.0.113.10", Ports: []corev1.ServicePort{{Port: 443}}},
	}
	if addr := internalServiceDialAddr(pubSvc, 443); addr != "" {
		t.Fatalf("public IP service must not resolve dial addr, got %q", addr)
	}
}

func newIngressTLSDriftTestCheck(p *probefw.Deps, dialFn ingressTLSDialFunc) probefw.Check {
	c := &ingressHealthGuardCheck{
		Deps:                p,
		tlsDriftHealEnabled: loadIngressTLSDriftHealEnabled(),
		tlsDialFn:           dialFn,
		tlsDriftCadence: probefw.HeavyCadence{
			Interval:   ingressTLSDriftInterval,
			StaggerKey: CheckNameIngressHealthGuard + "-tls-drift",
		},
	}
	return probefw.NewManagedCheck(p, probefw.CheckSpec{
		Name:      CheckNameIngressHealthGuard,
		Gauge:     ingressUnhealthyGauge,
		WhyPrefix: "ingress unhealthy: ",
		Run:       c.run,
	})
}

func TestIngressTLSServingDriftFakeAndStaleDetection(t *testing.T) {
	t.Cleanup(ingressTLSServingDriftGauge.Reset)
	base := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	_, newCrt, newKey := makeTestCertWithSerial(t, 200, "app.example.com", []string{"app.example.com"}, base.Add(-time.Hour), base.Add(90*24*time.Hour))
	oldCert, _, _ := makeTestCertWithSerial(t, 100, "app.example.com", []string{"app.example.com"}, base.Add(-30*24*time.Hour), base.Add(15*24*time.Hour))
	fakeCert, _, _ := makeTestCertWithSerial(t, 1, "Kubernetes Ingress Controller Fake Certificate", []string{"ingress.local"}, base.Add(-time.Hour), base.Add(365*24*time.Hour))

	ic, ctrlSvc, ctrlPod := ingressNginxControllerFixtures(base)
	ingFake := makeTestIngress("apps", "fake-app", "tls-fake", "backend-ok")
	ingFake.Spec.IngressClassName = ptr.To("nginx")
	ingFake.Spec.TLS[0].Hosts = []string{"fake.example.com"}

	ingStale := makeTestIngress("apps", "stale-app", "tls-stale", "backend-ok")
	ingStale.Spec.IngressClassName = ptr.To("nginx")
	ingStale.Spec.TLS[0].Hosts = []string{"stale.example.com"}

	secFake := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-fake", UID: "s1", ResourceVersion: "1"},
		Data:       map[string][]byte{"tls.crt": newCrt, "tls.key": newKey},
	}
	secStale := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-stale", UID: "s2", ResourceVersion: "1"},
		Data:       map[string][]byte{"tls.crt": newCrt, "tls.key": newKey},
	}
	backendSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "backend-ok"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "ok.internal"},
	}

	cs := fake.NewSimpleClientset(ic, ctrlSvc, ctrlPod, ingFake, ingStale, secFake, secStale, backendSvc)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	var mu sync.Mutex
	var dialed []string
	var dialCalls atomic.Int32
	chk := newIngressTLSDriftTestCheck(p, func(_ context.Context, addr, sni string) (*x509.Certificate, error) {
		dialCalls.Add(1)
		mu.Lock()
		dialed = append(dialed, addr+"@"+sni)
		mu.Unlock()
		if sni == "fake.example.com" {
			return fakeCert, nil
		}
		return oldCert, nil
	})

	// Sweep 1 (t=0): fake_certificate detected immediately; serving_cert_stale waits for 2nd sweep.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass || res1.Infra != nil {
		t.Fatalf("expected FAIL on fake_certificate, got %+v", res1)
	}
	if dialCalls.Load() != 2 {
		t.Fatalf("expected 2 TLS dial calls on sweep 1, got %d (%v)", dialCalls.Load(), dialed)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "fake-app", "host": "fake.example.com", "reason": ingressTLSReasonFakeCert,
	}); !ok || v != 1 {
		t.Fatalf("expected fake_certificate gauge=1, got (%v, %v)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "stale-app", "host": "stale.example.com", "reason": ingressTLSReasonServingCertStale,
	}); ok {
		t.Fatal("serving_cert_stale must NOT emit on sweep 1 before >=2 consecutive sweeps")
	}

	// Sweep 2 at +5m (<15m HeavyCadence): cached, zero new dials.
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if dialCalls.Load() != 2 {
		t.Fatalf("expected no dials within 15m HeavyCadence, got %d", dialCalls.Load())
	}

	// Sweep 3 at +16m (>=15m HeavyCadence): serving_cert_stale hits 2nd consecutive sweep -> emitted!
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Pass || res3.Infra != nil {
		t.Fatalf("expected FAIL on fake + stale certs, got %+v", res3)
	}
	if dialCalls.Load() != 4 {
		t.Fatalf("expected 4 total dial calls after 15m cadence, got %d", dialCalls.Load())
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "stale-app", "host": "stale.example.com", "reason": ingressTLSReasonServingCertStale,
	}); !ok || v != 1 {
		t.Fatalf("expected serving_cert_stale gauge=1 after 2nd sweep, got (%v, %v)", v, ok)
	}

	// Verify IngressTLSServingDrift Warning Events emitted and zero evictions occurred (heal default false).
	evs, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	driftEvents := 0
	for _, ev := range evs.Items {
		if ev.Reason == ingressEventTLSServingDrift {
			driftEvents++
		}
	}
	if driftEvents < 2 {
		t.Fatalf("expected IngressTLSServingDrift events for both ingresses, got %d", driftEvents)
	}
	for _, act := range cs.Actions() {
		if act.GetSubresource() == "eviction" || act.GetVerb() == "delete" {
			t.Fatalf("unexpected pod mutation with heal disabled: %+v", act)
		}
	}
}

func TestIngressTLSServingDriftOptInHealReloadGatedAndGatewaySupport(t *testing.T) {
	t.Cleanup(ingressTLSServingDriftGauge.Reset)
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	_, newCrt, newKey := makeTestCertWithSerial(t, 300, "gw.example.com", []string{"gw.example.com"}, base.Add(-time.Hour), base.Add(90*24*time.Hour))
	oldCert, _, _ := makeTestCertWithSerial(t, 150, "gw.example.com", []string{"gw.example.com"}, base.Add(-20*24*time.Hour), base.Add(10*24*time.Hour))

	ic, ctrlSvc, ctrlPod := ingressNginxControllerFixtures(base)
	ing := makeTestIngress("apps", "web", "tls-web", "svc-ext")
	ing.Spec.IngressClassName = ptr.To("nginx")
	ing.Spec.TLS[0].Hosts = []string{"gw.example.com"}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-web", UID: "sec-w", ResourceVersion: "1"},
		Data:       map[string][]byte{"tls.crt": newCrt, "tls.key": newKey},
	}
	svcExt := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-ext"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "svc.local"},
	}

	// Also add a Gateway resource with HTTPS listener.
	gw := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "Gateway",
		"metadata":   map[string]any{"namespace": "apps", "name": "edge-gw", "uid": "gw-1"},
		"spec": map[string]any{
			"gatewayClassName": "envoy",
			"listeners": []any{map[string]any{
				"name":     "https",
				"protocol": "HTTPS",
				"port":     int64(443),
				"hostname": "edge.example.com",
				"tls": map[string]any{
					"certificateRefs": []any{map[string]any{"kind": "Secret", "name": "tls-web"}},
				},
			}},
		},
	}}
	gwSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "edge-gw-svc",
			Labels: map[string]string{"gateway.networking.k8s.io/gateway-name": "edge-gw"},
		},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.22.33",
			Ports:     []corev1.ServicePort{{Port: 443, Protocol: corev1.ProtocolTCP}},
		},
	}

	t.Setenv(EnvIngressTLSDriftHealEnabled, "true")
	heal.ConfigureBudget(5, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	reloadHealthy := 0.0
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if query == ingressNginxReloadSuccessQuery {
			return []probetest.PromTestSample{{Value: reloadHealthy}}
		}
		return nil
	})

	cs := fake.NewSimpleClientset(ic, ctrlSvc, ctrlPod, ctrlPodSibling(ctrlPod, "ingress-nginx-controller-1", "worker-2", "10.244.2.5", base.Add(-time.Hour)), ing, sec, svcExt, gwSvc)
	var evictions atomic.Int32
	cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() == "eviction" {
			evictions.Add(1)
			return true, nil, nil
		}
		return false, nil, nil
	})
	gc := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "GatewayClass",
			"metadata":   map[string]any{"name": "envoy"},
			"spec":       map[string]any{"controllerName": "gateway.envoyproxy.io/gatewayclass-controller"},
		},
	}
	dyn := gwOpDyn(t, gc, gw)
	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, base)
	chk := newIngressTLSDriftTestCheck(p, func(_ context.Context, addr, sni string) (*x509.Certificate, error) {
		if !strings.HasPrefix(addr, "10.96.") {
			return nil, fmt.Errorf("unexpected non-ClusterIP dial %s", addr)
		}
		return oldCert, nil
	})

	// Sweep 1 (t=0): arms streak=1.
	_ = probetest.Drive(t, t.Context(), p, chk)
	// Sweep 2 (t+16m): streak=2, but reloadHealthy==0 -> MUST NOT evict controller pod!
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if evictions.Load() != 0 {
		t.Fatalf("expected 0 evictions when config reload is unhealthy (0), got %d", evictions.Load())
	}

	// Gateway drift gauge must also be emitted on sweep 2.
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "edge-gw", "host": "edge.example.com", "reason": ingressTLSReasonServingCertStale,
	}); !ok || v != 1 {
		t.Fatalf("expected Gateway serving_cert_stale gauge=1, got (%v, %v)", v, ok)
	}

	// Sweep 3 (t+32m): reloadHealthy==1 -> PDB-safe EvictPodV evicts 1 controller pod.
	reloadHealthy = 1.0
	probetest.FreezeNow(p, base.Add(32*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if evictions.Load() != 1 {
		t.Fatalf("expected 1 controller pod eviction when reload is healthy and drift>=2 sweeps, got %d", evictions.Load())
	}

	// Sweep 4 (t+48m): within 1h heal cooldown -> no 2nd eviction!
	probetest.FreezeNow(p, base.Add(48*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if evictions.Load() != 1 {
		t.Fatalf("expected cooldown to block 2nd eviction within 1h, got %d", evictions.Load())
	}
}

func TestIngressTLSServingDriftMax20HostsAnd403Handling(t *testing.T) {
	t.Cleanup(ingressTLSServingDriftGauge.Reset)
	base := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)

	_, newCrt, newKey := makeTestCertWithSerial(t, 400, "host.example.com", []string{"host.example.com"}, base.Add(-time.Hour), base.Add(90*24*time.Hour))
	fakeCert, _, _ := makeTestCertWithSerial(t, 1, "Kubernetes Ingress Controller Fake Certificate", nil, base.Add(-time.Hour), base.Add(365*24*time.Hour))
	ic, ctrlSvc, ctrlPod := ingressNginxControllerFixtures(base)
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-bulk", UID: "sec-b", ResourceVersion: "1"},
		Data:       map[string][]byte{"tls.crt": newCrt, "tls.key": newKey},
	}
	svcExt := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-ext"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "svc.local"},
	}

	objs := []runtime.Object{ic, ctrlSvc, ctrlPod, sec, svcExt}
	for i := range 25 {
		ing := makeTestIngress("apps", fmt.Sprintf("ing-%02d", i), "tls-bulk", "svc-ext")
		ing.Spec.IngressClassName = ptr.To("nginx")
		ing.Spec.TLS[0].Hosts = []string{fmt.Sprintf("h%02d.example.com", i)}
		objs = append(objs, ing)
	}

	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	var dialCount atomic.Int32
	chk := newIngressTLSDriftTestCheck(p, func(_ context.Context, _, _ string) (*x509.Certificate, error) {
		dialCount.Add(1)
		return fakeCert, nil
	})
	_ = probetest.Drive(t, t.Context(), p, chk)
	if dialCount.Load() != ingressTLSProbeMaxHosts {
		t.Fatalf("expected max %d TLS dials per sweep, got %d", ingressTLSProbeMaxHosts, dialCount.Load())
	}

	// 403 Forbidden on pods/ingressclasses during live probe -> clean no-op without Infra error.
	cs403 := fake.NewSimpleClientset(ic, ctrlSvc, ctrlPod, makeTestIngress("apps", "one", "tls-bulk", "svc-ext"), sec, svcExt)
	cs403.PrependReactor("list", "ingressclasses", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "networking.k8s.io", Resource: "ingressclasses"}, "", errors.New("forbidden"))
	})
	cs403.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("forbidden"))
	})
	p403 := probetest.NewDeps(cs403, probetest.OpDyn())
	probetest.FreezeNow(p403, base)
	res403 := probetest.Drive(t, t.Context(), p403, NewIngressHealthGuardCheck(p403))
	if !res403.Pass || res403.Infra != nil {
		t.Fatalf("expected clean Pass on 403 IngressClasses/Pods, got %+v", res403)
	}
}

func makeGatewayWithHTTPSListener(ns, name, uid, host, secretName string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "Gateway",
		"metadata":   map[string]any{"namespace": ns, "name": name, "uid": uid},
		"spec": map[string]any{
			"gatewayClassName": "envoy",
			"listeners": []any{map[string]any{
				"name":     "https",
				"protocol": "HTTPS",
				"port":     int64(443),
				"hostname": host,
				"tls": map[string]any{
					"certificateRefs": []any{map[string]any{"kind": "Secret", "name": secretName}},
				},
			}},
		},
	}}
}

func makeGatewayClusterIPService(ns, name, gwName, clusterIP string) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			Labels:    map[string]string{"gateway.networking.k8s.io/gateway-name": gwName},
		},
		Spec: corev1.ServiceSpec{
			ClusterIP: clusterIP,
			Ports:     []corev1.ServicePort{{Port: 443, Protocol: corev1.ProtocolTCP}},
		},
	}
}

func TestIngressTLSServingDriftGatewayOnlyBlockedPreservesSeriesAndStreaks(t *testing.T) {
	t.Cleanup(func() {
		ingressTLSServingDriftGauge.Reset()
		ingressUnhealthyGauge.Reset()
	})
	base := time.Date(2026, 12, 5, 16, 0, 0, 0, time.UTC)

	_, newCrt, newKey := makeTestCertWithSerial(t, 500, "gw.example.com", []string{"gw.example.com"}, base.Add(-time.Hour), base.Add(90*24*time.Hour))
	oldCert, _, _ := makeTestCertWithSerial(t, 150, "stale.gw.example.com", []string{"stale.gw.example.com"}, base.Add(-20*24*time.Hour), base.Add(10*24*time.Hour))
	fakeCert, _, _ := makeTestCertWithSerial(t, 1, "Kubernetes Ingress Controller Fake Certificate", []string{"ingress.local"}, base.Add(-time.Hour), base.Add(365*24*time.Hour))

	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-gw", UID: "sec-gw", ResourceVersion: "1"},
		Data:       map[string][]byte{"tls.crt": newCrt, "tls.key": newKey},
	}
	gwFake := makeGatewayWithHTTPSListener("apps", "gw-fake", "gw-f", "fake.gw.example.com", "tls-gw")
	gwStale := makeGatewayWithHTTPSListener("apps", "gw-stale", "gw-s", "stale.gw.example.com", "tls-gw")
	svcFake := makeGatewayClusterIPService("apps", "gw-fake-svc", "gw-fake", "10.96.30.10")
	svcStale := makeGatewayClusterIPService("apps", "gw-stale-svc", "gw-stale", "10.96.30.11")

	gc := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "GatewayClass",
			"metadata":   map[string]any{"name": "envoy"},
			"spec":       map[string]any{"controllerName": "gateway.envoyproxy.io/gatewayclass-controller"},
		},
	}
	cs := fake.NewSimpleClientset(sec, svcFake, svcStale)
	dyn := gwOpDyn(t, gc, gwFake, gwStale)
	var blockErr atomic.Pointer[error]
	dyn.PrependReactor("list", "gateways", func(ktesting.Action) (bool, runtime.Object, error) {
		if errPtr := blockErr.Load(); errPtr != nil && *errPtr != nil {
			return true, nil, *errPtr
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	var dialCalls atomic.Int32
	chk := newIngressTLSDriftTestCheck(p, func(_ context.Context, _ string, sni string) (*x509.Certificate, error) {
		dialCalls.Add(1)
		if sni == "fake.gw.example.com" {
			return fakeCert, nil
		}
		return oldCert, nil
	})

	// Sweep 1 (t=0, due): gw-fake emits immediately; gw-stale arms streak=1.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass || res1.Infra != nil {
		t.Fatalf("sweep 1: expected FAIL without Infra, got %+v", res1)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "gw-fake", "host": "fake.gw.example.com", "reason": ingressTLSReasonFakeCert,
	}); !ok || v != 1 {
		t.Fatalf("sweep 1: expected gw-fake gauge=1, got (%v, %v)", v, ok)
	}

	// Sweep 2 (t+2m, !due): transient 403 Forbidden on Gateways must preserve streaks, cached findings, and gauge.
	var err403 error = apierrors.NewForbidden(schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "gateways"}, "", errors.New("forbidden"))
	blockErr.Store(&err403)
	probetest.FreezeNow(p, base.Add(2*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || res2.Infra != nil {
		t.Fatalf("sweep 2 (403): expected carried FAIL without Infra, got %+v", res2)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "gw-fake", "host": "fake.gw.example.com", "reason": ingressTLSReasonFakeCert,
	}); !ok || v != 1 {
		t.Fatalf("sweep 2: expected gw-fake gauge carried at 1, got (%v, %v)", v, ok)
	}

	// Sweep 3 (t+2m30s, !due): Gateway listing recovers; cached findings keep gauge=1 instead of deleting it.
	blockErr.Store(nil)
	probetest.FreezeNow(p, base.Add(2*time.Minute+30*time.Second))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Pass || res3.Infra != nil {
		t.Fatalf("sweep 3 (!due recovery): expected preserved FAIL, got %+v", res3)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "gw-fake", "host": "fake.gw.example.com", "reason": ingressTLSReasonFakeCert,
	}); !ok || v != 1 {
		t.Fatalf("sweep 3 (!due recovery): expected gw-fake gauge preserved at 1, got (%v, %v)", v, ok)
	}
	if dialCalls.Load() != 2 {
		t.Fatalf("expected no extra TLS dials while !due, got %d", dialCalls.Load())
	}

	// Sweep 4 (t+16m, due): gw-stale reaches streak=2 (proving streak survived gwBlocked).
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res4 := probetest.Drive(t, t.Context(), p, chk)
	if res4.Pass || res4.Infra != nil {
		t.Fatalf("sweep 4 (due): expected FAIL, got %+v", res4)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "gw-stale", "host": "stale.gw.example.com", "reason": ingressTLSReasonServingCertStale,
	}); !ok || v != 1 {
		t.Fatalf("sweep 4: expected gw-stale serving_cert_stale gauge=1 (preserved streak), got (%v, %v)", v, ok)
	}
}

func TestIngressTLSServingDriftMixedClusterGatewayBlockedPreservesGatewayAndUpdatesIngress(t *testing.T) {
	t.Cleanup(func() {
		ingressTLSServingDriftGauge.Reset()
		ingressUnhealthyGauge.Reset()
	})
	base := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)

	newCert, newCrt, newKey := makeTestCertWithSerial(t, 600, "app.example.com", []string{"app.example.com"}, base.Add(-time.Hour), base.Add(90*24*time.Hour))
	oldCert, _, _ := makeTestCertWithSerial(t, 150, "stale.gw.example.com", []string{"stale.gw.example.com"}, base.Add(-20*24*time.Hour), base.Add(10*24*time.Hour))
	fakeCert, _, _ := makeTestCertWithSerial(t, 1, "Kubernetes Ingress Controller Fake Certificate", []string{"ingress.local"}, base.Add(-time.Hour), base.Add(365*24*time.Hour))

	ic, ctrlSvc, ctrlPod := ingressNginxControllerFixtures(base)
	ingBad := makeTestIngress("apps", "ing-bad", "tls-shared", "svc-ext")
	ingBad.Spec.IngressClassName = ptr.To("nginx")
	ingBad.Spec.TLS[0].Hosts = []string{"ing.example.com"}

	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-shared", UID: "sec-sh", ResourceVersion: "1"},
		Data:       map[string][]byte{"tls.crt": newCrt, "tls.key": newKey},
	}
	svcExt := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-ext"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "svc.local"},
	}

	gwFake := makeGatewayWithHTTPSListener("apps", "gw-fake", "gw-f", "fake.gw.example.com", "tls-shared")
	gwStale := makeGatewayWithHTTPSListener("apps", "gw-stale", "gw-s", "stale.gw.example.com", "tls-shared")
	svcFake := makeGatewayClusterIPService("apps", "gw-fake-svc", "gw-fake", "10.96.40.10")
	svcStale := makeGatewayClusterIPService("apps", "gw-stale-svc", "gw-stale", "10.96.40.11")

	gc := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "GatewayClass",
			"metadata":   map[string]any{"name": "envoy"},
			"spec":       map[string]any{"controllerName": "gateway.envoyproxy.io/gatewayclass-controller"},
		},
	}
	cs := fake.NewSimpleClientset(ic, ctrlSvc, ctrlPod, ingBad, sec, svcExt, svcFake, svcStale)
	dyn := gwOpDyn(t, gc, gwFake, gwStale)
	var blockErr atomic.Pointer[error]
	dyn.PrependReactor("list", "gateways", func(ktesting.Action) (bool, runtime.Object, error) {
		if errPtr := blockErr.Load(); errPtr != nil && *errPtr != nil {
			return true, nil, *errPtr
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	var ingHealthy atomic.Bool
	chk := newIngressTLSDriftTestCheck(p, func(_ context.Context, _ string, sni string) (*x509.Certificate, error) {
		switch sni {
		case "ing.example.com":
			if ingHealthy.Load() {
				return newCert, nil
			}
			return fakeCert, nil
		case "fake.gw.example.com":
			return fakeCert, nil
		default:
			return oldCert, nil
		}
	})

	// Sweep 1 (t=0, due): both ing-bad and gw-fake emit; gw-stale arms streak=1.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass || res1.Infra != nil {
		t.Fatalf("sweep 1: expected FAIL without Infra, got %+v", res1)
	}
	for _, want := range []struct{ name, host string }{
		{"ing-bad", "ing.example.com"},
		{"gw-fake", "fake.gw.example.com"},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
			"namespace": "apps", "ingress": want.name, "host": want.host, "reason": ingressTLSReasonFakeCert,
		}); !ok || v != 1 {
			t.Fatalf("sweep 1: expected %s gauge=1, got (%v, %v)", want.name, v, ok)
		}
	}

	// Sweep 2 (t+16m, due): Gateways fail with transient API error while ing-bad recovers cleanly.
	ingHealthy.Store(true)
	gwErr := errors.New("gateways apiserver timeout")
	blockErr.Store(&gwErr)
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || res2.Infra == nil {
		t.Fatalf("sweep 2 (due && gwBlocked): expected carried FAIL + Infra error, got %+v", res2)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "ing-bad", "host": "ing.example.com", "reason": ingressTLSReasonFakeCert,
	}); ok {
		t.Fatal("sweep 2: resolved Ingress drift gauge must be deleted even while Gateways are blocked")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "gw-fake", "host": "fake.gw.example.com", "reason": ingressTLSReasonFakeCert,
	}); !ok || v != 1 {
		t.Fatalf("sweep 2: expected gw-fake gauge carried at 1, got (%v, %v)", v, ok)
	}

	// Sweep 3 (t+16m30s): Gateway listing recovers -> cadence was not locked for 15m so Gateways scan immediately.
	blockErr.Store(nil)
	probetest.FreezeNow(p, base.Add(16*time.Minute+30*time.Second))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Pass || res3.Infra != nil {
		t.Fatalf("sweep 3 (recovery): expected FAIL without Infra, got %+v", res3)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "gw-fake", "host": "fake.gw.example.com", "reason": ingressTLSReasonFakeCert,
	}); !ok || v != 1 {
		t.Fatalf("sweep 3: expected gw-fake gauge=1, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "gw-stale", "host": "stale.gw.example.com", "reason": ingressTLSReasonServingCertStale,
	}); !ok || v != 1 {
		t.Fatalf("sweep 3: expected gw-stale serving_cert_stale gauge=1 immediately upon recovery, got (%v, %v)", v, ok)
	}

	// Sweep 4 (t+20m, !due): Gateway gauges remain intact on subsequent !due sweep.
	probetest.FreezeNow(p, base.Add(20*time.Minute))
	res4 := probetest.Drive(t, t.Context(), p, chk)
	if res4.Pass || res4.Infra != nil {
		t.Fatalf("sweep 4 (!due): expected FAIL, got %+v", res4)
	}
	for _, want := range []struct{ name, host, reason string }{
		{"gw-fake", "fake.gw.example.com", ingressTLSReasonFakeCert},
		{"gw-stale", "stale.gw.example.com", ingressTLSReasonServingCertStale},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
			"namespace": "apps", "ingress": want.name, "host": want.host, "reason": want.reason,
		}); !ok || v != 1 {
			t.Fatalf("sweep 4 (!due): expected %s gauge=1, got (%v, %v)", want.name, v, ok)
		}
	}
}

func TestIngressTLSDriftContextCanceledCarriesActiveGauge(t *testing.T) {
	ingressTLSServingDriftGauge.Reset()
	t.Cleanup(ingressTLSServingDriftGauge.Reset)

	base := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	_, secPEM, secKey := makeTestCertWithSerial(t, 100, "cancel.example.com", []string{"cancel.example.com"}, base.Add(-24*time.Hour), base.Add(30*24*time.Hour))
	fakeCert, _, _ := makeTestCertWithSerial(t, 999, "Kubernetes Ingress Controller Fake Certificate", []string{"ingress.local"}, base.Add(-24*time.Hour), base.Add(30*24*time.Hour))
	ic, ctrlSvc, ctrlPod := ingressNginxControllerFixtures(base)
	ing := makeTestIngress("apps", "ing-cancel", "tls-sec", "svc-ext")
	ing.Spec.IngressClassName = ptr.To("nginx")
	ing.Spec.TLS[0].Hosts = []string{"cancel.example.com"}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-sec", UID: "s1", ResourceVersion: "1"},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{"tls.crt": secPEM, "tls.key": secKey},
	}
	svcExt := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-ext"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "svc.local"},
	}

	cs := fake.NewSimpleClientset(ic, ctrlSvc, ctrlPod, ing, sec, svcExt)
	p := probetest.NewDeps(cs, gwOpDyn(t))
	scanCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cancelOnDial := false
	chk := newIngressTLSDriftTestCheck(p, func(context.Context, string, string) (*x509.Certificate, error) {
		if cancelOnDial {
			cancel()
			return nil, context.Canceled
		}
		return fakeCert, nil
	})

	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sweep 1 expected TLS drift failure")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "ing-cancel", "host": "cancel.example.com", "reason": ingressTLSReasonFakeCert,
	}); !ok || v != 1 {
		t.Fatalf("sweep 1 expected drift gauge=1, got (%v, %v)", v, ok)
	}

	// Sweep 2 at +16m (due): dial cancels ctx -> ctx.Err() != nil carries active gauge instead of wiping!
	cancelOnDial = true
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res2 := chk.Run(probefw.WithSweepSnapshot(scanCtx, p))
	if res2.Pass {
		t.Fatalf("canceled due TLS probe must carry active failure, got %+v", res2)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_tls_serving_drift", map[string]string{
		"namespace": "apps", "ingress": "ing-cancel", "host": "cancel.example.com", "reason": ingressTLSReasonFakeCert,
	}); !ok || v != 1 {
		t.Fatalf("canceled due TLS probe must carry drift gauge=1, got (%v, %v)", v, ok)
	}
}

func ctrlPodSibling(basePod *corev1.Pod, name, nodeName, podIP string, created time.Time) *corev1.Pod {
	p := basePod.DeepCopy()
	p.Name = name
	p.UID = types.UID("uid-" + name)
	p.Spec.NodeName = nodeName
	p.Status.PodIP = podIP
	p.CreationTimestamp = metav1.NewTime(created)
	return p
}

func TestIngressTLSDriftHealGuardsH9(t *testing.T) {
	t.Cleanup(func() {
		ingressTLSServingDriftGauge.Reset()
		metrics.ControlPlanePodHealsTotal.DeleteLabelValues(CheckNameIngressHealthGuard)
	})
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	_, newCrt, newKey := makeTestCertWithSerial(t, 700, "h9.example.com", []string{"h9.example.com"}, base.Add(-time.Hour), base.Add(90*24*time.Hour))
	fakeCert, _, _ := makeTestCertWithSerial(t, 1, "Kubernetes Ingress Controller Fake Certificate", []string{"ingress.local"}, base.Add(-time.Hour), base.Add(365*24*time.Hour))

	t.Run("singleton controller (ReadySiblings < 1) is never evicted", func(t *testing.T) {
		t.Setenv(EnvIngressTLSDriftHealEnabled, "true")
		heal.ConfigureBudget(5, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if query == ingressNginxReloadSuccessQuery {
				return []probetest.PromTestSample{{Value: 1.0}}
			}
			return nil
		})
		ic, ctrlSvc, ctrlPod := ingressNginxControllerFixtures(base)
		ing := makeTestIngress("apps", "solo-ing", "tls-solo", "svc-ext")
		ing.Spec.IngressClassName = ptr.To("nginx")
		ing.Spec.TLS[0].Hosts = []string{"solo.example.com"}
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-solo", UID: "sec-solo", ResourceVersion: "1"},
			Data:       map[string][]byte{"tls.crt": newCrt, "tls.key": newKey},
		}
		svcExt := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-ext"},
			Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "svc.local"},
		}
		cs := fake.NewSimpleClientset(ic, ctrlSvc, ctrlPod, ing, sec, svcExt)
		var evictions atomic.Int32
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "eviction" {
				evictions.Add(1)
				return true, nil, nil
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, gwOpDyn(t))
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p, base)
		chk := newIngressTLSDriftTestCheck(p, func(context.Context, string, string) (*x509.Certificate, error) {
			return fakeCert, nil
		})

		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(16*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evictions.Load() != 0 {
			t.Fatalf("H9: singleton controller must NEVER be evicted, got %d evictions", evictions.Load())
		}
	})

	t.Run("non-nginx controller (Traefik) is not unlocked by healthy nginx reload metric", func(t *testing.T) {
		t.Setenv(EnvIngressTLSDriftHealEnabled, "true")
		heal.ConfigureBudget(5, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if query == ingressNginxReloadSuccessQuery {
				return []probetest.PromTestSample{{Value: 1.0}}
			}
			return nil
		})
		ic := &networkingv1.IngressClass{
			ObjectMeta: metav1.ObjectMeta{Name: "traefik"},
			Spec:       networkingv1.IngressClassSpec{Controller: "traefik.io/ingress-controller"},
		}
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "traefik", Name: "traefik"},
			Spec: corev1.ServiceSpec{
				ClusterIP: "10.96.55.10",
				Selector:  map[string]string{"app.kubernetes.io/name": "traefik"},
				Ports:     []corev1.ServicePort{{Name: "https", Port: 443, Protocol: corev1.ProtocolTCP}},
			},
		}
		pod1 := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "traefik",
				Name:              "traefik-0",
				UID:               "t-0",
				CreationTimestamp: metav1.NewTime(base.Add(-2 * time.Hour)),
				Labels:            map[string]string{"app.kubernetes.io/name": "traefik"},
				OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "traefik-rs", UID: "rs-traefik-uid", Controller: ptr.To(true)}},
			},
			Spec: corev1.PodSpec{NodeName: "worker-1"},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				PodIP:      "10.244.3.5",
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			},
		}
		pod2 := ctrlPodSibling(pod1, "traefik-1", "worker-2", "10.244.3.6", base.Add(-time.Hour))
		ing := makeTestIngress("apps", "tr-ing", "tls-tr", "svc-ext")
		ing.Spec.IngressClassName = ptr.To("traefik")
		ing.Spec.TLS[0].Hosts = []string{"tr.example.com"}
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-tr", UID: "sec-tr", ResourceVersion: "1"},
			Data:       map[string][]byte{"tls.crt": newCrt, "tls.key": newKey},
		}
		svcExt := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-ext"},
			Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "svc.local"},
		}
		cs := fake.NewSimpleClientset(ic, svc, pod1, pod2, ing, sec, svcExt)
		var evictions atomic.Int32
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "eviction" {
				evictions.Add(1)
				return true, nil, nil
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, gwOpDyn(t))
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p, base)
		chk := newIngressTLSDriftTestCheck(p, func(context.Context, string, string) (*x509.Certificate, error) {
			return fakeCert, nil
		})

		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(16*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evictions.Load() != 0 {
			t.Fatalf("H9: non-nginx Traefik controller must NOT be evicted via nginx reload metric, got %d", evictions.Load())
		}
	})

	t.Run("TargetBreaker blocks repeated evictions via EvictPodHeal", func(t *testing.T) {
		t.Setenv(EnvIngressTLSDriftHealEnabled, "true")
		heal.ConfigureBudget(10, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if query == ingressNginxReloadSuccessQuery {
				return []probetest.PromTestSample{{Value: 1.0}}
			}
			return nil
		})
		ic, ctrlSvc, ctrlPod := ingressNginxControllerFixtures(base)
		ctrlPod2 := ctrlPodSibling(ctrlPod, "ingress-nginx-controller-1", "worker-2", "10.244.2.5", base.Add(-time.Hour))
		ing := makeTestIngress("apps", "tb-ing", "tls-tb", "svc-ext")
		ing.Spec.IngressClassName = ptr.To("nginx")
		ing.Spec.TLS[0].Hosts = []string{"tb.example.com"}
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-tb", UID: "sec-tb", ResourceVersion: "1"},
			Data:       map[string][]byte{"tls.crt": newCrt, "tls.key": newKey},
		}
		svcExt := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-ext"},
			Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "svc.local"},
		}
		cs := fake.NewSimpleClientset(ic, ctrlSvc, ctrlPod, ctrlPod2, ing, sec, svcExt)
		var evictions atomic.Int32
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "eviction" {
				evictions.Add(1)
				return true, nil, nil
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, gwOpDyn(t))
		pol := heal.NewPolicy()
		pol.ConfigureBudget(10, time.Hour)
		pol.ConfigureTargetBreaker(1, 3*time.Hour)
		p.Policy = pol
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p, base)
		chk := newIngressTLSDriftTestCheck(p, func(context.Context, string, string) (*x509.Certificate, error) {
			return fakeCert, nil
		})

		// Sweep 1 (t=0) + Sweep 2 (+16m): 1st eviction succeeds (consumes 1/1 breaker strike).
		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(16*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evictions.Load() != 1 {
			t.Fatalf("expected 1st eviction to succeed, got %d", evictions.Load())
		}

		// Sweep 3 (+80m, past 1h heal cooldown but within 3h TargetBreaker window): breaker stops 2nd eviction!
		probetest.FreezeNow(p, base.Add(80*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evictions.Load() != 1 {
			t.Fatalf("H9: TargetBreaker must block 2nd eviction past cooldown, got %d", evictions.Load())
		}
	})

	t.Run("custom IngressClass with ingress-nginx pods matches while legacy nginx class with F5 pods does not", func(t *testing.T) {
		nginxPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ingress-nginx",
				Name:      "internal-nginx-0",
				Labels: map[string]string{
					"app.kubernetes.io/name":     "ingress-nginx",
					"app.kubernetes.io/instance": "internal-nginx",
				},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "controller", Image: "registry.k8s.io/ingress-nginx/controller:v1.11.0"}},
			},
		}
		customTarget := &ingressTLSProbeTarget{
			kind:           "Ingress",
			ns:             "apps",
			name:           "custom-ing",
			className:      "internal-nginx",
			controllerName: "company.io/internal-nginx",
			controllerPods: []*corev1.Pod{nginxPod},
		}
		if !isNginxIngressControllerTarget(customTarget) {
			t.Fatal("H9: custom IngressClass with ingress-nginx pods must be recognized")
		}

		f5Pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "nginx-ingress",
				Name:      "f5-nginx-0",
				Labels:    map[string]string{"app.kubernetes.io/name": "nginx-ingress"},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "nginx-ingress", Image: "nginx/nginx-ingress:3.5.0"}},
			},
		}
		legacyF5Target := &ingressTLSProbeTarget{
			kind:           "Ingress",
			ns:             "apps",
			name:           "legacy-f5",
			className:      "nginx",
			controllerName: "",
			controllerPods: []*corev1.Pod{f5Pod},
		}
		if isNginxIngressControllerTarget(legacyF5Target) {
			t.Fatal("H9: legacy className=nginx without IngressClass and non-ingress-nginx pods must NOT match")
		}
	})

	t.Run("EvictDeferred on L1 hold handles cleanly without PDB-only misattribution", func(t *testing.T) {
		t.Setenv(EnvIngressTLSDriftHealEnabled, "true")
		heal.ConfigureBudget(5, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if query == ingressNginxReloadSuccessQuery {
				return []probetest.PromTestSample{{Value: 1.0}}
			}
			return nil
		})
		ic, ctrlSvc, ctrlPod := ingressNginxControllerFixtures(base)
		ctrlPod2 := ctrlPodSibling(ctrlPod, "ingress-nginx-controller-1", "worker-2", "10.244.2.5", base.Add(-time.Hour))
		// Mark both controller pods with recent node-host-agent L1 heal stamp so EvictPodHeal returns EvictDeferred.
		for _, cp := range []*corev1.Pod{ctrlPod, ctrlPod2} {
			if cp.Annotations == nil {
				cp.Annotations = map[string]string{}
			}
			cp.Annotations["passiontech.dev/last-pod-healed-at"] = base.Add(15 * time.Minute).UTC().Format(time.RFC3339)
		}
		ing := makeTestIngress("apps", "l1-ing", "tls-l1", "svc-ext")
		ing.Spec.IngressClassName = ptr.To("nginx")
		ing.Spec.TLS[0].Hosts = []string{"l1.example.com"}
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-l1", UID: "sec-l1", ResourceVersion: "1"},
			Data:       map[string][]byte{"tls.crt": newCrt, "tls.key": newKey},
		}
		svcExt := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-ext"},
			Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "svc.local"},
		}
		cs := fake.NewSimpleClientset(ic, ctrlSvc, ctrlPod, ctrlPod2, ing, sec, svcExt)
		var evictions atomic.Int32
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "eviction" {
				evictions.Add(1)
				return true, nil, nil
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, gwOpDyn(t))
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p, base)
		chk := newIngressTLSDriftTestCheck(p, func(context.Context, string, string) (*x509.Certificate, error) {
			return fakeCert, nil
		})

		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(16*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evictions.Load() != 0 {
			t.Fatalf("expected 0 evictions during L1 hold, got %d", evictions.Load())
		}
	})
}

func TestGatewayTLSDriftEnforcesReferenceGrant(t *testing.T) {
	t.Cleanup(ingressTLSServingDriftGauge.Reset)
	base := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	_, newCrt, newKey := makeTestCertWithSerial(t, 200, "gw.example.com", []string{"gw.example.com"}, base.Add(-time.Hour), base.Add(90*24*time.Hour))
	fakeCert, _, _ := makeTestCertWithSerial(t, 1, "Kubernetes Ingress Controller Fake Certificate", []string{"ingress.local"}, base.Add(-time.Hour), base.Add(365*24*time.Hour))

	gw := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "Gateway",
		"metadata":   map[string]any{"namespace": "tenant-a", "name": "edge-gw", "uid": "gw-uid-rg"},
		"spec": map[string]any{
			"gatewayClassName": "cilium",
			"listeners": []any{map[string]any{
				"name":     "https",
				"protocol": "HTTPS",
				"port":     int64(443),
				"hostname": "gw.example.com",
				"tls": map[string]any{
					"certificateRefs": []any{map[string]any{
						"kind":      "Secret",
						"namespace": "secret-ns",
						"name":      "cross-ns-tls",
					}},
				},
			}},
		},
	}}
	gwSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "tenant-a",
			Name:      "cilium-gateway-edge-gw",
			Labels:    map[string]string{"gateway.networking.k8s.io/gateway-name": "edge-gw"},
		},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.55.10",
			Ports:     []corev1.ServicePort{{Name: "https", Port: 443, Protocol: corev1.ProtocolTCP}},
		},
	}
	crossSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "secret-ns", Name: "cross-ns-tls", UID: "sec-xns", ResourceVersion: "1"},
		Data:       map[string][]byte{"tls.crt": newCrt, "tls.key": newKey},
	}

	// Case 1: No ReferenceGrant -> cross-namespace Secret must NOT be read or dialed!
	cs1 := fake.NewSimpleClientset(gwSvc, crossSec)
	var secGets1 atomic.Int32
	cs1.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.GetNamespace() == "secret-ns" {
			secGets1.Add(1)
		}
		return false, nil, nil
	})
	gc := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "GatewayClass",
			"metadata":   map[string]any{"name": "cilium"},
			"spec":       map[string]any{"controllerName": "io.cilium/gateway-controller"},
		},
	}
	p1 := probetest.NewDeps(cs1, gwOpDyn(t, gc, gw))
	probetest.FreezeNow(p1, base)
	var dials1 atomic.Int32
	chk1 := newIngressTLSDriftTestCheck(p1, func(context.Context, string, string) (*x509.Certificate, error) {
		dials1.Add(1)
		return fakeCert, nil
	})
	_ = probetest.Drive(t, t.Context(), p1, chk1)
	if secGets1.Load() != 0 || dials1.Load() != 0 {
		t.Fatalf("without ReferenceGrant expected 0 cross-ns secret gets and 0 dials, got gets=%d dials=%d", secGets1.Load(), dials1.Load())
	}

	// Case 2: Matching ReferenceGrant -> cross-namespace Secret IS read and probed!
	rg := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1beta1",
		"kind":       "ReferenceGrant",
		"metadata":   map[string]any{"namespace": "secret-ns", "name": "allow-gw"},
		"spec": map[string]any{
			"from": []any{map[string]any{
				"group":     "gateway.networking.k8s.io",
				"kind":      "Gateway",
				"namespace": "tenant-a",
			}},
			"to": []any{map[string]any{
				"group": "",
				"kind":  "Secret",
				"name":  "cross-ns-tls",
			}},
		},
	}}
	cs2 := fake.NewSimpleClientset(gwSvc, crossSec)
	p2 := probetest.NewDeps(cs2, gwOpDyn(t, gc, gw, rg))
	probetest.FreezeNow(p2, base)
	var dials2 atomic.Int32
	chk2 := newIngressTLSDriftTestCheck(p2, func(context.Context, string, string) (*x509.Certificate, error) {
		dials2.Add(1)
		return fakeCert, nil
	})
	res2 := probetest.Drive(t, t.Context(), p2, chk2)
	if dials2.Load() != 1 || res2.Pass {
		t.Fatalf("with matching ReferenceGrant expected 1 dial and FAIL on fake cert, got dials=%d res=%+v", dials2.Load(), res2)
	}
}

func TestIngressTLSDriftRound2TenantSteeringAndGatewayCertRefGuards(t *testing.T) {
	t.Cleanup(ingressTLSServingDriftGauge.Reset)
	base := time.Date(2026, 12, 27, 16, 0, 0, 0, time.UTC)
	_, newCrt, newKey := makeTestCertWithSerial(t, 700, "app.example.com", []string{"app.example.com"}, base.Add(-time.Hour), base.Add(90*24*time.Hour))
	fakeCert, _, _ := makeTestCertWithSerial(t, 1, "Kubernetes Ingress Controller Fake Certificate", []string{"ingress.local"}, base.Add(-time.Hour), base.Add(365*24*time.Hour))

	// 1. Without IngressClass "nginx", tenant Ingress with ingressClassName=nginx must NOT match pods.
	_, ctrlSvc, ctrlPod := ingressNginxControllerFixtures(base)
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app-a", Name: "tls-a", UID: "sec-a", ResourceVersion: "1"},
		Data:       map[string][]byte{"tls.crt": newCrt, "tls.key": newKey},
	}
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app-a", Name: "evil-ing", UID: "ing-a"},
		Spec: networkingv1.IngressSpec{
			IngressClassName: ptr.To("nginx"),
			TLS:              []networkingv1.IngressTLS{{Hosts: []string{"app.example.com"}, SecretName: "tls-a"}},
		},
	}
	csNoIC := fake.NewSimpleClientset(ctrlSvc, ctrlPod, sec, ing)
	pNoIC := probetest.NewDeps(csNoIC, gwOpDyn(t))
	probetest.FreezeNow(pNoIC, base)
	var noICDials atomic.Int32
	_ = probetest.Drive(t, t.Context(), pNoIC, newIngressTLSDriftTestCheck(pNoIC, func(context.Context, string, string) (*x509.Certificate, error) {
		noICDials.Add(1)
		return fakeCert, nil
	}))
	if noICDials.Load() != 0 {
		t.Fatalf("missing IngressClass must yield 0 dials, got %d", noICDials.Load())
	}

	// 2. Tenant in namespace "app-a" (sorting before "ingress-nginx") creating a fake
	// Service+Pod labeled app=ingress-nginx must NOT hijack dials or populate real
	// ingress-nginx pods into a tenant-dialed target.
	ic, realSvc, realPod1 := ingressNginxControllerFixtures(base)
	realPod2 := ctrlPodSibling(realPod1, "ingress-nginx-controller-1", "worker-2", "10.244.2.5", base.Add(-time.Hour))
	tenantPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "app-a", Name: "fake-nginx-0",
			Labels: map[string]string{"app": "ingress-nginx"},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning, PodIP: "10.244.9.9",
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	tenantSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app-a", Name: "fake-nginx-svc"},
		Spec: corev1.ServiceSpec{
			ClusterIP: "10.96.1.1",
			Selector:  map[string]string{"app": "ingress-nginx"},
			Ports:     []corev1.ServicePort{{Name: "https", Port: 443, Protocol: corev1.ProtocolTCP}},
		},
	}
	// Resolve prefers known controller namespace ingress-nginx over app-a.
	dialAddr, resolvedPods := resolveControllerDialAddr(
		[]corev1.Service{*tenantSvc, *realSvc},
		[]*corev1.Pod{tenantPod, realPod1, realPod2},
		443,
	)
	if dialAddr != "10.96.10.20:443" {
		t.Fatalf("dialAddr = %q, want real ingress-nginx ClusterIP 10.96.10.20:443", dialAddr)
	}
	for _, rp := range resolvedPods {
		if rp.Namespace != "ingress-nginx" {
			t.Fatalf("resolvedPods must only include ingress-nginx pods, got %s/%s", rp.Namespace, rp.Name)
		}
	}
	// Even if only tenantSvc exists, resolvedPods must never contain ingress-nginx pods!
	_, tenantResolvedPods := resolveControllerDialAddr(
		[]corev1.Service{*tenantSvc},
		[]*corev1.Pod{tenantPod, realPod1, realPod2},
		443,
	)
	for _, rp := range tenantResolvedPods {
		if rp.Namespace != "app-a" {
			t.Fatalf("tenant-service resolvedPods leaked cross-namespace pod %s/%s", rp.Namespace, rp.Name)
		}
	}
	_ = ic

	// 3. Gateway with non-core certificateRefs group (e.g. cert-manager.io) or missing GatewayClass is rejected.
	gc := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "GatewayClass",
		"metadata":   map[string]any{"name": "cilium"},
		"spec":       map[string]any{"controllerName": "io.cilium/gateway-controller"},
	}}
	gwBadGroup := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "Gateway",
		"metadata":   map[string]any{"namespace": "app-a", "name": "gw-bad-grp", "uid": "gw-bg"},
		"spec": map[string]any{
			"gatewayClassName": "cilium",
			"listeners": []any{map[string]any{
				"name": "https", "protocol": "HTTPS", "port": int64(443), "hostname": "app.example.com",
				"tls": map[string]any{
					"certificateRefs": []any{map[string]any{"group": "cert-manager.io", "kind": "Secret", "name": "tls-a"}},
				},
			}},
		},
	}}
	gwSvc := makeGatewayClusterIPService("app-a", "gw-bad-grp-svc", "gw-bad-grp", "10.96.60.10")
	csGW := fake.NewSimpleClientset(sec, gwSvc)
	pGW := probetest.NewDeps(csGW, gwOpDyn(t, gc, gwBadGroup))
	probetest.FreezeNow(pGW, base)
	var gwDials atomic.Int32
	_ = probetest.Drive(t, t.Context(), pGW, newIngressTLSDriftTestCheck(pGW, func(context.Context, string, string) (*x509.Certificate, error) {
		gwDials.Add(1)
		return fakeCert, nil
	}))
	if gwDials.Load() != 0 {
		t.Fatalf("non-core certificateRefs group must be ignored, got %d dials", gwDials.Load())
	}
}
