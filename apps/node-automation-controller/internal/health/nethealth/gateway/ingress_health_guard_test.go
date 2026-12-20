// ingress_health_guard_test.go — unit tests for P1-5 ingress-health-guard:
// presence-gating, TLS secret validation (missing, empty, bad PEM, expired,
// <14d expiring, UID+RV memoization), backend Ready endpoints with downscaler
// exemptions, and optional PromQL nginx_ingress_controller_config_last_reload_successful.
package gateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeTestCertPEM(t *testing.T, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return crtPEM, keyPEM
}

func makeTestIngress(ns, name, tlsSecret, svcName string) *networkingv1.Ingress {
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID("ing-" + name)},
		Spec: networkingv1.IngressSpec{
			Rules: []networkingv1.IngressRule{{
				Host: name + ".example.com",
				IngressRuleValue: networkingv1.IngressRuleValue{
					HTTP: &networkingv1.HTTPIngressRuleValue{
						Paths: []networkingv1.HTTPIngressPath{{
							Path: "/",
							Backend: networkingv1.IngressBackend{
								Service: &networkingv1.IngressServiceBackend{
									Name: svcName,
									Port: networkingv1.ServiceBackendPort{Number: 80},
								},
							},
						}},
					},
				},
			}},
		},
	}
	if tlsSecret != "" {
		ing.Spec.TLS = []networkingv1.IngressTLS{{
			Hosts:      []string{name + ".example.com"},
			SecretName: tlsSecret,
		}}
	}
	return ing
}

func TestIngressHealthGuardPresenceGatedNoOp(t *testing.T) {
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewIngressHealthGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass with 0 Ingresses, got %+v", res)
	}
	for _, act := range cs.Actions() {
		if act.GetResource().Resource != "ingresses" {
			t.Fatalf("presence-gated check made unexpected call to %s when 0 Ingresses exist", act.GetResource().Resource)
		}
	}
}

func TestIngressHealthGuardTLSBackendsDownscalerAndMemo(t *testing.T) {
	base := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	validCrt, validKey := makeTestCertPEM(t, base.Add(-24*time.Hour), base.Add(60*24*time.Hour))
	expiringCrt, expiringKey := makeTestCertPEM(t, base.Add(-83*24*time.Hour), base.Add(7*24*time.Hour))

	// 1. Healthy Ingress: valid TLS (>14d), healthy Service + Ready EndpointSlice.
	ingOK := makeTestIngress("apps", "ok", "tls-ok", "svc-ok")
	secOK := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-ok", UID: "sec-ok", ResourceVersion: "10"},
		Data:       map[string][]byte{"tls.crt": validCrt, "tls.key": validKey},
	}
	svcOK := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-ok"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "ok"}},
	}
	esOK := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-ok-es", Labels: map[string]string{discoveryv1.LabelServiceName: "svc-ok"}},
		Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}}},
	}

	// 2. Expiring TLS (<14d) + zero-endpoint non-downscaled backend.
	ingBad := makeTestIngress("apps", "bad", "tls-expiring", "svc-zero")
	secExpiring := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-expiring", UID: "sec-exp", ResourceVersion: "11"},
		Data:       map[string][]byte{"tls.crt": expiringCrt, "tls.key": expiringKey},
	}
	svcZero := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-zero"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "zero"}},
	}
	depZero := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "zero"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(2)),
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "zero"}}},
		},
	}

	// 3. Intentionally downscaled backend (downscaler/uptime + replicas:0) + missing TLS key.
	ingSleep := makeTestIngress("apps", "sleep", "tls-nokey", "svc-sleep")
	secNoKey := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-nokey", UID: "sec-nk", ResourceVersion: "12"},
		Data:       map[string][]byte{"tls.crt": validCrt},
	}
	svcSleep := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-sleep"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "sleep"}},
	}
	depSleep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "apps",
			Name:        "sleep",
			Annotations: map[string]string{"downscaler/uptime": "Mon-Fri 08:00-18:00 UTC"},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(0)),
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "sleep"}}},
		},
	}

	// 4. Missing TLS secret + missing backend Service.
	ingMissing := makeTestIngress("apps", "missing", "tls-missing", "svc-missing")

	cs := fake.NewSimpleClientset(
		ingOK, secOK, svcOK, esOK,
		ingBad, secExpiring, svcZero, depZero,
		ingSleep, secNoKey, svcSleep, depSleep,
		ingMissing,
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	st := &ingressHealthGuardCheck{
		Deps:                p,
		tlsDriftHealEnabled: loadIngressTLSDriftHealEnabled(),
		tlsDriftCadence: probefw.HeavyCadence{
			Interval:   ingressTLSDriftInterval,
			StaggerKey: CheckNameIngressHealthGuard + "-tls-drift",
		},
	}
	chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
		Name:      CheckNameIngressHealthGuard,
		Gauge:     ingressUnhealthyGauge,
		WhyPrefix: "ingress unhealthy: ",
		Run:       st.run,
	})

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on unhealthy ingresses, got %+v", res)
	}
	if strings.Contains(res.Why, "apps/ok") {
		t.Fatalf("healthy ingress ok should not be in Why: %s", res.Why)
	}

	for _, want := range []struct{ ns, ing, reason string }{
		{"apps", "bad", ingressReasonTLSInvalid},
		{"apps", "bad", ingressReasonBackendUnhealthy},
		{"apps", "sleep", ingressReasonTLSInvalid},
		{"apps", "missing", ingressReasonTLSInvalid},
		{"apps", "missing", ingressReasonBackendUnhealthy},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_unhealthy", map[string]string{
			"namespace": want.ns, "ingress": want.ing, "reason": want.reason,
		}); !ok || v != 1 {
			t.Fatalf("expected gauge=1 for %+v, got (%v, %v)", want, v, ok)
		}
	}

	// Downscaled sleep backend must NOT be flagged as backend_unhealthy.
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_unhealthy", map[string]string{
		"namespace": "apps", "ingress": "sleep", "reason": ingressReasonBackendUnhealthy,
	}); ok {
		t.Fatal("downscaled backend svc-sleep must be exempt from backend_unhealthy")
	}

	// Verify Secret UID+RV memoization populated x509Cache and survives corrupting data in place when UID+RV match.
	cached := st.x509Cache.GetOrParse("apps/tls-ok", secOK, []byte("corrupted-pem"))
	if !cached.HasCert || cached.Leaf == nil {
		t.Fatalf("expected valid cached X509 entry for tls-ok, got %+v", cached)
	}

	// Verify Events created.
	evs, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	eventReasons := map[string]int{}
	for _, ev := range evs.Items {
		eventReasons[ev.Reason]++
	}
	if eventReasons[ingressEventTLSInvalid] == 0 || eventReasons[ingressEventBackendUnhealthy] == 0 {
		t.Fatalf("expected IngressTLSInvalid and IngressBackendUnhealthy events, got %+v", eventReasons)
	}

	// Zero mutations check.
	for _, act := range cs.Actions() {
		if act.GetVerb() != "list" && act.GetVerb() != "get" && !(act.GetVerb() == "create" && act.GetResource().Resource == "events") {
			t.Fatalf("unexpected mutating action %s on %s", act.GetVerb(), act.GetResource().Resource)
		}
	}
}

func TestIngressHealthGuardOptionalNginxConfigReloadSustained(t *testing.T) {
	base := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	validCrt, validKey := makeTestCertPEM(t, base.Add(-24*time.Hour), base.Add(60*24*time.Hour))

	ingOK := makeTestIngress("apps", "ok", "tls-ok", "svc-ok")
	secOK := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-ok", UID: "sec-ok", ResourceVersion: "10"},
		Data:       map[string][]byte{"tls.crt": validCrt, "tls.key": validKey},
	}
	svcOK := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-ok"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "ok"}},
	}
	esOK := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-ok-es", Labels: map[string]string{discoveryv1.LabelServiceName: "svc-ok"}},
		Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}}},
	}

	reloadFailed := true
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "nginx_ingress_controller_config_last_reload_successful") && reloadFailed {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "ingress-nginx", "pod": "ingress-nginx-controller-abc"},
				Value:  1,
			}}
		}
		return nil
	})

	cs := fake.NewSimpleClientset(ingOK, secOK, svcOK, esOK)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, base)
	chk := NewIngressHealthGuardCheck(p)

	// t=0: first observation -> PASS (<5m).
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("t=0 expected PASS (<5m window), got %+v", res)
	}
	// t=6m: sustained >=5m -> FAIL + gauge + IngressConfigReloadFailed event.
	probetest.FreezeNow(p, base.Add(6*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected FAIL after 6m sustained config reload failure")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_unhealthy", map[string]string{
		"namespace": "ingress-nginx", "ingress": "ingress-nginx-controller-abc", "reason": ingressReasonConfigReloadFailed,
	}); !ok || v != 1 {
		t.Fatalf("expected config_reload_failed gauge=1, got (%v, %v)", v, ok)
	}
	evs, _ := cs.EventsV1().Events("ingress-nginx").List(t.Context(), metav1.ListOptions{})
	if len(evs.Items) != 1 || evs.Items[0].Reason != ingressEventConfigReloadFailed {
		t.Fatalf("expected 1 IngressConfigReloadFailed event, got %+v", evs.Items)
	}

	// Recover -> PASS and gauge deleted.
	reloadFailed = false
	probetest.FreezeNow(p, base.Add(7*time.Minute))
	resRecover := probetest.Drive(t, t.Context(), p, chk)
	if !resRecover.Pass {
		t.Fatalf("expected PASS after reload recovered, got %+v", resRecover)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_unhealthy", map[string]string{
		"namespace": "ingress-nginx", "ingress": "ingress-nginx-controller-abc", "reason": ingressReasonConfigReloadFailed,
	}); ok {
		t.Fatal("expected config_reload_failed gauge deleted after recovery")
	}

	// 403 Forbidden on Ingress list -> clean skip.
	cs403 := fake.NewSimpleClientset()
	cs403.PrependReactor("list", "ingresses", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "networking.k8s.io", Resource: "ingresses"}, "", errors.New("forbidden"))
	})
	p403 := probetest.NewDeps(cs403, probetest.OpDyn())
	chk403 := NewIngressHealthGuardCheck(p403)
	if res403 := probetest.Drive(t, t.Context(), p403, chk403); !res403.Pass || res403.Infra != nil {
		t.Fatalf("expected clean Pass on 403 Ingress list, got %+v", res403)
	}
}

func TestIngressHealthGuardRolloutListOptionalCRD(t *testing.T) {
	base := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	validCrt, validKey := makeTestCertPEM(t, base.Add(-24*time.Hour), base.Add(60*24*time.Hour))

	ing := makeTestIngress("apps", "web-ro", "tls-ok", "svc-ro")
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-ok", UID: "sec-ok", ResourceVersion: "1"},
		Data:       map[string][]byte{"tls.crt": validCrt, "tls.key": validKey},
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-ro"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "ro"}},
	}

	t.Run("downscaled Argo Rollout exempts 0-endpoint backend", func(t *testing.T) {
		ro := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1",
			"kind":       "Rollout",
			"metadata": map[string]any{
				"namespace": "apps",
				"name":      "web-ro",
			},
			"spec": map[string]any{
				"replicas": int64(0),
				"template": map[string]any{
					"metadata": map[string]any{
						"labels": map[string]any{"app": "ro"},
					},
				},
			},
		}}
		scheme := runtime.NewScheme()
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
			k8smeta.GVRArgoRollout: "RolloutList",
		}, ro)
		cs := fake.NewSimpleClientset(ing, sec, svc)
		p := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(p, base)
		res := probetest.Drive(t, t.Context(), p, NewIngressHealthGuardCheck(p))
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected downscaled Rollout to exempt 0-endpoint backend, got %+v", res)
		}
	})

	t.Run("unregistered Rollout CRD does not panic and transient Rollout error surfaces Infra", func(t *testing.T) {
		// Fake dynamic client without Rollout registered panics without ListOptionalCRD.
		unregDyn := dynfake.NewSimpleDynamicClient(runtime.NewScheme())
		cs := fake.NewSimpleClientset(ing, sec, svc)
		p := probetest.NewDeps(cs, unregDyn)
		probetest.FreezeNow(p, base)
		res := probetest.Drive(t, t.Context(), p, NewIngressHealthGuardCheck(p))
		if res.Infra != nil {
			t.Fatalf("expected absent Rollout CRD handled cleanly without Infra error, got %+v", res)
		}

		// Transient error listing Rollouts must propagate to Infra via ListOptionalCRD.
		scheme := runtime.NewScheme()
		errDyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
			k8smeta.GVRArgoRollout: "RolloutList",
		})
		errDyn.PrependReactor("list", "rollouts", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("rollout apiserver timeout")
		})
		pErr := probetest.NewDeps(cs, errDyn)
		probetest.FreezeNow(pErr, base)
		resErr := probetest.Drive(t, t.Context(), pErr, NewIngressHealthGuardCheck(pErr))
		if resErr.Infra == nil {
			t.Fatalf("expected transient Rollout list error to surface Infra, got %+v", resErr)
		}
	})
}

func TestIngressHealthGuard403TLSSecretAndSkippedPromCarryActiveGauges(t *testing.T) {
	ingressUnhealthyGauge.Reset()
	t.Cleanup(ingressUnhealthyGauge.Reset)

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "ing-403", UID: "ing-1"},
		Spec: networkingv1.IngressSpec{
			TLS: []networkingv1.IngressTLS{{Hosts: []string{"app.example.com"}, SecretName: "missing-sec"}},
		},
	}
	var denySec atomic.Bool
	cs := fake.NewSimpleClientset(ing)
	cs.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		if denySec.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "missing-sec", errors.New("forbidden"))
		}
		return false, nil, nil
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"ingress-nginx","pod":"nginx-0"},"value":[1700000000,"1"]}]}}`))
	}))
	t.Cleanup(srv.Close)

	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewIngressHealthGuardCheck(p)

	// Sweep 1 + 2 (+11m) trigger tls_invalid and sustained config_reload_failed (>=10m).
	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("sweep 2 expected tls_invalid + config_reload_failed failure")
	}

	// Sweep 3: Secrets GET returns 403 and Prometheus endpoint becomes unconfigured (sw.Skipped()).
	denySec.Store(true)
	p.Cfg.HTTPContent.URL = ""
	probetest.FreezeNow(p, base.Add(12*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Pass || res3.Infra != nil {
		t.Fatalf("sweep 3 expected carried failure without Infra error, got %+v", res3)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_unhealthy", map[string]string{
		"namespace": "apps", "ingress": "ing-403", "reason": ingressReasonTLSInvalid,
	}); !ok || v != 1 {
		t.Fatalf("403 secret get must carry tls_invalid gauge=1, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_unhealthy", map[string]string{
		"namespace": "ingress-nginx", "ingress": "nginx-0", "reason": ingressReasonConfigReloadFailed,
	}); !ok || v != 1 {
		t.Fatalf("PromSweep skipped must carry config_reload_failed gauge=1, got (%v, %v)", v, ok)
	}
}
