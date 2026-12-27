// ocsp_shortlived_test.go — unit tests for Wave 19 #5 Let's Encrypt 2025
// OCSP / must-staple shutdown posture risks and lifetime-proportional
// short-lived certificate expiry / overdue renewal detection.
package certdriftauditor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeOCSPTestCertPEM(t *testing.T, notBefore, notAfter time.Time, mustStaple bool, issuerOrg string) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "app.example.com"},
		Issuer:       pkix.Name{CommonName: issuerOrg, Organization: []string{issuerOrg}},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	if mustStaple {
		val, err := asn1.Marshal([]int{tlsFeatureStatusRequest})
		if err != nil {
			t.Fatalf("marshal tlsfeature: %v", err)
		}
		tmpl.ExtraExtensions = []pkix.Extension{{
			Id:    oidTLSFeature,
			Value: val,
		}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCertLifetimeWarnThresholdFormula(t *testing.T) {
	base := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	// 6-day short-lived cert -> 0.30 * 144h = 43h12m.
	got6d := certLifetimeWarnThreshold(base, base.Add(6*24*time.Hour))
	want6d := time.Duration(float64(6*24*time.Hour) * 0.30)
	if got6d != want6d {
		t.Fatalf("6d cert threshold = %s, want %s", got6d, want6d)
	}

	// 47-day cert -> 0.30 * 47d = 14.1d -> capped at 14d.
	if got47d := certLifetimeWarnThreshold(base, base.Add(47*24*time.Hour)); got47d != 14*24*time.Hour {
		t.Fatalf("47d cert threshold = %s, want 14d", got47d)
	}

	// 24h cert -> 0.30 * 24h = 7h12m (does NOT false-alarm from second 0!).
	if got24h := certLifetimeWarnThreshold(base, base.Add(24*time.Hour)); got24h != time.Duration(float64(24*time.Hour)*0.30) {
		t.Fatalf("24h cert threshold = %s, want %s", got24h, time.Duration(float64(24*time.Hour)*0.30))
	}

	// 48h cert -> 0.30 * 48h = 14h24m (< 16h default renewBefore).
	if got48h := certLifetimeWarnThreshold(base, base.Add(48*time.Hour)); got48h != time.Duration(float64(48*time.Hour)*0.30) {
		t.Fatalf("48h cert threshold = %s, want %s", got48h, time.Duration(float64(48*time.Hour)*0.30))
	}

	// Ultra-short 2h cert -> floored at 1h.
	if got2h := certLifetimeWarnThreshold(base, base.Add(2*time.Hour)); got2h != time.Hour {
		t.Fatalf("2h cert threshold = %s, want 1h", got2h)
	}
}

func TestCertSpecOCSPSigningEKUNotFalseFlagged(t *testing.T) {
	ocspResponderCert := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cert-manager.io/v1",
		"kind":       "Certificate",
		"metadata":   map[string]any{"namespace": "pki", "name": "ocsp-responder"},
		"spec": map[string]any{
			"usages": []any{"digital signature", "ocsp signing"},
		},
	}}
	if certSpecHasMustStapleOrOCSP(ocspResponderCert) {
		t.Fatal(`standard "ocsp signing" EKU must NOT be false-flagged as OCSP must-staple`)
	}
}

func TestCertDriftAuditorOCSPMustStapleAndShortLivedExpiry(t *testing.T) {
	certOCSPPostureRiskGauge.Reset()
	certExpiryWarningGauge.Reset()
	t.Cleanup(func() {
		certOCSPPostureRiskGauge.Reset()
		certExpiryWarningGauge.Reset()
	})

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// 1. 6-day short-lived cert with 4 days left -> NO expiry warning (no false paging!).
	shortOK := makeOCSPTestCertPEM(t, now.Add(-2*24*time.Hour), now.Add(4*24*time.Hour), false, "Let's Encrypt")
	// 2. 6-day short-lived cert with 36h left (<43.2h) -> lifetime_threshold_breached.
	shortWarn := makeOCSPTestCertPEM(t, now.Add(-108*time.Hour), now.Add(36*time.Hour), false, "Let's Encrypt")
	// 3. Cert with X.509 must-staple extension -> x509_must_staple.
	mustStapleCert := makeOCSPTestCertPEM(t, now.Add(-10*24*time.Hour), now.Add(80*24*time.Hour), true, "Let's Encrypt")

	secShortOK := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-short-ok", UID: "u1", ResourceVersion: "1"},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{"tls.crt": shortOK},
	}
	secShortWarn := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-short-warn", UID: "u2", ResourceVersion: "1"},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{"tls.crt": shortWarn},
	}
	secMustStaple := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "tls-must-staple", UID: "u3", ResourceVersion: "1"},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{"tls.crt": mustStapleCert},
	}

	// Ingress enabling ssl-stapling against letsencrypt-prod issuer.
	ingOCSP := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "web-staple",
			UID:       "ing-1",
			Annotations: map[string]string{
				"cert-manager.io/cluster-issuer":           "letsencrypt-prod",
				"nginx.ingress.kubernetes.io/ssl-stapling": "true",
			},
		},
		Spec: networkingv1.IngressSpec{
			TLS: []networkingv1.IngressTLS{{SecretName: "tls-short-ok"}},
		},
	}

	// cert-manager Certificate: renewal overdue >24h & mustStaple=true.
	certOverdue := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cert-manager.io/v1",
		"kind":       "Certificate",
		"metadata":   map[string]any{"namespace": "apps", "name": "api-cert", "uid": "cert-1"},
		"spec": map[string]any{
			"secretName": "tls-short-warn",
			"mustStaple": true,
			"issuerRef":  map[string]any{"name": "letsencrypt-prod"},
		},
		"status": map[string]any{
			"renewalTime": now.Add(-30 * time.Hour).Format(time.RFC3339),
			"notBefore":   now.Add(-108 * time.Hour).Format(time.RFC3339),
			"conditions": []any{
				map[string]any{"type": "Ready", "status": "False", "reason": "Failed"},
			},
		},
	}}

	scheme := runtime.NewScheme()
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		certificateGVR: "CertificateList",
	}, certOverdue)
	cs := fake.NewSimpleClientset(secShortOK, secShortWarn, secMustStaple, ingOCSP)

	a := &certDriftAuditor{
		cs:    cs,
		dyn:   dyn,
		queue: "cert-drift-auditor",
		now:   shared.NewClock(func() time.Time { return now }),
	}
	if err := a.auditTLSSecrets(t.Context()); err != nil {
		t.Fatalf("auditTLSSecrets err = %v", err)
	}
	if err := a.auditOCSPAndShortLivedCerts(t.Context()); err != nil {
		t.Fatalf("auditOCSPAndShortLivedCerts err = %v", err)
	}

	// 6d short-lived cert with 4d left must NOT trigger lifetime_threshold_breached,
	// while Ops Contract node_automation_tls_secret_expiry_days MUST still be emitted!
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_cert_expiry_warning", map[string]string{
		"namespace": "apps", "name": "tls-short-ok", "reason": certReasonLifetimeThreshold,
	}); ok {
		t.Fatal("6d short-lived cert with 4d left must not false-page")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_tls_secret_days_to_expiry", map[string]string{
		"namespace": "apps", "secret": "tls-short-ok",
	}); !ok || v < 3.9 || v > 4.1 {
		t.Fatalf("Ops Contract node_automation_tls_secret_days_to_expiry must stay intact, got (%v, %v)", v, ok)
	}

	// 6d short-lived cert with 36h left MUST trigger lifetime_threshold_breached.
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cert_expiry_warning", map[string]string{
		"namespace": "apps", "name": "tls-short-warn", "reason": certReasonLifetimeThreshold,
	}); !ok || v != 1 {
		t.Fatalf("expected lifetime_threshold_breached=1 for tls-short-warn, got (%v, %v)", v, ok)
	}

	// Certificate overdue renewal >24h MUST trigger renewal_overdue.
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cert_expiry_warning", map[string]string{
		"namespace": "apps", "name": "api-cert", "reason": certReasonRenewalOverdue,
	}); !ok || v != 1 {
		t.Fatalf("expected renewal_overdue=1 for api-cert, got (%v, %v)", v, ok)
	}

	// All 3 OCSP / must-staple posture risk vectors MUST fire.
	for _, want := range []struct{ name, reason string }{
		{"tls-must-staple", certReasonX509MustStaple},
		{"api-cert", certReasonCertificateMustStaple},
		{"web-staple", certReasonIngressOCSPStaplingACME},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cert_ocsp_posture_risk", map[string]string{
			"namespace": "apps", "name": want.name, "reason": want.reason,
		}); !ok || v != 1 {
			t.Fatalf("expected ocsp_posture_risk=1 for %+v, got (%v, %v)", want, v, ok)
		}
	}

	// Strictly observe-only: zero mutating actions on Secrets/Ingresses/Certificates.
	for _, act := range cs.Actions() {
		if act.GetVerb() == "patch" || act.GetVerb() == "update" || act.GetVerb() == "delete" {
			t.Fatalf("unexpected mutating action %s on %s", act.GetVerb(), act.GetResource().Resource)
		}
	}

	// Transient Secret list failure (when cache is empty) must preserve active
	// x509_must_staple and lifetime_threshold_breached gauges instead of pruning them.
	a.liveRunSecretSet = false
	a.liveRunSecretMeta = nil
	cs.PrependReactor("list", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, context.DeadlineExceeded
	})
	if err := a.auditOCSPAndShortLivedCerts(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("auditOCSPAndShortLivedCerts under secret list error = %v, want context.DeadlineExceeded", err)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cert_ocsp_posture_risk", map[string]string{
		"namespace": "apps", "name": "tls-must-staple", "reason": certReasonX509MustStaple,
	}); !ok || v != 1 {
		t.Fatalf("expected x509_must_staple preserved on scanTLSSecrets error, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cert_expiry_warning", map[string]string{
		"namespace": "apps", "name": "tls-short-warn", "reason": certReasonLifetimeThreshold,
	}); !ok || v != 1 {
		t.Fatalf("expected lifetime_threshold_breached preserved on scanTLSSecrets error, got (%v, %v)", v, ok)
	}
}
