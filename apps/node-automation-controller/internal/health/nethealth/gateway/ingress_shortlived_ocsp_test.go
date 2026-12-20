// ingress_shortlived_ocsp_test.go — unit tests for Wave 19 #5 lifetime-aware
// short-lived cert expiry and OCSP / must-staple posture risk inside
// ingress-health-guard.
package gateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeMustStapleCertPEM(t *testing.T, notBefore, notAfter time.Time, mustStaple bool, issuerOrg string) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "short.example.com"},
		Issuer:       pkix.Name{CommonName: issuerOrg, Organization: []string{issuerOrg}},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	if mustStaple {
		val, err := asn1.Marshal([]int{5})
		if err != nil {
			t.Fatalf("marshal tlsfeature: %v", err)
		}
		tmpl.ExtraExtensions = []pkix.Extension{{Id: ingressOIDTLSFeature, Value: val}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestIngressHealthGuardShortLivedLifetimeAwareAndOCSPPosture(t *testing.T) {
	ingressUnhealthyGauge.Reset()
	t.Cleanup(ingressUnhealthyGauge.Reset)

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// 6-day short-lived cert with 4d remaining (>43.2h) -> MUST PASS!
	shortOKCrt, shortOKKey := makeMustStapleCertPEM(t, base.Add(-2*24*time.Hour), base.Add(4*24*time.Hour), false, "Let's Encrypt")
	// 6-day short-lived cert with 36h remaining (<43.2h) -> MUST FAIL tls_invalid!
	shortExpCrt, shortExpKey := makeMustStapleCertPEM(t, base.Add(-108*time.Hour), base.Add(36*time.Hour), false, "Let's Encrypt")
	// 90-day cert with X.509 must-staple -> MUST FAIL ocsp_posture_risk!
	stapleCrt, stapleKey := makeMustStapleCertPEM(t, base.Add(-10*24*time.Hour), base.Add(80*24*time.Hour), true, "Let's Encrypt")

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-web"},
		Spec:       corev1.ServiceSpec{Selector: map[string]string{"app": "web"}},
	}
	es := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "svc-web-es", Labels: map[string]string{discoveryv1.LabelServiceName: "svc-web"}},
		Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}}},
	}

	ingShortOK := makeTestIngress("apps", "short-ok", "sec-short-ok", "svc-web")
	ingShortExp := makeTestIngress("apps", "short-exp", "sec-short-exp", "svc-web")
	ingStaple := makeTestIngress("apps", "staple", "sec-staple", "svc-web")
	ingAnnoOCSP := makeTestIngress("apps", "anno-ocsp", "sec-short-ok", "svc-web")
	ingAnnoOCSP.Annotations = map[string]string{
		"cert-manager.io/cluster-issuer":           "letsencrypt-prod",
		"nginx.ingress.kubernetes.io/ssl-stapling": "true",
	}

	cs := fake.NewSimpleClientset(
		svc, es,
		ingShortOK, ingShortExp, ingStaple, ingAnnoOCSP,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "sec-short-ok", UID: "s1", ResourceVersion: "1"}, Data: map[string][]byte{"tls.crt": shortOKCrt, "tls.key": shortOKKey}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "sec-short-exp", UID: "s2", ResourceVersion: "1"}, Data: map[string][]byte{"tls.crt": shortExpCrt, "tls.key": shortExpKey}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "sec-staple", UID: "s3", ResourceVersion: "1"}, Data: map[string][]byte{"tls.crt": stapleCrt, "tls.key": stapleKey}},
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = ""
	probetest.FreezeNow(p, base)

	res := probetest.Drive(t, t.Context(), p, NewIngressHealthGuardCheck(p))
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on short-exp & OCSP ingresses, got %+v", res)
	}

	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_unhealthy", map[string]string{
		"namespace": "apps", "ingress": "short-ok", "reason": ingressReasonTLSInvalid,
	}); ok {
		t.Fatal("6d short-lived cert with 4d left must NOT trigger tls_invalid")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_unhealthy", map[string]string{
		"namespace": "apps", "ingress": "short-exp", "reason": ingressReasonTLSInvalid,
	}); !ok || v != 1 {
		t.Fatalf("expected tls_invalid=1 for short-exp (36h left), got (%v, %v)", v, ok)
	}
	for _, ingName := range []string{"staple", "anno-ocsp"} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ingress_unhealthy", map[string]string{
			"namespace": "apps", "ingress": ingName, "reason": ingressReasonOCSPPostureRisk,
		}); !ok || v != 1 {
			t.Fatalf("expected ocsp_posture_risk=1 for %s, got (%v, %v)", ingName, v, ok)
		}
	}
}
