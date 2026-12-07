package certdriftauditor

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func testChainCertPEM(t *testing.T, cn string, serial int64, notBefore, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestTLSSecretAuditFullChainEarliestNotAfter(t *testing.T) {
	metrics.TLSSecretDaysToExpiry.Reset()
	t.Cleanup(metrics.TLSSecretDaysToExpiry.Reset)

	now := time.Date(2026, 12, 2, 14, 0, 0, 0, time.UTC)
	leafPEM := testChainCertPEM(t, "app.example.com", 101, now.Add(-24*time.Hour), now.Add(90*24*time.Hour))
	intermediatePEM := testChainCertPEM(t, "inter.example.com", 102, now.Add(-24*time.Hour), now.Add(5*24*time.Hour))
	crossSignRootPEM := testChainCertPEM(t, "dst-root-x3", 103, now.Add(-24*time.Hour), now.Add(2*24*time.Hour))

	var chain bytes.Buffer
	chain.Write(leafPEM)
	chain.Write(intermediatePEM)
	chain.Write(crossSignRootPEM)

	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "full-chain-tls", UID: "uid-fc", ResourceVersion: "1"},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{"tls.crt": chain.Bytes()},
	}

	cs := fake.NewSimpleClientset(sec)
	a := &certDriftAuditor{
		cs:    cs,
		now:   func() time.Time { return now },
		queue: "cert-drift-auditor",
	}
	if err := a.auditTLSSecrets(ctx); err != nil {
		t.Fatal(err)
	}

	v, ok := testutil.GaugeSeriesValue(t, "node_automation_tls_secret_days_to_expiry",
		map[string]string{"namespace": "apps", "secret": "full-chain-tls"})
	if !ok {
		t.Fatal("expected expiring cross-signed root in tls.crt chain to emit TLSSecretDaysToExpiry")
	}
	if v < 1.9 || v > 2.1 {
		t.Fatalf("expected ~2 days to earliest chain NotAfter, got %v", v)
	}
}
