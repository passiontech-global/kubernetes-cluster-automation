package certdriftauditor

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func mustCertPEM(t *testing.T, serial int64, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "linkerd-identity"},
		NotBefore:    notAfter.Add(-24 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestAuditLinkerdIssuerInspectsAllChainPEMBlocks(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	deploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: kube.LinkerdNS,
			Name:      kube.LinkerdIdentityName,
		},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{},
		},
	}

	leafPEM := mustCertPEM(t, 1001, now.Add(48*time.Hour))
	interPEM1 := mustCertPEM(t, 2001, now.Add(48*time.Hour))
	interPEM2 := mustCertPEM(t, 2002, now.Add(48*time.Hour))
	nonCertBlock := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("dummy-key")})

	// Initial bundle: leading non-CERTIFICATE PEM block + leaf (1001) + intermediate (2001).
	bundle1 := append(append([]byte{}, nonCertBlock...), leafPEM...)
	bundle1 = append(bundle1, interPEM1...)

	// Rotated chain keeps the same leaf serial (1001) while intermediate serial changes to 2002.
	bundle2 := append(append([]byte{}, nonCertBlock...), leafPEM...)
	bundle2 = append(bundle2, interPEM2...)

	cs := fake.NewSimpleClientset(deploy)
	a := newCertDriftAuditor(cs, cdaDyn(), now)

	sec1 := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: kube.LinkerdNS, Name: linkerdIssuerSecret},
		Data:       map[string][]byte{"tls.crt": bundle1},
	}
	a.auditLinkerdIssuer(t.Context(), sec1)
	if !a.linkerdIssuerTracked || a.linkerdIssuerSerial != "1001,2001" {
		t.Fatalf("expected tracked serial chain 1001,2001 (skipping non-cert block), got tracked=%v serial=%q",
			a.linkerdIssuerTracked, a.linkerdIssuerSerial)
	}

	sec2 := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: kube.LinkerdNS, Name: linkerdIssuerSecret},
		Data:       map[string][]byte{"tls.crt": bundle2},
	}
	a.auditLinkerdIssuer(t.Context(), sec2)
	if a.linkerdIssuerSerial != "1001,2002" {
		t.Fatalf("expected rotated chain serial 1001,2002, got %q", a.linkerdIssuerSerial)
	}
	if rolloutAnno(t, cs) == "" {
		t.Fatal("expected linkerd-identity rollout triggered when second PEM block in chain rotated")
	}
}
