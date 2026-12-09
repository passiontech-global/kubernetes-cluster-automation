// trust_bundle_audit_test.go — coverage for the linkerd-trust-bundle-audit
// issuer↔trust-roots chain verification: verifyLinkerdIssuerChain
// unit cases plus the auditTrustAnchorSkew gauge wiring.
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

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// chainCA issues a self-signed CA — returns key, parsed cert and PEM.
func chainCA(t *testing.T, cn string, ski []byte) (*ecdsa.PrivateKey,
	*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          ski,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl,
		&key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	return key, cert, pem.EncodeToMemory(
		&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// chainIssue signs an issuer (non-CA) cert under parent — aki
// overrides the AuthorityKeyId (nil lets CreateCertificate inherit
// the parent's SubjectKeyId, the honest chain shape).
func chainIssue(t *testing.T, parent *x509.Certificate,
	parentKey *ecdsa.PrivateKey, cn string, aki []byte) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(time.Now().UnixNano()),
		Subject:        pkix.Name{CommonName: cn},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(24 * time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		AuthorityKeyId: aki,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent,
		&key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create issuer cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestVerifyLinkerdIssuerChain(t *testing.T) {
	rootKey, rootCert, rootPEM := chainCA(t, "trust-root", []byte{1, 2, 3, 4})
	goodIssuer := chainIssue(t, rootCert, rootKey, "issuer", nil)
	otherKey, otherCert, otherRootPEM := chainCA(t, "other-root", []byte{5, 6, 7, 8})
	unrelatedIssuer := chainIssue(t, otherCert, otherKey, "unrelated-issuer", nil)

	for _, tc := range []struct {
		name    string
		roots   []byte
		issuer  []byte
		skew    bool
		checked bool
	}{
		{"honest chain", rootPEM, goodIssuer, false, true},
		{"issuer signed by a different root", rootPEM, unrelatedIssuer, true, true},
		{"bundle root instead of issuer cert", rootPEM, otherRootPEM, true, true},
		{"unparseable roots", []byte("not pem"), goodIssuer, false, false},
		{"unparseable issuer", rootPEM, []byte("not pem"), false, false},
		{"empty issuer", rootPEM, nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			skew, checked := verifyLinkerdIssuerChain(tc.roots, tc.issuer)
			if skew != tc.skew || checked != tc.checked {
				t.Fatalf("verifyLinkerdIssuerChain = (%v,%v), want (%v,%v)",
					skew, checked, tc.skew, tc.checked)
			}
		})
	}
}

// The audit lands the skew verdict on the gauge: a properly chained
// issuer reads 0, an issuer signed by an unrelated root reads 1,
// and a missing issuer secret reads 0 (no pair, no skew).
func TestCertDriftAuditorTrustAnchorSkew(t *testing.T) {
	defer metrics.LinkerdTrustAnchorSkew.Set(0)
	rootKey, rootCert, rootPEM := chainCA(t, "trust-root", []byte{1, 2, 3, 4})
	goodIssuer := chainIssue(t, rootCert, rootKey, "issuer", nil)

	trustRootsCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "linkerd", Name: "linkerd-identity-trust-roots"},
		Data: map[string]string{"ca-bundle.crt": string(rootPEM)},
	}
	issuerSecret := func(crt []byte) *corev1.Secret {
		return &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "linkerd", Name: "linkerd-identity-issuer"},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{"crt.pem": crt},
		}
	}

	// Honest chain → 0.
	cs := fake.NewSimpleClientset(trustRootsCM, issuerSecret(goodIssuer))
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := promtestutil.ToFloat64(metrics.LinkerdTrustAnchorSkew); got != 0 {
		t.Fatalf("skew gauge = %v, want 0 on a valid chain", got)
	}

	// Issuer signed by an unrelated root → 1.
	otherKey, otherCert, _ := chainCA(t, "other-root", []byte{5, 6, 7, 8})
	unrelated := chainIssue(t, otherCert, otherKey, "unrelated", nil)
	cs = fake.NewSimpleClientset(trustRootsCM, issuerSecret(unrelated))
	a = newCertDriftAuditor(cs, cdaDyn(), time.Now())
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := promtestutil.ToFloat64(metrics.LinkerdTrustAnchorSkew); got != 1 {
		t.Fatalf("skew gauge = %v, want 1 on a broken chain", got)
	}

	// No issuer secret at all → 0 (the pair cannot skew).
	cs = fake.NewSimpleClientset(trustRootsCM)
	a = newCertDriftAuditor(cs, cdaDyn(), time.Now())
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := promtestutil.ToFloat64(metrics.LinkerdTrustAnchorSkew); got != 0 {
		t.Fatalf("skew gauge = %v, want 0 with no issuer", got)
	}
}

// ---------------------------------------------------------------------------
// emitTrustBundle — only parseable bundles land on the gauge
// ---------------------------------------------------------------------------

// An empty bundle emits nothing and a bundle with no parseable
// X.509 PEM emits nothing — "can't parse" is not an expiry signal,
// so neither may fabricate a days-to-expiry series.
func TestEmitTrustBundleSkipsNonPEM(t *testing.T) {
	a := newCertDriftAuditor(fake.NewSimpleClientset(), nil, time.Now())
	a.emitTrustBundle(ctx, "ns", "empty", nil)
	a.emitTrustBundle(ctx, "ns", "garbage", []byte("not a pem bundle"))
	if got := promtestutil.CollectAndCount(
		metrics.TrustBundleDaysToExpiry, "ns", "empty"); got != 0 {
		t.Fatalf("empty bundle emitted %d series, want 0", got)
	}
	if got := promtestutil.CollectAndCount(
		metrics.TrustBundleDaysToExpiry, "ns", "garbage"); got != 0 {
		t.Fatalf("unparseable bundle emitted %d series, want 0", got)
	}
}

// A valid bundle lands the earliest cert's days-to-expiry — the
// series key rides the (namespace, name) tuple the prune reconciles.
func TestEmitTrustBundleWrites(t *testing.T) {
	_, _, pem := chainCA(t, "bundle-root", []byte{9, 9, 9})
	a := newCertDriftAuditor(fake.NewSimpleClientset(), nil, time.Now())
	a.emitTrustBundle(ctx, "ns", "bundle", pem)
	got := promtestutil.ToFloat64(
		metrics.TrustBundleDaysToExpiry.WithLabelValues("ns", "bundle"))
	if got <= 0 || got > 1 {
		t.Fatalf("days-to-expiry = %v, want ~1 (the fixture cert lives 24h)", got)
	}
}

func TestAuditTrustBundlesConcatenatesWithoutTrailingNewline(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	makeCertWithExpiry := func(d time.Duration) []byte {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(d.Nanoseconds()),
			Subject:               pkix.Name{CommonName: "bundle-test"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(d),
			IsCA:                  true,
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	trimTrailingNL := func(b []byte) []byte {
		for len(b) > 0 && b[len(b)-1] == '\n' {
			b = b[:len(b)-1]
		}
		return b
	}

	ca30d := trimTrailingNL(makeCertWithExpiry(30 * 24 * time.Hour))
	crt5d := trimTrailingNL(makeCertWithExpiry(5 * 24 * time.Hour))
	crlf30d := append(append([]byte(nil), ca30d...), '\r', '\n')

	for _, tc := range []struct {
		name     string
		data     map[string][]byte
		wantEmit bool
		wantMin  float64
		wantMax  float64
	}{
		{
			name:     "ca.crt without trailing newline + crt.pem reports 5d earliest",
			data:     map[string][]byte{"ca.crt": ca30d, "crt.pem": crt5d},
			wantEmit: true, wantMin: 4.9, wantMax: 5.1,
		},
		{
			name:     "ca.crt with CRLF + crt.pem reports 5d earliest",
			data:     map[string][]byte{"ca.crt": crlf30d, "crt.pem": crt5d},
			wantEmit: true, wantMin: 4.9, wantMax: 5.1,
		},
		{
			name:     "ca.crt only",
			data:     map[string][]byte{"ca.crt": ca30d},
			wantEmit: true, wantMin: 29.9, wantMax: 30.1,
		},
		{
			name:     "crt.pem only",
			data:     map[string][]byte{"crt.pem": crt5d},
			wantEmit: true, wantMin: 4.9, wantMax: 5.1,
		},
		{
			name:     "both empty skipped",
			data:     map[string][]byte{"ca.crt": nil, "crt.pem": {}},
			wantEmit: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metrics.TrustBundleDaysToExpiry.Reset()
			sec := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: kube.LinkerdNS, Name: "test-bundle"},
				Data:       tc.data,
			}
			a := newCertDriftAuditor(fake.NewSimpleClientset(sec), cdaDyn(), now)
			if err := a.auditTrustBundles(ctx); err != nil {
				t.Fatal(err)
			}
			count := promtestutil.CollectAndCount(metrics.TrustBundleDaysToExpiry)
			if !tc.wantEmit {
				if count != 0 {
					t.Fatalf("emitted %d series, want 0", count)
				}
				return
			}
			if count != 1 {
				t.Fatalf("emitted %d series, want 1", count)
			}
			got := promtestutil.ToFloat64(metrics.TrustBundleDaysToExpiry.WithLabelValues(kube.LinkerdNS, "test-bundle"))
			if got < tc.wantMin || got > tc.wantMax {
				t.Fatalf("days-to-expiry = %v, want [%v, %v]", got, tc.wantMin, tc.wantMax)
			}
		})
	}
}

func TestM30M31LinkerdIntermediateChainAndTLSCrtBundleExpiry(t *testing.T) {
	defer metrics.TrustBundleDaysToExpiry.Reset()
	rootKey, rootCert, rootPEM := chainCA(t, "trust-root", []byte{1, 2, 3, 4})
	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "intermediate-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          []byte{9, 9, 9},
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatal(err)
	}
	interPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER})
	leafPEM := chainIssue(t, interCert, interKey, "issuer-leaf", nil)
	issuerBundle := append(append([]byte{}, leafPEM...), interPEM...)

	if skew, checked := verifyLinkerdIssuerChain(rootPEM, issuerBundle); !checked || skew {
		t.Fatalf("verifyLinkerdIssuerChain 3-tier = (skew=%v, checked=%v), want (false, true)", skew, checked)
	}

	// M-30: tls.crt expiring in 2d behind a 10y ca.crt must surface 2d.
	metrics.TrustBundleDaysToExpiry.Reset()
	now := time.Now()
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: kube.LinkerdNS, Name: linkerdIssuerSecret},
		Data: map[string][]byte{
			"tls.crt": makeCertPEM(t, now.Add(2*24*time.Hour)),
			"ca.crt":  makeCertPEM(t, now.Add(3650*24*time.Hour)),
		},
	}
	a := newCertDriftAuditor(fake.NewSimpleClientset(sec), cdaDyn(), now)
	if err := a.auditTrustBundles(ctx); err != nil {
		t.Fatal(err)
	}
	got := promtestutil.ToFloat64(metrics.TrustBundleDaysToExpiry.WithLabelValues(kube.LinkerdNS, linkerdIssuerSecret))
	if got < 1.9 || got > 2.1 {
		t.Fatalf("TrustBundleDaysToExpiry with tls.crt+ca.crt = %v, want ~2", got)
	}
}

func TestVerifyLinkerdIssuerChainSingleRootAndExpiredCert(t *testing.T) {
	// 1. Single-cert self-signed root used directly as issuer -> valid 1-cert chain (no skew).
	_, _, rootPEM := chainCA(t, "single-root", []byte{1, 2, 3, 4})
	if skew, checked := verifyLinkerdIssuerChain(rootPEM, rootPEM); !checked || skew {
		t.Fatalf("single-cert self-signed root = (skew=%v, checked=%v), want (false, true)", skew, checked)
	}

	// 2. Expired issuer chaining to root -> not misclassified as trust-anchor skew.
	expRootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expRootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9000),
		Subject:               pkix.Name{CommonName: "old-trust-root"},
		NotBefore:             time.Now().Add(-72 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          []byte{4, 3, 2, 1},
	}
	expRootDER, err := x509.CreateCertificate(rand.Reader, expRootTmpl, expRootTmpl, &expRootKey.PublicKey, expRootKey)
	if err != nil {
		t.Fatal(err)
	}
	expRootCert, err := x509.ParseCertificate(expRootDER)
	if err != nil {
		t.Fatal(err)
	}
	expRootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: expRootDER})

	expKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9001),
		Subject:      pkix.Name{CommonName: "expired-issuer"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-1 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	expDER, err := x509.CreateCertificate(rand.Reader, expTmpl, expRootCert, &expKey.PublicKey, expRootKey)
	if err != nil {
		t.Fatal(err)
	}
	expPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: expDER})
	if skew, checked := verifyLinkerdIssuerChain(expRootPEM, expPEM); !checked || skew {
		t.Fatalf("expired valid chain = (skew=%v, checked=%v), want (false, true)", skew, checked)
	}

	// 3. Expired issuer signed by an unrelated root -> still reports skew=true.
	otherKey, otherCert, _ := chainCA(t, "other-root", []byte{5, 6, 7, 8})
	expWrongDER, err := x509.CreateCertificate(rand.Reader, expTmpl, otherCert, &expKey.PublicKey, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	expWrongPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: expWrongDER})
	if skew, checked := verifyLinkerdIssuerChain(expRootPEM, expWrongPEM); !checked || !skew {
		t.Fatalf("expired wrong-root chain = (skew=%v, checked=%v), want (true, true)", skew, checked)
	}
}

func TestL9UnifiedLinkerdIssuerPEMPrecedence(t *testing.T) {
	t.Cleanup(func() { metrics.LinkerdTrustAnchorSkew.Set(0) })

	_, _, rootPEM := chainCA(t, "root-anchor", []byte{1, 2, 3})
	otherKey, otherCert, _ := chainCA(t, "rogue-root", []byte{9, 9, 9})
	rogueIssuerPEM := chainIssue(t, otherCert, otherKey, "rogue-issuer", nil)
	nonCertPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("dummy-key")})

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: kube.LinkerdNS, Name: linkerdTrustRootsCM},
		Data:       map[string]string{"ca-bundle.crt": string(rootPEM)},
	}
	// tls.crt contains non-certificate PEM; crt.pem has the valid rogue issuer; ca.crt has rootPEM.
	// Both auditTrustBundles and auditLinkerdIssuer must skip non-cert tls.crt and pick crt.pem uniformly.
	issuerSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: kube.LinkerdNS, Name: linkerdIssuerSecret},
		Type:       corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			"tls.crt": nonCertPEM,
			"crt.pem": rogueIssuerPEM,
			"ca.crt":  rootPEM,
		},
	}
	pemBytes, certs := extractLinkerdIssuerPEM(issuerSec)
	if len(certs) != 1 || string(pemBytes) != string(rogueIssuerPEM) {
		t.Fatalf("extractLinkerdIssuerPEM selected %d certs, want crt.pem rogueIssuerPEM", len(certs))
	}

	cs := fake.NewSimpleClientset(cm, issuerSec)
	a := &certDriftAuditor{cs: cs, now: func() time.Time { return time.Now() }}
	if err := a.auditTrustBundles(ctx); err != nil {
		t.Fatalf("auditTrustBundles: %v", err)
	}
	if v := promtestutil.ToFloat64(metrics.LinkerdTrustAnchorSkew); v != 1 {
		t.Fatalf("LinkerdTrustAnchorSkew = %v, want 1 (crt.pem selected after non-cert tls.crt)", v)
	}
	if !a.linkerdIssuerTracked || a.linkerdIssuerSerial != certs[0].SerialNumber.String() {
		t.Fatalf("auditLinkerdIssuer serial = %q, want %q from crt.pem", a.linkerdIssuerSerial, certs[0].SerialNumber.String())
	}
}
