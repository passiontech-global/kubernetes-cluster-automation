package certx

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
)

func testCertPEM(t *testing.T, cn string, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notAfter.Add(-24 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestParsePEMChainEarliestAcrossChain(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	leaf := testCertPEM(t, "leaf", now.Add(90*24*time.Hour))
	intermediate := testCertPEM(t, "intermediate", now.Add(5*24*time.Hour))
	root := testCertPEM(t, "root", now.Add(365*24*time.Hour))
	keyNoise := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("ignored")})

	bundle := append([]byte{}, keyNoise...)
	bundle = append(bundle, leaf...)
	bundle = append(bundle, intermediate...)
	bundle = append(bundle, root...)

	info := ParsePEMChain(bundle)
	if !info.HasCert {
		t.Fatal("expected HasCert=true")
	}
	if len(info.Certs) != 3 {
		t.Fatalf("len(Certs) = %d, want 3", len(info.Certs))
	}
	if info.Leaf == nil || info.Leaf.Subject.CommonName != "leaf" {
		t.Fatalf("unexpected Leaf: %+v", info.Leaf)
	}
	wantEarliest := now.Add(5 * 24 * time.Hour)
	if !info.EarliestNotAfter.Equal(wantEarliest) {
		t.Fatalf("EarliestNotAfter = %s, want %s", info.EarliestNotAfter, wantEarliest)
	}
	if info.LeafErr != nil || len(info.ParseErrors) != 0 {
		t.Fatalf("unexpected errors: LeafErr=%v ParseErrors=%v", info.LeafErr, info.ParseErrors)
	}

	got, ok := EarliestPEMNotAfter(bundle)
	if !ok || !got.Equal(wantEarliest) {
		t.Fatalf("EarliestPEMNotAfter = (%s, %v), want (%s, true)", got, ok, wantEarliest)
	}
}

func TestParsePEMChainErrors(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	badBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-der")})
	validBlock := testCertPEM(t, "valid", now.Add(10*24*time.Hour))

	// Corrupt first block -> LeafErr set, later valid cert still recovered.
	info := ParsePEMChain(append(append([]byte{}, badBlock...), validBlock...))
	if info.LeafErr == nil {
		t.Fatal("expected LeafErr when first CERTIFICATE block is corrupt")
	}
	if len(info.ParseErrors) != 1 || !info.HasCert || len(info.Certs) != 1 {
		t.Fatalf("unexpected info on bad-then-good bundle: %+v", info)
	}

	// Corrupt intermediate after valid leaf -> LeafErr nil, ParseErrors populated.
	info2 := ParsePEMChain(append(append([]byte{}, validBlock...), badBlock...))
	if info2.LeafErr != nil {
		t.Fatalf("expected LeafErr=nil when leaf succeeded, got %v", info2.LeafErr)
	}
	if len(info2.ParseErrors) != 1 || !info2.HasCert {
		t.Fatalf("unexpected info on good-then-bad bundle: %+v", info2)
	}

	// Empty / non-cert PEM -> HasCert=false.
	if _, ok := EarliestPEMNotAfter([]byte("not pem")); ok {
		t.Fatal("expected ok=false for non-PEM bytes")
	}
}
