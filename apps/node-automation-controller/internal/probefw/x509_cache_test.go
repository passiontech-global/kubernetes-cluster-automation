package probefw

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

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func makeTestCertPEM(t *testing.T, cn string, notAfter time.Time) []byte {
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

func TestX509CacheUIDRVInvalidationAndPrune(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	leaf := makeTestCertPEM(t, "leaf", now.Add(60*24*time.Hour))
	root := makeTestCertPEM(t, "root", now.Add(10*24*time.Hour))
	bundle1 := append(append([]byte{}, leaf...), root...)
	bundle2 := makeTestCertPEM(t, "rotated", now.Add(30*24*time.Hour))

	var cache X509Cache
	s := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "default",
			Name:            "tls-a",
			UID:             "uid-1",
			ResourceVersion: "10",
		},
	}

	got1, ok := cache.EarliestNotAfter("default/tls-a", s, bundle1)
	if !ok || !got1.Equal(now.Add(10*24*time.Hour)) {
		t.Fatalf("first parse = (%s, %v), want +10d", got1, ok)
	}
	if cache.Len() != 1 {
		t.Fatalf("cache Len = %d, want 1", cache.Len())
	}

	// Same UID+RV returns cached earliest NotAfter even if bytes differ.
	gotCached, ok := cache.EarliestNotAfter("default/tls-a", s, bundle2)
	if !ok || !gotCached.Equal(now.Add(10*24*time.Hour)) {
		t.Fatalf("cached lookup = (%s, %v), want cached +10d", gotCached, ok)
	}

	// Bumping ResourceVersion invalidates and re-parses.
	s.ResourceVersion = "11"
	gotRV, ok := cache.EarliestNotAfter("default/tls-a", s, bundle2)
	if !ok || !gotRV.Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("after RV bump = (%s, %v), want +30d", gotRV, ok)
	}

	// Bumping UID with same RV also invalidates.
	s.UID = "uid-2"
	gotUID, ok := cache.EarliestNotAfter("default/tls-a", s, bundle1)
	if !ok || !gotUID.Equal(now.Add(10*24*time.Hour)) {
		t.Fatalf("after UID bump = (%s, %v), want +10d", gotUID, ok)
	}

	// Empty RV bypasses cache so synthetic test fixtures stay accurate.
	sNoRV := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{UID: "uid-3"}}
	gotNoRV, ok := cache.EarliestNotAfter("default/tls-no-rv", sNoRV, bundle2)
	if !ok || !gotNoRV.Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("no-RV parse = (%s, %v), want +30d", gotNoRV, ok)
	}
	if cache.Len() != 1 {
		t.Fatalf("no-RV should not populate cache, Len = %d", cache.Len())
	}

	// Prune drops missing keys.
	cache.Prune(func(string) bool { return false })
	if cache.Len() != 0 {
		t.Fatalf("after Prune Len = %d, want 0", cache.Len())
	}
}
