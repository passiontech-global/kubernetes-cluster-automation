package procfs

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func mkTestCertPEM(t *testing.T, isCA bool, serial int64, notAfter time.Time) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestPinnedFileCacheHitsUntilRotatedAndClearsOnRemove(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cert.pem")
	v1 := mkTestCertPEM(t, false, 1, time.Now().Add(48*time.Hour))
	if err := os.WriteFile(p, v1, 0o600); err != nil {
		t.Fatal(err)
	}

	var cache PinnedFileCache[*x509.Certificate]
	var parses atomic.Int32
	parse := func(data []byte) (*x509.Certificate, bool, error) {
		parses.Add(1)
		leaf, _, err := ParsePEMCertBundle(data)
		if err != nil {
			return nil, false, err
		}
		return leaf, true, nil
	}

	c1, err := cache.Get(p, nil, parse)
	if err != nil || c1.SerialNumber.Int64() != 1 {
		t.Fatalf("first Get = (%v, %v), want serial 1", c1, err)
	}
	c2, err := cache.Get(p, nil, parse)
	if err != nil || c2 != c1 || parses.Load() != 1 {
		t.Fatalf("second Get should hit cache: parses=%d err=%v", parses.Load(), err)
	}

	// Atomic rename lands a new inode -> must re-parse.
	tmp := p + ".tmp"
	v2 := mkTestCertPEM(t, false, 2, time.Now().Add(72*time.Hour))
	if err := os.WriteFile(tmp, v2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
	c3, err := cache.Get(p, nil, parse)
	if err != nil || c3.SerialNumber.Int64() != 2 || parses.Load() != 2 {
		t.Fatalf("after atomic rename Get = (%v, %v) parses=%d, want serial 2, parses 2", c3, err, parses.Load())
	}

	// Removed file clears cache entry and returns os.ErrNotExist.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Get(p, nil, parse); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("after Remove err = %v, want os.ErrNotExist", err)
	}
	cache.mu.Lock()
	_, stillCached := cache.m[p]
	cache.mu.Unlock()
	if stillCached {
		t.Fatal("stale entry remained cached after Remove")
	}
}

func TestParsePEMCertBundlePrefersLeafAndEarliestNotAfter(t *testing.T) {
	tCA := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	tLeaf := time.Now().Add(96 * time.Hour).Truncate(time.Second)
	bundle := append(mkTestCertPEM(t, true, 10, tCA), mkTestCertPEM(t, false, 20, tLeaf)...)
	leaf, minNA, err := ParsePEMCertBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.SerialNumber.Int64() != 20 {
		t.Fatalf("leaf serial=%v, want 20", leaf.SerialNumber)
	}
	if !minNA.Equal(tCA) {
		t.Fatalf("minNotAfter=%v, want earliest (%v)", minNA, tCA)
	}
	if _, _, err := ParsePEMCertBundle([]byte("garbage")); !errors.Is(err, ErrNoPEMCert) {
		t.Fatalf("garbage err=%v, want ErrNoPEMCert", err)
	}
}

func TestPinnedFileCacheClearsPriorEntryOnOversizeOrReadError(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(p, []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var cache PinnedFileCache[string]
	v, err := cache.Get(p, nil, func(b []byte) (string, bool, error) {
		return string(b), true, nil
	})
	if err != nil || v != "ok\n" {
		t.Fatalf("initial Get = (%q, %v)", v, err)
	}

	// Truncating past maxPinnedFileBytes triggers a stat/size error and clears cached state.
	f, err := os.OpenFile(p, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxPinnedFileBytes + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	if _, err := cache.Get(p, nil, func(b []byte) (string, bool, error) {
		return string(b), true, nil
	}); err == nil {
		t.Fatal("expected oversize Get error, got nil")
	}
	cache.mu.Lock()
	_, cached := cache.m[p]
	cache.mu.Unlock()
	if cached {
		t.Fatal("stale entry remained cached after oversize error")
	}
}
