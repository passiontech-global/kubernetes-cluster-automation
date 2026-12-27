package fenceprobe

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	json "encoding/json/v2"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeServerCAPEM(t *testing.T, srv *httptest.Server, path string) {
	t.Helper()
	if srv.Certificate() == nil {
		t.Fatal("test TLS server missing certificate")
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write CA PEM: %v", err)
	}
}

func writeSyntheticCAPEM(t *testing.T, path string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "wrong-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write synthetic CA PEM: %v", err)
	}
}

func TestVirtualizorCAFileVerificationAndDeprecationWarning(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, map[string]any{"vs": map[string]any{}})
	}))
	defer srv.Close()

	dir := t.TempDir()
	goodCA := filepath.Join(dir, "good-ca.pem")
	wrongCA := filepath.Join(dir, "wrong-ca.pem")
	badPEM := filepath.Join(dir, "bad.pem")
	writeServerCAPEM(t, srv, goodCA)
	writeSyntheticCAPEM(t, wrongCA)
	if err := os.WriteFile(badPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write bad PEM: %v", err)
	}

	// 1. CAFile without Insecure verifies TLS against the bundle and succeeds with no warning.
	var warnBuf bytes.Buffer
	vc, err := NewVirtualizorClient(VirtualizorConfig{
		APIURL:        srv.URL,
		APIKey:        "vk",
		APIPass:       "vp",
		CAFile:        goodCA,
		WarningWriter: &warnBuf,
	})
	if err != nil {
		t.Fatalf("NewVirtualizorClient with good CAFile: %v", err)
	}
	defer func() { _ = vc.Close() }()
	if warnBuf.Len() != 0 {
		t.Fatalf("expected no TLS warning when CAFile verifies TLS, got %q", warnBuf.String())
	}
	if err := vc.CheckAuth(t.Context()); err != nil {
		t.Fatalf("CheckAuth with good CAFile failed: %v", err)
	}

	// 2. Wrong CA bundle fails TLS verification closed.
	vcWrong, err := NewVirtualizorClient(VirtualizorConfig{
		APIURL:  srv.URL,
		APIKey:  "vk",
		APIPass: "vp",
		CAFile:  wrongCA,
	})
	if err != nil {
		t.Fatalf("NewVirtualizorClient with wrong CAFile: %v", err)
	}
	defer func() { _ = vcWrong.Close() }()
	if err := vcWrong.CheckAuth(t.Context()); err == nil {
		t.Fatal("expected TLS handshake failure with wrong CAFile")
	}

	// 3. Invalid, missing, or directory CAFile fails closed at construction.
	for _, path := range []string{badPEM, filepath.Join(dir, "missing.pem"), dir} {
		if _, err := NewVirtualizorClient(VirtualizorConfig{
			APIURL:  srv.URL,
			APIKey:  "vk",
			APIPass: "vp",
			CAFile:  path,
		}); err == nil {
			t.Fatalf("expected error for invalid CAFile %q", path)
		}
	}

	// 4. Explicit Insecure="true" with CAFile warns about override.
	warnBuf.Reset()
	vcOverride, err := NewVirtualizorClient(VirtualizorConfig{
		APIURL:        srv.URL,
		APIKey:        "vk",
		APIPass:       "vp",
		CAFile:        wrongCA,
		Insecure:      "true",
		WarningWriter: &warnBuf,
	})
	if err != nil {
		t.Fatalf("NewVirtualizorClient with CAFile + explicit insecure=true: %v", err)
	}
	defer func() { _ = vcOverride.Close() }()
	if !strings.Contains(warnBuf.String(), "overrides --ca-file") {
		t.Fatalf("expected override warning, got %q", warnBuf.String())
	}
	if err := vcOverride.CheckAuth(t.Context()); err != nil {
		t.Fatalf("CheckAuth with explicit insecure=true should succeed: %v", err)
	}

	// 5. Neither CAFile nor Insecure defaults to insecure=false (TLS verify closed, no warning).
	warnBuf.Reset()
	vcDef, err := NewVirtualizorClient(VirtualizorConfig{
		APIURL:        srv.URL,
		APIKey:        "vk",
		APIPass:       "vp",
		WarningWriter: &warnBuf,
	})
	if err != nil {
		t.Fatalf("NewVirtualizorClient default: %v", err)
	}
	defer func() { _ = vcDef.Close() }()
	if warnBuf.Len() != 0 {
		t.Fatalf("expected no warning for default TLS verification, got %q", warnBuf.String())
	}
	if err := vcDef.CheckAuth(t.Context()); err == nil {
		t.Fatal("expected TLS handshake failure with default insecure=false on self-signed server")
	}

	// 6. Explicit Insecure="true" without CAFile emits concise warning (no DEPRECATION).
	warnBuf.Reset()
	vcInsecure, err := NewVirtualizorClient(VirtualizorConfig{
		APIURL:        srv.URL,
		APIKey:        "vk",
		APIPass:       "vp",
		Insecure:      "true",
		WarningWriter: &warnBuf,
	})
	if err != nil {
		t.Fatalf("NewVirtualizorClient explicit insecure=true: %v", err)
	}
	defer func() { _ = vcInsecure.Close() }()
	if !strings.Contains(warnBuf.String(), "warning: TLS certificate verification is disabled") || !strings.Contains(warnBuf.String(), "--ca-file") {
		t.Fatalf("expected concise TLS warning mentioning --ca-file, got %q", warnBuf.String())
	}
	if strings.Contains(warnBuf.String(), "DEPRECATION") {
		t.Fatalf("unexpected DEPRECATION prefix in explicit insecure=true warning: %q", warnBuf.String())
	}
	if err := vcInsecure.CheckAuth(t.Context()); err != nil {
		t.Fatalf("CheckAuth with explicit insecure=true should succeed: %v", err)
	}
}

func TestRedactErrorTextAndTruncateErrBody(t *testing.T) {
	cases := []struct {
		name      string
		in        string
		wantGone  []string
		wantMatch []string
	}{
		{
			name:      "quoted_password_with_spaces",
			in:        `{"password": "my secret pass", "ok": true}`,
			wantGone:  []string{"my secret pass"},
			wantMatch: []string{`"password": "[REDACTED]"`, `"ok": true`},
		},
		{
			name:      "quoted_escaped_secret",
			in:        `{"client_secret": "my \"escaped\" secret"}`,
			wantGone:  []string{"my \\", "escaped", " secret"},
			wantMatch: []string{`"client_secret": "[REDACTED]"`},
		},
		{
			name:      "single_quoted_with_spaces",
			in:        `{'access_token': 'tok with spaces'}`,
			wantGone:  []string{"tok with spaces"},
			wantMatch: []string{`'access_token': '[REDACTED]'`},
		},
		{
			name:      "json_authorization_bearer",
			in:        `{"authorization": "Bearer eyJhbGciOi.secret.sig"}`,
			wantGone:  []string{"eyJhbGciOi", "secret.sig"},
			wantMatch: []string{`"authorization": "[REDACTED]"`},
		},
		{
			name:      "bearer_header",
			in:        `upstream rejected Authorization: Bearer tok_super_secret_123`,
			wantGone:  []string{"tok_super_secret_123"},
			wantMatch: []string{`Bearer [REDACTED]`},
		},
		{
			name:      "basic_header",
			in:        `auth failed: Basic dXNlcjpwYXNz`,
			wantGone:  []string{"dXNlcjpwYXNz"},
			wantMatch: []string{`Basic [REDACTED]`},
		},
		{
			name:      "query_params",
			in:        `GET /api?apikey=key123&apipass=pass456&keep=yes`,
			wantGone:  []string{"key123", "pass456"},
			wantMatch: []string{`apikey=[REDACTED]`, `apipass=[REDACTED]`, `keep=yes`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactErrorText(tc.in)
			for _, bad := range tc.wantGone {
				if strings.Contains(got, bad) {
					t.Fatalf("redactErrorText(%q) leaked %q -> %q", tc.in, bad, got)
				}
			}
			for _, want := range tc.wantMatch {
				if !strings.Contains(got, want) {
					t.Fatalf("redactErrorText(%q) missing %q -> %q", tc.in, want, got)
				}
			}
			// Strictly idempotent (including when called via virtualizor.go -> truncateErrBody).
			if twice := redactErrorText(got); twice != got {
				t.Fatalf("redactErrorText not idempotent: first=%q second=%q", got, twice)
			}
			if trunc := truncateErrBody([]byte(got)); trunc != got {
				t.Fatalf("truncateErrBody altered already-redacted string: %q -> %q", got, trunc)
			}
		})
	}

	// Token straddling maxErrBodyBytes must be redacted BEFORE truncation.
	prefix := strings.Repeat("x", maxErrBodyBytes-10)
	longBody := prefix + `"access_token":"super_secret_straddle_token"`
	truncated := truncateErrBody([]byte(longBody))
	if strings.Contains(truncated, "super_secret") || strings.Contains(truncated, "straddle") {
		t.Fatalf("truncateErrBody leaked straddling secret prefix: %q", truncated[len(truncated)-40:])
	}
	if !strings.HasSuffix(truncated, "...") {
		t.Fatalf("expected truncated ellipsis suffix, got len=%d", len(truncated))
	}
}

func TestDoHTTPWithRetryRedactsIncludeErrBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"bad creds","password": "my secret","access_token":"echoed-tok-999","hdr":"Authorization: Bearer b-tok-888"}`))
	}))
	defer srv.Close()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = doHTTPWithRetry(srv.Client(), req, DefaultMaxBodyBytes, true, 1)
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("expected *HTTPError, got %v", err)
	}
	if httpErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("StatusCode = %d, want 401", httpErr.StatusCode)
	}
	for _, secret := range []string{"my secret", "echoed-tok-999", "b-tok-888"} {
		if strings.Contains(httpErr.Body, secret) || strings.Contains(err.Error(), secret) {
			t.Fatalf("HTTPError leaked secret %q: body=%q", secret, httpErr.Body)
		}
	}
	if !strings.Contains(httpErr.Body, "[REDACTED]") {
		t.Fatalf("HTTPError.Body missing [REDACTED]: %q", httpErr.Body)
	}
}
