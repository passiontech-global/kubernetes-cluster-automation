package providers

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	json "encoding/json/v2"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
)

func TestVirtualizorCAFileAndValidateAll(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("act") {
		case "listvs":
			_ = json.MarshalWrite(w, map[string]any{"vs": map[string]any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	goodCA := filepath.Join(dir, "good.pem")
	wrongCA := filepath.Join(dir, "wrong.pem")
	if err := os.WriteFile(goodCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatalf("write goodCA: %v", err)
	}
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate wrong key: %v", err)
	}
	wrongTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "wrong-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	wrongDER, err := x509.CreateCertificate(rand.Reader, wrongTmpl, wrongTmpl, &wrongKey.PublicKey, wrongKey)
	if err != nil {
		t.Fatalf("create wrong cert: %v", err)
	}
	if err := os.WriteFile(wrongCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wrongDER}), 0o600); err != nil {
		t.Fatalf("write wrongCA: %v", err)
	}

	// MetadataXML exports ca-file and defaults insecure to false.
	meta := fencing.MetadataXML(VirtualizorSpec())
	if !strings.Contains(meta, `name="ca-file"`) {
		t.Fatalf("MetadataXML missing ca-file:\n%s", meta)
	}
	if !strings.Contains(meta, `default="false"`) {
		t.Fatalf("MetadataXML missing insecure default=\"false\":\n%s", meta)
	}

	// validate-all checks ca-file readability/PEM.
	var out, errBuf bytes.Buffer
	if code := fencing.Run(t.Context(), VirtualizorSpec(), []string{
		"--api-url", srv.URL, "--api-key", "vk", "--api-pass", "vp",
		"--ca-file", goodCA, "-o", "validate-all",
	}, "v1.0.0", nil, &out, &errBuf); code != fencing.ExitOK {
		t.Fatalf("validate-all with good CA failed: code=%d err=%q", code, errBuf.String())
	}
	errBuf.Reset()
	if code := fencing.Run(t.Context(), VirtualizorSpec(), []string{
		"--api-url", srv.URL, "--api-key", "vk", "--api-pass", "vp",
		"--ca-file", filepath.Join(dir, "missing.pem"), "-o", "validate-all",
	}, "v1.0.0", nil, &out, &errBuf); code != fencing.ExitError {
		t.Fatalf("validate-all with missing CA should fail: code=%d", code)
	}

	// monitor with --ca-file verifies TLS without needing --insecure=false and logs no warning.
	errBuf.Reset()
	if code := fencing.Run(t.Context(), VirtualizorSpec(), []string{
		"--api-url", srv.URL, "--api-key", "vk", "--api-pass", "vp",
		"--ca-file", goodCA, "-o", "monitor",
	}, "v1.0.0", nil, &out, &errBuf); code != fencing.ExitOK {
		t.Fatalf("monitor with good --ca-file failed: code=%d err=%q", code, errBuf.String())
	}
	if strings.Contains(strings.ToLower(errBuf.String()), "disabled") {
		t.Fatalf("unexpected TLS-disabled warning with --ca-file: %q", errBuf.String())
	}

	// monitor with wrong --ca-file fails closed.
	errBuf.Reset()
	if code := fencing.Run(t.Context(), VirtualizorSpec(), []string{
		"--api-url", srv.URL, "--api-key", "vk", "--api-pass", "vp",
		"--ca-file", wrongCA, "-o", "monitor",
	}, "v1.0.0", nil, &out, &errBuf); code != fencing.ExitError {
		t.Fatalf("monitor with wrong --ca-file should fail closed: code=%d", code)
	}
}
