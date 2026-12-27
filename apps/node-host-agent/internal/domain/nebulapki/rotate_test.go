package nebulapki

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	json "encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func b64Key32(fill byte) string {
	b := bytes.Repeat([]byte{fill}, 32)
	return base64.StdEncoding.EncodeToString(b)
}

func TestBuildDesiredSpecsAndValidation(t *testing.T) {
	defaults := map[string]any{
		"interdc_marker_base":     "172.29.0",
		"interdc_overlay_default": "nebula",
	}
	nodes := map[string]any{
		"datahub-ctrl-01": map[string]any{
			"name":         "datahub_controller_01",
			"ip":           "103.186.101.25",
			"marker_octet": 25,
			"hub":          true,
			"site":         "datahub",
			"nebula_key":   b64Key32(1),
		},
		"contabo-01": map[string]any{
			"name":       "contabo_01",
			"ip":         "147.93.159.10",
			"site":       "contabo",
			"hub":        true,
			"relay":      []any{map[string]any{"ip": "10.10.0.5"}},
			"nebula_key": b64Key32(2),
		},
		"tailscale-only": map[string]any{
			"name":       "ts_01",
			"ip":         "100.64.0.1",
			"overlay":    "tailscale",
			"nebula_key": b64Key32(3),
		},
	}

	specs, err := BuildDesiredSpecs(nodes, defaults)
	if err != nil {
		t.Fatalf("BuildDesiredSpecs: %v", err)
	}
	if len(specs) != 2 {
		t.Fatalf("len(specs) = %d, want 2 (skipped non-nebula)", len(specs))
	}
	if specs[0].Name != "contabo_01" || specs[0].Network != "172.29.0.10/24" {
		t.Fatalf("specs[0] = %+v", specs[0])
	}
	if !slices.Equal(specs[0].Groups, []string{"lighthouse", "relay", "site-contabo"}) {
		t.Fatalf("specs[0].Groups = %v", specs[0].Groups)
	}
	if !slices.Equal(specs[0].UnsafeNetworks, []string{"10.10.0.5/32", "147.93.159.10/32"}) {
		t.Fatalf("specs[0].UnsafeNetworks = %v", specs[0].UnsafeNetworks)
	}
	if specs[1].Name != "datahub_controller_01" || !slices.Equal(specs[1].Groups, []string{"lighthouse", "site-datahub"}) {
		t.Fatalf("specs[1] = %+v", specs[1])
	}

	// groups: null must derive default groups, whereas explicit groups: [] stays empty.
	nullVsEmpty := map[string]any{
		"null-groups": map[string]any{
			"name":       "null_01",
			"ip":         "103.186.101.30",
			"hub":        true,
			"site":       "datahub",
			"groups":     nil,
			"nebula_key": b64Key32(4),
		},
		"empty-groups": map[string]any{
			"name":       "empty_01",
			"ip":         "103.186.101.31",
			"hub":        true,
			"site":       "datahub",
			"groups":     []any{},
			"nebula_key": b64Key32(5),
		},
	}
	gSpecs, err := BuildDesiredSpecs(nullVsEmpty, defaults)
	if err != nil {
		t.Fatalf("BuildDesiredSpecs null/empty groups: %v", err)
	}
	if !slices.Equal(gSpecs[0].Groups, []string{}) {
		t.Fatalf("empty-groups got %v, want []", gSpecs[0].Groups)
	}
	if !slices.Equal(gSpecs[1].Groups, []string{"lighthouse", "site-datahub"}) {
		t.Fatalf("null-groups got %v, want [lighthouse site-datahub]", gSpecs[1].Groups)
	}

	// Missing nebula_key fails
	bad := map[string]any{"bad": map[string]any{"name": "bad_01", "ip": "1.2.3.4"}}
	if _, err := BuildDesiredSpecs(bad, defaults); err == nil {
		t.Fatal("expected error for missing nebula_key")
	}
}

func TestEnsureNebulaCertDownloadAndSHA256(t *testing.T) {
	// Place a fake nebula-cert on PATH to prove pinned URL+SHA256 always
	// takes precedence over an unverified $PATH binary.
	fakePathDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(fakePathDir, "nebula-cert"), []byte("#!/bin/sh\necho from-path\n"), 0o755)
	t.Setenv("PATH", fakePathDir)

	var tgzBuf bytes.Buffer
	gw := gzip.NewWriter(&tgzBuf)
	tw := tar.NewWriter(gw)
	binContent := []byte("#!/bin/sh\necho ok\n")
	_ = tw.WriteHeader(&tar.Header{Name: "nebula-cert", Mode: 0o755, Size: int64(len(binContent))})
	_, _ = tw.Write(binContent)
	_ = tw.Close()
	_ = gw.Close()
	tgzBytes := tgzBuf.Bytes()
	sum := sha256.Sum256(tgzBytes)
	goodSHA := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(tgzBytes)
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "bin", "nebula-cert")
	// Bad sha fails
	if _, err := EnsureNebulaCert(t.Context(), dst, map[string]any{
		"interdc_nebula_tgz_url":    srv.URL + "/nebula.tar.gz",
		"interdc_nebula_tgz_sha256": strings.Repeat("0", 64),
	}, srv.Client()); err == nil {
		t.Fatal("expected sha256 mismatch error")
	}

	// Good sha extracts
	got, err := EnsureNebulaCert(t.Context(), dst, map[string]any{
		"interdc_nebula_tgz_url":    srv.URL + "/nebula.tar.gz",
		"interdc_nebula_tgz_sha256": goodSHA,
	}, srv.Client())
	if err != nil || got != dst {
		t.Fatalf("EnsureNebulaCert = (%q, %v)", got, err)
	}
	b, _ := os.ReadFile(dst)
	if !bytes.Equal(b, binContent) {
		t.Fatalf("extracted binary mismatch")
	}
}

func makeFakeNebulaCertScript(t *testing.T, dir string, pubHex string, notAfter string) string {
	t.Helper()
	bin := filepath.Join(dir, "nebula-cert")
	script := fmt.Sprintf(`#!/bin/sh
cmd="$1"; shift
case "$cmd" in
  sign)
    out=""
    name=""
    nets=""
    unsafe=""
    groups=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -out-crt) out="$2"; shift 2 ;;
        -name) name="$2"; shift 2 ;;
        -networks) nets="$2"; shift 2 ;;
        -unsafe-networks) unsafe="$2"; shift 2 ;;
        -groups) groups="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    cat > "$out" <<EOF
{"publicKey":"%s","details":{"isCa":false,"name":"$name","networks":["$nets"],"unsafeNetworks":["$unsafe"],"groups":["$groups"],"notAfter":"%s"}}
EOF
    ;;
  verify)
    exit 0
    ;;
  print)
    path=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -path) path="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    cat "$path"
    ;;
  *)
    exit 1
    ;;
esac
`, pubHex, notAfter)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestRunRotationColdStartSignReuseAndExporter(t *testing.T) {
	now := time.Date(2026, 12, 3, 3, 15, 0, 0, time.UTC)
	notAfter := now.Add(90 * 24 * time.Hour).Format(time.RFC3339)
	pubRaw := bytes.Repeat([]byte{7}, 32)
	pubB64 := base64.StdEncoding.EncodeToString(pubRaw)
	pubHex := hex.EncodeToString(pubRaw)

	cs := fake.NewSimpleClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "nebula-cert-rotator-status", Namespace: "node-ops"},
		Data: map[string]string{
			"ca_present":             "1",
			"last_success_timestamp": "1700000123",
			"node_not_after_json":    `{"node_01":1707776123}`,
		},
	})

	// 1) Cold-start without CA preserves prior timestamps and exits cleanly
	var out bytes.Buffer
	err := RunRotation(t.Context(), RotateConfig{
		Namespace:       "node-ops",
		StatusConfigMap: "nebula-cert-rotator-status",
		CaCrtPath:       "/nonexistent/ca.crt",
		CaKeyPath:       "/nonexistent/ca.key",
		Kube:            cs,
		Out:             &out,
		ErrOut:          &out,
	})
	if err != nil {
		t.Fatalf("cold-start RunRotation failed: %v", err)
	}
	cm, _ := cs.CoreV1().ConfigMaps("node-ops").Get(t.Context(), "nebula-cert-rotator-status", metav1.GetOptions{})
	if cm.Data["ca_present"] != "0" || cm.Data["last_success_timestamp"] != "1700000123" || cm.Data["node_not_after_json"] != `{"node_01":1707776123}` {
		t.Fatalf("unexpected cold-start CM data: %+v", cm.Data)
	}

	// 2) Full rotation using YAML directly + fake nebula-cert binary
	work := t.TempDir()
	caCrt := filepath.Join(work, "ca.crt")
	caKey := filepath.Join(work, "ca.key")
	_ = os.WriteFile(caCrt, []byte("CA-CRT"), 0o600)
	_ = os.WriteFile(caKey, []byte("CA-KEY"), 0o600)

	nodesYAML := filepath.Join(work, "interdc_nodes.yaml")
	defaultsYAML := filepath.Join(work, "defaults.yaml")
	_ = os.WriteFile(nodesYAML, []byte(fmt.Sprintf(`
node-01:
  name: node_01
  ip: 10.0.0.10
  site: datahub
  nebula_key: %q
`, pubB64)), 0o644)
	_ = os.WriteFile(defaultsYAML, []byte("interdc_marker_base: 172.29.0\n"), 0o644)

	certBin := makeFakeNebulaCertScript(t, work, pubHex, notAfter)

	out.Reset()
	err = RunRotation(t.Context(), RotateConfig{
		Namespace:        "node-ops",
		SecretName:       "nebula-node-certs",
		StatusConfigMap:  "nebula-cert-rotator-status",
		CaCrtPath:        caCrt,
		CaKeyPath:        caKey,
		NodesYAMLPath:    nodesYAML,
		DefaultsYAMLPath: defaultsYAML,
		NebulaCertBin:    certBin,
		MinRemaining:     30 * 24 * time.Hour,
		Duration:         "2160h",
		Kube:             cs,
		Now:              func() time.Time { return now },
		Out:              &out,
		ErrOut:           &out,
	})
	if err != nil {
		t.Fatalf("RunRotation failed: %v\n%s", err, out.String())
	}

	sec, err := cs.CoreV1().Secrets("node-ops").Get(t.Context(), "nebula-node-certs", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Secret/nebula-node-certs missing: %v", err)
	}
	if sec.Annotations[pruneAnnotationKey] != "disabled" || string(sec.Data["nebula-ca.crt"]) != "CA-CRT" || len(sec.Data["nebula-node_01.crt"]) == 0 {
		t.Fatalf("unexpected Secret: %+v", sec)
	}
	cm, _ = cs.CoreV1().ConfigMaps("node-ops").Get(t.Context(), "nebula-cert-rotator-status", metav1.GetOptions{})
	var naMap map[string]int64
	if err := json.Unmarshal([]byte(cm.Data["node_not_after_json"]), &naMap); err != nil {
		t.Fatal(err)
	}
	if naMap["node_01"] != now.Add(90*24*time.Hour).Unix() || cm.Data["ca_present"] != "1" {
		t.Fatalf("unexpected rotator status CM: %+v", cm.Data)
	}

	// 3) Second run 1 day later reuses cert without re-signing
	out.Reset()
	err = RunRotation(t.Context(), RotateConfig{
		Namespace:        "node-ops",
		SecretName:       "nebula-node-certs",
		StatusConfigMap:  "nebula-cert-rotator-status",
		CaCrtPath:        caCrt,
		CaKeyPath:        caKey,
		NodesYAMLPath:    nodesYAML,
		DefaultsYAMLPath: defaultsYAML,
		NebulaCertBin:    certBin,
		MinRemaining:     30 * 24 * time.Hour,
		Duration:         "2160h",
		Kube:             cs,
		Now:              func() time.Time { return now.Add(24 * time.Hour) },
		Out:              &out,
		ErrOut:           &out,
	})
	if err != nil {
		t.Fatalf("second RunRotation failed: %v", err)
	}
	if !strings.Contains(out.String(), "Secret/nebula-node-certs unchanged (reused=1, total=1)") {
		t.Fatalf("expected cert reuse, got:\n%s", out.String())
	}

	// 4) Exporter computes dynamic remaining seconds
	exp := NewMetricsHandler(ExporterConfig{
		Namespace:       "node-ops",
		StatusConfigMap: "nebula-cert-rotator-status",
		Kube:            cs,
		Now:             func() time.Time { return now.Add(10 * 24 * time.Hour) },
	})
	if err := exp.RefreshOnce(t.Context()); err != nil {
		t.Fatalf("exporter RefreshOnce: %v", err)
	}
	srv := httptest.NewServer(exp.ServeMux())
	defer srv.Close()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/metrics", nil)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	wantRem := int64(80 * 24 * 3600)
	if !strings.Contains(string(body), fmt.Sprintf(`nebula_cert_expiry_seconds{node="node_01"} %d`, wantRem)) ||
		!strings.Contains(string(body), "nebula_cert_rotator_ca_present 1") {
		t.Fatalf("unexpected exporter metrics:\n%s", body)
	}
}

func TestBuildDesiredSpecsUnsafeNetworksBitsTieBreakAndLabelEscape(t *testing.T) {
	defaults := map[string]any{"interdc_marker_base": "172.29.0"}
	nodes := map[string]any{
		"n1": map[string]any{
			"name":       "node_01",
			"ip":         "147.93.159.10",
			"pod_cidr":   "10.242.11.5/24",
			"nebula_key": b64Key32(1),
			"relay":      []any{"10.0.0.0/24", "10.0.0.0/16", "10.0.0.0/8"},
		},
	}
	specs, err := BuildDesiredSpecs(nodes, defaults)
	if err != nil {
		t.Fatalf("BuildDesiredSpecs: %v", err)
	}
	want := []string{"10.0.0.0/8", "10.0.0.0/16", "10.0.0.0/24", "10.242.11.0/24", "147.93.159.10/32"}
	if !slices.Equal(specs[0].UnsafeNetworks, want) {
		t.Fatalf("UnsafeNetworks = %v, want %v", specs[0].UnsafeNetworks, want)
	}

	if _, err := BuildDesiredSpecs(map[string]any{
		"bad": map[string]any{
			"name":       "bad_01",
			"ip":         "147.93.159.11",
			"pod_cidr":   "0.0.0.0/0",
			"nebula_key": b64Key32(2),
		},
	}, defaults); err == nil {
		t.Fatalf("expected error for default pod_cidr 0.0.0.0/0")
	}

	out := RenderRotateMetrics(map[string]string{
		"ca_present":             "1",
		"last_success_timestamp": "1700000000",
		"node_not_after_json":    `{"bad\n\"node": 1700000100}`,
	}, time.Unix(1700000000, 0).UTC())
	if !strings.Contains(out, `nebula_cert_expiry_seconds{node="bad\n\"node"} 100`) {
		t.Fatalf("RenderRotateMetrics did not escape newline/quote in label:\n%s", out)
	}
}
