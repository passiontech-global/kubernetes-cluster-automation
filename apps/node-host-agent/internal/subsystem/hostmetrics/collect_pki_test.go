// collect_pki_test.go — PKI cert days-left series.

package hostmetrics

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

// --- collector tests: 2.4 PKI certs, A1 inotify, A2 zombie/cgroup, B4 MTU ---

// mkTestCertPEM generates a throwaway self-signed cert expiring at
// notAfter — enough for the pki-cert-days-left parse path.
func mkTestCertPEM(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl,
		&key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestPKICertDaysLeft(t *testing.T) {
	cfg, _ := fixture(t)
	pkiDir := cfg.PKICertPaths[0]
	if err := os.MkdirAll(pkiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(pkiDir, "ca.crt"),
		string(mkTestCertPEM(t, time.Now().Add(40*24*time.Hour))))
	testutil.WriteFile(t, filepath.Join(pkiDir, "notacert.key"), "PRIVATE KEY")
	c := New(cfg)
	got, ok := metricValue(t, c, "node_host_agent_pki_cert_days_left",
		map[string]string{"node": "node-a",
			"path": filepath.Join(pkiDir, "ca.crt")})
	if !ok {
		t.Fatal("pki_cert_days_left{ca.crt} absent")
	}
	if got < 39 || got > 41 {
		t.Fatalf("days_left=%v want ~40", got)
	}
	if _, ok := metricValue(t, c, "node_host_agent_pki_cert_days_left",
		map[string]string{"node": "node-a",
			"path": filepath.Join(pkiDir, "notacert.key")}); ok {
		t.Fatal("non-cert file must not emit a series")
	}
}

func TestPKICertDaysLeftStandaloneFile(t *testing.T) {
	cfg, _ := fixture(t)
	f := filepath.Join(t.TempDir(), "kubelet-client-current.pem")
	testutil.WriteFile(t, f, string(mkTestCertPEM(t, time.Now().Add(10*24*time.Hour))))
	cfg.PKICertPaths = []string{f}
	c := New(cfg)
	got, ok := metricValue(t, c, "node_host_agent_pki_cert_days_left",
		map[string]string{"node": "node-a", "path": f})
	if !ok || got < 9 || got > 11 {
		t.Fatalf("single-file PKI source: days=%v ok=%v want ~10", got, ok)
	}
}

// TestPKICertPathLabelLeadingSlash pins the {path} label shape:
// HostRoot="/" (standalone) must emit the SAME series a pod with
// HostRoot="/host" does — TrimPrefix would otherwise strip the
// leading slash and split the series by run mode.
func TestPKICertPathLabelLeadingSlash(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.HostRoot = "/"
	pkiDir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(pkiDir, "ca.crt"),
		string(mkTestCertPEM(t, time.Now().Add(40*24*time.Hour))))
	cfg.PKICertPaths = []string{pkiDir}
	c := New(cfg)
	want := filepath.Join(pkiDir, "ca.crt") // absolute, leading slash kept
	if _, ok := metricValue(t, c, "node_host_agent_pki_cert_days_left",
		map[string]string{"node": "node-a", "path": want}); !ok {
		t.Fatalf("series with path=%s absent — leading slash must be kept", want)
	}
}

// TestPKICertDaysLeftExpiredFloors: an expired cert's negative
// days-left must floor (−1.9d → −2), not truncate toward zero.
func TestPKICertDaysLeftExpiredFloors(t *testing.T) {
	cfg, _ := fixture(t)
	pkiDir := cfg.PKICertPaths[0]
	if err := os.MkdirAll(pkiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// ~45h past expiry → −1.875d.
	testutil.WriteFile(t, filepath.Join(pkiDir, "expired.crt"),
		string(mkTestCertPEM(t, time.Now().Add(-45*time.Hour))))
	c := New(cfg)
	got, ok := metricValue(t, c, "node_host_agent_pki_cert_days_left",
		map[string]string{"node": "node-a",
			"path": filepath.Join(pkiDir, "expired.crt")})
	if !ok || got != -2 {
		t.Fatalf("days_left=%v ok=%v want -2 (floor, not truncation)", got, ok)
	}
}

// --- sa-pub-key-fingerprint: sa.pub ServiceAccount signer-key fingerprint ---

// saPubHashOf returns the expected {sha256} label value for a file
// content — mirrors sha256FileHex so the label assertion is exact.
func saPubHashOf(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// metricFamilyAbsent gathers the collector once and reports whether
// the named family produced no series at all.
func metricFamilyAbsent(t *testing.T, c *Collector, name string) bool {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == name && len(mf.Metric) > 0 {
			return false
		}
	}
	return true
}

func TestSAPubFingerprintEmitsOnController(t *testing.T) {
	cfg, _ := fixture(t)
	testutil.WriteFile(t, cfg.K0sUnitFile, "[Unit]\n")
	saPub := filepath.Join(cfg.HostRoot, "var/lib/k0s/pki/sa.pub")
	testutil.WriteFile(t, saPub, "PUBKEY-BYTES-1")
	c := New(cfg)
	got, ok := metricValue(t, c, "node_k0s_sa_pub_fingerprint_hash",
		map[string]string{"node": "node-a",
			"sha256": saPubHashOf("PUBKEY-BYTES-1")})
	if !ok || got != 1 {
		t.Fatalf("fingerprint=%v ok=%v want 1", got, ok)
	}
	// A drifted file must change the fingerprint label — the whole
	// point of the series (cross-CP count_by(sha256)).
	testutil.WriteFile(t, saPub, "PUBKEY-BYTES-2")
	if _, ok := metricValue(t, c, "node_k0s_sa_pub_fingerprint_hash",
		map[string]string{"node": "node-a",
			"sha256": saPubHashOf("PUBKEY-BYTES-2")}); !ok {
		t.Fatal("drifted sa.pub fingerprint not exported")
	}
}

func TestSAPubFingerprintAbsentOnWorker(t *testing.T) {
	cfg, _ := fixture(t)
	// No k0scontroller unit file → worker → no series even though
	// the file exists on disk.
	testutil.WriteFile(t,
		filepath.Join(cfg.HostRoot, "var/lib/k0s/pki/sa.pub"), "PUBKEY-BYTES")
	c := New(cfg)
	if !metricFamilyAbsent(t, c, "node_k0s_sa_pub_fingerprint_hash") {
		t.Fatal("fingerprint emitted on a non-controller node")
	}
}

func TestSAPubFingerprintAbsentWhenFileMissing(t *testing.T) {
	cfg, _ := fixture(t)
	testutil.WriteFile(t, cfg.K0sUnitFile, "[Unit]\n")
	// Controller, but sa.pub is absent → no series, never a fake hash.
	c := New(cfg)
	if !metricFamilyAbsent(t, c, "node_k0s_sa_pub_fingerprint_hash") {
		t.Fatal("fingerprint emitted for a missing sa.pub")
	}
}

func TestFrontProxyCAFingerprintMetrics(t *testing.T) {
	t.Run("emits_and_updates_on_controller", func(t *testing.T) {
		cfg, _ := fixture(t)
		testutil.WriteFile(t, cfg.K0sUnitFile, "[Unit]\n")
		caPath := filepath.Join(cfg.HostRoot, "var/lib/k0s/pki/front-proxy-ca.crt")
		testutil.WriteFile(t, caPath, "FRONT-PROXY-CA-1")
		c := New(cfg)
		got, ok := metricValue(t, c, "node_k0s_front_proxy_ca_fingerprint_hash",
			map[string]string{"node": "node-a",
				"sha256": saPubHashOf("FRONT-PROXY-CA-1")})
		if !ok || got != 1 {
			t.Fatalf("fingerprint=%v ok=%v want 1", got, ok)
		}
		testutil.WriteFile(t, caPath, "FRONT-PROXY-CA-2")
		if _, ok := metricValue(t, c, "node_k0s_front_proxy_ca_fingerprint_hash",
			map[string]string{"node": "node-a",
				"sha256": saPubHashOf("FRONT-PROXY-CA-2")}); !ok {
			t.Fatal("drifted front-proxy-ca.crt fingerprint not exported")
		}
	})

	t.Run("absent_on_worker_or_missing_file", func(t *testing.T) {
		cfg, _ := fixture(t)
		testutil.WriteFile(t, filepath.Join(cfg.HostRoot, "var/lib/k0s/pki/front-proxy-ca.crt"), "FRONT-PROXY-CA")
		c := New(cfg)
		if !metricFamilyAbsent(t, c, "node_k0s_front_proxy_ca_fingerprint_hash") {
			t.Fatal("front-proxy CA fingerprint emitted on worker")
		}
		testutil.WriteFile(t, cfg.K0sUnitFile, "[Unit]\n")
		_ = os.Remove(filepath.Join(cfg.HostRoot, "var/lib/k0s/pki/front-proxy-ca.crt"))
		c = New(cfg)
		if !metricFamilyAbsent(t, c, "node_k0s_front_proxy_ca_fingerprint_hash") {
			t.Fatal("front-proxy CA fingerprint emitted when file missing")
		}
	})
}

// pemDaysLeft is the day math on pemMinNotAfter — production stopped
// carrying it as a helper (collectPKICerts folds (now-min)/86400
// inline after the cache lookup), so the floor semantics live here:
// math.Floor, not truncation — -1.9d must read -2, not -1, an
// already-expired cert rounding AWAY from zero like the positive
// side does toward it.
func pemDaysLeft(data []byte, now int64) (float64, bool) {
	min, ok := pemMinNotAfter(data)
	if !ok {
		return 0, false
	}
	return math.Floor(float64(min-now) / 86400), true
}

// TestPemDaysLeftNonCertBlockSurvives: a PEM bundle carrying a
// non-certificate block (a public key, truncated DER) must not kill
// the file — the earliest CERT still wins.
func TestPemDaysLeftNonCertBlockSurvives(t *testing.T) {
	now := time.Now().Unix()
	cert := mkTestCertPEM(t, time.Unix(now+10*86400, 0))
	junk := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: []byte("not a certificate"),
	})
	bundled := append(append([]byte{}, cert...), junk...)

	days, ok := pemDaysLeft(bundled, now)
	if !ok || days < 9 || days > 11 {
		t.Fatalf("bundled days=%v ok=%v want ~10 (junk block skipped)", days, ok)
	}
	if _, ok := pemDaysLeft(junk, now); ok {
		t.Fatal("a non-cert-only bundle parsed as a cert")
	}
}

// TestPKICertFilePathEntry: a PKICertPaths entry naming a FILE (not
// a dir) is taken as-is, and the path label strips the HostRoot
// prefix like the dir-walk entries do.
func TestPKICertFilePathEntry(t *testing.T) {
	cfg, _ := fixture(t)
	now := time.Now()
	root := t.TempDir()
	certFile := filepath.Join(root, "etc", "kubernetes", "pki", "apiserver.crt")
	if err := os.MkdirAll(filepath.Dir(certFile), 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, certFile, string(mkTestCertPEM(t, now.Add(30*24*time.Hour))))
	cfg.PKICertPaths = []string{certFile}
	cfg.HostRoot = root
	c := New(cfg)

	want := "/etc/kubernetes/pki/apiserver.crt"
	v, ok := metricValue(t, c, "node_host_agent_pki_cert_days_left",
		map[string]string{"node": "node-a", "path": want})
	if !ok {
		t.Fatalf("file-entry series absent (want path=%s)", want)
	}
	if v < 29 || v > 31 {
		t.Fatalf("file-entry days=%v want ~30", v)
	}
}

// TestPKICertDefaultKubeletServerPath verifies Wave 4 #4: when
// PKICertPaths uses defaultPKIHostPaths (nil before New),
// kubelet-server-current.pem under HostRoot emits
// node_host_agent_pki_cert_days_left with the HostRoot-stripped path,
// and skips cleanly with zero series when absent.
func TestPKICertDefaultKubeletServerPath(t *testing.T) {
	// Present: emits node_host_agent_pki_cert_days_left with path="/var/lib/k0s/kubelet/pki/kubelet-server-current.pem".
	cfg, _ := fixture(t)
	cfg.PKICertPaths = nil
	srvPEM := filepath.Join(cfg.HostRoot, "var/lib/k0s/kubelet/pki/kubelet-server-current.pem")
	testutil.WriteFile(t, srvPEM, string(mkTestCertPEM(t, time.Now().Add(25*24*time.Hour))))
	c := New(cfg)
	wantPath := "/var/lib/k0s/kubelet/pki/kubelet-server-current.pem"
	v, ok := metricValue(t, c, "node_host_agent_pki_cert_days_left",
		map[string]string{"node": "node-a", "path": wantPath})
	if !ok {
		t.Fatalf("default kubelet-server-current.pem series absent (want path=%s)", wantPath)
	}
	if v < 24 || v > 26 {
		t.Fatalf("kubelet-server-current.pem days=%v want ~25", v)
	}

	// Absent: skips cleanly without emitting any fake series.
	cfgAbsent, _ := fixture(t)
	cfgAbsent.PKICertPaths = nil
	cAbsent := New(cfgAbsent)
	if !metricFamilyAbsent(t, cAbsent, "node_host_agent_pki_cert_days_left") {
		t.Fatal("expected no pki_cert_days_left series when default PKI paths are absent")
	}
}

func TestPKISha256StatCacheReusesAndInvalidates(t *testing.T) {
	cfg, _ := fixture(t)
	testutil.WriteFile(t, cfg.K0sUnitFile, "[Unit]\n")
	saPath := filepath.Join(cfg.HostRoot, "var/lib/k0s/pki/sa.pub")
	caPath := filepath.Join(cfg.HostRoot, "var/lib/k0s/pki/front-proxy-ca.crt")

	saInitial := "SA-PUB-ORIGINAL1"
	caInitial := "FRONT-PROXY-CA-1"
	testutil.WriteFile(t, saPath, saInitial)
	testutil.WriteFile(t, caPath, caInitial)
	saInfo, err := os.Stat(saPath)
	if err != nil {
		t.Fatal(err)
	}
	caInfo, err := os.Stat(caPath)
	if err != nil {
		t.Fatal(err)
	}

	c := New(cfg)
	if _, ok := metricValue(t, c, "node_k0s_sa_pub_fingerprint_hash",
		map[string]string{"node": "node-a", "sha256": saPubHashOf(saInitial)}); !ok {
		t.Fatal("initial sa.pub fingerprint missing")
	}
	if _, ok := metricValue(t, c, "node_k0s_front_proxy_ca_fingerprint_hash",
		map[string]string{"node": "node-a", "sha256": saPubHashOf(caInitial)}); !ok {
		t.Fatal("initial front-proxy-ca.crt fingerprint missing")
	}

	// Overwrite with identical size and original mtime (wait: keep same inode via O_WRONLY|O_TRUNC)
	// so the stat key (dev, ino, size, mtime_nsec) matches -> cached sha256 must be returned.
	overwriteInPlace := func(p, content string, mtime time.Time) {
		f, oerr := os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0o600)
		if oerr != nil {
			t.Fatal(oerr)
		}
		if _, werr := f.WriteString(content); werr != nil {
			_ = f.Close()
			t.Fatal(werr)
		}
		if cerr := f.Close(); cerr != nil {
			t.Fatal(cerr)
		}
		if terr := os.Chtimes(p, mtime, mtime); terr != nil {
			t.Fatal(terr)
		}
	}
	overwriteInPlace(saPath, "SA-PUB-SAMELEN-X", saInfo.ModTime())
	overwriteInPlace(caPath, "FRONT-PROXY-CA-X", caInfo.ModTime())

	if _, ok := metricValue(t, c, "node_k0s_sa_pub_fingerprint_hash",
		map[string]string{"node": "node-a", "sha256": saPubHashOf(saInitial)}); !ok {
		t.Fatal("expected sa.pub stat cache hit on matching (dev,ino,size,mtime)")
	}
	if _, ok := metricValue(t, c, "node_k0s_front_proxy_ca_fingerprint_hash",
		map[string]string{"node": "node-a", "sha256": saPubHashOf(caInitial)}); !ok {
		t.Fatal("expected front-proxy-ca.crt stat cache hit on matching (dev,ino,size,mtime)")
	}

	// Now change size & mtime -> cache invalidates and recomputes sha256.
	saNext := "SA-PUB-ROTATED-NEW"
	caNext := "FRONT-PROXY-CA-NEW"
	testutil.WriteFile(t, saPath, saNext)
	testutil.WriteFile(t, caPath, caNext)
	if _, ok := metricValue(t, c, "node_k0s_sa_pub_fingerprint_hash",
		map[string]string{"node": "node-a", "sha256": saPubHashOf(saNext)}); !ok {
		t.Fatal("expected updated sa.pub fingerprint after stat invalidation")
	}
	if _, ok := metricValue(t, c, "node_k0s_front_proxy_ca_fingerprint_hash",
		map[string]string{"node": "node-a", "sha256": saPubHashOf(caNext)}); !ok {
		t.Fatal("expected updated front-proxy-ca.crt fingerprint after stat invalidation")
	}
}

func TestPKIHashHelpConstantsMatchDomainsAndTextfile(t *testing.T) {
	if SAPubHashHelp == "" || FrontProxyCAHashHelp == "" {
		t.Fatal("exported PKI HELP constants must be non-empty")
	}
	if got := descMetaTable[descSAPubHash].help; got != SAPubHashHelp {
		t.Fatalf("descMetaTable[descSAPubHash].help = %q, want %q", got, SAPubHashHelp)
	}
	if got := descMetaTable[descFrontProxyCAHash].help; got != FrontProxyCAHashHelp {
		t.Fatalf("descMetaTable[descFrontProxyCAHash].help = %q, want %q", got, FrontProxyCAHashHelp)
	}
	if !strings.Contains(descSAPubHash.String(), SAPubHashHelp) {
		t.Fatalf("descSAPubHash = %q missing SAPubHashHelp", descSAPubHash.String())
	}
	if !strings.Contains(descFrontProxyCAHash.String(), FrontProxyCAHashHelp) {
		t.Fatalf("descFrontProxyCAHash = %q missing FrontProxyCAHashHelp", descFrontProxyCAHash.String())
	}
}
