// collect_pki.go — on-disk PKI cert expiry (2.4): days-left per
// *.crt/*.pem under the k0s/kine PKI dirs, plus the sa-pub-key-fingerprint
// ServiceAccount token signer key fingerprint (sa.pub SHA-256) on
// control-plane nodes. Split out of hostmetrics.go.
package hostmetrics

import (
	"crypto/x509"
	"encoding/pem"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
)

// defaultPKIHostPaths are the PKI sources scanned for *.crt/*.pem —
// host-relative, joined under HostRoot: the k0s apiserver+etcd cert
// dirs, the kubelet client+server bundles (single files), and the kine
// etcd-pki dir on standalone DB VMs.
var defaultPKIHostPaths = []string{
	"var/lib/k0s/pki",
	"var/lib/k0s/pki/etcd",
	"var/lib/k0s/kubelet/pki/kubelet-client-current.pem",
	"etc/kine/pki",
	"var/lib/k0s/kubelet/pki/kubelet-server-current.pem",
}

// --- 2.4: on-disk PKI cert expiry ---

var descPKIDays = prometheus.NewDesc(
	"node_host_agent_pki_cert_days_left",
	"Days until the earliest notAfter of the on-disk PKI cert at this path (emitted only when a cert parses).",
	[]string{"node", "path"}, nil)

// defaultSAPubHostPath is the sa.pub path relative to HostRoot —
// the ServiceAccount token signer public key every control-plane
// node must share byte-for-byte (sa-pub-key-fingerprint).
const defaultSAPubHostPath = "var/lib/k0s/pki/sa.pub"

// defaultFrontProxyCAHostPath is the front-proxy-ca.crt path relative to HostRoot.
const defaultFrontProxyCAHostPath = "var/lib/k0s/pki/front-proxy-ca.crt"

// saPubHashHelp is the HELP text shared with the controllerhygiene
// textfile writer — the textfile collector rejects a family whose
// HELP lines disagree across .prom files, so both emitters must
// carry the identical sentence.
const saPubHashHelp = "SHA-256 fingerprint of the k0s ServiceAccount " +
	"token signer public key (sa.pub) — a differing hash across " +
	"control-plane nodes is signer key skew (TokenRequest 401s)."

// frontProxyCAHashHelp matches controllerhygiene/pki so node_exporter
// textfile collector never sees conflicting HELP strings.
const frontProxyCAHashHelp = "SHA-256 fingerprint of the k0s front-proxy " +
	"CA certificate (front-proxy-ca.crt) — a differing hash across " +
	"control-plane nodes indicates aggregation CA skew."

var descSAPubHash = prometheus.NewDesc(
	"node_k0s_sa_pub_fingerprint_hash",
	saPubHashHelp,
	[]string{"node", "sha256"}, nil)

var descFrontProxyCAHash = prometheus.NewDesc(
	"node_k0s_front_proxy_ca_fingerprint_hash",
	frontProxyCAHashHelp,
	[]string{"node", "sha256"}, nil)

// collectSAPubFingerprint emits node_k0s_sa_pub_fingerprint_hash on
// control-plane nodes — sa-pub-key-fingerprint: when one CP node's sa.pub diverges
// (rotation not propagated, or the file never reloaded), tokens the
// TokenRequest API mints there 401 on the other apiservers (~33/66%
// of requests behind the CP load balancer). The hash rides a label
// so `count by (sha256)` across nodes exposes the skew directly.
// Same emission policy as collectK0sDrift: gated on the
// k0scontroller unit file, absent (no series) when the file can't
// be read — never a fabricated value.
func (c *Collector) collectSAPubFingerprint(ch chan<- prometheus.Metric) {
	if _, err := os.Stat(c.cfg.K0sUnitFile); err != nil {
		return // not a k0s controller → no series
	}
	// sa.pub is hashed whole (not parsed), memoized by FD stat key: a
	// drifted file changes dev/ino/size/mtime_nsec while scrapes skip
	// repeated reads and hashing.
	sum, err := procfs.Sha256Cached(&c.pkiHashes, filepath.Join(
		c.cfg.HostRoot, defaultSAPubHostPath))
	if err != nil {
		return
	}
	ch <- prometheus.MustNewConstMetric(descSAPubHash,
		prometheus.GaugeValue, 1, c.cfg.NodeName, sum)
}

func (c *Collector) collectFrontProxyCAFingerprint(ch chan<- prometheus.Metric) {
	if _, err := os.Stat(c.cfg.K0sUnitFile); err != nil {
		return // not a k0s controller → no series
	}
	sum, err := procfs.Sha256Cached(&c.pkiHashes, filepath.Join(
		c.cfg.HostRoot, defaultFrontProxyCAHostPath))
	if err != nil {
		return
	}
	ch <- prometheus.MustNewConstMetric(descFrontProxyCAHash,
		prometheus.GaugeValue, 1, c.cfg.NodeName, sum)
}

// pkiCertFiles expands one PKICertPaths entry: a directory yields
// its *.crt/*.pem children one level deep, a regular file is taken
// as-is.
func pkiCertFiles(path string) []string {
	fi, err := os.Stat(path)
	if err != nil {
		return nil
	}
	if !fi.IsDir() {
		return []string{path}
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if n := e.Name(); strings.HasSuffix(n, ".crt") || strings.HasSuffix(n, ".pem") {
			files = append(files, filepath.Join(path, n))
		}
	}
	slices.Sort(files)
	return files
}

// pemMinNotAfter returns the EARLIEST notAfter (unix seconds) of any
// cert block in the PEM data — a bundle file exports its worst
// member. ok=false when no block parses. Split out so the stat-key
// cache can memoize the expensive x509 walk and leave only the cheap
// day math (now-min)/86400 per scrape; the day-math floor semantics
// are pinned by the test-side pemDaysLeft helper.
func pemMinNotAfter(data []byte) (int64, bool) {
	var min time.Time
	ok := false
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			continue // a non-cert PEM block must not kill the file
		}
		if !ok || cert.NotAfter.Before(min) {
			min, ok = cert.NotAfter, true
		}
	}
	if !ok {
		return 0, false
	}
	return min.Unix(), true
}

// collectPKICerts emits days-left per cert file — absent when no
// cert under the source parses (same no-fake-0 rule as the nebula
// cert gauge). The path label strips the HostRoot mount prefix so
// pods and standalone hosts emit identical series.
func (c *Collector) collectPKICerts(ch chan<- prometheus.Metric) {
	now := c.cfg.Clock.Now().Unix()
	for _, src := range c.cfg.PKICertPaths {
		for _, f := range pkiCertFiles(src) {
			// Stat-key cache: the PEM+x509 walk only re-runs when the
			// file's dev/ino/size/mtime fingerprint moves — certs are
			// rewritten ~yearly, scrapes land every 15s.
			min, ok := c.certs.get(f, pemMinNotAfter)
			if !ok {
				continue
			}
			// math.Floor, not truncation: -1.9d must read -2, not -1 —
			// an already-expired cert rounds AWAY from zero like the
			// positive side does toward it.
			days := math.Floor(float64(min-now) / 86400)
			// Keep the leading slash: HostRoot="/" strips it while
			// HostRoot="/host" leaves it — the label must read
			// identically on pods and standalone hosts.
			label := strings.TrimPrefix(f, c.cfg.HostRoot)
			if !strings.HasPrefix(label, "/") {
				label = "/" + label
			}
			ch <- prometheus.MustNewConstMetric(descPKIDays,
				prometheus.GaugeValue, days, c.cfg.NodeName, label)
		}
	}
	// sa-pub-key-fingerprint: the sa.pub fingerprint rides the pki domain — same
	// PKI surface, same control-plane-only emission policy.
	c.collectSAPubFingerprint(ch)
	// P0-4: front-proxy CA SHA-256 fingerprint skew export.
	c.collectFrontProxyCAFingerprint(ch)
}
