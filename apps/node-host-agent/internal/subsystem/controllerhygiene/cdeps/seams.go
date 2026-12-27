// seams.go — the Seams test-seam surface, grouped by concern
// (wdeps.Seams parity). The fields used to be unexported
// Config.xxxFn slots; they promote now so the domain test packages
// (external package X_test files driving a full Hygiene through the
// cdepstest fixture) can re-stub them after New. Field names keep
// the old xxxFn names capitalised and every default is the same
// nil → production impl the flat applyDefaults filled — only the
// organization moved.
//
// The seam surface stays LOW-LEVEL on purpose: a field that only
// composed a lower seam with parsing was deleted rather than
// re-stubbed. The rv LIST probe rides the injected Config.HTTPClient
// seam through Deps.ListRV (no ListRVFn), and the six
// journalctl/systemctl/ss wrappers collapsed into the single
// HostExecFn — the named Deps helpers (journalRead/journalAnyRead
// in journal.go, Restart/UnitProp/UnitActiveState/SSKill in
// exec.go) build argv + parse, the seam does the I/O.
package cdeps

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/etcdmaint"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/eventpurge"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/probee"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/sdnotify"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// Probe holds the evidence-read seams — every call that fetches a
// verdict or body over the network/TLS: the any-code liveness GET,
// the pg-wire probe, the KCM/scheduler healthz and metrics reads,
// and the presented-cert TLS dial. (The rv LIST probe has no func
// field — it is the injected Config.HTTPClient seam plus the
// ?resourceVersion= parse, consumed as Deps.ListRV.)
type Probe struct {
	// ProbeFn reports whether url answers ANY HTTP code — the
	// "apiserver event loop alive" verdict (curl -s -o /dev/null
	// parity). nil → probee.HTTPAnyCode at Feeder.ProbeTO.
	ProbeFn func(ctx context.Context, url string) bool
	// PgWireFn is the kine-DB dead-fallback probe — lib.sh
	// pg_wire_ok parity. nil → PGWireOK.
	PgWireFn func(ctx context.Context, hostport string) bool
	// CPHealthFn is the KCM/scheduler healthz probe: true on a 2xx
	// response. nil → probee.HTTP2xx.
	CPHealthFn func(ctx context.Context, url string) bool
	// KCMMetricsFn fetches the KCM /metrics body (leader-without-
	// workers evidence). nil → probee.HTTPBodyInsecure.
	KCMMetricsFn func(ctx context.Context, url string) (string, error)
	// TLSCertFn returns the leaf certificate a TLS listener
	// presents. nil → tlsDialCert (InsecureSkipVerify — only the
	// presented cert is wanted, chain trust is irrelevant).
	TLSCertFn func(ctx context.Context, addr string) (*x509.Certificate, error)
	// KMSProbeFn probes a KMSv2 gRPC Unix socket with a bounded
	// non-blocking connect + HTTP/2 preface exchange. nil →
	// probeKMSv2Socket.
	KMSProbeFn func(ctx context.Context, sockPath string) error
	// HAProxyDialFn dials the local api-local-lb HAProxy admin UNIX
	// socket for ccm-lease-loss enforce drains/recovery. nil →
	// net.Dialer{Timeout: 5s}.DialContext(ctx, "unix", path).
	HAProxyDialFn func(ctx context.Context, sockPath string) (net.Conn, error)
}

// Host holds the host-primitive seams — the calls that touch the
// host itself rather than a remote endpoint: sleeps, signals, the
// sd_notify datagram and the ONE exec transport every
// journalctl/systemctl/ss call shares. The per-command wrappers
// that used to be seams (journal reads, prop/is-active/restart,
// `ss -K`) are Deps methods now — they only built fixed argv and
// trimmed output, so stubbing the single exec seam underneath
// covers them identically.
type Host struct {
	SleepFn func(d time.Duration)
	KillFn  func(pid int, sig syscall.Signal) error
	// HostExecFn runs `name args...` on the host through the shared
	// systemd client — the single exec seam behind every
	// journalctl/systemctl/ss call the checks make. combined folds
	// stderr into the returned output (journald's own diagnostics
	// — "No journal files were found." — live there); budget >0 is
	// the per-call ExecBounded override (the remediate `timeout 90`
	// parity), <=0 keeps the client's Config.Timeout. nil →
	// hostExecCtxBounded, which nsenter-wraps to host PID 1's
	// namespaces inside the DaemonSet and prefixes argv with the
	// `env -u NOTIFY_SOCKET -u WATCHDOG_* --` scrub.
	HostExecFn func(ctx context.Context, combined bool,
		budget time.Duration, name string, args ...string) (string, error)
	// SockDestroyFn kills connected sockets by sport in the host
	// netns — the netlinkx SOCK_DESTROY path that replaced the
	// `ss -K` fork (no ss binary needed in the agent image). nil →
	// netlinkx.DestroyConnectedBySport(1, port): pid 1 is host init
	// under hostPID:true in the DaemonSet and plain /proc
	// standalone.
	SockDestroyFn func(port uint16) (int, error)
	NotifyFn      func(msg string) error
	// StatFSFn returns (free, total) bytes of the filesystem holding
	// path — the etcdguard pre-maintenance snapshot headroom gate
	// reads it (the kine backup verifier has the same gate shape over
	// kdeps.StatFSFn). nil → statfsFreeBytes.
	StatFSFn func(path string) (freeBytes, totalBytes int64, err error)
}

// Etcd holds the etcdguard seams — the etcdctl probe exec and the
// two domain libs the remediation drives.
type Etcd struct {
	// EtcdctlFn runs `<K0sDir>/bin/etcdctl <certs> <args>` — the
	// etcdguard probe seam (default adds the apiserver-etcd-client
	// cert triple + --endpoints + --command-timeout and execs
	// container-side through hostexec.Run; stdout-only — stderr
	// captured separately so -w json parses).
	EtcdctlFn func(ctx context.Context, args ...string) ([]byte, error)
	// EvpurgeRunFn / EtcdRescueFn are the guard's remediation seams —
	// nil → eventpurge.Run / etcdmaint.Run.
	EvpurgeRunFn func(ctx context.Context, cfg eventpurge.Config,
		cutoff time.Time, out io.Writer) error
	EtcdRescueFn func(ctx context.Context, cfg etcdmaint.Config,
		out io.Writer) error
	// EtcdMetricsFn fetches the local etcd /metrics body (WAL fsync
	// histogram buckets & leader changes). nil → HTTPBodyStreamInsecure.
	EtcdMetricsFn func(ctx context.Context, url string) (string, error)
	// PeerDialFn optionally measures TCP dial RTT to a peer address
	// (host:2380). nil → net.Dialer TCP dial.
	PeerDialFn func(ctx context.Context, addr string) (time.Duration, error)
}

// Seams groups the injectable test-seam funcs. Every one has a
// production default filled by ApplyDefaults; tests re-stub them on
// the live Hygiene after New.
//
// The three concern groups are EMBEDDED rather than named fields and
// Seams itself is embedded in Config, so every access path resolves
// to the same storage: the explicit d.Cfg.Seams.<Group>.<name>, the
// promoted d.Cfg.Seams.<name> and the flat d.Cfg.<name> the checks
// use. Field names are unique across the groups, so promotion stays
// unambiguous.
type Seams struct {
	// Probe — HTTP/pg-wire/TLS evidence reads.
	Probe
	// Host — signals, sleeps, the one host-exec seam, sd_notify.
	Host
	// Etcd — etcdctl + the evpurge/rescue domain libs.
	Etcd
}

// applyDefaults fills the production implementations of every test
// seam — same nil → default logic and order the flat pass had (the
// exec closure captures c.Systemd up front; the probe defaults read
// their knobs lazily at call time).
func (s *Seams) applyDefaults(c *Config) {
	if c.Clock == nil {
		c.Clock = timex.NewCell(nil)
	}
	if s.SleepFn == nil {
		s.SleepFn = time.Sleep
	}
	if s.KillFn == nil {
		s.KillFn = func(pid int, sig syscall.Signal) error {
			return syscall.Kill(pid, sig)
		}
	}
	hx := c.HostExec
	if s.HostExecFn == nil {
		// Every journalctl/host binary call lands here — the env scrub
		// lives inside hostexec.Config.ScrubSystemdEnv.
		s.HostExecFn = func(ctx context.Context, combined bool,
			budget time.Duration, name string, args ...string) (string, error) {
			return hostExecCtxBounded(ctx, hx, combined, budget,
				name, args...)
		}
	}
	if s.SockDestroyFn == nil {
		s.SockDestroyFn = func(port uint16) (int, error) {
			return netlinkx.DestroyConnectedBySport(1, port)
		}
	}
	if s.PgWireFn == nil {
		s.PgWireFn = PGWireOK
	}
	if s.NotifyFn == nil && c.Feeder.NotifySocket != "" {
		sock := c.Feeder.NotifySocket
		s.NotifyFn = func(msg string) error {
			// Avoid colliding WATCHDOG=1 writes with agent/sdnotify.go when
			// standalone mode already claimed NOTIFY_SOCKET for the agent's
			// own systemd unit; return nil so the feeder keeps probing the
			// local apiserver and running inline RunRemediate.
			if sdnotify.IsProcessOwned(sock) {
				return nil
			}
			return sdNotify(sock, msg)
		}
	}
	if s.StatFSFn == nil {
		s.StatFSFn = statfsFreeBytes
	}
	if s.ProbeFn == nil {
		to := c.Feeder.ProbeTO
		s.ProbeFn = func(ctx context.Context, url string) bool {
			return probee.HTTPAnyCode(ctx, url, to)
		}
	}
	if s.EtcdctlFn == nil {
		k0sDir, endpoint := c.K0sDir, c.EtcdGuard.Endpoint
		bin := filepath.Join(k0sDir, "bin", "etcdctl")
		certArgs := []string{
			// The apiserver's etcd client certs — the same triple
			// rescue-etcd.sh uses (not the etcd server certs).
			"--cacert=" + filepath.Join(k0sDir, "pki", "etcd", "ca.crt"),
			"--cert=" + filepath.Join(k0sDir, "pki", "apiserver-etcd-client.crt"),
			"--key=" + filepath.Join(k0sDir, "pki", "apiserver-etcd-client.key"),
			"--endpoints=" + endpoint,
			"--command-timeout=" + etcdctlCmdTimeout,
		}
		s.EtcdctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
			argv := append(append([]string{bin}, certArgs...), args...)
			cctx, cancel := context.WithTimeout(ctx, defaultEtcdctlBudget)
			defer cancel()
			// Deliberately container-side via hostexec.Run, NOT the
			// nsenter-wrapped Config seam: bin is a hostPath-prefixed
			// path (<hostRoot>/var/lib/k0s/bin/etcdctl) that only
			// exists in the pod's mount view — an nsenter -m wrap
			// would look for "/host/..." on the host fs where it
			// does not exist. The endpoint is loopback, reachable
			// because the DaemonSet is hostNetwork. etcdctl >=3.7
			// warns "unrecognized environment variable ETCDCTL_API"
			// on stderr — v3 is the default API anyway — so stderr
			// stays a separate stream: -w json output must parse;
			// a combined capture would poison the payload.
			out, serr, err := hostexec.Run(cctx, argv, "")
			if err != nil {
				return []byte(out), fmt.Errorf("%w: %s", err,
					strings.TrimSpace(serr))
			}
			return []byte(out), nil
		}
	}
	if s.EvpurgeRunFn == nil {
		s.EvpurgeRunFn = eventpurge.Run
	}
	if s.EtcdRescueFn == nil {
		s.EtcdRescueFn = etcdmaint.Run
	}
	if s.EtcdMetricsFn == nil {
		// k0s embedded etcd exposes /metrics on its mTLS client port
		// :2379 — the scrape needs the apiserver's etcd client cert (the
		// same triple etcdctl uses). When the certs are absent (kine host
		// or standalone) fall back to the insecure probe so the URL knob
		// still works for a plaintext endpoint. The client is resolved
		// LAZILY per call: at agent boot k0scontroller may not have
		// finished writing the PKI triple yet — building it here once
		// would pin the scrape to the insecure fallback forever.
		metricsClient := lazyEtcdMetricsClient(c.K0sDir)
		s.EtcdMetricsFn = func(ctx context.Context, url string) (string, error) {
			if client := metricsClient(); client != nil {
				return probee.HTTPBodyStreamInsecure(ctx, url, 5*time.Second,
					keepEtcdMetricsLine, 2<<20, client)
			}
			return probee.HTTPBodyStreamInsecure(ctx, url, 5*time.Second,
				keepEtcdMetricsLine, 2<<20)
		}
	}
	if s.CPHealthFn == nil {
		s.CPHealthFn = func(ctx context.Context, url string) bool {
			return probee.HTTP2xx(ctx, url, 5*time.Second)
		}
	}
	if s.KCMMetricsFn == nil {
		s.KCMMetricsFn = func(ctx context.Context, url string) (string, error) {
			// Streamed with the same 4 MiB bound the old whole-body
			// cap carried — now a kept-lines budget, so a huge KCM
			// scrape with tiny workqueue families parses instead of
			// erroring the probe away.
			return probee.HTTPBodyStreamInsecure(ctx, url, 8*time.Second,
				keepKCMetricsLine, 4<<20)
		}
	}
	if s.TLSCertFn == nil {
		s.TLSCertFn = tlsDialCert
	}
	if s.KMSProbeFn == nil {
		s.KMSProbeFn = probeKMSv2Socket
	}
}

// kcmMetricsPrefixes are the exposition families the two
// KCMMetricsFn consumers switch on — leader_election_master_status +
// the workqueue trio (cp_freeze_heal's kcmLeaderRe/kcmWorkqueueRe
// stall snapshot) and the konnectivity ready-backends gauge
// (konnectivity_heal's konnReadyMetric; the literal lives here
// because apiserver imports cdeps, never the reverse). A multi-MiB
// KCM scrape collapses to these lines before it becomes a string.
// Keeping a few same-prefix non-sample lines is parse-safe: the
// regexes anchor and demand a value, and HELP/TYPE never matched
// them.
var kcmMetricsPrefixes = [][]byte{
	[]byte("leader_election_master_status"),
	[]byte("workqueue_depth"),
	[]byte("workqueue_adds_total"),
	[]byte("workqueue_retries_total"),
	[]byte("konnectivity_network_proxy_server_ready_backend_connections"),
	[]byte("go_goroutines"),
}

// keepKCMetricsLine is the KCMMetricsFn stream filter. The prefix
// test runs on the leading-whitespace-trimmed line — the konn
// parser trims before matching, so a (never-in-exposition) padded
// line must survive the filter to reach it, while the kcm regexes'
// ^ anchors simply fail on the re-joined padded line exactly as
// they did on the full body.
func keepKCMetricsLine(ln []byte) bool {
	trimmed := bytes.TrimLeft(ln, " \t")
	for _, p := range kcmMetricsPrefixes {
		if bytes.HasPrefix(trimmed, p) {
			return true
		}
	}
	return false
}

var etcdMetricsPrefixes = [][]byte{
	[]byte("etcd_disk_wal_fsync_duration_seconds_bucket"),
	[]byte("etcd_server_leader_changes_seen_total"),
	[]byte("etcd_mvcc_db_compaction_pause_duration_"),
	[]byte("etcd_debugging_mvcc_db_compaction_pause_duration_"),
	[]byte("etcd_debugging_mvcc_db_compaction_keys_total"),
	[]byte("etcd_mvcc_db_compaction_keys_total"),
}

func keepEtcdMetricsLine(ln []byte) bool {
	trimmed := bytes.TrimLeft(ln, " \t")
	for _, p := range etcdMetricsPrefixes {
		if bytes.HasPrefix(trimmed, p) {
			return true
		}
	}
	return false
}

// lazyEtcdMetricsClient returns a resolver that caches the first mTLS
// client it can build and keeps RETRYING on every call while certs are
// still missing/unreadable. At agent startup k0scontroller may not
// have written the apiserver-etcd-client triple yet; resolving it once
// in applyDefaults would fall back to the insecure probe for the whole
// process lifetime. Caching the first success still keeps one pooled
// transport per agent (the per-handshake cert reload lives inside
// etcdMetricsClient's GetClientCertificate).
func lazyEtcdMetricsClient(k0sDir string) func() *http.Client {
	var mu sync.Mutex
	var client *http.Client
	return func() *http.Client {
		mu.Lock()
		defer mu.Unlock()
		if client == nil {
			client = etcdMetricsClient(k0sDir)
		}
		return client
	}
}

// etcdMetricsClient builds the mTLS HTTP client for the k0s embedded-etcd
// :2379 /metrics scrape. It uses the same apiserver-etcd-client cert/key
// triple etcdctl does; a missing/unreadable triple returns nil so the
// caller falls back to the plain insecure probe (kine hosts, tests).
//
// The client cert is loaded LAZILY through GetClientCertificate on every
// handshake, not just once at construction: k0s rotates
// apiserver-etcd-client.{crt,key} on disk, and a static Certificates slice
// would keep presenting the stale pair and fail every scrape until the
// agent restarted. The last good pair is kept across a transient read
// failure so an atomic-replace rotation cannot fail the scrape mid-write.
func etcdMetricsClient(k0sDir string) *http.Client {
	if k0sDir == "" {
		return nil
	}
	certFile := filepath.Join(k0sDir, "pki", "apiserver-etcd-client.crt")
	keyFile := filepath.Join(k0sDir, "pki", "apiserver-etcd-client.key")
	caFile := filepath.Join(k0sDir, "pki", "etcd", "ca.crt")
	// Prove the triple is usable at startup; a missing one means a kine host
	// or standalone target, which must keep the insecure fallback.
	initial, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil
	}
	var mu sync.Mutex
	current := initial
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := tls.LoadX509KeyPair(certFile, keyFile)
			if err != nil {
				mu.Lock()
				lastGood := current
				mu.Unlock()
				return &lastGood, nil //nolint:nilerr // transient rotation read: keep presenting the last good pair
			}
			mu.Lock()
			current = cert
			mu.Unlock()
			return &cert, nil
		},
	}
	return &http.Client{Transport: httpx.PooledTransport(0, tlsCfg)}
}

// statfsFreeBytes returns the free and total byte counts of the
// filesystem holding path — the StatFSFn production default.
func statfsFreeBytes(path string) (freeBytes, totalBytes int64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	m, ok := procfs.StatfsUsage(st)
	if !ok {
		return 0, 0, nil
	}
	return int64(m.FreeBytes), int64(m.TotalBytes), nil
}

const kmsSocketProbeTimeout = 500 * time.Millisecond

// http2ClientPreface is the RFC 9113 client connection preface followed by an
// empty SETTINGS frame so compliant gRPC/HTTP2 KMSv2 plugins respond promptly.
var http2ClientPreface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")

func probeKMSv2Socket(ctx context.Context, sockPath string) error {
	deadline := time.Now().Add(kmsSocketProbeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	var dialer net.Dialer
	dialer.Timeout = max(time.Until(deadline), 0)
	conn, err := dialer.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return fmt.Errorf("dial unix %s: %w", sockPath, err)
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(deadline)
	if _, werr := conn.Write(http2ClientPreface); werr != nil {
		if errors.Is(werr, syscall.EPIPE) || errors.Is(werr, syscall.ECONNRESET) || errors.Is(werr, io.EOF) {
			return nil
		}
		return fmt.Errorf("write preface %s: %w", sockPath, werr)
	}
	var buf [64]byte
	n, rerr := conn.Read(buf[:])
	if n > 0 {
		return nil
	}
	if errors.Is(rerr, io.EOF) || errors.Is(rerr, syscall.EPIPE) || errors.Is(rerr, syscall.ECONNRESET) {
		return nil
	}
	if rerr != nil {
		return fmt.Errorf("read unix %s: %w", sockPath, rerr)
	}
	return nil
}
