// apiprober_test.go — Prober construction (New/TLS/CA/metrics
// registration), Name/Run, plus the shared fake-HAProxy + apiStub
// fixtures used across the per-domain test files.
package apiprober

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

// fakeHAProxy is a fake HAProxy admin unix socket: `show stat` returns
// generated CSV (disabled servers report MAINT, like real HAProxy),
// enable/disable commands are applied to the server table and recorded.
type fakeHAProxy struct {
	sockPath string
	ln       net.Listener
	mu       sync.Mutex
	cmds     []string
	servers  map[string]string
	order    []string
	disabled map[string]bool
	statuses map[string]string
	// failReply maps a command to a reply body — the full command
	// string first ("disable server kube_apiserver/hub1" for a
	// per-server failure), then the two-word prefix ("enable server")
	// for a blanket one. A non-empty reply makes the prober treat the
	// command as failed and the server table is left untouched (like
	// a real HAProxy "No such server" rejection).
	failReply map[string]string
}

// unixSockDir returns a temp dir whose path stays far below the
// 108-byte sockaddr_un.sun_path limit: t.TempDir() inherits TMPDIR,
// and a TMPDIR longer than /tmp pushes unix-socket binds past it
// ("bind: invalid argument"). /tmp is the short base on every unix
// host this agent targets; the system tempdir is the fallback where
// /tmp does not exist.
func unixSockDir(t *testing.T) string {
	t.Helper()
	if st, err := os.Stat("/tmp"); err == nil && st.IsDir() {
		dir, err := os.MkdirTemp("/tmp", "apiprober-test-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		return dir
	}
	return t.TempDir()
}

func newFakeHAProxy(t *testing.T, rows ...[2]string) *fakeHAProxy {
	t.Helper()
	f := &fakeHAProxy{
		sockPath: filepath.Join(unixSockDir(t), "haproxy.sock"),
		servers:  map[string]string{},
		disabled: map[string]bool{},
		statuses: map[string]string{},
	}
	for _, r := range rows {
		f.servers[r[0]] = r[1]
		f.order = append(f.order, r[0])
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", f.sockPath)
	if err != nil {
		t.Fatal(err)
	}
	f.ln = ln
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.handle(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeHAProxy) isDisabled(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.disabled[name]
}

// statCSV renders `show stat` output for the kube_apiserver backend.
func (f *fakeHAProxy) statCSV() string {
	var b strings.Builder
	b.WriteString("# pxname,svname,status,addr\n")
	b.WriteString("api_local,FRONTEND,OPEN,\n")
	for _, name := range f.order {
		status := "UP"
		if s, ok := f.statuses[name]; ok {
			status = s
		}
		if f.disabled[name] {
			status = "MAINT"
		}
		fmt.Fprintf(&b, "kube_apiserver,%s,%s,%s\n", name, status, f.servers[name])
	}
	b.WriteString("kube_apiserver,BACKEND,UP,\n")
	return b.String()
}

func (f *fakeHAProxy) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	buf := make([]byte, 8192)
	n, err := conn.Read(buf)
	if err != nil {
		return
	}
	cmd := strings.TrimSpace(string(buf[:n]))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cmds = append(f.cmds, cmd)
	if strings.HasPrefix(cmd, "show stat") {
		_, _ = io.WriteString(conn, f.statCSV())
		return
	}
	// "<enable|disable> server kube_apiserver/<name>" — apply like
	// real HAProxy, empty reply = success.
	parts := strings.Fields(cmd)
	if len(parts) >= 2 {
		reply, fail := f.failReply[cmd]
		if !fail {
			reply, fail = f.failReply[parts[0]+" "+parts[1]]
		}
		if fail {
			_, _ = io.WriteString(conn, reply)
			return
		}
	}
	if len(parts) == 3 {
		srv := strings.TrimPrefix(parts[2], "kube_apiserver/")
		switch parts[0] {
		case "disable":
			f.disabled[srv] = true
		case "enable":
			delete(f.disabled, srv)
		}
	}
}

func (f *fakeHAProxy) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cmds...)
}

// apiStub is a fake apiserver serving LIST responses with controllable
// resourceVersions. resourceVersion=0 → cacheRV, anything else →
// liveRV. fail=true makes queries fail (stall simulation).
// cacheStatus/liveStatus force an HTTP status per path (0 = normal);
// wantToken, when set, demands that exact bearer token and 401s
// otherwise (credential verification for the token-reload tests).
type apiStub struct {
	srv         *httptest.Server
	mu          sync.Mutex
	cacheRV     int64
	liveRV      int64
	fail        bool
	cacheStatus int
	liveStatus  int
	wantToken   string
}

func newAPIStub(t *testing.T) *apiStub {
	t.Helper()
	return newAPIStubOn(t, "127.0.0.1:0")
}

// newAPIStubOn is newAPIStub bound to a specific loopback address —
// watchdog file names key on the backend IP, so tests exercising the
// file contract need distinct IPs per stub (127.0.0.0/8 is all
// loopback, e.g. "127.0.0.2:0").
func newAPIStubOn(t *testing.T, listenAddr string) *apiStub {
	t.Helper()
	a := &apiStub{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.wantToken != "" &&
			r.Header.Get("Authorization") != "Bearer "+a.wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		rv := a.liveRV
		status := a.liveStatus
		if r.URL.Query().Get("resourceVersion") == "0" {
			rv = a.cacheRV
			status = a.cacheStatus
		}
		if status == 0 && a.fail {
			status = http.StatusServiceUnavailable
		}
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"apiVersion":"v1","kind":"List","metadata":{"resourceVersion":"%d"},"items":[]}`, rv)
	}))
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", listenAddr)
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = ln
	srv.StartTLS()
	a.srv = srv
	t.Cleanup(a.srv.Close)
	return a
}

func (a *apiStub) addr() string { return strings.TrimPrefix(a.srv.URL, "https://") }

func (a *apiStub) set(cacheRV, liveRV int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cacheRV, a.liveRV = cacheRV, liveRV
}

func (a *apiStub) setFail(fail bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fail = fail
}

// setStatus forces an HTTP status per probe path — 0 restores the
// normal LIST response (auth still applies when wantToken is set).
func (a *apiStub) setStatus(cache, live int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cacheStatus, a.liveStatus = cache, live
}

// setToken makes the stub require that exact bearer token — "" lifts
// the requirement (the injected-client fixtures send no auth).
func (a *apiStub) setToken(want string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.wantToken = want
}

// fixture wires a Prober against the fake socket + injected HTTP
// client. tcpReachable controls per-addr TCP preflight (absent = ok).
// One httptest client works for every apiStub — httptest TLS servers
// share the same static localhost cert.
func fixture(t *testing.T, ha *fakeHAProxy, mode string,
	tcpReachable map[string]bool) *Prober {
	t.Helper()
	stub := newAPIStub(t)
	p, err := New(Config{
		SocketPath:    ha.sockPath,
		BackendName:   "kube_apiserver",
		Mode:          mode,
		GapMin:        1000,
		FailCycles:    2,
		FrozenCycles:  2,
		RecoverCycles: 3,
		TokenFile:     "",
		HTTPClient:    stub.srv.Client(),
		TCPCheck: func(_ context.Context, addr string) error {
			if ok, found := tcpReachable[addr]; found && !ok {
				return errors.New("connect refused")
			}
			return nil
		},
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func hasCmd(cmds []string, prefix string) bool {
	for _, c := range cmds {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func TestInvalidModeRejected(t *testing.T) {
	_, err := New(Config{Mode: "yolo"}, prometheus.NewRegistry())
	if err == nil {
		t.Fatal("expected error for invalid mode")
	}
}

func TestRunLoopStopsOnCancel(t *testing.T) {
	ha := newFakeHAProxy(t)
	p := fixture(t, ha, ModeDryRun, nil)
	p.cfg.Interval = time.Hour // only the immediate cycle runs
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestName(t *testing.T) {
	p := fixture(t, newFakeHAProxy(t), ModeDryRun, nil)
	if p.Name() != "apiprober" {
		t.Fatalf("Name()=%q want %q", p.Name(), "apiprober")
	}
}

func TestCAPool(t *testing.T) {
	// A real PEM bundle — reuse the httptest server's cert so no
	// fixture bytes are needed.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	pemFile := filepath.Join(t.TempDir(), "ca.pem")
	der := srv.TLS.Certificates[0].Certificate[0]
	if err := os.WriteFile(pemFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	pool, err := caPool(pemFile)
	if err != nil || pool == nil {
		t.Fatalf("caPool(valid) = %v, %v want non-nil pool", pool, err)
	}

	if _, err := caPool(filepath.Join(t.TempDir(), "absent.pem")); err == nil {
		t.Fatal("caPool(missing) want error")
	}

	garbage := filepath.Join(t.TempDir(), "garbage.pem")
	testutil.WriteFile(t, garbage, "not a pem")
	if _, err := caPool(garbage); err == nil ||
		!strings.Contains(err.Error(), "no certificates") {
		t.Fatalf("caPool(garbage) err=%v want 'no certificates'", err)
	}
}

func TestNewTLSClientBranches(t *testing.T) {
	garbage := filepath.Join(t.TempDir(), "ca.crt")
	testutil.WriteFile(t, garbage, "not a pem")

	// Verify-TLS + unreadable CA bundle → New succeeds LAZILY now
	// (guard.conf may not exist at agent start); the failure
	// surfaces on the first cycle's refreshClient/probe instead,
	// and the probe client stays unbuilt.
	p, err := New(Config{InsecureTLS: false, CAFile: garbage},
		prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("New(verify, bad CA) must build lazily, err=%v", err)
	}
	if p.client != nil {
		t.Fatal("bad CA must leave the probe client unbuilt")
	}
	if _, err := p.probeClient(); err == nil ||
		!strings.Contains(err.Error(), "load CA") {
		t.Fatalf("probeClient(bad CA) err=%v want 'load CA'", err)
	}

	// InsecureTLS → the CA file is never consulted.
	p2, err := New(Config{InsecureTLS: true, CAFile: garbage},
		prometheus.NewRegistry())
	if err != nil || p2 == nil {
		t.Fatalf("New(insecure) = %v, %v", p2, err)
	}

	// An injected HTTPClient overrides all TLS material entirely.
	p3, err := New(Config{
		HTTPClient: newAPIStub(t).srv.Client(),
		CAFile:     garbage, // must be ignored
	}, prometheus.NewRegistry())
	if err != nil || p3.client == nil {
		t.Fatalf("New(injected client) = %v, %v", p3, err)
	}
}

// pipeDial returns a DialSocket seam answering every command with
// `reply` over a synchronous net.Pipe (mirrors HAProxy: reply then
// close).
func pipeDial(reply string) func(context.Context, string) (net.Conn, error) {
	return func(_ context.Context, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer func() { _ = c2.Close() }()
			buf := make([]byte, 256)
			_, _ = c2.Read(buf) // consume the command — pipe is synchronous
			if reply != "" {
				_, _ = io.WriteString(c2, reply)
			}
		}()
		return c1, nil
	}
}

// captureSlog swaps the default slog logger for a text handler
// writing to the returned buffer — Cycle logs via the package
// logger, so this sees every line. Restored on test cleanup.
type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncLogBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncLogBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func captureSlog(t *testing.T) *syncLogBuffer {
	t.Helper()
	s := &syncLogBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(s, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return s
}

func TestRunTicksCycles(t *testing.T) {
	// The ticker branch: Interval small enough to fire within the
	// test deadline — cycles accumulate, then cancel stops Run.
	ha := newFakeHAProxy(t)
	p := fixture(t, ha, ModeDryRun, nil)
	p.cfg.Interval = 20 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()

	deadline := time.After(5 * time.Second)
	for promtest.ToFloat64(p.cycles.WithLabelValues("ok")) < 2 {
		select {
		case <-deadline:
			t.Fatal("ticker cycles never ran")
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
	cancel()
	select {
	case <-done:
	case <-deadline:
		t.Fatal("Run did not return after cancel")
	}
}

func TestNewTLSVerifyWithValidCA(t *testing.T) {
	// Verify-TLS + a readable CA bundle → RootCAs installed, New
	// succeeds (the remaining branch of the CA-load guard).
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	pemFile := filepath.Join(t.TempDir(), "ca.pem")
	der := srv.TLS.Certificates[0].Certificate[0]
	if err := os.WriteFile(pemFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := New(Config{InsecureTLS: false, CAFile: pemFile},
		prometheus.NewRegistry())
	if err != nil || p == nil {
		t.Fatalf("New(verify, valid CA) = %v, %v", p, err)
	}
}

func TestNewRegisterError(t *testing.T) {
	// A conflicting metric name in the registry makes New fail
	// instead of leaving half-registered collectors.
	reg := prometheus.NewRegistry()
	reg.MustRegister(prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_host_agent_apiprober_backends",
	}))
	_, err := New(Config{HTTPClient: newAPIStub(t).srv.Client()}, reg)
	if err == nil || !strings.Contains(err.Error(), "register apiprober metrics") {
		t.Fatalf("New err=%v want 'register apiprober metrics'", err)
	}
}

func TestNewClonesDefaultTransport(t *testing.T) {
	// The production client must keep DefaultTransport's dialer /
	// keep-alive defaults — a bare &http.Transport{} has
	// IdleConnTimeout=0 (idle TLS conns pin buffers forever) and no
	// dialer. TLSClientConfig must survive the clone's field
	// assignment too.
	p, err := New(Config{InsecureTLS: true, TokenFile: ""},
		prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := p.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("client transport %T want *http.Transport", p.client.Transport)
	}
	if tr.DialContext == nil {
		t.Fatal("DialContext nil — transport not cloned from DefaultTransport")
	}
	if tr.IdleConnTimeout != 90*time.Second {
		t.Fatalf("IdleConnTimeout=%v want 90s", tr.IdleConnTimeout)
	}
	if tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("TLSClientConfig lost on the cloned transport")
	}
	if tr.Proxy != nil {
		t.Fatal("Proxy must be nil so HTTPS_PROXY never hijacks direct apiserver probes")
	}
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
	if btr := baseTransport(nil); btr.Proxy != nil {
		t.Fatal("baseTransport Proxy must remain nil when HTTPS_PROXY is set")
	}
}

// --- CompanionBackends + StaticBackends (api-backend-guard.sh merge) ---

// fixtureExt is fixture plus extra Config knobs the new paths need.
func fixtureExt(t *testing.T, ha *fakeHAProxy, mode string,
	tcpReachable map[string]bool, mutate func(*Config)) *Prober {
	t.Helper()
	stub := newAPIStub(t)
	cfg := Config{
		SocketPath:    ha.sockPath,
		BackendName:   "kube_apiserver",
		Mode:          mode,
		GapMin:        1000,
		FailCycles:    2,
		FrozenCycles:  2,
		RecoverCycles: 3,
		TokenFile:     "",
		HTTPClient:    stub.srv.Client(),
		TCPCheck: func(_ context.Context, addr string) error {
			if ok, found := tcpReachable[addr]; found && !ok {
				return errors.New("connect refused")
			}
			return nil
		},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	p, err := New(cfg, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// refreshClient rebuilds the TLS client only when the effective CA
// actually changed: a conf edit to an unreadable bundle keeps the
// last-good client (retry next cycle), a rotated valid bundle
// rebuilds (and drops the old pool), an identical bundle is a no-op.
func TestRefreshClientRebuildsOnCARotation(t *testing.T) {
	mkCA := func() string {
		srv := httptest.NewTLSServer(
			http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		t.Cleanup(srv.Close)
		pemFile := filepath.Join(t.TempDir(), "ca.pem")
		der := srv.TLS.Certificates[0].Certificate[0]
		if err := os.WriteFile(pemFile,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
			t.Fatal(err)
		}
		return pemFile
	}
	ca1, ca2 := mkCA(), mkCA()
	p, err := New(Config{InsecureTLS: false, CAFile: ca1}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	origClient, origKey := p.client, p.caKey

	// Unreadable bundle → keep the last-good client.
	p.eff.caFile = filepath.Join(t.TempDir(), "garbage.pem")
	p.refreshClient()
	if p.client != origClient || p.caKey != origKey {
		t.Fatal("CA load failure must keep the previous TLS client")
	}

	// Rotated (different, valid) bundle → rebuild + swap the cache key.
	p.eff.caFile = ca2
	p.refreshClient()
	if p.client == origClient {
		t.Fatal("rotated CA must rebuild the TLS client")
	}
	if p.caKey == origKey {
		t.Fatalf("caKey %q unchanged after rotation", p.caKey)
	}
	rotated := p.client

	// Same bundle again → no churn.
	p.eff.caFile = ca2
	p.refreshClient()
	if p.client != rotated {
		t.Fatal("identical CA must not rebuild the client")
	}
}

// TestNewLazyCAAfterGuardConfLands: guard.conf (and its ca_file) does
// not exist when the agent starts on a fresh api-lb VM — New must not
// fail (the old construction-time load held the whole subsystem out
// until restart), and the first refresh AFTER the CA lands must build
// the probe client.
func TestNewLazyCAAfterGuardConfLands(t *testing.T) {
	srv := httptest.NewTLSServer(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	pemFile := filepath.Join(t.TempDir(), "guard", "ca.pem") // parent absent too

	p, err := New(Config{InsecureTLS: false, CAFile: pemFile},
		prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("New with a not-yet-existing CA failed: %v", err)
	}
	if p.client != nil {
		t.Fatal("CA-backed client must build lazily, not at construction")
	}

	// hostconfig renders the CA; the next cycle's refresh builds.
	der := srv.TLS.Certificates[0].Certificate[0]
	if err := os.MkdirAll(filepath.Dir(pemFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pemFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	p.refreshClient()
	if p.client == nil {
		t.Fatal("CA landed but refreshClient did not build the probe client")
	}
	// The lazy build must also serve probes issued between cycles.
	if c, err := p.probeClient(); err != nil || c != p.client {
		t.Fatalf("probeClient = %v, %v — want the built client", c, err)
	}

	// probeClient on a fresh Prober must also record caStat so the next
	// refreshClient sees the file unchanged and skips rebuilding.
	p2, err := New(Config{InsecureTLS: false, CAFile: pemFile},
		prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	c1, err := p2.probeClient()
	if err != nil || c1 == nil || p2.caStat == "" {
		t.Fatalf("probeClient did not record caStat: client=%v caStat=%q err=%v", c1, p2.caStat, err)
	}
	p2.refreshClient()
	if p2.client != c1 {
		t.Fatal("refreshClient unnecessarily rebuilt client after probeClient")
	}
}

func TestRefreshClientSystemCANoChurn(t *testing.T) {
	p, err := New(Config{InsecureTLS: false, CAFile: filepath.Join(t.TempDir(), "absent.pem")},
		prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	p.eff.caFile = ""
	p.refreshClient()
	initClient := p.client
	if initClient == nil || p.caKey != "" {
		t.Fatalf("initial system-CA client=%v key=%q", initClient, p.caKey)
	}
	p.refreshClient()
	if p.client != initClient {
		t.Fatal("refreshClient rebuilt TLS client for unchanged empty CA")
	}

	// Switch to custom CA, then back to empty (system CA), and verify
	// subsequent cycles keep reusing the new system-CA client.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	pemFile := filepath.Join(t.TempDir(), "ca.pem")
	der := srv.TLS.Certificates[0].Certificate[0]
	if err := os.WriteFile(pemFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	p.eff.caFile = pemFile
	p.refreshClient()
	if p.client == initClient || p.caKey == "" {
		t.Fatal("expected custom CA client build")
	}
	customClient := p.client

	p.eff.caFile = ""
	p.refreshClient()
	if p.client == customClient || p.caKey != "" || p.caStat != "" {
		t.Fatalf("expected reset to system CA client, got same=%v caKey=%q caStat=%q",
			p.client == customClient, p.caKey, p.caStat)
	}
	sysClient := p.client
	p.refreshClient()
	if p.client != sysClient {
		t.Fatal("refreshClient rebuilt TLS client after returning to empty CA")
	}
}
