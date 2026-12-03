package hostconfig

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/topology"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/fileconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func newTestReconciler(t *testing.T, varsDir string) *Reconciler {
	t.Helper()
	r, err := New(Config{
		NodeName:           "node-b",
		HostRoot:           t.TempDir(),
		VarsDir:            varsDir,
		NebulaCertsDir:     t.TempDir(),
		WatchdogScriptsDir: t.TempDir(),
		Runner: testutil.NewFakeRunner(
			testutil.RunnerRule{Substr: "systemctl is-active", Out: "inactive"},
			testutil.RunnerRule{Substr: "systemctl show", Out: "inactive"},
			testutil.RunnerRule{Substr: "sysctl", Out: "bbr\nfq"},
		),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAtomicWriteIdempotent(t *testing.T) {
	r := newTestReconciler(t, t.TempDir())
	ch, err := r.writeManaged("/etc/test.conf", []byte("hello"), 0o644)
	if err != nil || !ch {
		t.Fatal("first write should change")
	}
	ch, _ = r.writeManaged("/etc/test.conf", []byte("hello"), 0o644)
	if ch {
		t.Fatal("same content should not change")
	}
	ch, _ = r.writeManaged("/etc/test.conf", []byte("world"), 0o644)
	if !ch {
		t.Fatal("new content should change")
	}
	b, _ := os.ReadFile(filepath.Join(r.cfg.HostRoot, "etc/test.conf"))
	if string(b) != "world" {
		t.Fatal("content mismatch")
	}
	if sha256.Sum256(b) != sha256.Sum256([]byte("world")) {
		t.Fatal("bad hash")
	}
	// No staging file may linger (converge.Host stages uniquely as
	// "<base>.converge.tmp-<rand>" — sweep the ".converge.tmp" infix).
	matches, err := filepath.Glob(filepath.Join(r.cfg.HostRoot, "etc", "*converge.tmp*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("staging files lingered: %v", matches)
	}
}

func TestModePreserved(t *testing.T) {
	r := newTestReconciler(t, t.TempDir())
	_ = os.MkdirAll(filepath.Join(r.cfg.HostRoot, "etc"), 0o755)
	p := filepath.Join(r.cfg.HostRoot, "etc/x.conf")
	_ = os.WriteFile(p, []byte("old"), 0o600)
	if ch, _ := r.writeManaged("/etc/x.conf", []byte("new"), 0o644); !ch {
		t.Fatal("expected change")
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v not preserved", st.Mode())
	}
}

func TestPinUnpinHosts(t *testing.T) {
	vars := t.TempDir()
	_ = os.WriteFile(filepath.Join(vars, "interdc_nodes.yaml"), []byte("node-b: {name: b, ip: 10.0.0.1, site: s1}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(vars, "defaults.yaml"), []byte("cp_endpoint: api.test.internal\n"), 0o644)
	_ = os.WriteFile(filepath.Join(vars, "cluster.yaml"), []byte("{}\n"), 0o644)
	r := newTestReconciler(t, vars)
	_ = os.MkdirAll(filepath.Join(r.cfg.HostRoot, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(r.cfg.HostRoot, "etc/hosts"), []byte("127.0.0.1 localhost\n"), 0o644)
	topo, err := topology.Load(topology.Config{VarsDir: vars, NodeName: "node-b"})
	if err != nil {
		t.Fatal(err)
	}
	c := &cyc{r: r, ctx: context.Background(), t: topo}
	c.pinHosts()
	b, _ := os.ReadFile(filepath.Join(r.cfg.HostRoot, "etc/hosts"))
	if !strings.Contains(string(b), "127.0.0.1 api.test.internal") {
		t.Fatalf("hosts not pinned:\n%s", b)
	}
	c.unpinHosts()
	b, _ = os.ReadFile(filepath.Join(r.cfg.HostRoot, "etc/hosts"))
	if strings.Contains(string(b), "api.test.internal") {
		t.Fatal("pin not removed")
	}
}

// TestRunCmdTimeout — a hung host command must fail at the
// per-command deadline, not wedge the converge on the Run ctx. The
// Hang rule is the wedge; the call is recorded before blocking, so
// Count() is the "the fake is inside Run" signal entered was.
func TestRunCmdTimeout(t *testing.T) {
	r := newTestReconciler(t, t.TempDir())
	r.cfg.CmdTimeout = 25 * time.Millisecond
	hr := testutil.NewFakeRunner(testutil.RunnerRule{Substr: "sleep", Hang: true})
	r.cfg.Runner = hr
	done := make(chan error, 1)
	go func() {
		_, err := r.run(context.Background(), "sleep", "999")
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for hr.Count() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("run never reached the fake runner")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("hung command returned without error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("per-command deadline did not fire")
	}
}

// TestRunCmdTimeoutDefault — unset CmdTimeout defaults to 120s.
func TestRunCmdTimeoutDefault(t *testing.T) {
	r := newTestReconciler(t, t.TempDir())
	if r.cfg.CmdTimeout != 120*time.Second {
		t.Fatalf("CmdTimeout = %v, want 120s default", r.cfg.CmdTimeout)
	}
	if r.cfg.CmdTimeoutLong != 10*time.Minute {
		t.Fatalf("CmdTimeoutLong = %v, want 10m default", r.cfg.CmdTimeoutLong)
	}
}

// TestRunLongUsesLongBudget — slow-egress commands must run under
// CmdTimeoutLong while plain queries keep CmdTimeout. FakeRunner's
// per-call deadline record (DeadlineFor) asserts the routing.
func TestRunLongUsesLongBudget(t *testing.T) {
	r := newTestReconciler(t, t.TempDir())
	br := testutil.NewFakeRunner()
	r.cfg.Runner = br
	ctx := context.Background()
	_, _ = r.run(ctx, "systemctl", "is-active", "x")
	_, _ = r.runLong(ctx, "apt-get", "install", "-y", "x")
	if d, ok := br.DeadlineFor("systemctl is-active x"); !ok || d <= 115*time.Second || d > 120*time.Second {
		t.Fatalf("run budget = %v (ok=%v), want ~120s", d, ok)
	}
	if d, ok := br.DeadlineFor("apt-get install -y x"); !ok || d <= 9*time.Minute+55*time.Second || d > 10*time.Minute {
		t.Fatalf("runLong budget = %v (ok=%v), want ~10m", d, ok)
	}
}

// TestRateSpendAtomicLatch — the budget latch is written tmp+rename:
// complete parseable content, no staging file left behind, and
// rateOK honours the fresh latch.
func TestRateSpendAtomicLatch(t *testing.T) {
	r := newTestReconciler(t, t.TempDir())
	r.cfg.Clock.Set(func() time.Time { return time.Unix(1_700_000_000, 0) })
	if err := os.MkdirAll(filepath.Join(r.cfg.HostRoot, watchdogStateDir), 0o755); err != nil {
		t.Fatal(err)
	}
	r.state.RateSpend("last-test")
	b, err := os.ReadFile(filepath.Join(r.cfg.HostRoot, watchdogStateDir, "last-test"))
	if err != nil || string(b) != "1700000000\n" {
		t.Fatalf("latch content = %q err %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(r.cfg.HostRoot, watchdogStateDir, ".tmp-last-test")); !os.IsNotExist(err) {
		t.Fatal("staging tmp left behind")
	}
	if r.state.RateOK("last-test", time.Hour) {
		t.Fatal("RateOK ignored a fresh latch")
	}
	if !r.state.RateOK("last-test", 0) {
		t.Fatal("RateOK false on expired latch")
	}
}

// TestRateSpendSweepsTmpOnRenameFailure — when the rename fails the
// .tmp-* staging file must be swept, not stranded in the state dir.
func TestRateSpendSweepsTmpOnRenameFailure(t *testing.T) {
	r := newTestReconciler(t, t.TempDir())
	// The latch path is a DIRECTORY — os.Rename(tmp, p) onto it
	// fails; the staging tmp must not be left behind.
	if err := os.MkdirAll(filepath.Join(r.cfg.HostRoot, watchdogStateDir, "last-x"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.state.RateSpend("last-x")
	if _, err := os.Stat(filepath.Join(r.cfg.HostRoot, watchdogStateDir, ".tmp-last-x")); !os.IsNotExist(err) {
		t.Fatal("staging tmp left behind after failed rename")
	}
}

// TestRunRestartsWatcherPerAttempt — each Run attempt starts a fresh
// Watcher.Poll bound to its own ctx and tears down the previous Poll
// before Run returns (so restarts neither lose Poll nor stack duplicates).
type countWatcher struct {
	polls  atomic.Int32
	active atomic.Int32
	maxAct atomic.Int32
}

func (w *countWatcher) Changed() bool { return false }
func (w *countWatcher) Poll(ctx context.Context) {
	w.polls.Add(1)
	cur := w.active.Add(1)
	for {
		prev := w.maxAct.Load()
		if cur <= prev || w.maxAct.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer w.active.Add(-1)
	<-ctx.Done()
}

func TestRunStartsWatcherOnce(t *testing.T) {
	r := newTestReconciler(t, t.TempDir())
	r.cfg.Interval = time.Hour
	w := &countWatcher{}
	r.cfg.Watcher = w
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for w.polls.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("watcher never started")
		}
		time.Sleep(time.Millisecond)
	}
	// First Run exits (panic-restart path returns then re-invokes).
	cancel()
	<-done
	if w.active.Load() != 0 {
		t.Fatalf("Poll still active (%d) after Run exited", w.active.Load())
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() { r.Run(ctx2); close(done2) }()
	deadline = time.Now().Add(5 * time.Second)
	for w.polls.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("watcher did not restart on attempt #2")
		}
		time.Sleep(time.Millisecond)
	}
	cancel2()
	<-done2
	if got := w.polls.Load(); got != 2 {
		t.Fatalf("Poll started %d times, want 2 (one per attempt)", got)
	}
	if got := w.maxAct.Load(); got != 1 {
		t.Fatalf("max concurrent Polls = %d, want 1", got)
	}
}

// TestRunRestartKeepsDirWatcherPolling — regression test for B2:
// Run(ctx1) -> cancel ctx1 -> Run(ctx2) with a real *fileconf.DirWatcher
// must keep detecting file changes on attempt #2.
func TestRunRestartKeepsDirWatcherPolling(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(map[string]string{
		"/usr/local/bin/coredns -version":               "CoreDNS-1.14.7",
		"dig @127.0.0.1":                                "10.0.1.10",
		"dpkg-query -W -f=${db:Status-Status} fail2ban": "installed",
		"sshd -T": "passwordauthentication no",
	}, nil)
	w := &fileconf.DirWatcher{Dirs: []string{vars}, Period: 5 * time.Millisecond}
	r, err := New(Config{
		NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		DownloadDir: t.TempDir(), Interval: time.Hour, Watcher: w,
		Runner: sr, DNSProbe: dnsProbeAnyOK(), TCPProbe: tcpProbeAllOK(),
		ListenAddrsFn: listenAddrsFake(),
		Clock:         timex.NewCell(func() time.Time { return time.Unix(1_700_000_000, 0) }),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.watchPoll = 10 * time.Millisecond

	waitCycles := func(want float64) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for promtestutil.ToFloat64(r.cycles.WithLabelValues("verify", "ok")) < want {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %v verify cycles (got %v)",
					want, promtestutil.ToFloat64(r.cycles.WithLabelValues("verify", "ok")))
			}
			time.Sleep(2 * time.Millisecond)
		}
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan struct{})
	go func() { r.Run(ctx1); close(done1) }()
	waitCycles(1)
	cancel1()
	<-done1

	// Attempt #2: startup converge runs (cycles -> 2), then a file change
	// in vars must trigger a watch-edge converge (cycles -> 3).
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() { r.Run(ctx2); close(done2) }()
	waitCycles(2)

	if err := os.WriteFile(filepath.Join(vars, "extra.yaml"), []byte("k: v\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitCycles(3)
	cancel2()
	<-done2
}

// ---------- Reconciler identity + systemd verb wrappers ----------

// TestReconcilerName — the supervisor registry key.
func TestReconcilerName(t *testing.T) {
	r := newTestReconciler(t, t.TempDir())
	if got := r.Name(); got != "hostconfig" {
		t.Fatalf("Name() = %q want hostconfig", got)
	}
}

// TestIsActiveProbesAndFoldsProbeFailure — isActive reads
// `systemctl is-active`: a clean "active" answer is true, and a
// failing probe (dbus down, systemctl missing) folds to false —
// unknown is not active.
func TestIsActiveProbesAndFoldsProbeFailure(t *testing.T) {
	sr := newScripted(map[string]string{
		"systemctl is-active k0sworker.service": "active\n",
	}, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: writeVarsDir(t, ""), Runner: sr, DNSProbe: dnsProbeAnyOK(), TCPProbe: tcpProbeAllOK(), ListenAddrsFn: listenAddrsFake()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !r.isActive(context.Background(), "k0sworker.service") {
		t.Fatal("is-active=active must read active")
	}
	sr.FailOn("systemctl is-active", nil)
	if r.isActive(context.Background(), "k0sworker.service") {
		t.Fatal("a failed probe must fold to inactive")
	}
}

// TestStopReloadServiceActionsAndErrorAttribution — stop/reload run
// their systemctl verb and count the action; a failed verb counts the
// active cycle via noteErr, and a clean verb counts nothing.
func TestStopReloadServiceActionsAndErrorAttribution(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr, DNSProbe: dnsProbeAnyOK(), TCPProbe: tcpProbeAllOK(), ListenAddrsFn: listenAddrsFake()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	unit := "nebula@interdc.service"

	r.stopService(context.Background(), unit)
	r.reloadService(context.Background(), unit)
	if len(sr.CallsMatching("systemctl stop "+unit)) != 1 {
		t.Fatalf("stop verb not run: %v", sr.CallsMatching("systemctl"))
	}
	if len(sr.CallsMatching("systemctl reload "+unit)) != 1 {
		t.Fatalf("reload verb not run: %v", sr.CallsMatching("systemctl"))
	}
	if got := promtestutil.ToFloat64(r.actions.WithLabelValues("stop:" + unit)); got != 1 {
		t.Fatalf("actions{stop:%s} = %v want 1", unit, got)
	}
	if got := promtestutil.ToFloat64(r.actions.WithLabelValues("reload:" + unit)); got != 1 {
		t.Fatalf("actions{reload:%s} = %v want 1", unit, got)
	}
	if c.errs != 0 {
		t.Fatalf("errs = %d after clean verbs", c.errs)
	}

	// failed verbs still count their action AND the cycle error.
	sr.FailOn("systemctl stop", nil)
	sr.FailOn("systemctl reload", nil)
	r.stopService(context.Background(), unit)
	r.reloadService(context.Background(), unit)
	if got := promtestutil.ToFloat64(r.actions.WithLabelValues("stop:" + unit)); got != 2 {
		t.Fatalf("actions{stop:%s} = %v want 2 (failure must still count)", unit, got)
	}
	if c.errs != 2 {
		t.Fatalf("errs = %d want 2 — failed verbs must count the cycle", c.errs)
	}
}

// ---------- Config.applyDefaults ----------

// TestApplyDefaultsTable — every unset knob gets its default and the
// derived fields (NodeName fallback, Standalone) resolve.
func TestApplyDefaultsTable(t *testing.T) {
	var c Config
	c.applyDefaults()
	if c.HostRoot == "" || c.VarsDir == "" || c.NebulaCertsDir == "" ||
		c.WatchdogScriptsDir == "" || c.DownloadDir == "" {
		t.Fatalf("path defaults unset: %+v", c)
	}
	if c.Runner == nil || c.Clock == nil {
		t.Fatal("Runner/Clock defaults unset")
	}
	if c.Interval <= 0 || c.CmdTimeout <= 0 || c.CmdTimeoutLong <= 0 || c.HTTPTimeout <= 0 {
		t.Fatalf("duration defaults unset: %+v", c)
	}

	hn := Config{Hostname: "fallback-host"}
	hn.applyDefaults()
	if hn.NodeName != "fallback-host" {
		t.Fatalf("NodeName = %q, want the Hostname fallback", hn.NodeName)
	}

	root := Config{HostRoot: "/"}
	root.applyDefaults()
	if !root.Standalone {
		t.Fatal("HostRoot / must force Standalone")
	}
	pod := Config{HostRoot: t.TempDir()}
	pod.applyDefaults()
	if pod.Standalone {
		t.Fatal("sandboxed HostRoot must not force Standalone")
	}
}

// ---------- render ----------

// TestRenderUnknownTemplate — a missing embedded template errors with
// the lookup miss instead of rendering empty bytes.
func TestRenderUnknownTemplate(t *testing.T) {
	vars := writeVarsDir(t, "")
	r := newTestReconciler(t, vars)
	if b, err := r.render("no-such.j2", map[string]any{}); err == nil {
		t.Fatalf("render of unknown template returned %q", b)
	}
}

// ---------- systemd verb wrappers ----------

// TestEnsureServiceStopAndFailureAttribution — ensureService(enable,
// false) routes to stop; every failing verb lands its action metric
// AND counts a cycle error via noteErr.
func TestEnsureServiceStopAndFailureAttribution(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	sr.FailOn("systemctl enable", nil)
	sr.FailOn("systemctl start", nil)
	sr.FailOn("systemctl restart", nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr, DNSProbe: dnsProbeAnyOK(), TCPProbe: tcpProbeAllOK(), ListenAddrsFn: listenAddrsFake()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")

	r.ensureService(c.ctx, "unit-a.service", true, true)
	if n := len(sr.CallsMatching("systemctl stop unit-a.service")); n != 0 {
		t.Fatalf("stop ran on a start=true ensure: %v", sr.Calls())
	}
	if c.errs != 2 {
		t.Fatalf("errs = %d, want enable+start failures counted", c.errs)
	}
	for _, act := range []string{"enable:unit-a.service", "start:unit-a.service"} {
		if got := promtestutil.ToFloat64(r.actions.WithLabelValues(act)); got != 1 {
			t.Fatalf("actions{%s} = %v", act, got)
		}
	}

	c.errs = 0
	sr.ClearLog()
	r.ensureService(c.ctx, "unit-a.service", false, false)
	if len(sr.CallsMatching("systemctl stop unit-a.service")) != 1 {
		t.Fatal("ensure(enable=false) did not stop the unit")
	}
	if len(sr.CallsMatching("systemctl enable")) != 0 {
		t.Fatal("enable ran on a enable=false ensure")
	}

	c.errs = 0
	r.restartService(c.ctx, "unit-a.service")
	if c.errs != 1 {
		t.Fatalf("restart failure not counted: %d", c.errs)
	}
	if got := promtestutil.ToFloat64(r.actions.WithLabelValues("restart:unit-a.service")); got != 1 {
		t.Fatalf("actions{restart} = %v", got)
	}
}

// ---------- sh -c gates ----------

// TestShPortRefusalCounts — a non-port value is refused for --dport
// interpolation and counts a cycle error.
func TestShPortRefusalCounts(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr, DNSProbe: dnsProbeAnyOK(), TCPProbe: tcpProbeAllOK(), ListenAddrsFn: listenAddrsFake()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	if c.shPort("probe", "6443; rm -rf /") {
		t.Fatal("injection payload accepted as a port")
	}
	if c.errs != 1 {
		t.Fatalf("errs = %d, want the refusal counted", c.errs)
	}
	if !c.shPort("probe", "6443") || !c.shPort("probe", "") {
		t.Fatal("valid/empty ports must pass")
	}
}

// ---------- Run watch edge ----------

// edgeWatcher — false on the startup swallow, true once afterwards so
// Run's watch loop drives exactly one follow-up converge.
type edgeWatcher struct {
	calls atomic.Int32
	polls atomic.Int32
}

func (w *edgeWatcher) Changed() bool {
	n := w.calls.Add(1)
	return n > 1 // first call is Run's startup-edge swallow
}

func (w *edgeWatcher) Poll(ctx context.Context) {
	w.polls.Add(1)
	<-ctx.Done()
}

// TestRunWatchEdgeConverges — a vars/cert change observed by the
// watcher converges a second time through the watch loop (not the
// interval tick), then ctx cancel unwinds Run.
func TestRunWatchEdgeConverges(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(map[string]string{
		"/usr/local/bin/coredns -version":               "CoreDNS-1.14.7",
		"dig @127.0.0.1":                                "10.0.1.10",
		"dpkg-query -W -f=${db:Status-Status} fail2ban": "installed",
		"sshd -T": "passwordauthentication no",
	}, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		DownloadDir: t.TempDir(), Runner: sr, DNSProbe: dnsProbeAnyOK(), TCPProbe: tcpProbeAllOK(),
		ListenAddrsFn: listenAddrsFake(),
		Clock:         timex.NewCell(func() time.Time { return time.Unix(1_700_000_000, 0) })}, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := &edgeWatcher{}
	r.cfg.Watcher = w
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	// Two full cycles = the startup converge + the watch-edge one
	// (every cycle runs the verify tail group — the counter probe).
	deadline := time.Now().Add(10 * time.Second)
	for promtestutil.ToFloat64(r.cycles.WithLabelValues("verify", "ok")) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("watch-edge converge never ran (verify cycles=%v, changed calls=%d)",
				promtestutil.ToFloat64(r.cycles.WithLabelValues("verify", "ok")), w.calls.Load())
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not unwind after ctx cancel")
	}
	if w.calls.Load() < 2 {
		t.Fatalf("watch loop called Changed %d times, want the swallow + edge", w.calls.Load())
	}
}

// TestRunBudgetTimeoutStillRecorded — a hung host command fails at
// the CmdTimeout deadline (FakeRunner HangOn) and the error reaches
// the caller instead of wedging the converge.
func TestRunBudgetTimeoutRecorded(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	sr.HangOn("slow probe")
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr, CmdTimeout: 30 * time.Millisecond}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.run(context.Background(), "slow", "probe")
	if err == nil {
		t.Fatal("hung command returned without error at the deadline")
	}
	if d, ok := sr.DeadlineFor("slow probe"); !ok || d <= 0 || d > 30*time.Millisecond {
		t.Fatalf("deadline = %v ok=%v, want ~the configured CmdTimeout", d, ok)
	}
}

// TestNewRejectsDuplicateMetricRegistration — registering the same
// collector set twice on one registry errors instead of panicking at
// scrape time.
func TestNewRejectsDuplicateMetricRegistration(t *testing.T) {
	vars := writeVarsDir(t, "")
	reg := prometheus.NewRegistry()
	cfg := Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: newScripted(nil, nil)}
	if _, err := New(cfg, reg); err != nil {
		t.Fatalf("first New failed: %v", err)
	}
	if _, err := New(cfg, reg); err == nil {
		t.Fatal("duplicate registration did not error")
	}
}

// TestStopServiceFailureAttribution — a failed stop keeps its own
// action metric and counts a cycle error.
func TestStopServiceFailureAttribution(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	sr.FailOn("systemctl stop unit-b.service", nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr, DNSProbe: dnsProbeAnyOK(), TCPProbe: tcpProbeAllOK(), ListenAddrsFn: listenAddrsFake()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	r.stopService(c.ctx, "unit-b.service")
	if c.errs != 1 {
		t.Fatalf("errs = %d, want the stop failure counted", c.errs)
	}
	if got := promtestutil.ToFloat64(r.actions.WithLabelValues("stop:unit-b.service")); got != 1 {
		t.Fatalf("actions{stop} = %v", got)
	}
}

func TestDownloadDirDefaultNonTmp(t *testing.T) {
	cfg := Config{}
	cfg.applyDefaults()
	if cfg.DownloadDir != "/var/lib/node-watchdog/downloads" {
		t.Fatalf("DownloadDir = %q, want /var/lib/node-watchdog/downloads", cfg.DownloadDir)
	}
	if strings.HasPrefix(cfg.DownloadDir, "/tmp/") {
		t.Fatalf("DownloadDir must not live under /tmp: %q", cfg.DownloadDir)
	}
}

func TestStagingDirTightenedTo0700(t *testing.T) {
	t.Run("hubmetrics", func(t *testing.T) {
		deb := []byte("fake-deb")
		sum := sha256.Sum256(deb)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(deb)
		}))
		t.Cleanup(srv.Close)

		vars := writeVarsDir(t, fmt.Sprintf(`interdc_nexp_version: "1.7.0"
interdc_nexp_deb_url: "%s/nexp.deb"
interdc_nexp_deb_sha256: "%x"
`, srv.URL, sum))
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
			VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		dlDir := filepath.Join(r.cfg.HostRoot, "/var/lib/node-watchdog/downloads")
		if err := os.MkdirAll(dlDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dlDir, 0o755); err != nil {
			t.Fatal(err)
		}

		c := loadCyc(t, r, vars, "node-a")
		c.groupHubMetricsFW()
		if c.errs != 0 {
			t.Fatalf("errs = %d, want 0", c.errs)
		}
		if fi, err := os.Stat(dlDir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("hubmetrics staging dir mode = %v, want 0700", fi)
		}
	})

	t.Run("etcdctl_DownloadDir", func(t *testing.T) {
		url, sum := tarballServer(t, map[string]string{"etcdctl": "#!/bin/sh\n"})
		vars := writeVarsDir(t, fmt.Sprintf(`etcdctl_version: "1.0.0"
etcdctl_tgz_url: %q
etcdctl_tgz_sha256: %q
etcdctl_tgz_file: "etcdctl.tgz"
`, url, sum))
		sr := newScripted(nil, nil)
		dlDir := filepath.Join(t.TempDir(), "downloads")
		if err := os.MkdirAll(dlDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dlDir, 0o755); err != nil {
			t.Fatal(err)
		}
		r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
			VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr,
			DownloadDir: dlDir}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/etc/systemd/system/k0scontroller.service", "[Service]\n")
		hostWrite(t, r, "/var/lib/k0s/pki/etcd/ca.crt", "ca\n")

		c := loadCyc(t, r, vars, "node-a")
		c.groupEtcdctl()
		if c.errs != 0 {
			t.Fatalf("errs = %d, want 0", c.errs)
		}
		if fi, err := os.Stat(dlDir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("etcdctl DownloadDir mode = %v, want 0700", fi)
		}
	})
}

func TestStagedBasenameTraversalRejectedAcrossAllFiveGroups(t *testing.T) {
	badNames := []struct {
		name string
		val  string
	}{
		{"dotdot_slash", "../evil"},
		{"nested_traversal", "../../etc/cron.d/pwn"},
		{"subdir", "sub/file"},
		{"abs_path", "/abs/file"},
		{"backslash", `a\b`},
		{"dotdot", ".."},
		{"dot", "."},
		{"empty", ""},
		{"nul", "file\x00.tgz"},
	}

	for _, tc := range badNames {
		t.Run("hubmetrics/"+tc.name, func(t *testing.T) {
			url := "http://127.0.0.1:1/nexp.deb"
			if tc.val == "" {
				// Exercise URL basename fallback producing ".."
				url = "http://127.0.0.1:1/.."
			}
			vars := writeVarsDir(t, fmt.Sprintf(`interdc_nexp_version: "1.7.0"
interdc_nexp_deb_url: %q
interdc_nexp_deb_sha256: "deadbeef"
interdc_nexp_deb_file: %q
`, url, tc.val))
			sr := newScripted(nil, nil)
			r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
				VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
			if err != nil {
				t.Fatal(err)
			}
			c := loadCyc(t, r, vars, "node-a")
			c.hubMetricsNodeExporter()
			if c.errs == 0 {
				t.Fatalf("hubmetrics accepted unsafe filename %q", tc.val)
			}
			if len(sr.CallsMatching("apt-get")) != 0 {
				t.Fatalf("apt-get ran on unsafe filename %q: %v", tc.val, sr.Calls())
			}
		})

		t.Run("apilb/"+tc.name, func(t *testing.T) {
			vars := writeVarsDir(t, fmt.Sprintf(`api_lb_enabled: true
api_lb_haproxy_version: "2.8.16"
api_lb_haproxy_deb_url: "http://127.0.0.1:1/haproxy.deb"
api_lb_haproxy_deb_sha256: "deadbeef"
api_lb_haproxy_deb_file: %q
`, tc.val))
			sr := newScripted(nil, nil)
			r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
				VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr,
				DNSProbe: dnsProbeAnyOK(), TCPProbe: tcpProbeAllOK(), ListenAddrsFn: listenAddrsFake()}, nil)
			if err != nil {
				t.Fatal(err)
			}
			hostWrite(t, r, "/etc/systemd/system/k0sworker.service", "[Service]\n")
			c := loadCyc(t, r, vars, "node-b")
			c.groupAPILB()
			if c.errs == 0 {
				t.Fatalf("apilb accepted unsafe filename %q", tc.val)
			}
			if len(sr.CallsMatching("apt-get")) != 0 {
				t.Fatalf("apt-get ran on unsafe filename %q: %v", tc.val, sr.Calls())
			}
		})

		t.Run("etcdctl/"+tc.name, func(t *testing.T) {
			url := "http://127.0.0.1:1/etcdctl.tgz"
			if tc.val == "" {
				url = "http://127.0.0.1:1/.."
			}
			vars := writeVarsDir(t, fmt.Sprintf(`etcdctl_version: "1.0.0"
etcdctl_tgz_url: %q
etcdctl_tgz_sha256: "deadbeef"
etcdctl_tgz_file: %q
`, url, tc.val))
			sr := newScripted(nil, nil)
			r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
				VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr,
				DownloadDir: t.TempDir()}, nil)
			if err != nil {
				t.Fatal(err)
			}
			hostWrite(t, r, "/etc/systemd/system/k0scontroller.service", "[Service]\n")
			hostWrite(t, r, "/var/lib/k0s/pki/etcd/ca.crt", "ca\n")
			c := loadCyc(t, r, vars, "node-a")
			c.groupEtcdctl()
			if c.errs == 0 {
				t.Fatalf("etcdctl accepted unsafe filename %q", tc.val)
			}
		})

		t.Run("nebula/"+tc.name, func(t *testing.T) {
			vars := writeVarsDir(t, fmt.Sprintf(`interdc_nebula_version: "1.9.0"
interdc_nebula_tgz_url: "http://127.0.0.1:1/nebula.tgz"
interdc_nebula_tgz_sha256: "deadbeef"
interdc_nebula_tgz_file: %q
`, tc.val))
			sr := newScripted(nil, nil)
			r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
				VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr,
				DownloadDir: t.TempDir()}, nil)
			if err != nil {
				t.Fatal(err)
			}
			c := loadCyc(t, r, vars, "node-b")
			if c.nebulaInstallBinary() {
				t.Fatalf("nebula accepted unsafe filename %q", tc.val)
			}
			if c.errs == 0 {
				t.Fatalf("nebula did not count error for unsafe filename %q", tc.val)
			}
		})

		t.Run("coredns/"+tc.name, func(t *testing.T) {
			vars := writeVarsDir(t, fmt.Sprintf(`interdc_coredns_version: "1.11.1"
interdc_coredns_url: "http://127.0.0.1:1/coredns.tgz"
interdc_coredns_sha256: "deadbeef"
interdc_coredns_tgz: %q
`, tc.val))
			sr := newScripted(nil, nil)
			r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
				VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr,
				DownloadDir: t.TempDir()}, nil)
			if err != nil {
				t.Fatal(err)
			}
			c := loadCyc(t, r, vars, "node-b")
			if c.corednsInstallBinary() {
				t.Fatalf("coredns accepted unsafe filename %q", tc.val)
			}
			if c.errs == 0 {
				t.Fatalf("coredns did not count error for unsafe filename %q", tc.val)
			}
		})
	}

	if !validStagedBasename("nebula-1.9.0.tar.gz") {
		t.Fatal("validStagedBasename rejected normal filename")
	}
}

func TestDownloadDirPodModeUsesHostRoot(t *testing.T) {
	url, sum := tarballServer(t, map[string]string{"etcdctl": "#!/bin/sh\n"})
	vars := writeVarsDir(t, fmt.Sprintf(`etcdctl_version: "1.0.0"
etcdctl_tgz_url: %q
etcdctl_tgz_sha256: %q
etcdctl_tgz_file: "etcdctl.tgz"
`, url, sum))

	t.Run("pod mode wraps defaultDownloadDir with HostRoot", func(t *testing.T) {
		hostRoot := t.TempDir()
		sr := newScripted(nil, nil)
		r, err := New(Config{
			NodeName:       "node-a",
			HostRoot:       hostRoot,
			VarsDir:        vars,
			NebulaCertsDir: t.TempDir(),
			Runner:         sr,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.cfg.Standalone {
			t.Fatal("expected pod mode (Standalone=false) when HostRoot != /")
		}
		if r.cfg.DownloadDir != defaultDownloadDir {
			t.Fatalf("cfg.DownloadDir = %q, want %q", r.cfg.DownloadDir, defaultDownloadDir)
		}
		wantDir := filepath.Join(hostRoot, "var", "lib", "node-watchdog", "downloads")
		if got := r.downloadDir(); got != wantDir {
			t.Fatalf("downloadDir() = %q, want %q", got, wantDir)
		}
		hostWrite(t, r, "/etc/systemd/system/k0scontroller.service", "[Service]\n")
		hostWrite(t, r, "/var/lib/k0s/pki/etcd/ca.crt", "ca\n")

		c := loadCyc(t, r, vars, "node-a")
		c.groupEtcdctl()
		if c.errs != 0 {
			t.Fatalf("errs = %d, want 0", c.errs)
		}
		if fi, err := os.Stat(wantDir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("pod-mode staging dir = (%v, %v), want mode 0700", fi, err)
		}
		if _, err := os.Stat(filepath.Join(wantDir, "etcdctl.tgz")); err != nil {
			t.Fatalf("staged tarball missing under HostRoot: %v", err)
		}
		if _, err := os.Stat(filepath.Join(hostRoot, "var", "lib", "k0s", "bin", "etcdctl")); err != nil {
			t.Fatalf("installed etcdctl missing under HostRoot: %v", err)
		}
	})

	t.Run("custom DownloadDir outside HostRoot is used verbatim", func(t *testing.T) {
		hostRoot := t.TempDir()
		customDir := filepath.Join(t.TempDir(), "custom-dl")
		sr := newScripted(nil, nil)
		r, err := New(Config{
			NodeName:       "node-a",
			HostRoot:       hostRoot,
			VarsDir:        vars,
			NebulaCertsDir: t.TempDir(),
			DownloadDir:    customDir,
			Runner:         sr,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.downloadDir(); got != customDir {
			t.Fatalf("downloadDir() = %q, want %q", got, customDir)
		}
	})
}
