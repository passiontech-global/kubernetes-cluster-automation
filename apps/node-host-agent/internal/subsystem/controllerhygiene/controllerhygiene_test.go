// controllerhygiene_test.go — the orchestration suite that stays
// at the parent package: the unit-file/uptime gates, ShouldRun,
// the runCycle deadline and the SelfAPI default. The fixture is the
// shared cdepstest.Fixture — domain check tests live beside their
// checks in the per-domain packages' external test files.
package controllerhygiene

import (
	"context"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/etcdmaint"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/eventpurge"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

// env pairs the shared cdepstest fixture with a real *Hygiene —
// cdepstest can't build the Hygiene itself (importing back would
// cycle). Every consuming test package declares this same thin
// wrapper.
type env struct {
	*cdepstest.Fixture
	H *Hygiene
}

// fixture builds the shared test environment — the same builder the
// domain packages' fixture wrappers use, plus New + Bind here.
func fixture(t *testing.T) *env {
	t.Helper()
	f := cdepstest.New(t)
	h, err := New(f.Cfg, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	f.Bind(h.Deps)
	return &env{Fixture: f, H: h}
}

// --- ShouldRun / gate ---

func TestShouldRun(t *testing.T) {
	root := t.TempDir()
	if ShouldRun(root) {
		t.Fatal("expected false without unit file")
	}
	testutil.WriteFile(t, filepath.Join(root, "etc/systemd/system/k0scontroller.service"), "[Service]\n")
	if !ShouldRun(root) {
		t.Fatal("expected true with unit file")
	}
	// Empty hostRoot IS the host binary — it must alias "/" and read
	// the same unit-file gate.
	if ShouldRun("") != ShouldRun("/") {
		t.Fatal("empty hostRoot must alias the host root /")
	}
}

func TestCycleGated(t *testing.T) {
	e := fixture(t)
	if err := os.Remove(e.Unit); err != nil {
		t.Fatal(err)
	}
	e.H.Cycle(context.Background())
	// Nothing may happen without the unit file.
	if e.RstN() != 0 || len(e.Kills) != 0 {
		t.Fatal("actions ran without k0scontroller unit")
	}
}

func TestUptimeGate(t *testing.T) {
	e := fixture(t)
	testutil.WriteFile(t, filepath.Join(e.Proc, "uptime"), "300.00 1.00\n")
	e.SetRV("127.0.0.1:6443", false, 100000, true)
	e.SetRV("127.0.0.1:6443", true, 1, true)
	e.H.Cycle(context.Background())
	if e.RstN() != 0 {
		t.Fatal("uptime gate did not block the wedge guard")
	}
}

// --- misc ---

func TestSelfAPIStaysEmptyWhenUnset(t *testing.T) {
	h, err := New(Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if h.Cfg.Hub.SelfAPI != "" {
		t.Fatalf("SelfAPI=%q want empty (no loopback default)", h.Cfg.Hub.SelfAPI)
	}
}

// The injected HTTPClient seam must be adopted verbatim into
// Deps.Client — the rv LIST probe dials through it (EnsureClient
// returns d.Client whenever the cfg field is set).
func TestNewUsesInjectedHTTPClient(t *testing.T) {
	f := cdepstest.New(t)
	client := &http.Client{}
	f.Cfg.HTTPClient = client
	h, err := New(f.Cfg, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if h.Deps.Client != client {
		t.Fatal("New did not adopt cfg.HTTPClient into Deps.Client")
	}
}

// Registering the subsystem's metrics twice on one registry must
// surface as New's wrapped error, not a panic at the scrape.
func TestNewDuplicateRegistrationFails(t *testing.T) {
	f := cdepstest.New(t)
	reg := prometheus.NewRegistry()
	if _, err := New(f.Cfg, reg); err != nil {
		t.Fatal(err)
	}
	_, err := New(f.Cfg, reg)
	if err == nil || !strings.Contains(err.Error(), "register controllerhygiene metrics") {
		t.Fatalf("second New on a shared registry: err=%v want "+
			"a wrapped duplicate-registration error", err)
	}
}

// The mirrored terminated-watchers series is a CounterFunc over the
// last scraped value — a collect must serve that reading, not a
// fabricated zero (a scrape losing the family keeps the real last
// one).
func TestTerminatedWatchersMirrorsLastScrape(t *testing.T) {
	e := fixture(t)
	e.H.TerminatedWatchersVal.Store(math.Float64bits(4321))
	if got := promtest.ToFloat64(e.H.TerminatedWatchers); got != 4321 {
		t.Fatalf("terminated_watchers=%v want 4321 (the last scrape)", got)
	}
}

// watchdogLog returns the appended watchdog log file.
func watchdogLog(t *testing.T, e *env) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(e.State), "watchdog.log"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRunCycleDeadlineAbortsStall(t *testing.T) {
	// A hung etcdctl blocks its seam until the cycle ctx dies —
	// the per-cycle deadline must interrupt the stall, propagate
	// into the child call, and get logged.
	e := fixture(t)
	e.H.Cfg.CycleTimeout = 60 * time.Millisecond
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	var once sync.Once
	started := make(chan struct{})
	var sawErr error
	e.H.Cfg.EtcdctlFn = func(ctx context.Context, _ ...string) ([]byte, error) {
		once.Do(func() { close(started) })
		<-ctx.Done()
		sawErr = ctx.Err()
		return nil, ctx.Err()
	}
	e.H.Cfg.EvpurgeRunFn = func(context.Context, eventpurge.Config,
		time.Time, io.Writer) error {
		return nil
	}
	e.H.Cfg.EtcdRescueFn = func(context.Context,
		etcdmaint.Config, io.Writer) error {
		return nil
	}
	start := time.Now()
	e.H.runCycle(context.Background())
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("cycle ran %s — deadline did not abort the stall", took)
	}
	<-started // runCycle returned → the seam was called and released
	if sawErr == nil {
		t.Fatal("stalled child never saw the ctx cancellation")
	}
	if log := e.LogLines(); !strings.Contains(log, "cycle deadline") {
		t.Fatalf("cycle deadline not logged:\n%s", log)
	}
}

// countLogLines returns the number of watchdog log lines containing
// needle.
func countLogLines(t *testing.T, e *env, needle string) int {
	t.Helper()
	n := 0
	for l := range strings.SplitSeq(e.LogLines(), "\n") {
		if strings.Contains(l, needle) {
			n++
		}
	}
	return n
}

func TestHygieneFeederWaitGroupSurvivesCyclePanicRestart(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Interval = 10 * time.Millisecond
	e.H.Cfg.Feeder.Enabled = true
	e.H.Cfg.Feeder.Interval = time.Millisecond
	e.H.Cfg.K0sDir = e.MkEtcdHost(t)
	e.SetActive("k0scontroller.service", "active")
	e.SetProp("k0scontroller.service", "MainPID", "4242")

	feederInNotify := make(chan struct{}, 1)
	releaseNotify := make(chan struct{})
	var notifyCalls atomic.Int32
	e.H.Cfg.NotifyFn = func(string) error {
		if notifyCalls.Add(1) == 1 {
			select {
			case feederInNotify <- struct{}{}:
			default:
			}
		}
		<-releaseNotify
		return nil
	}

	var cycleCalls atomic.Int32
	cleanCycleRan := make(chan struct{}, 1)
	e.H.Cfg.EvpurgeRunFn = func(context.Context, eventpurge.Config, time.Time, io.Writer) error { return nil }
	e.H.Cfg.EtcdRescueFn = func(context.Context, etcdmaint.Config, io.Writer) error { return nil }
	e.H.Cfg.EtcdctlFn = func(context.Context, ...string) ([]byte, error) {
		if cycleCalls.Add(1) == 1 {
			panic("simulated cycle panic")
		}
		select {
		case cleanCycleRan <- struct{}{}:
		default:
		}
		return nil, nil
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	panicked := make(chan any, 1)
	go func() {
		defer func() {
			panicked <- recover()
		}()
		e.H.Run(ctx)
	}()

	select {
	case <-feederInNotify:
	case <-time.After(5 * time.Second):
		t.Fatal("feeder never started")
	}
	select {
	case r := <-panicked:
		if r == nil {
			t.Fatal("expected first Run to panic")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first Run did not panic")
	}
	if !e.H.feederRunning.Load() {
		t.Fatal("feederRunning should stay true while feeder outlives cycle panic")
	}

	// Restart Run #2 on the same Hygiene (supervisor restart simulation).
	run2Done := make(chan struct{})
	go func() {
		defer close(run2Done)
		e.H.Run(ctx)
	}()

	select {
	case <-cleanCycleRan:
	case <-time.After(5 * time.Second):
		t.Fatal("second Run did not execute clean cycle")
	}

	// Cancel ctx while feeder is still blocked inside NotifyFn; Run #2 must
	// wait on h.feederWG until feeder finishes and resets feederRunning.
	cancel()
	select {
	case <-run2Done:
		t.Fatal("Run #2 returned before feeder from Run #1 exited")
	case <-time.After(30 * time.Millisecond):
	}

	close(releaseNotify)
	select {
	case <-run2Done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run #2 did not return after feeder exited")
	}
	if e.H.feederRunning.Load() {
		t.Fatal("feederRunning remained true after Run #2 waited and exited")
	}
}
