// persist_test.go — the apibe-* restart witness: per-backend
// counters mirrored to the watchdog state dir, restored by a NEW
// Prober on the same dir (agent-restart parity), zero-counter file
// deletion, departed-backend file pruning, the deferred flush on a
// cancelled cycle, and the empty-dir pure-RAM path.
package apiprober

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

// beFile names one persisted per-backend state file.
func beFile(dir, prefix, name string) string {
	return filepath.Join(dir, prefix+name)
}

func TestPersistStreaksResumeAcrossRestart(t *testing.T) {
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	dir := t.TempDir()
	p := fixture(t, ha, ModeEnforce, nil)
	p.cfg.WatchdogStateDir = dir

	// One failing cycle: hub1 qfail=1 — one short of DEAD — and
	// hub2 fully healthy (ok holds 0: nothing to recover, no
	// apibe-ok/prevcache litter files).
	bad.setFail(true)
	good.set(50, 50)
	p.Cycle(context.Background())
	if p.states["hub1"].qfail != 1 || p.states["hub2"].ok != 0 {
		t.Fatalf("seed state qfail=%d ok=%d want 1/0",
			p.states["hub1"].qfail, p.states["hub2"].ok)
	}
	// The witness files landed at cycle end — for hub1 only; a
	// healthy backend with no in-flight verdict writes nothing.
	if got := fileContent(t, beFile(dir, "apibe-qfail-", "hub1")); got != "1\n" {
		t.Fatalf("apibe-qfail-hub1=%q want %q", got, "1\n")
	}
	for _, f := range []string{"apibe-ok-hub2", "apibe-prevcache-hub2"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s exists for a healthy unencumbered backend", f)
		}
	}

	// "Restart": a fresh Prober on the same dir — the qfail streak
	// resumes at 1, so THIS cycle reaches FailCycles and drains.
	p2 := fixture(t, ha, ModeEnforce, nil)
	p2.cfg.WatchdogStateDir = dir
	p2.Cycle(context.Background())

	if !hasCmd(ha.commands(), "disable server kube_apiserver/hub1") {
		t.Fatalf("no disable after restart — qfail streak not resumed, cmds=%v",
			ha.commands())
	}
	if !p2.states["hub1"].drained {
		t.Fatal("hub1 not drained after the resumed streak reached FailCycles")
	}
	if !p2.states["hub1"].loaded || !p2.states["hub2"].loaded {
		t.Fatal("loaded latch not set after the witness fold-in")
	}
	if _, err := os.Stat(beFile(dir, "apibe-drained-", "hub1")); err != nil {
		t.Fatalf("drained marker not persisted: %v", err)
	}
}

func TestPersistDrainedMarkerAndOkResumeToEnable(t *testing.T) {
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	dir := t.TempDir()
	p := fixture(t, ha, ModeEnforce, nil)
	p.cfg.WatchdogStateDir = dir

	// Frozen wedge → hub1 drains.
	bad.set(100, 200)
	good.set(50, 50)
	for i := 0; i < 3; i++ {
		p.Cycle(context.Background())
	}
	if !p.states["hub1"].drained {
		t.Fatal("hub1 not drained after the wedge")
	}

	// Recovery: two fresh cycles → ok=2, one short of RecoverCycles.
	bad.set(300, 300)
	for i := 0; i < 2; i++ {
		p.Cycle(context.Background())
	}
	if p.states["hub1"].ok != 2 {
		t.Fatalf("ok=%d want 2 before restart", p.states["hub1"].ok)
	}

	// Restart: the loaded marker keeps hub1 on the recovery path
	// and the persisted ok=2 resumes — ONE more fresh cycle reaches
	// RecoverCycles and enables. Without the witness it would take
	// three fresh post-restart cycles.
	p2 := fixture(t, ha, ModeEnforce, nil)
	p2.cfg.WatchdogStateDir = dir
	p2.Cycle(context.Background())

	if !hasCmd(ha.commands(), "enable server kube_apiserver/hub1") {
		t.Fatalf("no enable after restart — ok streak not resumed, cmds=%v",
			ha.commands())
	}
	if p2.states["hub1"].drained {
		t.Fatal("drained flag still set after the resumed recovery")
	}
	if _, err := os.Stat(beFile(dir, "apibe-drained-", "hub1")); !os.IsNotExist(err) {
		t.Fatal("drained marker not removed after the enable")
	}
}

func TestPersistDrainedMarkerReAppliesAfterDoubleRestart(t *testing.T) {
	// Agent restart + HAProxy restart together: HAProxy forgot the
	// runtime disable (reports UP) AND the agent's RAM is gone —
	// only the on-disk marker remembers the drain, so the re-apply
	// pass disables again on the FIRST post-restart cycle even
	// though the backend now probes fresh.
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	dir := t.TempDir()
	p := fixture(t, ha, ModeEnforce, nil)
	p.cfg.WatchdogStateDir = dir

	bad.set(100, 200) // frozen wedge → drain
	good.set(50, 50)
	for i := 0; i < 3; i++ {
		p.Cycle(context.Background())
	}
	if got := countCmd(ha.commands(), "disable server kube_apiserver/hub1"); got != 1 {
		t.Fatalf("disables=%d want 1, cmds=%v", got, ha.commands())
	}

	// HAProxy restart forgets the disable; the apiserver recovers.
	ha.mu.Lock()
	ha.disabled["hub1"] = false
	ha.mu.Unlock()
	bad.set(300, 300)

	p2 := fixture(t, ha, ModeEnforce, nil)
	p2.cfg.WatchdogStateDir = dir
	p2.Cycle(context.Background())

	// The loaded marker sends the backend through the re-apply pass
	// (drained && discovered && UP) — disable #2 lands on cycle 1.
	if got := countCmd(ha.commands(), "disable server kube_apiserver/hub1"); got != 2 {
		t.Fatalf("re-applied disables=%d want 2 — drained marker not loaded, cmds=%v",
			got, ha.commands())
	}
	if !p2.states["hub1"].drained {
		t.Fatal("drained flag not restored from the marker")
	}
}

func TestPersistVIPDrainedMarkerRestored(t *testing.T) {
	// The load happens BEFORE the vip() continue — a *_lb entry's
	// drained marker must survive a restart like a direct
	// backend's, and the VIP phase must not re-issue the disable.
	ctrl1 := newAPIStub(t)
	ctrl2 := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"api_datahub_ctrl", ctrl1.addr()},
		[2]string{"api_datahub_lb", "127.0.0.1:1"},
		[2]string{"api_contabo_ctrl", ctrl2.addr()},
	)
	dir := t.TempDir()
	p := fixture(t, ha, ModeEnforce, nil)
	p.cfg.WatchdogStateDir = dir

	// ctrl2 wedges while ctrl1 stays fresh → VIP disabled alongside.
	ctrl1.set(500, 500)
	ctrl2.set(100, 3000)
	for i := 0; i < 2; i++ {
		p.Cycle(context.Background())
	}
	if !p.states["api_datahub_lb"].drained {
		t.Fatal("VIP not drained alongside the wedged controller")
	}
	if _, err := os.Stat(beFile(dir, "apibe-drained-", "api_datahub_lb")); err != nil {
		t.Fatalf("VIP drained marker not persisted: %v", err)
	}

	// Restart with the wedge still active: the restored marker must
	// keep the VIP drained WITHOUT re-issuing the socket command —
	// re-deriving drained in-cycle would produce a second disable.
	p2 := fixture(t, ha, ModeEnforce, nil)
	p2.cfg.WatchdogStateDir = dir
	p2.Cycle(context.Background())
	if !p2.states["api_datahub_lb"].drained {
		t.Fatal("VIP drained flag lost across restart")
	}
	if got := countCmd(ha.commands(),
		"disable server kube_apiserver/api_datahub_lb"); got != 1 {
		t.Fatalf("VIP disables=%d want 1 — marker not loaded, disable re-issued, cmds=%v",
			got, ha.commands())
	}
}

func TestPersistZeroCountersLeaveNoFiles(t *testing.T) {
	stub := newAPIStub(t)
	ha := newFakeHAProxy(t, [2]string{"hub1", stub.addr()})
	dir := t.TempDir()
	p := fixture(t, ha, ModeDryRun, nil)
	p.cfg.WatchdogStateDir = dir

	stub.set(100, 900) // healthy: gap under GapMin
	p.Cycle(context.Background())

	// Zero-value counters must not exist as files — absent IS 0.
	// A healthy backend with nothing to recover leaves NO files
	// at all: ok holds 0 (no recovery verdict in flight) and the
	// prevcache baseline is only persisted while a verdict is
	// in flight.
	for _, f := range []string{
		"apibe-qfail-hub1", "apibe-frozen-hub1", "apibe-fail-hub1",
		"apibe-drained-hub1", "apibe-ok-hub1", "apibe-prevcache-hub1",
	} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s exists for a zero value", f)
		}
	}

	// A failing cycle zeroes ok and raises qfail — the files must
	// swap, not accumulate.
	stub.setFail(true)
	p.Cycle(context.Background())
	if _, err := os.Stat(filepath.Join(dir, "apibe-ok-hub1")); !os.IsNotExist(err) {
		t.Fatal("apibe-ok-hub1 survived its counter resetting to 0")
	}
	if got := fileContent(t, beFile(dir, "apibe-qfail-", "hub1")); got != "1\n" {
		t.Fatalf("apibe-qfail-hub1=%q want %q", got, "1\n")
	}
	// The outage path clears hasPrev → the baseline file is gone.
	if _, err := os.Stat(filepath.Join(dir, "apibe-prevcache-hub1")); !os.IsNotExist(err) {
		t.Fatal("apibe-prevcache-hub1 survived hasPrev=false")
	}
}

func TestPersistDepartedBackendFilesPruned(t *testing.T) {
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	dir := t.TempDir()
	p := fixture(t, ha, ModeDryRun, nil)
	p.cfg.WatchdogStateDir = dir

	bad.set(100, 5000) // gap wedge under threshold → fail counter file
	good.set(50, 50)
	p.Cycle(context.Background())
	for _, f := range []string{"apibe-fail-hub1", "apibe-prevcache-hub1"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("%s missing before retire: %v", f, err)
		}
	}

	// hub1 leaves api-local-lb — the next cycle prunes its RAM
	// state AND its apibe-* files; hub2's survive.
	ha.mu.Lock()
	delete(ha.servers, "hub1")
	ha.order = []string{"hub2"}
	ha.mu.Unlock()
	p.Cycle(context.Background())

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "-hub1") {
			t.Fatalf("departed backend file survived prune: %s", e.Name())
		}
	}
	// hub2 is healthy — under the in-flight-only persistence rule it
	// leaves no name-keyed files; its always-fresh gap file is the
	// surviving contract.
	if _, err := os.Stat(gapFilePath(dir, good.addr())); err != nil {
		t.Fatal("live backend's gap file pruned")
	}
}

func TestPersistFlushCoversCancelledCycle(t *testing.T) {
	// A cycle cancelled mid-loop still flushes counters completed BEFORE
	// cancellation via the deferred flush, while the backend interrupted
	// by shutdown cancellation never counts spurious qfail/probeFailures.
	bad := newAPIStub(t)
	bad.setFail(true)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	dir := t.TempDir()
	p := fixture(t, ha, ModeEnforce, nil)
	p.cfg.WatchdogStateDir = dir

	ctx, cancel := context.WithCancel(context.Background())
	// hub1 runs to completion before cancellation (recording its real
	// HTTP 500 failure). Because backends probe concurrently, wait for
	// hub1's query-fail verdict to land before hub2's TCPCheck cancels ctx.
	p.cfg.TCPCheck = func(_ context.Context, addr string) error {
		if addr == good.addr() {
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if promtestutil.ToFloat64(p.probeFailures.WithLabelValues("hub1", "query")) >= 1 {
					break
				}
				time.Sleep(100 * time.Microsecond)
			}
			cancel()
		}
		return nil
	}
	p.Cycle(ctx)

	if p.states["hub1"].qfail != 1 {
		t.Fatalf("hub1 qfail=%d want 1 — pre-cancel completed failure missing",
			p.states["hub1"].qfail)
	}
	if got := fileContent(t, beFile(dir, "apibe-qfail-", "hub1")); got != "1\n" {
		t.Fatalf("apibe-qfail-hub1=%q want %q — deferred flush missed the early return",
			got, "1\n")
	}
	if p.states["hub2"].qfail != 0 {
		t.Fatalf("hub2 qfail=%d want 0 on cancelled cycle", p.states["hub2"].qfail)
	}
	if _, err := os.Stat(beFile(dir, "apibe-qfail-", "hub2")); !os.IsNotExist(err) {
		t.Fatal("hub2 qfail file written despite shutdown cancellation")
	}
}

func TestCancelledCycleDoesNotMutateOrPersistFailureCounters(t *testing.T) {
	good := newAPIStub(t)
	ha := newFakeHAProxy(t, [2]string{"hub1", good.addr()})
	dir := t.TempDir()
	p := fixture(t, ha, ModeEnforce, nil)
	p.cfg.WatchdogStateDir = dir

	// Cycle 1 & 2: frozen cache step sets hasPrev=true and frozen=1 on hub1.
	good.set(10, 20)
	p.Cycle(context.Background())
	good.set(10, 30)
	p.Cycle(context.Background())
	st := p.states["hub1"]
	if st == nil || !st.hasPrev || st.frozen != 1 || st.qfail != 0 {
		t.Fatalf("baseline state unexpected: %+v", st)
	}

	// Cycle 3: cancel right inside listRV RoundTrip before response arrives,
	// even if transport returns a generic error rather than raw context.Canceled.
	ctx, cancel := context.WithCancel(context.Background())
	origClient := p.client
	p.client = &http.Client{
		Transport: cancelRoundTripper{
			cancel: cancel,
			err:    errors.New("connection closed on shutdown"),
		},
	}
	p.Cycle(ctx)
	p.client = origClient

	if st.qfail != 0 {
		t.Fatalf("qfail=%d want 0 after cancelled RoundTrip", st.qfail)
	}
	if !st.hasPrev || st.frozen != 1 || st.prevCache != 10 {
		t.Fatalf("existing streaks mutated on shutdown cancel: hasPrev=%v frozen=%d prevCache=%d",
			st.hasPrev, st.frozen, st.prevCache)
	}
	if got := fileContent(t, beFile(dir, "apibe-frozen-", "hub1")); got != "1\n" {
		t.Fatalf("apibe-frozen-hub1=%q want %q", got, "1\n")
	}
	if st.probeErr != "" {
		t.Fatalf("probeErr=%q want empty on shutdown cancel", st.probeErr)
	}
	if got := promtestutil.ToFloat64(p.probeFailures.WithLabelValues("hub1", "query")); got != 0 {
		t.Fatalf("probeFailures(query)=%v want 0", got)
	}
	if _, err := os.Stat(beFile(dir, "apibe-qfail-", "hub1")); !os.IsNotExist(err) {
		t.Fatalf("apibe-qfail-hub1 unexpectedly exists or stat failed: %v", err)
	}
}

type cancelRoundTripper struct {
	cancel context.CancelFunc
	err    error
}

func (rt cancelRoundTripper) RoundTrip(_ *http.Request) (*http.Response, error) {
	rt.cancel()
	return nil, rt.err
}

func TestPersistGarbageFilesReadAsZero(t *testing.T) {
	// A hand-edited or torn counter file loses the streak rather
	// than inventing one — the hoststate "garbage → 0" parity.
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "apibe-qfail-hub1"), "garbage\n")
	testutil.WriteFile(t, filepath.Join(dir, "apibe-prevcache-hub2"), "not-a-number")

	p := fixture(t, ha, ModeEnforce, nil)
	p.cfg.WatchdogStateDir = dir

	bad.setFail(true)
	good.set(50, 50)
	p.Cycle(context.Background())
	if p.states["hub1"].qfail != 1 {
		t.Fatalf("qfail=%d want 1 — garbage file must read as 0, not a streak",
			p.states["hub1"].qfail)
	}
	// Garbage prevcache → no baseline → hasPrev stays false this
	// cycle (the first probe only SETS the baseline).
	p.Cycle(context.Background())
	if !hasCmd(ha.commands(), "disable server kube_apiserver/hub1") {
		t.Fatalf("no disable on the real second failure, cmds=%v", ha.commands())
	}
}

func TestPersistDisabledWithoutWatchdogDir(t *testing.T) {
	// wdir="" disables every file op — pure-RAM behavior: the
	// streak still fires and load never runs.
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	p := fixture(t, ha, ModeEnforce, nil)
	p.cfg.WatchdogStateDir = ""

	bad.setFail(true)
	good.set(50, 50)
	p.Cycle(context.Background())
	p.Cycle(context.Background())

	if !p.states["hub1"].drained {
		t.Fatal("hub1 not drained — the RAM streak must work without a state dir")
	}
	if p.states["hub1"].loaded || p.states["hub2"].loaded {
		t.Fatal("loaded latched without a watchdog dir")
	}
}

func TestStateFileKeySanitizes(t *testing.T) {
	// Backend names land in filenames — chars outside
	// [A-Za-z0-9._-] must not reach the path.
	for in, want := range map[string]string{
		"api_datahub_lb":  "api_datahub_lb",
		"hub1":            "hub1",
		"10.0.0.1:6443":   "10.0.0.1-6443",
		"weird name/x:y":  "weird-name-x-y",
		"trail[ing]":      "trail-ing-",
		"under_score.d-1": "under_score.d-1",
	} {
		if got := stateFileKey(in); got != want {
			t.Fatalf("stateFileKey(%q)=%q want %q", in, got, want)
		}
	}
}

func TestSaveStateSkipsRedundantRemovesAndWrites(t *testing.T) {
	stub := newAPIStub(t)
	ha := newFakeHAProxy(t, [2]string{"hub1", stub.addr()})
	dir := t.TempDir()

	// Pre-seed "0\n" and "garbage\n" litter files — loadState marks them
	// present so cycle 1 cleans them up.
	testutil.WriteFile(t, beFile(dir, "apibe-qfail-", "hub1"), "0\n")
	testutil.WriteFile(t, beFile(dir, "apibe-ok-", "hub1"), "garbage\n")

	p := fixture(t, ha, ModeDryRun, nil)
	p.cfg.WatchdogStateDir = dir
	stub.set(100, 100)
	p.Cycle(context.Background())

	for _, f := range []string{"apibe-qfail-hub1", "apibe-ok-hub1"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s pre-existing litter survived cycle 1", f)
		}
	}

	// Cycle 2: healthy steady state — all disk* flags report known+absent.
	// Plant a probe file directly on disk (bypassing Prober): because
	// saveState skips redundant os.Remove when known absent, it stays untouched.
	testutil.WriteFile(t, beFile(dir, "apibe-qfail-", "hub1"), "sentinel\n")
	p.Cycle(context.Background())
	if got := fileContent(t, beFile(dir, "apibe-qfail-", "hub1")); got != "sentinel\n" {
		t.Fatalf("redundant os.Remove ran when already known absent: got=%q", got)
	}
	if err := os.Remove(beFile(dir, "apibe-qfail-", "hub1")); err != nil {
		t.Fatal(err)
	}

	// Transition 0 -> 1 -> unchanged -> 0:
	st := p.states["hub1"]
	st.qfail = 1
	st.hasPrev = true
	st.prevCache = 100
	st.drained = true
	p.saveState(dir, "hub1", st)

	fiQ, err := os.Stat(beFile(dir, "apibe-qfail-", "hub1"))
	if err != nil {
		t.Fatal(err)
	}
	fiP, err := os.Stat(beFile(dir, "apibe-prevcache-", "hub1"))
	if err != nil {
		t.Fatal(err)
	}
	fiD, err := os.Stat(beFile(dir, "apibe-drained-", "hub1"))
	if err != nil {
		t.Fatal(err)
	}
	inoQ := fiQ.Sys().(*syscall.Stat_t).Ino
	inoP := fiP.Sys().(*syscall.Stat_t).Ino
	inoD := fiD.Sys().(*syscall.Stat_t).Ino

	// Unchanged saveState must skip writes and keep exact inodes.
	p.saveState(dir, "hub1", st)
	for name, wantIno := range map[string]uint64{
		"apibe-qfail-hub1":     inoQ,
		"apibe-prevcache-hub1": inoP,
		"apibe-drained-hub1":   inoD,
	} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if gotIno := fi.Sys().(*syscall.Stat_t).Ino; gotIno != wantIno {
			t.Fatalf("%s rewritten despite unchanged value: inode %d -> %d",
				name, wantIno, gotIno)
		}
	}

	// Transition back to 0/false removes the files cleanly.
	st.qfail = 0
	st.drained = false
	p.saveState(dir, "hub1", st)
	for _, f := range []string{"apibe-qfail-hub1", "apibe-prevcache-hub1", "apibe-drained-hub1"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s not removed on transition back to 0/false", f)
		}
	}
}
