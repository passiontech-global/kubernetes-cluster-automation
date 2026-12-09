package hoststate

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

type testClock struct{ now time.Time }

func (c *testClock) fn() time.Time { return c.now }

func newTestStore(t *testing.T) (*Store, *testClock, string) {
	t.Helper()
	dir := t.TempDir()
	clk := &testClock{now: time.Unix(1700000000, 0)}
	logFile := filepath.Join(dir, "watchdog.log")
	s := New(dir, logFile, clk.fn, nil)
	return s, clk, logFile
}

func TestEnterCreatesLatchAndLogs(t *testing.T) {
	s, clk, logFile := newTestStore(t)

	s.Enter("kubelet-stall", "sig1")

	p := s.Path("kubelet-stall")
	if got := testutil.ReadFile(t, p); got != "1700000000\n" {
		t.Fatalf("latch content = %q", got)
	}
	if !s.Exists("kubelet-stall") {
		t.Fatal("Exists false after Enter")
	}
	log := testutil.ReadFile(t, logFile)
	if !strings.Contains(log, "STATE-ENTER: kubelet-stall sig1") {
		t.Fatalf("log missing STATE-ENTER: %q", log)
	}
	if !strings.Contains(log, clk.now.Format(time.RFC3339)) {
		t.Fatalf("log missing rfc3339 ts: %q", log)
	}
}

func TestEnterRefreshesMtimeNotContent(t *testing.T) {
	s, clk, _ := newTestStore(t)

	s.Enter("overloaded", "")
	p := s.Path("overloaded")
	first := testutil.ReadFile(t, p)

	// Advance the clock; a held latch keeps its ORIGINAL epoch
	// content but gets its mtime refreshed to the clock (BUG-H6 —
	// the janitor reaps on mtime).
	clk.now = clk.now.Add(time.Hour)
	s.Enter("overloaded", "")

	if got := testutil.ReadFile(t, p); got != first {
		t.Fatalf("latch content changed on re-enter: %q → %q", first, got)
	}
	after, _ := os.Stat(p)
	if !after.ModTime().Equal(clk.now) {
		t.Fatalf("mtime = %v, want clock %v", after.ModTime(), clk.now)
	}
}

func TestExitRemovesAndLogs(t *testing.T) {
	s, _, logFile := newTestStore(t)

	s.Enter("stall", "")
	var cleaned bool
	s.Exit("stall", func() { cleaned = true })

	if s.Exists("stall") {
		t.Fatal("latch still present after Exit")
	}
	if !cleaned {
		t.Fatal("cleanup hook not run")
	}
	if !strings.Contains(testutil.ReadFile(t, logFile), "STATE-EXIT: stall") {
		t.Fatal("log missing STATE-EXIT")
	}
}

func TestExitAbsentIsNoop(t *testing.T) {
	s, _, logFile := newTestStore(t)
	s.Exit("never-entered", func() { t.Fatal("cleanup ran") })
	if b, err := os.ReadFile(logFile); err == nil && len(b) != 0 {
		t.Fatalf("unexpected log: %q", b)
	}
}

func TestRateOKSpendLifecycle(t *testing.T) {
	s, clk, _ := newTestStore(t)

	if !s.RateOK("last-restart", time.Hour) {
		t.Fatal("fresh budget should be OK")
	}
	s.RateSpend("last-restart")
	if s.RateOK("last-restart", time.Hour) {
		t.Fatal("just-spent budget should not be OK")
	}
	clk.now = clk.now.Add(30 * time.Minute)
	if s.RateOK("last-restart", time.Hour) {
		t.Fatal("half-window budget should still be blocked")
	}
	clk.now = clk.now.Add(31 * time.Minute)
	if !s.RateOK("last-restart", time.Hour) {
		t.Fatal("expired budget should be OK")
	}
}

// TestClearBudgetDropsRamMirror: a bare file delete leaves the
// lastSpent RAM mirror alive and RateOKIn verdicts on
// max(disk, ram) — the cooldown would survive the file's removal
// for the rest of the process. ClearBudget must drop both halves.
func TestClearBudgetDropsRamMirror(t *testing.T) {
	s, _, _ := newTestStore(t)

	s.RateSpend("wedged-seen-abc")
	if s.RateOK("wedged-seen-abc", time.Hour) {
		t.Fatal("just-spent budget should be blocked")
	}
	// Simulate the old raw os.Remove: file gone, RAM mirror stays.
	if err := os.Remove(filepath.Join(s.Dir, "wedged-seen-abc")); err != nil {
		t.Fatal(err)
	}
	if s.RateOK("wedged-seen-abc", time.Hour) {
		t.Fatal("phantom cooldown: RAM lastSpent outlived the file")
	}
	// ClearBudget on the mirror-only state still clears it.
	s.ClearBudget("wedged-seen-abc")
	if !s.RateOK("wedged-seen-abc", time.Hour) {
		t.Fatal("ClearBudget must drop the RAM mirror")
	}
	// File+mirror together: the normal dynamic-marker path.
	s.RateSpend("veth-seen-cali1")
	s.ClearBudget("veth-seen-cali1")
	if !s.RateOK("veth-seen-cali1", time.Hour) {
		t.Fatal("ClearBudget must clear file and mirror together")
	}
	if _, err := os.Stat(filepath.Join(s.Dir, "veth-seen-cali1")); !os.IsNotExist(err) {
		t.Fatal("budget file still present after ClearBudget")
	}
	// Absent file is already clear — no error, mirror still dropped.
	s.ClearBudget("never-spent")
}

func TestRateOKGarbageIsOK(t *testing.T) {
	s, _, _ := newTestStore(t)
	p := filepath.Join(s.Dir, "last-x")
	if err := os.WriteFile(p, []byte("garbage\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !s.RateOK("last-x", time.Hour) {
		t.Fatal("garbage budget should read as unspent")
	}
}

// TestRateOKSmallFutureStampStaysCooled: a stamp a hair into the
// future (clock step noise, concurrent readers) is exactly "not
// expired yet" (fail-closed) — the verdict no longer depends on the
// sign accident of (negative-age >= interval) surviving every
// interval comparison. Sub-margin future stamps leave the file
// untouched.
func TestRateOKSmallFutureStampStaysCooled(t *testing.T) {
	s, clk, _ := newTestStore(t)

	stamp := clk.now.Add(30 * time.Second) // inside the 60s skew margin
	s.WriteEpochFile(filepath.Join(s.Dir, "last-stepped"), stamp.Unix())

	if s.RateOK("last-stepped", time.Hour) {
		t.Fatal("future stamp must stay cooled, not open the gate")
	}
	if s.RateTrySpend("last-stepped", time.Hour) {
		t.Fatal("RateTrySpend must inherit the clamp through its RateOK check")
	}
	if got := s.Epoch(filepath.Join(s.Dir, "last-stepped")); got != stamp.Unix() {
		t.Fatalf("sub-margin clamp rewrote the stamp: got %d want %d",
			got, stamp.Unix())
	}
	// Once the clock passes the stamp the budget expires normally.
	clk.now = clk.now.Add(2 * time.Hour)
	if !s.RateOK("last-stepped", time.Hour) {
		t.Fatal("expired stamp must be OK again after the clock catches up")
	}
}

// TestRateOKFutureStampBeyondSkewHeals: a stamp HOURS into the
// future is a boot-skew artifact, not a cooldown (cicd vmi2940967
// 2026-11-19 — the VM booted with UTC+7 stored as RTC/UTC, one
// writable-layer spend wrote its budget ~5h ahead, NTP stepped the
// kernel back, and the clamp starved the scan until wall time
// crawled past the stamp). Beyond the 60s margin the budget heals:
// re-stamped to now on disk AND in the RAM mirror, gate closed for
// one interval, then expires normally.
func TestRateOKFutureStampBeyondSkewHeals(t *testing.T) {
	s, clk, _ := newTestStore(t)

	p := filepath.Join(s.Dir, "last-skewed")
	s.WriteEpochFile(p, clk.now.Add(5*time.Hour).Unix())

	if s.RateOK("last-skewed", time.Hour) {
		t.Fatal("just-healed budget must read freshly spent")
	}
	if got, want := s.Epoch(p), clk.now.Unix(); got != want {
		t.Fatalf("heal stamp=%d want %d", got, want)
	}
	// The RAM mirror must carry the heal too — a second verdict
	// max(disk, ram) would otherwise resurrect the skew stamp.
	if s.RateOK("last-skewed", time.Hour) {
		t.Fatal("healed budget must stay cooled for the interval")
	}
	clk.now = clk.now.Add(2 * time.Hour)
	if !s.RateOK("last-skewed", time.Hour) {
		t.Fatal("healed budget must expire on its own interval")
	}
}

func TestRateTrySpendSerializes(t *testing.T) {
	s, _, _ := newTestStore(t)
	if !s.RateTrySpend("last-restart", time.Hour) {
		t.Fatal("first try-spend should win")
	}
	if s.RateTrySpend("last-restart", time.Hour) {
		t.Fatal("second try-spend inside window should lose")
	}
}

func TestIncrCounter(t *testing.T) {
	s, _, _ := newTestStore(t)
	if got := s.Incr("consecutive-x"); got != 1 {
		t.Fatalf("first incr = %d, want 1", got)
	}
	if got := s.Incr("consecutive-x"); got != 2 {
		t.Fatalf("second incr = %d, want 2", got)
	}
	if got := s.Counter("consecutive-x"); got != 2 {
		t.Fatalf("counter = %d, want 2", got)
	}
	// Garbage reads as 0 → next incr is 1.
	if err := os.WriteFile(filepath.Join(s.Dir, "consecutive-y"),
		[]byte("junk\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := s.Incr("consecutive-y"); got != 1 {
		t.Fatalf("incr over garbage = %d, want 1", got)
	}
	s.ResetCounter("consecutive-x")
	if got := s.Counter("consecutive-x"); got != 0 {
		t.Fatalf("counter after reset = %d", got)
	}
}

func TestSuspectLogThrottles(t *testing.T) {
	s, clk, logFile := newTestStore(t)

	s.SuspectLog("k", "first", time.Hour)
	s.SuspectLog("k", "second", time.Hour)
	if n := strings.Count(testutil.ReadFile(t, logFile), "first"); n != 1 {
		t.Fatalf("first logged %d times", n)
	}
	if strings.Contains(testutil.ReadFile(t, logFile), "second") {
		t.Fatal("throttled line leaked into log")
	}
	clk.now = clk.now.Add(61 * time.Minute)
	s.SuspectLog("k", "third", time.Hour)
	if !strings.Contains(testutil.ReadFile(t, logFile), "third") {
		t.Fatal("cadence-expired reminder missing")
	}
}

func TestHeartbeatSeedsAndRefreshes(t *testing.T) {
	s, clk, _ := newTestStore(t)

	s.Heartbeat()
	installed := filepath.Join(s.Dir, "installed")
	lastRun := filepath.Join(s.Dir, "last-run")
	if testutil.ReadFile(t, installed) != "1700000000\n" {
		t.Fatal("installed not seeded")
	}

	// last-run refreshes every call; installed keeps baseline.
	clk.now = clk.now.Add(time.Hour)
	s.Heartbeat()
	if testutil.ReadFile(t, lastRun) != strconv.FormatInt(clk.now.Unix(), 10)+"\n" {
		t.Fatal("last-run not refreshed")
	}
	if testutil.ReadFile(t, installed) != "1700000000\n" {
		t.Fatal("installed baseline moved")
	}
}

func TestInitHeartbeatFilesOnlySeedsAbsent(t *testing.T) {
	s, clk, _ := newTestStore(t)

	if err := s.InitHeartbeatFiles(); err != nil {
		t.Fatal(err)
	}
	clk.now = clk.now.Add(time.Hour)
	if err := s.InitHeartbeatFiles(); err != nil {
		t.Fatal(err)
	}
	// last-run must NOT be refreshed by the init variant.
	if got := s.Epoch(filepath.Join(s.Dir, "last-run")); got != 1700000000 {
		t.Fatalf("init refreshed last-run: %d", got)
	}
}

func TestStampLastRunNoInstalled(t *testing.T) {
	s, _, _ := newTestStore(t)
	s.StampLastRun()
	if _, err := os.Stat(filepath.Join(s.Dir, "installed")); !os.IsNotExist(err) {
		t.Fatal("StampLastRun must not seed installed")
	}
	if s.Epoch(filepath.Join(s.Dir, "last-run")) != 1700000000 {
		t.Fatal("last-run not stamped")
	}
}

// TestOwnerLatchSharedHold: a multi-owner latch survives the FIRST
// owner's exit — pod-teardown's "nothing wedged" must not delete a
// latch ctr-tasks still holds for an unkillable orphan shim. The
// file leaves only when the last owner releases, with exactly one
// STATE-ENTER and one STATE-EXIT for the whole episode.
func TestOwnerLatchSharedHold(t *testing.T) {
	s, _, logFile := newTestStore(t)

	s.EnterFrom("wedged", "ctr-tasks", "shim pid=9 state=D")
	s.ExitFrom("wedged", "pod-teardown", nil)

	if !s.Exists("wedged") {
		t.Fatal("latch cleared while ctr-tasks still holds it")
	}
	log := testutil.ReadFile(t, logFile)
	if strings.Contains(log, "STATE-EXIT: wedged") {
		t.Fatalf("STATE-EXIT logged while an owner still holds: %q", log)
	}
	if n := strings.Count(log, "STATE-ENTER: wedged"); n != 1 {
		t.Fatalf("STATE-ENTER logged %d times want 1", n)
	}

	// The surviving owner's hold releases → the file goes + one
	// STATE-EXIT total.
	s.ExitFrom("wedged", "ctr-tasks", nil)
	if s.Exists("wedged") {
		t.Fatal("latch still present after last owner released")
	}
	log = testutil.ReadFile(t, logFile)
	if n := strings.Count(log, "STATE-EXIT: wedged"); n != 1 {
		t.Fatalf("STATE-EXIT logged %d times want 1", n)
	}
}

// TestOwnerLatchExitWithoutHold: an ExitFrom from an owner that
// never held — and with no other owner recorded (post-restart, or
// a latch minted through plain Enter) — falls back to legacy
// single-owner semantics and removes the file, so stale latches
// still clear instead of waiting for the janitor's 24h reap.
func TestOwnerLatchExitWithoutHold(t *testing.T) {
	s, _, _ := newTestStore(t)
	s.Enter("wedged", "") // plain Enter — no owner recorded
	s.ExitFrom("wedged", "pod-teardown", nil)
	if s.Exists("wedged") {
		t.Fatal("owner-less latch survived an ExitFrom")
	}
}

// TestOwnerLatchSecondOwnerJoins: a second owner joining an already-
// held latch must not re-log STATE-ENTER (file already present) —
// the log contract stays one line per episode.
func TestOwnerLatchSecondOwnerJoins(t *testing.T) {
	s, _, logFile := newTestStore(t)
	s.EnterFrom("wedged", "ctr-tasks", "")
	s.EnterFrom("wedged", "pod-teardown", "")
	if n := strings.Count(testutil.ReadFile(t, logFile),
		"STATE-ENTER: wedged"); n != 1 {
		t.Fatalf("STATE-ENTER logged %d times want 1", n)
	}
	// First owner releases — file stays for the second.
	s.ExitFrom("wedged", "ctr-tasks", nil)
	if !s.Exists("wedged") {
		t.Fatal("latch cleared while pod-teardown still holds")
	}
	s.ExitFrom("wedged", "pod-teardown", nil)
	if s.Exists("wedged") {
		t.Fatal("latch present after all owners released")
	}
}

// TestOwnerLatchLegacyFile: a latch file minted OUTSIDE the owner
// API (plain Enter, or a pre-restart EnterFrom) is treated as held
// by every DECLARED owner of a shared latch — the first ExitFrom
// seeds the remaining owners, so a check that never held it can't
// clear it; once every declared owner has released, the file exits.
// "wedged" here must be the real shared latch so SharedOwners
// resolves its declared set.
func TestOwnerLatchLegacyFile(t *testing.T) {
	s, _, _ := newTestStore(t)
	name := latchdefs.LatchPodTeardownWedged
	s.Enter(name, "") // legacy file — no recorded owners

	// One owner's release must NOT clear the file — the seed
	// treats the legacy file as held by every declared owner, so
	// ctr-tasks' hold remains (a check that never EnterFrom'ed
	// can't kill another owner's latch — the
	// TestListFailureKeepsLatch scenario).
	s.ExitFrom(name, "pod-teardown", nil)
	if !s.Exists(name) {
		t.Fatal("legacy shared latch cleared after one owner's release")
	}
	// Every declared owner has now released → the stale latch
	// exits on the SAME cycle, not the janitor's 24h reap.
	s.ExitFrom(name, "ctr-tasks", nil)
	if !s.Exists(name) {
		t.Fatal("legacy shared latch cleared while mountinfo-hygiene still declared")
	}
	s.ExitFrom(name, "mountinfo-hygiene", nil)
	if s.Exists(name) {
		t.Fatal("legacy shared latch kept after all declared owners released")
	}
}

// TestAppendLogRotates: past watchdogLogMaxBytes the log is renamed
// to <file>.1 and the new line lands in a fresh file — the shrink
// is what nodereporter's offset reset keys on.
func TestAppendLogRotates(t *testing.T) {
	s, _, logFile := newTestStore(t)
	big := strings.Repeat("x", int(watchdogLogMaxBytes))
	if err := os.WriteFile(logFile, []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	s.AppendLog("after-rotation")
	if got := testutil.ReadFile(t, logFile); !strings.Contains(got, "after-rotation") ||
		len(got) > 1024 {
		t.Fatalf("fresh log = %d bytes, want just the new line", len(got))
	}
	rotated, err := os.ReadFile(logFile + ".1")
	if err != nil || len(rotated) != len(big) {
		t.Fatalf("rotated .1 = %d bytes err=%v, want %d",
			len(rotated), err, len(big))
	}
}

// TestSharedStoreSharesSyncStatePerDir: Shared hands every caller a
// Store whose SYNC STATE (owners registry + mutex) is the per-dir
// singleton, while the Store's LogFile/Now/Log stay the CALLER'S OWN
// — the first construction must not impose its logger/clock/log
// file on later subsystems (hostmetrics used to win the subsystem
// label for every later package's watchdog lines; nodereporter's
// readers-only empty LogFile used to mute the shared handle).
func TestSharedStoreSharesSyncStatePerDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wd")
	logA := filepath.Join(t.TempDir(), "a-watchdog.log")

	a := Shared(dir, logA, nil, nil)
	// Same dir, differently spelled — the canonical key collapses it.
	b := Shared(filepath.Join(dir, "..", filepath.Base(dir)), "", nil, nil)

	// Per-caller config: b's empty logFile must NOT inherit a's —
	// nodereporter (LogFile "") and an appending subsystem coexist.
	if a.LogFile != logA {
		t.Fatalf("a.LogFile = %q, want its own %q", a.LogFile, logA)
	}
	if b.LogFile != "" {
		t.Fatalf("b.LogFile = %q, want the caller's own empty handle", b.LogFile)
	}
	// Per-caller Now: each store stamps with its OWN clock.
	clkA := &testClock{now: time.Unix(1700000000, 0)}
	clkB := &testClock{now: time.Unix(1700005000, 0)}
	sa := Shared(dir, "", clkA.fn, nil)
	sb := Shared(dir, "", clkB.fn, nil)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	sa.StampLastRun()
	if got := sb.Epoch(filepath.Join(sb.Dir, "last-run")); got != 1700000000 {
		t.Fatalf("sb observed sa's stamp as %d — Now must stay per-caller", got)
	}
	// Per-caller Log: each store resolves its own logger func.
	useA := false
	c := Shared(dir, "", nil, func() *slog.Logger {
		useA = true
		return slog.Default()
	})
	c.AppendLog("via-c")
	if !useA {
		t.Fatal("AppendLog must resolve the store's OWN Log func")
	}

	// SHARED sync state: an owner registered through a must be
	// visible to b — the multi-owner latch outlives a release that
	// goes through a DIFFERENT Store instance over the same dir.
	name := "shared-latch"
	a.EnterFrom(name, "workerhygiene", "")
	b.ExitFrom(name, "workerhygiene", nil)
	if a.Exists(name) {
		t.Fatal("b's release did not see a's registered hold — owners registry not shared")
	}

	// A different dir is its own sync state.
	other := Shared(filepath.Join(t.TempDir(), "kinedb-guard"), "", nil, nil)
	other.EnterFrom("shared-latch", "pod-teardown", "")
	if a.shared == other.shared {
		t.Fatal("a different dir must not share the sync state")
	}
	// New() stays private: two New copies over one dir do NOT share.
	p1, p2 := New(dir, "", nil, nil), New(dir, "", nil, nil)
	if p1.shared == p2.shared {
		t.Fatal("hand-built New stores must keep private sync cores")
	}
}

// TestJournalLatchOwnerIsolationAcrossHygienes: the REAL shared
// latch contract — workerhygiene's release must not delete the latch
// controllerhygiene is still failing under, and vice versa; the file
// leaves only when BOTH owners released (fresh or seeded holds), so
// one hygiene's healthy journal read can never clear the other's
// blindness episode. This is the Store-level mechanism
// wdeps.NoteJournalRead and cdeps.noteJournalRead drive through
// EnterFrom/ExitFrom with journalwatch's owner ids and the
// latchdefs.Owners declaration for journal-unreadable.
func TestJournalLatchOwnerIsolationAcrossHygienes(t *testing.T) {
	s, _, logFile := newTestStore(t)
	name := latchdefs.LatchJournalUnreadable

	// controllerhygiene latches mid-episode (its journal blind).
	s.EnterFrom(name, "controllerhygiene", "journald-wide empty reply")
	// workerhygiene joins the episode with its own enter edge.
	s.EnterFrom(name, "workerhygiene", "k0sworker snapshot empty")

	// workerhygiene recovers first — the latch MUST survive for the
	// still-blind controller.
	s.ExitFrom(name, "workerhygiene", nil)
	if !s.Exists(name) {
		t.Fatal("worker's healthy read deleted controller's live episode")
	}
	if strings.Contains(testutil.ReadFile(t, logFile), "STATE-EXIT: "+name) {
		t.Fatal("STATE-EXIT logged while controllerhygiene still holds")
	}

	// The surviving owner re-asserts its hold each blind read (mtime
	// refresh path) — still no exit.
	s.EnterFrom(name, "controllerhygiene", "still blind")
	if !s.Exists(name) {
		t.Fatal("re-assert lost the latch")
	}

	// Controller recovers — the last release exits exactly once.
	s.ExitFrom(name, "controllerhygiene", nil)
	if s.Exists(name) {
		t.Fatal("latch stuck after the last owner released")
	}
	if n := strings.Count(testutil.ReadFile(t, logFile),
		"STATE-EXIT: "+name); n != 1 {
		t.Fatalf("STATE-EXIT logged %d times want 1", n)
	}
}

// TestJournalLatchLegacyFileSeed: after an AGENT RESTART the latch
// file exists with an empty owner registry — ExitFrom must seed the
// declared owners so the FIRST releaser cannot clear a latch the
// other hygiene may still be failing under (the pre-owner-scoping
// bug this store contract exists to kill).
func TestJournalLatchLegacyFileSeed(t *testing.T) {
	s, _, _ := newTestStore(t)
	name := latchdefs.LatchJournalUnreadable
	s.Enter(name, "") // pre-restart file, no recorded owners

	// Worker comes back healthy and releases first.
	s.ExitFrom(name, "workerhygiene", nil)
	if !s.Exists(name) {
		t.Fatal("first post-restart release cleared the shared latch")
	}
	// Controller's next blind read re-asserts; its later release is
	// the last one and exits.
	s.EnterFrom(name, "controllerhygiene", "still blind")
	s.ExitFrom(name, "controllerhygiene", nil)
	if s.Exists(name) {
		t.Fatal("latch stuck after every declared owner released")
	}
}

// TestRegisterActiveOwnerPostRestartSeed: RegisterActiveOwner is what
// keeps a post-restart ExitFrom from seeding phantom holds for
// producers that never run on this node. journal-unreadable declares
// {workerhygiene, controllerhygiene}; on a worker-only node only
// workerhygiene registers, so the legacy-file seed intersects down to
// the live set and the worker's release exits the latch instead of
// leaving a controllerhygiene hold nothing will ever release.
func TestRegisterActiveOwnerPostRestartSeed(t *testing.T) {
	name := latchdefs.LatchJournalUnreadable

	t.Run("worker-only node releases cleanly", func(t *testing.T) {
		s, _, _ := newTestStore(t)
		s.RegisterActiveOwner("workerhygiene")
		s.Enter(name, "") // pre-restart file, no recorded owners

		s.ExitFrom(name, "workerhygiene", nil)
		if s.Exists(name) {
			t.Fatal("phantom controllerhygiene hold kept the latch " +
				"past the last live owner's release")
		}
	})

	t.Run("both producers keep staged holds", func(t *testing.T) {
		s, _, _ := newTestStore(t)
		s.RegisterActiveOwner("workerhygiene")
		s.RegisterActiveOwner("controllerhygiene")
		s.Enter(name, "")

		// Worker's release leaves the seeded controllerhygiene hold —
		// the intersected set is stored back as the owner registry.
		s.ExitFrom(name, "workerhygiene", nil)
		if !s.Exists(name) {
			t.Fatal("latch cleared while registered controllerhygiene holds")
		}
		s.ExitFrom(name, "controllerhygiene", nil)
		if s.Exists(name) {
			t.Fatal("latch stuck after every registered owner released")
		}
	})

	t.Run("unregistered owner cannot release", func(t *testing.T) {
		s, _, _ := newTestStore(t)
		s.RegisterActiveOwner("workerhygiene")
		s.Enter(name, "")

		// A controllerhygiene release on a node where it never
		// registered must not touch the worker's seeded hold.
		s.ExitFrom(name, "controllerhygiene", nil)
		if !s.Exists(name) {
			t.Fatal("unregistered owner's release cleared the latch")
		}
		s.ExitFrom(name, "workerhygiene", nil)
		if s.Exists(name) {
			t.Fatal("registered owner's release did not exit the latch")
		}
	})
}

// TestRegisterActiveOwnerSharedAcrossHandles: the active-producer set
// lives on the per-dir sharedState, so a registration through one
// Shared handle is visible to every other handle over the same dir —
// production wires stores through subframe.StoreAt/Shared, never New.
func TestRegisterActiveOwnerSharedAcrossHandles(t *testing.T) {
	dir := t.TempDir()
	clk := &testClock{now: time.Unix(1700000000, 0)}
	a := Shared(dir, "", clk.fn, nil)
	b := Shared(dir, "", clk.fn, nil)
	name := latchdefs.LatchJournalUnreadable

	a.RegisterActiveOwner("workerhygiene")
	a.Enter(name, "")

	// b never registered anything itself — the release still seeds
	// only the live producers because a's registration is shared.
	b.ExitFrom(name, "workerhygiene", nil)
	if a.Exists(name) {
		t.Fatal("registration through handle a not visible to handle b")
	}
}

func TestTmpNameStaysOutOfStateScan(t *testing.T) {
	s, _, _ := newTestStore(t)
	// A failed write must not strand a "state-x.tmp"-shaped file —
	// the .tmp-<base> convention keeps staging invisible to the
	// hostmetrics state-* scan either way.
	s.WriteEpochFile(s.Path("probe"), 1)
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "state-") &&
			strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("tmp file visible to state-* scan: %s", e.Name())
		}
	}
}

// RateOKIn/RateSpendIn with dir="" fall back to the Store's own Dir —
// the same default RateOK/RateSpend carry (controllerhygiene's
// rateOK(dir,...) parity for budgets outside Dir).
func TestRateSpendInEmptyDirUsesStoreDir(t *testing.T) {
	s, _, _ := newTestStore(t)
	s.RateSpendIn("", "budget-x")
	if got := testutil.ReadFile(t, filepath.Join(s.Dir, "budget-x")); got != "1700000000\n" {
		t.Fatalf("budget content = %q", got)
	}
	if s.RateOKIn("", "budget-x", time.Hour) {
		t.Fatal("just-spent budget must not be ok")
	}
	// An explicit dir stays independent of the fallback.
	if !s.RateOKIn(t.TempDir(), "budget-x", time.Hour) {
		t.Fatal("budget absent in an explicit dir must be ok")
	}
}

// StampLastRun no-ops on an empty Dir — the path helpers produce bare
// filenames there and a watchdog-less host must not stamp CWD.
func TestStampLastRunEmptyDirNoop(t *testing.T) {
	s := New("", "", nil, nil)
	s.StampLastRun() // must not panic or write
}

// Incr returns 0 when the epoch write fails — the streak is lost,
// never invented (ctr_inc parity).
func TestIncrWriteFailureReturnsZero(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "missing"), "", nil, nil)
	if got := s.Incr("consecutive-x"); got != 0 {
		t.Fatalf("Incr = %d want 0 on unwritable dir", got)
	}
}

// Heartbeat/InitHeartbeatFiles on a Dir that cannot be created:
// Heartbeat warns and returns (best-effort, same contract as the
// MkdirAll-fail branch in appendFile), InitHeartbeatFiles
// propagates the mkdir error.
func TestHeartbeatMkdirFailure(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	clk := &testClock{now: time.Unix(1700000000, 0)}
	s := New(filepath.Join(blocker, "sub"), "", clk.fn, nil)
	s.Heartbeat() // must not panic
	if err := s.InitHeartbeatFiles(); err == nil ||
		!strings.Contains(err.Error(), "mkdir") {
		t.Fatalf("InitHeartbeatFiles err = %v, want mkdir failure", err)
	}
}

// A latch path that cannot be removed (a non-empty dir squatting on
// state-<name>) reports the exit as not-taken — no STATE-EXIT line.
func TestExitRemoveFailureKeepsLatch(t *testing.T) {
	s, _, logFile := newTestStore(t)
	s.Enter("real", "") // seed the log so absence is assertable
	p := s.Path("squat")
	if err := os.MkdirAll(filepath.Join(p, "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if s.Exit("squat", nil) {
		t.Fatal("Exit reported removal of an unremovable latch")
	}
	if strings.Contains(testutil.ReadFile(t, logFile), "STATE-EXIT: squat") {
		t.Fatal("STATE-EXIT logged for a latch that survived removal")
	}
}

// ExitFrom on a latch whose file vanished underneath (removed
// out-of-band before the last owner released) exits quietly: no
// STATE-EXIT line, no cleanup run.
func TestExitFromMissingLatchFile(t *testing.T) {
	s, _, logFile := newTestStore(t)
	s.EnterFrom("wedged", "a", "")
	if err := os.Remove(s.Path("wedged")); err != nil {
		t.Fatal(err)
	}
	var cleaned bool
	s.ExitFrom("wedged", "a", func() { cleaned = true })
	if cleaned {
		t.Fatal("cleanup ran on a vanished latch")
	}
	if strings.Contains(testutil.ReadFile(t, logFile), "STATE-EXIT: wedged") {
		t.Fatal("STATE-EXIT logged for a latch that was already gone")
	}
}

// ExitFrom passes the cleanup hook through on a real exit — the
// journal wiring drops its suspect budgets through it.
func TestExitFromRunsCleanup(t *testing.T) {
	s, _, logFile := newTestStore(t)
	s.EnterFrom("wedged", "a", "")
	var cleaned bool
	s.ExitFrom("wedged", "a", func() { cleaned = true })
	if !cleaned {
		t.Fatal("cleanup hook not run")
	}
	if !strings.Contains(testutil.ReadFile(t, logFile), "STATE-EXIT: wedged") {
		t.Fatal("STATE-EXIT missing after the last owner released")
	}
}

func TestRAMLatchesEnumeratesPrefixAndFixedUnderDir(t *testing.T) {
	s, _, _ := newTestStore(t)
	otherDir := t.TempDir()

	prefixLatch := latchdefs.LatchCiliumIPAMPrefix + "10-0-0-5"
	fixedLatch := latchdefs.LatchFilesystemReadonly
	nowEpoch := s.Now().Unix()

	s.shared.ramMu.Lock()
	s.shared.ramEpochs = map[string]int64{
		filepath.Clean(s.Path(prefixLatch)):                      nowEpoch,
		filepath.Clean(s.Path(fixedLatch)):                       nowEpoch,
		filepath.Clean(filepath.Join(s.Dir, "last-restart")):     nowEpoch,
		filepath.Clean(filepath.Join(otherDir, "state-sibling")): nowEpoch,
		filepath.Clean(filepath.Join(s.Dir, "sub", "state-sub")): nowEpoch,
	}
	s.shared.ramMu.Unlock()

	got := map[string]bool{}
	for _, name := range s.RAMLatches() {
		got[name] = true
	}
	if len(got) != 2 || !got[prefixLatch] || !got[fixedLatch] {
		t.Fatalf("RAMLatches = %v, want {%q, %q}", got, prefixLatch, fixedLatch)
	}

	if !s.Exit(prefixLatch, nil) {
		t.Fatal("Exit on RAM-only prefix latch returned false")
	}
	gotAfter := s.RAMLatches()
	if len(gotAfter) != 1 || gotAfter[0] != fixedLatch {
		t.Fatalf("RAMLatches after Exit = %v, want [%q]", gotAfter, fixedLatch)
	}
}

func TestReadWriteClearString(t *testing.T) {
	s, _, _ := newTestStore(t)
	if got := s.ReadString("nebula-cert-sha256-interdc"); got != "" {
		t.Fatalf("initial ReadString = %q, want empty", got)
	}
	if err := s.WriteString("nebula-cert-sha256-interdc", "deadbeef"); err != nil {
		t.Fatalf("WriteString err=%v", err)
	}
	if got := s.ReadString("nebula-cert-sha256-interdc"); got != "deadbeef" {
		t.Fatalf("ReadString = %q, want deadbeef", got)
	}
	s.ClearFile("nebula-cert-sha256-interdc")
	if got := s.ReadString("nebula-cert-sha256-interdc"); got != "" {
		t.Fatalf("after ClearFile ReadString = %q, want empty", got)
	}
}

func TestExitRemovesDanglingSymlinkLatch(t *testing.T) {
	s, _, _ := newTestStore(t)
	p := filepath.Join(s.Dir, latchdefs.LatchFilePrefix+"broken-symlink")
	if err := os.Symlink("/nonexistent/target", p); err != nil {
		t.Fatal(err)
	}
	if !s.Exit("broken-symlink", nil) {
		t.Fatal("Exit returned false on dangling symlink latch")
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("dangling symlink latch still exists after Exit: err=%v", err)
	}
}

func TestWriteEpochFile(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, "", nil, nil)

	okPath := filepath.Join(dir, "last-check")
	if !s.WriteEpochFile(okPath, 1700000123) {
		t.Fatal("WriteEpochFile(valid) returned false, want true")
	}
	if got := s.Epoch(okPath); got != 1700000123 {
		t.Fatalf("Epoch = %d, want 1700000123", got)
	}

	// Non-ENOSPC/EROFS error (parent path is a regular file) returns false.
	fileAsParent := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(fileAsParent, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if s.WriteEpochFile(filepath.Join(fileAsParent, "child"), 42) {
		t.Fatal("WriteEpochFile(ENOTDIR) returned true, want false")
	}
}

func TestWriteEpochFileNoSync(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, "", nil, nil)

	okPath := filepath.Join(dir, "last-rvc")
	// Seed a stale RAM fallback entry and verify successful WriteEpochFileNoSync clears it.
	s.shared.ramMu.Lock()
	s.shared.ramEpochs = map[string]int64{filepath.Clean(okPath): 9999999999}
	s.shared.ramMu.Unlock()

	if !s.WriteEpochFileNoSync(okPath, 1700000123) {
		t.Fatal("WriteEpochFileNoSync(valid) returned false, want true")
	}
	if got := s.Epoch(okPath); got != 1700000123 {
		t.Fatalf("Epoch = %d, want 1700000123 (stale ramEpochs should be cleared)", got)
	}

	// Non-ENOSPC/EROFS error (parent path is a regular file) returns false.
	fileAsParent := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(fileAsParent, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if s.WriteEpochFileNoSync(filepath.Join(fileAsParent, "child"), 42) {
		t.Fatal("WriteEpochFileNoSync(ENOTDIR) returned true, want false")
	}
}

func TestPruneExpiredBudgetsReChecksUnderLock(t *testing.T) {
	s, clk, _ := newTestStore(t)
	now := clk.now
	oldEpoch := now.Add(-2 * time.Hour).Unix()
	s.WriteEpochFile(filepath.Join(s.Dir, "last-ip-stale"), oldEpoch)
	s.WriteEpochFile(filepath.Join(s.Dir, "last-ip-fresh"), oldEpoch)

	// Simulate the TOCTOU window: clearBudgetIfExpiredLocked must preserve a
	// budget refreshed via RateSpend before acquiring s.shared.mu.
	s.RateSpend("last-ip-fresh")
	cutoff := now.Add(-1 * time.Hour).Unix()

	s.shared.mu.Lock()
	s.clearBudgetIfExpiredLocked("last-ip-stale", cutoff)
	s.clearBudgetIfExpiredLocked("last-ip-fresh", cutoff)
	s.shared.mu.Unlock()

	if _, err := os.Stat(filepath.Join(s.Dir, "last-ip-stale")); !os.IsNotExist(err) {
		t.Fatalf("expected stale budget to be pruned, stat err=%v", err)
	}
	if s.RateOK("last-ip-fresh", 10*time.Minute) {
		t.Fatal("freshly spent budget was unexpectedly wiped by clearBudgetIfExpiredLocked")
	}

	// Also exercise PruneExpiredBudgets concurrently with RateTrySpend under -race.
	var wg sync.WaitGroup
	for i := range 20 {
		name := fmt.Sprintf("last-ip-race-%d", i)
		s.WriteEpochFile(filepath.Join(s.Dir, name), oldEpoch)
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.PruneExpiredBudgets("last-ip-race-", time.Hour)
	}()
	go func() {
		defer wg.Done()
		for i := range 20 {
			s.RateSpend(fmt.Sprintf("last-ip-race-%d", i))
		}
	}()
	wg.Wait()
}

func TestLatchMetaRAMFallbackShadowsStaleDiskAndClearsOnDiskWriteOrExit(t *testing.T) {
	s, _, _ := newTestStore(t)
	name := "node-overloaded"
	s.Enter(name, "")
	s.SetLatchMeta(name, "wchan_class=kernel_other")
	if got := s.LatchMeta(name); got != "wchan_class=kernel_other" {
		t.Fatalf("initial LatchMeta = %q, want wchan_class=kernel_other", got)
	}

	// Simulate an ENOSPC/EROFS RAM fallback update while stale disk metadata
	// still exists at MetaPath(name).
	metaKey := filepath.Clean(s.MetaPath(name))
	s.shared.ramMu.Lock()
	if s.shared.ramMeta == nil {
		s.shared.ramMeta = map[string]string{}
	}
	s.shared.ramMeta[metaKey] = "wchan_class=remote_storage"
	s.shared.ramMu.Unlock()

	if got := s.LatchMeta(name); got != "wchan_class=remote_storage" {
		t.Fatalf("RAM fallback LatchMeta = %q, want wchan_class=remote_storage (must shadow stale disk)", got)
	}

	// A subsequent successful disk write clears the RAM fallback entry.
	s.SetLatchMeta(name, "wchan_class=memory_reclaim")
	s.shared.ramMu.RLock()
	_, stillInRAM := s.shared.ramMeta[metaKey]
	s.shared.ramMu.RUnlock()
	if stillInRAM {
		t.Fatal("expected ramMeta entry cleared after successful disk SetLatchMeta")
	}
	if got := s.LatchMeta(name); got != "wchan_class=memory_reclaim" {
		t.Fatalf("post-disk-write LatchMeta = %q, want wchan_class=memory_reclaim", got)
	}

	// Exit clears both disk metadata and any RAM fallback entry.
	s.shared.ramMu.Lock()
	s.shared.ramMeta[metaKey] = "wchan_class=stale_ram"
	s.shared.ramMu.Unlock()
	if !s.Exit(name, nil) {
		t.Fatal("expected Exit to succeed")
	}
	if got := s.LatchMeta(name); got != "" {
		t.Fatalf("post-Exit LatchMeta = %q, want empty", got)
	}
}

func TestStoreNilAndZeroSharedGuards(t *testing.T) {
	for _, s := range []*Store{nil, {Dir: t.TempDir()}} {
		_ = s.Path("x")
		if s.Exists("x") {
			t.Fatal("Exists must return false on nil/uninitialized Store")
		}
		if got := s.RAMLatches(); len(got) != 0 {
			t.Fatalf("RAMLatches = %v, want empty", got)
		}
		s.Enter("x", "extra")
		if s.EnterFresh("x", "extra") {
			t.Fatal("EnterFresh must return false on nil/uninitialized Store")
		}
		s.RegisterActiveOwner("owner")
		if s.Exit("x", nil) {
			t.Fatal("Exit must return false on nil/uninitialized Store")
		}
		s.EnterFrom("x", "owner", "extra")
		if s.ReapStaleLatch("x") {
			t.Fatal("ReapStaleLatch must return false on nil/uninitialized Store")
		}
		if got := s.ReadString("k"); got != "" {
			t.Fatalf("ReadString = %q, want empty", got)
		}
		if err := s.WriteString("k", "v"); err != nil {
			t.Fatalf("WriteString err = %v", err)
		}
		s.ClearFile("k")
		s.ExitFrom("x", "owner", nil)
		s.ClearBudget("last-x")
		s.PruneMarkers("last-", nil)
		s.PruneExpiredBudgets("last-", time.Minute)
	}
}

func TestEnterFlushesRAMFallbackLatchOnDiskRecovery(t *testing.T) {
	s, _, logFile := newTestStore(t)
	name := latchdefs.LatchFilesystemReadonly
	p := s.Path(name)
	mp := s.MetaPath(name)
	key := filepath.Clean(p)
	mkey := filepath.Clean(mp)

	// Simulate an ENOSPC/EROFS episode that recorded the latch and metadata in RAM only.
	const origEpoch int64 = 1700000111
	s.shared.ramMu.Lock()
	s.shared.ramEpochs = map[string]int64{key: origEpoch}
	s.shared.ramMeta = map[string]string{mkey: "wchan_class=disk_io"}
	s.shared.ramMu.Unlock()

	// Disk is now writable: EnterFresh must flush to disk, clear RAM fallback,
	// and still return false (no duplicate STATE-ENTER log line).
	if s.EnterFresh(name, "recovered-episode") {
		t.Fatal("EnterFresh returned true when flushing an already RAM-held latch")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("expected latch file flushed to disk: %v", err)
	}
	if got := strings.TrimSpace(testutil.ReadFile(t, p)); got != "1700000111" {
		t.Fatalf("flushed epoch = %q, want 1700000111", got)
	}
	if got := strings.TrimSpace(testutil.ReadFile(t, mp)); got != "wchan_class=disk_io" {
		t.Fatalf("flushed meta = %q, want wchan_class=disk_io", got)
	}
	s.shared.ramMu.RLock()
	_, ramStillHeld := s.shared.ramEpochs[key]
	_, metaStillHeld := s.shared.ramMeta[mkey]
	s.shared.ramMu.RUnlock()
	if ramStillHeld || metaStillHeld {
		t.Fatalf("expected RAM fallback entries cleared after flush (epoch=%v meta=%v)", ramStillHeld, metaStillHeld)
	}
	if logData, err := os.ReadFile(logFile); err == nil && strings.Contains(string(logData), latchdefs.StateEnterPrefix+name) {
		t.Fatalf("duplicate STATE-ENTER logged on RAM->disk flush:\n%s", logData)
	}

	// When the latch file already exists on disk, EnterFresh also flushes any
	// pending ramMeta that failed to persist earlier.
	s.shared.ramMu.Lock()
	s.shared.ramMeta[mkey] = "wchan_class=remote_storage"
	s.shared.ramMu.Unlock()
	if s.EnterFresh(name, "meta-flush") {
		t.Fatal("EnterFresh returned true when disk latch already existed")
	}
	if got := strings.TrimSpace(testutil.ReadFile(t, mp)); got != "wchan_class=remote_storage" {
		t.Fatalf("existing-latch flushed meta = %q, want wchan_class=remote_storage", got)
	}
	s.shared.ramMu.RLock()
	_, metaStillHeld = s.shared.ramMeta[mkey]
	s.shared.ramMu.RUnlock()
	if metaStillHeld {
		t.Fatal("expected ramMeta cleared after existing-latch EnterFresh flush")
	}

	// When s.Dir did not yet exist during the ENOSPC/EROFS window, flushing
	// creates s.Dir via MkdirAll and persists both epoch and metadata.
	nestedDir := filepath.Join(t.TempDir(), "nested", "watchdog")
	sNested := New(nestedDir, "", nil, nil)
	nestedPath := sNested.Path(name)
	nestedMetaPath := sNested.MetaPath(name)
	sNested.shared.ramMu.Lock()
	sNested.shared.ramEpochs = map[string]int64{filepath.Clean(nestedPath): origEpoch}
	sNested.shared.ramMeta = map[string]string{filepath.Clean(nestedMetaPath): "wchan_class=memory_reclaim"}
	sNested.shared.ramMu.Unlock()
	if sNested.EnterFresh(name, "nested-recovery") {
		t.Fatal("EnterFresh returned true when flushing nested RAM latch")
	}
	if got := strings.TrimSpace(testutil.ReadFile(t, nestedPath)); got != "1700000111" {
		t.Fatalf("nested flushed epoch = %q, want 1700000111", got)
	}
	if got := strings.TrimSpace(testutil.ReadFile(t, nestedMetaPath)); got != "wchan_class=memory_reclaim" {
		t.Fatalf("nested flushed meta = %q, want wchan_class=memory_reclaim", got)
	}

	// When disk write still fails, RAM fallback remains intact without re-entering.
	blocker := filepath.Join(t.TempDir(), "file")
	testutil.WriteFile(t, blocker, "x\n")
	sRO := New(blocker, "", nil, nil)
	roKey := filepath.Clean(sRO.Path(name))
	sRO.shared.ramMu.Lock()
	sRO.shared.ramEpochs = map[string]int64{roKey: origEpoch}
	sRO.shared.ramMu.Unlock()
	if sRO.EnterFresh(name, "still-blocked") {
		t.Fatal("EnterFresh returned true while disk still blocked")
	}
	if !sRO.Exists(name) {
		t.Fatal("RAM-held latch lost when disk flush failed")
	}
}
