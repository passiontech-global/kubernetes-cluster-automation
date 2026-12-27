package compact

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestGuardTrigger(t *testing.T) {
	k, _, _ := fixture(t, nil)

	seen := func(head, crev, fz int64) guardState {
		return guardState{head: head, compactRev: crev, freeze: fz, seen: true}
	}
	cases := []struct {
		name                       string
		head, crev, rows, retained int64
		freeze                     int64
		prev                       guardState
		want                       bool
	}{
		{"quiet", 1000, 900, 5000, 100, 0, guardState{}, false},
		{"retained debt", 200000, 10000, 5000, 190000, 0, guardState{}, true},
		{"rows debt", 1000, 900, 500000, 100, 0, guardState{}, true},
		{"frozen fire", 10000, 5000, 6000, 5000, 4, seen(9700, 5000, 3), true},
		// freeze_cycles short of the threshold → quiet.
		{"frozen short", 10000, 5000, 6000, 5000, 3, seen(9700, 5000, 2), false},
		// head not advancing enough → no accumulating debt.
		{"frozen slow head", 9760, 5000, 6000, 4760, 4, seen(9700, 5000, 3), false},
		// retained below the frozen floor → nothing worth compacting.
		{"frozen no debt", 10000, 5000, 6000, 1000, 4, seen(9700, 5000, 3), false},
	}
	for _, c := range cases {
		got, _ := k.guardTrigger(c.head, c.crev, c.rows, c.retained, c.freeze, c.prev)
		if got != c.want {
			t.Fatalf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestGuardFreezeCounter(t *testing.T) {
	k, _, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "MAX(id)", Out: "300|50|1000|1\n"},
	})
	dir := k.d.Cfg.GuardStateDir
	// Previous run: head 100, compact_rev 50, 3 frozen cycles.
	kdeps.WriteIntFile(filepath.Join(dir, guardFileLastHead), 100)
	kdeps.WriteIntFile(filepath.Join(dir, guardFileLastCompactRev), 50)
	kdeps.WriteIntFile(filepath.Join(dir, guardFileFreeze), 3)

	res := k.Cycle(context.Background())
	if res.frozen != 4 {
		t.Fatalf("frozen=%d want 4", res.frozen)
	}
	// State persisted for the next run.
	st := k.readGuardState()
	if st.head != 300 || st.compactRev != 50 || st.freeze != 4 || !st.seen {
		t.Fatalf("state=%+v", st)
	}

	// compact_rev moved → counter resets.
	k.d.Cfg.Run = testutil.NewFakeExec(
		testutil.ExecRule{Substr: "inspect", Out: "true"},
		testutil.ExecRule{Substr: "MAX(id)", Out: "400|300|1000|1\n"},
	).RunStdin
	res = k.Cycle(context.Background())
	if res.frozen != 0 {
		t.Fatalf("frozen=%d want 0 after compact_rev advanced", res.frozen)
	}
}

func TestBuildCompactScript(t *testing.T) {
	k, _, _ := fixture(t, nil)
	// cur=100, target=450001 → chunks 100→150100→300100→450001 = 3.
	s := k.buildCompactScript(100, 450001)
	if got := strings.Count(s, "DO $$"); got != 3 {
		t.Fatalf("chunks=%d want 3:\n%s", got, s)
	}
	for _, want := range []string{
		"pg_try_advisory_lock(20260921)",
		"\\gset", "\\if :kcg_locked",
		`UPDATE "kine" SET prev_revision = GREATEST(prev_revision, 150100) WHERE name = 'compact_rev_key'`,
		"kp.prev_revision != 0",
		"kd.deleted != 0",
		`VACUUM (ANALYZE) "kine";`,
		"pg_advisory_unlock(20260921)",
		kdeps.LockBusyMarker,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("script missing %q:\n%s", want, s)
		}
	}
	// MaxChunks caps the loop.
	s = k.buildCompactScript(0, 100000000)
	if got := strings.Count(s, "DO $$"); got != 20 {
		t.Fatalf("chunks=%d want 20", got)
	}
	// Empty range → no chunks but still lock+vacuum+unlock.
	s = k.buildCompactScript(500, 500)
	if strings.Count(s, "DO $$") != 0 || !strings.Contains(s, "VACUUM") {
		t.Fatalf("empty range script:\n%s", s)
	}
}

var guardStatsRule = testutil.ExecRule{Substr: "MAX(id)", Out: "600000|100|700000|1\n"}

// guardAfterRule answers the post-compact re-read (compact_rev|rows)
// — the only query that opens with MAX(prev_revision).
var guardAfterRule = testutil.ExecRule{
	Substr: "SELECT COALESCE((SELECT MAX(prev_revision)",
	Out:    "599000|695000\n",
}

// compact-step-cap: the step cap clamps an over-wide compaction target so a
// single cycle cannot delete the whole watch-bookmark window.
func TestClampStepTarget(t *testing.T) {
	k, _, _ := fixture(t, nil)

	// Disabled (0 or negative) → the raw head-Tail target.
	k.d.Cfg.MaxStepRevisions = 0
	if got := k.clampStepTarget(100, 599000); got != 599000 {
		t.Fatalf("disabled: got %d want 599000", got)
	}
	k.d.Cfg.MaxStepRevisions = -5
	if got := k.clampStepTarget(100, 599000); got != 599000 {
		t.Fatalf("negative: got %d want 599000", got)
	}

	k.d.Cfg.MaxStepRevisions = 150000
	// Over-wide → clamped to crev + cap.
	if got := k.clampStepTarget(100, 599000); got != 150100 {
		t.Fatalf("capped: got %d want 150100", got)
	}
	// Boundary: exactly cap wide → unchanged.
	if got := k.clampStepTarget(100, 150100); got != 150100 {
		t.Fatalf("boundary: got %d want 150100", got)
	}
	// Narrow target → unchanged.
	if got := k.clampStepTarget(100, 500); got != 500 {
		t.Fatalf("narrow: got %d want 500", got)
	}
}

// compact-step-cap end-to-end: a triggered cycle under the cap compacts only
// up to crev + MaxStepRevisions, not the full head-Tail window.
func TestGuardCycleStepCap(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: "NOTICE:  deleted=10\nUPDATE 1\n"},
		guardAfterRule,
		guardStatsRule,
	})
	k.d.Cfg.MaxStepRevisions = 100000
	// head=600000 crev=100 → retained 599900 fires; raw target
	// 599000, capped to 100100.
	res := k.Cycle(context.Background())
	if !res.ok || !res.fired {
		t.Fatalf("res=%+v", res)
	}
	if !strings.Contains(fr.Joined(), "GREATEST(prev_revision, 100100)") {
		t.Fatalf("step cap not applied in compact script:\n%s", fr.Joined())
	}
}

func TestGuardCycleFiresAndLocks(t *testing.T) {
	k, fr, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: "NOTICE:  deleted=10\nNOTICE:  deleted=5\nUPDATE 1\n"},
		guardAfterRule,
		guardStatsRule,
	})
	res := k.Cycle(context.Background())
	if !res.ok || !res.fired {
		t.Fatalf("res=%+v", res)
	}
	// retained = 599900 > 150000 → fired; target = head-1000.
	var script string
	for _, argv := range fr.Cmds() {
		if s := strings.Join(argv, " "); strings.Contains(s, "pg_try_advisory_lock(20260921)") {
			script = s
		}
	}
	if !strings.Contains(script, "pg_try_advisory_lock(20260921)") {
		t.Fatalf("no advisory lock in session:\n%s", script)
	}
	if !strings.Contains(script, "GREATEST(prev_revision, 150100)") {
		t.Fatalf("first chunk window wrong:\n%s", script)
	}
	if strings.Count(script, "DO $$") != 4 {
		// 599000-100 over 150K chunks = ceil(598900/150000) = 4.
		t.Fatalf("chunks=%d:\n%s", strings.Count(script, "DO $$"), script)
	}
	if res.deleted != 15 {
		t.Fatalf("deleted=%d", res.deleted)
	}
	// Post-compact re-read (bash parity): compact_rev and the fresh
	// row count after the chunk loop.
	if !res.revSeen || res.revAfter != 599000 || res.rows != 695000 {
		t.Fatalf("after=%+v", res)
	}
	// last compact timestamp persisted.
	ts, err := kdeps.ReadIntFile(filepath.Join(k.d.Cfg.GuardStateDir, guardFileCompactTS))
	if err != nil || ts != kdepstest.TestNow {
		t.Fatalf("compact ts=%d err=%v", ts, err)
	}
	content := kdepstest.ReadText(t, dir, "kine-compact-guard.prom")
	for _, want := range []string{
		"kine_db_guard_ok 1",
		"kine_db_guard_fired 1",
		"kine_db_rows 695000",
		"kine_db_guard_compact_rev_after 599000",
		"kine_db_guard_last_deleted_rows 15",
		"kine_db_guard_last_compact_timestamp_seconds 1700000000",
		"kine_db_guard_last_run_timestamp_seconds 1700000000",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("textfile missing %q:\n%s", want, content)
		}
	}
	// Script went down a single psql session with stdin.
	j := fr.Joined()
	if !strings.Contains(j, "psql -h 127.0.0.1 -U postgres -d postgres -v ON_ERROR_STOP=1 -f -") {
		t.Fatalf("compact session argv wrong:\n%s", j)
	}
}

func TestGuardCycleLockBusy(t *testing.T) {
	k, _, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: kdeps.LockBusyMarker + "\n"},
		guardStatsRule,
	})
	res := k.Cycle(context.Background())
	if !res.ok {
		t.Fatalf("lock-busy should stay ok: %+v", res)
	}
	if res.fired {
		t.Fatal("fired while the lock was busy")
	}
	if res.deleted != 0 {
		t.Fatalf("deleted=%d", res.deleted)
	}
	if _, err := os.Stat(filepath.Join(k.d.Cfg.GuardStateDir, guardFileCompactTS)); err == nil {
		t.Fatal("compact ts written on a busy run")
	}
}

func TestGuardCycleQuiet(t *testing.T) {
	k, fr, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "MAX(id)", Out: "2000|1000|3000|1\n"},
	})
	res := k.Cycle(context.Background())
	if !res.ok || res.fired {
		t.Fatalf("res=%+v", res)
	}
	if strings.Contains(fr.Joined(), "pg_try_advisory_lock") {
		t.Fatal("compact session ran on a quiet cycle")
	}
	content := kdepstest.ReadText(t, dir, "kine-compact-guard.prom")
	for _, want := range []string{
		// kine_db_rows lives in the guard file — the probe dropped
		// its per-2min COUNT(*).
		"kine_db_rows 3000",
		"kine_db_guard_fired 0",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("textfile missing %q:\n%s", want, content)
		}
	}
	// compact_rev_after only appears after a real compact run.
	if strings.Contains(content, "kine_db_guard_compact_rev_after") {
		t.Fatalf("compact_rev_after on a quiet cycle:\n%s", content)
	}
}

func TestGuardCycleScriptError(t *testing.T) {
	k, _, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "-d postgres -v ON_ERROR_STOP=1", Err: errors.New("psql error")},
		guardStatsRule,
	})
	res := k.Cycle(context.Background())
	if res.ok {
		t.Fatal("expected failure")
	}
	content := kdepstest.ReadText(t, dir, "kine-compact-guard.prom")
	if !strings.Contains(content, "kine_db_guard_ok 0") {
		t.Fatalf("textfile:\n%s", content)
	}
}

// --- Cycle gate paths: creds, container down, stats read ---

// Missing .env creds short-circuit the guard cycle — no query runs,
// the cycle reads failed.
func TestGuardCycleCredsMissing(t *testing.T) {
	k, fr, dir := fixture(t, nil)
	if err := os.WriteFile(filepath.Join(dir, ".env"),
		[]byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	res := k.Cycle(context.Background())
	if res.ok {
		t.Fatal("missing creds must read failed")
	}
	if !containsGuardNote(res.notes, "missing .env creds") {
		t.Fatalf("notes=%v", res.notes)
	}
	if fr.Ran("psql") {
		t.Fatalf("guard ran queries without creds:\n%s", fr.Joined())
	}
}

// A down postgres container short-circuits the same way.
func TestGuardCycleContainerDown(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Err: errors.New("no such container")},
		{Substr: "ps --format", Out: ""},
	})
	res := k.Cycle(context.Background())
	if res.ok {
		t.Fatal("down container must read failed")
	}
	if !containsGuardNote(res.notes, "postgres container kine-postgres down") {
		t.Fatalf("notes=%v", res.notes)
	}
	if fr.Ran("psql") {
		t.Fatalf("guard queried a down container:\n%s", fr.Joined())
	}
}

// A failed stats read fails the cycle without firing; an
// unparseable one does the same with its own note.
func TestGuardCycleStatsReadFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule testutil.ExecRule
		want string
	}{
		{"query fail", testutil.ExecRule{Substr: "MAX(id)",
			Err: errors.New("connection reset")}, "stats query fail"},
		{"unparsed", testutil.ExecRule{Substr: "MAX(id)",
			Out: "garbage\n"}, "stats unparsed"},
	} {
		k, _, _ := fixture(t, []testutil.ExecRule{
			{Substr: "inspect", Out: "true"},
			tc.rule,
		})
		res := k.Cycle(context.Background())
		if res.ok || res.statsOK {
			t.Fatalf("%s: res=%+v must stay failed+unseen", tc.name, res)
		}
		if !containsGuardNote(res.notes, tc.want) {
			t.Fatalf("%s: notes=%v want %q", tc.name, res.notes, tc.want)
		}
	}
}

// When crev >= target and nothing exists below crev (min_id >= crev),
// the guard skips without opening a 0-chunk VACUUM session.
func TestGuardCycleTargetHoldAndNeverCompacted(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "MAX(id)", Out: "5000|4900|500000|4900\n"},
	})
	res := k.Cycle(context.Background())
	if res.fired || !res.ok {
		t.Fatalf("res=%+v notes=%v", res, res.notes)
	}
	if strings.Contains(fr.Joined(), "pg_try_advisory_lock(20260921)") || strings.Contains(fr.Joined(), "VACUUM") {
		t.Fatalf("0-chunk cycle unexpectedly ran VACUUM:\n%s", fr.Joined())
	}
	if !strings.Contains(strings.Join(res.notes, ";"), "compact skipped: compact_rev=4900 already >= target=4900") {
		t.Fatalf("notes=%v want compact skipped", res.notes)
	}
}

// rows-debt with the marker already at/ahead of head-Tail: the
// forward compact has no window to advance through, so the guard
// sweeps dead rows BELOW compact_rev in bounded chunks — the same
// shadowed/deleted-row DELETE semantics — WITHOUT the
// compact_rev_key UPDATE (there is no forward progress to record).
func TestGuardCycleBelowHorizonSweep(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: "NOTICE:  deleted=42\n"},
		guardAfterRule,
		// head=5000 crev=4900 rows=500000 (>RowsMax) min_id=100
		// (<crev) → target 4000 <= crev → sweep [100,4900].
		{Substr: "MAX(id)", Out: "5000|4900|500000|100\n"},
	})
	res := k.Cycle(context.Background())
	if !res.ok || !res.fired {
		t.Fatalf("res=%+v notes=%v", res, res.notes)
	}
	var script string
	for _, argv := range fr.Cmds() {
		if s := strings.Join(argv, " "); strings.Contains(s, "pg_try_advisory_lock(20260921)") {
			script = s
		}
	}
	if !strings.Contains(script, "kp.id >= 100 AND kp.id <= 4900") {
		t.Fatalf("sweep window wrong:\n%s", script)
	}
	if strings.Contains(script, "SET prev_revision") {
		t.Fatalf("below-horizon sweep must not advance compact_rev_key:\n%s", script)
	}
	if res.deleted != 42 {
		t.Fatalf("deleted=%d", res.deleted)
	}
}

// The same hold-at-crev shape WITHOUT dead-row backlog below crev
// (min_id already at the marker) skips cleanly without a 0-chunk VACUUM.
func TestGuardCycleHoldAtCrevNoBacklog(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		// min_id == crev → nothing below the horizon to sweep.
		{Substr: "MAX(id)", Out: "5000|4900|500000|4900\n"},
	})
	res := k.Cycle(context.Background())
	if res.fired || !res.ok {
		t.Fatalf("res=%+v notes=%v", res, res.notes)
	}
	if strings.Contains(fr.Joined(), "DO $$") || strings.Contains(fr.Joined(), "VACUUM") {
		t.Fatalf("0-chunk cycle unexpectedly ran DO/VACUUM:\n%s", fr.Joined())
	}
}

// head <= Tail leaves no safely-deletable range: the whole retained
// history already fits inside the watch tail, so the guard must not
// fire a compact session at all — even when a trigger (here
// rows-debt) evaluates true. The old crev==0 fallback used to
// compact to head and erase every revision a watcher could resume
// from.
func TestGuardCycleHeadWithinTailSkips(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "MAX(id)", Out: "1000|0|500000|0\n"}, // head=Tail, crev=0
	})
	res := k.Cycle(context.Background())
	if !res.ok || res.fired {
		t.Fatalf("head<=tail must skip cleanly: res=%+v notes=%v", res, res.notes)
	}
	if !containsGuardNote(res.notes, "nothing safely deletable") {
		t.Fatalf("missing skip note: %v", res.notes)
	}
	if script := fr.LastStdin(); strings.Contains(script, "pg_try_advisory_lock") {
		t.Fatalf("compact script must not run when head<=tail:\n%s", script)
	}
}

// The backup-health series render seen-gated into the guard
// textfile — valid and invalid dumps both render, an unmeasured
// cycle fabricates neither.
func TestEmitGuardBackupSeries(t *testing.T) {
	k, _, dir := fixture(t, nil)

	k.emitGuard(&Result{backupSeen: true, backupValid: true, backupAge: 42})
	content := kdepstest.ReadText(t, dir, "kine-compact-guard.prom")
	for _, want := range []string{
		"kine_db_backup_age_seconds 42",
		"kine_db_backup_valid 1",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("textfile missing %q:\n%s", want, content)
		}
	}

	k.emitGuard(&Result{backupSeen: true, backupValid: false, backupAge: 42})
	content = kdepstest.ReadText(t, dir, "kine-compact-guard.prom")
	if !strings.Contains(content, "kine_db_backup_valid 0") {
		t.Fatalf("invalid dump must render 0:\n%s", content)
	}

	k.emitGuard(&Result{})
	content = kdepstest.ReadText(t, dir, "kine-compact-guard.prom")
	if strings.Contains(content, "kine_db_backup_age_seconds") ||
		strings.Contains(content, "kine_db_backup_valid") {
		t.Fatalf("unseen backup fabricated series:\n%s", content)
	}
}

func containsGuardNote(notes []string, substr string) bool {
	for _, n := range notes {
		if strings.Contains(n, substr) {
			return true
		}
	}
	return false
}

func TestCompactReapOrphanedSessionsSurvivesExpiredParentCtx(t *testing.T) {
	now := time.Unix(kdepstest.TestNow, 0)
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "MAX(id)", Out: "200000|10000|5000|1\n"},
		{Substr: "pg_terminate_backend", Out: "t\n"},
	})
	k.d.Cfg.LongCmdTimeout = 10 * time.Second
	k.d.Cfg.CmdTimeout = 5 * time.Second
	k.d.Cfg.Clock.Set(func() time.Time { return now })

	parentCtx, parentCancel := context.WithDeadline(context.Background(), time.Now().Add(time.Hour))
	defer parentCancel()

	var reapCtxErr error
	next := k.d.Cfg.Run
	k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		joined := strings.Join(argv, " ")
		if strings.Contains(stdin, "pg_advisory_try_lock") || strings.Contains(joined, "ON_ERROR_STOP") && stdin != "" && strings.Contains(stdin, "DELETE") {
			// Advance simulated clock past LongCmdTimeout and expire parentCtx.
			now = now.Add(11 * time.Second)
			parentCancel()
			return "", context.DeadlineExceeded
		}
		if strings.Contains(stdin, "pg_terminate_backend") {
			reapCtxErr = ctx.Err()
		}
		return next(ctx, env, argv, stdin)
	}

	res := k.Cycle(parentCtx)
	if reapCtxErr != nil {
		t.Fatalf("ReapOrphanedMaintSessions saw expired ctx err=%v, want nil", reapCtxErr)
	}
	if !containsGuardNote(res.notes, "terminated 1 orphaned maintenance backend(s)") {
		t.Fatalf("notes=%v want terminated count", res.notes)
	}
	for _, line := range strings.Split(fr.Joined(), "\n") {
		if strings.Contains(line, "pg_terminate_backend") && strings.Contains(line, "pg_dump") {
			t.Fatalf("compact reap must not target pg_dump:\n%s", line)
		}
	}
}

func TestGuardReReadsCompactRevInsideMaintLock(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: "NOTICE:  deleted=0\n"},
		guardAfterRule,
	})
	var statsCalls int
	origRun := k.d.Cfg.Run
	k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		if strings.Contains(stdin, "COALESCE(MIN(id),0)") {
			statsCalls++
			if statsCalls == 1 {
				return "600000|100|1000|1\n", nil // initially triggers compact (target 599000)
			}
			// Kine's own compactor advanced compact_rev_key past 599000 before MaintMu!
			return "600000|599500|1000|599500\n", nil
		}
		return origRun(ctx, env, argv, stdin)
	}
	res := k.Cycle(context.Background())
	if !res.ok || res.fired {
		t.Fatalf("expected compact skipped when compact_rev advanced past target: res=%+v notes=%v", res, res.notes)
	}
	if strings.Contains(fr.Joined(), "pg_try_advisory_lock") {
		t.Fatalf("compact script ran even though compact_rev already advanced past target:\n%s", fr.Joined())
	}
}

func TestGuardAbortsWhenMaintLockReReadFails(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
	})
	k.d.Cfg.MaxStepRevisions = 100000
	var statsCalls int
	origRun := k.d.Cfg.Run
	k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		if strings.Contains(stdin, "COALESCE(MIN(id),0)") {
			statsCalls++
			if statsCalls == 1 {
				return "600000|100|700000|1\n", nil // triggers compact before lock
			}
			// Re-read inside WithMaintLock fails transiently.
			return "", errors.New("connection reset under lock")
		}
		return origRun(ctx, env, argv, stdin)
	}
	res := k.Cycle(context.Background())
	if res.ok {
		t.Fatalf("expected res.ok=false when re-read under maint lock fails: %+v", res)
	}
	if !containsGuardNote(res.notes, "re-read state under maint lock") {
		t.Fatalf("expected re-read error note, got %v", res.notes)
	}
	if strings.Contains(fr.Joined(), "pg_try_advisory_lock") {
		t.Fatalf("compact script ran with unclamped pre-lock target despite re-read failure:\n%s", fr.Joined())
	}
}

// H-09: when min_id=1 sits tens of millions below compact_rev, the
// below-horizon sweep starts at compact_rev and steps downward via
// sweep-cursor instead of rescanning already-empty [1..3M] forever.
func TestGuardCycleSweepStartsFromCrevDownward(t *testing.T) {
	k, fr, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: "NOTICE:  deleted=120\n"},
		guardAfterRule,
		{Substr: "MAX(id)", Out: "50000500|50000000|500000|1\n"},
	})
	// Cycle 1: sweep [47000000, 50000000] (MaxChunks*ChunkRevisions = 3,000,000).
	res := k.Cycle(context.Background())
	if !res.ok || !res.fired || res.deleted != 120 {
		t.Fatalf("cycle 1: res=%+v notes=%v", res, res.notes)
	}
	j1 := fr.Joined()
	if !strings.Contains(j1, "kp.id >= 47000000 AND kp.id <= 47150000") {
		t.Fatalf("cycle 1 sweep did not start top-down at 47000000:\n%s", j1)
	}
	if cur, cerr := kdeps.ReadIntFile(filepath.Join(dir, "guard", guardFileSweepCursor)); cerr != nil || cur != 47000000 {
		t.Fatalf("cycle 1 sweep-cursor = (%d, %v), want 47000000", cur, cerr)
	}

	// Cycle 2 continues downward from cursor: [44000000, 47000000].
	fr.ClearLog()
	res2 := k.Cycle(context.Background())
	if !res2.ok || !res2.fired {
		t.Fatalf("cycle 2: res=%+v notes=%v", res2, res2.notes)
	}
	j2 := fr.Joined()
	if !strings.Contains(j2, "kp.id >= 44000000 AND kp.id <= 44150000") {
		t.Fatalf("cycle 2 sweep did not step down to 44000000:\n%s", j2)
	}
	if strings.Contains(j2, "kp.id <= 50000000") {
		t.Fatalf("cycle 2 re-swept top window:\n%s", j2)
	}
	if cur, cerr := kdeps.ReadIntFile(filepath.Join(dir, "guard", guardFileSweepCursor)); cerr != nil || cur != 44000000 {
		t.Fatalf("cycle 2 sweep-cursor = (%d, %v), want 44000000", cur, cerr)
	}
}

func TestGuardCycleSweepCursorResetsAtMinIDAndOnHealthyRows(t *testing.T) {
	t.Run("resets_when_reaching_min_id", func(t *testing.T) {
		k, fr, dir := fixture(t, []testutil.ExecRule{
			{Substr: "inspect", Out: "true"},
			{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: "NOTICE:  deleted=10\n"},
			guardAfterRule,
			{Substr: "MAX(id)", Out: "5000500|5000000|500000|1\n"},
		})
		// Cycle 1: sweeps [2000000, 5000000], writes sweep-cursor=2000000.
		res1 := k.Cycle(context.Background())
		if !res1.ok || !res1.fired {
			t.Fatalf("cycle 1: res=%+v", res1)
		}
		cursorPath := filepath.Join(dir, "guard", guardFileSweepCursor)
		if cur, cerr := kdeps.ReadIntFile(cursorPath); cerr != nil || cur != 2000000 {
			t.Fatalf("cycle 1 sweep-cursor = (%d, %v), want 2000000", cur, cerr)
		}

		// Cycle 2: sweeps [1, 2000000] (sweepLo == minID), clears cursor!
		fr.ClearLog()
		res2 := k.Cycle(context.Background())
		if !res2.ok || !res2.fired {
			t.Fatalf("cycle 2: res=%+v", res2)
		}
		if j2 := fr.Joined(); !strings.Contains(j2, "kp.id >= 1 AND kp.id <= 150001") {
			t.Fatalf("cycle 2 did not sweep down to minID:\n%s", j2)
		}
		if _, err := os.Stat(cursorPath); !os.IsNotExist(err) {
			t.Fatalf("sweep-cursor not cleared at minID: err=%v", err)
		}

		// Cycle 3: starts fresh from crev=5000000 ([2000000, 5000000]).
		fr.ClearLog()
		res3 := k.Cycle(context.Background())
		if !res3.ok || !res3.fired {
			t.Fatalf("cycle 3: res=%+v", res3)
		}
		if j3 := fr.Joined(); !strings.Contains(j3, "kp.id >= 2000000 AND kp.id <= 2150000") {
			t.Fatalf("cycle 3 did not restart from crev:\n%s", j3)
		}
	})

	t.Run("resets_when_rows_drop_below_RowsMax", func(t *testing.T) {
		k, fr, dir := fixture(t, []testutil.ExecRule{
			{Substr: "inspect", Out: "true"},
			{Substr: "MAX(id)", Out: "50000500|50000000|100000|1\n"}, // rows <= RowsMax (400000)
		})
		cursorPath := filepath.Join(dir, "guard", guardFileSweepCursor)
		kdeps.WriteIntFile(cursorPath, 44000000)

		res := k.Cycle(context.Background())
		if !res.ok || res.fired {
			t.Fatalf("quiet cycle: res=%+v", res)
		}
		if _, err := os.Stat(cursorPath); !os.IsNotExist(err) {
			t.Fatalf("sweep-cursor not cleared when rows <= RowsMax: err=%v", err)
		}

		// Post-sweep re-read dropping rows <= RowsMax also clears cursor.
		kdeps.WriteIntFile(cursorPath, 44000000)
		fr.ClearLog()
		k.d.Cfg.Run = kdepstest.RunWithStdin(testutil.NewFakeExec(
			testutil.ExecRule{Substr: "inspect", Out: "true"},
			testutil.ExecRule{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: "NOTICE:  deleted=200000\n"},
			testutil.ExecRule{Substr: "SELECT COALESCE((SELECT MAX(prev_revision)", Out: "50000000|250000\n"},
			testutil.ExecRule{Substr: "MAX(id)", Out: "50000500|50000000|500000|1\n"},
		))
		res2 := k.Cycle(context.Background())
		if !res2.ok || !res2.fired {
			t.Fatalf("post-sweep cycle: res=%+v", res2)
		}
		if _, err := os.Stat(cursorPath); !os.IsNotExist(err) {
			t.Fatalf("sweep-cursor not cleared when post-sweep rows <= RowsMax: err=%v", err)
		}
	})
}

// P1 #17: On an active cluster (>1.67 writes/s), head - Tail > crev holds
// every cycle, so gating sweepBelow on target <= crev made it unreachable
// and wiped sweep-cursor on every cycle. When rows > RowsMax && minID < crev
// and retained <= RetainedMax, sweepBelow must run even with head - Tail > crev;
// a burst forward-compact cycle (retained > RetainedMax) must preserve
// sweep-cursor until completion (sweepLo <= minID or rows <= RowsMax).
func TestGuardCycleSweepBelowActiveClusterHeadMinusTailAboveCrev(t *testing.T) {
	stats := "50005000|50000000|500000|1\n"
	after := "50000000|480000\n"
	k, fr, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: "NOTICE:  deleted=20000\n"},
	})
	origRun := k.d.Cfg.Run
	k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		switch {
		case strings.Contains(stdin, "COALESCE(MIN(id),0)"):
			return stats, nil
		case strings.Contains(stdin, "SELECT COALESCE((SELECT MAX(prev_revision)"):
			return after, nil
		default:
			return origRun(ctx, env, argv, stdin)
		}
	}

	cursorPath := filepath.Join(dir, "guard", guardFileSweepCursor)

	// Cycle 1: active cluster — head - Tail (50004000) > crev (50000000),
	// retained=5000 <= RetainedMax, rows=500000 > RowsMax, minID=1 < crev.
	res1 := k.Cycle(context.Background())
	if !res1.ok || !res1.fired || res1.deleted != 20000 {
		t.Fatalf("cycle 1: res=%+v notes=%v", res1, res1.notes)
	}
	j1 := fr.Joined()
	if !strings.Contains(j1, "kp.id >= 47000000 AND kp.id <= 47150000") {
		t.Fatalf("cycle 1 did not run sweepBelow with head-Tail>crev:\n%s", j1)
	}
	if strings.Contains(j1, "SET prev_revision") {
		t.Fatalf("cycle 1 sweepBelow unexpectedly updated compact_rev_key:\n%s", j1)
	}
	if cur, cerr := kdeps.ReadIntFile(cursorPath); cerr != nil || cur != 47000000 {
		t.Fatalf("cycle 1 sweep-cursor = (%d, %v), want 47000000", cur, cerr)
	}

	// Cycle 2: active cluster advances head & crev while still head-Tail > crev;
	// sweepBelow must continue downward from sweep-cursor=47000000.
	fr.ClearLog()
	stats = "50010000|50005000|500000|1\n"
	after = "50005000|460000\n"
	res2 := k.Cycle(context.Background())
	if !res2.ok || !res2.fired {
		t.Fatalf("cycle 2: res=%+v notes=%v", res2, res2.notes)
	}
	j2 := fr.Joined()
	if !strings.Contains(j2, "kp.id >= 44000000 AND kp.id <= 44150000") {
		t.Fatalf("cycle 2 did not resume from sweep-cursor=47000000:\n%s", j2)
	}
	if cur, cerr := kdeps.ReadIntFile(cursorPath); cerr != nil || cur != 44000000 {
		t.Fatalf("cycle 2 sweep-cursor = (%d, %v), want 44000000", cur, cerr)
	}

	// Cycle 3: temporary write burst pushes retained > RetainedMax (295000 > 150000);
	// forward compaction runs first, but afterRows=450000 > RowsMax, so
	// sweep-cursor=44000000 MUST be preserved (not wiped!).
	fr.ClearLog()
	stats = "50300000|50005000|500000|1\n"
	after = "50299000|450000\n"
	res3 := k.Cycle(context.Background())
	if !res3.ok || !res3.fired {
		t.Fatalf("cycle 3: res=%+v notes=%v", res3, res3.notes)
	}
	j3 := fr.Joined()
	if !strings.Contains(j3, "SET prev_revision = GREATEST(prev_revision") {
		t.Fatalf("cycle 3 burst did not run forward compaction:\n%s", j3)
	}
	if cur, cerr := kdeps.ReadIntFile(cursorPath); cerr != nil || cur != 44000000 {
		t.Fatalf("cycle 3 forward compact wiped sweep-cursor: got (%d, %v), want 44000000", cur, cerr)
	}

	// Cycle 4: retained back under RetainedMax with minID=43000000; sweepBelow
	// finishes [43000000, 44000000] (sweepLo <= minID) and clears sweep-cursor.
	fr.ClearLog()
	stats = "50305000|50299000|450000|43000000\n"
	after = "50299000|420000\n"
	res4 := k.Cycle(context.Background())
	if !res4.ok || !res4.fired {
		t.Fatalf("cycle 4: res=%+v notes=%v", res4, res4.notes)
	}
	j4 := fr.Joined()
	if !strings.Contains(j4, "kp.id >= 43000000 AND kp.id <= 43150000") {
		t.Fatalf("cycle 4 did not finish final sweep slice:\n%s", j4)
	}
	if _, err := os.Stat(cursorPath); !os.IsNotExist(err) {
		t.Fatalf("sweep-cursor not cleared at completion (sweepLo <= minID): err=%v", err)
	}
}
