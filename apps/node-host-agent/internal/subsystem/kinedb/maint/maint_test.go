package maint

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestDeadTuplePct(t *testing.T) {
	if got := deadTuplePct(50, 50); got != 50 {
		t.Fatalf("50/50 → %d", got)
	}
	if got := deadTuplePct(1, 3); got != 25 {
		t.Fatalf("1/3 → %d", got)
	}
	if got := deadTuplePct(0, 0); got != 0 {
		t.Fatalf("empty → %d", got)
	}
	if got := deadTuplePct(0, 100); got != 0 {
		t.Fatalf("live-only → %d", got)
	}
}

// sizes: heap|indexes|dead|live (pg_relation_size|pg_indexes_size —
// the bash measured indexes directly; total−heap inflates on TOAST).
// dead 800000/(800000+800000) = 50%, heap 300MB > 200MB → repack
// fires.
var maintBloatRules = []testutil.ExecRule{
	{Substr: "inspect", Out: "true"},
	{Substr: "pg_repack -h", Out: "ok"},
	{Substr: "pg_repack", Out: "/usr/pgsql-16/bin/pg_repack\n"},
	// repackBinPath's ls probes: /usr lists a pgsql-16 dir, the
	// Debian root lists nothing, and the candidate probe hits the
	// pg_repack rule above (longest-match).
	{Substr: "ls /usr/lib/postgresql", Out: ""},
	{Substr: "ls /usr", Out: "bin\netc\nlib\npgsql-16\nsbin\nusr\n"},
	{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
	{Substr: "pg_indexes_size", Out: "300000000|14572800|800000|800000\n"},
	// kinedb-maintenance headroom gate: 0 WAL bytes, 100GiB free — ample for the
	// 300MB heap (needs >= 2.5*heap).
	{Substr: "pg_ls_waldir", Out: "0\n"},
	{Substr: "df", Out: "Avail\n107374182400\n"},
	// HoldAdvisoryLock's pg_locks confirmation poll — count>0 means
	// our hold session owns the advisory lock, so pg_repack runs.
	{Substr: "pg_locks", Out: "1\n"},
}

func TestMaintCycleRepacksWhenBloated(t *testing.T) {
	k, fr, dir := fixture(t, maintBloatRules)
	res := k.Cycle(context.Background())
	if !res.okReindex || !res.okRepack || res.repackState != "done" {
		t.Fatalf("res=%+v", res)
	}
	if res.heapBytes != 300000000 || res.indexBytes != 14572800 || res.deadPct != 50 {
		t.Fatalf("res=%+v", res)
	}
	j := fr.Joined()
	if !strings.Contains(j,
		"pg_repack -h 127.0.0.1 -U postgres -d postgres -t public.kine --no-superuser-check --no-order") {
		t.Fatalf("repack argv wrong:\n%s", j)
	}
	if !strings.Contains(j, "CREATE EXTENSION IF NOT EXISTS pg_repack") {
		t.Fatalf("missing extension creation:\n%s", j)
	}
	content := kdepstest.ReadText(t, dir, "kine-db-maint.prom")
	for _, want := range []string{
		`kine_db_maint_ok{check="reindex"} 1`,
		`kine_db_maint_ok{check="repack"} 1`,
		`kine_db_maint_relation_bytes{kind="heap"} 300000000`,
		`kine_db_maint_relation_bytes{kind="indexes"} 14572800`,
		`kine_db_maint_last_run_timestamp_seconds 1700000000`,
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("textfile missing %q:\n%s", want, content)
		}
	}
	for _, fam := range []string{"kine_db_maint_ok", "kine_db_maint_relation_bytes"} {
		if n := strings.Count(content, "# HELP "+fam+" "); n != 1 {
			t.Fatalf("duplicate HELP for %s (count=%d):\n%s", fam, n, content)
		}
		if n := strings.Count(content, "# TYPE "+fam+" "); n != 1 {
			t.Fatalf("duplicate TYPE for %s (count=%d):\n%s", fam, n, content)
		}
	}
}

func TestMaintCycleSkipsRepackBelowThreshold(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		// dead 1% on a huge heap → no repack (autovacuum copes).
		{Substr: "pg_indexes_size", Out: "500000000|14572800|10000|800000\n"},
	})
	res := k.Cycle(context.Background())
	if res.repackState != "skipped" {
		t.Fatalf("repackState=%s", res.repackState)
	}
	if strings.Contains(fr.Joined(), "pg_repack") {
		t.Fatal("repack ran below threshold")
	}
}

func TestMaintCycleRepackMissingBinary(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		{Substr: "pg_indexes_size", Out: "300000000|14572800|800000|800000\n"},
		// headroom gate passes, then repackBinPath's ls probes find
		// no pgsql-*/postresql version dirs → "" → no-binary.
		{Substr: "pg_ls_waldir", Out: "0\n"},
		{Substr: "df", Out: "Avail\n107374182400\n"},
		{Substr: "ls /usr/lib/postgresql", Out: ""},
		{Substr: "ls /usr", Out: "bin\netc\nlib\nsbin\nusr\n"},
	})
	res := k.Cycle(context.Background())
	if res.repackState != "no-binary" {
		t.Fatalf("repackState=%s", res.repackState)
	}
	if !res.okRepack {
		// no-binary is a warning state, not a failure — same as the
		// shell (ok_repack stays 1).
		t.Fatal("no-binary should keep repack ok")
	}
	if strings.Contains(fr.Joined(), " --no-superuser-check") {
		t.Fatal("repack ran without a binary")
	}
}

func TestMaintCycleRepackSkippedOnLowHeadroom(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		{Substr: "pg_indexes_size", Out: "300000000|14572800|800000|800000\n"},
		{Substr: "pg_ls_waldir", Out: "50000000\n"},
		// 800MB free < 2.5*(300MB heap + 50MB wal) = 875MB →
		// VACUUM-only fallback, no repack.
		{Substr: "df", Out: "Avail\n800000000\n"},
	})
	res := k.Cycle(context.Background())
	if res.repackState != "skipped-headroom" {
		t.Fatalf("repackState=%s", res.repackState)
	}
	j := fr.Joined()
	if !strings.Contains(j, `VACUUM (ANALYZE) "kine"`) {
		t.Fatalf("fallback vacuum missing:\n%s", j)
	}
	if strings.Contains(j, "--no-superuser-check") {
		t.Fatal("pg_repack ran with insufficient headroom")
	}
}

func TestMaintCycleRepackFailure(t *testing.T) {
	k, _, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "-t public.kine --no-superuser-check", Err: errors.New("exit 1")},
		{Substr: "pg_repack", Out: "/usr/pgsql-16/bin/pg_repack\n"},
		{Substr: "ls /usr/lib/postgresql", Out: ""},
		{Substr: "ls /usr", Out: "bin\netc\nlib\npgsql-16\nsbin\nusr\n"},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		{Substr: "pg_indexes_size", Out: "300000000|14572800|800000|800000\n"},
		{Substr: "pg_ls_waldir", Out: "0\n"},
		{Substr: "df", Out: "Avail\n107374182400\n"},
		// HoldAdvisoryLock's pg_locks confirmation — count>0 lets
		// the pg_repack exec run (and fail, per the rule above).
		{Substr: "pg_locks", Out: "1\n"},
	})
	res := k.Cycle(context.Background())
	if res.okRepack || res.repackState != "fail" {
		t.Fatalf("res=%+v", res)
	}
	content := kdepstest.ReadText(t, dir, "kine-db-maint.prom")
	if !strings.Contains(content, `kine_db_maint_ok{check="repack"} 0`) {
		t.Fatalf("textfile:\n%s", content)
	}
}

func TestMaintCycleReindexFailure(t *testing.T) {
	k, _, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		// The reindex rides the locked psql script — a script failure
		// (lock timeout etc.) aborts via ON_ERROR_STOP.
		{Substr: "-d postgres -v ON_ERROR_STOP=1", Err: errors.New("lock timeout")},
		{Substr: "pg_indexes_size", Out: "100000000|4857600|10|90\n"},
	})
	res := k.Cycle(context.Background())
	if res.okReindex {
		t.Fatal("reindex should fail")
	}
	content := kdepstest.ReadText(t, dir, "kine-db-maint.prom")
	if !strings.Contains(content, `kine_db_maint_ok{check="reindex"} 0`) {
		t.Fatalf("textfile:\n%s", content)
	}
}

func TestMaintCycleContainerDown(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Err: errors.New("down")},
		{Substr: "ps --format", Out: ""},
	})
	res := k.Cycle(context.Background())
	if res.okReindex {
		t.Fatal("reindex must fail with the container down")
	}
	if strings.Contains(fr.Joined(), "REINDEX") {
		t.Fatal("reindex ran with the container down")
	}
}

// TestMaintCycleAssessFailGatesGauges: when the stats read fails the
// relation_bytes gauges must not emit fabricated zeros — the same
// statsOK gating emitGuard applies. The failure still reads as a
// repack check failure.
func TestMaintCycleAssessFailGatesGauges(t *testing.T) {
	k, _, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		{Substr: "pg_indexes_size", Err: errors.New("connection reset")},
	})
	res := k.Cycle(context.Background())
	if res.repackState != "assess-fail" || res.okRepack {
		t.Fatalf("res=%+v", res)
	}
	content := kdepstest.ReadText(t, dir, "kine-db-maint.prom")
	if strings.Contains(content, "kine_db_maint_relation_bytes") {
		t.Fatalf("fabricated relation_bytes on assess-fail:\n%s", content)
	}
	if !strings.Contains(content, `kine_db_maint_ok{check="repack"} 0`) {
		t.Fatalf("repack failure not emitted:\n%s", content)
	}
}

// invalid-index-reaper: the invalid-index reaper drops *_ccnew/*_ccold shells
// BEFORE the reindex and leaves other invalid indexes for an
// operator.
func TestMaintReapsInvalidIndexes(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		// regclass::text may be schema-qualified — the bare-name
		// suffix check must still fire.
		{Substr: "indisvalid", Out: "public.kine_name_prev_revision_uindex_ccnew\nkine_id_idx_ccold\nkine_other_idx\n"},
		{Substr: "DROP INDEX CONCURRENTLY", Out: "DROP INDEX\n"},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		{Substr: "pg_indexes_size", Out: "100000000|4857600|10|90\n"},
		{Substr: "datfrozenxid", Out: "1000000\n"},
	})
	res := k.Cycle(context.Background())
	if res.invalidDropped != 2 || res.invalidKept != 1 {
		t.Fatalf("res=%+v", res)
	}
	j := fr.Joined()
	for _, want := range []string{
		`DROP INDEX CONCURRENTLY IF EXISTS "public"."kine_name_prev_revision_uindex_ccnew"`,
		`DROP INDEX CONCURRENTLY IF EXISTS "kine_id_idx_ccold"`,
	} {
		if !strings.Contains(j, want) {
			t.Fatalf("missing %q:\n%s", want, j)
		}
	}
	if strings.Contains(j, `DROP INDEX CONCURRENTLY IF EXISTS "kine_other_idx"`) {
		t.Fatalf("non-ccnew/ccold index was dropped:\n%s", j)
	}
	// Ordering: every drop precedes the locked heavy-script call
	// (the REINDEX rides that psql session's stdin now).
	dropIdx, reindexIdx := -1, -1
	for i, c := range fr.Cmds() {
		s := strings.Join(c, " ")
		if strings.Contains(s, "DROP INDEX CONCURRENTLY") && dropIdx < 0 {
			dropIdx = i
		}
		if strings.Contains(s, "REINDEX TABLE CONCURRENTLY") && reindexIdx < 0 {
			reindexIdx = i
		}
	}
	if dropIdx < 0 || reindexIdx < 0 || dropIdx > reindexIdx {
		t.Fatalf("reaper ordering wrong (drop=%d reindex=%d)", dropIdx, reindexIdx)
	}
	if !strings.Contains(fr.Joined(), `REINDEX TABLE CONCURRENTLY "kine"`) {
		t.Fatalf("heavy script missing reindex:\n%s", fr.Joined())
	}
}

// A failed invalid-index listing is noted and skipped — the reindex
// still runs (best-effort reaper).
func TestMaintReaperSkipsOnListFailure(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "indisvalid", Err: errors.New("connection reset")},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		{Substr: "pg_indexes_size", Out: "100000000|4857600|10|90\n"},
	})
	res := k.Cycle(context.Background())
	if !res.okReindex || res.invalidDropped != 0 {
		t.Fatalf("res=%+v", res)
	}
	if strings.Contains(fr.Joined(), "DROP INDEX CONCURRENTLY") {
		t.Fatalf("drop ran despite the failed listing:\n%s", fr.Joined())
	}
}

// epochPath is the GuardStateDir heavy-block epoch file — the
// startup-skip contract under test.
func epochPath(t *testing.T, dir string) string {
	t.Helper()
	return filepath.Join(dir, "guard", "last-maint-run")
}

func writeEpoch(t *testing.T, dir string, age time.Duration) {
	t.Helper()
	sec := kdepstest.TestNow - int64(age.Seconds())
	if err := os.MkdirAll(filepath.Join(dir, "guard"), 0o755); err != nil {
		t.Fatal(err)
	}
	//nolint:gosec // test fixture path
	if err := os.WriteFile(epochPath(t, dir),
		[]byte(strconv.FormatInt(sec, 10)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A heavy block completed <24h ago (agent restart inside the window)
// skips REINDEX + VACUUM FREEZE + pg_repack but still refreshes the
// cheap gauges — sizes read, cycle counts ok.
func TestMaintEpochFreshSkipsHeavyBlock(t *testing.T) {
	k, fr, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "pg_indexes_size", Out: "300000000|14572800|800000|800000\n"},
	})
	writeEpoch(t, dir, time.Hour)
	res := k.Cycle(context.Background())
	if !res.okReindex || res.freezeState != "skipped" ||
		res.repackState != "skipped" {
		t.Fatalf("res=%+v", res)
	}
	if res.heapBytes != 300000000 || !res.statsOK {
		t.Fatalf("cheap stats must still land: %+v", res)
	}
	if j := fr.Joined(); strings.Contains(j, "REINDEX TABLE CONCURRENTLY") ||
		strings.Contains(j, "pg_repack") ||
		strings.Contains(j, "VACUUM (") {
		t.Fatalf("heavy exec ran inside the 24h window:\n%s", j)
	}
	// The skip must not refresh the epoch — otherwise every cycle
	// would push the heavy block 24h further out, forever.
	sec, err := kdeps.ReadIntFile(epochPath(t, dir))
	if err != nil || sec != kdepstest.TestNow-int64(time.Hour.Seconds()) {
		t.Fatalf("epoch mutated by skip (err=%v sec=%d)", err, sec)
	}
}

// An epoch older than 24h does not gate the heavy block — and a
// successful heavy run stamps the epoch so the next startup skips.
func TestMaintEpochStaleRunsAndStamps(t *testing.T) {
	// Below-threshold repack rules: the heavy script is the only psql
	// stdin this cycle (the repack lock-probe would shadow LastStdin).
	k, fr, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		{Substr: "pg_indexes_size", Out: "100000000|4857600|10|90\n"},
	})
	writeEpoch(t, dir, 25*time.Hour)
	res := k.Cycle(context.Background())
	if !res.okReindex || res.repackState != "skipped" {
		t.Fatalf("res=%+v", res)
	}
	if j := fr.Joined(); !strings.Contains(j, `REINDEX TABLE CONCURRENTLY "kine"`) {
		t.Fatalf("stale epoch must not gate the heavy block:\n%s", j)
	}
	sec, err := kdeps.ReadIntFile(epochPath(t, dir))
	if err != nil || sec != kdepstest.TestNow {
		t.Fatalf("heavy run did not stamp epoch (err=%v sec=%d)", err, sec)
	}
}

// No epoch file at all reads as "never ran" — the heavy block runs
// and stamps the first epoch.
func TestMaintEpochMissingRunsHeavy(t *testing.T) {
	k, fr, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		{Substr: "pg_indexes_size", Out: "100000000|4857600|10|90\n"},
	})
	res := k.Cycle(context.Background())
	if !res.okReindex {
		t.Fatalf("res=%+v", res)
	}
	if j := fr.Joined(); !strings.Contains(j, `REINDEX TABLE CONCURRENTLY "kine"`) {
		t.Fatalf("first run must go heavy:\n%s", j)
	}
	sec, err := kdeps.ReadIntFile(epochPath(t, dir))
	if err != nil || sec != kdepstest.TestNow {
		t.Fatalf("epoch not stamped (err=%v sec=%d)", err, sec)
	}
}

// TestMaintEpochStampsAfterRepack: the epoch lands only after the
// FULL heavy block — during the pg_repack exec it must NOT exist
// yet, and it must exist once Cycle returns. Stamping after the
// reindex alone (the pre-fix behavior) let a restart mid-repack read
// a fresh epoch and park the unfinished repack — heap still bloated —
// for another full window.
func TestMaintEpochStampsAfterRepack(t *testing.T) {
	cfg, fr, dir := kdepstest.Config(t, maintBloatRules)
	repackSawEpoch := false
	inner := cfg.Run
	cfg.Run = func(ctx context.Context, env []string, argv []string,
		stdin string) (string, error) {
		if strings.Contains(strings.Join(argv, " "),
			"--no-superuser-check") {
			_, err := os.Stat(epochPath(t, dir))
			repackSawEpoch = err == nil
		}
		return inner(ctx, env, argv, stdin)
	}
	k := New(kdepstest.Deps(t, cfg))
	res := k.Cycle(context.Background())
	if !res.okReindex || res.repackState != "done" {
		t.Fatalf("res=%+v", res)
	}
	if fr.Count() == 0 || !fr.Ran("--no-superuser-check") {
		t.Fatalf("repack exec never ran:\n%s", fr.Joined())
	}
	if repackSawEpoch {
		t.Fatal("epoch stamped before the repack completed — a restart " +
			"mid-repack would skip the retry for another full window")
	}
	sec, err := kdeps.ReadIntFile(epochPath(t, dir))
	if err != nil || sec != kdepstest.TestNow {
		t.Fatalf("full run did not stamp epoch (err=%v sec=%d)", err, sec)
	}
}

// TestMaintEpochNotStampedOnReindexFailure: a heavy script that
// aborted (ON_ERROR_STOP) must not arm the stamp — the block replays
// next cycle instead of hiding behind a fresh epoch.
func TestMaintEpochNotStampedOnReindexFailure(t *testing.T) {
	k, _, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "-d postgres -v ON_ERROR_STOP=1", Err: errors.New("lock timeout")},
		{Substr: "pg_indexes_size", Out: "100000000|4857600|10|90\n"},
	})
	res := k.Cycle(context.Background())
	if res.okReindex {
		t.Fatal("reindex should fail")
	}
	if _, err := kdeps.ReadIntFile(epochPath(t, dir)); !os.IsNotExist(err) {
		t.Fatalf("failed heavy run stamped the epoch (err=%v)", err)
	}
}

// TestMaintEpochGraceRunsNearBoundary: the skip window is the
// interval MINUS the grace band (maintEpochWindow =
// kdeps.DefaultMaintInterval - maintEpochGrace = 22h). An epoch 23h
// old sits inside the OLD full-interval window — the cadence landing
// there used to SKIP and push real maintenance to ~47h — but must
// now RUN; 21h is still inside the window and skips.
func TestMaintEpochGraceRunsNearBoundary(t *testing.T) {
	rules := []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		{Substr: "pg_indexes_size", Out: "100000000|4857600|10|90\n"},
	}

	// 23h old: inside the grace band → heavy block runs.
	k, fr, dir := fixture(t, rules)
	writeEpoch(t, dir,
		kdeps.DefaultMaintInterval-maintEpochGrace+time.Hour)
	res := k.Cycle(context.Background())
	if !res.okReindex || res.repackState != "skipped" {
		t.Fatalf("res=%+v", res)
	}
	if j := fr.Joined(); !strings.Contains(j, `REINDEX TABLE CONCURRENTLY "kine"`) {
		t.Fatalf("grace-band epoch must not gate the heavy block:\n%s", j)
	}
	// Running it re-stamps — the boundary restart cannot loop.
	sec, err := kdeps.ReadIntFile(epochPath(t, dir))
	if err != nil || sec != kdepstest.TestNow {
		t.Fatalf("grace-band run did not stamp epoch (err=%v sec=%d)", err, sec)
	}

	// 21h old: still inside the window → skip.
	k2, fr2, dir2 := fixture(t, rules)
	writeEpoch(t, dir2, maintEpochGrace+19*time.Hour)
	res2 := k2.Cycle(context.Background())
	if res2.repackState != "skipped" || res2.freezeState != "skipped" {
		t.Fatalf("inside-window run must skip: %+v", res2)
	}
	if j := fr2.Joined(); strings.Contains(j, "REINDEX TABLE CONCURRENTLY") {
		t.Fatalf("heavy script ran inside the skip window:\n%s", j)
	}
}

// --- Cycle gate paths: creds, read-only stamp suppression ---

// A missing/unreadable .env short-circuits the whole cycle with a
// note — no psql session may run.
func TestMaintCycleCredsMissing(t *testing.T) {
	k, fr, dir := fixture(t, nil)
	if err := os.WriteFile(filepath.Join(dir, ".env"),
		[]byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	res := k.Cycle(context.Background())
	if !containsNote(res.notes, "missing .env creds") {
		t.Fatalf("notes=%v want missing-creds note", res.notes)
	}
	// Container discovery still runs, but no psql session may.
	if fr.Ran("psql") {
		t.Fatalf("cycle ran queries without creds:\n%s", fr.Joined())
	}
}

// The check-kine-db contract: a read-only maint cycle runs the work
// (diagnostics) but never stamps the heavy-block epoch — a CLI round
// must not park the daemon's daily block for 24h.
func TestMaintReadOnlySkipsEpochStamp(t *testing.T) {
	k, _, dir := fixture(t, maintBloatRules)
	k.d.Cfg.ReadOnly = true
	res := k.Cycle(context.Background())
	if !res.okReindex || res.repackState != "done" {
		t.Fatalf("read-only cycle did not run: %+v", res)
	}
	if _, err := kdeps.ReadIntFile(epochPath(t, dir)); !os.IsNotExist(err) {
		t.Fatalf("read-only cycle stamped the epoch (err=%v)", err)
	}
}

// --- repack gate paths: headroom fallback vacuum, lock probe, lookup, extension ---

// A failed VACUUM fallback after the headroom skip notes and keeps
// okRepack semantics (skipped-headroom, not a repack failure).
func TestMaintFallbackVacuumFail(t *testing.T) {
	k, _, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		{Substr: "pg_indexes_size", Out: "300000000|14572800|800000|800000\n"},
		{Substr: "pg_ls_waldir", Out: "50000000\n"},
		{Substr: "df", Out: "Avail\n800000000\n"},
		{Substr: "datfrozenxid", Out: "1000000\n"},
	})
	k.d.Cfg.Run = failOn(k.d.Cfg.Run, `VACUUM (ANALYZE) "kine"`)
	res := k.Cycle(context.Background())
	if res.repackState != "skipped-headroom" {
		t.Fatalf("repackState=%s", res.repackState)
	}
	if !containsNote(res.notes, "fallback-vacuum-fail") {
		t.Fatalf("notes=%v want fallback-vacuum-fail", res.notes)
	}
}

// HoldAdvisoryLock error fails repack safely without running pg_repack.
func TestMaintLockHoldFailSkipsRepack(t *testing.T) {
	k, fr, _ := fixture(t, maintBloatRules)
	fr.FailOn("pg_sleep(86400)", errors.New("psql died"))
	fr.On("pg_locks", "0\n")
	res := k.Cycle(context.Background())
	if res.repackState != "fail" || res.okRepack {
		t.Fatalf("res=%+v notes=%v", res, res.notes)
	}
	if strings.Contains(fr.Joined(), "--no-superuser-check") {
		t.Fatalf("pg_repack ran when advisory lock hold failed:\n%s", fr.Joined())
	}
	if !containsNote(res.notes, "repack-lock-hold-fail") {
		t.Fatalf("notes=%v want repack-lock-hold-fail", res.notes)
	}
}

// A busy compact-guard lock skips ONLY the repack — heavy script
// untouched, repack state skipped-lock-busy, okRepack stays true, and
// Wave 2.5 eliminates any separate pre-lock km_probe query.
func TestMaintLockBusySkipsRepack(t *testing.T) {
	k, fr, _ := fixture(t, maintBloatRules)
	fr.On("pg_try_advisory_lock(20260921)", kdeps.LockBusyMarker+"\n")
	fr.On("pg_locks", "0\n")
	res := k.Cycle(context.Background())
	if res.repackState != "skipped-lock-busy" || !res.okRepack {
		t.Fatalf("res=%+v notes=%v", res, res.notes)
	}
	j := fr.Joined()
	if strings.Contains(j, "--no-superuser-check") {
		t.Fatalf("pg_repack ran while the guard lock was busy:\n%s", j)
	}
	if strings.Contains(j, "km_probe") {
		t.Fatalf("redundant pre-lock km_probe query should be removed:\n%s", j)
	}
	if !containsNote(res.notes, "compact-guard advisory lock busy") {
		t.Fatalf("notes=%v", res.notes)
	}
}

// A failed repackBinPath lookup reads like a missing binary —
// noted, no-binary state, okRepack stays true.
func TestMaintRepackLookupFail(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		{Substr: "pg_indexes_size", Out: "300000000|14572800|800000|800000\n"},
		{Substr: "pg_ls_waldir", Out: "0\n"},
		{Substr: "df", Out: "Avail\n107374182400\n"},
		{Substr: "datfrozenxid", Out: "1000000\n"},
	})
	// Both glob-root listings fail → the lookup reports the exec
	// error (the old sh -c nonzero exit's repack-lookup-fail note).
	fr.FailOn("ls /usr", errors.New("no such file"))
	res := k.Cycle(context.Background())
	if res.repackState != "no-binary" || !res.okRepack {
		t.Fatalf("res=%+v notes=%v", res, res.notes)
	}
	if !containsNote(res.notes, "repack-lookup-fail") {
		t.Fatalf("notes=%v want repack-lookup-fail", res.notes)
	}
}

// The pg_repack extension creation failing aborts the repack phase
// with repackState=fail and okRepack=false — the binary attempt
// would fail identically and only double the error noise.
func TestMaintRepackExtensionFail(t *testing.T) {
	k, fr, _ := fixture(t, maintBloatRules)
	fr.FailOn("CREATE EXTENSION", errors.New("permission denied"))
	res := k.Cycle(context.Background())
	if res.okRepack || res.repackState != "fail" {
		t.Fatalf("res=%+v notes=%v", res, res.notes)
	}
	if !containsNote(res.notes, "repack-ext-fail") {
		t.Fatalf("notes=%v want repack-ext-fail", res.notes)
	}
	if strings.Contains(fr.Joined(), "--no-superuser-check") {
		t.Fatal("pg_repack ran without its extension")
	}
}

// A garbage sizes row notes sizes-unparsed and keeps the gauges
// unseen — no fabricated zeros, repack stays below-threshold.
func TestMaintSizesUnparsed(t *testing.T) {
	k, _, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		{Substr: "pg_indexes_size", Out: "garbage\n"},
		{Substr: "datfrozenxid", Out: "1000000\n"},
	})
	res := k.Cycle(context.Background())
	if !containsNote(res.notes, "sizes-unparsed") {
		t.Fatalf("notes=%v want sizes-unparsed", res.notes)
	}
	if res.heapBytes != 0 || res.statsOK {
		t.Fatalf("res=%+v want unseen gauges", res)
	}
	content := kdepstest.ReadText(t, dir, "kine-db-maint.prom")
	if strings.Contains(content, "kine_db_maint_relation_bytes") {
		t.Fatalf("fabricated relation_bytes:\n%s", content)
	}
}

// --- invalid-index reaper edge paths ---

// An unsafe index name is skipped untouched; a failed DROP of a
// _ccnew shell is noted and retried next round.
func TestMaintInvalidIndexUnsafeNameAndDropFail(t *testing.T) {
	k, _, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "indisvalid", Out: "weird name; DROP TABLE\nkine_id_idx_ccnew\nkine_other_idx\n"},
		{Substr: "DROP INDEX CONCURRENTLY", Err: errors.New("tuple locked")},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
		{Substr: "pg_indexes_size", Out: "100000000|4857600|10|90\n"},
		{Substr: "datfrozenxid", Out: "1000000\n"},
	})
	res := k.Cycle(context.Background())
	if res.invalidDropped != 0 || res.invalidKept != 1 {
		t.Fatalf("res=%+v", res)
	}
	if !containsNote(res.notes, `invalid-index "weird name; DROP TABLE" skipped (unsafe name)`) {
		t.Fatalf("notes=%v want unsafe-name skip", res.notes)
	}
	if !containsNote(res.notes, "drop-index-kine_id_idx_ccnew-fail") {
		t.Fatalf("notes=%v want drop failure note", res.notes)
	}
}

// --- freeze.go failure paths (direct calls) ---

// readXidAge: a failed or unparseable age read leaves xidSeen false
// and returns no-freeze.
func TestReadXidAgeFailurePaths(t *testing.T) {
	ctx := context.Background()
	k, _, _ := fixture(t, []testutil.ExecRule{
		{Substr: "datfrozenxid", Err: errors.New("connection reset")},
	})
	h := &Result{}
	var notes []string
	if k.readXidAge(ctx, "pg", "postgres", "secret", h,
		func(s string) { notes = append(notes, s) }) {
		t.Fatal("failed read must not trigger the freeze")
	}
	if h.xidSeen || len(notes) != 1 || !strings.Contains(notes[0], "xid-age-fail") {
		t.Fatalf("h=%+v notes=%v", h, notes)
	}
}

// repackHeadroom: every inconclusive shape must read ok=false (DON'T
// repack) with its own note.
func TestRepackHeadroomFailurePaths(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		rules []testutil.ExecRule
		want  string
	}{
		{"wal query fail", []testutil.ExecRule{
			{Substr: "pg_ls_waldir", Err: errors.New("down")},
		}, "wal-size-fail"},
		{"wal unparsed", []testutil.ExecRule{
			{Substr: "pg_ls_waldir", Out: "abc\n"},
		}, "wal-size-unparsed"},
		{"df fail", []testutil.ExecRule{
			{Substr: "pg_ls_waldir", Out: "0\n"},
			{Substr: "--output=avail", Err: errors.New("down")},
		}, "df-fail"},
		{"df unparsed", []testutil.ExecRule{
			{Substr: "pg_ls_waldir", Out: "0\n"},
			{Substr: "--output=avail", Out: "Avail\nnot-a-number\n"},
		}, "df-unparsed"},
	}
	for _, tc := range cases {
		k, _, _ := fixture(t, tc.rules)
		var notes []string
		free, wal, ok := k.repackHeadroom(ctx, "pg", "postgres", "secret",
			300000000, func(s string) { notes = append(notes, s) })
		if ok || free != 0 || wal != 0 {
			t.Fatalf("%s: free=%d wal=%d ok=%v want inconclusive", tc.name, free, wal, ok)
		}
		if len(notes) != 1 || !strings.Contains(notes[0], tc.want) {
			t.Fatalf("%s: notes=%v want %q", tc.name, notes, tc.want)
		}
	}
}

// failOn wraps a run seam so any command whose joined argv carries
// substr fails — the direct-failure knob for paths fr.On cannot
// target without collateral matches.
func failOn(next kdeps.Runner, substr string) kdeps.Runner {
	return func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		if strings.Contains(strings.Join(argv, " "), substr) || strings.Contains(stdin, substr) {
			return "", fmt.Errorf("forced failure: %s", substr)
		}
		return next(ctx, env, argv, stdin)
	}
}

func containsNote(notes []string, substr string) bool {
	for _, n := range notes {
		if strings.Contains(n, substr) {
			return true
		}
	}
	return false
}

func TestReapOrphanedMaint(t *testing.T) {
	ctx := context.Background()

	// n > 0 notes terminated count, and never targets pg_dump.
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "pg_terminate_backend", Out: "t\nt\n"},
	})
	var notes []string
	k.reapOrphanedMaint(ctx, "pg", "postgres", "secret", func(s string) { notes = append(notes, s) })
	if !containsNote(notes, "terminated 2 orphaned maintenance backend(s)") {
		t.Fatalf("notes=%v want terminated count", notes)
	}
	if strings.Contains(fr.Joined(), "pg_dump") {
		t.Fatalf("maint reapOrphanedMaint must not target pg_dump:\n%s", fr.Joined())
	}

	// n == 0 produces no notes.
	k, _, _ = fixture(t, []testutil.ExecRule{
		{Substr: "pg_terminate_backend", Out: ""},
	})
	notes = nil
	k.reapOrphanedMaint(ctx, "pg", "postgres", "secret", func(s string) { notes = append(notes, s) })
	if len(notes) != 0 {
		t.Fatalf("n=0 notes=%v want empty", notes)
	}

	// Query error notes orphan-reap-fail.
	k, _, _ = fixture(t, []testutil.ExecRule{
		{Substr: "pg_terminate_backend", Err: errors.New("db down")},
	})
	notes = nil
	k.reapOrphanedMaint(ctx, "pg", "postgres", "secret", func(s string) { notes = append(notes, s) })
	if !containsNote(notes, "orphan-reap-fail") {
		t.Fatalf("err notes=%v want orphan-reap-fail", notes)
	}
}

func TestMaintCooldownBackwardClockSelfHeals(t *testing.T) {
	t.Run("maintEpochFresh", func(t *testing.T) {
		now := time.Unix(kdepstest.TestNow, 0)
		k, fr, dir := fixture(t, []testutil.ExecRule{
			{Substr: "inspect", Out: "true"},
			{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
			{Substr: "pg_indexes_size", Out: "100000000|4857600|10|90\n"},
		})
		k.d.Cfg.Clock.Set(func() time.Time { return now })
		// Epoch sits 48h in the future (backward NTP jump).
		kdeps.WriteIntFile(epochPath(t, dir), now.Add(48*time.Hour).Unix())

		res := k.Cycle(context.Background())
		if res.freezeState != "skipped" {
			t.Fatalf("expected skip while healing future epoch, got %+v", res)
		}
		if got, _ := kdeps.ReadIntFile(epochPath(t, dir)); got != now.Unix() {
			t.Fatalf("future epoch not healed to now: got %d want %d", got, now.Unix())
		}

		// Advance past maintEpochWindow (22h + 1s, still < 48h): heavy block must run.
		now = now.Add(maintEpochWindow + time.Second)
		k.Cycle(context.Background())
		if !strings.Contains(fr.Joined(), `REINDEX TABLE CONCURRENTLY "kine"`) {
			t.Fatalf("healed epoch stayed starved after maintEpochWindow:\n%s", fr.Joined())
		}
	})

	t.Run("urgentReindex", func(t *testing.T) {
		now := time.Unix(kdepstest.TestNow, 0)
		k, _, dir := fixture(t, []testutil.ExecRule{
			{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: "REINDEX\n"},
		})
		k.d.Cfg.Clock.Set(func() time.Time { return now })
		ep := filepath.Join(dir, "guard", urgentReindexFile)
		kdeps.WriteIntFile(ep, now.Add(48*time.Hour).Unix())

		res := &Result{heapBytes: 500 << 20, indexBytes: 2 << 30}
		k.urgentReindex(context.Background(), "pg", "postgres", "secret", res, func(string) {})
		if res.urgentState != "cooldown" {
			t.Fatalf("expected cooldown while healing future stamp, got %+v", res)
		}
		if got, _ := kdeps.ReadIntFile(ep); got != now.Unix() {
			t.Fatalf("future urgent-reindex epoch not healed: got %d want %d", got, now.Unix())
		}

		// Advance past urgentReindexCooldown (24h + 1s, well before +48h).
		now = now.Add(urgentReindexCooldown + time.Second)
		res2 := &Result{heapBytes: 500 << 20, indexBytes: 2 << 30}
		k.urgentReindex(context.Background(), "pg", "postgres", "secret", res2, func(string) {})
		if res2.urgentState != "done" {
			t.Fatalf("expected urgent reindex after healed cooldown elapsed, got %+v", res2)
		}
	})
}

func TestMaintRepackLockHoldFail(t *testing.T) {
	k, fr, _ := fixture(t, maintBloatRules)
	fr.On("pg_locks", "0\n")
	next := k.d.Cfg.Run
	k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		if strings.Contains(stdin, "pg_sleep(86400)") {
			return "", errors.New("hold session failed")
		}
		return next(ctx, env, argv, stdin)
	}

	res := k.Cycle(context.Background())
	if res.okRepack || res.repackState != "fail" {
		t.Fatalf("res=%+v notes=%v", res, res.notes)
	}
	if !containsNote(res.notes, "repack-lock-hold-fail") {
		t.Fatalf("notes=%v want repack-lock-hold-fail", res.notes)
	}
	if strings.Contains(fr.Joined(), "--no-superuser-check") {
		t.Fatalf("pg_repack ran despite lock hold failure:\n%s", fr.Joined())
	}
	if !k.d.MaintMu.TryLock() {
		t.Fatal("MaintMu left locked on repack-lock-hold-fail")
	}
	k.d.MaintMu.Unlock()
	if strings.Contains(fr.Joined(), "DROP EXTENSION IF EXISTS pg_repack CASCADE") {
		t.Fatalf("dropRepackLeftovers ran before advisory lock was acquired:\n%s", fr.Joined())
	}
}

func TestMaintDropRepackLeftoversOrderAndGuard(t *testing.T) {
	k, _, _ := fixture(t, maintBloatRules)
	var mu sync.Mutex
	var order []string
	record := func(step string) {
		mu.Lock()
		order = append(order, step)
		mu.Unlock()
	}
	next := k.d.Cfg.Run
	k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		joined := strings.Join(argv, " ")
		switch {
		case strings.Contains(stdin, "pg_locks"):
			record("hold-lock")
		case strings.Contains(stdin, "DROP EXTENSION IF EXISTS pg_repack CASCADE"):
			record("drop-leftovers")
			idxIf := strings.Index(stdin, "IF NOT EXISTS")
			idxDropExt := strings.Index(stdin, "DROP EXTENSION IF EXISTS pg_repack CASCADE")
			idxEndIf := strings.Index(stdin, "END IF")
			if idxIf < 0 || idxDropExt < idxIf || idxEndIf < idxDropExt {
				t.Fatalf("DROP EXTENSION must be guarded inside IF NOT EXISTS block:\n%s", stdin)
			}
			if !strings.Contains(stdin, "application_name = 'pg_repack'") {
				t.Fatalf("missing active pg_repack guard:\n%s", stdin)
			}
		case strings.Contains(joined, "CREATE EXTENSION IF NOT EXISTS pg_repack"):
			record("create-ext")
		case strings.Contains(joined, "--no-superuser-check"):
			record("repack")
		}
		return next(ctx, env, argv, stdin)
	}

	res := k.Cycle(context.Background())
	if !res.okRepack || res.repackState != "done" {
		t.Fatalf("res=%+v notes=%v", res, res.notes)
	}
	want := []string{"hold-lock", "drop-leftovers", "create-ext", "repack"}
	mu.Lock()
	got := strings.Join(order, ",")
	mu.Unlock()
	if got != strings.Join(want, ",") {
		t.Fatalf("order=%s, want %v", got, want)
	}
}

func TestMaintTimeoutCleanupSurvivesExpiredParentCtx(t *testing.T) {
	t.Run("heavy-reindex", func(t *testing.T) {
		now := time.Unix(kdepstest.TestNow, 0)
		k, _, _ := fixture(t, []testutil.ExecRule{
			{Substr: "pg_terminate_backend", Out: "t\n"},
			{Substr: "DROP EXTENSION IF EXISTS pg_repack CASCADE", Out: ""},
		})
		k.d.Cfg.LongCmdTimeout = 10 * time.Second
		k.d.Cfg.CmdTimeout = 5 * time.Second
		k.d.Cfg.Clock.Set(func() time.Time { return now })

		parentCtx, parentCancel := context.WithCancel(context.Background())
		var reapErr, dropErr error
		reaped, dropped := false, false
		next := k.d.Cfg.Run
		k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
			switch {
			case strings.Contains(stdin, "REINDEX TABLE CONCURRENTLY"):
				now = now.Add(11 * time.Second)
				parentCancel()
				return "", context.DeadlineExceeded
			case strings.Contains(stdin, "pg_terminate_backend"):
				reaped = true
				reapErr = ctx.Err()
			case strings.Contains(stdin, "DROP EXTENSION IF EXISTS pg_repack CASCADE"):
				dropped = true
				dropErr = ctx.Err()
			}
			return next(ctx, env, argv, stdin)
		}

		var notes []string
		res := &Result{okRepack: true, okFreeze: true, okUrgent: true}
		k.runHeavyReindexAndFreeze(parentCtx, "pg", "postgres", "secret", false, res, func(s string) { notes = append(notes, s) })
		if !reaped || reapErr != nil {
			t.Fatalf("heavy reap: reaped=%v ctx.Err=%v", reaped, reapErr)
		}
		if !dropped || dropErr != nil {
			t.Fatalf("heavy drop: dropped=%v ctx.Err=%v", dropped, dropErr)
		}
	})

	t.Run("pg-repack", func(t *testing.T) {
		now := time.Unix(kdepstest.TestNow, 0)
		k, _, _ := fixture(t, append([]testutil.ExecRule{
			{Substr: "pg_terminate_backend", Out: "t\n"},
			{Substr: "DROP EXTENSION IF EXISTS pg_repack CASCADE", Out: ""},
		}, maintBloatRules...))
		k.d.Cfg.LongCmdTimeout = 10 * time.Second
		k.d.Cfg.CmdTimeout = 5 * time.Second
		k.d.Cfg.Clock.Set(func() time.Time { return now })

		parentCtx, parentCancel := context.WithCancel(context.Background())
		var reapErr, dropErr error
		reaped, dropped := false, false
		next := k.d.Cfg.Run
		k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
			joined := strings.Join(argv, " ")
			switch {
			case strings.Contains(joined, "--no-superuser-check"):
				now = now.Add(11 * time.Second)
				parentCancel()
				return "", context.DeadlineExceeded
			case strings.Contains(stdin, "pg_terminate_backend"):
				reaped = true
				reapErr = ctx.Err()
			case strings.Contains(stdin, "DROP EXTENSION IF EXISTS pg_repack CASCADE"):
				dropped = true
				dropErr = ctx.Err()
			}
			return next(ctx, env, argv, stdin)
		}

		res := &Result{heapBytes: 300000000, deadPct: 50, statsOK: true, okRepack: true}
		k.runRepackIfBloated(parentCtx, "pg", "postgres", "secret", res, func(string) {})
		if !reaped || reapErr != nil {
			t.Fatalf("repack reap: reaped=%v ctx.Err=%v", reaped, reapErr)
		}
		if !dropped || dropErr != nil {
			t.Fatalf("repack drop: dropped=%v ctx.Err=%v", dropped, dropErr)
		}
	})

	t.Run("urgent-reindex", func(t *testing.T) {
		now := time.Unix(kdepstest.TestNow, 0)
		k, _, _ := fixture(t, []testutil.ExecRule{
			{Substr: "pg_terminate_backend", Out: "t\n"},
		})
		k.d.Cfg.LongCmdTimeout = 10 * time.Second
		k.d.Cfg.CmdTimeout = 5 * time.Second
		k.d.Cfg.Clock.Set(func() time.Time { return now })

		parentCtx, parentCancel := context.WithCancel(context.Background())
		var reapErr error
		reaped := false
		next := k.d.Cfg.Run
		k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
			switch {
			case strings.Contains(stdin, "REINDEX TABLE CONCURRENTLY"):
				now = now.Add(11 * time.Second)
				parentCancel()
				return "", context.DeadlineExceeded
			case strings.Contains(stdin, "pg_terminate_backend"):
				reaped = true
				reapErr = ctx.Err()
			}
			return next(ctx, env, argv, stdin)
		}

		res := &Result{heapBytes: 100000000, indexBytes: 2 << 30, okUrgent: true}
		k.urgentReindex(parentCtx, "pg", "postgres", "secret", res, func(string) {})
		if !reaped || reapErr != nil {
			t.Fatalf("urgent-reindex reap: reaped=%v ctx.Err=%v", reaped, reapErr)
		}
	})
}

func TestIndexBloatExcessiveOverflowSafe(t *testing.T) {
	if indexBloatExcessive(math.MaxInt64/2, 2<<30) {
		t.Fatal("int64 overflow caused false bloat positive")
	}
	if indexBloatExcessive(-100, 2<<30) {
		t.Fatal("negative heap must not trigger bloat")
	}
	if !indexBloatExcessive(1<<20, 2<<30) {
		t.Fatal("expected excessive bloat for 2GiB index vs 1MiB heap")
	}
}

func TestMaintSkipsUrgentReindexRightAfterHeavyReindex(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "pg_indexes_size", Out: "100000000|2147483648|10|90\n"},
		{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: "REINDEX\n"},
	})
	res := k.Cycle(context.Background())
	if !res.okReindex || !res.okUrgent || res.urgentState != "off" {
		t.Fatalf("expected urgentState=off right after heavy REINDEX, got %+v", res)
	}
	reindexCount := 0
	for _, argv := range fr.Cmds() {
		if strings.Contains(strings.Join(argv, " "), "REINDEX TABLE CONCURRENTLY") {
			reindexCount++
		}
	}
	if reindexCount != 1 {
		t.Fatalf("expected exactly 1 heavy REINDEX (no back-to-back urgentReindex), got %d", reindexCount)
	}
}

func TestMaintRepackPropagatesPGSSLMODE(t *testing.T) {
	k, fr, _ := fixture(t, maintBloatRules)
	res := &Result{heapBytes: 300000000, deadPct: 50, statsOK: true, okRepack: true}
	k.runRepackIfBloated(context.Background(), "pg", "postgres", "secret", res, func(string) {})
	if res.repackState != "done" {
		t.Fatalf("repackState=%q notes=%v", res.repackState, res.notes)
	}
	var sawArg, sawPrefer bool
	for i, argv := range fr.Cmds() {
		if strings.Contains(strings.Join(argv, " "), "pg_repack -h 127.0.0.1") {
			sawArg = strings.Contains(strings.Join(argv, " "), "-e PGSSLMODE")
			for _, kv := range fr.Envs()[i] {
				if kv == "PGSSLMODE=prefer" {
					sawPrefer = true
				}
			}
		}
	}
	if !sawArg || !sawPrefer {
		t.Fatalf("pg_repack missing PGSSLMODE=prefer propagation: sawArg=%v sawPrefer=%v cmds=%v envs=%v",
			sawArg, sawPrefer, fr.Cmds(), fr.Envs())
	}

	t.Setenv("PGSSLMODE", "require")
	fr.ClearLog()
	res2 := &Result{heapBytes: 300000000, deadPct: 50, statsOK: true, okRepack: true}
	k.runRepackIfBloated(context.Background(), "pg", "postgres", "secret", res2, func(string) {})
	var sawRequire bool
	for i, argv := range fr.Cmds() {
		if strings.Contains(strings.Join(argv, " "), "pg_repack -h 127.0.0.1") {
			for _, kv := range fr.Envs()[i] {
				if kv == "PGSSLMODE=require" {
					sawRequire = true
				}
			}
		}
	}
	if !sawRequire {
		t.Fatalf("pg_repack missing PGSSLMODE=require propagation: envs=%v", fr.Envs())
	}
}

// H-11: reapInvalidIndexes excludes active pg_stat_progress_create_index
// builds, runs under MaintMu, executes DROP INDEX CONCURRENTLY under
// advisory lock 20260921, and skips cleanly when the lock is busy.
func TestMaintReaperExcludesInProgressAndLocks(t *testing.T) {
	k, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		{Substr: "indisvalid", Out: "kine_name_idx_ccnew\n"},
		{Substr: "DROP INDEX CONCURRENTLY", Out: kdeps.LockBusyMarker + "\n"},
	})
	// Hold MaintMu externally: Cycle must block before indisvalid / DROP INDEX.
	k.d.MaintMu.Lock()
	done := make(chan *Result, 1)
	go func() {
		done <- k.Cycle(context.Background())
	}()
	time.Sleep(25 * time.Millisecond)
	if fr.Ran("indisvalid") || fr.Ran("DROP INDEX CONCURRENTLY") {
		k.d.MaintMu.Unlock()
		t.Fatalf("reapInvalidIndexes ran while MaintMu was held:\n%s", fr.Joined())
	}
	k.d.MaintMu.Unlock()
	cRes := <-done
	if cRes.invalidDropped != 0 || !containsNote(cRes.notes, "drop-index-kine_name_idx_ccnew-skipped: compact-guard advisory lock busy") {
		t.Fatalf("expected busy lock skip on drop, dropped=%d notes=%v", cRes.invalidDropped, cRes.notes)
	}
	j := fr.Joined()
	if !strings.Contains(j, "pg_stat_progress_create_index") {
		t.Fatalf("invalid index query must exclude pg_stat_progress_create_index:\n%s", j)
	}
	if !strings.Contains(j, "pg_try_advisory_lock(20260921)") || !strings.Contains(j, `DROP INDEX CONCURRENTLY IF EXISTS "kine_name_idx_ccnew"`) {
		t.Fatalf("invalid index drop must hold advisory lock 20260921:\n%s", j)
	}
}

// H-10: reapInvalidIndexes preserves schema-qualified quoting on DROP INDEX
// CONCURRENTLY and skips when pg_stat_activity shows active REINDEX/pg_repack.
func TestMaintReaperPreservesSchemaAndSkipsActiveReindex(t *testing.T) {
	t.Run("preserves_schema_qualified_quoting", func(t *testing.T) {
		k, fr, _ := fixture(t, []testutil.ExecRule{
			{Substr: "inspect", Out: "true"},
			{Substr: "indisvalid", Out: "custom_schema.kine_idx_ccnew\n\"quoted_schema\".\"kine_idx_ccold\"\npublic.kine_idx_ccnew1\n"},
			{Substr: "DROP INDEX CONCURRENTLY", Out: "DROP INDEX\n"},
			{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
			{Substr: "pg_indexes_size", Out: "100000000|4857600|10|90\n"},
		})
		res := k.Cycle(context.Background())
		if res.invalidDropped != 3 {
			t.Fatalf("invalidDropped=%d want 3, notes=%v", res.invalidDropped, res.notes)
		}
		j := fr.Joined()
		for _, want := range []string{
			`DROP INDEX CONCURRENTLY IF EXISTS "custom_schema"."kine_idx_ccnew"`,
			`DROP INDEX CONCURRENTLY IF EXISTS "quoted_schema"."kine_idx_ccold"`,
			`DROP INDEX CONCURRENTLY IF EXISTS "public"."kine_idx_ccnew1"`,
			"pg_stat_activity",
		} {
			if !strings.Contains(j, want) {
				t.Fatalf("missing %q in commands:\n%s", want, j)
			}
		}
		// S-5: locked dropBody itself must check pg_stat_progress_create_index inside
		// the advisory-locked script, not only in the outer list query.
		for _, argv := range fr.Cmds() {
			cmd := strings.Join(argv, " ")
			if strings.Contains(cmd, "DROP INDEX CONCURRENTLY") && !strings.Contains(cmd, "pg_stat_progress_create_index") {
				t.Fatalf("advisory-locked dropBody omitted pg_stat_progress_create_index check:\n%s", cmd)
			}
		}
	})

	t.Run("skips_when_active_reindex_or_repack_in_pg_stat_activity", func(t *testing.T) {
		k, _, _ := fixture(t, []testutil.ExecRule{
			{Substr: "inspect", Out: "true"},
			{Substr: "indisvalid", Out: "public.kine_idx_ccnew\n"},
			{Substr: "DROP INDEX CONCURRENTLY", Out: "reap-active-reindex-or-repack\n"},
			{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
			{Substr: "pg_indexes_size", Out: "100000000|4857600|10|90\n"},
		})
		res := k.Cycle(context.Background())
		if res.invalidDropped != 0 {
			t.Fatalf("invalidDropped=%d want 0 when active REINDEX/pg_repack", res.invalidDropped)
		}
		if !containsNote(res.notes, "drop-index-kine_idx_ccnew-skipped: active REINDEX/pg_repack in pg_stat_activity") {
			t.Fatalf("missing active REINDEX/pg_repack skip note: %v", res.notes)
		}
	})
}

// L-03: CREATE EXTENSION IF NOT EXISTS pg_repack uses PsqlQueryEnv so
// PGSSLMODE is propagated consistently.
func TestMaintCreateExtensionPropagatesPGSSLMODE(t *testing.T) {
	t.Setenv("PGSSLMODE", "require")
	k, fr, _ := fixture(t, maintBloatRules)
	res := &Result{heapBytes: 300000000, deadPct: 50, statsOK: true, okRepack: true}
	k.runRepackIfBloated(context.Background(), "pg", "postgres", "secret", res, func(string) {})
	if res.repackState != "done" {
		t.Fatalf("repackState=%q notes=%v", res.repackState, res.notes)
	}
	var sawExtArg, sawExtEnv bool
	for i, argv := range fr.Cmds() {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "CREATE EXTENSION IF NOT EXISTS pg_repack") {
			sawExtArg = strings.Contains(joined, "-e PGSSLMODE")
			for _, kv := range fr.Envs()[i] {
				if kv == "PGSSLMODE=require" {
					sawExtEnv = true
				}
			}
		}
	}
	if !sawExtArg || !sawExtEnv {
		t.Fatalf("CREATE EXTENSION missing PGSSLMODE=require: sawExtArg=%v sawExtEnv=%v cmds=%v", sawExtArg, sawExtEnv, fr.Cmds())
	}
}

// P1 #19: CREATE EXTENSION pg_repack forwards -e PGOPTIONS (statement_timeout).
func TestMaintCreateExtensionForwardsPGOPTIONS(t *testing.T) {
	k, fr, _ := fixture(t, maintBloatRules)
	res := &Result{heapBytes: 300000000, deadPct: 50, statsOK: true, okRepack: true}
	k.runRepackIfBloated(context.Background(), "pg", "postgres", "secret", res, func(string) {})
	if res.repackState != "done" {
		t.Fatalf("repackState=%q notes=%v", res.repackState, res.notes)
	}
	var sawOptArg, sawOptEnv bool
	for i, argv := range fr.Cmds() {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "CREATE EXTENSION IF NOT EXISTS pg_repack") {
			sawOptArg = strings.Contains(joined, "-e PGOPTIONS")
			for _, kv := range fr.Envs()[i] {
				if strings.HasPrefix(kv, "PGOPTIONS=") && strings.Contains(kv, "statement_timeout=") {
					sawOptEnv = true
				}
			}
		}
	}
	if !sawOptArg || !sawOptEnv {
		t.Fatalf("CREATE EXTENSION missing -e PGOPTIONS statement_timeout: sawOptArg=%v sawOptEnv=%v cmds=%v", sawOptArg, sawOptEnv, fr.Cmds())
	}
}

// P1 #19: dropRepackLeftovers routes over direct PG (PsqlDirectQuery), never
// hitting PgBouncer WireAddr.
func TestMaintDropRepackLeftoversBypassesPgBouncerWireAddr(t *testing.T) {
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var wireConns int
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, aerr := lis.Accept()
			if aerr != nil {
				return
			}
			mu.Lock()
			wireConns++
			mu.Unlock()
			_ = c.Close()
		}
	}()
	t.Cleanup(func() {
		_ = lis.Close()
		wg.Wait()
	})

	cfg, fr, _ := kdepstest.Config(t, []testutil.ExecRule{
		{Substr: "DROP EXTENSION IF EXISTS pg_repack CASCADE", Out: ""},
	})
	cfg.UseWire = true
	cfg.WireAddr = lis.Addr().String()
	d := kdepstest.Deps(t, cfg)
	t.Cleanup(d.Close)
	m := New(d)

	var notes []string
	m.dropRepackLeftovers(context.Background(), "pg", "postgres", "secret", func(s string) {
		notes = append(notes, s)
	})
	mu.Lock()
	gotWire := wireConns
	mu.Unlock()
	if gotWire != 0 {
		t.Fatalf("dropRepackLeftovers hit PgBouncer WireAddr %d times, want 0", gotWire)
	}
	if !strings.Contains(fr.Joined(), "DROP EXTENSION IF EXISTS pg_repack CASCADE") {
		t.Fatalf("dropRepackLeftovers did not run via direct CLI:\n%s", fr.Joined())
	}
	if !containsNote(notes, "repack leftovers cleared") {
		t.Fatalf("notes=%v", notes)
	}
}

// P1 #19: fallback VACUUM on low headroom runs under advisory lock 20260921,
// skips on LockBusyMarker, and reaps orphaned maint backends on timeout.
func TestMaintFallbackVacuumAdvisoryLockedAndReapsOrphan(t *testing.T) {
	t.Run("advisory_locked_and_lock_busy_skip", func(t *testing.T) {
		k, fr, _ := fixture(t, []testutil.ExecRule{
			{Substr: "inspect", Out: "true"},
			{Substr: "pg_ls_waldir", Out: "50000000\n"},
			{Substr: "df", Out: "Avail\n800000000\n"},
			{Substr: "VACUUM (ANALYZE)", Out: kdeps.LockBusyMarker + "\n"},
		})
		res := &Result{heapBytes: 300000000, deadPct: 50, statsOK: true, okRepack: true}
		var notes []string
		k.runRepackIfBloated(context.Background(), "pg", "postgres", "secret", res, func(s string) {
			notes = append(notes, s)
		})
		if res.repackState != "skipped-headroom" {
			t.Fatalf("repackState=%q want skipped-headroom", res.repackState)
		}
		if !strings.Contains(fr.Joined(), "pg_try_advisory_lock(20260921)") ||
			!strings.Contains(fr.Joined(), `VACUUM (ANALYZE) "kine"`) {
			t.Fatalf("fallback VACUUM missing advisory lock 20260921:\n%s", fr.Joined())
		}
		if !containsNote(notes, "fallback-vacuum-skipped: compact-guard advisory lock busy") {
			t.Fatalf("notes=%v want lock-busy skip note", notes)
		}
	})

	t.Run("timeout_reaps_orphaned_maint", func(t *testing.T) {
		now := time.Unix(kdepstest.TestNow, 0)
		k, _, _ := fixture(t, []testutil.ExecRule{
			{Substr: "pg_ls_waldir", Out: "50000000\n"},
			{Substr: "df", Out: "Avail\n800000000\n"},
			{Substr: "pg_terminate_backend", Out: "t\n"},
		})
		k.d.Cfg.LongCmdTimeout = 10 * time.Second
		k.d.Cfg.CmdTimeout = 5 * time.Second
		k.d.Cfg.Clock.Set(func() time.Time { return now })

		var reaped bool
		origRun := k.d.Cfg.Run
		k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
			if strings.Contains(stdin, "VACUUM (ANALYZE)") {
				now = now.Add(11 * time.Second)
				return "", context.DeadlineExceeded
			}
			if strings.Contains(stdin, "pg_terminate_backend") {
				reaped = true
			}
			return origRun(ctx, env, argv, stdin)
		}
		res := &Result{heapBytes: 300000000, deadPct: 50, statsOK: true, okRepack: true}
		var notes []string
		k.runRepackIfBloated(context.Background(), "pg", "postgres", "secret", res, func(s string) {
			notes = append(notes, s)
		})
		if !reaped {
			t.Fatalf("fallback VACUUM timeout did not reap orphaned maint sessions: notes=%v", notes)
		}
		if !containsNote(notes, "fallback-vacuum-fail") {
			t.Fatalf("notes=%v want fallback-vacuum-fail", notes)
		}
	})
}

// P2: !heavy path urgentReindex must serialize under MaintMu.
func TestMaintNotHeavyUrgentReindexSerializedUnderMaintMu(t *testing.T) {
	k, fr, dir := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "true"},
		// Bloated index (>3x heap and >1GiB) triggers urgentReindex on !heavy cycle.
		{Substr: "pg_indexes_size", Out: "100000000|2147483648|10|90\n"},
		{Substr: "REINDEX TABLE CONCURRENTLY", Out: "REINDEX\n"},
	})
	writeEpoch(t, dir, time.Hour) // fresh epoch -> !heavy path

	k.d.MaintMu.Lock()
	done := make(chan *Result, 1)
	go func() {
		done <- k.Cycle(context.Background())
	}()
	time.Sleep(25 * time.Millisecond)
	if fr.Ran("REINDEX TABLE CONCURRENTLY") {
		k.d.MaintMu.Unlock()
		t.Fatalf("!heavy urgentReindex ran while MaintMu was held:\n%s", fr.Joined())
	}
	k.d.MaintMu.Unlock()

	res := <-done
	if res.urgentState != "done" || !res.okUrgent {
		t.Fatalf("res=%+v notes=%v", res, res.notes)
	}
}
