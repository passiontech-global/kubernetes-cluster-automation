package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

// mergedStatsSubstr uniquely matches the hygieneScalarStats
// multi-statement exec — FakeExec's longest-substr rule lets it
// shadow every shorter per-statement rule the old separate queries
// used to carry.
const mergedStatsSubstr = "3 minutes'; SELECT COALESCE((SELECT n_dead_tup"

// mergedStatsOut renders the five positional output lines the merged
// census emits, in statement order: idle-in-tx, dead|live tuples,
// XID age, WAL bytes, archiver staleness.
func mergedStatsOut(idle, deadLive, xid, wal, arch string) string {
	return idle + "\n" + deadLive + "\n" + xid + "\n" + wal + "\n" + arch + "\n"
}

func hygieneBatchOut(idle, deadLive, xid, wal, arch string) string {
	return "rev|1000|200|290\n" +
		"idle|" + idle + "\n" +
		"dead|" + deadLive + "\n" +
		"xid|" + xid + "\n" +
		"wal|" + wal + "\n" +
		"arch|" + arch + "\n" +
		"mxid|100000\n" +
		"invidx|0\n" +
		"seq|0|0\n" +
		"idtype|20\n" +
		"seqcliff|1000|9223372036854775807|bigint\n" +
		"xmin|activity|10\n" +
		"xmin|replication|0\n" +
		"xact|1000|10\n" +
		"tupins|500\n"
}

// hygieneRules replaces ProbeOKRules's ProbeBatchSubstr with a
// hygiene-rich tagged batch reply (2 idle-in-tx sessions, quiet
// dead-tuple ratio, healthy XID age, 1GiB WAL, clean archiver) and
// retains mergedStatsSubstr for standalone fallback tests.
var hygieneRules = func() []testutil.ExecRule {
	var r []testutil.ExecRule
	for _, rule := range kdepstest.ProbeOKRules {
		if rule.Substr == kdepstest.ProbeBatchSubstr {
			continue
		}
		r = append(r, rule)
	}
	return append(r,
		testutil.ExecRule{Substr: "pg_terminate_backend", Out: "t\nt\n"},
		testutil.ExecRule{Substr: kdepstest.ProbeBatchSubstr,
			Out: hygieneBatchOut("2", "100|1000", "5000000", "1073741824", "0")},
		testutil.ExecRule{Substr: mergedStatsSubstr,
			Out: mergedStatsOut("2", "100|1000", "5000000", "1073741824", "0")},
		testutil.ExecRule{Substr: "--output=size", Out: "Size\n107374182400\n"},
	)
}()

// The read-only catalog census must use the same sequence-name fallback
// in its pg_sequences WHERE as in the reported identity. Without it a
// kine.id lacking OWNED BY matches zero rows and parseSeqCliffLines drops
// the whole seq-cliff reading.
func TestHygieneCatalogFallbackSeqUsedInWhere(t *testing.T) {
	p, _, _ := fixture(t, []testutil.ExecRule{
		{Substr: "pg_sequences", Out: "5\n0\n10|100\n20\n1500000000|2147483647|integer\n"},
	})
	var seqSQL string
	origRun := p.d.Cfg.Run
	p.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		if strings.Contains(stdin, "pg_sequences") {
			seqSQL = stdin
		}
		return origRun(ctx, env, argv, stdin)
	}
	p.hygieneCatalog(context.Background(), "kine-postgres", "postgres", "secret",
		&hygieneResult{}, func(string) {})
	wantWhere := "WHERE schemaname = current_schema() AND sequencename = COALESCE("
	if !strings.Contains(seqSQL, wantWhere) || !strings.Contains(seqSQL, ", 'kine_id_seq')") {
		t.Fatalf("pg_sequences WHERE lacks the fallback COALESCE:\n%s", seqSQL)
	}
	if !strings.Contains(seqSQL, "COALESCE(MAX(max_value),0)") {
		t.Fatalf("single-row MAX shape changed:\n%s", seqSQL)
	}
}

func TestProbeCycleHygieneEmitsAllSeries(t *testing.T) {
	k, fr, dir := fixture(t, hygieneRules)
	res := k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	h := res.hyg
	if h == nil {
		t.Fatal("hygiene block did not run")
	}
	if h.idleInTx != 2 || !h.idleSeen {
		t.Fatalf("idle=%+v", h)
	}
	if !h.deadSeen || h.deadRatio != 0.1 {
		t.Fatalf("dead=%+v", h)
	}
	if h.xidAge != 5000000 || !h.xidSeen {
		t.Fatalf("xid=%+v", h)
	}
	if h.walBytes != 1073741824 || !h.walSeen {
		t.Fatalf("wal=%+v", h)
	}
	if !h.walDiskSeen || h.walDiskRatio != 0.01 {
		t.Fatalf("wal ratio=%+v", h)
	}
	if h.archiveStale != 0 || !h.archiveSeen {
		t.Fatalf("archiver=%+v", h)
	}
	if h.slotRetained != 0 || !h.slotSeen || h.slotsDropped != 0 {
		t.Fatalf("slots=%+v", h)
	}
	content := kdepstest.ReadText(t, dir, "kine-db.prom")
	for _, want := range []string{
		"kine_db_idle_in_tx_sessions 2",
		"node_agent_kine_pg_idle_in_tx_sessions 2",
		"node_agent_kine_pg_dead_tuple_ratio 0.1",
		"kine_db_xid_age_transactions 5000000",
		"kine_db_wal_bytes 1073741824",
		"kine_db_wal_disk_ratio 0.01",
		"kine_db_wal_archive_stale 0",
		"kine_db_inactive_slot_retained_bytes 0",
		// The reaper killed 2 backends this round (must emit TYPE counter, matching kdeps/metrics.go).
		"# TYPE node_agent_kine_pg_idle_in_tx_terminated_total counter",
		"node_agent_kine_pg_idle_in_tx_terminated_total 2",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("textfile missing %q:\n%s", want, content)
		}
	}
	// The reaper now covers the real backend database ('postgres')
	// not just a hypothetical 'kine' datname.
	if !strings.Contains(fr.Joined(), "datname IN ('postgres', 'kine')") {
		t.Fatalf("reaper did not target both databases:\n%s", fr.Joined())
	}
}

// A failed hygiene query gates only its own series — the probe
// still succeeds and the unaffected series still emit.
func TestProbeHygieneDegradesOnQueryFailure(t *testing.T) {
	k, _, dir := fixture(t, append(append([]testutil.ExecRule{}, kdepstest.ProbeOKRules...),
		testutil.ExecRule{Substr: "pg_ls_waldir", Err: errors.New("connection reset")},
		testutil.ExecRule{Substr: "pg_stat_archiver", Err: errors.New("connection reset")},
	))
	res := k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	if res.hyg.walSeen || res.hyg.walDiskSeen || res.hyg.archiveSeen {
		t.Fatalf("failed reads must stay unseen: %+v", res.hyg)
	}
	content := kdepstest.ReadText(t, dir, "kine-db.prom")
	for _, absent := range []string{
		"kine_db_wal_bytes", "kine_db_wal_disk_ratio", "kine_db_wal_archive_stale",
	} {
		if strings.Contains(content, absent) {
			t.Fatalf("fabricated %s on query failure:\n%s", absent, content)
		}
	}
}

// The emergency vacuum fires only past BOTH gates: ratio > 0.5 and
// n_dead_tup > 50000. 60000 dead / 30000 live = ratio 2.0.
func TestDeadTupleVacuumFiresAndCoolsDown(t *testing.T) {
	k, fr, _ := fixture(t, append(append([]testutil.ExecRule{}, hygieneRules...),
		testutil.ExecRule{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: "VACUUM\n"},
	))
	fr.On(kdepstest.ProbeBatchSubstr, hygieneBatchOut("2", "60000|30000", "5000000", "1073741824", "0"))
	res := k.Cycle(context.Background())
	if !res.hyg.vacuumFired {
		t.Fatalf("vacuum did not fire: notes=%v", res.notes)
	}
	var script string
	for _, argv := range fr.Cmds() {
		if s := strings.Join(argv, " "); strings.Contains(s, "VACUUM (ANALYZE)") {
			script = s
		}
	}
	for _, want := range []string{
		"pg_try_advisory_lock(20260921)",
		`VACUUM (ANALYZE) "kine";`,
		"pg_advisory_unlock(20260921)",
		kdeps.LockBusyMarker,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("vacuum script missing %q:\n%s", want, script)
		}
	}
	// The cooldown budget file landed under GuardStateDir.
	if _, err := os.Stat(filepath.Join(k.d.Cfg.GuardStateDir, deadTupleVacuumFile)); err != nil {
		t.Fatalf("cooldown file missing: %v", err)
	}

	// Second round inside the 30m budget → no script session at all.
	fr.ClearLog()
	res = k.Cycle(context.Background())
	if res.hyg.vacuumFired {
		t.Fatal("vacuum fired inside the cooldown window")
	}
	if strings.Contains(fr.Joined(), "-d postgres -v ON_ERROR_STOP=1") {
		t.Fatalf("script session ran inside cooldown:\n%s", fr.Joined())
	}
}

// A busy advisory lock (compact guard running) skips the vacuum —
// the compact session ends in VACUUM itself.
func TestDeadTupleVacuumLockBusy(t *testing.T) {
	k, fr, _ := fixture(t, hygieneRules)
	fr.On(kdepstest.ProbeBatchSubstr, hygieneBatchOut("2", "60000|30000", "5000000", "1073741824", "0"))
	fr.On("-d postgres -v ON_ERROR_STOP=1", kdeps.LockBusyMarker+"\n")
	res := k.Cycle(context.Background())
	if res.hyg.vacuumFired {
		t.Fatal("vacuum reported fired while the lock was busy")
	}
	found := false
	for _, n := range res.notes {
		if strings.Contains(n, "lock busy") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no lock-busy note: %v", res.notes)
	}
}

func TestDeadTupleVacuumSkippedBelowThreshold(t *testing.T) {
	k, fr, _ := fixture(t, hygieneRules) // ratio 0.1 — quiet
	res := k.Cycle(context.Background())
	if res.hyg.vacuumFired {
		t.Fatal("vacuum fired below threshold")
	}
	if strings.Contains(fr.Joined(), "-d postgres -v ON_ERROR_STOP=1") {
		t.Fatalf("script session ran below threshold:\n%s", fr.Joined())
	}
}

func TestParseSlotRows(t *testing.T) {
	slots := parseSlotRows("wal-g|1073741824\nbroken|\nno-pipe-line\n\n")
	if len(slots) != 1 || slots[0].name != "wal-g" || slots[0].retained != 1073741824 {
		t.Fatalf("slots=%+v", slots)
	}
	if parseSlotRows("") != nil {
		t.Fatal("empty output must give no slots")
	}
}

// An inactive slot past the 10GiB critical threshold is dropped;
// between 5 and 10GiB it only warns.
func TestInactiveSlotDropAndWarn(t *testing.T) {
	k, fr, dir := fixture(t, hygieneRules)
	fr.On("pg_replication_slots", "slot-old|16106127360\nslot-warn|7516192768\n")
	// First observation only confirms — must NOT drop immediately on a transient blip.
	res := k.Cycle(context.Background())
	if res.hyg.slotsDropped != 0 {
		t.Fatalf("expected streak confirmation before dropping slot, got %+v", res.hyg)
	}
	res = k.Cycle(context.Background())
	h := res.hyg
	if !h.slotSeen || h.slotsDropped != 1 {
		t.Fatalf("slots=%+v notes=%v", h, res.notes)
	}
	if h.slotRetained != 16106127360+7516192768 {
		t.Fatalf("retained=%d", h.slotRetained)
	}
	j := fr.Joined()
	if !strings.Contains(j, "pg_drop_replication_slot('slot-old')") {
		t.Fatalf("critical slot not dropped:\n%s", j)
	}
	if strings.Contains(j, "pg_drop_replication_slot('slot-warn')") {
		t.Fatalf("warn-level slot was dropped:\n%s", j)
	}
	content := kdepstest.ReadText(t, dir, "kine-db.prom")
	if !strings.Contains(content, "kine_db_inactive_slot_retained_bytes 23622320128") {
		t.Fatalf("textfile:\n%s", content)
	}
}

func TestProbeArchiveStaleEmitsOne(t *testing.T) {
	k, fr, dir := fixture(t, hygieneRules)
	fr.On(kdepstest.ProbeBatchSubstr, hygieneBatchOut("2", "100|1000", "5000000", "1073741824", "1"))
	k.Cycle(context.Background())
	content := kdepstest.ReadText(t, dir, "kine-db.prom")
	if !strings.Contains(content, "kine_db_wal_archive_stale 1") {
		t.Fatalf("textfile:\n%s", content)
	}
}

// --- item 5: multiXact age ---

func TestProbeHygieneMultiXactEmits(t *testing.T) {
	gotBatch := probeBatchSQL("kine")
	if !strings.Contains(gotBatch, "mxid_age(datminmxid)") ||
		strings.Contains(strings.ReplaceAll(gotBatch, "mxid_age(datminmxid)", ""), "age(datminmxid)") {
		t.Fatalf("probeBatchSQL must use mxid_age(datminmxid), not age(datminmxid): %s", gotBatch)
	}
	k, fr, dir := fixture(t, append(append([]testutil.ExecRule{}, hygieneRules...),
		// The catalog exec answers all three censuses in one
		// multi-statement output: mxid line, invalid-index line,
		// seq_scan|seq_tup_read line.
		testutil.ExecRule{Substr: "mxid_age(datminmxid)", Out: "250000\n1\n7|40000\n"},
	))
	res := k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	if res.hyg.mxidAge != 250000 || !res.hyg.mxidSeen {
		t.Fatalf("mxid=%+v", res.hyg)
	}
	for _, argv := range fr.Cmds() {
		cmd := strings.Join(argv, " ")
		if strings.Contains(cmd, "datminmxid") && !strings.Contains(cmd, "mxid_age(datminmxid)") {
			t.Fatalf("catalog query used age(datminmxid) instead of mxid_age(datminmxid): %s", cmd)
		}
	}
	content := kdepstest.ReadText(t, dir, xactPromFile)
	if !strings.Contains(content, "kine_db_multixact_age_transactions 250000") {
		t.Fatalf("textfile:\n%s", content)
	}
}

// A failed catalog exec gates every census it carries — the mxid
// series goes headers-only in the xact textfile, probe still
// succeeds.
func TestProbeHygieneMultiXactQueryFailure(t *testing.T) {
	k, _, dir := fixture(t, append(append([]testutil.ExecRule{}, hygieneRules...),
		testutil.ExecRule{Substr: "mxid_age(datminmxid)", Err: errors.New("connection reset")},
	))
	res := k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	if res.hyg.mxidSeen {
		t.Fatal("failed mxid read must stay unseen")
	}
	content := kdepstest.ReadText(t, dir, xactPromFile)
	if !strings.Contains(content, "# TYPE kine_db_multixact_age_transactions") {
		t.Fatalf("header missing:\n%s", content)
	}
	for l := range strings.SplitSeq(content, "\n") {
		if strings.HasPrefix(l, "kine_db_multixact_age_transactions ") {
			t.Fatalf("fabricated a sample on query failure:\n%s", content)
		}
	}
}

// --- item 6: orphaned prepared transactions ---

// Orphans listed by pg_prepared_xacts are rolled back in place and
// counted — gid reaches SQL as a safely-quoted literal.
func TestOrphanPreparedXactsRolledBack(t *testing.T) {
	k, fr, dir := fixture(t, hygieneRules)
	fr.On("pg_prepared_xacts", "postgres|gid-orphan-1\nkine|gid'quo\n")
	fr.On("ROLLBACK PREPARED", "ROLLBACK PREPARED\n")
	before := k.preparedXactRolledBack.Load()
	res := k.Cycle(context.Background())
	h := res.hyg
	if !h.preparedSeen || h.preparedXacts != 2 || h.preparedRolled != 2 {
		t.Fatalf("prepared=%+v notes=%v", h, res.notes)
	}
	j := fr.Joined()
	if !strings.Contains(j, "-d postgres -tA -v ON_ERROR_STOP=1 -f - ROLLBACK PREPARED 'gid-orphan-1'") {
		t.Fatalf("orphan gid not rolled back against postgres db:\n%s", j)
	}
	// A quote inside the gid doubles per SQL literal rules — it
	// must not break the statement, and 'kine' DB orphans target -d kine.
	if !strings.Contains(j, "-d kine -tA -v ON_ERROR_STOP=1 -f - ROLLBACK PREPARED 'gid''quo'") {
		t.Fatalf("gid quoting or -d kine target wrong:\n%s", j)
	}
	if got := k.preparedXactRolledBack.Load() - before; got != 2 {
		t.Fatalf("rolled-back total delta=%d want 2", got)
	}
	content := kdepstest.ReadText(t, dir, xactPromFile)
	for _, want := range []string{
		"kine_db_orphan_prepared_xacts 2",
		"kine_db_orphan_prepared_xacts_rolled_back_total ",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("textfile missing %q:\n%s", want, content)
		}
	}
}

// A failed rollback is absorbed (note + retry next round) — the
// sibling orphans still roll back and the probe still succeeds.
func TestOrphanPreparedXactsPartialFailure(t *testing.T) {
	k, fr, _ := fixture(t, hygieneRules)
	fr.On("pg_prepared_xacts", "postgres|gid-bad\nkine|gid-good\n")
	fr.On("ROLLBACK PREPARED 'gid-good'", "ROLLBACK PREPARED\n")
	fr.FailOn("ROLLBACK PREPARED 'gid-bad'", errors.New("already aborted"))
	res := k.Cycle(context.Background())
	h := res.hyg
	if !h.preparedSeen || h.preparedXacts != 2 || h.preparedRolled != 1 {
		t.Fatalf("prepared=%+v notes=%v", h, res.notes)
	}
	found := false
	for _, n := range res.notes {
		if strings.Contains(n, "rollback-prepared-gid-bad-fail") {
			found = true
		}
	}
	if !found {
		t.Fatalf("failed rollback not noted: %v", res.notes)
	}
}

// An empty prepared-xacts read emits a real zero gauge and never
// runs a rollback.
func TestNoOrphanPreparedXacts(t *testing.T) {
	k, fr, dir := fixture(t, hygieneRules) // pg_prepared_xacts unmatched → ""
	res := k.Cycle(context.Background())
	h := res.hyg
	if !h.preparedSeen || h.preparedXacts != 0 || h.preparedRolled != 0 {
		t.Fatalf("prepared=%+v", h)
	}
	if strings.Contains(fr.Joined(), "ROLLBACK PREPARED") {
		t.Fatalf("rollback ran with no orphans:\n%s", fr.Joined())
	}
	content := kdepstest.ReadText(t, dir, xactPromFile)
	if !strings.Contains(content, "kine_db_orphan_prepared_xacts 0") {
		t.Fatalf("textfile:\n%s", content)
	}
}

// --- item 7: invalid-index-reaper invalid-index census + seq-scan guard ---

func TestProbeInvalidIndexCensusEmits(t *testing.T) {
	k, _, dir := fixture(t, append(append([]testutil.ExecRule{}, hygieneRules...),
		// The catalog exec answers all three censuses in one
		// multi-statement output: mxid line, invalid-index line.
		testutil.ExecRule{Substr: "indisvalid", Out: "9\n2\n"}))
	res := k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	if res.hyg.invalidIdx != 2 || !res.hyg.invalidSeen {
		t.Fatalf("invalid=%+v", res.hyg)
	}
	content := kdepstest.ReadText(t, dir, "kine-db.prom")
	if !strings.Contains(content, "kine_db_invalid_indexes 2") {
		t.Fatalf("textfile:\n%s", content)
	}
}

// seq_tup_read deltas: first read only baselines; +600K trips the
// 500K gate → ANALYZE under the 30m last-kine-analyze budget; a
// further spike inside the budget is eaten by the cooldown.
func TestProbeSeqScanEmitsAndAnalyzeFires(t *testing.T) {
	k, fr, dir := fixture(t, hygieneRules)
	// The catalog exec's three-statement output: mxid, invalid
	// indexes, seq_scan|seq_tup_read.
	fr.On("seq_tup_read", "9\n0\n120|100000\n")
	res := k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	if res.hyg.seqScans != 120 || res.hyg.seqTupRead != 100000 || !res.hyg.seqSeen {
		t.Fatalf("seq=%+v", res.hyg)
	}
	if res.hyg.analyzeFired {
		t.Fatal("ANALYZE fired on the baseline read")
	}
	content := kdepstest.ReadText(t, dir, "kine-db.prom")
	for _, want := range []string{
		"kine_db_seq_scans_total 120",
		"kine_db_seq_tuples_read_total 100000",
		"# TYPE kine_db_seq_scans_total counter",
		"# TYPE kine_db_seq_tuples_read_total counter",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("textfile missing %q:\n%s", want, content)
		}
	}

	// Second probe: +600K tuples read via seq scan → the planner
	// regressed; ANALYZE runs immediately, budgeted.
	fr.On("seq_tup_read", "9\n0\n180|700000\n")
	res = k.Cycle(context.Background())
	if !res.hyg.analyzeFired {
		t.Fatalf("ANALYZE did not fire on a 600K delta: %v", res.notes)
	}
	if !strings.Contains(fr.Joined(), `ANALYZE "kine"`) {
		t.Fatalf("ANALYZE missing from command log:\n%s", fr.Joined())
	}
	if _, err := os.Stat(filepath.Join(k.d.Cfg.GuardStateDir, kineAnalyzeFile)); err != nil {
		t.Fatalf("analyze budget file missing: %v", err)
	}

	// Third probe still spikes but inside the 30m budget → cooldown.
	fr.ClearLog()
	fr.On("seq_tup_read", "9\n0\n200|1400000\n")
	res = k.Cycle(context.Background())
	if res.hyg.analyzeFired {
		t.Fatal("ANALYZE re-fired inside the 30m budget")
	}
	if strings.Contains(fr.Joined(), `ANALYZE "kine"`) {
		t.Fatalf("ANALYZE ran inside the cooldown:\n%s", fr.Joined())
	}
}

// A delta at or under 500K is normal kine churn — no ANALYZE.
func TestProbeSeqScanBelowDeltaNoAnalyze(t *testing.T) {
	k, fr, _ := fixture(t, hygieneRules)
	fr.On("seq_tup_read", "9\n0\n50|400000\n")
	res := k.Cycle(context.Background())
	if res.hyg.analyzeFired {
		t.Fatal("ANALYZE fired on the baseline read")
	}
	fr.On("seq_tup_read", "9\n0\n55|890000\n") // +490K — under the trip line
	res = k.Cycle(context.Background())
	if res.hyg.analyzeFired {
		t.Fatalf("ANALYZE fired under the delta gate: %v", res.notes)
	}
	if strings.Contains(fr.Joined(), `ANALYZE "kine"`) {
		t.Fatalf("ANALYZE ran below the delta gate:\n%s", fr.Joined())
	}
}

// L-11: timed-out ANALYZE in hygieneSeqScan reaps orphaned AppNameProbe backends.
func TestProbeSeqScanAnalyzeTimeoutReapsOrphan(t *testing.T) {
	now := time.Unix(kdepstest.TestNow, 0)
	k, fr, dir := fixture(t, hygieneRules)
	k.d.Cfg.LongCmdTimeout = 10 * time.Second
	k.d.Cfg.Clock.Set(func() time.Time { return now })
	kdeps.WriteIntFile(filepath.Join(dir, "guard", seqTupReadFile), 100000)

	var reaped bool
	origRun := k.d.Cfg.Run
	k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		if strings.Contains(strings.Join(argv, " "), "ANALYZE") || strings.Contains(stdin, "ANALYZE") {
			now = now.Add(11 * time.Second)
			return "", context.DeadlineExceeded
		}
		if strings.Contains(stdin, "pg_terminate_backend") && strings.Contains(stdin, kdeps.AppNameProbe) {
			reaped = true
			return "t\n", nil
		}
		return origRun(ctx, env, argv, stdin)
	}
	_ = fr

	var notes []string
	k.hygieneSeqScan(context.Background(), "pg", "postgres", "secret",
		&hygieneResult{seqSeen: true, seqTupRead: 700000},
		func(s string) { notes = append(notes, s) })
	if !reaped {
		t.Fatalf("expected ReapOrphanedMaintSessions on ANALYZE LongBudgetExceeded, notes=%v", notes)
	}
}

// A failed catalog exec gates all three censuses it carries — the
// probe still succeeds and no fabricated counters land in the
// textfile.
func TestProbeSeqScanDegradesOnQueryFailure(t *testing.T) {
	k, _, dir := fixture(t, append(append([]testutil.ExecRule{}, hygieneRules...),
		testutil.ExecRule{Substr: "seq_tup_read", Err: errors.New("connection reset")}))
	res := k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	if res.hyg.seqSeen || res.hyg.invalidSeen || res.hyg.mxidSeen {
		t.Fatalf("failed reads must stay unseen: %+v", res.hyg)
	}
	content := kdepstest.ReadText(t, dir, "kine-db.prom")
	for _, absent := range []string{
		"kine_db_invalid_indexes",
		"kine_db_multixact_age_transactions ",
		"kine_db_seq_scans_total",
		"kine_db_seq_tuples_read_total",
	} {
		if strings.Contains(content, absent) {
			t.Fatalf("fabricated %s on query failure:\n%s", absent, content)
		}
	}
}

// TestProbeHygieneReadOnlyDiagnostics: the check-kine-db contract —
// every mutating hygiene path stays read-only. Orphaned prepared
// xacts are only counted, the dead-tuple VACUUM is suppressed, an
// oversized inactive slot is only reported, the churn watermark and
// seq-scan baseline are not rebased, and kine-db-xact.prom is never
// written.
func TestProbeHygieneReadOnlyDiagnostics(t *testing.T) {
	k, fr, dir := fixture(t, hygieneRules)
	k.d.Cfg.ReadOnly = true
	fr.On(kdepstest.ProbeBatchSubstr, hygieneBatchOut("2", "60000|30000", "5000000", "1073741824", "0")+
		"slot|slot-orphan|16106127360\n"+
		"px|gid-one\npx|gid-two\n")
	fr.On("SHOW POOLS", `database|user|cl_active|cl_waiting|sv_active|sv_idle|sv_used|sv_tested|sv_login|maxwait|maxwait_us|pool_mode
postgres|postgres|4|50|3|7|0|0|0|0|0|transaction
`)
	res := k.Cycle(context.Background())
	// Saturation legitimately zeroes the pools check — containers,
	// wire, e2e and backend_env must still pass.
	if res.Checks[CheckContainers] != 1 || res.Checks[CheckWire] != 1 ||
		res.Checks[CheckE2EAuth] != 1 || res.Checks[CheckBackendEnv] != 1 {
		t.Fatalf("checks=%v", res.Checks)
	}
	h := res.hyg
	if h.preparedXacts != 2 || h.preparedRolled != 0 {
		t.Fatalf("prepared=%+v want counted-not-rolled", h)
	}
	if h.vacuumFired {
		t.Fatal("read-only probe fired the dead-tuple VACUUM")
	}
	if h.slotsDropped != 0 {
		t.Fatal("read-only probe dropped a slot")
	}
	joined := strings.Join(res.notes, "\n")
	for _, want := range []string{
		"read-only: 2 orphaned prepared xact(s) left in place",
		"read-only: dead-tuple VACUUM (ANALYZE) suppressed",
		"read-only: inactive slot slot-orphan pins",
		"read-only: pgbouncer saturated cl_waiting=50>20",
		"pool-queue=50>20",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("notes missing %q:\n%s", want, joined)
		}
	}
	j := fr.Joined()
	for _, absent := range []string{
		"ROLLBACK PREPARED", "pg_drop_replication_slot", "pg_terminate_backend",
		"split_part(name", // churn watermark must not be sampled
		"OCTET_LENGTH",    // the large-keys census detoast must not run
	} {
		if strings.Contains(j, absent) {
			t.Fatalf("read-only probe ran mutating/forbidden %q:\n%s", absent, j)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "textfile", xactPromFile)); !os.IsNotExist(err) {
		t.Fatal("read-only probe wrote kine-db-xact.prom")
	}
}

// hygieneSeqScan in read-only mode: the delta is reported but the
// baseline file is not rebased and no ANALYZE runs.
func TestProbeSeqScanReadOnlyKeepsBaseline(t *testing.T) {
	k, fr, dir := fixture(t, hygieneRules)
	k.d.Cfg.ReadOnly = true
	fr.On("seq_tup_read", "9\n0\n120|100000\n")
	res := k.Cycle(context.Background())
	if !res.hyg.seqSeen || res.hyg.seqTupRead != 100000 {
		t.Fatalf("seq=%+v", res.hyg)
	}
	if _, err := os.Stat(filepath.Join(dir, "guard", seqTupReadFile)); !os.IsNotExist(err) {
		t.Fatal("read-only probe rebased the seq-scan baseline")
	}
	if fr.Ran(`ANALYZE "kine"`) {
		t.Fatal("read-only probe ran ANALYZE")
	}
}

// A failed ANALYZE exec is noted and analyzeFired stays false — the
// next probe retries (the budget was spent on the attempt).
func TestProbeSeqScanAnalyzeFailure(t *testing.T) {
	k, fr, _ := fixture(t, hygieneRules)
	fr.On("seq_tup_read", "9\n0\n120|100000\n")
	k.Cycle(context.Background()) // baseline
	fr.On("seq_tup_read", "9\n0\n180|700000\n")
	fr.FailOn(`ANALYZE "kine"`, errors.New("statement timeout"))
	res := k.Cycle(context.Background())
	if res.hyg.analyzeFired {
		t.Fatal("analyzeFired set despite the failed exec")
	}
	found := false
	for _, n := range res.notes {
		if strings.Contains(n, "kine-analyze-fail") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no analyze-fail note: %v", res.notes)
	}
}

// Query failures in the remaining hygiene items each note and gate
// only their own series — driven per item so the failure rule cannot
// hit a sibling query sharing a prefix.
func TestHygieneItemQueryFailures(t *testing.T) {
	ctx := context.Background()
	errDown := errors.New("connection reset")
	cases := []struct {
		name string
		rule string
		want string
		n    int // expected note count — the merged census fails all five at once
		run  func(*Probe, *hygieneResult, func(string))
	}{
		{"prepared", "pg_prepared_xacts", "prepared-xacts-fail", 1,
			func(p *Probe, h *hygieneResult, n func(string)) {
				p.hygienePreparedXacts(ctx, "pg", "postgres", "secret", h, n)
			}},
		// The merged census is ONE exec — any failure fails all five
		// statements, so each case keys on the merged rule substr and
		// asserts its own -fail tag is among the five notes.
		{"idle", mergedStatsSubstr, "idle-tx-fail", 5,
			func(p *Probe, h *hygieneResult, n func(string)) {
				p.hygieneScalarStats(ctx, "pg", "postgres", "secret", h, n)
			}},
		{"dead", mergedStatsSubstr, "dead-tuple-fail", 5,
			func(p *Probe, h *hygieneResult, n func(string)) {
				p.hygieneScalarStats(ctx, "pg", "postgres", "secret", h, n)
			}},
		{"xid", mergedStatsSubstr, "xid-age-fail", 5,
			func(p *Probe, h *hygieneResult, n func(string)) {
				p.hygieneScalarStats(ctx, "pg", "postgres", "secret", h, n)
			}},
		{"slots", "pg_replication_slots", "slots-fail", 1,
			func(p *Probe, h *hygieneResult, n func(string)) {
				p.hygieneWAL(ctx, "pg", "postgres", "secret", h, n)
			}},
		{"wal-df", "--output=size", "wal-df-fail", 1,
			func(p *Probe, h *hygieneResult, n func(string)) {
				h.walSeen, h.walBytes = true, 1 // census filled upstream
				p.hygieneWAL(ctx, "pg", "postgres", "secret", h, n)
			}},
		{"wal-df-unparsed", "--output=size", "wal-df-unparsed", 1,
			func(p *Probe, h *hygieneResult, n func(string)) {
				h.walSeen, h.walBytes = true, 1
				p.hygieneWAL(ctx, "pg", "postgres", "secret", h, n)
			}},
		{"large-keys", "OCTET_LENGTH", "large-keys-fail", 1,
			func(p *Probe, h *hygieneResult, n func(string)) {
				p.hygieneLargeKeys(ctx, "pg", "postgres", "secret", h, n)
			}},
	}
	for _, tc := range cases {
		k, fr, _ := fixture(t, hygieneRules)
		switch tc.name {
		case "wal-df":
			fr.FailOn(tc.rule, errDown)
		case "wal-df-unparsed":
			fr.On(tc.rule, "Size\nnot-a-number\n")
		default:
			fr.FailOn(tc.rule, errDown)
		}
		h := &hygieneResult{}
		var notes []string
		tc.run(k, h, func(s string) { notes = append(notes, s) })
		if len(notes) != tc.n {
			t.Fatalf("%s: notes=%v want %d", tc.name, notes, tc.n)
		}
		found := false
		for _, n := range notes {
			if strings.Contains(n, tc.want) {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: notes=%v want %q", tc.name, notes, tc.want)
		}
	}
}

// A past-threshold inactive slot whose drop statement fails is noted
// and retried next round — slotRetained already counted the bytes.
func TestInactiveSlotDropFailure(t *testing.T) {
	k, fr, _ := fixture(t, hygieneRules)
	fr.On("pg_replication_slots", "slot-old|16106127360\n")
	fr.FailOn("pg_drop_replication_slot", errors.New("replication in use"))
	_ = k.Cycle(context.Background())
	res := k.Cycle(context.Background())
	h := res.hyg
	if h.slotsDropped != 0 || h.slotRetained != 16106127360 {
		t.Fatalf("slots=%+v", h)
	}
	found := false
	for _, n := range res.notes {
		if strings.Contains(n, "drop-slot-slot-old-fail") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no drop-fail note: %v", res.notes)
	}
}

// A failed vacuum script session notes and reads not-fired — the
// next probe past the cooldown retries.
func TestDeadTupleVacuumScriptFailure(t *testing.T) {
	k, fr, _ := fixture(t, hygieneRules)
	fr.FailOn("-d postgres -v ON_ERROR_STOP=1", errors.New("vacuum aborted"))
	var notes []string
	if k.deadTupleVacuum(context.Background(), "pg", "postgres", "secret",
		func(s string) { notes = append(notes, s) }) {
		t.Fatal("failed script must not read fired")
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "dead-tuple-vacuum-fail") {
		t.Fatalf("notes=%v", notes)
	}
}

// H-13: busy advisory lock does NOT consume the 30m dead-tuple cooldown
// (next cycle retries immediately once compact finishes), and exceeding
// LongCmdTimeout reaps orphaned nha_probe backends.
func TestDeadTupleVacuumLockBusyAndTimeoutReaps(t *testing.T) {
	k, fr, dir := fixture(t, hygieneRules)
	fr.On("-d postgres -v ON_ERROR_STOP=1", kdeps.LockBusyMarker+"\n")
	var notes1 []string
	if k.deadTupleVacuum(context.Background(), "pg", "postgres", "secret",
		func(s string) { notes1 = append(notes1, s) }) {
		t.Fatal("busy lock must not report vacuum fired")
	}
	if !strings.Contains(strings.Join(notes1, ";"), "dead-tuple-vacuum lock busy") {
		t.Fatalf("notes1=%v want lock busy", notes1)
	}
	if _, err := os.Stat(filepath.Join(dir, "guard", deadTupleVacuumFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("busy lock unexpectedly stamped cooldown file: err=%v", err)
	}

	// Next call without busy lock fires immediately and spends cooldown.
	fr.On("-d postgres -v ON_ERROR_STOP=1", "VACUUM\n")
	if !k.deadTupleVacuum(context.Background(), "pg", "postgres", "secret", func(string) {}) {
		t.Fatal("subsequent unlocked call should fire after busy skip")
	}
	if _, err := os.Stat(filepath.Join(dir, "guard", deadTupleVacuumFile)); err != nil {
		t.Fatalf("cooldown file not written after successful vacuum: %v", err)
	}

	// LongBudgetExceeded triggers orphaned nha_probe backend reap.
	now := time.Unix(kdepstest.TestNow, 0)
	rules2 := append(append([]testutil.ExecRule(nil), hygieneRules...), testutil.ExecRule{Substr: "pg_terminate_backend", Out: "t\n"})
	k2, fr2, _ := fixture(t, rules2)
	k2.d.Cfg.LongCmdTimeout = 10 * time.Second
	k2.d.Cfg.Clock.Set(func() time.Time { return now })
	origRun := k2.d.Cfg.Run
	k2.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		if strings.Contains(stdin, "pg_try_advisory_lock") {
			now = now.Add(11 * time.Second)
			return "", context.DeadlineExceeded
		}
		return origRun(ctx, env, argv, stdin)
	}
	var notes2 []string
	if k2.deadTupleVacuum(context.Background(), "pg", "postgres", "secret",
		func(s string) { notes2 = append(notes2, s) }) {
		t.Fatal("timed-out vacuum must not report fired")
	}
	if !strings.Contains(strings.Join(notes2, ";"), "terminated 1 orphaned probe vacuum backend(s)") {
		t.Fatalf("notes2=%v want orphan reap note", notes2)
	}
	if !fr2.Ran("pg_terminate_backend") {
		t.Fatalf("orphan reaper did not run: %s", fr2.Joined())
	}
}

// emitXactTextfile with nothing seen: the HELP/TYPE headers still
// land (a vanished series breaks scrapes) but no fabricated samples.
func TestEmitXactTextfileHeadersWithoutSamples(t *testing.T) {
	k, _, dir := fixture(t, nil)
	k.emitXactTextfile(&hygieneResult{})
	content := kdepstest.ReadText(t, dir, xactPromFile)
	for _, want := range []string{
		"# HELP kine_db_multixact_age_transactions",
		"# HELP kine_db_orphan_prepared_xacts",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("textfile missing %q:\n%s", want, content)
		}
	}
	// Header only: no sample line may carry a value (the counter's
	// longer name contains the gauge's name as a prefix — match the
	// "name value" line shape, not a bare substring).
	for _, name := range []string{
		"kine_db_multixact_age_transactions",
		"kine_db_orphan_prepared_xacts",
		"kine_db_large_object_bytes",
	} {
		for line := range strings.SplitSeq(content, "\n") {
			if strings.HasPrefix(line, name+" ") {
				t.Fatalf("sample %q emitted without aSeen flag:\n%s", line, content)
			}
		}
	}
}

// Item 8: the large-key census queries the top-5 live keys over
// 512KiB and exports them as kine_db_large_object_bytes{key=...}.
// The first probe spends the 15m budget and runs the DISTINCT ON
// scan; a second probe inside the window re-emits the cached rows
// without re-querying.
func TestProbeLargeKeysCensusEmitsAndCoolsDown(t *testing.T) {
	k, fr, dir := fixture(t, hygieneRules)
	fr.On("OCTET_LENGTH(value)",
		"1048576|/registry/secrets/default/db-tls\n"+
			"786432|/registry/configmaps/kube-system/coredns-custom\n")
	res := k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	if !res.hyg.largeSeen || len(res.hyg.largeKeys) != 2 {
		t.Fatalf("largeKeys=%+v", res.hyg.largeKeys)
	}
	if res.hyg.largeKeys[0].key != "/registry/secrets/default/db-tls" ||
		res.hyg.largeKeys[0].bytes != 1048576 {
		t.Fatalf("top row=%+v", res.hyg.largeKeys[0])
	}
	if !strings.Contains(fr.Joined(), "DISTINCT ON (name)") ||
		!strings.Contains(fr.Joined(), "OCTET_LENGTH(value) > 524288") ||
		!strings.Contains(fr.Joined(), "LIMIT 5") {
		t.Fatalf("census query missing DISTINCT ON/OCTET_LENGTH/LIMIT:\n%s", fr.Joined())
	}
	if _, err := os.Stat(filepath.Join(k.d.Cfg.GuardStateDir, largeKeysFile)); err != nil {
		t.Fatalf("large-keys budget file missing: %v", err)
	}
	content := kdepstest.ReadText(t, dir, xactPromFile)
	for _, want := range []string{
		`kine_db_large_object_bytes{key="/registry/secrets/default/db-tls"} 1048576`,
		`kine_db_large_object_bytes{key="/registry/configmaps/kube-system/coredns-custom"} 786432`,
		"# TYPE kine_db_large_object_bytes gauge",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("textfile missing %q:\n%s", want, content)
		}
	}

	// Second probe inside the 15m budget: the query must NOT run
	// again, but the cached census still emits.
	fr.ClearLog()
	fr.Clear("OCTET_LENGTH(value)")
	res = k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("second probe failed: %v", res.notes)
	}
	if strings.Contains(fr.Joined(), "DISTINCT ON") {
		t.Fatalf("census re-ran inside the 15m budget:\n%s", fr.Joined())
	}
	if !res.hyg.largeSeen || len(res.hyg.largeKeys) != 2 {
		t.Fatalf("cached census lost: %+v", res.hyg.largeKeys)
	}
	content = kdepstest.ReadText(t, dir, xactPromFile)
	if !strings.Contains(content, `key="/registry/secrets/default/db-tls"} 1048576`) {
		t.Fatalf("cached census not re-emitted:\n%s", content)
	}
}

// A failed census keeps the previous cache (none on first run →
// header-only family, no fabricated samples).
func TestProbeLargeKeysQueryFailure(t *testing.T) {
	k, fr, dir := fixture(t, append(append([]testutil.ExecRule{}, hygieneRules...),
		testutil.ExecRule{Substr: "OCTET_LENGTH(value)", Err: errors.New("connection reset")}))
	res := k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	if res.hyg.largeSeen {
		t.Fatal("failed census marked seen")
	}
	joined := strings.Join(res.notes, "\n")
	if !strings.Contains(joined, "large-keys-fail") {
		t.Fatalf("notes missing large-keys-fail:\n%s", joined)
	}
	// L7: spend-on-attempt guarantees a timed-out/failed census does not hammer
	// Postgres again on the very next 2m cycle.
	if _, err := os.Stat(filepath.Join(k.d.Cfg.GuardStateDir, largeKeysFile)); err != nil {
		t.Fatalf("large-keys rate budget not spent on attempt/failure: %v", err)
	}
	fr.ClearLog()
	_ = k.Cycle(context.Background())
	if strings.Contains(fr.Joined(), "DISTINCT ON") {
		t.Fatalf("failed large-keys query retried inside 15m cooldown:\n%s", fr.Joined())
	}
	content := kdepstest.ReadText(t, dir, xactPromFile)
	if !strings.Contains(content, "# HELP kine_db_large_object_bytes") {
		t.Fatalf("header-only family missing:\n%s", content)
	}
	for line := range strings.SplitSeq(content, "\n") {
		if strings.HasPrefix(line, "kine_db_large_object_bytes{") {
			t.Fatalf("fabricated sample on census failure:\n%s", content)
		}
	}
}

// Key names containing label-hostile characters are escaped; a
// successful empty census still emits the family header.
func TestProbeLargeKeysEmptyAndEscaped(t *testing.T) {
	k, fr, dir := fixture(t, hygieneRules)
	fr.On("OCTET_LENGTH(value)", "600000|/registry/configmaps/ns/a\"b\\c\n")
	res := k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	content := kdepstest.ReadText(t, dir, xactPromFile)
	if !strings.Contains(content, `key="/registry/configmaps/ns/a\"b\\c"} 600000`) {
		t.Fatalf("escaped label missing:\n%s", content)
	}

	// Fresh fixture: census succeeds with zero rows → headers only.
	k2, fr2, dir2 := fixture(t, hygieneRules)
	fr2.On("OCTET_LENGTH(value)", "")
	res = k2.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	if !res.hyg.largeSeen || len(res.hyg.largeKeys) != 0 {
		t.Fatalf("empty census=%+v", res.hyg.largeKeys)
	}
	content = kdepstest.ReadText(t, dir2, xactPromFile)
	if !strings.Contains(content, "# HELP kine_db_large_object_bytes") {
		t.Fatalf("empty census dropped the family header:\n%s", content)
	}
	for line := range strings.SplitSeq(content, "\n") {
		if strings.HasPrefix(line, "kine_db_large_object_bytes{") {
			t.Fatalf("phantom sample on empty census:\n%s", content)
		}
	}
}

// ReadOnly never spends the census budget nor runs the DISTINCT ON
// scan — and never writes the textfile.
func TestProbeLargeKeysReadOnly(t *testing.T) {
	k, fr, _ := fixture(t, hygieneRules)
	k.d.Cfg.ReadOnly = true
	res := k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	if strings.Contains(fr.Joined(), "DISTINCT ON") {
		t.Fatalf("read-only probe ran the census scan:\n%s", fr.Joined())
	}
	if _, err := os.Stat(filepath.Join(k.d.Cfg.GuardStateDir, largeKeysFile)); !os.IsNotExist(err) {
		t.Fatal("read-only probe spent the census budget")
	}
}

// Malformed census lines are skipped, never fatal; the `bytes|name`
// field order keeps a key containing '|' parseable (Cut takes the
// first separator — the name lands last by design).
func TestProbeLargeKeysParseSkipsGarbage(t *testing.T) {
	k, _, dir := fixture(t, append(append([]testutil.ExecRule{}, hygieneRules...),
		testutil.ExecRule{Substr: "OCTET_LENGTH(value)", Out: strings.Join([]string{
			"notanum|/bad-int",
			"no-separator",
			"700000|/registry/with|pipe",
			"",
			"  ",
			"600000|/ok",
		}, "\n") + "\n"},
	))
	res := k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	h := res.hyg
	if !h.largeSeen || len(h.largeKeys) != 2 {
		t.Fatalf("largeKeys=%+v", h.largeKeys)
	}
	if h.largeKeys[0].key != "/registry/with|pipe" || h.largeKeys[0].bytes != 700000 ||
		h.largeKeys[1].key != "/ok" || h.largeKeys[1].bytes != 600000 {
		t.Fatalf("largeKeys=%+v", h.largeKeys)
	}
	content := kdepstest.ReadText(t, dir, xactPromFile)
	if !strings.Contains(content, `kine_db_large_object_bytes{key="/registry/with|pipe"} 700000`) {
		t.Fatalf("pipe-key label wrong:\n%s", content)
	}
}

func TestProbeSequenceCliffScalarSubquery(t *testing.T) {
	// 1. int4 column (atttypid=23) past 50% of 2.1B cliff -> hazard=1, util ~0.50, note warning.
	k, fr, dir := fixture(t, hygieneRules)
	fr.On("pg_sequences", "9\n0\n120|100000\n23\n1073741824|2147483647|integer\n")
	res := k.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed: %v", res.notes)
	}
	if !res.hyg.seqCliffSeen || res.hyg.idInt4Hazard != 1 {
		t.Fatalf("seqCliff=%+v", res.hyg)
	}
	if res.hyg.seqUtilRatio < 0.499 || res.hyg.seqUtilRatio > 0.501 {
		t.Fatalf("seqUtilRatio=%v want ~0.5", res.hyg.seqUtilRatio)
	}
	content := kdepstest.ReadText(t, dir, xactPromFile)
	if !strings.Contains(content, "kine_db_id_int4_hazard 1") ||
		!strings.Contains(content, "kine_db_sequence_utilization_ratio ") {
		t.Fatalf("xact prom missing seq cliff metrics:\n%s", content)
	}
	// Verify scalar-subquery wrapping in SQL batch.
	if !strings.Contains(fr.Joined(), "COALESCE((SELECT a.atttypid::bigint FROM pg_attribute") ||
		!strings.Contains(fr.Joined(), "pg_get_serial_sequence('kine', 'id')") {
		t.Fatalf("catalog query missing scalar subqueries:\n%s", fr.Joined())
	}

	// 2. int8 column (atttypid=20) + bigint sequence -> hazard=0.
	fr.On("pg_sequences", "9\n0\n120|100000\n20\n5000000|9223372036854775807|bigint\n")
	res = k.Cycle(context.Background())
	if !res.hyg.seqCliffSeen || res.hyg.idInt4Hazard != 0 {
		t.Fatalf("bigint seqCliff=%+v", res.hyg)
	}
	content = kdepstest.ReadText(t, dir, xactPromFile)
	if !strings.Contains(content, "kine_db_id_int4_hazard 0") {
		t.Fatalf("xact prom expected hazard=0:\n%s", content)
	}

	// 3. Missing table / unowned sequence returning 0|0|'' -> unseen, no fabricated 0.
	k2, fr2, dir2 := fixture(t, hygieneRules)
	fr2.On("pg_sequences", "9\n0\n120|100000\n0\n0|0|\n")
	res = k2.Cycle(context.Background())
	if res.hyg.seqCliffSeen {
		t.Fatalf("absent table must stay unseen: %+v", res.hyg)
	}
	content2 := kdepstest.ReadText(t, dir2, xactPromFile)
	for line := range strings.SplitSeq(content2, "\n") {
		if strings.HasPrefix(line, "kine_db_id_int4_hazard ") || strings.HasPrefix(line, "kine_db_sequence_utilization_ratio ") {
			t.Fatalf("fabricated metric for absent table:\n%s", content2)
		}
	}
}

func TestOrphanPreparedXactsBypassesPgBouncerWireAddr(t *testing.T) {
	// Simulate a PgBouncer listener returning "no such database" / error if called:
	// pg_prepared_xacts SELECT tries WireAddr and falls back to CLI, while
	// ROLLBACK PREPARED uses PsqlDirectQueryDB and must NEVER hit WireAddr at all.
	var lc net.ListenConfig
	lis, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var wireQueries []string
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, aerr := lis.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() { _ = conn.Close() }()
				r := bufio.NewReader(conn)
				writeMsg := func(typ byte, payload []byte) {
					var hdr [5]byte
					hdr[0] = typ
					binary.BigEndian.PutUint32(hdr[1:5], uint32(4+len(payload)))
					_, _ = conn.Write(hdr[:])
					if len(payload) > 0 {
						_, _ = conn.Write(payload)
					}
				}
				for {
					var lb [4]byte
					if _, rerr := io.ReadFull(r, lb[:]); rerr != nil {
						return
					}
					n := int(binary.BigEndian.Uint32(lb[:]))
					if n < 8 || n > 65536 {
						return
					}
					payload := make([]byte, n-4)
					if _, rerr := io.ReadFull(r, payload); rerr != nil {
						return
					}
					if binary.BigEndian.Uint32(payload[:4]) == 80877103 {
						_, _ = conn.Write([]byte{'N'})
						continue
					}
					break
				}
				writeMsg('R', []byte{0, 0, 0, 0})
				writeMsg('Z', []byte{'I'})
				for {
					mt, rerr := r.ReadByte()
					if rerr != nil {
						return
					}
					var lb [4]byte
					if _, rerr := io.ReadFull(r, lb[:]); rerr != nil {
						return
					}
					n := int(binary.BigEndian.Uint32(lb[:])) - 4
					if n < 0 || n > 65536 {
						return
					}
					body := make([]byte, n)
					if _, rerr := io.ReadFull(r, body); rerr != nil {
						return
					}
					if mt == 'X' {
						return
					}
					if mt == 'Q' {
						q := strings.TrimRight(string(body), "\x00")
						mu.Lock()
						wireQueries = append(wireQueries, q)
						mu.Unlock()
					}
					var eb []byte
					eb = append(eb, 'S')
					eb = append(eb, "ERROR\x00"...)
					eb = append(eb, 'C')
					eb = append(eb, "08P01\x00"...)
					eb = append(eb, 'M')
					eb = append(eb, "FATAL: no such database: kine\x00"...)
					eb = append(eb, 0)
					writeMsg('E', eb)
					writeMsg('Z', []byte{'I'})
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = lis.Close()
		wg.Wait()
	})

	cfg, fr, _ := kdepstest.Config(t, hygieneRules)
	cfg.UseWire = true
	cfg.WireAddr = lis.Addr().String()
	d := kdepstest.Deps(t, cfg)
	t.Cleanup(d.Close)
	p := New(d)

	fr.On("pg_prepared_xacts", "kine|gid-direct-1\n")
	fr.On("ROLLBACK PREPARED 'gid-direct-1'", "ROLLBACK PREPARED\n")

	var notes []string
	var h hygieneResult
	p.hygienePreparedXacts(context.Background(), "pg", "postgres", "secret", &h, func(s string) {
		notes = append(notes, s)
	})
	if h.preparedRolled != 1 || len(notes) != 0 {
		t.Fatalf("prepared=%+v notes=%v", h, notes)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, q := range wireQueries {
		if strings.Contains(q, "ROLLBACK PREPARED") {
			t.Fatalf("ROLLBACK PREPARED unexpectedly routed through WireAddr: %v", wireQueries)
		}
	}
	if !strings.Contains(fr.Joined(), "-d kine -tA -v ON_ERROR_STOP=1 -f - ROLLBACK PREPARED 'gid-direct-1'") {
		t.Fatalf("ROLLBACK PREPARED did not target -d kine directly:\n%s", fr.Joined())
	}
}

// P1 #19: hygieneLargeKeys routes over direct PG (PsqlDirectQuery), never
// hitting PgBouncer WireAddr.
func TestProbeLargeKeysBypassesPgBouncerWireAddr(t *testing.T) {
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

	cfg, fr, _ := kdepstest.Config(t, hygieneRules)
	cfg.UseWire = true
	cfg.WireAddr = lis.Addr().String()
	d := kdepstest.Deps(t, cfg)
	t.Cleanup(d.Close)
	p := New(d)

	fr.On("OCTET_LENGTH(value)", "1048576|/registry/secrets/default/big\n")
	var notes []string
	var h hygieneResult
	p.hygieneLargeKeys(context.Background(), "pg", "postgres", "secret", &h, func(s string) {
		notes = append(notes, s)
	})
	if !h.largeSeen || len(h.largeKeys) != 1 || len(notes) != 0 {
		t.Fatalf("largeKeys=%+v notes=%v", h, notes)
	}
	mu.Lock()
	gotWire := wireConns
	mu.Unlock()
	if gotWire != 0 {
		t.Fatalf("hygieneLargeKeys hit PgBouncer WireAddr %d times, want 0", gotWire)
	}
}

// P1 #19: hygieneSeqScan ANALYZE runs under MaintMu + PG advisory lock
// 20260921 and skips without burning cooldown when the lock is busy.
func TestProbeSeqScanAnalyzeLockedUnderMaintMuAndAdvisoryLock(t *testing.T) {
	k, fr, dir := fixture(t, hygieneRules)
	kdeps.WriteIntFile(filepath.Join(dir, "guard", seqTupReadFile), 100000)
	fr.On("-d postgres -v ON_ERROR_STOP=1", kdeps.LockBusyMarker+"\n")

	// Hold MaintMu externally: hygieneSeqScan must block before running ANALYZE.
	k.d.MaintMu.Lock()
	done := make(chan struct{})
	var notes []string
	h := &hygieneResult{seqSeen: true, seqTupRead: 700000}
	go func() {
		defer close(done)
		k.hygieneSeqScan(context.Background(), "pg", "postgres", "secret", h, func(s string) {
			notes = append(notes, s)
		})
	}()
	time.Sleep(25 * time.Millisecond)
	if fr.Ran(`ANALYZE "kine"`) {
		k.d.MaintMu.Unlock()
		t.Fatalf("hygieneSeqScan ran ANALYZE while MaintMu was held:\n%s", fr.Joined())
	}
	k.d.MaintMu.Unlock()
	<-done

	if h.analyzeFired {
		t.Fatal("analyzeFired set when advisory lock was busy")
	}
	if !strings.Contains(fr.Joined(), "pg_try_advisory_lock(20260921)") {
		t.Fatalf("hygieneSeqScan ANALYZE missing advisory lock 20260921:\n%s", fr.Joined())
	}
	if _, err := os.Stat(filepath.Join(dir, "guard", kineAnalyzeFile)); !os.IsNotExist(err) {
		t.Fatalf("busy lock unexpectedly spent kine-analyze cooldown: err=%v", err)
	}
	if !strings.Contains(strings.Join(notes, ";"), "lock busy") {
		t.Fatalf("expected lock busy note, got %v", notes)
	}
}

// P2: idle-in-transaction census (batch + standalone fallback) includes
// 'idle in transaction (aborted)' alongside 'idle in transaction'.
func TestProbeIdleInTxCensusIncludesAborted(t *testing.T) {
	batchSQL := probeBatchSQL("kine")
	if !strings.Contains(batchSQL, "state IN ('idle in transaction', 'idle in transaction (aborted)')") {
		t.Fatalf("probeBatchSQL missing aborted idle-in-tx state:\n%s", batchSQL)
	}

	k, fr, _ := fixture(t, hygieneRules)
	var h hygieneResult
	k.hygieneScalarStats(context.Background(), "pg", "postgres", "secret", &h, func(string) {})
	if !strings.Contains(fr.Joined(), "state IN ('idle in transaction', 'idle in transaction (aborted)')") {
		t.Fatalf("hygieneScalarStats missing aborted idle-in-tx state:\n%s", fr.Joined())
	}
}

// P2: slotDropStreak access in hygieneWAL is synchronized under -race.
func TestProbeSlotDropStreakConcurrentSafe(t *testing.T) {
	k, fr, _ := fixture(t, hygieneRules)
	fr.On("pg_replication_slots", "slot-old|16106127360\n")
	fr.On("pg_drop_replication_slot", "\n")

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				var h hygieneResult
				k.hygieneWAL(context.Background(), "pg", "postgres", "secret", &h, func(string) {})
			}
		}()
	}
	wg.Wait()
}
