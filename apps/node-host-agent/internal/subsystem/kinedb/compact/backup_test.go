// backup_test.go — the backup-health physical-backup verifier tests plus
// the guard-side emit coverage of the kine-churn churn series (the
// sampler half lives in the probe suite), lifted out of the flat
// package's w13_test.go.
package compact

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

// The probe fills Deps.ChurnTop; the guard render owns the series —
// a populated snapshot must render resource-labelled samples in
// kine-compact-guard.prom.
func TestEmitGuardChurn(t *testing.T) {
	k, _, dir := fixture(t, nil)
	k.d.ChurnTop = []kdeps.ChurnEntry{
		{Resource: "pods", Revs: 120}, {Resource: "leases", Revs: 40},
	}
	k.d.ChurnKeys = []kdeps.ChurnKeyEntry{
		{Key: "apps/v1/ConfigMap/ns/cm", Revs: 140},
	}
	k.emitGuard(&Result{})
	content := kdepstest.ReadText(t, dir, "kine-compact-guard.prom")
	for _, want := range []string{
		`kine_db_top_churn_revisions_5m{resource="pods"} 120`,
		`kine_db_top_churn_revisions_5m{resource="leases"} 40`,
		`kine_db_top_hotkey_revisions_5m{key="apps/v1/ConfigMap/ns/cm"} 140`,
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("churn series missing %q:\n%s", want, content)
		}
	}
}

// --- backup-health: physical backup verifier ---

func TestBackupVerifyCreatesWhenStale(t *testing.T) {
	rules := []testutil.ExecRule{
		{Substr: "mktemp -d", Out: "/tmp/kine-backup.AbC123\n"},
		{Substr: "pg_locks", Out: "1\n"},
		{Substr: "pg_dump", Out: ""},
		{Substr: "pg_restore", Out: "; Archive created\n"},
		{Substr: "cp pg:", Out: ""},
		{Substr: "rm -rf", Out: ""},
	}
	k, fr, dir := fixture(t, rules)
	bdir := filepath.Join(dir, "backups")
	k.d.Cfg.BackupDir = bdir
	// Stub the free-space probe: the real statfs of the test fs is
	// environment-dependent (a tmpfs under memory pressure can dip
	// below the 30% gate and flake the pipeline assertions).
	k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }
	// cp publishes via <dest>.tmp -> rename; the fake exec produces
	// no bytes, so lay down the file a real cp would have written
	// (dest is kine-<TestNow>.dump — the fixture clock is fixed).
	if err := os.MkdirAll(bdir, 0o750); err != nil {
		t.Fatal(err)
	}
	tmpDump := filepath.Join(bdir, "kine-1700000000.dump.tmp")
	origRun := k.d.Cfg.Run
	k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		if strings.Contains(strings.Join(argv, " "), "cp pg:") {
			if err := os.WriteFile(tmpDump, []byte("PGDMP fake"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return origRun(ctx, env, argv, stdin)
	}
	// A stale partial from a crashed earlier run — swept before the
	// free-space gate (and pruneDumps) even though it never matches *.dump.
	staleTmp := filepath.Join(bdir, "kine-1690000000.dump.tmp")
	if err := os.WriteFile(staleTmp, []byte("PGD"), 0o600); err != nil {
		t.Fatal(err)
	}
	unrelatedTmp := filepath.Join(bdir, "other-tool.tmp")
	if err := os.WriteFile(unrelatedTmp, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := &Result{}
	var notes []string
	note := func(s string) { notes = append(notes, s) }
	k.backupVerify(context.Background(), "pg", "postgres", "secret", res, note)
	j := fr.Joined()
	if !strings.Contains(j, "pg_dump -Fc -h 127.0.0.1") ||
		!strings.Contains(j, "pg_restore -l") ||
		!strings.Contains(j, "cp pg:") {
		t.Fatalf("backup pipeline not run:\n%s", j)
	}
	if !strings.Contains(j, ".dump.tmp") {
		t.Fatalf("cp did not target the .tmp staging name:\n%s", j)
	}
	if !res.backupSeen || !res.backupValid || res.backupAge != 0 {
		t.Fatalf("res=%+v want seen/valid/age=0", res)
	}
	if _, err := os.Stat(filepath.Join(bdir, "kine-1700000000.dump")); err != nil {
		t.Fatalf("published dump missing after rename: %v", err)
	}
	if _, err := os.Stat(tmpDump); !os.IsNotExist(err) {
		t.Fatal(".tmp staging file left behind after publish")
	}
	if _, err := os.Stat(staleTmp); !os.IsNotExist(err) {
		t.Fatal("stale .tmp partial not swept by pruneDumps")
	}
	if _, err := os.Stat(unrelatedTmp); err != nil {
		t.Fatalf("unrelated .tmp removed by pruneDumps: %v", err)
	}
}

func TestBackupVerifyFreshDumpSkips(t *testing.T) {
	k, fr, dir := fixture(t, nil)
	bdir := filepath.Join(dir, "backups")
	k.d.Cfg.BackupDir = bdir
	if err := os.MkdirAll(bdir, 0o750); err != nil {
		t.Fatal(err)
	}
	dump := filepath.Join(bdir, "kine-1.dump")
	if err := os.WriteFile(dump, []byte("PGDMP fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := &Result{}
	k.backupVerify(context.Background(), "pg", "postgres", "secret", res,
		func(string) {})
	if !res.backupSeen || !res.backupValid {
		t.Fatalf("res=%+v want seen+valid for a fresh PGDMP file", res)
	}
	if fr.Joined() != "" {
		t.Fatalf("fresh dump still triggered creation:\n%s", fr.Joined())
	}
	// A non-PGDMP file → invalid.
	if err := os.WriteFile(dump, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	res2 := &Result{}
	k.backupVerify(context.Background(), "pg", "postgres", "secret", res2,
		func(string) {})
	if res2.backupValid {
		t.Fatal("non-PGDMP dump reported valid")
	}
}

// A young (inside BackupInterval) but INVALID dump must not ride its
// age to the next interval — backupVerify recreates immediately.
func TestBackupVerifyInvalidYoungDumpRecreates(t *testing.T) {
	rules := []testutil.ExecRule{
		{Substr: "mktemp -d", Out: "/tmp/kine-backup.AbC123\n"},
		{Substr: "pg_locks", Out: "1\n"},
		{Substr: "pg_dump -Fc", Out: "dumped\n"},
		{Substr: "pg_restore -l", Out: "ok\n"},
		{Substr: "cp pg:", Out: "copied\n"},
	}
	k, fr, dir := fixture(t, rules)
	bdir := filepath.Join(dir, "backups")
	k.d.Cfg.BackupDir = bdir
	k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }
	if err := os.MkdirAll(bdir, 0o750); err != nil {
		t.Fatal(err)
	}
	// Fresh (mtime=now) garbage dump — passes the age check, fails
	// the magic sniff.
	dump := filepath.Join(bdir, "kine-1700000000.dump")
	if err := os.WriteFile(dump, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The fake cp writes no bytes — stage the publish target during
	// the cp invocation so the rename lands and the dump reads back valid.
	origRun := k.d.Cfg.Run
	k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		if strings.Contains(strings.Join(argv, " "), "cp pg:") {
			if err := os.WriteFile(dump+".tmp", []byte("PGDMP fake"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return origRun(ctx, env, argv, stdin)
	}
	res := &Result{}
	var notes []string
	k.backupVerify(context.Background(), "pg", "postgres", "secret", res,
		func(s string) { notes = append(notes, s) })
	if !strings.Contains(fr.Joined(), "pg_dump -Fc") {
		t.Fatalf("invalid young dump did not trigger recreation:\n%s notes=%v",
			fr.Joined(), notes)
	}
	if !res.backupValid {
		t.Fatalf("recreated dump not valid: %+v notes=%v", res, notes)
	}
}

func TestNewestDumpAndMagic(t *testing.T) {
	dir := t.TempDir()
	if p, mt := newestDump(dir); p != "" || mt != 0 {
		t.Fatalf("empty dir → %q %d", p, mt)
	}
	old := filepath.Join(dir, "a.dump")
	newer := filepath.Join(dir, "b.dump")
	for _, f := range []string{old, newer} {
		if err := os.WriteFile(f, []byte("PGDMP"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-time.Hour)
	_ = os.Chtimes(old, past, past)
	if p, _ := newestDump(dir); p != newer {
		t.Fatalf("newestDump=%q want %q", p, newer)
	}
	if !dumpValidMagic(newer) {
		t.Fatal("PGDMP magic not recognized")
	}
	if dumpValidMagic(filepath.Join(dir, "missing")) {
		t.Fatal("missing file reported valid")
	}
}

// --- backupVerify failure paths ---

// A stale dump with no filesystem headroom (or a failed free-space
// probe) is not refreshed — a full disk must not be made worse.
func TestBackupVerifyLowFreeSkips(t *testing.T) {
	for _, free := range []float64{0.1, -1} { // -1 = statfs error
		k, fr, dir := fixture(t, []testutil.ExecRule{
			{Substr: "pg_dump", Err: errors.New("must not run")},
		})
		bdir := filepath.Join(dir, "backups")
		k.d.Cfg.BackupDir = bdir
		k.d.Cfg.StatFSFn = func(string) (float64, error) {
			if free < 0 {
				return 0, errors.New("statfs failed")
			}
			return free, nil
		}
		var notes []string
		k.backupVerify(context.Background(), "pg", "postgres", "secret",
			&Result{}, func(s string) { notes = append(notes, s) })
		if len(notes) != 1 || notes[0] != "backup-skipped-low-free" {
			t.Fatalf("free=%v notes=%v", free, notes)
		}
		if fr.Joined() != "" {
			t.Fatalf("free=%v ran the dump pipeline:\n%s", free, fr.Joined())
		}
	}
}

// A pg_dump failure inside the container notes, cleans the partial
// /tmp file, and publishes nothing.
func TestBackupVerifyDumpFails(t *testing.T) {
	k, fr, dir := fixture(t, []testutil.ExecRule{
		{Substr: "mktemp -d", Out: "/tmp/kine-backup.AbC123\n"},
		{Substr: "pg_locks", Out: "1\n"},
		{Substr: "pg_dump -Fc", Err: errors.New("out of memory")},
	})
	bdir := filepath.Join(dir, "backups")
	k.d.Cfg.BackupDir = bdir
	k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }
	var notes []string
	res := &Result{}
	k.backupVerify(context.Background(), "pg", "postgres", "secret", res,
		func(s string) { notes = append(notes, s) })
	if res.backupSeen {
		t.Fatal("failed dump must not read seen")
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "pg_dump-fail") {
		t.Fatalf("notes=%v", notes)
	}
	// The partial container-side dir is rm -rf'd, and no pg_restore
	// validation or cp followed.
	j := fr.Joined()
	if !fr.Ran("rm -rf /tmp/kine-backup.AbC123") {
		t.Fatalf("partial dump dir not cleaned:\n%s", j)
	}
	if strings.Contains(j, "pg_restore") || strings.Contains(j, "cp pg:") {
		t.Fatalf("pipeline continued past the dump failure:\n%s", j)
	}
}

// A failed pg_restore -l listing rejects the dump — no host copy.
func TestBackupVerifyValidateFails(t *testing.T) {
	k, fr, dir := fixture(t, []testutil.ExecRule{
		{Substr: "mktemp -d", Out: "/tmp/kine-backup.AbC123\n"},
		{Substr: "pg_locks", Out: "1\n"},
		{Substr: "pg_dump -Fc", Out: "dumped\n"},
		{Substr: "pg_restore -l", Err: errors.New("invalid header")},
	})
	bdir := filepath.Join(dir, "backups")
	k.d.Cfg.BackupDir = bdir
	k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }
	var notes []string
	res := &Result{}
	k.backupVerify(context.Background(), "pg", "postgres", "secret", res,
		func(s string) { notes = append(notes, s) })
	if res.backupSeen || res.backupValid {
		t.Fatalf("res=%+v must stay unseen/invalid", res)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "pg_restore-validate-fail") {
		t.Fatalf("notes=%v", notes)
	}
	if !fr.Ran("rm -rf /tmp/kine-backup.AbC123") {
		t.Fatalf("container dump dir not cleaned:\n%s", fr.Joined())
	}
	if strings.Contains(fr.Joined(), "cp pg:") {
		t.Fatal("invalid dump was copied to the host")
	}
}

// A failed host cp removes the .tmp staging file and publishes
// nothing — the next cycle re-runs the whole pipeline.
func TestBackupVerifyCpFails(t *testing.T) {
	k, _, dir := fixture(t, []testutil.ExecRule{
		{Substr: "mktemp -d", Out: "/tmp/kine-backup.AbC123\n"},
		{Substr: "pg_locks", Out: "1\n"},
		{Substr: "pg_dump -Fc", Out: "dumped\n"},
		{Substr: "pg_restore -l", Out: "ok\n"},
		{Substr: "cp pg:", Err: errors.New("disk full")},
	})
	bdir := filepath.Join(dir, "backups")
	k.d.Cfg.BackupDir = bdir
	k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }
	if err := os.MkdirAll(bdir, 0o750); err != nil {
		t.Fatal(err)
	}
	var notes []string
	res := &Result{}
	k.backupVerify(context.Background(), "pg", "postgres", "secret", res,
		func(s string) { notes = append(notes, s) })
	if res.backupSeen {
		t.Fatal("failed cp must not read seen")
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "backup-cp-fail") {
		t.Fatalf("notes=%v", notes)
	}
	ents, err := os.ReadDir(bdir)
	if err != nil || len(ents) != 0 {
		t.Fatalf("backup dir not clean after cp failure: %v %v", ents, err)
	}
}

// pruneDumps keeps the newest backupKeepDumps *.dump files (mtime
// order), sweeps *.tmp partials, and leaves a small dir untouched.
func TestPruneDumpsRetention(t *testing.T) {
	dir := t.TempDir()
	// Six dumps, oldest first — the two oldest must go.
	names := []string{"kine-1.dump", "kine-2.dump", "kine-3.dump",
		"kine-4.dump", "kine-5.dump", "kine-6.dump"}
	base := time.Now()
	for i, n := range names {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte("PGDMP"), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := base.Add(time.Duration(i) * time.Hour)
		_ = os.Chtimes(p, mt, mt)
	}
	tmp := filepath.Join(dir, "kine-9.dump.tmp")
	if err := os.WriteFile(tmp, []byte("PGD"), 0o600); err != nil {
		t.Fatal(err)
	}
	pruneDumps(dir)
	for _, n := range []string{"kine-1.dump", "kine-2.dump", tmp} {
		if _, err := os.Stat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Fatalf("%s survived the prune", n)
		}
	}
	for _, n := range []string{"kine-3.dump", "kine-4.dump", "kine-5.dump", "kine-6.dump"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Fatalf("newest dump %s pruned: %v", n, err)
		}
	}

	// A dir at the retention bound is left alone.
	small := t.TempDir()
	for _, n := range names[:backupKeepDumps] {
		if err := os.WriteFile(filepath.Join(small, n), []byte("PGDMP"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pruneDumps(small)
	ents, _ := os.ReadDir(small)
	if len(ents) != backupKeepDumps {
		t.Fatalf("prune touched the retention bound: %d entries", len(ents))
	}
}

// A dump entry that vanished between the glob and the stat (a
// dangling symlink) drops out of the aged list — if that leaves the
// retention bound unmet, nothing is pruned.
func TestPruneDumpsSkipsUnstattable(t *testing.T) {
	dir := t.TempDir()
	base := time.Now()
	for i, n := range []string{"a.dump", "b.dump", "c.dump", "d.dump"} {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte("PGDMP"), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := base.Add(time.Duration(i) * time.Hour)
		_ = os.Chtimes(p, mt, mt)
	}
	// Two dangling *.dump symlinks inflate the glob past the bound
	// but stat-fail out of the aged list.
	for _, n := range []string{"ghost1.dump", "ghost2.dump"} {
		if err := os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, n)); err != nil {
			t.Fatal(err)
		}
	}
	pruneDumps(dir)
	for _, n := range []string{"a.dump", "b.dump", "c.dump", "d.dump"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Fatalf("kept dump %s pruned: %v", n, err)
		}
	}
}

// A truncated dump (< the 5-byte magic) fails the header sniff.
func TestDumpValidMagicShortFile(t *testing.T) {
	dir := t.TempDir()
	short := filepath.Join(dir, "short.dump")
	if err := os.WriteFile(short, []byte("PG"), 0o600); err != nil {
		t.Fatal(err)
	}
	if dumpValidMagic(short) {
		t.Fatal("two-byte file reported valid")
	}
}

func TestBackupVerifyPassesPGAppNameAndReleasesLock(t *testing.T) {
	k, fr, dir := fixture(t, nil)
	bdir := filepath.Join(dir, "backups")
	k.d.Cfg.BackupDir = bdir
	k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }

	var dumpMuLocked, restoreMuUnlocked, termBeforeRestore bool
	var termDone bool
	var dumpArgs string
	var dumpEnv []string
	k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		joined := strings.Join(argv, " ")
		switch {
		case strings.Contains(joined, "mktemp -d"):
			return "/tmp/kine-backup.AbC123\n", nil
		case strings.Contains(stdin, "pg_try_advisory_lock"):
			<-ctx.Done()
			return "", ctx.Err()
		case strings.Contains(stdin, "pg_locks"):
			return "1\n", nil
		case strings.Contains(stdin, "pg_terminate_backend"):
			termDone = true
			return "t\n", nil
		case strings.Contains(joined, "pg_dump"):
			dumpArgs = joined
			dumpEnv = append([]string(nil), env...)
			// MaintMu must be held during pg_dump.
			if k.d.MaintMu.TryLock() {
				k.d.MaintMu.Unlock()
			} else {
				dumpMuLocked = true
			}
			return "", nil
		case strings.Contains(joined, "pg_restore"):
			termBeforeRestore = termDone
			if k.d.MaintMu.TryLock() {
				restoreMuUnlocked = true
				k.d.MaintMu.Unlock()
			}
			return "; Archive created\n", nil
		case strings.Contains(joined, "cp pg:"):
			_ = os.WriteFile(filepath.Join(bdir, "kine-1700000000.dump.tmp"), []byte("PGDMP fake"), 0o600)
			return "", nil
		default:
			return "", nil
		}
	}

	res := &Result{}
	k.backupVerify(context.Background(), "pg", "postgres", "secret", res, func(string) {})
	if !res.backupValid {
		t.Fatalf("expected valid backup, got %+v", res)
	}
	if !strings.Contains(dumpArgs, "-e PGPASSWORD -e PGAPPNAME") {
		t.Fatalf("pg_dump missing -e PGAPPNAME: %q", dumpArgs)
	}
	hasApp := false
	for _, kv := range dumpEnv {
		if kv == "PGAPPNAME="+kdeps.AppNameCompact {
			hasApp = true
		}
	}
	if !hasApp {
		t.Fatalf("pg_dump env missing PGAPPNAME=%s: %v", kdeps.AppNameCompact, dumpEnv)
	}
	if !dumpMuLocked {
		t.Fatal("MaintMu was not held during pg_dump")
	}
	if !restoreMuUnlocked || !termBeforeRestore {
		t.Fatalf("lock not released before pg_restore: muUnlocked=%v termBeforeRestore=%v\n%s",
			restoreMuUnlocked, termBeforeRestore, fr.Joined())
	}
}

func TestBackupVerifySkipsWhenLockBusy(t *testing.T) {
	k, fr, dir := fixture(t, []testutil.ExecRule{
		{Substr: "pg_locks", Out: "0\n"},
		{Substr: "pg_try_advisory_lock", Out: "advisory-lock-busy\n"},
		{Substr: "pg_dump", Err: errors.New("must not run")},
	})
	k.d.Cfg.BackupDir = filepath.Join(dir, "backups")
	k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }

	var notes []string
	k.backupVerify(context.Background(), "pg", "postgres", "secret", &Result{}, func(s string) {
		notes = append(notes, s)
	})
	if strings.Contains(fr.Joined(), "pg_dump") {
		t.Fatalf("pg_dump ran while advisory lock busy:\n%s", fr.Joined())
	}
	if len(notes) != 1 || notes[0] != "backup skipped: advisory lock busy" {
		t.Fatalf("notes=%v", notes)
	}
	// MaintMu must be unlocked after skip.
	if !k.d.MaintMu.TryLock() {
		t.Fatal("MaintMu left locked on advisory-lock-busy skip")
	}
	k.d.MaintMu.Unlock()
}

func TestBackupVerifyReleasesLockAndReapsOrphanOnDumpTimeout(t *testing.T) {
	now := time.Unix(1700000000, 0)
	k, _, dir := fixture(t, nil)
	k.d.Cfg.BackupDir = filepath.Join(dir, "backups")
	k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }
	k.d.Cfg.LongCmdTimeout = 10 * time.Second
	k.d.Cfg.Clock.Set(func() time.Time { return now })

	var termSawApp, reapSawPgDump, reapInsideLock bool
	k.d.Cfg.Run = func(ctx context.Context, _ []string, argv []string, stdin string) (string, error) {
		joined := strings.Join(argv, " ")
		switch {
		case strings.Contains(joined, "mktemp -d"):
			return "/tmp/kine-backup.AbC123\n", nil
		case strings.Contains(stdin, "pg_try_advisory_lock"):
			<-ctx.Done()
			return "", ctx.Err()
		case strings.Contains(stdin, "pg_locks"):
			return "1\n", nil
		case strings.Contains(stdin, "pg_terminate_backend") && strings.Contains(stdin, "-hold-"):
			termSawApp = true
			return "t\n", nil
		case strings.Contains(stdin, "pg_terminate_backend") && strings.Contains(stdin, "'pg_dump'"):
			reapSawPgDump = true
			// M-26: orphan reap must run BEFORE releasing MaintMu + advisory lock.
			if !termSawApp {
				if k.d.MaintMu.TryLock() {
					k.d.MaintMu.Unlock()
				} else {
					reapInsideLock = true
				}
			}
			return "t\n", nil
		case strings.Contains(joined, "pg_dump -Fc"):
			now = now.Add(11 * time.Second) // trigger LongBudgetExceeded
			return "", context.DeadlineExceeded
		default:
			return "", nil
		}
	}

	var notes []string
	k.backupVerify(context.Background(), "pg", "postgres", "secret", &Result{}, func(s string) {
		notes = append(notes, s)
	})
	if !termSawApp {
		t.Fatal("advisory hold backend not terminated on pg_dump failure")
	}
	if !reapSawPgDump {
		t.Fatal("orphaned pg_dump not reaped after LongBudgetExceeded")
	}
	if !reapInsideLock {
		t.Fatal("M-26: ReapOrphanedMaintSessions ran outside WithAdvisoryLock")
	}
	if !k.d.MaintMu.TryLock() {
		t.Fatal("MaintMu left locked after pg_dump failure")
	}
	k.d.MaintMu.Unlock()
}

func TestBackupVerifyFutureMtimeSelfHeals(t *testing.T) {
	now := time.Unix(1700000000, 0)
	k, fr, dir := fixture(t, []testutil.ExecRule{
		{Substr: "mktemp -d", Out: "/tmp/kine-backup.AbC123\n"},
		{Substr: "pg_locks", Out: "1\n"},
		{Substr: "pg_dump", Out: ""},
		{Substr: "pg_restore", Out: "; Archive created\n"},
		{Substr: "cp pg:", Out: ""},
	})
	k.d.Cfg.Clock.Set(func() time.Time { return now })
	bdir := filepath.Join(dir, "backups")
	k.d.Cfg.BackupDir = bdir
	k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		t.Fatal(err)
	}
	dump := filepath.Join(bdir, "kine-1.dump")
	if err := os.WriteFile(dump, []byte("PGDMP fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := now.Add(2 * time.Hour)
	if err := os.Chtimes(dump, future, future); err != nil {
		t.Fatal(err)
	}

	// Cycle 1: clamps negative age to 0, heals file mtime to now, skips recreation.
	res := &Result{}
	k.backupVerify(context.Background(), "pg", "postgres", "secret", res, func(string) {})
	if !res.backupSeen || !res.backupValid || res.backupAge != 0 {
		t.Fatalf("res=%+v want seen=true valid=true age=0", res)
	}
	if fr.Ran("pg_dump") {
		t.Fatalf("cycle 1 unexpectedly ran pg_dump:\n%s", fr.Joined())
	}
	fi, err := os.Stat(dump)
	if err != nil {
		t.Fatal(err)
	}
	if fi.ModTime().Unix() != now.Unix() {
		t.Fatalf("future mtime not healed: got %d want %d", fi.ModTime().Unix(), now.Unix())
	}

	// Advance past BackupInterval + 1s (still before original +2h? No, BackupInterval=6h,
	// test with BackupInterval=30m so 31m < 2h proves healing bounded the skip).
	k.d.Cfg.BackupInterval = 30 * time.Minute
	now = now.Add(31 * time.Minute)
	origRun := k.d.Cfg.Run
	k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		if strings.Contains(strings.Join(argv, " "), "cp pg:") {
			if err := os.WriteFile(filepath.Join(bdir, "kine-"+fmt.Sprintf("%d", now.Unix())+".dump.tmp"), []byte("PGDMP new"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return origRun(ctx, env, argv, stdin)
	}
	res2 := &Result{}
	k.backupVerify(context.Background(), "pg", "postgres", "secret", res2, func(string) {})
	if !fr.Ran("pg_dump") {
		t.Fatal("healed dump stayed fresh instead of expiring after BackupInterval")
	}
}

func TestBackupVerifyLockHoldFail(t *testing.T) {
	k, fr, dir := fixture(t, []testutil.ExecRule{
		{Substr: "pg_locks", Out: "0\n"},
		{Substr: "pg_dump", Err: errors.New("must not run")},
	})
	next := k.d.Cfg.Run
	k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		if strings.Contains(stdin, "pg_sleep(86400)") {
			return "", errors.New("hold session failed")
		}
		return next(ctx, env, argv, stdin)
	}
	k.d.Cfg.BackupDir = filepath.Join(dir, "backups")
	k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }

	var notes []string
	k.backupVerify(context.Background(), "pg", "postgres", "secret", &Result{}, func(s string) {
		notes = append(notes, s)
	})
	if strings.Contains(fr.Joined(), "pg_dump") {
		t.Fatalf("pg_dump ran on lock hold failure:\n%s", fr.Joined())
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "backup-lock-hold-fail") {
		t.Fatalf("notes=%v want backup-lock-hold-fail", notes)
	}
	if !k.d.MaintMu.TryLock() {
		t.Fatal("MaintMu left locked on backup-lock-hold-fail")
	}
	k.d.MaintMu.Unlock()
}

func TestBackupVerifyRejectsInvalidMktempAndUsesUmaskAndWithoutCancelCleanup(t *testing.T) {
	t.Run("invalid_mktemp_output_rejected", func(t *testing.T) {
		for _, bad := range []string{"", "/etc", "/tmp/kine-backup.ab", "/tmp/kine-backup.123456;rm -rf /", "/tmp/other.123456"} {
			k, fr, dir := fixture(t, []testutil.ExecRule{
				{Substr: "pg_locks", Out: "1\n"},
				{Substr: "mktemp -d", Out: bad + "\n"},
				{Substr: "pg_dump", Err: errors.New("must not run")},
			})
			k.d.Cfg.BackupDir = filepath.Join(dir, "backups")
			k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }

			var notes []string
			k.backupVerify(context.Background(), "pg", "postgres", "secret", &Result{}, func(s string) {
				notes = append(notes, s)
			})
			if len(notes) != 1 || !strings.Contains(notes[0], "backup-mktemp-invalid") {
				t.Fatalf("bad=%q notes=%v", bad, notes)
			}
			if strings.Contains(fr.Joined(), "pg_dump") || strings.Contains(fr.Joined(), "rm -rf") {
				t.Fatalf("bad=%q unexpectedly ran pg_dump/rm:\n%s", bad, fr.Joined())
			}
		}
	})

	t.Run("umask077_positional_args_and_without_cancel_cleanup", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		k, _, dir := fixture(t, nil)
		k.d.Cfg.BackupDir = filepath.Join(dir, "backups")
		k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }

		var dumpArgv []string
		var rmRan, rmCtxAlive bool
		var rmTarget string
		k.d.Cfg.Run = func(cctx context.Context, _ []string, argv []string, stdin string) (string, error) {
			joined := strings.Join(argv, " ")
			switch {
			case strings.Contains(joined, "mktemp -d"):
				return "/tmp/kine-backup.XyZ789\n", nil
			case strings.Contains(stdin, "pg_try_advisory_lock"):
				<-cctx.Done()
				return "", cctx.Err()
			case strings.Contains(stdin, "pg_locks"):
				return "1\n", nil
			case strings.Contains(joined, "sh -c") && strings.Contains(joined, "pg_dump -Fc"):
				dumpArgv = append([]string(nil), argv...)
				// Cancel caller ctx right during pg_dump failure so defer cleanup
				// must use context.WithoutCancel.
				cancel()
				return "", context.Canceled
			case strings.Contains(joined, "rm -rf"):
				rmRan = true
				rmCtxAlive = cctx.Err() == nil
				_, hasDL := cctx.Deadline()
				if !hasDL {
					t.Error("rm -rf cleanup ctx missing timeout")
				}
				rmTarget = argv[len(argv)-1]
				return "", nil
			default:
				return "", nil
			}
		}

		k.backupVerify(ctx, "pg", "user$1", "secret", &Result{}, func(string) {})

		if len(dumpArgv) == 0 {
			t.Fatal("pg_dump command did not run")
		}
		joined := strings.Join(dumpArgv, " ")
		if !strings.Contains(joined, "umask 077 && exec pg_dump -Fc") {
			t.Fatalf("pg_dump missing umask 077 positional invocation: %v", dumpArgv)
		}
		if dumpArgv[len(dumpArgv)-2] != "user$1" || dumpArgv[len(dumpArgv)-1] != "/tmp/kine-backup.XyZ789/kine.dump" {
			t.Fatalf("pg_dump positional args = %v", dumpArgv)
		}
		if !rmRan || !rmCtxAlive || rmTarget != "/tmp/kine-backup.XyZ789" {
			t.Fatalf("cleanup rmRan=%v rmCtxAlive=%v rmTarget=%q", rmRan, rmCtxAlive, rmTarget)
		}
	})

	t.Run("pg_dump_propagates_PGSSLMODE", func(t *testing.T) {
		k, fr, dir := fixture(t, []testutil.ExecRule{
			{Substr: "mktemp -d", Out: "/tmp/kine-backup.AbC123\n"},
			{Substr: "pg_locks", Out: "1\n"},
			{Substr: "pg_dump", Out: ""},
			{Substr: "pg_restore", Out: "; Archive created\n"},
			{Substr: "cp pg:", Out: ""},
			{Substr: "rm -rf", Out: ""},
		})
		bdir := filepath.Join(dir, "backups-ssl")
		k.d.Cfg.BackupDir = bdir
		k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }
		k.backupVerify(context.Background(), "pg", "postgres", "secret", &Result{}, func(string) {})

		var sawArg, sawPrefer bool
		for i, argv := range fr.Cmds() {
			if strings.Contains(strings.Join(argv, " "), "pg_dump -Fc") {
				sawArg = strings.Contains(strings.Join(argv, " "), "-e PGSSLMODE -e PGPASSWORD -e PGAPPNAME")
				for _, kv := range fr.Envs()[i] {
					if kv == "PGSSLMODE=prefer" {
						sawPrefer = true
					}
				}
			}
		}
		if !sawArg || !sawPrefer {
			t.Fatalf("pg_dump missing PGSSLMODE=prefer propagation: sawArg=%v sawPrefer=%v", sawArg, sawPrefer)
		}
	})

	t.Run("container_tmp_low_free_skips_dump", func(t *testing.T) {
		k, fr, dir := fixture(t, []testutil.ExecRule{
			{Substr: "df -P /tmp", Out: "Filesystem 1024-blocks Used Available Capacity Mounted on\ntmpfs 1000 850 150 85% /tmp\n"},
			{Substr: "pg_dump", Err: errors.New("must not run on low container /tmp")},
		})
		bdir := filepath.Join(dir, "backups-tmp")
		k.d.Cfg.BackupDir = bdir
		k.d.Cfg.StatFSFn = func(string) (float64, error) { return 0.9, nil }
		var notes []string
		k.backupVerify(context.Background(), "pg", "postgres", "secret", &Result{}, func(s string) {
			notes = append(notes, s)
		})
		if len(notes) != 1 || !strings.HasPrefix(notes[0], "backup-skipped-container-tmp-low-free") {
			t.Fatalf("notes=%v want backup-skipped-container-tmp-low-free", notes)
		}
		if strings.Contains(fr.Joined(), "pg_dump") {
			t.Fatalf("pg_dump ran despite container /tmp <30%% free:\n%s", fr.Joined())
		}
	})

	t.Run("sweeps_crashed_dump_tmp_before_free_space_gate", func(t *testing.T) {
		rules := []testutil.ExecRule{
			{Substr: "mktemp -d", Out: "/tmp/kine-backup.AbC123\n"},
			{Substr: "pg_locks", Out: "1\n"},
			{Substr: "pg_dump", Out: ""},
			{Substr: "pg_restore", Out: "; Archive created\n"},
			{Substr: "cp pg:", Out: ""},
			{Substr: "rm -rf", Out: ""},
		}
		k, fr, dir := fixture(t, rules)
		bdir := filepath.Join(dir, "backups-sweep-pregate")
		k.d.Cfg.BackupDir = bdir
		if err := os.MkdirAll(bdir, 0o700); err != nil {
			t.Fatal(err)
		}
		orphan := filepath.Join(bdir, "kine-1690000000.dump.tmp")
		if err := os.WriteFile(orphan, []byte("partial-crashed-dump"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Simulate the orphan holding the filesystem below the 30% gate:
		// StatFSFn reports 0.15 if orphan still exists, 0.90 once swept.
		k.d.Cfg.StatFSFn = func(p string) (float64, error) {
			if _, err := os.Stat(orphan); err == nil {
				return 0.15, nil
			}
			return 0.90, nil
		}
		origRun := k.d.Cfg.Run
		k.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
			if strings.Contains(strings.Join(argv, " "), "cp pg:") {
				_ = os.WriteFile(filepath.Join(bdir, "kine-1700000000.dump.tmp"), []byte("PGDMP fresh"), 0o600)
			}
			return origRun(ctx, env, argv, stdin)
		}
		res := &Result{}
		var notes []string
		k.backupVerify(context.Background(), "pg", "postgres", "secret", res, func(s string) {
			notes = append(notes, s)
		})
		if _, err := os.Stat(orphan); !os.IsNotExist(err) {
			t.Fatalf("orphan .dump.tmp not swept before StatFSFn: err=%v", err)
		}
		if !res.backupValid || !strings.Contains(fr.Joined(), "pg_dump -Fc") {
			t.Fatalf("backup did not proceed after sweeping orphan tmp: res=%+v notes=%v", res, notes)
		}
	})
}
