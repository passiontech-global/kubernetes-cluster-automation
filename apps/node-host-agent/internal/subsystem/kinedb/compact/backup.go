// backup.go — the backup-health physical-backup verifier, riding
// the guard cycle (it writes the guard's Result and its series land
// in kine-compact-guard.prom). Was the backupVerify block that sat
// at the tail of the flat package's maint.go.
package compact

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdeps"
)

var backupTmpDirRe = regexp.MustCompile(`^/tmp/kine-backup\.[A-Za-z0-9]{6,}$`)

const (
	// backupMinFreeRatio — creation requires this much free space
	// on the backup filesystem (a full disk must not make it worse).
	backupMinFreeRatio = 0.30
	// backupKeepDumps is the *.dump retention bound under BackupDir —
	// at the default 6h cadence four dumps cover the last 24h.
	backupKeepDumps = 4
	// backupFutureSkewSec tolerates minor clock jitter before
	// healing a future-mtime dump back to now.
	backupFutureSkewSec = 60
)

// backupVerify is the backup-health physical-backup verifier: the
// newest *.dump in BackupDir must be younger than BackupInterval
// AND header-valid. A stale (or absent) dump is refreshed with
// `pg_dump -Fc` inside the postgres container + `pg_restore -l`
// validation, then `podman|docker cp`'d to the host dir — but only
// while the backup filesystem keeps >30% free (a full disk must
// not make it worse). Pre-existing dumps get the cheap PGDMP
// magic sniff; agent-created dumps are verified with a full
// pg_restore -l listing at creation time.
func (g *Guard) backupVerify(ctx context.Context, pg, user, pass string,
	res *Result, note func(string)) {

	now := g.d.Cfg.Clock.Now()
	newest, mtime := newestDump(g.d.Cfg.BackupDir)
	if mtime > 0 {
		res.backupSeen = true
		age := now.Unix() - mtime
		if age < -backupFutureSkewSec {
			if os.Chtimes(newest, now, now) == nil {
				age = 0
			} else {
				age = int64(g.d.Cfg.BackupInterval.Seconds())
			}
		} else if age < 0 {
			age = 0
		}
		res.backupAge = age
		res.backupValid = dumpValidMagic(newest)
	}
	// A fresh-but-invalid dump (failed magic sniff) must not ride its
	// age to the next interval — recreate now.
	if res.backupSeen && res.backupAge < int64(g.d.Cfg.BackupInterval.Seconds()) &&
		res.backupValid {
		return // fresh and valid — nothing to create
	}
	// 0700, not the historical 0750-group view: every dump contains
	// the full postgres cluster (pg_dumpall-equivalent secrets —
	// roles, passwords hashes) and must be root/postgres-only.
	if err := os.MkdirAll(g.d.Cfg.BackupDir, 0o700); err != nil {
		note(fmt.Sprintf("backup-mkdir-fail: %v", err))
		return
	}
	// mode only applies on create — force an inherited 0750 dir to
	// 0700 before anything lands in it.
	if err := os.Chmod(g.d.Cfg.BackupDir, 0o700); err != nil {
		note(fmt.Sprintf("backup-dir-chmod-fail: %v", err))
	}
	// Sweep orphaned *.dump.tmp partials from a previously crashed cp
	// BEFORE the 30% free-space gate so a multi-GB leftover partial
	// cannot deadlock future backups below the headroom threshold.
	sweepDumpTmps(g.d.Cfg.BackupDir)
	// Stale/absent: only create when the host backup fs AND container /tmp
	// have headroom (pg_dump -Fc stages inside container /tmp before cp).
	if st, err := g.d.Cfg.StatFSFn(g.d.Cfg.BackupDir); err != nil ||
		st <= backupMinFreeRatio {
		note("backup-skipped-low-free")
		return
	}
	if low, ratio, ok := g.containerTmpLowFree(ctx, pg); ok && low {
		note(fmt.Sprintf("backup-skipped-container-tmp-low-free (free=%.1f%%)", ratio*100))
		return
	}
	// Dump inside a private 0700 temp dir inside the container with
	// umask 077, verify with pg_restore -l, then cp to the host dir —
	// streaming the dump through stdout would hit the runner capture cap.
	// pg_dump runs under the LONG budget: a bloated kine table
	// outlasts the 2-minute ExecEnv cap (same class of work as
	// VACUUM/REINDEX). Cleanup runs under WithoutCancel so a cancelled
	// caller ctx never leaks the container dump.
	var (
		tmpDir  string
		tmp     string
		t0      time.Time
		dumpErr error
	)
	held, lockErr, fnErr := g.d.WithAdvisoryLock(ctx, pg, user, pass,
		kdeps.AppNameCompact, 30*time.Second, func() error {
			tmpDirOut, mkErr := g.d.Exec(ctx, []string{g.d.Cfg.Runtime, "exec", pg,
				"mktemp", "-d", "/tmp/kine-backup.XXXXXX"}, "")
			if mkErr != nil {
				note(fmt.Sprintf("backup-mktemp-fail: %v", mkErr))
				return mkErr
			}
			tmpDir = strings.TrimSpace(tmpDirOut)
			if !backupTmpDirRe.MatchString(tmpDir) {
				note(fmt.Sprintf("backup-mktemp-invalid: %q", tmpDir))
				return fmt.Errorf("invalid mktemp output: %q", tmpDir)
			}
			tmp = tmpDir + "/kine.dump"
			t0 = g.d.Cfg.Clock.Now()
			dumpEnv := kdeps.WithPGSSLMode(kdeps.PsqlPassEnv(pass, kdeps.AppNameCompact), g.d.DirectSSLMode())
			dumpFwd := []string{"PGSSLMODE", "PGPASSWORD", "PGAPPNAME"}
			if rc := g.d.ExplicitPGSSLRootCert(); rc != "" {
				dumpEnv = kdeps.WithPGSSLRootCert(dumpEnv, rc)
				dumpFwd = append(dumpFwd, "PGSSLROOTCERT")
			}
			_, dumpErr = g.d.ExecLongEnv(ctx, dumpEnv, g.d.ExecEnvArgs(pg, false,
				dumpFwd,
				"sh", "-c", `umask 077 && exec pg_dump -Fc -h 127.0.0.1 -U "$1" -d postgres -f "$2"`,
				"pg_dump", user, tmp), "")
			if dumpErr != nil && g.d.LongBudgetExceeded(t0, dumpErr) {
				rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), g.d.Cfg.CmdTimeout)
				_, _ = g.d.ReapOrphanedMaintSessions(rctx, pg, user, pass, kdeps.AppNameCompact, "pg_dump")
				rcancel()
			}
			return nil
		})
	if lockErr != nil {
		note(fmt.Sprintf("backup-lock-hold-fail: %v", lockErr))
		return
	}
	if !held {
		note("backup skipped: advisory lock busy")
		return
	}
	if fnErr != nil {
		return
	}
	defer func() {
		rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer rcancel()
		_, _ = g.d.Exec(rctx, []string{g.d.Cfg.Runtime, "exec", pg, "rm", "-rf", tmpDir}, "")
	}()
	if dumpErr != nil {
		note(fmt.Sprintf("pg_dump-fail: %v", dumpErr))
		return
	}
	if _, err := g.d.Exec(ctx, []string{g.d.Cfg.Runtime, "exec", pg,
		"pg_restore", "-l", tmp}, ""); err != nil {
		note(fmt.Sprintf("pg_restore-validate-fail: %v", err))
		return
	}
	dest := filepath.Join(g.d.Cfg.BackupDir,
		fmt.Sprintf("kine-%d.dump", g.d.Cfg.Clock.Now().Unix()))
	// cp lands on a .tmp sibling first, then os.Rename publishes —
	// an interrupted cp would leave a truncated file that still
	// passes the 5-byte PGDMP sniff, and newestDump would call it
	// fresh (kine_db_backup_valid=1) for a whole BackupInterval.
	// The .tmp suffix keeps partials invisible to the *.dump glob.
	// Long budget: a multi-GB dump copy outlasts the 2-minute cap
	// exactly like the pg_dump that produced it.
	destTmp := dest + ".tmp"
	if _, err := g.d.ExecLong(ctx, []string{g.d.Cfg.Runtime, "cp",
		pg + ":" + tmp, destTmp}, ""); err != nil {
		note(fmt.Sprintf("backup-cp-fail: %v", err))
		_ = os.Remove(destTmp)
	} else if err := os.Chmod(destTmp, 0o600); err != nil {
		// chmod BEFORE the rename publishes: the cp inherits the
		// container-root umask (often 0644) and a world-readable
		// kine dump leaks the cluster's secret material for a whole
		// retention window.
		note(fmt.Sprintf("backup-chmod-fail: %v", err))
		_ = os.Remove(destTmp)
	} else if err := os.Rename(destTmp, dest); err != nil {
		note(fmt.Sprintf("backup-rename-fail: %v", err))
		_ = os.Remove(destTmp)
	} else {
		res.backupSeen = true
		res.backupAge = 0
		res.backupValid = true
		note("backup-created " + filepath.Base(dest))
		// One fresh dump every BackupInterval with no expiry
		// would fill the backup fs — keep only the newest few.
		pruneDumps(g.d.Cfg.BackupDir)
	}
}

// containerTmpLowFree checks container /tmp free ratio via POSIX `df -P /tmp`.
// Returns (low, freeRatio, parsedOK); if df is unavailable or unparseable,
// parsedOK=false so callers do not fail closed on non-standard containers/mocks.
func (g *Guard) containerTmpLowFree(ctx context.Context, pg string) (low bool, ratio float64, ok bool) {
	out, err := g.d.Exec(ctx, []string{g.d.Cfg.Runtime, "exec", pg, "df", "-P", "/tmp"}, "")
	if err != nil {
		return false, 0, false
	}
	for ln := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(ln)
		if len(f) < 6 || f[1] == "1024-blocks" {
			continue
		}
		used, uerr := strconv.ParseInt(f[2], 10, 64)
		avail, aerr := strconv.ParseInt(f[3], 10, 64)
		if uerr != nil || aerr != nil || used < 0 || avail < 0 || used+avail <= 0 {
			continue
		}
		ratio = float64(avail) / float64(used+avail)
		return ratio <= backupMinFreeRatio, ratio, true
	}
	return false, 0, false
}

// sweepDumpTmps removes orphaned *.dump.tmp partials left behind by
// a crashed cp. Best-effort: unremovable files are skipped.
func sweepDumpTmps(dir string) {
	if tmps, err := filepath.Glob(filepath.Join(dir, "*.dump.tmp")); err == nil {
		for _, f := range tmps {
			_ = os.Remove(f)
		}
	}
}

// pruneDumps deletes all but the newest backupKeepDumps *.dump
// files under dir — oldest first by mtime — plus any *.tmp
// partial a crashed cp never published. Best-effort: an
// unremovable file is skipped, never fatal to the verify.
func pruneDumps(dir string) {
	// *.dump.tmp partials are never valid dumps — always sweep.
	sweepDumpTmps(dir)
	m, err := filepath.Glob(filepath.Join(dir, "*.dump"))
	if err != nil || len(m) <= backupKeepDumps {
		return
	}
	type aged struct {
		path string
		mt   int64
	}
	dumps := make([]aged, 0, len(m))
	for _, f := range m {
		if fi, err := os.Stat(f); err == nil {
			dumps = append(dumps, aged{f, fi.ModTime().Unix()})
		}
	}
	if len(dumps) <= backupKeepDumps {
		return
	}
	slices.SortFunc(dumps, func(a, b aged) int {
		return cmp.Compare(b.mt, a.mt) // newest first
	})
	for _, d := range dumps[backupKeepDumps:] {
		_ = os.Remove(d.path)
	}
}

// newestDump returns the newest *.dump file under dir.
func newestDump(dir string) (string, int64) {
	m, err := filepath.Glob(filepath.Join(dir, "*.dump"))
	if err != nil || len(m) == 0 {
		return "", 0
	}
	var best string
	var mt int64
	for _, f := range m {
		if fi, err := os.Stat(f); err == nil && fi.ModTime().Unix() > mt {
			best, mt = f, fi.ModTime().Unix()
		}
	}
	return best, mt
}

// dumpValidMagic reports whether the file starts with the pg_dump
// custom-format magic ("PGDMP").
func dumpValidMagic(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	var hdr [5]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	return string(hdr[:]) == "PGDMP"
}
