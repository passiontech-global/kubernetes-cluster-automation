// etcdguard_snap.go — the pre-maintenance snapshot half of the
// embedded-etcd quota guard: before the online compact+defrag
// rewrites the backend db, a verified etcdctl snapshot must exist
// under EtcdBackupDir (a defrag fault on a single-member etcd is
// otherwise unrecoverable). Split out of etcdguard.go so the check
// cycle stays under the ~500-LOC bar.
package etcd

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

// etcdPreMaintSnapInterval caps the pre-maintenance snapshot cadence
// — one `etcdctl snapshot save` per hour (the guard itself is
// hourly, so this usually bounds one save per remediation window).
const etcdPreMaintSnapInterval = time.Hour

// etcdPreMaintSnapFailBackoff caps retries after a failed snapshot save
// without consuming the full 1h success budget (and without falling into
// the "reuse previous snapshot" branch).
const etcdPreMaintSnapFailBackoff = 5 * time.Minute

// etcdPreMaintSnapFutureSkew allows minor filesystem timestamp / NTP slew
// jitter when validating premaint snapshot freshness while rejecting
// RTC-skewed future mtimes.
const etcdPreMaintSnapFutureSkew = time.Minute

const fileRateEtcdPreMaintSnapFail = "last-etcd-premaint-snap-fail"

// etcdPremaintMinFreeRatio — snapshot creation requires this much
// free on the backup filesystem when both st.dbSize <= 0 and no previous
// premaint snapshot pins a byte estimate (parity with the kine backup
// verifier's >30%-free gate: a full disk must not make it worse).
const etcdPremaintMinFreeRatio = 0.30

// etcdPremaintMinFreeBytes floors the headroom requirement when dbSize > 0
// so small test/fresh DBs still keep reasonable slack on the backup fs.
const etcdPremaintMinFreeBytes = int64(64 << 20)

// etcdPremaintKeep is the premaint-*.db retention bound under
// EtcdBackupDir — the newest two cover the last two remediation
// windows.
const etcdPremaintKeep = 2

// premaintSnapshots returns the premaint-*.db snapshots under dir,
// newest first by the name's unix timestamp (files without a
// parsable stamp sort last).
func premaintSnapshots(dir string) []string {
	m, err := filepath.Glob(filepath.Join(dir, "premaint-*.db"))
	if err != nil {
		return nil
	}
	ts := func(p string) int64 {
		base := filepath.Base(p)
		n, err := strconv.ParseInt(
			strings.TrimSuffix(strings.TrimPrefix(base, "premaint-"), ".db"), 10, 64)
		if err != nil {
			return -1
		}
		return n
	}
	slices.SortFunc(m, func(a, b string) int { return cmp.Compare(ts(b), ts(a)) })
	return m
}

// savePreMaintSnapshot captures a verified etcd snapshot into
// EtcdBackupDir BEFORE the guard's online compact+defrag: the defrag
// rewrites the backend db, so a failed/empty snapshot means no
// rollback point on a single-member etcd and the remediation must
// NOT proceed. true when a fresh valid snapshot exists (either just
// saved this window or a previous premaint snapshot that still
// passes `snapshot status`). The budget spends on the ATTEMPT — a
// failing save retries no more than once per window. A statfs
// headroom gate refuses to write onto a nearly full backup fs: when
// dbSize > 0, free >= max(dbSize*2, etcdPremaintMinFreeBytes); when
// dbSize <= 0, falls back to 1.1x newest existing snapshot's size or
// the 30%-free ratio. After a successful save all but the newest
// etcdPremaintKeep premaint snapshots are pruned.
// checkPreMaintSnapshotHeadroom ensures EtcdBackupDir exists (0700) and has
// enough free space to write a pre-maintenance snapshot. Called BEFORE
// acquiring the cluster-wide HA defrag Lease so a controller with a full
// backup filesystem never holds the Lease and blocks healthy peers.
func (c *GuardCheck) checkPreMaintSnapshotHeadroom(dbSize int64) ([]string, bool) {
	d := c.d
	if err := os.MkdirAll(d.Cfg.EtcdBackupDir, 0o700); err != nil {
		d.State.AppendLogWarn(fmt.Sprintf(
			"etcdguard: pre-maintenance snapshot dir %s: %v — compact+defrag aborted",
			d.Cfg.EtcdBackupDir, err))
		return nil, false
	}
	// MkdirAll does not tighten an existing 0755 dir — force 0700
	// before any snapshot (containing cluster Secrets) lands in it.
	if err := os.Chmod(d.Cfg.EtcdBackupDir, 0o700); err != nil {
		d.State.AppendLogWarn(fmt.Sprintf(
			"etcdguard: pre-maintenance snapshot dir chmod %s: %v — compact+defrag aborted",
			d.Cfg.EtcdBackupDir, err))
		return nil, false
	}
	// Sweep orphaned premaint-*.db.tmp partials from previously crashed
	// snapshot saves BEFORE the headroom gate so a multi-GB leftover
	// cannot deadlock future snapshots below the 2*dbSize threshold.
	sweepPremaintTmps(d.Cfg.EtcdBackupDir)
	// Headroom gate before every attempt — the incoming save tracks
	// the live db size, which the newest existing snapshot estimates.
	freeB, totalB, ferr := d.Cfg.StatFSFn(d.Cfg.EtcdBackupDir)
	if ferr != nil {
		d.State.AppendLogWarn(fmt.Sprintf(
			"etcdguard: pre-maintenance snapshot statfs %s: %v — compact+defrag aborted",
			d.Cfg.EtcdBackupDir, ferr))
		return nil, false
	}
	prev := premaintSnapshots(d.Cfg.EtcdBackupDir)
	var need int64
	if dbSize > 0 {
		if dbSize > math.MaxInt64/2 {
			need = math.MaxInt64
		} else {
			need = max(dbSize*2, etcdPremaintMinFreeBytes)
		}
	} else {
		if len(prev) > 0 {
			if fi, err := os.Stat(prev[0]); err == nil && fi.Size() > 0 {
				need = fi.Size() + fi.Size()/10 // 1.1x
			}
		}
		if need == 0 {
			need = int64(etcdPremaintMinFreeRatio * float64(totalB))
		}
	}
	if freeB < need {
		d.State.AppendLogWarn(fmt.Sprintf(
			"etcdguard: backup fs low on space (free=%d need=%d) — snapshot skipped, compact+defrag aborted",
			freeB, need))
		return nil, false
	}
	return prev, true
}

func (c *GuardCheck) savePreMaintSnapshot(ctx context.Context, dbSize int64) bool {
	d := c.d
	prev, ok := c.checkPreMaintSnapshotHeadroom(dbSize)
	if !ok {
		return false
	}
	if d.State.RateOK(cdeps.FileRateEtcdPreMaintSnap, etcdPreMaintSnapInterval) {
		if !d.State.RateOK(fileRateEtcdPreMaintSnapFail, etcdPreMaintSnapFailBackoff) {
			d.State.AppendLogWarn(
				"etcdguard: pre-maintenance snapshot in failure backoff — compact+defrag aborted")
			return false
		}
		name := filepath.Join(d.Cfg.EtcdBackupDir, fmt.Sprintf(
			"premaint-%d.db", d.Cfg.Clock.Now().Unix()))
		tmpName := name + ".tmp"
		if _, err := d.Cfg.EtcdctlFn(ctx, "snapshot", "save", tmpName); err != nil {
			d.State.RateSpend(fileRateEtcdPreMaintSnapFail)
			d.State.AppendLogWarn(fmt.Sprintf(
				"etcdguard: pre-maintenance snapshot save failed: %v — compact+defrag aborted", err))
			// A failed save can leave a partial/truncated snapshot —
			// never leave it behind.
			if rmErr := os.Remove(tmpName); rmErr != nil && !os.IsNotExist(rmErr) {
				d.State.AppendLogWarn(fmt.Sprintf(
					"etcdguard: failed pre-maintenance snapshot cleanup: %v", rmErr))
			}
			return false
		}
		// etcdctl writes as the invoking user with the process umask —
		// the snapshot embeds the full etcd keyspace (every Secret in
		// the cluster) and must be 0600 BEFORE Rename publishes it.
		if err := os.Chmod(tmpName, 0o600); err != nil {
			d.State.RateSpend(fileRateEtcdPreMaintSnapFail)
			d.State.AppendLogWarn(fmt.Sprintf(
				"etcdguard: pre-maintenance snapshot chmod failed: %v — compact+defrag aborted", err))
			_ = os.Remove(tmpName)
			return false
		}
		// Verify what was actually written — etcdctl can exit 0 on a
		// truncated stream. `snapshot status` parses the file; the
		// size check catches a zero-byte artifact either way.
		if fi, err := os.Stat(tmpName); err != nil || fi.Size() == 0 {
			d.State.RateSpend(fileRateEtcdPreMaintSnapFail)
			d.State.AppendLogWarn(fmt.Sprintf(
				"etcdguard: pre-maintenance snapshot %s missing/empty — compact+defrag aborted", tmpName))
			_ = os.Remove(tmpName)
			return false
		}
		if _, err := d.Cfg.EtcdctlFn(ctx, "snapshot", "status", tmpName); err != nil {
			d.State.RateSpend(fileRateEtcdPreMaintSnapFail)
			d.State.AppendLogWarn(fmt.Sprintf(
				"etcdguard: pre-maintenance snapshot %s failed verification: %v — compact+defrag aborted",
				tmpName, err))
			// Failed verification = partial garbage. Delete it so no
			// partial artifact lingers.
			if rmErr := os.Remove(tmpName); rmErr != nil {
				d.State.AppendLogWarn(fmt.Sprintf(
					"etcdguard: failed pre-maintenance snapshot cleanup: %v", rmErr))
			}
			return false
		}
		if err := os.Rename(tmpName, name); err != nil {
			d.State.RateSpend(fileRateEtcdPreMaintSnapFail)
			d.State.AppendLogWarn(fmt.Sprintf(
				"etcdguard: pre-maintenance snapshot rename failed: %v — compact+defrag aborted", err))
			_ = os.Remove(tmpName)
			return false
		}
		// Spend the 1h snapshot budget ONLY after a verified snapshot is
		// durably published; a failed attempt uses the short failure backoff
		// above so retries never silently accept a stale prior snapshot.
		d.State.RateSpend(cdeps.FileRateEtcdPreMaintSnap)
		d.State.AppendLog(
			"ACTION: etcdguard pre-maintenance snapshot saved to " + name)
		d.Actions.WithLabelValues(cdeps.CheckEtcd, "premaint_snapshot").Inc()
		// Retention: one fresh dump per remediation window with no
		// expiry would fill the backup fs — keep only the newest two.
		if n := prunePremaint(d.Cfg.EtcdBackupDir); n > 0 {
			d.State.AppendLog(fmt.Sprintf(
				"etcdguard: pruned %d old pre-maintenance snapshots", n))
		}
		return true
	}
	// Inside the hourly budget — the snapshot from the current window
	// is fresh enough; confirm the NEWEST premaint snapshot is still
	// present, non-empty, fresh (<1h and not future-skewed), AND passes
	// `snapshot status` before letting the destructive half run.
	if len(prev) == 0 {
		d.State.AppendLogWarn(
			"etcdguard: no premaint-*.db snapshot under " + d.Cfg.EtcdBackupDir +
				" — compact+defrag aborted")
		return false
	}
	newest := prev[0]
	fi, err := os.Stat(newest)
	if err != nil || fi.Size() == 0 {
		d.State.AppendLogWarn(fmt.Sprintf(
			"etcdguard: pre-maintenance snapshot %s missing/empty — compact+defrag aborted", newest))
		return false
	}
	age := d.Cfg.Clock.Now().Sub(fi.ModTime())
	if age >= etcdPreMaintSnapInterval || age < -etcdPreMaintSnapFutureSkew {
		d.State.AppendLogWarn(fmt.Sprintf(
			"etcdguard: pre-maintenance snapshot %s stale/skewed (age=%s, max=%s) — compact+defrag aborted",
			newest, age.Round(time.Second), etcdPreMaintSnapInterval))
		return false
	}
	if _, err := d.Cfg.EtcdctlFn(ctx, "snapshot", "status", newest); err != nil {
		d.State.AppendLogWarn(fmt.Sprintf(
			"etcdguard: pre-maintenance snapshot %s failed verification: %v — compact+defrag aborted",
			newest, err))
		return false
	}
	return true
}

// sweepPremaintTmps deletes stale premaint-*.db.tmp partial files under dir.
func sweepPremaintTmps(dir string) int {
	removed := 0
	if tmps, err := filepath.Glob(filepath.Join(dir, "premaint-*.db.tmp")); err == nil {
		for _, f := range tmps {
			if err := os.Remove(f); err == nil {
				removed++
			}
		}
	}
	return removed
}

// prunePremaint deletes stale premaint-*.db.tmp partials and all but the
// newest etcdPremaintKeep premaint-*.db snapshots under dir — oldest first
// by name — and returns how many were removed. Best-effort: an
// unremovable file is skipped, never fatal to the guard.
func prunePremaint(dir string) int {
	removed := sweepPremaintTmps(dir)
	snaps := premaintSnapshots(dir)
	if len(snaps) <= etcdPremaintKeep {
		return removed
	}
	for _, f := range snaps[etcdPremaintKeep:] {
		if err := os.Remove(f); err == nil {
			removed++
		}
	}
	return removed
}
