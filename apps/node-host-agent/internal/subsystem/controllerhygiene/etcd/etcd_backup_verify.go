// etcd_backup_verify.go — W17-P2-8 hourly strictly read-only embedded-etcd
// scheduled backup freshness & integrity verification.
//
// Runs ONLY on embedded-etcd controllers (gated on <K0sDir>/bin/etcdctl +
// pki/etcd/ca.crt in GuardCheck.Run — Kine nodes have neither and never touch
// R2 backups already covered by kinebackup/drverify).
//
// Verifies at most once per BackupVerifyInterval (default 1h):
//   - latest scheduled snapshot file exists (skipping *.tmp, dotfiles,
//     premaint-*.db, quorum-forensic-*.db, and configured off-node marker)
//   - age < BackupMaxAge (default 26h)
//   - non-zero file size
//   - optional off-node sync marker exists and is fresh (< BackupMaxAge)
//   - `etcdctl snapshot status <file> --write-out=json` succeeds with valid
//     non-zero hash, revision, totalKey, and totalSize.
package etcd

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

type etcdSnapshotStatus struct {
	Hash      uint32 `json:"hash"`
	Revision  int64  `json:"revision"`
	TotalKey  int64  `json:"totalKey"`
	TotalSize int64  `json:"totalSize"`
}

func isScheduledSnapshotCandidate(name, markerBase string) bool {
	if name == "" || strings.HasPrefix(name, ".") {
		return false
	}
	if strings.HasSuffix(name, ".tmp") {
		return false
	}
	if strings.HasPrefix(name, "premaint-") || strings.HasPrefix(name, "quorum-forensic-") {
		return false
	}
	if markerBase != "" && name == markerBase {
		return false
	}
	for _, ext := range []string{".sha256", ".sig", ".json", ".marker", ".stamp", ".ok", ".txt", ".log"} {
		if strings.HasSuffix(name, ext) {
			return false
		}
	}
	return true
}

func (c *GuardCheck) setBackupMetrics(ageSec float64, hasAge bool, valid bool) {
	if hasAge && c.d.EtcdBackupAgeSeconds != nil {
		c.d.EtcdBackupAgeSeconds.Set(ageSec)
	}
	if c.d.EtcdBackupValid != nil {
		if valid {
			c.d.EtcdBackupValid.Set(1)
		} else {
			c.d.EtcdBackupValid.Set(0)
		}
	}
}

func (c *GuardCheck) failBackupVerify(ctx context.Context, reason, detail string, ageSec float64, hasAge bool) {
	c.setBackupMetrics(ageSec, hasAge, false)
	c.d.State.SuspectLog("etcd-backup-verify", "suspect: "+detail, c.d.Cfg.SuspectLogCadence)
	if c.d.State.RateTrySpend(cdeps.FileRateEtcdBackupEvent, time.Hour) {
		c.d.EmitNodeWarningEvent(ctx, reason, "Observe", detail)
	}
}

// VerifyScheduledBackups runs the hourly strictly read-only embedded-etcd
// scheduled backup freshness, off-node marker, and `snapshot status` check.
func (c *GuardCheck) VerifyScheduledBackups(ctx context.Context) {
	if c.d == nil || c.d.State == nil {
		return
	}
	verifyInterval := c.d.Cfg.EtcdGuard.BackupVerifyInterval
	if verifyInterval <= 0 {
		verifyInterval = cdeps.DefaultEtcdBackupVerifyInterval
	}
	if !c.d.State.RateTrySpend(cdeps.FileRateEtcdBackupVerify, verifyInterval) {
		return
	}

	maxAge := c.d.Cfg.EtcdGuard.BackupMaxAge
	if maxAge <= 0 {
		maxAge = cdeps.DefaultEtcdBackupMaxAge
	}
	dirs := []string{
		filepath.Join(c.d.Cfg.K0sDir, "etcd", "snapshots"),
		c.d.Cfg.EtcdBackupDir,
	}
	if c.d.Cfg.EtcdSnapshotDir != "" {
		dirs = []string{c.d.Cfg.EtcdSnapshotDir}
	}

	markerPath := strings.TrimSpace(c.d.Cfg.EtcdGuard.BackupOffNodeMarker)
	markerBase := ""
	if markerPath != "" {
		markerBase = filepath.Base(markerPath)
	}

	var newest string
	var newestMT time.Time
	var newestSize int64
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, ent := range ents {
			if ent.IsDir() || !isScheduledSnapshotCandidate(ent.Name(), markerBase) {
				continue
			}
			fi, err := ent.Info()
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			if newest == "" || fi.ModTime().After(newestMT) {
				newest = filepath.Join(dir, ent.Name())
				newestMT = fi.ModTime()
				newestSize = fi.Size()
			}
		}
	}

	if newest == "" {
		c.failBackupVerify(ctx, "EtcdBackupMissing",
			"no scheduled embedded-etcd snapshot found under "+strings.Join(dirs, ", "),
			0, false)
		return
	}

	now := c.d.Cfg.Clock.Now()
	age := now.Sub(newestMT)
	ageSec := age.Seconds()
	if ageSec < 0 {
		ageSec = 0
	}

	if newestSize <= 0 {
		c.failBackupVerify(ctx, "EtcdBackupInvalid",
			fmt.Sprintf("scheduled embedded-etcd snapshot %s is empty (0 bytes)", newest),
			ageSec, true)
		return
	}
	if age >= maxAge {
		c.failBackupVerify(ctx, "EtcdBackupStale",
			fmt.Sprintf("scheduled embedded-etcd snapshot %s is stale (age=%.1fh >= max=%.1fh)",
				newest, age.Hours(), maxAge.Hours()),
			ageSec, true)
		return
	}

	if markerPath != "" {
		mfi, err := os.Stat(markerPath)
		if err != nil || mfi.IsDir() {
			c.failBackupVerify(ctx, "EtcdBackupInvalid",
				fmt.Sprintf("off-node etcd backup marker %s missing/unreadable: %v", markerPath, err),
				ageSec, true)
			return
		}
		mAge := now.Sub(mfi.ModTime())
		if mAge >= maxAge {
			c.failBackupVerify(ctx, "EtcdBackupStale",
				fmt.Sprintf("off-node etcd backup marker %s is stale (age=%.1fh >= max=%.1fh)",
					markerPath, mAge.Hours(), maxAge.Hours()),
				ageSec, true)
			return
		}
	}

	if c.d.Cfg.EtcdctlFn == nil {
		c.failBackupVerify(ctx, "EtcdBackupInvalid",
			fmt.Sprintf("cannot verify embedded-etcd snapshot %s: EtcdctlFn unavailable", newest),
			ageSec, true)
		return
	}
	out, err := c.d.Cfg.EtcdctlFn(ctx, "snapshot", "status", newest, "--write-out=json")
	if err != nil {
		c.failBackupVerify(ctx, "EtcdBackupInvalid",
			fmt.Sprintf("etcdctl snapshot status %s failed: %v", newest, err),
			ageSec, true)
		return
	}
	var status etcdSnapshotStatus
	if uerr := json.Unmarshal(out, &status); uerr != nil {
		c.failBackupVerify(ctx, "EtcdBackupInvalid",
			fmt.Sprintf("etcdctl snapshot status %s returned invalid JSON: %v", newest, uerr),
			ageSec, true)
		return
	}
	if status.Hash == 0 || status.Revision <= 0 || status.TotalKey <= 0 || status.TotalSize <= 0 {
		c.failBackupVerify(ctx, "EtcdBackupInvalid",
			fmt.Sprintf("etcdctl snapshot status %s reported invalid metadata (hash=%d rev=%d keys=%d size=%d)",
				newest, status.Hash, status.Revision, status.TotalKey, status.TotalSize),
			ageSec, true)
		return
	}

	c.setBackupMetrics(ageSec, true, true)
}
