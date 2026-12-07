// offline_defrag.go — the planned-downtime defrag (stage-3 fallback):
// stop k0scontroller, wait for etcd to exit, compact <data-dir>/member/snap/db
// natively via go.etcd.io/bbolt (preserving Raft WAL, cluster ID, member ID,
// and peerURLs untouched), then restart k0scontroller and wait until healthy.
package etcdmaint

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"go.etcd.io/bbolt"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
)

const (
	offlineCompactTxMaxSize = 16 << 20
	offlineCompactLockWait  = 5 * time.Second
)

// waitHealthy polls `endpoint health` up to tries times (1s cadence)
// on the live endpoint.
func (r *rescuer) waitHealthy(ctx context.Context, tries int) error {
	if cycle.Poll(ctx, tries, time.Second, func() bool {
		_, err := r.etcdctl(ctx, healthProbeTimeout, "endpoint", "health")
		return err == nil
	}, r.cfg.SleepFn) {
		return nil
	}
	return fmt.Errorf("etcd still unhealthy after %ds", tries)
}

// offlineDefrag stops the control-plane service, waits for the etcd PID
// holding the bbolt data-dir to exit, runs native offline bbolt compaction on
// <data-dir>/member/snap/db, and restarts the service via defer even on error
// or context cancellation.
func (r *rescuer) offlineDefrag(ctx context.Context) (err error) {
	pid, flags, err := r.findEtcdProcess()
	if err != nil {
		return err // service never stopped — nothing to restore
	}
	dataDir := flagValue(flags, "--data-dir", filepath.Join(r.cfg.K0sDir, "etcd"))
	_, _ = fmt.Fprintf(r.out,
		">>> etcd pid=%d data-dir=%s quota-backend-bytes=%s\n",
		pid,
		dataDir,
		flagValue(flags, "--quota-backend-bytes", defaultQuotaFlag))

	if _, serr := r.systemctl(ctx, "stop"); serr != nil {
		return fmt.Errorf("systemctl stop %s: %w", r.cfg.Svc, serr)
	}
	_, _ = fmt.Fprintf(r.out, ">>> %s stopped — compacting bbolt offline\n",
		r.cfg.Svc)
	// From here the service is down: ALWAYS start it again and wait
	// for the k0s-managed etcd to come back healthy, even when a
	// later step fails or the caller's ctx got cancelled mid-wait.
	defer func() {
		dctx := context.WithoutCancel(ctx)
		if _, serr := r.systemctl(dctx, "start"); serr != nil {
			_, _ = fmt.Fprintf(r.out, ">>> systemctl start %s failed: %v\n",
				r.cfg.Svc, serr)
			if err == nil {
				err = fmt.Errorf("systemctl start %s: %w", r.cfg.Svc, serr)
			}
			return
		}
		if herr := r.waitHealthy(dctx, postStartHealthTries); herr != nil {
			_, _ = fmt.Fprintf(r.out,
				">>> %s not healthy after restart: %v\n", r.cfg.Svc, herr)
			if err == nil {
				err = fmt.Errorf("etcd unhealthy after %s restart: %w",
					r.cfg.Svc, herr)
			}
		}
	}()

	if werr := r.waitPidExit(ctx, pid); werr != nil {
		return werr
	}

	dbPath := filepath.Join(dataDir, "member", "snap", "db")
	_, _ = fmt.Fprintf(r.out, ">>> compacting etcd bbolt backend: %s\n", dbPath)
	if derr := r.cfg.OfflineCompactFn(ctx, dbPath); derr != nil {
		return fmt.Errorf("offline defrag: %w", derr)
	}
	_, _ = fmt.Fprintln(r.out, ">>> offline defrag done")
	return nil
}

// compactBBoltFile performs native offline bbolt compaction on dbPath by
// streaming live pages into a temporary sibling file under the same directory
// via bbolt.Compact, syncing, and atomically renaming over dbPath. Raft WAL,
// cluster ID, and member peerURLs in neighboring etcd files are never touched.
func compactBBoltFile(ctx context.Context, dbPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := os.Stat(dbPath)
	if err != nil {
		return fmt.Errorf("stat etcd db %s: %w", dbPath, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("etcd db %s is not a regular file", dbPath)
	}

	src, err := bbolt.Open(dbPath, 0o600, &bbolt.Options{
		ReadOnly: true,
		Timeout:  offlineCompactLockWait,
	})
	if err != nil {
		return fmt.Errorf("open source bbolt %s: %w", dbPath, err)
	}
	srcClosed := false
	defer func() {
		if !srcClosed {
			_ = src.Close()
		}
	}()

	dir := filepath.Dir(dbPath)
	tmpFile, err := os.CreateTemp(dir, ".db.compact.*")
	if err != nil {
		return fmt.Errorf("create staging db in %s: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	if cerr := tmpFile.Close(); cerr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close staging db %s: %w", tmpPath, cerr)
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
		}
	}()

	perm := info.Mode().Perm()
	if perm == 0 {
		perm = 0o600
	}
	dst, err := bbolt.Open(tmpPath, perm, &bbolt.Options{
		Timeout:      offlineCompactLockWait,
		NoSync:       true,
		NoGrowSync:   true,
		PageSize:     src.Info().PageSize,
		FreelistType: bbolt.FreelistMapType,
	})
	if err != nil {
		return fmt.Errorf("open destination bbolt %s: %w", tmpPath, err)
	}
	dstClosed := false
	defer func() {
		if !dstClosed {
			_ = dst.Close()
		}
	}()

	if err := bbolt.Compact(dst, src, offlineCompactTxMaxSize); err != nil {
		return fmt.Errorf("bbolt compact %s: %w", dbPath, err)
	}
	if err := dst.Sync(); err != nil {
		return fmt.Errorf("sync compacted bbolt %s: %w", tmpPath, err)
	}
	dstClosed = true
	if err := dst.Close(); err != nil {
		return fmt.Errorf("close compacted bbolt %s: %w", tmpPath, err)
	}
	srcClosed = true
	if err := src.Close(); err != nil {
		return fmt.Errorf("close source bbolt %s: %w", dbPath, err)
	}
	if err := chownFromStat(tmpPath, info); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return fmt.Errorf("chmod compacted bbolt %s: %w", tmpPath, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dbPath); err != nil {
		return fmt.Errorf("replace etcd db %s: %w", dbPath, err)
	}
	renamed = true
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
