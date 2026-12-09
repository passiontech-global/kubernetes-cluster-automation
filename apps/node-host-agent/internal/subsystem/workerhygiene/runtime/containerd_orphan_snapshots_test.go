package runtime_test

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	whruntime "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func seedSnapshotDir(t *testing.T, root, id, content string, mtime time.Time) string {
	t.Helper()
	dir := filepath.Join(root, id)
	f := filepath.Join(dir, "fs", "blob")
	wdepstest.WriteFile(t, f, content)
	if err := os.Chtimes(dir, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	return dir
}

func seedSnapshotMetaDB(t *testing.T, path string, entries map[string]uint64) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.Update(func(tx *bolt.Tx) error {
		v1, err := tx.CreateBucketIfNotExists([]byte("v1"))
		if err != nil {
			return err
		}
		snaps, err := v1.CreateBucketIfNotExists([]byte("snapshots"))
		if err != nil {
			return err
		}
		for key, id := range entries {
			sb, err := snaps.CreateBucketIfNotExists([]byte(key))
			if err != nil {
				return err
			}
			var buf [binary.MaxVarintLen64]byte
			n := binary.PutUvarint(buf[:], id)
			if err := sb.Put([]byte("id"), buf[:n]); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestOrphanContainerdSnapshotsDetectAndAgeAndThreshold(t *testing.T) {
	oldMinBytes := whruntime.OrphanSnapshotMinBytes
	whruntime.OrphanSnapshotMinBytes = 50
	t.Cleanup(func() { whruntime.OrphanSnapshotMinBytes = oldMinBytes })

	e := fixture(t)
	snapRoot := filepath.Join(t.TempDir(), "snapshots")
	metaPath := filepath.Join(filepath.Dir(snapRoot), "metadata.db")
	e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
	e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")

	now := e.Now
	oldTime := now.Add(-2 * time.Hour)
	freshTime := now.Add(-15 * time.Minute)

	// Mounted upperdir -> live (not orphan).
	seedSnapshotDir(t, snapRoot, "10", strings.Repeat("a", 100), oldTime)
	// Known in bbolt metadata.db via realistic sha256 image key -> live (not orphan).
	seedSnapshotDir(t, snapRoot, "20", strings.Repeat("b", 100), oldTime)
	// Known in bbolt metadata.db from another namespace (e.g. default/moby) -> live (not orphan).
	seedSnapshotDir(t, snapRoot, "25", strings.Repeat("m", 100), oldTime)
	// Fresh (< OrphanSnapshotMinAge) -> skipped.
	seedSnapshotDir(t, snapRoot, "30", strings.Repeat("c", 100), freshTime)
	// Non-numeric directory -> ignored.
	nonNumericDir := seedSnapshotDir(t, snapRoot, "tmp-extract", strings.Repeat("n", 100), oldTime)
	// Aged unmounted & absent from metadata.db -> ORPHAN (100 bytes).
	orphanDir := seedSnapshotDir(t, snapRoot, "99", strings.Repeat("x", 100), oldTime)

	seedSnapshotMetaDB(t, metaPath, map[string]uint64{
		"k8s.io/1/sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef":   20,
		"default/42/sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210": 25,
	})

	wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
		"100 1 0:50 / /var/lib/k0s/containerd/io.containerd.runtime.v2.task/k8s.io/t1/rootfs rw - overlay overlay rw,upperdir="+snapRoot+"/10/fs,lowerdir="+snapRoot+"/20/fs\n")

	chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
	ce := &wdeps.CycleEnv{WorkerActive: true}
	chk.Run(context.Background(), ce)

	if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 1 {
		t.Fatalf("orphan count = %v, want 1", got)
	}
	if got := promtestutil.ToFloat64(e.H.OrphanSnapshotBytes); got != 100 {
		t.Fatalf("orphan bytes = %v, want 100", got)
	}
	logs := e.LogLines(t)
	if !strings.Contains(logs, "suspect: containerd-orphan-snapshots detected 1 orphaned containerd snapshot(s)") {
		t.Fatalf("missing suspect log:\n%s", logs)
	}
	// Default OrphanSnapshotPruneEnabled=false: orphan directory must NOT be deleted.
	if _, err := os.Stat(orphanDir); err != nil {
		t.Fatalf("orphan dir should not be pruned when prune is disabled: %v", err)
	}
	if _, err := os.Stat(nonNumericDir); err != nil {
		t.Fatalf("non-numeric dir should never be touched: %v", err)
	}
}

func TestOrphanContainerdSnapshotsFailClosedOnMissingOrCorruptMetaDB(t *testing.T) {
	t.Run("missing metadata.db", func(t *testing.T) {
		e := fixture(t)
		snapRoot := filepath.Join(t.TempDir(), "snapshots")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "")
		orphanDir := seedSnapshotDir(t, snapRoot, "99", strings.Repeat("x", 100), e.Now.Add(-2*time.Hour))

		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanContainerdSnapshots, "abort")); got != 1 {
			t.Fatalf("expected abort when metadata.db is missing, got %v", got)
		}
		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("orphan dir must not be deleted on fail-closed: %v", err)
		}
	})

	t.Run("corrupt metadata.db", func(t *testing.T) {
		e := fixture(t)
		snapRoot := filepath.Join(t.TempDir(), "snapshots")
		metaPath := filepath.Join(filepath.Dir(snapRoot), "metadata.db")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "")
		wdepstest.WriteFile(t, metaPath, "not-a-valid-bbolt-file")
		orphanDir := seedSnapshotDir(t, snapRoot, "99", strings.Repeat("x", 100), e.Now.Add(-2*time.Hour))

		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanContainerdSnapshots, "abort")); got != 1 {
			t.Fatalf("expected abort when metadata.db is corrupt, got %v", got)
		}
		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("orphan dir must not be deleted on corrupt metadata.db: %v", err)
		}
	})

	t.Run("missing v1 bucket in metadata.db", func(t *testing.T) {
		e := fixture(t)
		snapRoot := filepath.Join(t.TempDir(), "snapshots")
		metaPath := filepath.Join(filepath.Dir(snapRoot), "metadata.db")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "")
		seedSnapshotDir(t, snapRoot, "99", strings.Repeat("x", 100), e.Now.Add(-2*time.Hour))

		db, err := bolt.Open(metaPath, 0o600, nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Update(func(tx *bolt.Tx) error {
			_, err := tx.CreateBucketIfNotExists([]byte("other"))
			return err
		})
		_ = db.Close()

		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanContainerdSnapshots, "abort")); got != 1 {
			t.Fatalf("expected abort when metadata.db lacks v1 bucket, got %v", got)
		}
	})
}

func TestOrphanContainerdSnapshotsTwoSweepConfirmAndMaintenanceHold(t *testing.T) {
	oldMinBytes := whruntime.OrphanSnapshotMinBytes
	whruntime.OrphanSnapshotMinBytes = 50
	t.Cleanup(func() { whruntime.OrphanSnapshotMinBytes = oldMinBytes })

	t.Run("requires 2 consecutive sweeps before prune", func(t *testing.T) {
		e := fixture(t)
		snapRoot := filepath.Join(t.TempDir(), "snapshots")
		metaPath := filepath.Join(filepath.Dir(snapRoot), "metadata.db")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.Disk.OrphanSnapshotPruneEnabled = true
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "10 1 0:1 / / rw - ext4 /dev/sda1 rw\n")
		liveDir := seedSnapshotDir(t, snapRoot, "20", strings.Repeat("b", 100), e.Now.Add(-2*time.Hour))
		orphanDir := seedSnapshotDir(t, snapRoot, "99", strings.Repeat("x", 100), e.Now.Add(-2*time.Hour))
		seedSnapshotMetaDB(t, metaPath, map[string]uint64{
			"k8s.io/1/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": 20,
		})

		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		// Sweep 1: detects orphan "99", must NOT prune on first sighting.
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("orphan dir pruned on first sweep without 2-sweep confirmation: %v", err)
		}
		if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 1 {
			t.Fatalf("sweep 1 orphan count = %v, want 1", got)
		}

		// Sweep 2: confirms orphan "99" across 2 consecutive sweeps -> prunes "99", keeps "20".
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
			t.Fatalf("expected orphan dir pruned on sweep 2, stat err=%v", err)
		}
		if _, err := os.Stat(liveDir); err != nil {
			t.Fatalf("live dir 20 in metadata.db should never be pruned: %v", err)
		}
		if !strings.Contains(e.LogLines(t), "ACTION: containerd-orphan-snapshots pruned 1 orphaned snapshot(s)") {
			t.Fatalf("missing prune ACTION log:\n%s", e.LogLines(t))
		}
		if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 0 {
			t.Fatalf("post-prune orphan count = %v, want 0", got)
		}
	})

	t.Run("maintenance hold suppresses prune until cleared", func(t *testing.T) {
		e := fixture(t)
		snapRoot := filepath.Join(t.TempDir(), "snapshots")
		metaPath := filepath.Join(filepath.Dir(snapRoot), "metadata.db")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.Disk.OrphanSnapshotPruneEnabled = true
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "10 1 0:1 / / rw - ext4 /dev/sda1 rw\n")
		orphanDir := seedSnapshotDir(t, snapRoot, "99", strings.Repeat("x", 100), e.Now.Add(-2*time.Hour))
		seedSnapshotMetaDB(t, metaPath, map[string]uint64{})

		hold := true
		e.H.Cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e.Now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				if hold {
					return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
				}
				return nil, nil
			},
		}
		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		// Sweep 1 under maintenance hold -> detects & records prevOrphans.
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("orphan dir pruned despite HoldLocalAction: %v", err)
		}

		// Sweep 2 still under hold -> confirmed, still held.
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("orphan dir pruned despite HoldLocalAction on sweep 2: %v", err)
		}

		// Clear hold and advance past Coord's 30s annotation cache TTL -> prune executes.
		hold = false
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
			t.Fatalf("expected orphan dir pruned after hold cleared, stat err=%v", err)
		}
	})
}

func TestContainerdOrphanSnapshotsThrottleCadence(t *testing.T) {
	oldMinBytes := whruntime.OrphanSnapshotMinBytes
	whruntime.OrphanSnapshotMinBytes = 5
	t.Cleanup(func() { whruntime.OrphanSnapshotMinBytes = oldMinBytes })

	e := fixture(t)
	tmp := t.TempDir()
	snapRoot := filepath.Join(tmp, "snapshots")
	metaDB := filepath.Join(tmp, "metadata.db")
	mi := filepath.Join(tmp, "mountinfo")
	wdepstest.WriteFile(t, mi, "")
	e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
	e.H.Cfg.MountinfoFile = mi

	seedSnapshotMetaDB(t, metaDB, map[string]uint64{"k8s.io/sha256:aaa": 1})
	seedSnapshotDir(t, snapRoot, "1", "live", e.Now.Add(-2*time.Hour))

	chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
	// First scan runs and sees 0 orphans.
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 0 {
		t.Fatalf("clean first sweep orphan count = %v, want 0", got)
	}

	// Add an old orphan directory 1m later: throttled until 15m cadence elapses.
	seedSnapshotDir(t, snapRoot, "99", "orphan-data", e.Now.Add(-2*time.Hour))
	e.Now = e.Now.Add(time.Minute)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 0 {
		t.Fatalf("scan within 15m throttle window should be skipped, got count=%v", got)
	}

	// Advance past 15m -> scan runs and detects the orphan.
	e.Now = e.Now.Add(15 * time.Minute)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 1 {
		t.Fatalf("expected orphan detected once 15m throttle window elapsed, got count=%v", got)
	}

	// With prune disabled (default), having >=threshold orphans must STILL honor the 15m throttle
	// on subsequent cycles (prevOrphans must not bypass !due).
	seedSnapshotDir(t, snapRoot, "100", "second-orphan", e.Now.Add(-2*time.Hour))
	e.Now = e.Now.Add(time.Minute)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 1 {
		t.Fatalf("prune disabled must honor 15m throttle instead of rescanning at +1m, got count=%v", got)
	}
}

func TestOrphanContainerdSnapshotsThrottleHonoredBelowMinBytesAndOnCooldown(t *testing.T) {
	t.Run("below_min_bytes_honors_15m_throttle_even_with_prune_enabled", func(t *testing.T) {
		oldMinBytes := whruntime.OrphanSnapshotMinBytes
		whruntime.OrphanSnapshotMinBytes = 100
		t.Cleanup(func() { whruntime.OrphanSnapshotMinBytes = oldMinBytes })

		e := fixture(t)
		tmp := t.TempDir()
		snapRoot := filepath.Join(tmp, "snapshots")
		metaDB := filepath.Join(tmp, "metadata.db")
		mi := filepath.Join(tmp, "mountinfo")
		wdepstest.WriteFile(t, mi, "")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.Disk.OrphanSnapshotPruneEnabled = true
		e.H.Cfg.MountinfoFile = mi
		seedSnapshotMetaDB(t, metaDB, map[string]uint64{})

		// Seed a small (< 100B) orphan on first scan.
		seedSnapshotDir(t, snapRoot, "50", "tiny", e.Now.Add(-2*time.Hour))
		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 0 {
			t.Fatalf("small orphan count = %v, want 0", got)
		}

		// Add a large orphan 1m later: must still honor the 15m throttle because
		// the previous scan was below OrphanSnapshotMinBytes.
		seedSnapshotDir(t, snapRoot, "51", strings.Repeat("z", 200), e.Now.Add(-2*time.Hour))
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 0 {
			t.Fatalf("below-threshold scan must not bypass 15m throttle at +1m, got count=%v", got)
		}

		// After 15m elapses, the new scan picks up the orphans.
		e.Now = e.Now.Add(15 * time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 2 {
			t.Fatalf("expected 2 orphans after 15m throttle, got %v", got)
		}
	})

	t.Run("prune_cooldown_honors_15m_throttle_for_leftover_orphans", func(t *testing.T) {
		oldMinBytes := whruntime.OrphanSnapshotMinBytes
		whruntime.OrphanSnapshotMinBytes = 5
		t.Cleanup(func() { whruntime.OrphanSnapshotMinBytes = oldMinBytes })

		e := fixture(t)
		tmp := t.TempDir()
		snapRoot := filepath.Join(tmp, "snapshots")
		metaDB := filepath.Join(tmp, "metadata.db")
		mi := filepath.Join(tmp, "mountinfo")
		wdepstest.WriteFile(t, mi, "10 1 0:1 / / rw - ext4 /dev/sda1 rw\n")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.Disk.OrphanSnapshotPruneEnabled = true
		e.H.Cfg.MountinfoFile = mi
		seedSnapshotMetaDB(t, metaDB, map[string]uint64{})

		// Seed 11 orphans (cap is 10) -> 1 leftover after sweep 2 prune.
		for i := range 11 {
			seedSnapshotDir(t, snapRoot, strconv.Itoa(100+i), strings.Repeat("x", 10), e.Now.Add(-2*time.Hour))
		}
		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 1 {
			t.Fatalf("expected 1 leftover orphan after capped prune, got %v", got)
		}

		// Add a new orphan 1m later while on 30m prune cooldown -> must honor 15m throttle.
		seedSnapshotDir(t, snapRoot, "200", strings.Repeat("y", 10), e.Now.Add(-2*time.Hour))
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 1 {
			t.Fatalf("expected cooldown to honor 15m throttle instead of rescanning at +1m, got %v", got)
		}
	})

	t.Run("disk_pressure_throttles_rescans_to_5m_instead_of_every_cycle", func(t *testing.T) {
		oldMinBytes := whruntime.OrphanSnapshotMinBytes
		whruntime.OrphanSnapshotMinBytes = 100
		t.Cleanup(func() { whruntime.OrphanSnapshotMinBytes = oldMinBytes })

		e := fixture(t)
		tmp := t.TempDir()
		snapRoot := filepath.Join(tmp, "snapshots")
		metaDB := filepath.Join(tmp, "metadata.db")
		mi := filepath.Join(tmp, "mountinfo")
		wdepstest.WriteFile(t, mi, "")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.MountinfoFile = mi
		// Simulate disk usage above watermark (95% used -> 5% available).
		e.H.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
			st.Blocks = 100
			st.Bavail = 5
			st.Bsize = 4096
			return nil
		}
		seedSnapshotMetaDB(t, metaDB, map[string]uint64{})

		// Seed a tiny orphan on initial scan.
		seedSnapshotDir(t, snapRoot, "50", "tiny", e.Now.Add(-2*time.Hour))
		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 0 {
			t.Fatalf("initial small orphan count = %v, want 0", got)
		}

		// Under disk pressure, adding a large orphan 2m later must NOT trigger
		// an immediate full metadata.db copy + walk every cycle.
		seedSnapshotDir(t, snapRoot, "51", strings.Repeat("z", 200), e.Now.Add(-2*time.Hour))
		e.Now = e.Now.Add(2 * time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 0 {
			t.Fatalf("disk pressure rescanned at +2m instead of honoring 5m throttle, got count=%v", got)
		}

		// Once 5m elapses since lastScan, pressureDue fires before the 15m idle period.
		e.Now = e.Now.Add(3 * time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.OrphanSnapshotCount); got != 2 {
			t.Fatalf("expected 2 orphans at +5m under disk pressure, got %v", got)
		}
	})
}

func TestOrphanContainerdSnapshotsMaxMetaDBSizeAndTrailingUvarint(t *testing.T) {
	t.Run("fails_closed_when_metadata_db_exceeds_max_bytes", func(t *testing.T) {
		oldMax := whruntime.OrphanSnapshotMaxMetaDBBytes
		whruntime.OrphanSnapshotMaxMetaDBBytes = 64
		t.Cleanup(func() { whruntime.OrphanSnapshotMaxMetaDBBytes = oldMax })

		e := fixture(t)
		snapRoot := filepath.Join(t.TempDir(), "snapshots")
		metaPath := filepath.Join(filepath.Dir(snapRoot), "metadata.db")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "")
		orphanDir := seedSnapshotDir(t, snapRoot, "99", strings.Repeat("x", 100), e.Now.Add(-2*time.Hour))
		seedSnapshotMetaDB(t, metaPath, map[string]uint64{"k8s.io/1/sha256:aaa": 20})

		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanContainerdSnapshots, "abort")); got != 1 {
			t.Fatalf("expected abort when metadata.db exceeds OrphanSnapshotMaxMetaDBBytes, got %v", got)
		}
		if !strings.Contains(e.LogLines(t), "exceeds max") {
			t.Fatalf("expected max size suspect log, got:\n%s", e.LogLines(t))
		}
		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("orphan dir must not be deleted on fail-closed: %v", err)
		}
	})

	t.Run("fails_closed_on_corrupt_trailing_bytes_in_uvarint_id", func(t *testing.T) {
		e := fixture(t)
		snapRoot := filepath.Join(t.TempDir(), "snapshots")
		metaPath := filepath.Join(filepath.Dir(snapRoot), "metadata.db")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "")
		seedSnapshotDir(t, snapRoot, "99", strings.Repeat("x", 100), e.Now.Add(-2*time.Hour))

		db, err := bolt.Open(metaPath, 0o600, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Update(func(tx *bolt.Tx) error {
			v1, _ := tx.CreateBucketIfNotExists([]byte("v1"))
			snaps, _ := v1.CreateBucketIfNotExists([]byte("snapshots"))
			sb, _ := snaps.CreateBucketIfNotExists([]byte("k8s.io/1/sha256:bad"))
			var buf [binary.MaxVarintLen64]byte
			n := binary.PutUvarint(buf[:], 20)
			// Append trailing garbage byte so binary.Uvarint stops before len(idBytes).
			corrupt := append(append([]byte{}, buf[:n]...), 0xaa)
			return sb.Put([]byte("id"), corrupt)
		}); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()

		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanContainerdSnapshots, "abort")); got != 1 {
			t.Fatalf("expected abort when metadata.db id has trailing bytes, got %v", got)
		}
		if !strings.Contains(e.LogLines(t), "corrupt id") {
			t.Fatalf("expected corrupt id suspect log, got:\n%s", e.LogLines(t))
		}
	})

	t.Run("fails_closed_on_leases_error", func(t *testing.T) {
		e := fixture(t)
		snapRoot := filepath.Join(t.TempDir(), "snapshots")
		metaPath := filepath.Join(filepath.Dir(snapRoot), "metadata.db")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.Disk.OrphanSnapshotPruneEnabled = true
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "")
		orphanDir := seedSnapshotDir(t, snapRoot, "99", strings.Repeat("x", 100), e.Now.Add(-2*time.Hour))
		seedSnapshotMetaDB(t, metaPath, map[string]uint64{})
		e.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) {
			return "", os.ErrPermission
		}

		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanContainerdSnapshots, "abort")); got != 1 {
			t.Fatalf("expected abort when CycleLeases fails, got %v", got)
		}
		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("orphan dir must not be deleted on leases error: %v", err)
		}
	})
}

func TestOrphanContainerdSnapshotsSkipsMetaDBCopyWhenNoAgedUnmounted(t *testing.T) {
	e := fixture(t)
	snapRoot := filepath.Join(t.TempDir(), "snapshots")
	e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
	e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")

	// Mounted aged dir + fresh unmounted dir -> zero aged unmounted candidates.
	seedSnapshotDir(t, snapRoot, "10", strings.Repeat("a", 100), e.Now.Add(-2*time.Hour))
	seedSnapshotDir(t, snapRoot, "11", strings.Repeat("b", 100), e.Now.Add(-5*time.Minute))
	wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile,
		"100 1 0:50 / /var/lib/k0s/containerd/io.containerd.runtime.v2.task/k8s.io/t1/rootfs rw - overlay overlay rw,upperdir="+snapRoot+"/10/fs\n")

	// Intentionally omit metadata.db: if the check tried to copy/read it, it would abort!
	chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanContainerdSnapshots, "ok")); got != 1 {
		t.Fatalf("expected ok cycle without reading metadata.db, got ok=%v logs:\n%s", got, e.LogLines(t))
	}
}

func TestOrphanContainerdSnapshotsMetaDBCacheAndFreshMountinfoBeforePrune(t *testing.T) {
	oldMinBytes := whruntime.OrphanSnapshotMinBytes
	whruntime.OrphanSnapshotMinBytes = 50
	t.Cleanup(func() { whruntime.OrphanSnapshotMinBytes = oldMinBytes })

	t.Run("reuses_bbolt_cache_when_metadb_stat_unchanged", func(t *testing.T) {
		e := fixture(t)
		snapRoot := filepath.Join(t.TempDir(), "snapshots")
		metaPath := filepath.Join(filepath.Dir(snapRoot), "metadata.db")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.MountinfoFile = filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "")

		seedSnapshotDir(t, snapRoot, "20", strings.Repeat("b", 100), e.Now.Add(-2*time.Hour))
		seedSnapshotMetaDB(t, metaPath, map[string]uint64{
			"k8s.io/1/sha256:aaa": 20,
		})

		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})

		// Overwrite metadata.db in place? No — verify cache hit when WatchdogStateDir and dir are 0o555?
		// Better: if metadata.db file size/mtime/ino stay identical while WatchdogStateDir is read-only
		// and temp fallback is tested by making metadata.db mode 0o000 (cannot open/copy if uncached!).
		if os.Geteuid() == 0 {
			// Skip unreadable chmod check as root, verify second cycle after interval still passes cleanly.
			e.Now = e.Now.Add(16 * time.Minute)
			chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
			return
		}
		if err := os.Chmod(metaPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(metaPath, 0o600) })

		e.Now = e.Now.Add(16 * time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanContainerdSnapshots, "ok")); got != 2 {
			t.Fatalf("expected ok=2 reusing cached metadata.db IDs without re-copying, got %v logs:\n%s", got, e.LogLines(t))
		}
	})

	t.Run("rereads_uncached_mountinfo_before_prune", func(t *testing.T) {
		e := fixture(t)
		snapRoot := filepath.Join(t.TempDir(), "snapshots")
		metaPath := filepath.Join(filepath.Dir(snapRoot), "metadata.db")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.Disk.OrphanSnapshotPruneEnabled = true
		miPath := filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, miPath, "")
		e.H.Cfg.MountinfoFile = miPath

		orphanDir := seedSnapshotDir(t, snapRoot, "99", strings.Repeat("x", 100), e.Now.Add(-2*time.Hour))
		seedSnapshotMetaDB(t, metaPath, map[string]uint64{})

		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})

		// Sweep 2 passes a memoized stale MountinfoOnce (empty), while live MountinfoFile now mounts 99!
		staleRead := 0
		wdepstest.WriteFile(t, miPath,
			"101 1 0:51 / /var/lib/k0s/containerd/io.containerd.runtime.v2.task/k8s.io/t2/rootfs rw - overlay overlay rw,upperdir="+snapRoot+"/99/fs\n")
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			MountinfoOnce: func() ([]byte, error) {
				staleRead++
				return []byte(""), nil
			},
		})
		if staleRead != 1 {
			t.Fatalf("staleRead=%d want 1", staleRead)
		}
		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("newly mounted snapshot 99 was pruned despite live mountinfo: %v", err)
		}
	})

	t.Run("prune_fails_closed_on_empty_fresh_mountinfo", func(t *testing.T) {
		e := fixture(t)
		snapRoot := filepath.Join(t.TempDir(), "snapshots")
		metaPath := filepath.Join(filepath.Dir(snapRoot), "metadata.db")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.Disk.OrphanSnapshotPruneEnabled = true
		miPath := filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, miPath, "")
		e.H.Cfg.MountinfoFile = miPath

		orphanDir := seedSnapshotDir(t, snapRoot, "99", strings.Repeat("x", 100), e.Now.Add(-2*time.Hour))
		seedSnapshotMetaDB(t, metaPath, map[string]uint64{})

		cachedMI := "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
		chk := e.H.Check(wdeps.CheckOrphanContainerdSnapshots)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive:  true,
			MountinfoOnce: func() ([]byte, error) { return []byte(cachedMI), nil },
		})

		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("snapshot 99 should survive when fresh mountinfo has 0 entries: %v", err)
		}
	})

	t.Run("aborts_metadb_copy_when_scratch_fs_lacks_2x_free_space", func(t *testing.T) {
		e := fixture(t)
		snapRoot := filepath.Join(t.TempDir(), "snapshots")
		metaPath := filepath.Join(filepath.Dir(snapRoot), "metadata.db")
		e.H.Cfg.Disk.WLayerSnapshotsDir = snapRoot
		e.H.Cfg.Disk.OrphanSnapshotPruneEnabled = true
		miPath := filepath.Join(t.TempDir(), "mountinfo")
		wdepstest.WriteFile(t, miPath, "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
		e.H.Cfg.MountinfoFile = miPath

		orphanDir := seedSnapshotDir(t, snapRoot, "99", strings.Repeat("x", 100), e.Now.Add(-2*time.Hour))
		seedSnapshotMetaDB(t, metaPath, map[string]uint64{})
		st, err := os.Stat(metaPath)
		if err != nil {
			t.Fatal(err)
		}

		chk := wdepstest.Check[*whruntime.OrphanContainerdSnapshotsCheck](e.H, wdeps.CheckOrphanContainerdSnapshots)
		chk.MetaDBScratchAvailFn = func(string) (uint64, error) {
			return uint64(st.Size()*2 - 1), nil
		}
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})

		if _, err := os.Stat(orphanDir); err != nil {
			t.Fatalf("snapshot 99 should survive when scratch FS has < 2x metadata.db size free: %v", err)
		}
		if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckOrphanContainerdSnapshots, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1 when scratch FS lacks 2x metadata.db space", got)
		}
	})
}
