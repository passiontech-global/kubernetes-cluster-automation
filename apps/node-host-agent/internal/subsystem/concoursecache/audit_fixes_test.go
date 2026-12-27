// audit_fixes_test.go — regression tests for Wave 1 concoursecache audit fixes:
// bounded filesDeleted label cardinality, DiskCrit NodeDepsLockAge >= 30m floor,
// same-device bind-mount refusal + ctx cancellation in subtree deletion,
// stuck .trash-* gauge/slow-scan stability, active bun single-walk, and noatime
// go-mod fallback.
package concoursecache

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestFilesDeletedLabelsCanonicalized(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("canonlbl"))

	// Untrusted 0777 go-build-<tag> dir with an expired file.
	goBuildTag := filepath.Join(sc, "go-build-evil-unbounded-tag-999")
	ccFile(t, filepath.Join(goBuildTag, "00", "deadbeef"), 4096, 5*24*time.Hour)

	// Untrusted 0777 bundle/ruby/<abi>/cache dir with an expired .gem file.
	bundleCache := filepath.Join(sc, "bundle", "ruby", "3.3.0-evil-abi", "cache")
	ccFile(t, filepath.Join(bundleCache, "old.gem"), 4096, 30*24*time.Hour)

	reg := prometheus.NewRegistry()
	p, err := New(Config{OwnerUID: -1, OwnerGID: -1}, reg)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep failed: %v", err)
	}

	if got := testutil.ToFloat64(p.filesDeleted.WithLabelValues("go-build")); got < 1 {
		t.Fatalf("filesDeleted{bucket=go-build} = %v, want >= 1", got)
	}
	if got := testutil.ToFloat64(p.filesDeleted.WithLabelValues("bundle")); got < 1 {
		t.Fatalf("filesDeleted{bucket=bundle} = %v, want >= 1", got)
	}

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather failed: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "node_host_agent_concourse_cache_files_deleted_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "bucket" {
					v := lp.GetValue()
					if v != canonicalFilesDeletedBucket(v) {
						t.Fatalf("unbounded filesDeleted bucket label emitted: %q", v)
					}
				}
			}
		}
	}
}

func TestDiskCritPreservesNodeDepsLockAgeFloor(t *testing.T) {
	var cfg Config
	cfg.applyDefaults()

	effHigh := applyPressureLimits(cfg, false)
	if effHigh.NodeDepsLockAge < 30*time.Minute {
		t.Fatalf("DiskHigh NodeDepsLockAge = %v, want >= 30m", effHigh.NodeDepsLockAge)
	}
	effCrit := applyPressureLimits(cfg, true)
	if effCrit.NodeDepsLockAge < 30*time.Minute {
		t.Fatalf("DiskCrit NodeDepsLockAge = %v, want >= 30m", effCrit.NodeDepsLockAge)
	}

	// End-to-end DiskCrit sweep must preserve a 20m-old staging dir & lock file
	// while removing a 40m-old stale lock/staging dir.
	ccNoPerms(t)
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("critlock"))
	nd := filepath.Join(sc, "node-deps")
	activeLock := ccFile(t, filepath.Join(nd, "build.lock"), 64, 20*time.Minute)
	activeStage := filepath.Join(nd, "abc.tmp-123")
	ccFile(t, filepath.Join(activeStage, "pkg.json"), 64, 20*time.Minute)
	ccDir(t, activeStage, 20*time.Minute)
	staleLock := ccFile(t, filepath.Join(nd, "stale.lock"), 64, 40*time.Minute)

	p := ccPruner(t, func(c *Config) {
		c.statfsFn = func(_ string, st *syscall.Statfs_t) error {
			st.Blocks = 100
			st.Bavail = 10 // 90% used -> DiskCrit
			return nil
		}
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep failed: %v", err)
	}
	ccPresent(t, activeLock)
	ccPresent(t, activeStage)
	ccMissing(t, staleLock)
}

func TestRemoveSubtreeOneFSRejectsSameDeviceBindMountAndHonorsCtx(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "cache-entry")
	nestedMount := filepath.Join(target, "sub", "bindmnt")
	keepFile := filepath.Join(nestedMount, "precious.txt")
	if err := os.MkdirAll(nestedMount, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keepFile, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}

	resolvedMount, err := filepath.EvalSymlinks(nestedMount)
	if err != nil {
		t.Fatal(err)
	}
	mountsFile := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(mountsFile, []byte("/dev/sda1 "+resolvedMount+" ext4 rw 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	parent, err := openDirRootNoSymlink(base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Close() }()
	parentDev, ok := rootDevID(parent)
	if !ok {
		t.Fatal("rootDevID failed")
	}

	rmErr := removeSubtreeOneFS(context.Background(), parent, "cache-entry", subtreeRemoveOpts{
		parentDev:        parentDev,
		requireParentDev: true,
		allowChmod:       true,
		mountsFile:       mountsFile,
	})
	if !errors.Is(rmErr, errCrossDeviceMount) {
		t.Fatalf("removeSubtreeOneFS with same-device bind mount err=%v, want errCrossDeviceMount", rmErr)
	}
	ccPresent(t, keepFile)

	// Cancelled ctx aborts before deleting subtree.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if cerr := removeTreeRootCtx(ctx, parent, "cache-entry"); !errors.Is(cerr, context.Canceled) {
		t.Fatalf("removeTreeRootCtx with cancelled ctx err=%v, want context.Canceled", cerr)
	}
	ccPresent(t, keepFile)
}

func TestRemoveTrashTreeGentleRejectsSameDeviceBindMountsAtTrashAncestors(t *testing.T) {
	cases := []struct {
		name     string
		mountRel string // relative to pvc dir
	}{
		{name: "bind_at_trash_root", mountRel: ".trash-1"},
		{name: "bind_at_top_dir", mountRel: ".trash-1/overlays"},
		{name: "bind_at_live_dir", mountRel: ".trash-1/overlays/live"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pvcDir := t.TempDir()
			trashDir := filepath.Join(pvcDir, ".trash-1")
			liveDir := filepath.Join(trashDir, "overlays", "live")
			liveFile := filepath.Join(liveDir, "precious.txt")
			liveChildDir := filepath.Join(liveDir, "sub", "nested.txt")
			if err := os.MkdirAll(filepath.Dir(liveChildDir), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(liveFile, []byte("keep-file"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(liveChildDir, []byte("keep-dir"), 0o644); err != nil {
				t.Fatal(err)
			}

			mountPath := filepath.Join(pvcDir, filepath.FromSlash(tc.mountRel))
			resolvedMount, err := filepath.EvalSymlinks(mountPath)
			if err != nil {
				t.Fatal(err)
			}
			resolvedPVC, err := filepath.EvalSymlinks(pvcDir)
			if err != nil {
				t.Fatal(err)
			}
			mountsFile := filepath.Join(t.TempDir(), "mounts")
			// Include parent PVC mount (must NOT trigger) + same-device bind mount inside trash.
			mountsContent := "/dev/sda1 " + resolvedPVC + " ext4 rw 0 0\n" +
				"/dev/sda1 " + resolvedMount + " ext4 rw 0 0\n"
			if err := os.WriteFile(mountsFile, []byte(mountsContent), 0o644); err != nil {
				t.Fatal(err)
			}

			pvcRoot, err := openDirRootNoSymlink(pvcDir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = pvcRoot.Close() }()
			trashRoot, err := openSubRootNoSymlink(pvcRoot, ".trash-1")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = trashRoot.Close() }()
			pvcDev, ok := rootDevID(pvcRoot)
			if !ok {
				t.Fatal("rootDevID failed")
			}

			err = removeTrashTreeGentleWithMounts(context.Background(), pvcRoot, trashRoot, ".trash-1", pvcDev, nil, mountsFile)
			if !errors.Is(err, errCrossDeviceMount) {
				t.Fatalf("removeTrashTreeGentleWithMounts(%s) err=%v, want errCrossDeviceMount", tc.mountRel, err)
			}
			ccPresent(t, liveFile)
			ccPresent(t, liveChildDir)

			// Also verify checkSubtreeBindMounts rejects ancestor mountpoints
			// strictly between rootName and a deeper child rel (both file and dir).
			if cerr := checkSubtreeBindMounts(pvcRoot, ".trash-1/overlays/live/precious.txt", mountsFile); !errors.Is(cerr, errCrossDeviceMount) {
				t.Fatalf("checkSubtreeBindMounts ancestor (%s) err=%v, want errCrossDeviceMount", tc.mountRel, cerr)
			}
		})
	}
}

func TestStuckTrashDoesNotZeroBaggageclaimOrForceSlowScanEverySweep(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	pvc := filepath.Join(root, ccPVCName("stucktr"))
	sc := filepath.Join(pvc, "shared-cache")
	if err := os.MkdirAll(sc, 0o755); err != nil {
		t.Fatal(err)
	}
	ccFile(t, filepath.Join(pvc, "overlays", "layer1", "blob"), 8192, time.Hour)

	// A .trash-* dir newer than TrashMinAge remains pending (simulating a
	// stuck/unremovable trash dir across consecutive SweepTrash ticks).
	trashDir := filepath.Join(pvc, ".trash-stuck")
	ccFile(t, filepath.Join(trashDir, "junk"), 4096, time.Second)

	p := ccPruner(t, func(c *Config) {
		c.TrashMinAge = 24 * time.Hour // stays pending across ticks
		c.SlowScanInterval = time.Hour
	})

	// First SweepTrash observes the NEW .trash-stuck -> zeroes baggageclaimBytes once.
	if err := p.SweepTrash(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	genAfterFirstTrash := p.trashGen.Load()

	// Next Sweep populates baggageclaimBytes and marks lastSlowScan.
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	bcAfterSweep := testutil.ToFloat64(p.baggageclaimBytes)
	if bcAfterSweep <= 0 {
		t.Fatalf("baggageclaimBytes = %v, want > 0 after Sweep", bcAfterSweep)
	}

	// Second SweepTrash sees the SAME stuck .trash-stuck -> must NOT zero
	// baggageclaimBytes, bump trashGen, or clear lastSlowScan.
	if err := p.SweepTrash(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(p.baggageclaimBytes); got != bcAfterSweep {
		t.Fatalf("baggageclaimBytes = %v after repeated stuck SweepTrash, want preserved %v", got, bcAfterSweep)
	}
	if got := p.trashGen.Load(); got != genAfterFirstTrash {
		t.Fatalf("trashGen bumped on stuck .trash-* retry: %d -> %d", genAfterFirstTrash, got)
	}
	p.slowScanMu.Lock()
	ls := p.lastSlowScan
	p.slowScanMu.Unlock()
	if ls.IsZero() {
		t.Fatal("lastSlowScan was cleared by stuck .trash-* retry, forcing slow scan every 15m")
	}
}

func TestActiveBunSingleWalk(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("bunwalk"))
	bunDir := filepath.Join(sc, "bun")
	ccFile(t, filepath.Join(bunDir, "pkg@1.0.0@@@1", "index.js"), 4096, 30*24*time.Hour)
	leasePath := filepath.Join(bunDir, bunInstallLeaseName)
	lease, err := os.OpenFile(leasePath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Close() }()
	if err := syscall.Flock(int(lease.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Flock(int(lease.Fd()), syscall.LOCK_UN) }()

	scRoot, err := openDirRootNoSymlink(sc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = scRoot.Close() }()

	p := ccPruner(t, nil)
	// Fast sweep (!doSlowScan): returns (0, false) with zero walks.
	if sz, ok := p.pruneBunRoot(context.Background(), scRoot, p.cfg, false, logger()); ok || sz != 0 {
		t.Fatalf("fast sweep active bun = (%d, %v), want (0, false)", sz, ok)
	}
	// Slow sweep (doSlowScan): walks once and returns (sz > 0, true) so
	// summarizePartitionUsageRoot records bun without re-walking it.
	if sz, ok := p.pruneBunRoot(context.Background(), scRoot, p.cfg, true, logger()); !ok || sz == 0 {
		t.Fatalf("slow sweep active bun = (%d, %v), want (>0, true)", sz, ok)
	}
}

func TestGoModEntryLastUsedTimeNoatimeFallback(t *testing.T) {
	base := time.Unix(1760000000, 0)
	mtime := base.Add(-5 * time.Hour)
	recentAtime := base.Add(-10 * time.Minute)
	ctime := base.Add(-2 * time.Hour)

	// Advancing atime wins.
	got, adv := entryLastUsedTimeForFS(mtime, recentAtime, ctime)
	if !got.Equal(recentAtime) || !adv {
		t.Fatalf("advancing atime = (%v, %v), want (%v, true)", got, adv, recentAtime)
	}

	// Non-advancing atime (noatime: atime <= mtime): falls back to mtime.
	got, adv = entryLastUsedTimeForFS(mtime, mtime, ctime)
	if !got.Equal(mtime) || adv {
		t.Fatalf("noatime with valid mtime = (%v, %v), want (%v, false)", got, adv, mtime)
	}

	// Non-advancing atime with zero/epoch mtime: falls back to ctime.
	got, adv = entryLastUsedTimeForFS(time.Unix(0, 0), time.Unix(0, 0), ctime)
	if !got.Equal(ctime) || adv {
		t.Fatalf("noatime with epoch mtime = (%v, %v), want (%v, false)", got, adv, ctime)
	}
}
