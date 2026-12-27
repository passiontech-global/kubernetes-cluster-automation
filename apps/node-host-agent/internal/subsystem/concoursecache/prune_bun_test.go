package concoursecache

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestBunPrunerDefaultsPRHalfAndPressureEscalation(t *testing.T) {
	var cfg Config
	cfg.applyDefaults()
	if cfg.BunHighMark != 5<<30 || cfg.BunLowMark != 3<<30 {
		t.Fatalf("default bun marks = (%d, %d), want (5GiB, 3GiB)", cfg.BunHighMark, cfg.BunLowMark)
	}
	if cfg.BunMaxAge != 15*24*time.Hour || cfg.BunGraceAge != 15*time.Minute {
		t.Fatalf("default bun ages = (%v, %v), want (15d, 15m)", cfg.BunMaxAge, cfg.BunGraceAge)
	}

	prCfg := prPartitionLimits(cfg)
	if prCfg.BunHighMark != (5<<30)/2 || prCfg.BunLowMark != (3<<30)/2 {
		t.Fatalf("pr bun marks = (%d, %d), want (2.5GiB, 1.5GiB)", prCfg.BunHighMark, prCfg.BunLowMark)
	}

	pHigh := ccPruner(t, func(c *Config) { c.statfsFn = ccStatfs(76, 10) })
	effHigh := pHigh.escalatedLimits("/tmp", logger())
	if effHigh.BunHighMark != effHigh.BunLowMark || effHigh.BunMaxAge != (15*24*time.Hour)/2 {
		t.Fatalf("DiskHigh bun = (high=%d low=%d age=%v)", effHigh.BunHighMark, effHigh.BunLowMark, effHigh.BunMaxAge)
	}

	pCrit := ccPruner(t, func(c *Config) { c.statfsFn = ccStatfs(86, 10) })
	effCrit := pCrit.escalatedLimits("/tmp", logger())
	if effCrit.BunHighMark != effCrit.BunLowMark || effCrit.BunMaxAge != ccCritFloorAge || effCrit.BunGraceAge != ccBunGraceCritFloor {
		t.Fatalf("DiskCrit bun = (high=%d low=%d age=%v grace=%v)",
			effCrit.BunHighMark, effCrit.BunLowMark, effCrit.BunMaxAge, effCrit.BunGraceAge)
	}
}

func TestBunPrunerLayoutSymlinksTmpBunxRuntimeAndExt4DirAccounting(t *testing.T) {
	root := t.TempDir()
	pvc := ccPVCName("bun")
	sc := mkSharedCache(t, root, pvc)
	bunDir := filepath.Join(sc, "bun")

	// Unscoped packages + companion container-path symlinks.
	oldPkgDir := filepath.Join(bunDir, "oldpkg@1.0.0@@@1")
	ccFile(t, filepath.Join(oldPkgDir, "index.js"), 64*1024, 5*time.Hour)
	ccDir(t, oldPkgDir, 5*time.Hour)
	oldSym := filepath.Join(bunDir, "oldpkg", "1.0.0@@@1")
	if err := os.MkdirAll(filepath.Dir(oldSym), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/shared-cache/bun/oldpkg@1.0.0@@@1", oldSym); err != nil {
		t.Fatal(err)
	}

	// Fresh unscoped package within 15m grace -> must survive even over cap.
	newPkgDir := filepath.Join(bunDir, "newpkg@2.0.0@@@1")
	ccFile(t, filepath.Join(newPkgDir, "index.js"), 64*1024, 2*time.Minute)
	ccDir(t, newPkgDir, 2*time.Minute)
	newSym := filepath.Join(bunDir, "newpkg", "2.0.0@@@1")
	if err := os.MkdirAll(filepath.Dir(newSym), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/shared-cache/bun/newpkg@2.0.0@@@1", newSym); err != nil {
		t.Fatal(err)
	}

	// Scoped packages: older @acme/ui (evicted + companion symlink + empty @acme/ui dir),
	// newer @acme/core (kept, preserving @acme/).
	oldScopedPkg := filepath.Join(bunDir, "@acme", "ui@1.0.0@@@1")
	ccFile(t, filepath.Join(oldScopedPkg, "ui.js"), 64*1024, 4*time.Hour)
	ccDir(t, oldScopedPkg, 4*time.Hour)
	oldScopedSym := filepath.Join(bunDir, "@acme", "ui", "1.0.0@@@1")
	if err := os.MkdirAll(filepath.Dir(oldScopedSym), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/shared-cache/bun/@acme/ui@1.0.0@@@1", oldScopedSym); err != nil {
		t.Fatal(err)
	}

	keepScopedPkg := filepath.Join(bunDir, "@acme", "core@2.0.0@@@1")
	ccFile(t, filepath.Join(keepScopedPkg, "core.js"), 32*1024, 30*time.Minute)
	ccDir(t, keepScopedPkg, 30*time.Minute)
	keepScopedSym := filepath.Join(bunDir, "@acme", "core", "2.0.0@@@1")
	if err := os.MkdirAll(filepath.Dir(keepScopedSym), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/shared-cache/bun/@acme/core@2.0.0@@@1", keepScopedSym); err != nil {
		t.Fatal(err)
	}

	// Tarball SHA dir (oldest -> evicted).
	tarballDir := filepath.Join(bunDir, "@T@sha512-abcdef@@@1")
	ccFile(t, filepath.Join(tarballDir, "pkg.json"), 64*1024, 6*time.Hour)
	ccDir(t, tarballDir, 6*time.Hour)

	// .tmp staging dir: dir itself must survive, fresh file survives, stale dir removed.
	tmpKeep := ccFile(t, filepath.Join(bunDir, ".tmp", "inflight.tgz"), 4096, 5*time.Minute)
	tmpStale := filepath.Join(bunDir, ".tmp", "crashed-extract")
	ccFile(t, filepath.Join(tmpStale, "part"), 4096, 2*time.Hour)
	ccDir(t, tmpStale, 2*time.Hour)

	// .bunx-0: active tool@latest + lock stays, orphan lock >61m removed.
	bunxActiveDir := filepath.Join(bunDir, ".bunx-0", "tool@latest")
	ccFile(t, filepath.Join(bunxActiveDir, "bin.js"), 4096, 20*time.Minute)
	ccDir(t, bunxActiveDir, 20*time.Minute)
	bunxActiveLock := ccFile(t, filepath.Join(bunDir, ".bunx-0", "tool@latest.lock"), 0, 5*time.Minute)
	bunxOrphanLock := ccFile(t, filepath.Join(bunDir, ".bunx-0", "dead@latest.lock"), 0, 2*time.Hour)

	// Cached Bun runtime binaries: newest (v1.4.5) protected, older (v1.4.4) trimmed.
	oldRuntime := ccFile(t, filepath.Join(bunDir, "bun-linux-x64-musl-v1.4.4"), 64*1024, 3*time.Hour)
	keepRuntime := ccFile(t, filepath.Join(bunDir, "bun-linux-x64-musl-v1.4.5"), 64*1024, 2*time.Hour)

	// Registry metadata *.npm file (old -> trimmed under cap).
	oldNPM := ccFile(t, filepath.Join(bunDir, "01b3033f1e6a383a.npm"), 32*1024, 4*time.Hour)

	// Sum exact disk usage (file blocks + directory/symlink blocks) of every
	// surviving entry so the cap is invariant across tmpfs, btrfs, xfs, and ext4.
	ctx := context.Background()
	keepSz := ccEntryBytes(t, bunDir) +
		int64(diskUsage(ctx, newPkgDir)) +
		ccEntryBytes(t, filepath.Dir(newSym)) +
		ccEntryBytes(t, newSym) +
		ccEntryBytes(t, filepath.Join(bunDir, "@acme")) +
		int64(diskUsage(ctx, keepScopedPkg)) +
		ccEntryBytes(t, filepath.Dir(keepScopedSym)) +
		ccEntryBytes(t, keepScopedSym) +
		ccEntryBytes(t, filepath.Join(bunDir, ".tmp")) +
		ccEntryBytes(t, tmpKeep) +
		ccEntryBytes(t, filepath.Join(bunDir, ".bunx-0")) +
		int64(diskUsage(ctx, bunxActiveDir)) +
		ccEntryBytes(t, bunxActiveLock) +
		ccEntryBytes(t, keepRuntime)
	totalBefore := int64(diskUsage(ctx, bunDir))
	if totalBefore <= keepSz {
		t.Fatalf("test setup expected totalBefore (%d) > keepSz (%d)", totalBefore, keepSz)
	}

	p := ccPruner(t, func(c *Config) {
		c.BunHighMark = keepSz
		c.BunLowMark = keepSz
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep failed: %v", err)
	}

	ccMissing(t, oldPkgDir)
	ccSymlinkMissing(t, oldSym)
	ccMissing(t, filepath.Join(bunDir, "oldpkg"))
	ccMissing(t, oldScopedPkg)
	ccSymlinkMissing(t, oldScopedSym)
	ccMissing(t, filepath.Join(bunDir, "@acme", "ui"))
	ccMissing(t, tarballDir)
	ccMissing(t, tmpStale)
	ccMissing(t, bunxOrphanLock)
	ccMissing(t, oldRuntime)
	ccMissing(t, oldNPM)

	ccPresent(t, newPkgDir)
	ccSymlinkPresent(t, newSym)
	ccPresent(t, keepScopedPkg)
	ccSymlinkPresent(t, keepScopedSym)
	ccPresent(t, filepath.Join(bunDir, ".tmp"))
	ccPresent(t, tmpKeep)
	ccPresent(t, bunxActiveDir)
	ccPresent(t, bunxActiveLock)
	ccPresent(t, keepRuntime)

	wantBytes := float64(diskUsage(context.Background(), bunDir))
	gotBytes := testutil.ToFloat64(p.sharedCacheBucketBytes.WithLabelValues("bun"))
	if gotBytes != wantBytes {
		t.Fatalf("sharedCacheBucketBytes{bucket=bun} = %v, want exact post-prune diskUsage %v", gotBytes, wantBytes)
	}
}

func TestBunPrunerAgePrunesAllScopedAndCollapsesParentAndDanglingSymlink(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("bun-age"))
	bunDir := filepath.Join(sc, "bun")

	// Scoped package aged past 15d -> deleted, companion symlink deleted, @dead/pkg and @dead collapse.
	agedScoped := filepath.Join(bunDir, "@dead", "ui@1.0.0@@@1")
	ccFile(t, filepath.Join(agedScoped, "index.js"), 4096, 20*24*time.Hour)
	ccDir(t, agedScoped, 20*24*time.Hour)
	agedSym := filepath.Join(bunDir, "@dead", "ui", "1.0.0@@@1")
	if err := os.MkdirAll(filepath.Dir(agedSym), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/shared-cache/bun/@dead/ui@1.0.0@@@1", agedSym); err != nil {
		t.Fatal(err)
	}

	// Dangling unscoped symlink aged >5m -> unlinked + ghost dir collapsed.
	ghostSym := filepath.Join(bunDir, "ghost", "0.1.0@@@1")
	if err := os.MkdirAll(filepath.Dir(ghostSym), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/shared-cache/bun/ghost@0.1.0@@@1", ghostSym); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	p := ccPruner(t, nil)
	// Advance clock by 10m so symlink mtime (now) exceeds ccCritFloorAge (5m) while still within 15d.
	p.cfg.Clock.Set(func() time.Time { return now.Add(10 * time.Minute) })

	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep failed: %v", err)
	}

	ccMissing(t, agedScoped)
	ccSymlinkMissing(t, agedSym)
	ccMissing(t, filepath.Join(bunDir, "@dead"))
	ccSymlinkMissing(t, ghostSym)
	ccMissing(t, filepath.Join(bunDir, "ghost"))

	wantBytes := float64(diskUsage(context.Background(), bunDir))
	gotBytes := testutil.ToFloat64(p.sharedCacheBucketBytes.WithLabelValues("bun"))
	if gotBytes != wantBytes {
		t.Fatalf("sharedCacheBucketBytes{bucket=bun} = %v, want %v", gotBytes, wantBytes)
	}
}

func ccSymlinkPresent(t *testing.T, p string) {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("%s symlink missing: %v", p, err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("%s is not a symlink", p)
	}
}

func TestCollapseEmptyBunAncestorsAndDirsCreditsDirBlocks(t *testing.T) {
	bunDir := t.TempDir()
	for _, rel := range []string{
		"oldpkg",
		filepath.Join("@acme", "ui"),
		filepath.Join("@acme", "core"),
		filepath.Join("@dead", "pkg"),
	} {
		if err := os.MkdirAll(filepath.Join(bunDir, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ccFile(t, filepath.Join(bunDir, "@acme", "core", "2.0.0@@@1"), 0, time.Minute)

	bunRoot, err := os.OpenRoot(bunDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bunRoot.Close() }()

	emptyDirBlocks := map[string]uint64{
		"oldpkg":     4096,
		"@acme/ui":   4096,
		"@acme/core": 4096,
		"@acme":      4096,
		"@dead/pkg":  4096,
		"@dead":      4096,
	}

	if freed := collapseEmptyBunAncestors(bunRoot, "oldpkg/1.0.0@@@1", emptyDirBlocks); freed != 4096 {
		t.Fatalf("collapseEmptyBunAncestors(oldpkg) = %d, want 4096", freed)
	}
	ccMissing(t, filepath.Join(bunDir, "oldpkg"))

	// @acme/ui collapses while @acme stays intact because @acme/core still has a file.
	if freed := collapseEmptyBunAncestors(bunRoot, "@acme/ui/1.0.0@@@1", emptyDirBlocks); freed != 4096 {
		t.Fatalf("collapseEmptyBunAncestors(@acme/ui) = %d, want 4096", freed)
	}
	ccMissing(t, filepath.Join(bunDir, "@acme", "ui"))
	ccPresent(t, filepath.Join(bunDir, "@acme", "core"))

	totalBytes := uint64(3 * 4096)
	if freed := collapseEmptyBunDirs(context.Background(), bunRoot, emptyDirBlocks, &totalBytes); freed != 2*4096 {
		t.Fatalf("collapseEmptyBunDirs(@dead) = %d, want %d", freed, 2*4096)
	}
	if totalBytes != 4096 {
		t.Fatalf("totalBytes after collapse = %d, want 4096", totalBytes)
	}
	ccMissing(t, filepath.Join(bunDir, "@dead"))
}

func ccEntryBytes(t *testing.T, p string) int64 {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatalf("Lstat(%s): %v", p, err)
	}
	return int64(entryBlocks(fi))
}

func ccSymlinkMissing(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("%s symlink still exists (err=%v)", p, err)
	}
}

// TestBunPrunerKeepsHardlinkedPackages pins the shared-cache trim race: bun
// installs hardlink straight out of BUN_INSTALL_CACHE_DIR, so a package whose
// files are hard-linked into a live node_modules (nlink > 1) must survive both
// age pruning and the LRU cap. Deleting it mid-install failed pr-verify 412
// with "ENOENT ... failed to link package:" on every resolved package.
func TestBunPrunerKeepsHardlinkedPackages(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("bun"))
	bunDir := filepath.Join(sc, "bun")

	// In-use unscoped package: two files, one hard-linked (an install in flight).
	linkedPkg := filepath.Join(bunDir, "linked@1.0.0@@@1")
	ccFile(t, filepath.Join(linkedPkg, "index.js"), 32*1024, 30*24*time.Hour)
	ccFile(t, filepath.Join(linkedPkg, "package.json"), 256, 30*24*time.Hour)
	live := filepath.Join(t.TempDir(), "node_modules-linked")
	if err := os.Link(filepath.Join(linkedPkg, "index.js"), live); err != nil {
		t.Fatalf("hardlink fixture: %v", err)
	}
	ccDir(t, linkedPkg, 30*24*time.Hour)

	// Plus an aged but unlinked package -> must still be pruned.
	freePkg := filepath.Join(bunDir, "free@1.0.0@@@1")
	ccFile(t, filepath.Join(freePkg, "index.js"), 32*1024, 30*24*time.Hour)
	ccDir(t, freePkg, 30*24*time.Hour)

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep failed: %v", err)
	}

	ccPresent(t, filepath.Join(linkedPkg, "index.js"))
	ccPresent(t, filepath.Join(linkedPkg, "package.json"))
	ccMissing(t, freePkg)

	// LRU path: force the cap below the surviving bytes and age past grace.
	p2 := ccPruner(t, func(c *Config) {
		c.BunHighMark = 1
		c.BunLowMark = 0
		c.BunGraceAge = 0
	})
	if err := p2.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep (LRU) failed: %v", err)
	}
	ccPresent(t, filepath.Join(linkedPkg, "index.js"))
}

// TestBunPrunerSkipsBucketUnderInstallLease pins the cold-entry hole: a package
// that the installer has resolved but not yet hard-linked has nlink == 1, so the
// nlink probe alone cannot protect it. While a build holds the install lease
// the whole bucket is off-limits.
func TestBunPrunerSkipsBucketUnderInstallLease(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("bun"))
	bunDir := filepath.Join(sc, "bun")

	coldPkg := filepath.Join(bunDir, "cold@1.0.0@@@1")
	ccFile(t, filepath.Join(coldPkg, "index.js"), 32*1024, 30*24*time.Hour)
	ccDir(t, coldPkg, 30*24*time.Hour)

	// A live installer holds LOCK_EX on the lease for the whole install.
	leasePath := filepath.Join(bunDir, bunInstallLeaseName)
	lease, err := os.OpenFile(leasePath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Close() }()
	if err := syscall.Flock(int(lease.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("lease lock: %v", err)
	}

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep failed: %v", err)
	}
	ccPresent(t, filepath.Join(coldPkg, "index.js"))

	// Released lease: the same sweep reclaims the aged package.
	if err := syscall.Flock(int(lease.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	p2 := ccPruner(t, nil)
	if err := p2.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep (lease released) failed: %v", err)
	}
	ccMissing(t, coldPkg)
}

func TestBunInstallActiveFIFODoesNotHang(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("bun-fifo"))
	bunDir := filepath.Join(sc, "bun")
	oldPkg := filepath.Join(bunDir, "old@1.0.0@@@1")
	ccFile(t, filepath.Join(oldPkg, "index.js"), 4096, 30*24*time.Hour)
	ccDir(t, oldPkg, 30*24*time.Hour)

	fifoPath := filepath.Join(bunDir, bunInstallLeaseName)
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	bunRoot, err := os.OpenRoot(bunDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bunRoot.Close() }()

	done := make(chan bool, 1)
	go func() {
		done <- bunInstallActive(bunRoot)
	}()
	select {
	case active := <-done:
		if active {
			t.Fatal("FIFO .install-lease must not report active")
		}
	case <-time.After(time.Second):
		t.Fatal("bunInstallActive blocked indefinitely on FIFO .install-lease (missing O_NONBLOCK)")
	}

	// End-to-end Sweep also finishes promptly and prunes aged packages.
	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep with FIFO .install-lease failed: %v", err)
	}
	ccMissing(t, oldPkg)
}

// TestBunPrunerDiskCritProtectsUnscopedPkgWithinGraceFloor verifies that under
// DiskCrit (where cfg.BunMaxAge collapses to 5m), unscoped top-level packages
// aged between 5m and 15m still respect the 15m bunMaxAge floor.
func TestBunPrunerDiskCritProtectsUnscopedPkgWithinGraceFloor(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("bun-crit-floor"))
	bunDir := filepath.Join(sc, "bun")

	recentUnscoped := filepath.Join(bunDir, "lodash@4.17.21@@@1")
	ccFile(t, filepath.Join(recentUnscoped, "index.js"), 4096, 10*time.Minute)
	ccDir(t, recentUnscoped, 10*time.Minute)

	staleUnscoped := filepath.Join(bunDir, "ancient@1.0.0@@@1")
	ccFile(t, filepath.Join(staleUnscoped, "index.js"), 4096, 20*time.Minute)
	ccDir(t, staleUnscoped, 20*time.Minute)

	p := ccPruner(t, func(cfg *Config) {
		cfg.BunMaxAge = 5 * time.Minute // simulates DiskCrit collapsed max age
		cfg.BunGraceAge = 15 * time.Minute
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep failed: %v", err)
	}
	ccPresent(t, filepath.Join(recentUnscoped, "index.js"))
	ccMissing(t, staleUnscoped)
}
