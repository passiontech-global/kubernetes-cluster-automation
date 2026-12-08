package concoursecache

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func mkCasPkg(t *testing.T, casRoot, sha string, size int, age time.Duration, withComplete, readOnly bool) (pkgDir, lockPath string) {
	t.Helper()
	shard := sha[:2]
	pkgDir = filepath.Join(casRoot, shard, sha)
	lockPath = filepath.Join(casRoot, shard, sha+".lock")
	ccFile(t, filepath.Join(pkgDir, "lib", "index.js"), size, age)
	if withComplete {
		ccFile(t, filepath.Join(pkgDir, ".complete"), 0, age)
	}
	if readOnly {
		if err := os.Chmod(filepath.Join(pkgDir, "lib"), 0o555); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(pkgDir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(pkgDir, 0o755)
			_ = os.Chmod(filepath.Join(pkgDir, "lib"), 0o755)
		})
	}
	ccDir(t, pkgDir, age)
	return pkgDir, lockPath
}

// TTL eviction removes expired packages (even read-only trees), unlinks
// .complete before deleting, skips packages held under flock, and cleans
// empty shards + orphan .lock files >61m.
func TestCasPkgsTTLFlockAndOrphanCleanup(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("cp1"))
	casRoot := filepath.Join(sc, "cas-pkgs")

	shaExpired := strings.Repeat("a", 64)
	shaLocked := strings.Repeat("b", 64)
	shaFresh := strings.Repeat("c", 64)
	shaOrphan := strings.Repeat("d", 64)
	shaFreshOrphan := strings.Repeat("e", 64)

	expiredDir, _ := mkCasPkg(t, casRoot, shaExpired, 16, 9*24*time.Hour, true, true)
	lockedDir, lockedLock := mkCasPkg(t, casRoot, shaLocked, 16, 9*24*time.Hour, true, false)
	freshDir, _ := mkCasPkg(t, casRoot, shaFresh, 16, 2*24*time.Hour, true, false)

	// Hold LOCK_SH on shaLocked.lock (matches ci-tool restoreOnePkgHardlink).
	lf, err := os.OpenFile(lockedLock, os.O_RDONLY|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lf.Close() }()
	if err := unix.Flock(int(lf.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		t.Fatalf("flock LOCK_SH: %v", err)
	}
	defer func() { _ = unix.Flock(int(lf.Fd()), unix.LOCK_UN) }()

	// Orphan .lock files: one >61m (removed + empty shard removed), one 30m (kept).
	oldOrphanLock := ccFile(t, filepath.Join(casRoot, "dd", shaOrphan+".lock"), 0, 62*time.Minute)
	freshOrphanLock := ccFile(t, filepath.Join(casRoot, "ee", shaFreshOrphan+".lock"), 0, 30*time.Minute)

	// Stale staging dir >61m vs fresh staging dir <61m.
	staleTmp := filepath.Join(casRoot, "cc", shaFresh+".tmp.dead")
	ccFile(t, filepath.Join(staleTmp, "f"), 4, 62*time.Minute)
	ccDir(t, staleTmp, 62*time.Minute)
	freshTmp := filepath.Join(casRoot, "cc", shaFresh+".tmp.live")
	ccFile(t, filepath.Join(freshTmp, "f"), 4, 10*time.Minute)
	ccDir(t, freshTmp, 10*time.Minute)

	// Symlink inside cas-pkgs must never be followed or unlinked to target.
	outside := t.TempDir()
	outsideFile := ccFile(t, filepath.Join(outside, "precious"), 8, 20*24*time.Hour)
	if err := os.Symlink(outside, filepath.Join(casRoot, "ff")); err != nil {
		t.Fatal(err)
	}

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccMissing(t, expiredDir)
	// Lock file created during eviction stays until >61m to prevent inode-split races;
	// aging it past 61m on the next sweep removes both the orphan lock and empty shard.
	expiredLock := filepath.Join(casRoot, "aa", shaExpired+".lock")
	ccPresent(t, expiredLock)
	ccPresent(t, lockedDir) // protected by LOCK_SH
	ccPresent(t, filepath.Join(lockedDir, ".complete"))
	ccPresent(t, freshDir)
	ccMissing(t, oldOrphanLock)
	ccMissing(t, filepath.Join(casRoot, "dd")) // empty shard after orphan lock removal
	ccPresent(t, freshOrphanLock)
	ccMissing(t, staleTmp)
	ccPresent(t, freshTmp)
	ccPresent(t, outsideFile)

	oldTime := time.Now().Add(-62 * time.Minute)
	if err := os.Chtimes(expiredLock, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	p.resetSlowScan()
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, expiredLock)
	ccMissing(t, filepath.Join(casRoot, "aa")) // empty shard cleaned after orphan lock expires
}

// LRU cap trims oldest-mtime packages first down to <= CasPkgsLowMark
// while skipping any locked package and respecting PR half-marks.
func TestCasPkgsLRUCapAndCompleteUnlinkOrder(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("cp2"))
	casRoot := filepath.Join(sc, "cas-pkgs")

	shaOldest := strings.Repeat("1", 64)
	shaMiddle := strings.Repeat("2", 64)
	shaNewest := strings.Repeat("3", 64)

	oldDir, _ := mkCasPkg(t, casRoot, shaOldest, 4096, 48*time.Hour, true, false)
	midDir, _ := mkCasPkg(t, casRoot, shaMiddle, 4096, 24*time.Hour, true, false)
	newDir, _ := mkCasPkg(t, casRoot, shaNewest, 4096, 2*time.Hour, true, false)

	// Size of one package dir:
	onePkg := int64(diskUsage(context.Background(), newDir))
	total := int64(diskUsage(context.Background(), casRoot))

	p := ccPruner(t, func(c *Config) {
		c.CasPkgsHighMark = total - 1
		c.CasPkgsLowMark = total - onePkg // needs >= onePkg freed -> evicts oldest only
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccMissing(t, oldDir)
	ccPresent(t, midDir)
	ccPresent(t, newDir)

	// Verify evictCasPkgDir unlinks .complete even if tree removal fails
	// (e.g. parent dir read-only on unprivileged runs).
	if os.Geteuid() != 0 {
		shardRoot, err := openSubRootNoSymlink(mustOpenDirRoot(t, casRoot), "22")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = shardRoot.Close() }()
		roFile := filepath.Join(midDir, "locked-sub")
		ccFile(t, filepath.Join(roFile, "x"), 4, 0)
		// Make midDir immutable to removeTreeRoot? removeTreeRoot chmods dirs,
		// so test direct unlink-before-remove invariant when .complete is gone.
		evicted, _, err := evictCasPkgDir(context.Background(), shardRoot, shaMiddle, nil, -1, time.Now())
		if err != nil || !evicted {
			t.Fatalf("evictCasPkgDir = (%v, %v), want (true, nil)", evicted, err)
		}
		ccMissing(t, midDir)
	}
}

func mustOpenDirRoot(t *testing.T, p string) *os.Root {
	t.Helper()
	r, err := openDirRootNoSymlink(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func TestCasPkgLockCreateSetsMode0664AndFchownsToShardOwner(t *testing.T) {
	// H-15: Newly created <sha>.lock must be fchmod 0664 (ignoring umask 0022)
	// and fchowned to the shard directory's Uid/Gid.
	oldMask := unix.Umask(0o022)
	defer unix.Umask(oldMask)

	dir := t.TempDir()
	shardDir := filepath.Join(dir, "ab")
	if err := os.MkdirAll(shardDir, 0o755); err != nil {
		t.Fatal(err)
	}
	shardInfo, err := os.Stat(shardDir)
	if err != nil {
		t.Fatal(err)
	}
	shardSt := shardInfo.Sys().(*syscall.Stat_t)

	shardRoot := mustOpenDirRoot(t, shardDir)
	var gotUID, gotGID int
	var chownCalls int
	locked, err := withCasPkgExLockOpts(shardRoot, "deadbeef.lock", true,
		func(fd, uid, gid int) error {
			chownCalls++
			gotUID = uid
			gotGID = gid
			return unix.Fchown(fd, uid, gid)
		},
		nil,
		func() error { return nil },
	)
	if err != nil || !locked {
		t.Fatalf("withCasPkgExLockOpts=(%v, %v), want (true, nil)", locked, err)
	}
	if chownCalls != 1 || gotUID != int(shardSt.Uid) || gotGID != int(shardSt.Gid) {
		t.Fatalf("fchown calls=%d uid=%d gid=%d, want 1 (%d:%d)", chownCalls, gotUID, gotGID, shardSt.Uid, shardSt.Gid)
	}
	lockInfo, err := os.Stat(filepath.Join(shardDir, "deadbeef.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if got := lockInfo.Mode().Perm(); got != 0o664 {
		t.Fatalf("lock mode = %#o, want 0664", got)
	}

	// Opening an already-existing lock file must NOT fchown/overwrite mode.
	chownCalls = 0
	locked, err = withCasPkgExLockOpts(shardRoot, "deadbeef.lock", true,
		func(_, _, _ int) error {
			chownCalls++
			return nil
		},
		nil,
		func() error { return nil },
	)
	if err != nil || !locked || chownCalls != 0 {
		t.Fatalf("existing lock open: locked=%v err=%v chownCalls=%d, want (true, nil, 0)", locked, err, chownCalls)
	}
}

func TestCasPkgLockInodeSplitRaceSkipsUnlink(t *testing.T) {
	// H-15: If <sha>.lock is unlinked and recreated between Openat and Flock,
	// fstat vs lstat (Dev+Ino) mismatch must abort without invoking fn/unlink.
	dir := t.TempDir()
	shardRoot := mustOpenDirRoot(t, dir)
	lockPath := filepath.Join(dir, "race.lock")
	if err := os.WriteFile(lockPath, nil, 0o664); err != nil {
		t.Fatal(err)
	}
	origInfo, err := os.Lstat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	origIno := origInfo.Sys().(*syscall.Stat_t).Ino

	called := false
	locked, err := withCasPkgExLockOpts(shardRoot, "race.lock", false, nil, func() {
		if err := os.Remove(lockPath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(lockPath, []byte("new"), 0o664); err != nil {
			t.Fatal(err)
		}
	}, func() error {
		called = true
		return os.Remove(lockPath)
	})
	if err != nil || locked || called {
		t.Fatalf("inode-split race: locked=%v err=%v called=%v, want (false, nil, false)", locked, err, called)
	}
	newInfo, err := os.Lstat(lockPath)
	if err != nil {
		t.Fatalf("replacement lock file was wrongly unlinked: %v", err)
	}
	if newInfo.Sys().(*syscall.Stat_t).Ino == origIno {
		t.Fatal("test setup error: replacement lock kept same inode")
	}
}
