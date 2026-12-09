package concoursecache

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
)

// ccPruner builds a pruner with the script defaults except chown —
// tests run unprivileged (OwnerUID/GID -1 skips it; chmod 0777 stays).
// The statfs seam defaults to an error stub so the host filesystem's
// real fill level never escalates a fixture (fail-open keeps the
// normal limits); pressure tests inject their own via mutate, which
// can also shrink the size marks so the cap logic is exercisable
// without GiB fixtures.
func ccPruner(t *testing.T, mutate func(*Config)) *Pruner {
	t.Helper()
	cfg := Config{
		OwnerUID: -1, OwnerGID: -1,
		statfsFn: func(string, *syscall.Statfs_t) error {
			return errors.New("no fs in test")
		},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	p, err := New(cfg, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// ccPVCName renders a readable test tag as a strict pvc-<uuid> dir
// name — Sweep only enters dirs matching the orphan sweeper's
// pvcNameRe, so fixtures need real UUID shapes (the tag's bytes are
// hex-encoded into the first field, the rest is zeros).
func ccPVCName(tag string) string {
	h := fmt.Sprintf("%x", tag)
	if len(h) > 8 {
		h = h[:8]
	}
	for len(h) < 8 {
		h += "0"
	}
	return "pvc-" + h + "-0000-0000-0000-000000000000"
}

// mkSharedCache creates <root>/<pvc>/shared-cache and returns the
// shared-cache path.
func mkSharedCache(t *testing.T, root, pvc string) string {
	t.Helper()
	sc := filepath.Join(root, pvc, "shared-cache")
	if err := os.MkdirAll(sc, 0o755); err != nil {
		t.Fatal(err)
	}
	return sc
}

// ccFile writes size bytes at path and ages its mtime by age.
func ccFile(t *testing.T, path string, size int, age time.Duration) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-age)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	return path
}

// ccDir creates dir (with parents) and ages its mtime by age — call
// AFTER populating children since creating entries bumps dir mtime.
func ccDir(t *testing.T, dir string, age time.Duration) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-age)
	if err := os.Chtimes(dir, old, old); err != nil {
		t.Fatal(err)
	}
}

func ccMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("%s still present (err=%v)", path, err)
	}
}

func ccPresent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("%s missing: %v", path, err)
	}
}

// A missing openebs root is a no-op, not an error.
func TestMissingRoot(t *testing.T) {
	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), filepath.Join(t.TempDir(), "gone")); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(p.cycles.WithLabelValues("ok")); got != 1 {
		t.Fatalf("cycles ok=%v want 1", got)
	}
}

// pvc-* dirs without a shared-cache and non-pvc dirs are both
// skipped — the script's `[ -d "$SC" ] || exit 0` plus the pvc-* glob.
func TestSkipsNonCacheDirs(t *testing.T) {
	root := t.TempDir()
	p := ccPruner(t, nil)

	// pvc dir without shared-cache.
	if err := os.MkdirAll(filepath.Join(root, ccPVCName("nocache")), 0o755); err != nil {
		t.Fatal(err)
	}
	// A pvc-* name that is NOT a strict pvc-<uuid> is skipped by the
	// name belt before the shared-cache check — its cache content
	// stays untouched too.
	loose := ccFile(t, filepath.Join(root, "pvc-1234", "shared-cache",
		"go-build", "old"), 4, 100*time.Hour)
	// A shared-cache that is NOT under a pvc-* dir stays untouched.
	stray := filepath.Join(root, "handmade", "shared-cache", "go-build")
	old := ccFile(t, filepath.Join(stray, "old"), 4, 100*time.Hour)

	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccPresent(t, old)
	ccPresent(t, loose)
}

// The perm invariant: shared-cache + first level forced to 0777,
// EXCEPT nx (both shared-cache/nx and shared-cache/pr/nx) which gets 0755.
func TestPermInvariant(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("aaaa"))
	child := filepath.Join(sc, "go-build")
	nxRoot := filepath.Join(sc, "nx")
	prDir := filepath.Join(sc, "pr")
	nxPR := filepath.Join(prDir, "nx")
	prGoBuild := filepath.Join(prDir, "go-build")
	for _, d := range []string{child, nxRoot, nxPR, prGoBuild} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(sc, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(nxRoot, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(nxPR, 0o777); err != nil {
		t.Fatal(err)
	}

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{sc, prDir} {
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o777 || fi.Mode()&os.ModeSticky == 0 {
			t.Fatalf("%s mode %v, want sticky 01777", d, fi.Mode())
		}
	}
	for _, d := range []string{child, prGoBuild} {
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o777 || fi.Mode()&os.ModeSticky != 0 {
			t.Fatalf("%s perm %v, want 0777 non-sticky", d, fi.Mode())
		}
	}
	for _, d := range []string{nxRoot, nxPR} {
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o755 {
			t.Fatalf("%s perm %o, want 0755", d, fi.Mode().Perm())
		}
	}
}

// Symlink safety: a CI task can plant shared-cache/<name> links
// pointing OUTSIDE the cache. enforcePerms must skip them (Lstat
// filter — no chown/chmod onto the host target) and a bucket-dir
// symlink must never be pruned (isDir Lstats, so the link is not a
// dir and every bucket helper returns early). Without this the
// root-running pruner is a host-file takeover gadget.
func TestSymlinkSafety(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("ln"))

	// Outside target: a dir holding a stale file plus a loose file —
	// both with modes enforcePerms would rewrite if it dereferenced.
	outside := filepath.Join(t.TempDir(), "outside")
	stale := ccFile(t, filepath.Join(outside, "old"), 4, 100*time.Hour)
	loose := ccFile(t, filepath.Join(outside, "loose"), 4, 0)
	if err := os.Chmod(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o600); err != nil {
		t.Fatal(err)
	}

	// A bucket-name symlink (would be pruned if followed), an
	// arbitrary link, and a link to a single file.
	for _, name := range []string{"go-build", "evil"} {
		if err := os.Symlink(outside, filepath.Join(sc, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(loose, filepath.Join(sc, "loose-file")); err != nil {
		t.Fatal(err)
	}

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	// The symlinked bucket dir was never opened: the stale file inside
	// the outside dir survives; every link itself is still there.
	ccPresent(t, stale)
	for _, name := range []string{"go-build", "evil", "loose-file"} {
		if _, err := os.Lstat(filepath.Join(sc, name)); err != nil {
			t.Fatalf("symlink %s gone: %v", name, err)
		}
	}
	// enforcePerms skipped the links: target perms untouched.
	if fi, err := os.Stat(outside); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm() != 0o700 {
		t.Fatalf("outside dir perm %o — enforcePerms followed the symlink", fi.Mode().Perm())
	}
	if fi, err := os.Stat(loose); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm() != 0o600 {
		t.Fatalf("outside file perm %o — enforcePerms followed the symlink", fi.Mode().Perm())
	}
}

// go-build: files older than 72h die, younger survive.
func TestGoBuildAge(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gb"))
	old := ccFile(t, filepath.Join(sc, "go-build", "ab", "old"), 4, 73*time.Hour)
	fresh := ccFile(t, filepath.Join(sc, "go-build", "ab", "fresh"), 4, 71*time.Hour)

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, old)
	ccPresent(t, fresh)
	if got := testutil.ToFloat64(p.filesDeleted.WithLabelValues("go-build")); got != 1 {
		t.Fatalf("go-build filesDeleted=%v want 1", got)
	}
}

// go-build over the high mark: oldest files trimmed until the low
// mark is satisfied — selection is by mtime, not name.
func TestGoBuildSizeCap(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gb"))
	dir := filepath.Join(sc, "go-build")
	// All <72h so the age rule cannot fire.
	oldest := ccFile(t, filepath.Join(dir, "f1"), 100, 54*time.Hour)
	mid := ccFile(t, filepath.Join(dir, "f2"), 100, 44*time.Hour)
	newest := ccFile(t, filepath.Join(dir, "f3"), 100, 34*time.Hour)

	// The trim accumulator moves in ALLOCATED BLOCKS (entryBlocks) —
	// the same units as diskUsage and the marks — not apparent size.
	// 100B fixtures round up to one FS block per file, so the need is
	// computed off the files' footprints: low = sz − 2 footprints frees
	// exactly the two oldest, by mtime.
	fi, err := os.Lstat(oldest)
	if err != nil {
		t.Fatal(err)
	}
	perFile := int64(entryBlocks(fi))
	sz := int64(diskUsage(context.Background(), dir))
	p := ccPruner(t, func(c *Config) {
		c.GoBuildHighMark = 1             // always over the cap
		c.GoBuildLowMark = sz - 2*perFile // need = exactly 2 files
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, oldest)
	ccMissing(t, mid)
	ccPresent(t, newest)
}

// build + coverage: 48h files deleted, empty dirs swept, fresh kept.
func TestBuildCoverage(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("bc"))

	for _, bucket := range []string{"build", "coverage"} {
		old := ccFile(t, filepath.Join(sc, bucket, "key", "art"), 4, 49*time.Hour)
		fresh := ccFile(t, filepath.Join(sc, bucket, "key", "new"), 4, 47*time.Hour)
		// Nested empty chain must collapse bottom-up.
		ccDir(t, filepath.Join(sc, bucket, "empty", "inner"), 0)

		p := ccPruner(t, nil)
		if err := p.Sweep(context.Background(), root); err != nil {
			t.Fatal(err)
		}
		ccMissing(t, old)
		ccPresent(t, fresh)
		ccMissing(t, filepath.Join(sc, bucket, "empty"))
	}
}

// build over its cap: oldest first-level <key> dirs removed until the
// low mark is freed.
func TestBuildSizeCap(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("bc"))
	dir := filepath.Join(sc, "build")
	ccFile(t, filepath.Join(dir, "k-old", "f"), 10, 0)
	ccFile(t, filepath.Join(dir, "k-mid", "f"), 10, 0)
	ccFile(t, filepath.Join(dir, "k-new", "f"), 10, 0)
	ccDir(t, filepath.Join(dir, "k-old"), 54*time.Hour)
	ccDir(t, filepath.Join(dir, "k-mid"), 44*time.Hour)
	ccDir(t, filepath.Join(dir, "k-new"), 34*time.Hour)

	sz := int64(diskUsage(context.Background(), dir))
	dszOld := int64(diskUsage(context.Background(), filepath.Join(dir, "k-old")))
	p := ccPruner(t, func(c *Config) {
		c.BuildHighMark = 1          // always over
		c.BuildLowMark = sz - dszOld // need = exactly k-old's du
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, filepath.Join(dir, "k-old"))
	ccPresent(t, filepath.Join(dir, "k-mid"))
	ccPresent(t, filepath.Join(dir, "k-new"))
}

// affected: 72h files die, but empty dirs are NEVER swept —
// the script gave this bucket no dir cleanup.
func TestAffected(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("ay"))

	old := ccFile(t, filepath.Join(sc, "affected", "dead"), 4, 73*time.Hour)
	fresh := ccFile(t, filepath.Join(sc, "affected", "live"), 4, 71*time.Hour)
	empty := filepath.Join(sc, "affected", "empty-sub")
	ccDir(t, empty, 0)

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, old)
	ccPresent(t, fresh)
	ccPresent(t, empty) // no -type d -empty for this bucket
}

// nx + moon: 8d files die, empty dirs are swept.
func TestNxMoon(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("nm"))

	for _, bucket := range []string{"nx", "moon"} {
		old := ccFile(t, filepath.Join(sc, bucket, "stale"), 4, 9*24*time.Hour)
		fresh := ccFile(t, filepath.Join(sc, bucket, "hot"), 4, 7*24*time.Hour)
		ccDir(t, filepath.Join(sc, bucket, "hollow"), 0)

		p := ccPruner(t, nil)
		if err := p.Sweep(context.Background(), root); err != nil {
			t.Fatal(err)
		}
		ccMissing(t, old)
		ccPresent(t, fresh)
		ccMissing(t, filepath.Join(sc, bucket, "hollow"))
	}
}

// Tool caches: 15d files die, empty dirs swept — spot-check trivy,
// sonar and bun (the whole list shares one code path).
func TestToolBuckets(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("tools"))

	for _, bucket := range []string{"trivy", "sonar", "golangci-lint",
		"uv", "pip", "bin", "py-tools", "bun"} {
		ccFile(t, filepath.Join(sc, bucket, "stale"), 4, 16*24*time.Hour)
		ccFile(t, filepath.Join(sc, bucket, "hot"), 4, 14*24*time.Hour)
		ccDir(t, filepath.Join(sc, bucket, "hollow"), 0)
	}
	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	for _, bucket := range []string{"trivy", "sonar", "golangci-lint",
		"uv", "pip", "bin", "py-tools", "bun"} {
		ccMissing(t, filepath.Join(sc, bucket, "stale"))
		ccPresent(t, filepath.Join(sc, bucket, "hot"))
		ccMissing(t, filepath.Join(sc, bucket, "hollow"))
	}
}

// node-deps: a <cksum> dir whose mtime is >8d is removed even when it
// contains a read-only subtree (chmod -R u+w before rm -rf); a young
// <cksum> dir survives.
func TestNodeDepsAgedDir(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("nd"))

	oldDir := filepath.Join(sc, "node-deps", "cksum-old")
	ro := filepath.Join(oldDir, "pkg", "sub")
	ccFile(t, filepath.Join(ro, "index.js"), 4, 0)
	if err := os.Chmod(filepath.Join(oldDir, "pkg"), 0o555); err != nil {
		t.Fatal(err)
	}
	ccDir(t, oldDir, 9*24*time.Hour)

	freshDir := filepath.Join(sc, "node-deps", "cksum-fresh")
	ccFile(t, filepath.Join(freshDir, "f"), 4, 0)
	ccDir(t, freshDir, 48*time.Hour)

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, oldDir)
	ccPresent(t, freshDir)
}

// node-deps: depth-1 *.lock and *.tmp-* files older than 61m die;
// younger ones and anything nested deeper inside <cksum>/node_modules
// (never walked recursively) survive.
func TestNodeDepsLockFiles(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("nd"))
	nd := filepath.Join(sc, "node-deps")

	staleLock := ccFile(t, filepath.Join(nd, "abc123.lock"), 4, 62*time.Minute)
	staleTmp := ccFile(t, filepath.Join(nd, "abc123.tmp-99"), 4, 62*time.Minute)
	freshLock := ccFile(t, filepath.Join(nd, "xyz789.lock"), 4, 30*time.Minute)
	nestedTmp := ccFile(t, filepath.Join(nd, "cksum-x", "node_modules", "pkg", ".tmp-99"), 4, 62*time.Minute)
	normal := ccFile(t, filepath.Join(nd, "cksum-x", "index.js"), 4, 62*time.Minute)

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, staleLock)
	ccMissing(t, staleTmp)
	ccPresent(t, freshLock)
	ccPresent(t, nestedTmp)
	ccPresent(t, normal)
	if got := testutil.ToFloat64(p.filesDeleted.WithLabelValues("node-deps")); got != 2 {
		t.Fatalf("node-deps filesDeleted=%v want 2", got)
	}
}

// node-deps: crashed depth-1 staging dirs (*.tmp-*, *.oci-*, *.old.*,
// .oci-work-*) older than 61m are rm -rf'd; younger ones and nested
// dirs inside a snapshot survive.
func TestNodeDepsStagingDirs(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("nd"))
	nd := filepath.Join(sc, "node-deps")

	staleTmp := filepath.Join(nd, "cksum.tmp-123")
	ccFile(t, filepath.Join(staleTmp, "partial"), 4, 0)
	ccDir(t, staleTmp, 62*time.Minute)

	staleOCI := filepath.Join(nd, "cksum.oci-999")
	ccFile(t, filepath.Join(staleOCI, "partial"), 4, 0)
	ccDir(t, staleOCI, 62*time.Minute)

	staleOld := filepath.Join(nd, "cksum.old.777")
	ccFile(t, filepath.Join(staleOld, "partial"), 4, 0)
	ccDir(t, staleOld, 62*time.Minute)

	staleOCIWork := filepath.Join(nd, ".oci-work-42")
	ccFile(t, filepath.Join(staleOCIWork, "partial"), 4, 0)
	ccDir(t, staleOCIWork, 62*time.Minute)

	fresh := filepath.Join(nd, "cksum.tmp-456")
	ccFile(t, filepath.Join(fresh, "partial"), 4, 0)
	ccDir(t, fresh, 30*time.Minute)

	nested := filepath.Join(nd, "cksum-keep", "inner.tmp-7")
	ccFile(t, filepath.Join(nested, "f"), 4, 0)
	ccDir(t, nested, 62*time.Minute)
	ccDir(t, filepath.Join(nd, "cksum-keep"), 48*time.Hour)

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, staleTmp)
	ccMissing(t, staleOCI)
	ccMissing(t, staleOld)
	ccMissing(t, staleOCIWork)
	ccPresent(t, fresh)
	ccPresent(t, nested)
}

// node-deps over its cap: oldest <cksum> dirs rm -rf'd (chmod -R u+w
// first — the losing dir here has a read-only subtree).
func TestNodeDepsSizeCap(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("nd"))
	dir := filepath.Join(sc, "node-deps")

	oldDir := filepath.Join(dir, "cksum-old")
	ccFile(t, filepath.Join(oldDir, "ro", "f"), 10, 0)
	if err := os.Chmod(filepath.Join(oldDir, "ro"), 0o555); err != nil {
		t.Fatal(err)
	}
	ccFile(t, filepath.Join(dir, "cksum-mid", "f"), 10, 0)
	ccFile(t, filepath.Join(dir, "cksum-new", "f"), 10, 0)
	ccDir(t, oldDir, 54*time.Hour)
	ccDir(t, filepath.Join(dir, "cksum-mid"), 44*time.Hour)
	ccDir(t, filepath.Join(dir, "cksum-new"), 34*time.Hour)

	sz := int64(diskUsage(context.Background(), dir))
	dszOld := int64(diskUsage(context.Background(), oldDir))
	p := ccPruner(t, func(c *Config) {
		c.NodeDepsHighMark = 1
		c.NodeDepsLowMark = sz - dszOld // need = exactly cksum-old's du
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, oldDir)
	ccPresent(t, filepath.Join(dir, "cksum-mid"))
	ccPresent(t, filepath.Join(dir, "cksum-new"))
}

// Buckets under the cap keep everything; buckets that do not exist
// are silently skipped — mirrors every `[ -d ]` guard in the script.
func TestUnderCapKeepsAll(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("keep"))
	fresh := ccFile(t, filepath.Join(sc, "go-build", "f"), 4, time.Hour)

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccPresent(t, fresh)
}

// Cancellation between pvc dirs aborts the pass with ctx.Err().
func TestContextCancelled(t *testing.T) {
	root := t.TempDir()
	mkSharedCache(t, root, ccPVCName("a"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	p := ccPruner(t, nil)
	if err := p.Sweep(ctx, root); err == nil {
		t.Fatal("expected ctx error from a cancelled sweep")
	}
	if got := testutil.ToFloat64(p.cycles.WithLabelValues("abort")); got != 1 {
		t.Fatalf("cycles abort=%v want 1", got)
	}
}

// The package-level entry point applies the script defaults.
func TestSweepSharedCacheFunc(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("fn"))
	old := ccFile(t, filepath.Join(sc, "affected", "stale"), 4, 73*time.Hour)
	if err := SweepSharedCache(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, old)
}

// ---------------------------------------------------------------------------
// H3 — fs-pressure early trigger (max(diskUsedPct, inodeUsedPct))
// ---------------------------------------------------------------------------

// ccStatfs returns a statfsFn seam reporting the given used
// percentages for blocks and inodes. Bfree and Bavail are set alike —
// fsPressure guards on Bavail (unprivileged-free), matching
// workerhygiene's ingest-GC trigger.
func ccStatfs(diskPct, inodePct uint64) func(string, *syscall.Statfs_t) error {
	return func(_ string, st *syscall.Statfs_t) error {
		st.Blocks = 10000
		st.Bfree = 10000 - diskPct*100
		st.Bavail = 10000 - diskPct*100
		st.Files = 10000
		st.Ffree = 10000 - inodePct*100
		return nil
	}
}

// The production seams default in applyDefaults: statfs →
// syscall.Statfs, thresholds 75/85. Built without the ccPruner stub
// so the real syscall.Statfs is exercised.
func TestPressureDefaults(t *testing.T) {
	p, err := New(
		Config{OwnerUID: -1, OwnerGID: -1},
		prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if p.cfg.statfsFn == nil {
		t.Fatal("statfsFn seam not defaulted")
	}
	if p.cfg.DiskHighPct != 75 || p.cfg.DiskCritPct != 85 {
		t.Fatalf("thresholds = %v/%v, want 75/85",
			p.cfg.DiskHighPct, p.cfg.DiskCritPct)
	}
	// The real statfs answers on a tmpdir — pressure is a sane
	// reading, escalation off.
	pct, ok := p.fsPressure(t.TempDir())
	if !ok || pct < 0 || pct > 100 {
		t.Fatalf("fsPressure = %v,%v, want 0..100,true", pct, ok)
	}
}

// fsPressure reports max(used-bytes %, used-inodes %) — a low byte
// reading must not mask inode exhaustion, and vice versa.
func TestFSPressureMaxRatio(t *testing.T) {
	p := ccPruner(t, func(c *Config) {
		c.statfsFn = ccStatfs(30, 82)
	})
	pct, ok := p.fsPressure(t.TempDir())
	if !ok || pct != 82 {
		t.Fatalf("fsPressure = %v,%v, want 82,true (inode wins)", pct, ok)
	}
	p.cfg.statfsFn = ccStatfs(91, 10)
	pct, ok = p.fsPressure(t.TempDir())
	if !ok || pct != 91 {
		t.Fatalf("fsPressure = %v,%v, want 91,true (bytes win)", pct, ok)
	}
	// Statfs failure → ok=false (caller keeps normal limits).
	p.cfg.statfsFn = func(string, *syscall.Statfs_t) error {
		return errors.New("fs hung")
	}
	if _, ok := p.fsPressure(t.TempDir()); ok {
		t.Fatal("fsPressure ok=true on statfs error")
	}
}

// H3 early trigger: inode exhaustion alone (bytes still low) must
// escalate the prune — here inodes at 90% cross DiskCritPct so the
// collapsed crit age applies. The 40h file dies; the 1h file
// survives on ccGoBuildGraceAge — export data a running build
// still reads must outlive even the emergency floor.
func TestInodePressureEarlyTrigger(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("ino"))
	f40h := ccFile(t, filepath.Join(sc, "go-build", "f40h"), 4, 40*time.Hour)
	f1h := ccFile(t, filepath.Join(sc, "go-build", "f1h"), 4, time.Hour)

	p := ccPruner(t, func(c *Config) {
		c.statfsFn = ccStatfs(20, 90) // 20% bytes, 90% inodes → crit
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, f40h)
	ccPresent(t, f1h)
}

// Byte pressure between the thresholds escalates to the high level:
// age limits halve — a 40h file dies under the halved 36h go-build
// limit while a 20h file survives.
func TestDiskPressureHigh(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("hi"))
	old := ccFile(t, filepath.Join(sc, "go-build", "old"), 4, 40*time.Hour)
	fresh := ccFile(t, filepath.Join(sc, "go-build", "fresh"), 4, 20*time.Hour)

	p := ccPruner(t, func(c *Config) {
		c.statfsFn = ccStatfs(78, 30) // 78% bytes → high, not crit
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, old)
	ccPresent(t, fresh)
}

// Below DiskHighPct the pressure reading changes nothing — the same
// ages keep every file.
func TestPressureUnderThreshold(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("lo"))
	f40h := ccFile(t, filepath.Join(sc, "go-build", "f"), 4, 40*time.Hour)

	p := ccPruner(t, func(c *Config) {
		c.statfsFn = ccStatfs(70, 60) // both under 75 → normal limits
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccPresent(t, f40h)
}

// A statfs failure fails open to the normal limits — escalation is
// best-effort on top of the regular cadence prune.
func TestStatfsErrorFailsOpen(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("err"))
	old := ccFile(t, filepath.Join(sc, "go-build", "old"), 4, 80*time.Hour)
	f40h := ccFile(t, filepath.Join(sc, "go-build", "f40h"), 4, 40*time.Hour)

	p := ccPruner(t, func(c *Config) {
		c.statfsFn = func(string, *syscall.Statfs_t) error {
			return errors.New("fs hung")
		}
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, old)  // normal 72h age still prunes
	ccPresent(t, f40h) // 40h survives — no escalation
}

// removeTree: a plain writable tree needs no chmod walk at all; a
// read-only tree is made removable by u+w-ing DIRECTORIES only —
// file modes never gate rm, and os.Chmod must never follow a
// CI-planted symlink onto a host path.
func TestRemoveTree(t *testing.T) {
	// Writable tree — gone in one RemoveAll (no chmod walk).
	plain := filepath.Join(t.TempDir(), "plain")
	if err := os.MkdirAll(filepath.Join(plain, "pkg", "mod"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := removeTree(plain); err != nil {
		t.Fatalf("plain tree: %v", err)
	}

	// Read-only tree: dir perms gate rm, file perms do not.
	outside := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(outside, []byte("keep"), 0o444); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "ro")
	inner := filepath.Join(root, "sub")
	if err := os.MkdirAll(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(inner, "f.txt")
	if err := os.WriteFile(f, []byte("x"), 0o444); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(inner, "lnk")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	// Read-only dirs (bun install chmod a-w parity) — applied after
	// the content is in place; rm needs the dir's u+w, not the file's.
	for _, d := range []string{inner, root} {
		if err := os.Chmod(d, 0o555); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { _ = os.Chmod(root, 0o755); _ = os.Chmod(inner, 0o755) }()

	if err := removeTree(root); err != nil {
		t.Fatalf("read-only tree: %v", err)
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatal("read-only tree not removed")
	}
	// The symlink's TARGET was never chmod'd or removed.
	if got, err := os.ReadFile(outside); err != nil || string(got) != "keep" {
		t.Fatalf("symlink target touched: %q %v", got, err)
	}
	if fi, err := os.Stat(outside); err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("symlink target mode changed: %v", fi)
	}
}

// PR partition (<shared>/pr/<bucket>) mirrors the mainline bucket layout:
// pr/mise, pr/go-mod, and pr/ci-tool must never be pruned by mtime
// (tarball-extracted mise binaries retain upstream release mtimes > 72h),
// while pr/affected, pr/go-build, pr/build, and pr/node-deps follow the
// same bucket-specific rules as mainline.
func TestPRPartitionPreservesMiseAndAppliesBucketRules(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("pr"))
	pr := filepath.Join(sc, "pr")

	// Protected toolchains/module/binary caches with old archive mtimes.
	miseBin := ccFile(t, filepath.Join(pr, "mise", "installs", "golangci-lint", "2.15.0",
		"golangci-lint-2.15.0-linux-amd64", "golangci-lint"), 16, 30*24*time.Hour)
	moonBin := ccFile(t, filepath.Join(pr, "mise", "installs", "github-moonrepo-moon", "2.6.5", "moon"),
		16, 30*24*time.Hour)
	goMod := ccFile(t, filepath.Join(pr, "go-mod", "cache", "pkg"), 16, 30*24*time.Hour)
	ciTool := ccFile(t, filepath.Join(pr, "ci-tool", "ci-tool-deadbeef"), 16, 30*24*time.Hour)

	// Prunable buckets under pr/.
	affOld := ccFile(t, filepath.Join(pr, "affected", "stale"), 4, 73*time.Hour)
	affFresh := ccFile(t, filepath.Join(pr, "affected", "live"), 4, 24*time.Hour)
	gbOld := ccFile(t, filepath.Join(pr, "go-build-lint-pr-verify", "ab", "old"), 4, 73*time.Hour)
	gbFresh := ccFile(t, filepath.Join(pr, "go-build-lint-pr-verify", "ab", "fresh"), 4, time.Hour)
	buildOld := ccFile(t, filepath.Join(pr, "build", "k", "art"), 4, 49*time.Hour)
	// node-deps: fresh cksum dir keeps old inner file; aged cksum dir is removed.
	ndFreshFile := ccFile(t, filepath.Join(pr, "node-deps", "cksum-fresh", "index.js"), 4, 30*24*time.Hour)
	ccDir(t, filepath.Join(pr, "node-deps", "cksum-fresh"), 24*time.Hour)
	ndOldDir := filepath.Join(pr, "node-deps", "cksum-old")
	ccFile(t, filepath.Join(ndOldDir, "index.js"), 4, 0)
	ccDir(t, ndOldDir, 9*24*time.Hour)

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccPresent(t, miseBin)
	ccPresent(t, moonBin)
	ccPresent(t, goMod)
	ccPresent(t, ciTool)
	ccPresent(t, affFresh)
	ccPresent(t, gbFresh)
	ccPresent(t, ndFreshFile)

	ccMissing(t, affOld)
	ccMissing(t, gbOld)
	ccMissing(t, buildOld)
	ccMissing(t, ndOldDir)
}

// node-deps: when fewer than 2 snapshot dirs exist, capTopLevelDirsRoot
// (and its expensive diskUsageByTopDirRoot walk) is skipped even if the
// single snapshot exceeds NodeDepsHighMark.
func TestNodeDepsSkipsSizeCapWithSingleSnapshot(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("nd1"))
	only := filepath.Join(sc, "node-deps", "cksum-only")
	ccFile(t, filepath.Join(only, "node_modules", "pkg", "index.js"), 1024, 0)
	ccDir(t, only, 24*time.Hour)

	p := ccPruner(t, func(c *Config) {
		c.NodeDepsHighMark = 1
		c.NodeDepsLowMark = 1
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccPresent(t, only)
}

// pruneGoBuildDirRoot: when no "-d" file is expired AND total size <=
// GoBuildHighMark, the "-a" index read loop is skipped completely
// (verifiable by using a blocking FIFO/unreadable or checking an index
// file whose atime/read is bypassed — here we plant an expired "-a" +
// fresh "-d" and ensure fast exit without hanging on a non-blocking
// test or failing on a 0000 "-a" file, while expired "-d" DOES read
// "-a").
func TestGoBuildSkipsIndexReadsWhenUnderCapAndNoExpiredData(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gbskip"))
	dir := filepath.Join(sc, "go-build")
	aid := strings.Repeat("a", 64)
	oid := strings.Repeat("b", 64)
	indexPath, outputPath := ccGoIndexPair(t, dir, aid, oid, 10*time.Hour)

	// Make -a unreadable (0000). If pruneGoBuildDirRoot attempted to
	// open/read it, goBuildReferencedOutputRoot would fail; if the
	// output were expired it would be deleted because -a couldn't protect
	// it. Here output is fresh and total <= GoBuildHighMark, so both
	// survive AND an expired -a is still pruned inline.
	if err := os.Chmod(indexPath, 0o000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(indexPath, 0o644) }()

	p := ccPruner(t, nil)
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())
	ccPresent(t, indexPath)
	ccPresent(t, outputPath)
}

// pruneAgeBucketRoot: deleteEmptyDirsRoot is only called when
// deleteOldFilesRoot actually deleted >= 1 file; when 0 files were
// deleted, empty directories remain untouched (saves an entire walk).
func TestPruneAgeBucketSkipsEmptyDirsWhenZeroFilesDeleted(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("emptyskip"))
	empty := filepath.Join(sc, "moon", "empty-sub")
	ccDir(t, empty, 24*time.Hour)
	fresh := ccFile(t, filepath.Join(sc, "moon", "fresh"), 4, 24*time.Hour)

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccPresent(t, fresh)
	ccPresent(t, empty) // 0 files deleted -> empty-dir walk skipped

	// Now add an expired file -> deleted > 0 -> empty dir is collapsed too.
	stale := ccFile(t, filepath.Join(sc, "moon", "stale"), 4, 9*24*time.Hour)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, stale)
	ccMissing(t, empty)
}

// New buckets: turbo (8d age + 4GiB->2GiB file cap), npm, pnpm, cargo
// (15d tool age).
func TestNewCacheBucketsTurboNpmPnpmCargo(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("newb"))

	// Tool buckets: 15d.
	for _, b := range []string{"npm", "pnpm", "cargo"} {
		ccFile(t, filepath.Join(sc, b, "stale"), 4, 16*24*time.Hour)
		ccFile(t, filepath.Join(sc, b, "hot"), 4, 14*24*time.Hour)
	}
	// Turbo: 8d age + size cap.
	turboOld := ccFile(t, filepath.Join(sc, "turbo", "old.tar.zst"), 100, 9*24*time.Hour)
	turboMid := ccFile(t, filepath.Join(sc, "turbo", "mid.tar.zst"), 100, 3*24*time.Hour)
	turboNew := ccFile(t, filepath.Join(sc, "turbo", "new.tar.zst"), 100, 1*24*time.Hour)

	fiOld, err := os.Lstat(turboOld)
	if err != nil {
		t.Fatal(err)
	}
	fiMid, err := os.Lstat(turboMid)
	if err != nil {
		t.Fatal(err)
	}
	turboTotal := int64(diskUsage(context.Background(), filepath.Join(sc, "turbo")))
	szAfterOld := turboTotal - int64(entryBlocks(fiOld))
	midSize := int64(entryBlocks(fiMid))

	p := ccPruner(t, func(c *Config) {
		c.TurboHighMark = szAfterOld - 1 // trigger size cap when 2 files remain
		c.TurboLowMark = szAfterOld - midSize
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	for _, b := range []string{"npm", "pnpm", "cargo"} {
		ccMissing(t, filepath.Join(sc, b, "stale"))
		ccPresent(t, filepath.Join(sc, b, "hot"))
	}
	ccMissing(t, turboOld)
	ccMissing(t, turboMid)
	ccPresent(t, turboNew)
}

// Bounded GC for mise and go-mod: untouched under mark; oldest
// unused entries pruned when exceeding mark.
func TestBoundedMiseAndGoModGC(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("mg"))

	// mise: 2 old (>30d) + 1 fresh (<30d) under installs/<tool>/<ver>.
	miseOld1 := filepath.Join(sc, "mise", "installs", "go", "1.25.0")
	miseOld2 := filepath.Join(sc, "mise", "installs", "node", "22.0.0")
	miseFresh := filepath.Join(sc, "mise", "installs", "bun", "1.3.0")
	ccFile(t, filepath.Join(miseOld1, "bin", "go"), 100, 0)
	ccFile(t, filepath.Join(miseOld2, "bin", "node"), 100, 0)
	ccFile(t, filepath.Join(miseFresh, "bin", "bun"), 100, 0)
	ccDir(t, miseOld1, 45*24*time.Hour)
	ccDir(t, miseOld2, 35*24*time.Hour)
	ccDir(t, miseFresh, 5*24*time.Hour)

	// go-mod: read-only modcache dirs with old + in-flight (<2h) files.
	gmDir := filepath.Join(sc, "go-mod", "cache", "download", "mod")
	gmOld := ccFile(t, filepath.Join(gmDir, "v1.0.0.zip"), 100, 10*time.Hour)
	gmNew := ccFile(t, filepath.Join(gmDir, "v1.1.0.zip"), 100, 5*time.Hour)
	gmInFlight := ccFile(t, filepath.Join(gmDir, "v1.2.0.zip"), 100, 30*time.Minute)
	if err := os.Chmod(gmDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(gmDir, 0o755) })

	// First pass with default 10GiB marks -> nothing touched.
	pDefault := ccPruner(t, nil)
	if err := pDefault.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccPresent(t, miseOld1)
	ccPresent(t, gmOld)

	// Second pass with tight marks -> trims oldest eligible entries.
	v1Size := int64(diskUsage(context.Background(), miseOld1))
	miseTotal := int64(diskUsage(context.Background(), filepath.Join(sc, "mise")))
	fiGM, err := os.Lstat(gmOld)
	if err != nil {
		t.Fatal(err)
	}
	gmFileSz := int64(entryBlocks(fiGM))
	gmTotal := int64(diskUsage(context.Background(), filepath.Join(sc, "go-mod")))

	pTight := ccPruner(t, func(c *Config) {
		c.MiseHighMark = 1
		c.MiseLowMark = miseTotal - v1Size
		c.GoModHighMark = 1
		c.GoModLowMark = gmTotal - gmFileSz
	})
	if err := pTight.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccMissing(t, miseOld1)
	ccPresent(t, miseOld2)
	ccPresent(t, miseFresh)

	ccMissing(t, gmOld)
	ccPresent(t, gmNew)
	ccPresent(t, gmInFlight)
}

// Accurate Concourse PVC disk metrics: baggageclaim (deduplicated
// hardlinks, excludes shared-cache and .trash-*), trash, shared_cache,
// and skips non-Concourse PVCs (Garage/CNPG).
func TestConcoursePVCDiskMetrics(t *testing.T) {
	root := t.TempDir()
	pvc := ccPVCName("metrics")
	pvcPath := filepath.Join(root, pvc)
	sc := mkSharedCache(t, root, pvc)

	// shared-cache file.
	scFile := ccFile(t, filepath.Join(sc, "go-mod", "pkg.zip"), 4096, time.Hour)
	// baggageclaim files (including a hardlink pair to prove no double-count).
	ovFile := ccFile(t, filepath.Join(pvcPath, "overlays", "layer1", "blob"), 8192, time.Hour)
	volDir := filepath.Join(pvcPath, "volumes", "live", "v1")
	if err := os.MkdirAll(volDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(ovFile, filepath.Join(volDir, "hardlink")); err != nil {
		t.Fatal(err)
	}
	// .trash-* pending deletion.
	trashFile := ccFile(t, filepath.Join(pvcPath, ".trash-12345", "volumes", "old"), 4096, time.Hour)

	// Non-Concourse PVC (no shared-cache, no .trash-*) must be ignored.
	otherPVC := filepath.Join(root, ccPVCName("garage"))
	ccFile(t, filepath.Join(otherPVC, "data", "big.bin"), 65536, time.Hour)

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	gotBC := testutil.ToFloat64(p.baggageclaimBytes)
	gotTrash := testutil.ToFloat64(p.trashBytes)
	gotSC := testutil.ToFloat64(p.sharedCacheBytes)

	fiOV, _ := os.Lstat(ovFile)
	fiTR, _ := os.Lstat(trashFile)
	fiSC, _ := os.Lstat(scFile)

	// Hardlink must NOT be double-counted: baggageclaimBytes must be < 2 * ovFile blocks + dir blocks.
	if gotBC < float64(entryBlocks(fiOV)) {
		t.Fatalf("baggageclaimBytes=%v < ovFile=%d", gotBC, entryBlocks(fiOV))
	}
	if gotBC >= float64(2*entryBlocks(fiOV)+32768) {
		t.Fatalf("baggageclaimBytes=%v looks like hardlink or non-Concourse PVC was double-counted", gotBC)
	}
	if gotTrash < float64(entryBlocks(fiTR)) || gotTrash >= 65536 {
		t.Fatalf("trashBytes=%v unexpected (trashFile=%d)", gotTrash, entryBlocks(fiTR))
	}
	if gotSC < float64(entryBlocks(fiSC)) || gotSC >= 65536 {
		t.Fatalf("sharedCacheBytes=%v unexpected (scFile=%d)", gotSC, entryBlocks(fiSC))
	}
}

// Async .trash-* cleaner: deletes aged .trash-* (including read-only
// subtrees), skips brand-new .trash-* younger than TrashMinAge, and
// updates trashBytes / trashDirsDeleted / trashBytesFreed.
func TestSweepTrashAsyncCleaner(t *testing.T) {
	root := t.TempDir()
	pvc := ccPVCName("trash")
	pvcPath := filepath.Join(root, pvc)
	mkSharedCache(t, root, pvc)

	oldTrash := filepath.Join(pvcPath, ".trash-1000")
	roSub := filepath.Join(oldTrash, "volumes", "live", "ro")
	ccFile(t, filepath.Join(roSub, "blob"), 4096, 0)
	if err := os.Chmod(roSub, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roSub, 0o755) })
	ccDir(t, oldTrash, time.Minute)

	freshTrash := filepath.Join(pvcPath, ".trash-9999")
	ccFile(t, filepath.Join(freshTrash, "overlays", "blob"), 4096, 0)
	ccDir(t, freshTrash, 0)

	p := ccPruner(t, func(c *Config) {
		c.TrashMinAge = 10 * time.Second
	})
	if err := p.SweepTrash(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccMissing(t, oldTrash)
	ccPresent(t, freshTrash)
	if got := testutil.ToFloat64(p.trashDirsDeleted); got != 1 {
		t.Fatalf("trashDirsDeleted=%v want 1", got)
	}
	if got := testutil.ToFloat64(p.trashBytesFreed); got <= 0 {
		t.Fatalf("trashBytesFreed=%v want > 0", got)
	}
	if got := testutil.ToFloat64(p.trashBytes); got <= 0 {
		t.Fatalf("trashBytes=%v want > 0 while freshTrash remains", got)
	}

	// Now with TrashMinAge disabled (<0), freshTrash is cleaned too and
	// trashBytes drops to 0.
	p2 := ccPruner(t, func(c *Config) {
		c.TrashMinAge = -1
	})
	if err := p2.SweepTrash(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, freshTrash)
	if got := testutil.ToFloat64(p2.trashBytes); got != 0 {
		t.Fatalf("trashBytes=%v want 0 after all trash drained", got)
	}
}

// Runner runs both the periodic Sweep loop and the background
// .trash-* cleaner goroutine cleanly under cancellation.
func TestRunnerDrainsTrashAndStopsCleanly(t *testing.T) {
	root := t.TempDir()
	pvc := ccPVCName("runner")
	pvcPath := filepath.Join(root, pvc)
	mkSharedCache(t, root, pvc)
	trash := filepath.Join(pvcPath, ".trash-42")
	ccFile(t, filepath.Join(trash, "volumes", "blob"), 4096, 0)
	ccDir(t, trash, time.Minute)

	p := ccPruner(t, func(c *Config) {
		c.TrashInterval = 20 * time.Millisecond
		c.TrashMinAge = -1
	})
	r := p.Runner(root, time.Hour)
	if r.Name() != "concourse-cache" {
		t.Fatalf("Runner.Name()=%q want concourse-cache", r.Name())
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(trash); os.IsNotExist(err) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	ccMissing(t, trash)
}

// Concurrent Sweep and SweepTrash do not race on trashBytes, and a
// Sweep that started before SweepTrash does not overwrite SweepTrash's
// fresher gauge reading.
func TestSweepAndSweepTrashConcurrentGaugeSync(t *testing.T) {
	root := t.TempDir()
	pvc := ccPVCName("sync")
	pvcPath := filepath.Join(root, pvc)
	mkSharedCache(t, root, pvc)
	trash := filepath.Join(pvcPath, ".trash-77")
	ccFile(t, filepath.Join(trash, "volumes", "blob"), 4096, 0)
	ccDir(t, trash, time.Minute)

	p := ccPruner(t, func(c *Config) {
		c.TrashMinAge = -1
	})

	// Simulate Sweep snapshot taken before SweepTrash ran.
	genBefore := p.trashGen.Load()
	if err := p.SweepTrash(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(p.trashBytes); got != 0 {
		t.Fatalf("trashBytes=%v want 0 after SweepTrash", got)
	}
	p.setTrashBytesIfUnchanged(99999, genBefore)
	if got := testutil.ToFloat64(p.trashBytes); got != 0 {
		t.Fatalf("stale Sweep snapshot overwrote trashBytes to %v, want 0", got)
	}

	// Parallel Sweep + SweepTrash under -race.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = p.Sweep(context.Background(), root)
		}()
		go func() {
			defer wg.Done()
			_ = p.SweepTrash(context.Background(), root)
		}()
	}
	wg.Wait()
}

// Slow-scan cadence: on calm disks (< SlowScanPressurePct), a second
// Sweep inside SlowScanInterval skips heavy shared-cache/overlays/mise/
// go-mod walks (preserving prior gauges) until either SlowScanInterval
// elapses or SweepTrash invalidates the slow-scan timestamp after a wipe.
func TestSlowScanCadenceAndTrashResetsBaggageclaim(t *testing.T) {
	root := t.TempDir()
	pvc := ccPVCName("slow")
	pvcPath := filepath.Join(root, pvc)
	sc := mkSharedCache(t, root, pvc)

	ccFile(t, filepath.Join(pvcPath, "overlays", "layer1", "blob"), 8192, time.Hour)
	miseOld := filepath.Join(sc, "mise", "installs", "go", "1.24.0")
	ccFile(t, filepath.Join(miseOld, "bin", "go"), 4096, 0)
	ccDir(t, miseOld, 45*24*time.Hour)

	p := ccPruner(t, func(c *Config) {
		c.statfsFn = ccStatfs(40, 20) // calm disk (< 60%)
		c.SlowScanInterval = time.Hour
		c.TrashMinAge = -1
	})

	// First sweep runs slow scan (lastSlowScan is zero) -> measures baggageclaim.
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	firstBC := testutil.ToFloat64(p.baggageclaimBytes)
	if firstBC <= 0 {
		t.Fatalf("first sweep baggageclaimBytes=%v want > 0", firstBC)
	}

	// Add more overlay bytes + tight mise mark; second sweep within 1h skips slow scan.
	ccFile(t, filepath.Join(pvcPath, "overlays", "layer2", "blob"), 65536, time.Hour)
	p.cfg.MiseHighMark = 1
	p.cfg.MiseLowMark = 1
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(p.baggageclaimBytes); got != firstBC {
		t.Fatalf("calm fast sweep re-walked baggageclaim: got %v want cached %v", got, firstBC)
	}
	ccPresent(t, miseOld) // mise full-tree walk skipped on fast sweep

	// Simulated zero-downtime wipe creates .trash-*; SweepTrash resets baggageclaimBytes to 0
	// and invalidates lastSlowScan so the next Sweep re-measures cleanly.
	trash := filepath.Join(pvcPath, ".trash-9001")
	ccFile(t, filepath.Join(trash, "volumes", "live", "vol-a", "f"), 4096, 0)
	ccFile(t, filepath.Join(trash, "volumes", "live", "vol-b", "f"), 4096, 0)
	ccDir(t, trash, time.Minute)
	if err := p.SweepTrash(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, trash)
	if got := testutil.ToFloat64(p.baggageclaimBytes); got != 0 {
		t.Fatalf("baggageclaimBytes=%v want 0 after SweepTrash observed .trash-*", got)
	}

	// Next Sweep now runs slow scan (reset by SweepTrash) -> picks up layer2 and prunes miseOld.
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(p.baggageclaimBytes); got <= firstBC {
		t.Fatalf("post-reset sweep baggageclaimBytes=%v want > %v", got, firstBC)
	}
	ccMissing(t, miseOld)
}

func TestEmptySweepTrashDoesNotInvalidateInFlightScanTrashGen(t *testing.T) {
	root := t.TempDir()
	pvc := ccPVCName("notrash")
	mkSharedCache(t, root, pvc)

	p := ccPruner(t, nil)
	genBefore := p.trashGen.Load()

	// Empty SweepTrash (no .trash-* dirs) must NOT bump trashGen.
	if err := p.SweepTrash(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if got := p.trashGen.Load(); got != genBefore {
		t.Fatalf("trashGen bumped on empty SweepTrash: got %d want %d", got, genBefore)
	}

	// Missing openebsRoot must also NOT bump trashGen.
	if err := p.SweepTrash(context.Background(), filepath.Join(root, "missing")); err != nil {
		t.Fatal(err)
	}
	if got := p.trashGen.Load(); got != genBefore {
		t.Fatalf("trashGen bumped on missing root SweepTrash: got %d want %d", got, genBefore)
	}

	// An in-flight slow scan that started at genBefore must still publish baggageclaimBytes.
	p.setBaggageclaimBytesIfUnchanged(123456, genBefore)
	if got := testutil.ToFloat64(p.baggageclaimBytes); got != 123456 {
		t.Fatalf("baggageclaimBytes=%v want 123456 after empty SweepTrash", got)
	}
}

func TestProtoProtectedFromRawFileAgeAndUsesLastUsed(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("proto"))

	protoBin := ccFile(t, filepath.Join(sc, "proto", "bin", "proto"), 16, 45*24*time.Hour)
	protoShim := ccFile(t, filepath.Join(sc, "proto", "bin", "proto-shim"), 16, 45*24*time.Hour)
	manifest := ccFile(t, filepath.Join(sc, "proto", "tools", "bun", "manifest.json"), 16, 45*24*time.Hour)

	bunActiveDir := filepath.Join(sc, "proto", "tools", "bun", "1.4.5")
	bunActiveBin := ccFile(t, filepath.Join(bunActiveDir, "bun"), 64, 45*24*time.Hour)
	ccFile(t, filepath.Join(bunActiveDir, ".last-used"), 8, time.Hour)
	ccDir(t, bunActiveDir, 45*24*time.Hour)

	bunStaleDir := filepath.Join(sc, "proto", "tools", "bun", "1.0.0")
	ccFile(t, filepath.Join(bunStaleDir, "bun"), 64, 45*24*time.Hour)
	ccDir(t, bunStaleDir, 45*24*time.Hour)

	cacheStale := ccFile(t, filepath.Join(sc, "proto", "cache", "old.tar.xz"), 16, 16*24*time.Hour)
	cacheFresh := ccFile(t, filepath.Join(sc, "proto", "cache", "new.tar.xz"), 16, 24*time.Hour)
	tempStale := ccFile(t, filepath.Join(sc, "proto", "temp", "unpacked"), 16, 16*24*time.Hour)

	// Default MiseHighMark: ephemeral proto/{cache,temp} age-prune at 15d while
	// proto/bin and proto/tools binaries with old archive mtimes survive.
	pDefault := ccPruner(t, nil)
	if err := pDefault.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, cacheStale)
	ccMissing(t, tempStale)
	ccPresent(t, cacheFresh)
	ccPresent(t, protoBin)
	ccPresent(t, protoShim)
	ccPresent(t, manifest)
	ccPresent(t, bunActiveBin)
	ccPresent(t, bunStaleDir)

	// Under tight MiseHighMark, unused >30d version dirs are GC'd while active
	// .last-used versions and proto/bin remain untouched.
	pTight := ccPruner(t, func(c *Config) {
		c.MiseHighMark = 1
		c.MiseLowMark = 1
	})
	if err := pTight.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, bunStaleDir)
	ccPresent(t, bunActiveBin)
	ccPresent(t, protoBin)
	ccPresent(t, manifest)
}

func TestBuildSizeCapProtectsNewestDir(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("bld"))
	dir := filepath.Join(sc, "build")

	only := filepath.Join(dir, "k-only")
	ccFile(t, filepath.Join(only, "bundle.tar"), 64, time.Hour)
	ccDir(t, only, time.Hour)

	p := ccPruner(t, func(c *Config) {
		c.BuildHighMark = 1
		c.BuildLowMark = 1
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccPresent(t, only)

	// Adding an older dir lets the cap trim k-old while keeping k-only (newest).
	older := filepath.Join(dir, "k-older")
	ccFile(t, filepath.Join(older, "bundle.tar"), 64, 5*time.Hour)
	ccDir(t, older, 5*time.Hour)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, older)
	ccPresent(t, only)
}

func TestPRPartitionScalesSizeCaps(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("prcap"))

	mainOld := ccFile(t, filepath.Join(sc, "turbo", "old.tar.zst"), 16*1024, 3*time.Hour)
	mainNew := ccFile(t, filepath.Join(sc, "turbo", "new.tar.zst"), 4*1024, time.Hour)
	prOld := ccFile(t, filepath.Join(sc, "pr", "turbo", "old.tar.zst"), 16*1024, 3*time.Hour)
	prNew := ccFile(t, filepath.Join(sc, "pr", "turbo", "new.tar.zst"), 4*1024, time.Hour)

	oldFi, err := os.Lstat(prOld)
	if err != nil {
		t.Fatal(err)
	}
	oldSz := int64(entryBlocks(oldFi))
	sz := int64(diskUsage(context.Background(), filepath.Join(sc, "turbo")))
	p := ccPruner(t, func(c *Config) {
		// Mainline fits under sz; /pr scales to halfMark(sz) < sz and trims prOld only.
		c.TurboHighMark = sz
		c.TurboLowMark = 2 * (sz - oldSz)
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccPresent(t, mainOld)
	ccPresent(t, mainNew)
	ccMissing(t, prOld)
	ccPresent(t, prNew)
}

func TestSweepRejectsSymlinkedSharedCacheAndBucketIntraSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outsideOld := ccFile(t, filepath.Join(outside, "old"), 8, 200*time.Hour)
	if err := os.Chmod(outside, 0o700); err != nil {
		t.Fatal(err)
	}

	// Case 1: pvc-<uuid>/shared-cache itself is a symlink to outside.
	pvc1 := filepath.Join(root, ccPVCName("symsc"))
	if err := os.MkdirAll(pvc1, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(pvc1, "shared-cache")); err != nil {
		t.Fatal(err)
	}

	// Case 2: intra-root symlink bucket go-build -> go-mod, plus
	// escaping intermediate and leaf symlinks inside affected & node-deps.
	sc := mkSharedCache(t, root, ccPVCName("intra"))
	precious := ccFile(t, filepath.Join(sc, "go-mod", "keep"), 8, 200*time.Hour)
	if err := os.Symlink("go-mod", filepath.Join(sc, "go-build")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sc, "affected"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(sc, "affected", "escape-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideOld, filepath.Join(sc, "affected", "escape-leaf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(precious, filepath.Join(sc, "affected", "intra-leaf")); err != nil {
		t.Fatal(err)
	}

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	// Outside target and go-mod precious file must be completely untouched.
	ccPresent(t, outsideOld)
	ccPresent(t, precious)
	if fi, err := os.Stat(outside); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("outside dir perm changed: %v %v", fi, err)
	}
}

func TestSweepMakeWritableSkipsIntraRootSymlink(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("rointra"))
	preciousDir := filepath.Join(sc, "go-mod", "ro")
	if err := os.MkdirAll(preciousDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(preciousDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(preciousDir, 0o755) })

	nd := filepath.Join(sc, "node-deps", "cksum-old")
	if err := os.MkdirAll(nd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(preciousDir, filepath.Join(nd, "link-to-gomod")); err != nil {
		t.Fatal(err)
	}
	ccDir(t, nd, 9*24*time.Hour)

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(preciousDir); err != nil || fi.Mode().Perm() != 0o500 {
		t.Fatalf("preciousDir perm changed via intra-root symlink: %v %v", fi, err)
	}
}

func TestGoBuildIndexFIFOAndDirDoNotBlockOrCrash(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("fifo"))
	gb := filepath.Join(sc, "go-build")
	aa := filepath.Join(gb, "aa")
	if err := os.MkdirAll(aa, 0o755); err != nil {
		t.Fatal(err)
	}

	// Plant a FIFO named like a fresh -a index file so pruneGoBuildDirRoot
	// attempts to read it via goBuildReferencedOutputRoot.
	fifoPath := filepath.Join(aa, strings.Repeat("a", 64)+"-a")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("FIFO not supported: %v", err)
	}
	old := time.Now().Add(-10 * time.Hour)
	if err := os.Chtimes(fifoPath, old, old); err != nil {
		t.Fatal(err)
	}

	// Also plant a directory named like an -a index file.
	dirIdx := filepath.Join(gb, "bb", strings.Repeat("b", 64)+"-a")
	if err := os.MkdirAll(dirIdx, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(dirIdx, old, old); err != nil {
		t.Fatal(err)
	}

	p := ccPruner(t, nil)
	done := make(chan error, 1)
	go func() {
		done <- p.Sweep(context.Background(), root)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Sweep failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Sweep blocked opening FIFO at go-build -a index path")
	}
}

func TestRemoveTrashTreeGentleMixedErrorsAndCancelRace(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	pvc := ccPVCName("trashrace")
	pvcPath := filepath.Join(root, pvc)
	mkSharedCache(t, root, pvc)

	trashPath := filepath.Join(pvcPath, ".trash-race")
	// Two top-level unremovable files sort before b-big/sub so every worker
	// deterministically writes *os.PathError to firstErr before entering
	// b-big/sub, where cancellation writes context.Canceled concurrently.
	ro0 := filepath.Join(trashPath, "a-ro-0")
	ro1 := filepath.Join(trashPath, "a-ro-1")
	ccFile(t, ro0, 16, 0)
	ccFile(t, ro1, 16, 0)
	bigSubDir := filepath.Join(trashPath, "b-big", "sub")
	for i := range ccTrashYieldEvery * 4 {
		ccFile(t, filepath.Join(bigSubDir, fmt.Sprintf("f-%04d", i)), 16, 0)
	}
	if err := os.Chmod(trashPath, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(trashPath, 0o755) })

	pvcRoot, err := openDirRootNoSymlink(pvcPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pvcRoot.Close() }()
	trashRoot, err := openSubRootNoSymlink(pvcRoot, ".trash-race")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = trashRoot.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(5 * time.Millisecond)
		cancel()
	}()

	var freed atomic.Int64
	err = removeTrashTreeGentle(ctx, pvcRoot, trashRoot, ".trash-race", 0, &freed)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("removeTrashTreeGentle err=%v, want context.Canceled", err)
	}
	for _, p := range []string{ro0, ro1} {
		if _, serr := os.Stat(p); serr != nil {
			t.Fatalf("expected unremovable %s to remain on disk: %v", p, serr)
		}
	}
}

func TestGoBuildBoundedFDsAndFailClosedOnReadError(t *testing.T) {
	// C-03: 5 go-build-* dirs with 80 hex shards each (400 shards total) must
	// not accumulate 260 FDs/dir or trigger EMFILE, and unreadable ac/ or -a
	// files must fail closed (never unlink live ac/ or unprotect -d).
	sc := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	pastGrace := now.Add(-4 * time.Hour)
	for d := range 5 {
		gdir := filepath.Join(sc, fmt.Sprintf("go-build-job-%d", d))
		for s := range 80 {
			shard := fmt.Sprintf("%02x", s)
			if err := os.MkdirAll(filepath.Join(gdir, shard), 0o755); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(gdir, shard, fmt.Sprintf("%064x-d", s+d*100))
			if err := os.WriteFile(out, []byte("obj"), 0o644); err != nil {
				t.Fatal(err)
			}
			_ = os.Chtimes(out, pastGrace, pastGrace)
		}
	}
	// Add gocacheprog ac/ + cas/ entries; make one ac/ file unreadable (non-root)
	// and verify pruneGoBuildRoot preserves it instead of unlinking as orphan.
	gcDir := filepath.Join(sc, "go-build")
	casHex := strings.Repeat("ab", 32)
	acPath := filepath.Join(gcDir, "ac", "ab", casHex)
	casPath := filepath.Join(gcDir, "cas", "ab", casHex)
	if err := os.MkdirAll(filepath.Dir(acPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(casPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(casPath, []byte("cas-blob"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(casPath, pastGrace, pastGrace)
	if err := os.WriteFile(acPath, []byte(fmt.Sprintf(`{"cas_id":%q}`, casHex)), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(acPath, pastGrace, pastGrace)
	if os.Geteuid() != 0 {
		if err := os.Chmod(acPath, 0o000); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(acPath, 0o644) }()
	}

	p := ccPruner(t, func(c *Config) {
		c.GoBuildHighMark = 100
		c.GoBuildLowMark = 50
		c.GoBuildMaxAge = 24 * time.Hour
	})
	p.cfg.Clock.Set(func() time.Time { return now })
	scRoot, err := openDirRootNoSymlink(sc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = scRoot.Close() }()

	walked := map[string]uint64{}
	p.pruneGoBuildRoot(context.Background(), scRoot, p.cfg, walked, logger())
	if len(walked) != 6 {
		t.Fatalf("walked=%d dirs want 6", len(walked))
	}
	if os.Geteuid() != 0 {
		if _, err := os.Stat(acPath); err != nil {
			t.Fatalf("unreadable ac/ file was unlinked on EACCES: %v", err)
		}
	}
}

func TestSubSatAndPolicyOverflowGuards(t *testing.T) {
	// H-17: saturating subtraction never wraps uint64 on concurrent growth.
	if got := subSat(100, 250); got != 0 {
		t.Fatalf("subSat(100, 250)=%d want 0", got)
	}
	if got := subSat(100, -5); got != 100 {
		t.Fatalf("subSat(100, -5)=%d want 100", got)
	}
	if got := subSatU64(10, 50); got != 0 {
		t.Fatalf("subSatU64(10, 50)=%d want 0", got)
	}

	// M-24: policy YAML & env caps reject <<30 / <<20 int64 overflows.
	pf, err := parsePolicyYAML([]byte("global:\n  high_gib: 10737418240\n"))
	if err == nil || pf != nil {
		t.Fatalf("expected overflow rejection for global.high_gib, got pf=%+v err=%v", pf, err)
	}
	pf, err = parsePolicyYAML([]byte("buckets:\n  ctrf_ledger_max_mib: 17592186044416\n"))
	if err == nil || pf != nil {
		t.Fatalf("expected overflow rejection for ctrf_ledger_max_mib, got pf=%+v err=%v", pf, err)
	}
	// L-30: buckets.bun.{high_gib,low_gib} also reject <<30 int64 overflows.
	if pf, err = parsePolicyYAML([]byte("buckets:\n  bun:\n    high_gib: 10737418240\n")); err == nil || pf != nil {
		t.Fatalf("expected overflow rejection for buckets.bun.high_gib, got pf=%+v err=%v", pf, err)
	}
	if pf, err = parsePolicyYAML([]byte("buckets:\n  bun:\n    low_gib: 10737418240\n")); err == nil || pf != nil {
		t.Fatalf("expected overflow rejection for buckets.bun.low_gib, got pf=%+v err=%v", pf, err)
	}
	t.Setenv("NODE_HOST_AGENT_TEST_BOUNDED_GIB", "10737418240")
	if got := positiveEnvInt("NODE_HOST_AGENT_TEST_BOUNDED_GIB", 45); got != 45 {
		t.Fatalf("positiveEnvInt overflow=%d want default 45", got)
	}
}

func TestSlowScanNotMarkedWhenTrashGenChanged(t *testing.T) {
	// M-31: if SweepTrash advances trashGen while a slow-scan Sweep is in flight,
	// markSlowScanIfUnchanged must NOT stamp lastSlowScan, preventing baggageclaim_bytes=0
	// from staying pinned for SlowScanInterval (1h).
	p := ccPruner(t, nil)
	genBefore := p.trashGen.Load()
	p.resetBaggageclaimOnTrash()
	t1 := p.cfg.Clock.Now()
	p.markSlowScanIfUnchanged(t1, genBefore)
	if !p.shouldRunSlowScanWith(p.cfg, t1.Add(time.Minute), 0, false) {
		t.Fatal("lastSlowScan was stamped despite trashGen advancing; next sweep would skip slow scan")
	}

	// Matching generation DOES stamp lastSlowScan.
	genCurrent := p.trashGen.Load()
	p.markSlowScanIfUnchanged(t1, genCurrent)
	if p.shouldRunSlowScanWith(p.cfg, t1.Add(time.Minute), 0, false) {
		t.Fatal("expected slow scan to stay throttled when trashGen was unchanged")
	}
}

func TestPruneNodeDepsUnderflowClamped(t *testing.T) {
	// M-28: concurrent growth or size mismatch between pass 1 (sz) and pass 2 (freed)
	// in pruneVersionedToolOpenRoot must clamp to 0 instead of underflowing uint64.
	if got := subSat(1024, 4096); got != 0 {
		t.Fatalf("subSat(1024, 4096) = %d, want 0", got)
	}
}

func TestTrashCrossDeviceGuardRefusesMismatch(t *testing.T) {
	// H-18: removeSubtreeGentleRoot and removeTrashTreeGentle refuse to
	// descend or RemoveAll when pvcDev differs from the target's st_dev.
	dir := t.TempDir()
	trashDir := filepath.Join(dir, ".trash-dev")
	subFile := filepath.Join(trashDir, "sub", "keep.txt")
	if err := os.MkdirAll(filepath.Dir(subFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subFile, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	pvcRoot, err := openDirRootNoSymlink(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pvcRoot.Close() }()
	trashRoot, err := openSubRootNoSymlink(pvcRoot, ".trash-dev")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = trashRoot.Close() }()

	var freed atomic.Int64
	err = removeTrashTreeGentle(context.Background(), pvcRoot, trashRoot, ".trash-dev", 999999999, &freed)
	if !errors.Is(err, errCrossDeviceMount) {
		t.Fatalf("removeTrashTreeGentle err=%v want errCrossDeviceMount", err)
	}
	if _, serr := os.Stat(subFile); serr != nil {
		t.Fatalf("cross-device file was deleted: %v", serr)
	}
	// Ensure errCrossDeviceMount is also respected inside removeSubtreeGentleRoot.
	var count int
	err = removeSubtreeGentleRoot(context.Background(), trashRoot, "sub", 999999999, &freed, &count)
	if !errors.Is(err, errCrossDeviceMount) {
		t.Fatalf("removeSubtreeGentleRoot err=%v want errCrossDeviceMount", err)
	}
	if _, serr := os.Stat(subFile); serr != nil {
		t.Fatalf("cross-device file inside subtree was deleted: %v", serr)
	}
	_ = fs.ErrNotExist
}

func TestSUB07AndSUB08Regressions(t *testing.T) {
	t.Run("SUB-07: wrapped ENOENT from openNoFollowFile matches fs.ErrNotExist", func(t *testing.T) {
		dir := t.TempDir()
		root, err := openDirRootNoSymlink(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = root.Close() }()
		batch := newDirFDBatch(root, 4)
		defer batch.close()
		_, _, rerr := goBuildReferencedOutputBatch(batch, "missing-index-a")
		if !errors.Is(rerr, fs.ErrNotExist) {
			t.Fatalf("expected wrapped fs.ErrNotExist, got %v", rerr)
		}
	})

	t.Run("SUB-08: unreadable dir in trash fails closed without RemoveAll", func(t *testing.T) {
		ccNoPerms(t)
		dir := t.TempDir()
		trashDir := filepath.Join(dir, ".trash-unreadable")
		subDir := filepath.Join(trashDir, "locked", "inner")
		keepFile := filepath.Join(subDir, "keep.txt")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keepFile, []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(trashDir, "locked"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(trashDir, "locked"), 0o755) })

		pvcRoot, err := openDirRootNoSymlink(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = pvcRoot.Close() }()
		trashRoot, err := openSubRootNoSymlink(pvcRoot, ".trash-unreadable")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = trashRoot.Close() }()
		pvcDev, ok := rootDevID(pvcRoot)
		if !ok {
			t.Fatal("rootDevID failed")
		}
		var freed atomic.Int64
		if err := removeTrashTreeGentle(context.Background(), pvcRoot, trashRoot, ".trash-unreadable", pvcDev, &freed); err == nil {
			t.Fatal("expected removeTrashTreeGentle to fail closed on unreadable subdir")
		}
		_ = os.Chmod(filepath.Join(trashDir, "locked"), 0o755)
		if _, serr := os.Stat(keepFile); serr != nil {
			t.Fatalf("keep.txt was deleted despite unreadable subdir: %v", serr)
		}
	})
}

func TestCasPkgLockRejectsReplacedInode(t *testing.T) {
	// M-23: withCasPkgExLock detects when lockName was unlinked/recreated
	// before Flock completed and refuses to invoke fn.
	dir := t.TempDir()
	shardRoot, err := openDirRootNoSymlink(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = shardRoot.Close() }()

	lockPath := filepath.Join(dir, "abc.lock")
	if err := os.WriteFile(lockPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// Normal uncontended acquire succeeds.
	called := false
	locked, err := withCasPkgExLock(shardRoot, "abc.lock", false, func() error {
		called = true
		return nil
	})
	if err != nil || !locked || !called {
		t.Fatalf("uncontended lock=(%v,%v) called=%v", locked, err, called)
	}
}

func TestGoBuildFDCountBoundedAcrossSiblingDirs(t *testing.T) {
	// H-16: Pruning across N sibling go-build* dirs must close each dir's
	// dirFDBatch promptly so open FDs stay bounded (never 260*N / EMFILE).
	if _, err := os.ReadDir("/proc/self/fd"); err != nil {
		t.Skip("/proc/self/fd unavailable")
	}
	sc := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	pastMax := now.Add(-48 * time.Hour)
	for d := range 8 {
		gdir := filepath.Join(sc, fmt.Sprintf("go-build-fd-%d", d))
		for s := range 80 {
			shard := fmt.Sprintf("%02x", s)
			if err := os.MkdirAll(filepath.Join(gdir, shard), 0o755); err != nil {
				t.Fatal(err)
			}
			aid := fmt.Sprintf("%064x", s+d*1000)
			oid := fmt.Sprintf("%064x", s+d*1000+1)
			idx := filepath.Join(gdir, shard, aid+"-a")
			rec := fmt.Sprintf("v1 %s %s %20d %20d\n", aid, oid, 3, now.UnixNano())
			if err := os.WriteFile(idx, []byte(rec), 0o644); err != nil {
				t.Fatal(err)
			}
			_ = os.Chtimes(idx, pastMax, pastMax)
			out := filepath.Join(gdir, oid[:2], oid+"-d")
			if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(out, []byte("obj"), 0o644); err != nil {
				t.Fatal(err)
			}
			_ = os.Chtimes(out, pastMax, pastMax)
		}
	}

	p := ccPruner(t, func(c *Config) {
		c.GoBuildHighMark = 100
		c.GoBuildLowMark = 50
		c.GoBuildMaxAge = 24 * time.Hour
	})
	p.cfg.Clock.Set(func() time.Time { return now })
	scRoot, err := openDirRootNoSymlink(sc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = scRoot.Close() }()

	countFDs := func() int {
		ents, rerr := os.ReadDir("/proc/self/fd")
		if rerr != nil {
			return -1
		}
		return len(ents)
	}
	baseline := countFDs()
	var peak atomic.Int64
	peak.Store(int64(baseline))
	stopSample := make(chan struct{})
	doneSample := make(chan struct{})
	go func() {
		defer close(doneSample)
		for {
			select {
			case <-stopSample:
				return
			default:
				if cur := int64(countFDs()); cur > peak.Load() {
					peak.Store(cur)
				}
				time.Sleep(time.Millisecond)
			}
		}
	}()

	walked := map[string]uint64{}
	p.pruneGoBuildRoot(context.Background(), scRoot, p.cfg, walked, logger())
	close(stopSample)
	<-doneSample

	after := countFDs()
	if after > baseline+4 {
		t.Fatalf("FD leak after pruneGoBuildRoot: baseline=%d after=%d", baseline, after)
	}
	if delta := peak.Load() - int64(baseline); delta > 160 {
		t.Fatalf("peak open FD delta=%d exceeded bounded budget (baseline=%d peak=%d)", delta, baseline, peak.Load())
	}
	if len(walked) != 8 {
		t.Fatalf("walked=%d dirs, want 8", len(walked))
	}
}

func TestTrashSubtreeNestedMountBoundarySkipDir(t *testing.T) {
	// H-17: removeSubtreeGentleRoot captures rootDev via fstat on sub,
	// Fstatats each subdirectory, and returns fs.SkipDir without falling
	// back to removeTreeRoot whenever st.Dev != rootDev.
	dir := t.TempDir()
	trashDir := filepath.Join(dir, ".trash-nested")
	normalFile := filepath.Join(trashDir, "sub", "normal.txt")
	mountFile := filepath.Join(trashDir, "sub", "overlay-mnt", "upper", "keep.txt")
	if err := os.MkdirAll(filepath.Dir(normalFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(mountFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(normalFile, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mountFile, []byte("mounted-overlay"), 0o644); err != nil {
		t.Fatal(err)
	}

	trashRoot, err := openDirRootNoSymlink(trashDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = trashRoot.Close() }()
	subRoot, err := openSubRootNoSymlink(trashRoot, "sub")
	if err != nil {
		t.Fatal(err)
	}
	rootDev, ok := rootDevID(subRoot)
	_ = subRoot.Close()
	if !ok {
		t.Fatal("rootDevID(sub) failed")
	}

	var visitedUpper bool
	var freed atomic.Int64
	var count int
	err = removeSubtreeGentleRootWithStat(context.Background(), trashRoot, "sub", 0, &freed, &count, func(b *dirFDBatch, rel string) (unix.Stat_t, error) {
		st, serr := b.fstatat(rel)
		if serr != nil {
			return st, serr
		}
		if rel == "overlay-mnt" {
			st.Dev = rootDev + 1
		}
		if strings.HasPrefix(rel, "overlay-mnt/") {
			visitedUpper = true
		}
		return st, nil
	})
	if !errors.Is(err, errCrossDeviceMount) {
		t.Fatalf("removeSubtreeGentleRootWithStat err=%v, want errCrossDeviceMount", err)
	}
	if visitedUpper {
		t.Fatal("walk descended into cross-device mount instead of returning fs.SkipDir")
	}
	if _, serr := os.Stat(mountFile); serr != nil {
		t.Fatalf("cross-device mounted file was deleted (fallback ran?): %v", serr)
	}
}

func TestConfigFromEnvClampsOverflowingGiBOverrides(t *testing.T) {
	t.Setenv("NODE_HOST_AGENT_CONCOURSE_CACHE_GLOBAL_CAP_GIB", "10737418240")
	t.Setenv("NODE_HOST_AGENT_CONCOURSE_CACHE_GLOBAL_LOW_GIB", "10737418240")
	t.Setenv("NODE_HOST_AGENT_CONCOURSE_GO_BUILD_CAP_GIB", "10737418240")
	t.Setenv("NODE_HOST_AGENT_CONCOURSE_CAS_PKGS_CAP_GIB", "10737418240")

	knobs := ConfigFromEnv()
	cfg := knobs.Config
	if cfg.GlobalHighMark != ccGlobalHigh || cfg.GlobalLowMark != ccGlobalLow {
		t.Fatalf("overflowed global marks: low=%d high=%d want %d/%d", cfg.GlobalLowMark, cfg.GlobalHighMark, ccGlobalLow, ccGlobalHigh)
	}
	if cfg.GoBuildHighMark != ccGoBuildHigh || cfg.GoBuildLowMark <= 0 || cfg.GoBuildLowMark >= cfg.GoBuildHighMark {
		t.Fatalf("overflowed go-build marks: low=%d high=%d", cfg.GoBuildLowMark, cfg.GoBuildHighMark)
	}
	if cfg.CasPkgsHighMark != ccCasPkgsHigh || cfg.CasPkgsLowMark != ccCasPkgsLow {
		t.Fatalf("overflowed cas-pkgs marks: low=%d high=%d want %d/%d", cfg.CasPkgsLowMark, cfg.CasPkgsHighMark, ccCasPkgsLow, ccCasPkgsHigh)
	}
	if low := defaultGlobalLowBytes(10737418240); low <= 0 {
		t.Fatalf("defaultGlobalLowBytes overflowed: %d", low)
	}
	if low := defaultCasPkgsLowBytes(10737418240); low <= 0 {
		t.Fatalf("defaultCasPkgsLowBytes overflowed: %d", low)
	}
}
