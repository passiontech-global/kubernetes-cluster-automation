// fsutil_test.go — the du/find helper unit contracts: filesByAge
// carries ALLOCATED blocks (not apparent size) so the go-build trim
// accumulator moves in the same du-style units as diskUsage and the
// size marks, and the node-deps lock-file bytesFreed reports the same
// units. Sparse files are the discriminator: huge apparent Size(),
// tiny st_blocks×512 footprint.
package concoursecache

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
)

// ccSparseFile writes a sparse file — 1 byte, a 1MiB hole, 1 byte —
// and ages its mtime. On a filesystem honoring sparseness (tmpfs,
// ext4, overlayfs all do) the allocated footprint stays far below
// the apparent size.
func ccSparseFile(t *testing.T, path string, age time.Duration) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("x"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(1<<20, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("y"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-age)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestFilesByAgeCarriesBlocks: the trim candidates' size field is the
// allocated footprint (entryBlocks), not apparent Size — the pre-fix
// code mixed apparent size into accumulators compared against
// diskUsage totals and the block-unit size marks, so a sparse file's
// bloated apparent size would evict far more than the cap asked for
// and over-report bytesFreed.
func TestFilesByAgeCarriesBlocks(t *testing.T) {
	dir := t.TempDir()
	p := ccSparseFile(t, filepath.Join(dir, "sparse"), 48*time.Hour)

	files := filesByAge(context.Background(), dir)
	if len(files) != 1 {
		t.Fatalf("files = %d want 1", len(files))
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	want := int64(entryBlocks(fi))
	if files[0].size != want {
		t.Fatalf("filesByAge size = %d, want the allocated footprint %d "+
			"(apparent size %d)", files[0].size, want, fi.Size())
	}
	// The unit consistency the fix exists for: the candidate's size
	// never exceeds the tree du it is trimmed against (a sparse file's
	// apparent size CAN — entryBlocks never does).
	if du := diskUsage(context.Background(), dir); files[0].size > int64(du) {
		t.Fatalf("candidate size %d exceeds tree du %d — unit mismatch",
			files[0].size, du)
	}
}

// TestNodeDepsLockBytesFreedUsesBlocks: the depth-1 lock/tmp
// prune reports bytesFreed in allocated blocks like every other
// bytesFreed site — a sparse lock file contributes its footprint,
// not its apparent size.
func TestNodeDepsLockBytesFreedUsesBlocks(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("nd"))
	nd := filepath.Join(sc, "node-deps")

	lock := ccSparseFile(t, filepath.Join(nd, "sparse.lock"), 62*time.Minute)
	fi, err := os.Lstat(lock)
	if err != nil {
		t.Fatal(err)
	}
	want := float64(entryBlocks(fi))

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	ccMissing(t, lock)
	if got := testutil.ToFloat64(p.bytesFreed); got != want {
		t.Fatalf("bytesFreed = %v, want the allocated footprint %v "+
			"(apparent size %d)", got, want, fi.Size())
	}
}

// TestEntryBlocksSparseNeverFallsBackToApparent: a sparse file's
// st.Blocks is 0 — the pre-fix `ok && st.Blocks > 0` guard fell back
// to apparent Size() exactly there, so a single huge sparse file
// inflated the trim accumulator past the size marks in one step.
// Blocks×512 is returned whenever the stat is syscall-backed, 0
// included; only a non-syscall Sys() (the never-in-practice branch)
// falls back.
func TestEntryBlocksSparseNeverFallsBackToApparent(t *testing.T) {
	p := ccSparseFile(t, filepath.Join(t.TempDir(), "sparse"), 0)
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("no syscall.Stat_t on this platform")
	}
	if st.Blocks == 0 {
		t.Skip("filesystem did not honor sparseness — nothing to assert")
	}
	want := uint64(st.Blocks) * 512
	if got := entryBlocks(fi); got != want {
		t.Fatalf("entryBlocks = %d want %d (apparent size %d)",
			got, want, fi.Size())
	}
}

func TestDirFDBatchCachesEvictsAndRejectsSymlinks(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"00", "01", "02", "03"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, sub, "data"), []byte("payload"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(t.TempDir(), "escape")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "victim"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "symdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "victim"), filepath.Join(dir, "00", "symfile")); err != nil {
		t.Fatal(err)
	}

	root, err := openDirRootNoSymlink(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	// Use limit=2 across 4 shards so FIFO eviction + re-open are exercised.
	batch := newDirFDBatch(root, 2)
	defer batch.close()

	for _, sub := range []string{"00", "01", "02", "03"} {
		rel := filepath.ToSlash(filepath.Join(sub, "data"))
		var got string
		if err := batch.openNoFollowFile(rel, func(fd int, _ *unix.Stat_t) error {
			var buf [16]byte
			n, rerr := unix.Read(fd, buf[:])
			if rerr != nil {
				return rerr
			}
			got = string(buf[:n])
			return nil
		}); err != nil {
			t.Fatalf("openNoFollowFile(%s): %v", rel, err)
		}
		if got != "payload" {
			t.Fatalf("read %s = %q, want payload", rel, got)
		}
	}
	if len(batch.fds) > 2 {
		t.Fatalf("cached dir fds = %d, exceeds limit 2", len(batch.fds))
	}

	// Reject symlinked dir and symlinked file without touching outside target.
	if err := batch.unlink("symdir/victim", 0); err == nil {
		t.Fatal("expected symlink dir unlink to fail")
	}
	if err := batch.openNoFollowFile("00/symfile", func(int, *unix.Stat_t) error { return nil }); err == nil {
		t.Fatal("expected symlink file open to fail")
	}
	if _, err := os.Stat(filepath.Join(outside, "victim")); err != nil {
		t.Fatalf("outside victim touched unexpectedly: %v", err)
	}

	// Unlink regular files and collapse empty shard dirs (testing AT_REMOVEDIR eviction).
	for _, sub := range []string{"00", "01", "02", "03"} {
		if err := batch.unlink(sub+"/data", 0); err != nil {
			t.Fatalf("unlink %s/data: %v", sub, err)
		}
		if sub == "00" {
			_ = unix.Unlinkat(func() int { fd, _ := batch.dirFD("00"); return fd }(), "symfile", 0)
		}
		if err := batch.unlink(sub, unix.AT_REMOVEDIR); err != nil {
			t.Fatalf("rmdir %s: %v", sub, err)
		}
		if _, cached := batch.fds[sub]; cached {
			t.Fatalf("dir %s still cached after AT_REMOVEDIR", sub)
		}
	}
	if len(batch.order) != len(batch.fds) {
		t.Fatalf("L-30: batch.order (%v) out of sync with batch.fds (%d)", batch.order, len(batch.fds))
	}
	batch.evict(".")
	if len(batch.order) != 0 || len(batch.fds) != 0 {
		t.Fatalf("L-30: batch.order/fds leaked after evict(.): order=%v fds=%d", batch.order, len(batch.fds))
	}
}
