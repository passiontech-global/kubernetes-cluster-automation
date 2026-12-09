//go:build unix

package fsx

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
)

// The EBUSY/EXDEV bind-mount fallback is unix-only (stat_other.go
// reports isBindMountRenameErr=false elsewhere), so these tests are
// unix-tagged: stub the package RenameFile seam, force the errno,
// and prove WriteFileAtomic* degrade to the direct fsync'd write —
// and that any OTHER rename error still propagates.
func TestWriteFileAtomicFallbackOnBindMountErrno(t *testing.T) {
	for _, errno := range []error{syscall.EBUSY, syscall.EXDEV} {
		t.Run(errno.Error(), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "etc-hosts")

			t.Cleanup(SetRenameFile(func(string, string) error { return errno }))

			if err := WriteFileAtomic(path, "127.0.0.1 localhost\n"); err != nil {
				t.Fatalf("WriteFileAtomic: %v", err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != "127.0.0.1 localhost\n" {
				t.Fatalf("fallback content = %q", got)
			}
			// The staging file must have been swept — only the
			// direct-written target remains.
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != "etc-hosts" {
				t.Fatalf("staging leaked after fallback: %d entries", len(entries))
			}
		})
	}
}

// A rename failure that is NOT the bind-mount blind spot must
// propagate — silently degrading to a torn-write fallback on, say,
// EACCES would hide a real permission problem.
func TestWriteFileAtomicNoFallbackOnOtherRenameError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")

	t.Cleanup(SetRenameFile(func(string, string) error { return syscall.EACCES }))

	if err := WriteFileAtomic(path, "x"); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("WriteFileAtomic = %v, want EACCES", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("non-fallback error must not install the target")
	}
}

// FileStatKey fingerprints dev:ino:size:mtime — an atomic rewrite
// lands a NEW inode so the key MUST change even for identical
// content, and a missing file returns the os.Stat error.
func TestFileStatKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bundle.pem")
	if err := os.WriteFile(path, []byte("cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	k1, err := FileStatKey(path)
	if err != nil {
		t.Fatalf("FileStatKey: %v", err)
	}
	// Same content rewritten atomically → new inode → new key.
	if err := WriteFileAtomic(path, "cert"); err != nil {
		t.Fatal(err)
	}
	k2, err := FileStatKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if k1 == k2 {
		t.Fatal("atomic rewrite kept the same stat key — inode not rotated")
	}
	if _, err := FileStatKey(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("FileStatKey(missing) = %v, want ErrNotExist", err)
	}
}

func TestWriteFileAtomicNoSyncFallbackAndError(t *testing.T) {
	for _, errno := range []error{syscall.EBUSY, syscall.EXDEV} {
		t.Run(errno.Error(), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "metric.prom")

			t.Cleanup(SetRenameFile(func(string, string) error { return errno }))

			if err := WriteFileAtomicNoSync(path, "up 1\n"); err != nil {
				t.Fatalf("WriteFileAtomicNoSync: %v", err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != "up 1\n" {
				t.Fatalf("fallback content = %q, want %q", got, "up 1\n")
			}
		})
	}

	t.Run("other_error", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "metric.prom")

		t.Cleanup(SetRenameFile(func(string, string) error { return syscall.EACCES }))

		if err := WriteFileAtomicNoSync(path, "up 1\n"); !errors.Is(err, syscall.EACCES) {
			t.Fatalf("WriteFileAtomicNoSync = %v, want EACCES", err)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("non-fallback error must not install the target")
		}
	})
}

func resetBindMountMemoForTest(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		bindMountMu.Lock()
		clear(bindMountMemo)
		bindMountMu.Unlock()
	})
}

func TestWriteFileAtomicEBUSYMemoization(t *testing.T) {
	resetBindMountMemoForTest(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	uncleanPath := filepath.Join(dir, ".", "hosts")

	var renameCalls atomic.Int64
	t.Cleanup(SetRenameFile(func(string, string) error {
		renameCalls.Add(1)
		return syscall.EBUSY
	}))

	if err := WriteFileAtomic(path, "v1\n"); err != nil {
		t.Fatalf("first WriteFileAtomic: %v", err)
	}
	if err := WriteFileAtomic(uncleanPath, "v2\n"); err != nil {
		t.Fatalf("second WriteFileAtomic: %v", err)
	}
	if err := WriteFileAtomicBytes(path, []byte("v3\n")); err != nil {
		t.Fatalf("WriteFileAtomicBytes: %v", err)
	}
	if err := WriteFileAtomicNoSync(path, "v4\n"); err != nil {
		t.Fatalf("WriteFileAtomicNoSync: %v", err)
	}
	if got := renameCalls.Load(); got != 1 {
		t.Fatalf("RenameFile calls = %d, want 1 (EBUSY should be memoized across WriteFileAtomic*)", got)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "v4\n" {
		t.Fatalf("content = %q, want %q", got, "v4\n")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "hosts" {
		t.Fatalf("unexpected dir entries: %d", len(entries))
	}

	// EXDEV must NOT be memoized as a bind-mount EBUSY.
	exdevPath := filepath.Join(dir, "exdev")
	var exdevCalls atomic.Int64
	t.Cleanup(SetRenameFile(func(string, string) error {
		exdevCalls.Add(1)
		return syscall.EXDEV
	}))
	if err := WriteFileAtomic(exdevPath, "a"); err != nil {
		t.Fatalf("EXDEV 1: %v", err)
	}
	if err := WriteFileAtomic(exdevPath, "b"); err != nil {
		t.Fatalf("EXDEV 2: %v", err)
	}
	if got := exdevCalls.Load(); got != 2 {
		t.Fatalf("EXDEV RenameFile calls = %d, want 2 (EXDEV must not memoize)", got)
	}
}

func TestWriteFileAtomicEBUSYMemoInvalidatedOnInodeChange(t *testing.T) {
	resetBindMountMemoForTest(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")

	var renameCalls atomic.Int64
	t.Cleanup(SetRenameFile(func(string, string) error {
		renameCalls.Add(1)
		return syscall.EBUSY
	}))

	if err := WriteFileAtomic(path, "v1\n"); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, "v2\n"); err != nil {
		t.Fatal(err)
	}
	if got := renameCalls.Load(); got != 1 {
		t.Fatalf("before inode change: renameCalls = %d, want 1", got)
	}

	// Unlink and recreate with a new inode.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("new-inode\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := WriteFileAtomic(path, "v3\n"); err != nil {
		t.Fatal(err)
	}
	if got := renameCalls.Load(); got != 2 {
		t.Fatalf("after inode change: renameCalls = %d, want 2", got)
	}
}

func TestWriteFileAtomicEBUSYMemoInvalidatedOnRenameSwap(t *testing.T) {
	resetBindMountMemoForTest(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")

	t.Cleanup(SetRenameFile(func(string, string) error { return syscall.EBUSY }))
	if err := WriteFileAtomic(path, "v1\n"); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(SetRenameFile(func(string, string) error { return syscall.EPERM }))
	if err := WriteFileAtomic(path, "v2\n"); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("after RenameFile swap: err = %v, want EPERM", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "v1\n" {
		t.Fatalf("content = %q, want %q", got, "v1\n")
	}
}

func TestWriteFileAtomicEBUSYMemoEvictedOnDirectWriteError(t *testing.T) {
	resetBindMountMemoForTest(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")

	t.Cleanup(SetRenameFile(func(string, string) error { return syscall.EBUSY }))

	if err := WriteFileAtomic(path, "v1\n"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o644) })

	// Skip when running as root (uid 0 bypasses 0444 write checks).
	if os.Geteuid() == 0 {
		t.Skip("running as root; 0444 does not reject O_WRONLY")
	}

	if err := WriteFileAtomic(path, "v2\n"); err == nil {
		t.Fatal("expected direct write error on 0444 file")
	}
	bindMountMu.RLock()
	_, exists := bindMountMemo[filepath.Clean(path)]
	bindMountMu.RUnlock()
	if exists {
		t.Fatal("memo entry was not evicted after direct write error")
	}

	// Also verify WriteFileAtomicNoSync eviction on direct-write error.
	nsPath := filepath.Join(dir, "metric.prom")
	if err := WriteFileAtomicNoSync(nsPath, "up 1\n"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(nsPath, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(nsPath, 0o644) })
	if err := WriteFileAtomicNoSync(nsPath, "up 2\n"); err == nil {
		t.Fatal("expected NoSync direct write error on 0444 file")
	}
	bindMountMu.RLock()
	_, exists = bindMountMemo[filepath.Clean(nsPath)]
	bindMountMu.RUnlock()
	if exists {
		t.Fatal("NoSync memo entry was not evicted after direct write error")
	}
}

func TestWriteFileAtomicEBUSYMemoCapBounded(t *testing.T) {
	resetBindMountMemoForTest(t)
	dir := t.TempDir()

	t.Cleanup(SetRenameFile(func(string, string) error { return syscall.EBUSY }))

	for i := range bindMountMemoCap + 20 {
		p := filepath.Join(dir, fmt.Sprintf("f-%d", i))
		if err := WriteFileAtomicNoSync(p, "x"); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	bindMountMu.RLock()
	n := len(bindMountMemo)
	bindMountMu.RUnlock()
	if n > bindMountMemoCap {
		t.Fatalf("bindMountMemo len = %d > cap %d", n, bindMountMemoCap)
	}
}

func TestSetRenameFileConcurrentRaceFree(t *testing.T) {
	resetBindMountMemoForTest(t)
	dir := t.TempDir()
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 50 {
			restore := SetRenameFile(func(oldpath, newpath string) error {
				return os.Rename(oldpath, newpath)
			})
			restore()
		}
	})
	wg.Go(func() {
		for i := range 50 {
			p := filepath.Join(dir, fmt.Sprintf("f-%d", i%4))
			if err := WriteFileAtomic(p, "ok"); err != nil {
				t.Errorf("WriteFileAtomic: %v", err)
			}
		}
	})
	wg.Wait()
}

func TestWriteFileAtomicConcurrentFirstEBUSYRaceFree(t *testing.T) {
	resetBindMountMemoForTest(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	if err := os.WriteFile(path, []byte("init"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(SetRenameFile(func(string, string) error { return syscall.EBUSY }))

	const workers = 8
	const iters = 25
	var payloads [workers][]byte
	for i := range workers {
		payloads[i] = bytes.Repeat([]byte{byte('A' + i)}, 4096)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			for range iters {
				if err := WriteFileAtomicBytes(path, payloads[id]); err != nil {
					t.Errorf("worker %d: %v", id, err)
					return
				}
			}
		}(w)
	}
	close(start)
	wg.Wait()

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	matched := false
	for _, p := range payloads {
		if bytes.Equal(got, p) {
			matched = true
			break
		}
	}
	if !matched {
		t.Fatalf("concurrent EBUSY fallback produced torn content (len=%d)", len(got))
	}

	curID, ok := statFileIdentity(path)
	if !ok {
		t.Fatal("statFileIdentity failed")
	}
	bindMountMu.RLock()
	entry, memoized := bindMountMemo[filepath.Clean(path)]
	bindMountMu.RUnlock()
	if !memoized || entry.id != curID {
		t.Fatalf("memo entry stale after concurrent first EBUSY: memoized=%v entry=%+v cur=%+v", memoized, entry, curID)
	}
}

func TestWriteFileAtomicEXDEVCreateModeNotMaskedByUmask(t *testing.T) {
	resetBindMountMemoForTest(t)
	dir := t.TempDir()

	oldUmask := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(oldUmask) })

	t.Cleanup(SetRenameFile(func(string, string) error { return syscall.EXDEV }))

	for _, tc := range []struct {
		name string
		fn   func(string, string) error
	}{
		{"durable", WriteFileAtomic},
		{"nosync", WriteFileAtomicNoSync},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".txt")
			if err := tc.fn(p, "ok"); err != nil {
				t.Fatalf("write failed: %v", err)
			}
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if got := fi.Mode().Perm(); got != 0o644 {
				t.Fatalf("created file mode = %#o, want 0o644 under umask 0077", got)
			}
		})
	}

	existing := filepath.Join(dir, "existing.txt")
	if err := os.WriteFile(existing, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(existing, "new"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(existing)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Fatalf("existing file mode = %#o, want preserved 0o600", got)
	}
}

func TestWriteFileDirectReplacesSymlinkWithoutTouchingTarget(t *testing.T) {
	resetBindMountMemoForTest(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(target, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if err := WriteFileDirect(link, "replaced\n"); err != nil {
		t.Fatalf("WriteFileDirect on symlink: %v", err)
	}
	// Symlink target must be untouched.
	gotTarget, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotTarget) != "keep-me" {
		t.Fatalf("symlink target clobbered: %q, want keep-me", gotTarget)
	}
	// link must now be a regular file with the new content.
	lfi, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		t.Fatalf("link mode = %v, want regular file (symlink replaced)", lfi.Mode())
	}
	gotLink, err := os.ReadFile(link)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotLink) != "replaced\n" {
		t.Fatalf("link content = %q, want replaced\\n", gotLink)
	}

	// Dangling symlink under EXDEV fallback must also be replaced cleanly.
	dangling := filepath.Join(dir, "dangling.txt")
	missingTarget := filepath.Join(dir, "does-not-exist")
	if err := os.Symlink(missingTarget, dangling); err != nil {
		t.Fatal(err)
	}
	if _, ok := statFileIdentity(dangling); ok {
		t.Fatal("statFileIdentity unexpectedly succeeded on symlink")
	}
	restore := SetRenameFile(func(string, string) error { return syscall.EXDEV })
	t.Cleanup(restore)
	if err := WriteFileAtomic(dangling, "exdev-ok\n"); err != nil {
		t.Fatalf("WriteFileAtomic(EXDEV) on dangling symlink: %v", err)
	}
	if _, err := os.Stat(missingTarget); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dangling symlink target was created: %v", err)
	}
	gotDangling, err := os.ReadFile(dangling)
	if err != nil || string(gotDangling) != "exdev-ok\n" {
		t.Fatalf("dangling content = (%q, %v), want exdev-ok\\n", gotDangling, err)
	}
}

func TestOpenDirectWriteSymlinkRemoveErrors(t *testing.T) {
	t.Run("remove_error_propagates_instead_of_eloop", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.txt")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.txt")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}

		_, _, err := openDirectWriteWithRemove(link, func(string) error {
			return syscall.EPERM
		})
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("openDirectWriteWithRemove err = %v, want EPERM (not ELOOP)", err)
		}
		if errors.Is(err, syscall.ELOOP) {
			t.Fatalf("openDirectWriteWithRemove masked remove error with ELOOP: %v", err)
		}
	})

	t.Run("readonly_dir_remove_returns_eacces", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses directory mode 0555")
		}
		resetBindMountMemoForTest(t)
		dir := t.TempDir()
		target := filepath.Join(dir, "target.txt")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.txt")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

		err := WriteFileDirect(link, "new\n")
		if !errors.Is(err, syscall.EACCES) {
			t.Fatalf("WriteFileDirect on symlink in 0555 dir err = %v, want EACCES", err)
		}
		if errors.Is(err, syscall.ELOOP) {
			t.Fatalf("WriteFileDirect masked EACCES with ELOOP: %v", err)
		}
	})

	t.Run("concurrent_unlink_errnotexist_retries_and_succeeds", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.txt")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.txt")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}

		calls := 0
		f, created, err := openDirectWriteWithRemove(link, func(p string) error {
			calls++
			// Simulate another actor unlinking the symlink between
			// O_TRUNC|O_NOFOLLOW (ELOOP) and os.Remove(path).
			if rerr := os.Remove(p); rerr != nil {
				return rerr
			}
			return fs.ErrNotExist
		})
		if err != nil {
			t.Fatalf("openDirectWriteWithRemove err = %v, want nil after ErrNotExist retry", err)
		}
		defer f.Close()
		if !created || calls != 1 {
			t.Fatalf("created=%v calls=%d, want created=true calls=1", created, calls)
		}
		if _, err := f.WriteString("fresh\n"); err != nil {
			t.Fatal(err)
		}
		gotTarget, err := os.ReadFile(target)
		if err != nil || string(gotTarget) != "keep" {
			t.Fatalf("symlink target = (%q, %v), want keep", gotTarget, err)
		}
	})

	t.Run("persistent_errnotexist_exhausts_attempts_not_eloop", func(t *testing.T) {
		dir := t.TempDir()
		link := filepath.Join(dir, "link.txt")
		if err := os.Symlink(filepath.Join(dir, "missing"), link); err != nil {
			t.Fatal(err)
		}

		_, _, err := openDirectWriteWithRemove(link, func(string) error {
			return fs.ErrNotExist
		})
		if err == nil || errors.Is(err, syscall.ELOOP) || errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("openDirectWriteWithRemove err = %v, want churn error (not ELOOP/ErrNotExist)", err)
		}
	})
}

func TestOpenDirectWriteCreatesOwnerOnlyBeforeChmod(t *testing.T) {
	resetBindMountMemoForTest(t)
	dir := t.TempDir()

	// Permissive umask (0000) proves openDirectWrite itself creates 0o600
	// rather than relying on umask to mask off group/other bits.
	oldUmask := syscall.Umask(0o000)
	t.Cleanup(func() { syscall.Umask(oldUmask) })

	p := filepath.Join(dir, "secret.conf")
	f, created, err := openDirectWrite(p)
	if err != nil {
		t.Fatalf("openDirectWrite: %v", err)
	}
	if !created {
		_ = f.Close()
		t.Fatal("created = false, want true")
	}
	fi, err := f.Stat()
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Fatalf("initial created mode = %#o, want 0o600 before f.Chmod", got)
	}

	// End-to-end EXDEV fallback with Mode: 0o600 and Mode: 0 (default 0o644).
	t.Cleanup(SetRenameFile(func(string, string) error { return syscall.EXDEV }))

	pSecret := filepath.Join(dir, "exdev-secret.conf")
	if err := WriteFileAtomicWith(pSecret, []byte("token=abc\n"), AtomicOpts{Mode: 0o600}); err != nil {
		t.Fatalf("WriteFileAtomicWith(0o600): %v", err)
	}
	if fi, err := os.Stat(pSecret); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("pSecret stat = (%v, %v), want 0o600", fi.Mode().Perm(), err)
	}

	pDefault := filepath.Join(dir, "exdev-default.conf")
	if err := WriteFileAtomicWith(pDefault, []byte("ok\n"), AtomicOpts{}); err != nil {
		t.Fatalf("WriteFileAtomicWith(default): %v", err)
	}
	if fi, err := os.Stat(pDefault); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("pDefault stat = (%v, %v), want 0o644", fi.Mode().Perm(), err)
	}
}

func TestOpenDirectWriteRejectsFIFO(t *testing.T) {
	resetBindMountMemoForTest(t)
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	// 1. Reader-less FIFO must fail immediately (ENXIO) instead of blocking.
	done := make(chan error, 1)
	go func() {
		_, _, err := openDirectWrite(fifoPath)
		done <- err
	}()
	err := <-done
	if err == nil {
		t.Fatal("expected openDirectWrite on reader-less FIFO to fail")
	}

	// 2. FIFO with an active reader must still be rejected as non-regular.
	readerReady := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		rf, rerr := os.OpenFile(fifoPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if rerr == nil {
			defer rf.Close()
		}
		close(readerReady)
		// Keep reader fd open until test finishes check.
		<-done
	}()
	<-readerReady
	if f, _, rerr := openDirectWrite(fifoPath); rerr == nil {
		_ = f.Close()
		close(done)
		<-readerDone
		t.Fatal("expected openDirectWrite on open-reader FIFO to fail")
	}
	close(done)
	<-readerDone
}
