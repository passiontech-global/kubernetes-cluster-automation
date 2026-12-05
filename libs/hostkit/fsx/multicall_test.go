package fsx

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCopyFileAtomic(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	// Larger than copyBufferSize (64 KiB) to exercise streaming across chunks.
	payload := bytes.Repeat([]byte("fence-agent-binary-chunk-0123456789\n"), 4096)
	if err := os.WriteFile(src, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(dir, "out", "agent")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}

	var afterSyncCalled bool
	if err := CopyFileAtomicWith(src, dst, AtomicOpts{
		Mode:      0o755,
		AfterSync: func(*os.File) { afterSyncCalled = true },
	}); err != nil {
		t.Fatalf("CopyFileAtomicWith: %v", err)
	}
	if !afterSyncCalled {
		t.Fatal("AfterSync hook did not run")
	}

	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("copied payload mismatch (got %d bytes, want %d)", len(got), len(payload))
	}
	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode = %o, want 0755", fi.Mode().Perm())
	}

	// CopyFileAtomic convenience wrapper + non-regular source rejection.
	dst2 := filepath.Join(dir, "out", "agent2")
	if err := CopyFileAtomic(src, dst2, 0o750); err != nil {
		t.Fatalf("CopyFileAtomic: %v", err)
	}
	if fi2, err := os.Stat(dst2); err != nil || fi2.Mode().Perm() != 0o750 {
		t.Fatalf("CopyFileAtomic stat = (%v, %v), want 0750", fi2, err)
	}
	if err := CopyFileAtomic(dir, dst2, 0o755); err == nil {
		t.Fatal("expected error copying directory")
	}
	if err := CopyFileAtomic("", dst2, 0o755); err == nil {
		t.Fatal("expected error for empty srcPath")
	}
	if err := CopyFileAtomic(src, "", 0o755); err == nil {
		t.Fatal("expected error for empty dstPath")
	}
}

func TestInstallMultiCallUsesExecutableAndRelativeSymlinks(t *testing.T) {
	dstDir := filepath.Join(t.TempDir(), "nested", "tools")
	aliases := []string{"alias_one", "alias-two", "primary-bin", "alias_one"}
	if err := InstallMultiCall(dstDir, "primary-bin", aliases, 0); err != nil {
		t.Fatalf("InstallMultiCall: %v", err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}

	primaryPath := filepath.Join(dstDir, "primary-bin")
	primaryInfo, err := os.Lstat(primaryPath)
	if err != nil {
		t.Fatalf("Lstat primary: %v", err)
	}
	if primaryInfo.Mode()&os.ModeSymlink != 0 || !primaryInfo.Mode().IsRegular() {
		t.Fatalf("primary %s must be a regular file, mode=%v", primaryPath, primaryInfo.Mode())
	}
	if primaryInfo.Mode().Perm() != 0o755 {
		t.Fatalf("primary perm = %o, want 0755 default", primaryInfo.Mode().Perm())
	}
	gotBytes, err := os.ReadFile(primaryPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, wantBytes) {
		t.Fatalf("primary binary mismatch (got %d, want %d bytes)", len(gotBytes), len(wantBytes))
	}

	for _, alias := range []string{"alias_one", "alias-two"} {
		linkPath := filepath.Join(dstDir, alias)
		target, err := os.Readlink(linkPath)
		if err != nil {
			t.Fatalf("Readlink(%s): %v", linkPath, err)
		}
		if target != "primary-bin" {
			t.Fatalf("symlink %s target = %q, want relative %q", linkPath, target, "primary-bin")
		}
		if filepath.IsAbs(target) {
			t.Fatalf("symlink %s target must be relative, got %q", linkPath, target)
		}
		// Ensure reading through the symlink yields the primary binary.
		viaLink, err := os.ReadFile(linkPath)
		if err != nil || !bytes.Equal(viaLink, wantBytes) {
			t.Fatalf("ReadFile via symlink %s failed: err=%v len=%d", linkPath, err, len(viaLink))
		}
	}

	// Re-installing over existing files/symlinks (e.g. upgrading from old
	// full-copy binaries to relative symlinks) must atomically overwrite them.
	if err := os.WriteFile(filepath.Join(dstDir, "alias_one"), []byte("stale-full-copy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := InstallMultiCall(dstDir, "primary-bin", []string{"alias_one", "alias-two"}, 0o755); err != nil {
		t.Fatalf("re-install InstallMultiCall: %v", err)
	}
	if target, err := os.Readlink(filepath.Join(dstDir, "alias_one")); err != nil || target != "primary-bin" {
		t.Fatalf("re-installed alias_one target = (%q, %v), want relative primary-bin", target, err)
	}

	entries, err := os.ReadDir(dstDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected exactly 3 entries (no leaked .tmp-*), got %d: %v", len(entries), entries)
	}
}

func TestInstallMultiCallValidationAndRenameCleanup(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}

	badCalls := []struct {
		name    string
		dstDir  string
		primary string
		aliases []string
	}{
		{"empty dir", "", "bin", nil},
		{"empty primary", dir, "", nil},
		{"dotdot primary", dir, "..", nil},
		{"slash primary", dir, "sub/bin", nil},
		{"empty alias", dir, "bin", []string{""}},
		{"dotdot alias", dir, "bin", []string{".."}},
		{"slash alias", dir, "bin", []string{"../escape"}},
	}
	for _, tc := range badCalls {
		t.Run(tc.name, func(t *testing.T) {
			if err := installMultiCallFrom(src, tc.dstDir, tc.primary, tc.aliases, 0o755); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	// Simulate rename failure during symlink creation and verify temp symlink cleanup.
	dst := filepath.Join(dir, "out")
	calls := 0
	t.Cleanup(SetRenameFile(func(oldpath, newpath string) error {
		calls++
		if calls == 2 {
			return errors.New("stubbed symlink rename failure")
		}
		return os.Rename(oldpath, newpath)
	}))
	if err := installMultiCallFrom(src, dst, "primary", []string{"a1"}, 0o755); err == nil {
		t.Fatal("expected symlink rename failure")
	}
	entries, err := os.ReadDir(dst)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "primary" {
			t.Fatalf("unexpected leftover file %q after failed symlink rename", e.Name())
		}
	}
}
