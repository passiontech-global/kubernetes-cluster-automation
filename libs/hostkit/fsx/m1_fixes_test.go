package fsx

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPromoteModeZeroUsesLstatOnSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Dangling or existing symlink: Promote with Mode==0 should inspect the
	// symlink via Lstat rather than following it to target's mode.
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "missing"), dangling); err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("new"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := Promote(f, dangling, Opts{NoSync: true}); err != nil {
		t.Fatalf("Promote over dangling symlink: %v", err)
	}
	fi, err := os.Lstat(dangling)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("expected regular file after Promote, still symlink")
	}
	if got := fi.Mode().Perm(); got != 0o644 {
		t.Fatalf("mode = %#o, want 0o644 (must not inherit symlink 0o777)", got)
	}
}

func TestWriteFileAtomicPreservesExisting0600(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(p, "new"); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Fatalf("mode = %#o, want preserved 0o600", got)
	}
}
