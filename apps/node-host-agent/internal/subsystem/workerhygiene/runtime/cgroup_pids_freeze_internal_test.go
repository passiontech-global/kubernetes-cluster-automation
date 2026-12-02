// cgroup_pids_freeze_internal_test.go — package-internal unit tests for
// readCgroupFrozen self vs ancestor separation and O_WRONLY thaw writes.
package runtime

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteCgroupFreezeZeroUsesOWRONLYWithoutCreate(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "cgroup.freeze")
	err := writeCgroupFreezeZero(missing)
	if !os.IsNotExist(err) {
		t.Fatalf("writeCgroupFreezeZero(%s) err = %v, want IsNotExist", missing, err)
	}
	if _, statErr := os.Stat(missing); !os.IsNotExist(statErr) {
		t.Fatalf("writeCgroupFreezeZero unexpectedly created missing file %s (stat err=%v)", missing, statErr)
	}

	existing := filepath.Join(dir, "existing.freeze")
	if err := os.WriteFile(existing, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeCgroupFreezeZero(existing); err != nil {
		t.Fatalf("writeCgroupFreezeZero(%s) failed: %v", existing, err)
	}
	got, err := os.ReadFile(existing)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "0" {
		t.Fatalf("existing file contents = %q, want \"0\"", string(got))
	}
	info, err := os.Stat(existing)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("existing file mode = %o, want 600", info.Mode().Perm())
	}
}

func TestReadCgroupFrozenSeparatesSelfFromAncestor(t *testing.T) {
	t.Run("ancestor_frozen_events_1_self_0", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 1\nfrozen 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cgroup.freeze"), []byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		frozen, selfFrozen, readErr := readCgroupFrozen(dir)
		if readErr || !frozen || selfFrozen {
			t.Fatalf("got (frozen=%v, selfFrozen=%v, readErr=%v), want (true, false, false)", frozen, selfFrozen, readErr)
		}
	})

	t.Run("self_frozen_events_1_self_1", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 1\nfrozen 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cgroup.freeze"), []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		frozen, selfFrozen, readErr := readCgroupFrozen(dir)
		if readErr || !frozen || !selfFrozen {
			t.Fatalf("got (frozen=%v, selfFrozen=%v, readErr=%v), want (true, true, false)", frozen, selfFrozen, readErr)
		}
	})

	t.Run("ancestor_frozen_without_self_freeze_file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 1\nfrozen 1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		frozen, selfFrozen, readErr := readCgroupFrozen(dir)
		if readErr || !frozen || selfFrozen {
			t.Fatalf("got (frozen=%v, selfFrozen=%v, readErr=%v), want (true, false, false)", frozen, selfFrozen, readErr)
		}
	})

	t.Run("unfrozen", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 1\nfrozen 0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cgroup.freeze"), []byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		frozen, selfFrozen, readErr := readCgroupFrozen(dir)
		if readErr || frozen || selfFrozen {
			t.Fatalf("got (frozen=%v, selfFrozen=%v, readErr=%v), want (false, false, false)", frozen, selfFrozen, readErr)
		}
	})
}
