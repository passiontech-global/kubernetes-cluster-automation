// hostpath_test.go — tests for ConfinedHostPath, JoinConfinedHostPath, and ReadRegularBounded.
package procfs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostPathConfinement(t *testing.T) {
	root := t.TempDir()
	hostRoot := filepath.Join(root, "host")
	outside := filepath.Join(root, "secret")
	if err := os.MkdirAll(filepath.Join(hostRoot, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte("topsecret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostRoot, "etc", "good.conf"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(hostRoot, "etc", "escape.conf")); err != nil {
		t.Fatal(err)
	}

	got, err := JoinConfinedHostPath(hostRoot, "/etc/good.conf")
	if err != nil || got != filepath.Join(hostRoot, "etc", "good.conf") {
		t.Fatalf("JoinConfinedHostPath valid = (%q, %v)", got, err)
	}
	if _, err := JoinConfinedHostPath(hostRoot, "/etc/escape.conf"); err == nil || !strings.Contains(err.Error(), "escapes HostRoot") {
		t.Fatalf("expected symlink escape error, got %v", err)
	}
	if _, err := ConfinedHostPath(hostRoot, filepath.Join(hostRoot, "etc", "escape.conf")); err == nil {
		t.Fatal("ConfinedHostPath allowed symlink escape")
	}
	if _, err := JoinConfinedHostPath(hostRoot, "/etc/../secret"); err == nil {
		t.Fatal("JoinConfinedHostPath allowed traversal")
	}
	data, err := ReadRegularBounded(got, 100)
	if err != nil || string(data) != "ok" {
		t.Fatalf("ReadRegularBounded = (%q, %v)", data, err)
	}
	if _, err := ReadRegularBounded(got, 1); err == nil {
		t.Fatal("expected size limit error")
	}
}
