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

func TestResolveConfinedHostPathChrootedAbsoluteSymlink(t *testing.T) {
	root := t.TempDir()
	hostRoot := filepath.Join(root, "host")
	pkiDir := filepath.Join(hostRoot, "var", "lib", "k0s", "pki")
	if err := os.MkdirAll(pkiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realCert := filepath.Join(pkiDir, "kubelet-client-2026-12-27.pem")
	if err := os.WriteFile(realCert, []byte("CERTDATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Rotating absolute symlink as created by k8s client-go/util/certificate.
	curLink := filepath.Join(pkiDir, "kubelet-client-current.pem")
	if err := os.Symlink("/var/lib/k0s/pki/kubelet-client-2026-12-27.pem", curLink); err != nil {
		t.Fatal(err)
	}

	resolved, err := JoinResolveConfinedHostPath(hostRoot, "/var/lib/k0s/pki/kubelet-client-current.pem")
	if err != nil {
		t.Fatalf("JoinResolveConfinedHostPath rotating abs symlink failed: %v", err)
	}
	if resolved != realCert {
		t.Fatalf("resolved = %q, want %q", resolved, realCert)
	}
	data, err := os.ReadFile(resolved)
	if err != nil || string(data) != "CERTDATA" {
		t.Fatalf("ReadFile(%q) = (%q, %v), want CERTDATA", resolved, data, err)
	}

	// Symlink loop (>40 hops) must fail cleanly.
	loopA := filepath.Join(pkiDir, "loopA")
	loopB := filepath.Join(pkiDir, "loopB")
	if err := os.Symlink("/var/lib/k0s/pki/loopB", loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/var/lib/k0s/pki/loopA", loopB); err != nil {
		t.Fatal(err)
	}
	if _, err := JoinResolveConfinedHostPath(hostRoot, "/var/lib/k0s/pki/loopA"); err == nil || !strings.Contains(err.Error(), "max symlink depth") {
		t.Fatalf("expected max symlink depth error, got %v", err)
	}

	// Relative symlink escaping hostRoot must still be rejected.
	relEscape := filepath.Join(pkiDir, "rel-escape.pem")
	if err := os.Symlink("../../../../../../etc/passwd", relEscape); err != nil {
		t.Fatal(err)
	}
	if _, err := JoinResolveConfinedHostPath(hostRoot, "/var/lib/k0s/pki/rel-escape.pem"); err == nil || !strings.Contains(err.Error(), "escapes HostRoot") {
		t.Fatalf("expected escapes HostRoot error on relative escape, got %v", err)
	}
}
