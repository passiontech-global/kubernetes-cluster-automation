// group_oom_writeback_test.go — Wave 19 (#6) hostconfig declarative
// convergence tests for vm.dirty_* bytes (>=32GiB vs <32GiB hosts) and
// OOMScoreAdjust=-999 systemd drop-ins (k0sworker & containerd only).
package hostconfig

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestT16WritebackBytesMemThreshold(t *testing.T) {
	t.Run("host >= 32GiB with dirty_bytes sysctl converges dirty limits", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "proc", "sys", "vm"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "proc", "meminfo"),
			[]byte("MemTotal:       67108864 kB\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "proc", "sys", "vm", "dirty_bytes"),
			[]byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		r, err := New(Config{
			NodeName:           "node-big",
			HostRoot:           root,
			VarsDir:            t.TempDir(),
			NebulaCertsDir:     t.TempDir(),
			WatchdogScriptsDir: t.TempDir(),
			Runner:             newScripted(nil, nil),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := &cyc{ctx: context.Background(), r: r}
		pairs := c.t16Pairs()
		hasBg, hasBytes := false, false
		for _, kv := range pairs {
			if kv[0] == "vm.dirty_background_bytes" && kv[1] == "134217728" {
				hasBg = true
			}
			if kv[0] == "vm.dirty_bytes" && kv[1] == "536870912" {
				hasBytes = true
			}
		}
		if !hasBg || !hasBytes {
			t.Fatalf("expected vm.dirty_background_bytes + vm.dirty_bytes on 64GiB host, got %v", pairs)
		}
	})

	t.Run("real 32GiB host with ~31GiB usable MemTotal matches 30GiB cutoff", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "proc", "sys", "vm"), 0o755); err != nil {
			t.Fatal(err)
		}
		// 31 GiB (32505856 kB): realistic 32 GiB server after BIOS/crashkernel reservations.
		if err := os.WriteFile(filepath.Join(root, "proc", "meminfo"),
			[]byte("MemTotal:       32505856 kB\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "proc", "sys", "vm", "dirty_bytes"),
			[]byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		r, err := New(Config{
			NodeName:           "node-32g",
			HostRoot:           root,
			VarsDir:            t.TempDir(),
			NebulaCertsDir:     t.TempDir(),
			WatchdogScriptsDir: t.TempDir(),
			Runner:             newScripted(nil, nil),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := &cyc{ctx: context.Background(), r: r}
		hasBytes := false
		for _, kv := range c.t16Pairs() {
			if kv[0] == "vm.dirty_bytes" && kv[1] == "536870912" {
				hasBytes = true
			}
		}
		if !hasBytes {
			t.Fatal("expected vm.dirty_bytes on 32GiB-class host reporting 31GiB usable MemTotal")
		}
	})

	t.Run("host < 30GiB skips dirty_bytes tuning", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "proc", "sys", "vm"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "proc", "meminfo"),
			[]byte("MemTotal:       29360128 kB\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "proc", "sys", "vm", "dirty_bytes"),
			[]byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		r, err := New(Config{
			NodeName:           "node-small",
			HostRoot:           root,
			VarsDir:            t.TempDir(),
			NebulaCertsDir:     t.TempDir(),
			WatchdogScriptsDir: t.TempDir(),
			Runner:             newScripted(nil, nil),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := &cyc{ctx: context.Background(), r: r}
		for _, kv := range c.t16Pairs() {
			if kv[0] == "vm.dirty_bytes" || kv[0] == "vm.dirty_background_bytes" {
				t.Fatalf("28GiB host must not emit %s", kv[0])
			}
		}
	})
}

func TestConvergeOOMScoreAdjDropIn(t *testing.T) {
	t.Run("writes drop-ins only when systemd unit exists", func(t *testing.T) {
		root := t.TempDir()
		// Create k0sworker.service only; containerd.service is absent.
		unitDir := filepath.Join(root, "etc", "systemd", "system")
		if err := os.MkdirAll(unitDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(unitDir, "k0sworker.service"),
			[]byte("[Service]\nExecStart=/usr/bin/k0s worker\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		sr := newScripted(nil, nil)
		r, err := New(Config{
			NodeName:           "node-w",
			HostRoot:           root,
			VarsDir:            t.TempDir(),
			NebulaCertsDir:     t.TempDir(),
			WatchdogScriptsDir: t.TempDir(),
			Runner:             sr,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := &cyc{ctx: context.Background(), r: r}
		c.convergeOOMScoreAdjDropIn("k0sworker", "k0s worker")
		c.convergeOOMScoreAdjDropIn("containerd", "containerd")

		k0sDropIn := filepath.Join(root, "etc", "systemd", "system", "k0sworker.service.d", "10-oom-score-adj.conf")
		body, err := os.ReadFile(k0sDropIn)
		if err != nil {
			t.Fatalf("expected k0sworker drop-in: %v", err)
		}
		if !strings.Contains(string(body), "OOMScoreAdjust=-999") {
			t.Fatalf("unexpected drop-in content:\n%s", string(body))
		}
		contDropIn := filepath.Join(root, "etc", "systemd", "system", "containerd.service.d", "10-oom-score-adj.conf")
		if _, err := os.Stat(contDropIn); !os.IsNotExist(err) {
			t.Fatalf("missing containerd.service must not get drop-in, err=%v", err)
		}
	})
}
