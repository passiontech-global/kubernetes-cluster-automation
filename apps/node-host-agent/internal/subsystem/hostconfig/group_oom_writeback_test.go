// group_oom_writeback_test.go — Wave 19 (#6) hostconfig declarative
// convergence tests for vm.dirty_* bytes (>=32GiB vs <32GiB hosts) and
// OOMScoreAdjust=-999 systemd drop-ins (k0sworker & containerd only).
package hostconfig

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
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

	t.Run("convergeLiveOOMScoreAdjProcs_protects_only_k0sworker_and_direct_host_containerd", func(t *testing.T) {
		procRoot := t.TempDir()
		mkProc := func(pid, ppid int, comm, cmdline, cgroup string, adj string) {
			dir := filepath.Join(procRoot, strconv.Itoa(pid))
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			_ = os.WriteFile(filepath.Join(dir, "stat"), []byte(fmt.Sprintf("%d (%s) S %d 1 1 0 -1 0\n", pid, comm, ppid)), 0o644)
			_ = os.WriteFile(filepath.Join(dir, "cmdline"), []byte(cmdline), 0o644)
			_ = os.WriteFile(filepath.Join(dir, "cgroup"), []byte(cgroup), 0o644)
			_ = os.WriteFile(filepath.Join(dir, "oom_score_adj"), []byte(adj+"\n"), 0o644)
		}
		// k0sworker MainPID=100 (drifted 0 -> -999)
		mkProc(100, 1, "k0s", "/usr/local/bin/k0s\x00worker\x00", "0::/system.slice/k0sworker.service\n", "0")
		// direct child host containerd PID=200 (drifted 0 -> -999)
		mkProc(200, 100, "containerd", "/var/lib/k0s/bin/containerd\x00--config=/run/k0s/containerd.toml\x00", "0::/system.slice/k0sworker.service\n", "0")
		// containerd-shim PID=300 (MUST NOT touch!)
		mkProc(300, 100, "containerd-shim", "/var/lib/k0s/bin/containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00", "0::/system.slice/k0sworker.service\n", "-998")
		// pod container named containerd inside kubepods PID=400 (MUST NOT touch!)
		mkProc(400, 100, "containerd", "/usr/bin/containerd\x00", "0::/kubepods.slice/kubepods-burstable.slice/pod123\n", "500")
		// unrelated grandchild containerd PID=500 (ppid=200, MUST NOT touch!)
		mkProc(500, 200, "containerd", "/usr/bin/containerd\x00", "0::/system.slice/other.service\n", "0")
		// direct child containerd PID=600 with unreadable/missing cgroup (MUST fail closed!)
		dir600 := filepath.Join(procRoot, "600")
		if err := os.MkdirAll(dir600, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir600, "stat"), []byte("600 (containerd) S 100 1 1 0 -1 0\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir600, "cmdline"), []byte("/var/lib/k0s/bin/containerd\x00"), 0o644)
		_ = os.WriteFile(filepath.Join(dir600, "oom_score_adj"), []byte("0\n"), 0o644)
		// PID 1 guard (MUST NEVER touch PID 1!)
		mkProc(1, 0, "k0s", "/usr/local/bin/k0s\x00worker\x00", "0::/system.slice/k0sworker.service\n", "0")

		changes := convergeLiveOOMScoreAdjProcs(procRoot, "k0sworker", 100, -999)
		if len(changes) != 2 {
			t.Fatalf("changes = %+v, want 2 (pids 100 and 200)", changes)
		}
		if pid1Changes := convergeLiveOOMScoreAdjProcs(procRoot, "k0sworker", 1, -999); len(pid1Changes) != 0 {
			t.Fatalf("pid 1 must never be touched, got %+v", pid1Changes)
		}
		checkAdj := func(pid int, want string) {
			t.Helper()
			b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "oom_score_adj"))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(string(b)); got != want {
				t.Fatalf("pid %d oom_score_adj = %q, want %q", pid, got, want)
			}
		}
		checkAdj(1, "0")
		checkAdj(100, "-999")
		checkAdj(200, "-999")
		checkAdj(300, "-998")
		checkAdj(400, "500")
		checkAdj(500, "0")
		checkAdj(600, "0")

		// Second pass is a no-op.
		if again := convergeLiveOOMScoreAdjProcs(procRoot, "k0sworker", 100, -999); len(again) != 0 {
			t.Fatalf("expected idempotent 0 changes, got %+v", again)
		}
	})
}
