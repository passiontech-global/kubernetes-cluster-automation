package hostmetrics

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func writeDaemonStat(t *testing.T, procRoot string, pid int, comm string, utime, stime, startTime uint64) {
	t.Helper()
	p := filepath.Join(procRoot, fmt.Sprintf("%d", pid), "stat")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	line := fmt.Sprintf("%d (%s) S 1 1 1 0 -1 0 0 0 0 0 %d %d 0 0 20 0 1 0 %d 0 0\n",
		pid, comm, utime, stime, startTime)
	if err := os.WriteFile(p, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSystemDaemonCPURatioBackgroundRefreshAndBurstSuppression(t *testing.T) {
	cfg, dirs := fixture(t)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	cfg.Clock = timex.NewCell(func() time.Time { return now })
	cfg.WatchdogLogFile = filepath.Join(dirs["state"], "watchdog.log")
	cfg.collectCacheTTL = 5 * time.Second
	c := New(cfg)

	writeDaemonStat(t, cfg.ProcRoot, 101, "kubelet", 1000, 500, 42)
	writeDaemonStat(t, cfg.ProcRoot, 102, "containerd", 200, 100, 43)
	writeDaemonStat(t, cfg.ProcRoot, 103, "cilium-agent", 300, 100, 44)
	writeDaemonStat(t, cfg.ProcRoot, 104, "node-host-agent", 50, 50, 45)

	// Sample 1 establishes baseline; Collect() sees nothing without walking /proc synchronously.
	procs, ok := c.refreshProcSnapshot()
	c.refreshSystemDaemonCPU(procs, ok)
	if _, found := metricValue(t, c, "node_agent_system_daemon_cpu_ratio", map[string]string{"daemon": "kubelet"}); found {
		t.Fatal("unexpected ratio on initial baseline sample")
	}

	// Sample 2 (+6m): kubelet uses 90000 ticks over 360s -> (900s / 360s) = 2.5 cores (>1.0).
	now = now.Add(6 * time.Minute)
	writeDaemonStat(t, cfg.ProcRoot, 101, "kubelet", 60000, 31500, 42)
	writeDaemonStat(t, cfg.ProcRoot, 102, "containerd", 4000, 2300, 43)
	procs, ok = c.refreshProcSnapshot()
	c.refreshSystemDaemonCPU(procs, ok)

	gotKubelet, found := metricValue(t, c, "node_agent_system_daemon_cpu_ratio", map[string]string{"daemon": "kubelet"})
	if !found || math.Abs(gotKubelet-2.5) > 0.01 {
		t.Fatalf("kubelet ratio=%v found=%v want ~2.5", gotKubelet, found)
	}
	if _, found := metricValue(t, c, "node_agent_system_daemon_cpu_ratio", map[string]string{"daemon": "node-host-agent"}); !found {
		t.Fatal("expected node-host-agent metric series")
	}

	// Pod-start burst (runc present) resets the sustained timer so 10m cannot trip during startup burst.
	now = now.Add(5 * time.Minute)
	writeDaemonStat(t, cfg.ProcRoot, 101, "kubelet", 100000, 41500, 42)
	writeDaemonStat(t, cfg.ProcRoot, 999, "runc", 10, 5, 900)
	procs, ok = c.refreshProcSnapshot()
	c.refreshSystemDaemonCPU(procs, ok)

	if logBytes, err := os.ReadFile(cfg.WatchdogLogFile); err == nil && strings.Contains(string(logBytes), "system daemon kubelet") {
		t.Fatalf("pod-start burst should suppress sustained high-CPU warning, log=%s", string(logBytes))
	}

	// Remove runc burst proc, hold kubelet >1.0 core cleanly for >=10m -> suspect log emitted.
	_ = os.RemoveAll(filepath.Join(cfg.ProcRoot, "999"))
	now = now.Add(1 * time.Minute)
	writeDaemonStat(t, cfg.ProcRoot, 101, "kubelet", 107000, 43500, 42)
	procs, ok = c.refreshProcSnapshot()
	c.refreshSystemDaemonCPU(procs, ok)

	now = now.Add(11 * time.Minute)
	writeDaemonStat(t, cfg.ProcRoot, 101, "kubelet", 200000, 50500, 42)
	procs, ok = c.refreshProcSnapshot()
	c.refreshSystemDaemonCPU(procs, ok)

	logBytes, err := os.ReadFile(cfg.WatchdogLogFile)
	if err != nil {
		t.Fatalf("read watchdog log: %v", err)
	}
	if !strings.Contains(string(logBytes), "suspect: system daemon kubelet cpu_ratio=") {
		t.Fatalf("expected sustained >10m high-CPU suspect log, got: %s", string(logBytes))
	}

	// Advance past collectCacheTTL and delete /proc/101; Collect() still serves atomic snapshot without walking /proc.
	now = now.Add(30 * time.Second)
	_ = os.RemoveAll(filepath.Join(cfg.ProcRoot, "101"))
	cachedKubelet, found := metricValue(t, c, "node_agent_system_daemon_cpu_ratio", map[string]string{"daemon": "kubelet"})
	if !found || cachedKubelet <= 1.0 {
		t.Fatalf("Collect() should serve atomic background snapshot without walking /proc, got=%v found=%v", cachedKubelet, found)
	}
}
