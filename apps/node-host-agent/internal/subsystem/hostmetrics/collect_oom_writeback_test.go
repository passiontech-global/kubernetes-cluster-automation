// collect_oom_writeback_test.go — Wave 19 (#6) observe-only daemon
// oom_score_adj and /proc/meminfo Dirty/Writeback + posture drift tests.
package hostmetrics

import (
	"path/filepath"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestCollectDaemonOOMAndWritebackPosture(t *testing.T) {
	cfg, _ := fixture(t)
	// Seed watched daemons in fake ProcRoot.
	writeProc := func(pid, comm, cmdline, oomAdj string) {
		dir := filepath.Join(cfg.ProcRoot, pid)
		testutil.WriteFile(t, filepath.Join(dir, "stat"), pid+" ("+comm+") S 1 1 1 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 100 0 0\n")
		if cmdline != "" {
			testutil.WriteFile(t, filepath.Join(dir, "cmdline"), cmdline)
		}
		testutil.WriteFile(t, filepath.Join(dir, "oom_score_adj"), oomAdj+"\n")
	}
	writeProc("101", "k0s", "/usr/local/bin/k0s\x00worker\x00", "-999")
	writeProc("102", "containerd", "", "0")
	writeProc("103", "cilium-agent", "", "-997")
	writeProc("104", "node-host-agent", "", "-900")

	// Seed 64 GiB meminfo with Dirty + Writeback and unbounded dirty_ratio=20.
	testutil.WriteFile(t, filepath.Join(cfg.ProcRoot, "meminfo"),
		"MemTotal:       67108864 kB\n"+
			"Dirty:           1048576 kB\n"+
			"Writeback:        524288 kB\n")
	testutil.WriteFile(t, filepath.Join(cfg.ProcRoot, "sys", "vm", "dirty_bytes"), "0\n")
	testutil.WriteFile(t, filepath.Join(cfg.ProcRoot, "sys", "vm", "dirty_ratio"), "20\n")

	c := New(cfg)
	for comm, want := range map[string]float64{
		"k0sworker":       -999,
		"containerd":      0,
		"cilium-agent":    -997,
		"node-host-agent": -900,
	} {
		got, ok := metricValue(t, c, "node_host_agent_daemon_oom_score_adj",
			map[string]string{"node": "node-a", "comm": comm})
		if !ok || got != want {
			t.Fatalf("oom_score_adj{%s} = (%v,%v), want (%v,true)", comm, got, ok, want)
		}
	}
	if got, ok := metricValue(t, c, "node_host_agent_meminfo_dirty_bytes",
		map[string]string{"node": "node-a"}); !ok || got != float64(1048576*1024) {
		t.Fatalf("dirty_bytes = (%v,%v), want %v", got, ok, float64(1048576*1024))
	}
	if got, ok := metricValue(t, c, "node_host_agent_meminfo_writeback_bytes",
		map[string]string{"node": "node-a"}); !ok || got != float64(524288*1024) {
		t.Fatalf("writeback_bytes = (%v,%v), want %v", got, ok, float64(524288*1024))
	}
	if got, ok := metricValue(t, c, "node_host_agent_writeback_posture_drift",
		map[string]string{"node": "node-a"}); !ok || got != 1 {
		t.Fatalf("writeback_posture_drift = (%v,%v), want (1,true)", got, ok)
	}

	// Bounded dirty_bytes clears posture drift.
	testutil.WriteFile(t, filepath.Join(cfg.ProcRoot, "sys", "vm", "dirty_bytes"), "536870912\n")
	if got, ok := metricValue(t, c, "node_host_agent_writeback_posture_drift",
		map[string]string{"node": "node-a"}); !ok || got != 0 {
		t.Fatalf("bounded writeback_posture_drift = (%v,%v), want (0,true)", got, ok)
	}

	// Real 32 GiB server (~31 GiB usable MemTotal = 32505856 kB) matches 30 GiB cutoff.
	testutil.WriteFile(t, filepath.Join(cfg.ProcRoot, "meminfo"), "MemTotal:       32505856 kB\n")
	testutil.WriteFile(t, filepath.Join(cfg.ProcRoot, "sys", "vm", "dirty_bytes"), "0\n")
	if got, ok := metricValue(t, c, "node_host_agent_writeback_posture_drift",
		map[string]string{"node": "node-a"}); !ok || got != 1 {
		t.Fatalf("31GiB usable MemTotal writeback_posture_drift = (%v,%v), want (1,true)", got, ok)
	}

	// 28 GiB (<30 GiB cutoff) does not flag posture drift.
	testutil.WriteFile(t, filepath.Join(cfg.ProcRoot, "meminfo"), "MemTotal:       29360128 kB\n")
	if got, ok := metricValue(t, c, "node_host_agent_writeback_posture_drift",
		map[string]string{"node": "node-a"}); !ok || got != 0 {
		t.Fatalf("28GiB MemTotal writeback_posture_drift = (%v,%v), want (0,true)", got, ok)
	}
}
