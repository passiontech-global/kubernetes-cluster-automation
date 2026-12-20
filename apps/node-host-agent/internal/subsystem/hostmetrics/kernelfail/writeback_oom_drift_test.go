// writeback_oom_drift_test.go — Wave 19 (#6) kernelfail observe-only
// daemon oom_score_adj drift and writeback-stall pressure tests.
package kernelfail

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestWritebackAndOOMDriftObserveOnly(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	procDir := filepath.Join(root, "proc")
	textDir := filepath.Join(root, "textfile")
	logFile := filepath.Join(root, "watchdog.log")

	// 64 GiB host, 3 GiB Dirty+Writeback, PSI io full avg10 = 35.0, dirty_bytes=0, dirty_ratio=20.
	testutil.WriteFile(t, filepath.Join(procDir, "meminfo"),
		"MemTotal:       67108864 kB\n"+
			"Dirty:           2097152 kB\n"+
			"Writeback:       1048576 kB\n")
	testutil.WriteFile(t, filepath.Join(procDir, "pressure", "io"),
		"some avg10=40.00 avg60=20.00 avg300=10.00 total=100\n"+
			"full avg10=35.00 avg60=18.00 avg300=9.00 total=50\n")
	testutil.WriteFile(t, filepath.Join(procDir, "sys", "vm", "dirty_bytes"), "0\n")
	testutil.WriteFile(t, filepath.Join(procDir, "sys", "vm", "dirty_ratio"), "20\n")

	var ranCmds []string
	r := New(Deps{
		StateDir:    stateDir,
		ProcRoot:    procDir,
		HostRoot:    root,
		TextfileDir: textDir,
		Store:       hoststate.New(stateDir, logFile, nil, nil),
		DaemonOOMScores: func() map[string]int {
			return map[string]int{
				"k0sworker":    -999,
				"containerd":   0,   // drifted (> -500)
				"cilium-agent": -20, // drifted (> -500), strictly observe-only
			}
		},
		RunHostCmd: func(_ context.Context, argv ...string) (string, error) {
			ranCmds = append(ranCmds, strings.Join(argv, " "))
			return "", nil
		},
	})

	// Tick 1: OOM drift + posture drift logged; writeback pressure needs >=2 ticks.
	r.updateWritebackAndOOMDrift()
	logBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if !strings.Contains(string(logBytes), "daemon oom_score_adj drifted") ||
		!strings.Contains(string(logBytes), "containerd=0") ||
		!strings.Contains(string(logBytes), "cilium-agent=-20") {
		t.Fatalf("missing daemon oom_score_adj drift log:\n%s", string(logBytes))
	}
	if strings.Contains(string(logBytes), "writeback stall pressure") {
		t.Fatalf("writeback stall pressure must require >=2 ticks:\n%s", string(logBytes))
	}

	// Tick 2: writeback stall pressure confirmed.
	r.updateWritebackAndOOMDrift()
	logBytes, err = os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read log tick 2: %v", err)
	}
	if !strings.Contains(string(logBytes), "writeback stall pressure") {
		t.Fatalf("expected writeback stall pressure suspect log on tick 2:\n%s", string(logBytes))
	}
	// Strictly observe-only: NEVER invokes sync or drop_caches.
	if len(ranCmds) != 0 {
		t.Fatalf("writeback/oom check must be observe-only, ran commands: %v", ranCmds)
	}
	promBytes, err := os.ReadFile(filepath.Join(textDir, writebackOOMPromFile))
	if err != nil {
		t.Fatalf("read prom: %v", err)
	}
	if !strings.Contains(string(promBytes), "node_host_agent_writeback_stall_pressure 1") {
		t.Fatalf("expected pressure=1 in prom:\n%s", string(promBytes))
	}
}

func TestWritebackPosture30GiBCutoffMatchesReal32GiBServer(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	procDir := filepath.Join(root, "proc")
	logFile := filepath.Join(root, "watchdog.log")

	// 31 GiB usable MemTotal (real 32 GiB host after BIOS/crashkernel) must log drift.
	testutil.WriteFile(t, filepath.Join(procDir, "meminfo"), "MemTotal:       32505856 kB\n")
	testutil.WriteFile(t, filepath.Join(procDir, "sys", "vm", "dirty_bytes"), "0\n")
	testutil.WriteFile(t, filepath.Join(procDir, "sys", "vm", "dirty_ratio"), "20\n")

	r := New(Deps{
		StateDir: stateDir,
		ProcRoot: procDir,
		HostRoot: root,
		Store:    hoststate.New(stateDir, logFile, nil, nil),
	})
	r.updateWritebackAndOOMDrift()
	logBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if !strings.Contains(string(logBytes), "unbounded writeback posture") {
		t.Fatalf("expected posture drift log for 31GiB usable MemTotal:\n%s", string(logBytes))
	}
}
