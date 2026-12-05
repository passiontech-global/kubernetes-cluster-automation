package kubelet_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/kubelet"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func seedCheckpointFiles(t *testing.T, kubeletDir string, cpu, mem bool) (string, string) {
	t.Helper()
	if err := os.MkdirAll(kubeletDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cpuPath := filepath.Join(kubeletDir, "cpu_manager_state")
	memPath := filepath.Join(kubeletDir, "memory_manager_state")
	if cpu {
		if err := os.WriteFile(cpuPath, []byte(`{"policyName":"static","defaultCpuSet":"0-3"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if mem {
		if err := os.WriteFile(memPath, []byte(`{"policyName":"Static","machineState":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cpuPath, memPath
}

func TestKubeletCheckpointSignaturesAndDefaultDetectOnly(t *testing.T) {
	signatures := []struct {
		name      string
		journal   string
		unitState string
	}{
		{
			name:      "cpu_manager_restore_checkpoint",
			journal:   `E1205 12:00:00.000000 kubelet[123]: could not restore state from checkpoint: "CPUManager" mismatched state`,
			unitState: "activating",
		},
		{
			name:      "policy_differs_from_checkpoint",
			journal:   `E1205 12:00:00.000000 kubelet[123]: configured policy "static" differs from state checkpoint policy "none"`,
			unitState: "failed",
		},
		{
			name:      "expected_machine_state_different",
			journal:   `E1205 12:00:00.000000 kubelet[123]: the expected machine state is different from the real one`,
			unitState: "active",
		},
		{
			name:      "memory_manager_numa_mismatch",
			journal:   `E1205 12:00:00.000000 kubelet[123]: Memory states for the NUMA node and resource are different`,
			unitState: "failed",
		},
	}

	for _, tc := range signatures {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			wd, err := watchdogconf.Parse([]byte("WD_SIG_KUBELET_STALL=off\n"))
			if err != nil {
				t.Fatal(err)
			}
			e.H.Cfg.Watchdog = wd
			e.H.Cfg.Kubelet.KubeletDir = filepath.Join(t.TempDir(), "kubelet")
			cpuPath, memPath := seedCheckpointFiles(t, e.H.Cfg.Kubelet.KubeletDir, true, true)
			e.Journal = tc.journal
			if tc.unitState == "active" {
				e.SDReply.Set("systemctl is-active k0sworker.service", "active\n")
				e.SDReply.Set("systemctl show k0sworker.service -p ActiveState --value", "active\n")
				e.Probes[wdeps.DefaultKubeletHealthzURL] = errors.New("connection refused")
			} else {
				e.SDReply.Set("systemctl is-active k0sworker.service", tc.unitState+"\n")
				e.SDReply.Set("systemctl show k0sworker.service -p ActiveState --value", tc.unitState+"\n")
			}

			latch := filepath.Join(e.StateDir, "state-"+latchdefs.LatchKubeletCheckpointMismatch)

			// Cycle 1: below 2-cycle threshold -> no latch, no action.
			e.H.Cycle(context.Background())
			if chk := wdepstest.Check[*kubelet.CheckpointCheck](e.H, wdeps.CheckKubeletCheckpoint); chk == nil {
				t.Fatal("CheckpointCheck not registered in Hygiene dispatch table")
			}
			if _, err := os.Stat(latch); !os.IsNotExist(err) {
				t.Fatal("latched on 1st cycle before >=2 threshold")
			}

			// Cycle 2: >= 2 cycles -> latches LatchKubeletCheckpointMismatch,
			// but stays STRICTLY detect-only by default (Q10)!
			e.H.Cycle(context.Background())
			if _, err := os.Stat(latch); err != nil {
				t.Fatalf("expected %s latch after 2 cycles: %v", latch, err)
			}
			if _, err := os.Stat(cpuPath); err != nil {
				t.Fatalf("cpu_manager_state deleted while default OFF: %v", err)
			}
			if _, err := os.Stat(memPath); err != nil {
				t.Fatalf("memory_manager_state deleted while default OFF: %v", err)
			}
			if e.SDRan("restart k0sworker.service") {
				t.Fatalf("k0sworker restarted while default OFF: %v", e.SDCmds)
			}
			if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckKubeletCheckpoint, "reset")); got != 0 {
				t.Fatalf("reset action counter = %v, want 0 when default OFF", got)
			}
		})
	}
}

func TestKubeletCheckpointOptInFailClosedOnGuaranteedContainers(t *testing.T) {
	t.Run("tasksComplete_false_aborts", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Kubelet.KubeletDir = filepath.Join(t.TempDir(), "kubelet")
		cpuPath, _ := seedCheckpointFiles(t, e.H.Cfg.Kubelet.KubeletDir, true, false)
		wd, err := watchdogconf.Parse([]byte("WD_SIG_KUBELET_STALL=off\nWD_SIG_KUBELET_CHECKPOINT_HEAL=on\n"))
		if err != nil {
			t.Fatal(err)
		}
		e.H.Cfg.Watchdog = wd
		e.Probes[wdeps.DefaultKubeletHealthzURL] = errors.New("connection refused")
		e.Journal = "CPUManager: could not restore state from checkpoint"
		// Remove task root after making it a regular file so BuildTaskMap returns complete=false.
		if err := os.RemoveAll(e.H.Cfg.CtrTaskRoot); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(e.H.Cfg.CtrTaskRoot, []byte("not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}

		e.H.Cycle(context.Background())
		e.H.Cycle(context.Background())

		if _, err := os.Stat(cpuPath); err != nil {
			t.Fatalf("cpu_manager_state deleted despite tasksComplete=false: %v", err)
		}
		if e.SDRan("restart k0sworker.service") {
			t.Fatalf("restarted k0sworker despite tasksComplete=false")
		}
	})

	t.Run("live_guaranteed_task_aborts", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Kubelet.KubeletDir = filepath.Join(t.TempDir(), "kubelet")
		cpuPath, _ := seedCheckpointFiles(t, e.H.Cfg.Kubelet.KubeletDir, true, false)
		wd, err := watchdogconf.Parse([]byte("WD_SIG_KUBELET_STALL=off\nWD_SIG_KUBELET_CHECKPOINT_HEAL=on\n"))
		if err != nil {
			t.Fatal(err)
		}
		e.H.Cfg.Watchdog = wd
		e.Probes[wdeps.DefaultKubeletHealthzURL] = errors.New("connection refused")
		e.Journal = "CPUManager: could not restore state from checkpoint"
		e.MkLiveTask(t, wdepstest.UIDA, "app", 5151)
		cgDir := filepath.Join(e.H.Cfg.ProcRoot, "5151")
		if err := os.WriteFile(filepath.Join(cgDir, "cgroup"),
			[]byte("0::/kubepods.slice/kubepods-pod"+wdepstest.UIDA+".slice/cri-containerd-abc.scope\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		e.H.Cycle(context.Background())
		e.H.Cycle(context.Background())

		if _, err := os.Stat(cpuPath); err != nil {
			t.Fatalf("cpu_manager_state deleted while live Guaranteed task exists: %v", err)
		}
		if e.SDRan("restart k0sworker.service") {
			t.Fatal("restarted k0sworker while live Guaranteed task exists")
		}
	})

	t.Run("cgroup_cpuset_guaranteed_procs_aborts_while_burstable_allows", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Kubelet.KubeletDir = filepath.Join(t.TempDir(), "kubelet")
		cpuPath, _ := seedCheckpointFiles(t, e.H.Cfg.Kubelet.KubeletDir, true, false)
		wd, err := watchdogconf.Parse([]byte("WD_SIG_KUBELET_STALL=off\nWD_SIG_KUBELET_CHECKPOINT_HEAL=on\n"))
		if err != nil {
			t.Fatal(err)
		}
		e.H.Cfg.Watchdog = wd
		e.Probes[wdeps.DefaultKubeletHealthzURL] = errors.New("connection refused")
		e.Journal = "CPUManager: could not restore state from checkpoint"

		podDir := filepath.Join(e.H.Cfg.Runtime.CgroupRoot, "kubepods.slice", "kubepods-pod123.slice")
		if err := os.MkdirAll(podDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(podDir, "cpuset.cpus.effective"), []byte("0-1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(podDir, "cgroup.procs"), []byte("9988\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		e.H.Cycle(context.Background())
		e.H.Cycle(context.Background())

		if _, err := os.Stat(cpuPath); err != nil {
			t.Fatalf("cpu_manager_state deleted while guaranteed cgroup has live pid: %v", err)
		}

		// Clear live PID from Guaranteed cgroup & add live PID to Burstable -> safe to heal!
		if err := os.WriteFile(filepath.Join(podDir, "cgroup.procs"), []byte(""), 0o644); err != nil {
			t.Fatal(err)
		}
		burstDir := filepath.Join(e.H.Cfg.Runtime.CgroupRoot, "kubepods.slice", "kubepods-burstable-pod999.slice")
		if err := os.MkdirAll(burstDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(burstDir, "cgroup.procs"), []byte("4444\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		e.H.Cycle(context.Background())

		if _, err := os.Stat(cpuPath); !os.IsNotExist(err) {
			t.Fatalf("cpu_manager_state not removed when 0 live Guaranteed containers exist: err=%v", err)
		}
		if !e.SDRan("restart k0sworker.service") {
			t.Fatalf("k0sworker not restarted after safe checkpoint reset, cmds=%v", e.SDCmds)
		}
	})
}

func TestKubeletCheckpointOptInBackupUnlinkBudgetAndHold(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "node-a",
			Annotations: map[string]string{
				nodecond.AnnoClusterMaintenanceUntil: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			},
		},
	}
	e := fixture(t, node)
	e.H.Cfg.Coord = nodecoord.NewKube("node-a", e.CS)
	e.H.Cfg.Kubelet.KubeletDir = filepath.Join(t.TempDir(), "kubelet")
	cpuPath, memPath := seedCheckpointFiles(t, e.H.Cfg.Kubelet.KubeletDir, true, true)
	wd, err := watchdogconf.Parse([]byte("WD_SIG_KUBELET_CHECKPOINT_HEAL=on\n"))
	if err != nil {
		t.Fatal(err)
	}
	e.H.Cfg.Watchdog = wd
	e.SDReply.Set("systemctl is-active k0sworker.service", "failed\n")
	e.SDReply.Set("systemctl show k0sworker.service -p ActiveState --value", "failed\n")
	e.Journal = "Memory states for the NUMA node and resource are different"

	// Cycles 1-2 during maintenance hold -> latch set, NO mutation or restart.
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if _, err := os.Stat(memPath); err != nil {
		t.Fatalf("memory_manager_state deleted during HoldLocalAction: %v", err)
	}
	if e.SDRan("restart k0sworker.service") {
		t.Fatal("restarted k0sworker during HoldLocalAction")
	}

	// Lift maintenance hold -> backs up memory_manager_state to .bak.<epoch>, unlinks it (keeps unrelated cpu_manager_state!).
	node.Annotations = nil
	if _, err := e.CS.CoreV1().Nodes().Update(context.Background(), node, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	e.H.Cfg.Coord = nodecoord.NewKube("node-a", e.CS)
	epoch := e.Now.Unix()

	e.H.Cycle(context.Background())

	if _, err := os.Stat(memPath); !os.IsNotExist(err) {
		t.Fatalf("memory_manager_state still present after heal: %v", err)
	}
	if _, err := os.Stat(cpuPath); err != nil {
		t.Fatalf("targeted MemoryManager mismatch unexpectedly removed cpu_manager_state: %v", err)
	}
	expectedBak := filepath.Join(e.H.Cfg.Kubelet.KubeletDir, "memory_manager_state.bak."+strconv.FormatInt(epoch, 10))
	if data, err := os.ReadFile(expectedBak); err != nil || !strings.Contains(string(data), "Static") {
		t.Fatalf("backup %s missing or invalid: data=%q err=%v", expectedBak, string(data), err)
	}
	if !e.SDRan("restart k0sworker.service") {
		t.Fatalf("expected k0sworker restart, cmds=%v", e.SDCmds)
	}
	if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckKubeletCheckpoint, "reset")); got != 1 {
		t.Fatalf("reset action counter = %v, want 1", got)
	}
	if !strings.Contains(e.LogLines(t), "ACTION: reset kubelet checkpoint") {
		t.Fatalf("missing ACTION log:\n%s", e.LogLines(t))
	}

	// Simulate recurrence within 24h budget -> max 1 reset/24h blocks second reset!
	e.SDCmds = nil
	if err := os.WriteFile(memPath, []byte(`{"policyName":"Static"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e.Now = e.Now.Add(time.Hour)
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if _, err := os.Stat(memPath); err != nil {
		t.Fatalf("24h reset budget violated: memory_manager_state removed within 1h: %v", err)
	}
	if e.SDRan("restart k0sworker.service") {
		t.Fatal("24h reset budget violated: k0sworker restarted twice within 24h")
	}

	// Healthy recovery clears LatchKubeletCheckpointMismatch!
	e.SDReply.Set("systemctl is-active k0sworker.service", "active\n")
	e.SDReply.Set("systemctl show k0sworker.service -p ActiveState --value", "active\n")
	e.H.Cycle(context.Background())
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-"+latchdefs.LatchKubeletCheckpointMismatch)); !os.IsNotExist(err) {
		t.Fatal("latch not cleared when k0sworker healthy")
	}
}

func TestKubeletCheckpointEnvDefaultsOff(t *testing.T) {
	t.Setenv(envnames.EnvKubeletCheckpointHeal, "")
	cfg := wdeps.ConfigFromEnv(wdeps.EnvDeps{})
	if cfg.Kubelet.CheckpointHealEnabled {
		t.Fatal("CheckpointHealEnabled defaulted true, want false (Q10)")
	}
	t.Setenv(envnames.EnvKubeletCheckpointHeal, "true")
	cfg = wdeps.ConfigFromEnv(wdeps.EnvDeps{})
	if !cfg.Kubelet.CheckpointHealEnabled {
		t.Fatal("CheckpointHealEnabled not set by env")
	}
}
