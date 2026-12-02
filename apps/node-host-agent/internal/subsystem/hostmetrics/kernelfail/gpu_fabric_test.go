package kernelfail

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/systemd"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestGPUFabricDegradedPresenceGateAndRemediation(t *testing.T) {
	t.Run("cpu_only_node_with_no_fabricmanager_is_noop", func(t *testing.T) {
		f := kfixture(t)
		hostRoot := t.TempDir()
		if err := os.MkdirAll(filepath.Join(hostRoot, "sys", "bus", "pci", "devices"), 0o755); err != nil {
			t.Fatal(err)
		}
		f.r.deps.HostRoot = hostRoot
		thermalCalled := false
		f.r.deps.GPUFabricThermalFn = func(context.Context, []gpuPCIDevice) (bool, string, bool) {
			thermalCalled = true
			return true, "should not run", true
		}
		f.r.updateGPUFabric(context.Background())
		if thermalCalled {
			t.Fatal("expected zero thermal checks on CPU-only node")
		}
		if f.r.deps.Store.Exists(latchdefs.LatchGPUFabricDegraded) {
			t.Fatal("unexpected latch on CPU-only node")
		}
	})

	t.Run("fabricmanager_down_latches_and_restarts_behind_hold_and_cooldown", func(t *testing.T) {
		f := kfixture(t)
		now := time.Unix(1700000000, 0)
		f.r.deps.Clock.Set(func() time.Time { return now })
		hostRoot := t.TempDir()
		for _, slot := range []string{"0000:01:00.0", "0000:02:00.0"} {
			devDir := filepath.Join(hostRoot, "sys", "bus", "pci", "devices", slot)
			if err := os.MkdirAll(devDir, 0o755); err != nil {
				t.Fatal(err)
			}
			_ = os.WriteFile(filepath.Join(devDir, "vendor"), []byte("0x10de\n"), 0o644)
			_ = os.WriteFile(filepath.Join(devDir, "class"), []byte("0x030200\n"), 0o644)
		}
		nvswDir := filepath.Join(hostRoot, "sys", "bus", "pci", "devices", "0000:e0:00.0")
		if err := os.MkdirAll(nvswDir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(nvswDir, "vendor"), []byte("0x10de\n"), 0o644)
		_ = os.WriteFile(filepath.Join(nvswDir, "class"), []byte("0x068000\n"), 0o644)
		unitFile := filepath.Join(hostRoot, "etc", "systemd", "system", gpuFabricManagerUnit)
		if err := os.MkdirAll(filepath.Dir(unitFile), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(unitFile, []byte("[Unit]\n"), 0o644)
		f.r.deps.HostRoot = hostRoot

		var sdCmds []string
		activeOut := "inactive"
		f.r.deps.Systemd = systemd.New(systemd.Config{
			HostRoot: "/",
			RunCmd: func(_ context.Context, argv []string) (string, error) {
				cmd := strings.Join(argv, " ")
				sdCmds = append(sdCmds, cmd)
				switch {
				case strings.HasPrefix(cmd, "systemctl is-active "):
					if activeOut != "active" {
						return activeOut + "\n", context.DeadlineExceeded
					}
					return "active\n", nil
				case strings.HasPrefix(cmd, "systemctl is-enabled "):
					return "enabled\n", nil
				case strings.Contains(cmd, "ActiveState"):
					return activeOut + "\n", nil
				default:
					return "", nil
				}
			},
		})

		node := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name: "gpu-node",
				Annotations: map[string]string{
					nodecond.AnnoClusterMaintenanceUntil: now.Add(10 * time.Minute).UTC().Format(time.RFC3339),
				},
			},
		}
		cs := fake.NewSimpleClientset(node)
		coord := nodecoord.NewKube("gpu-node", cs)
		coord.Now = f.r.deps.Clock.Now
		f.r.deps.Coord = coord

		// Hold active: latches GPUFabricDegraded, does NOT restart nvidia-fabricmanager.
		f.r.updateGPUFabric(context.Background())
		if !f.r.deps.Store.Exists(latchdefs.LatchGPUFabricDegraded) {
			t.Fatal("expected state-gpu-fabric-degraded latch")
		}
		if strings.Contains(strings.Join(sdCmds, "\n"), "restart "+gpuFabricManagerUnit) {
			t.Fatalf("restarted fabricmanager while L1 hold active: %v", sdCmds)
		}

		// Release hold + advance past Coord TTL: restarts nvidia-fabricmanager once.
		delete(node.Annotations, nodecond.AnnoClusterMaintenanceUntil)
		if _, err := cs.CoreV1().Nodes().Update(context.Background(), node, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
		f.r.updateGPUFabric(context.Background())
		if !strings.Contains(strings.Join(sdCmds, "\n"), "restart "+gpuFabricManagerUnit) {
			t.Fatalf("expected fabricmanager restart after hold cleared: %v", sdCmds)
		}

		// Inside 30m cooldown: no second restart.
		sdCmds = nil
		now = now.Add(10 * time.Minute)
		f.r.updateGPUFabric(context.Background())
		if strings.Contains(strings.Join(sdCmds, "\n"), "restart "+gpuFabricManagerUnit) {
			t.Fatalf("restarted inside 30m cooldown: %v", sdCmds)
		}

		// Recover active for 2 ticks -> clears latch.
		activeOut = "active"
		f.r.updateGPUFabric(context.Background())
		f.r.updateGPUFabric(context.Background())
		if f.r.deps.Store.Exists(latchdefs.LatchGPUFabricDegraded) {
			t.Fatal("expected latch to clear after fabricmanager recovers")
		}
	})

	t.Run("sysfs_hwmon_thermal_throttling_latches", func(t *testing.T) {
		f := kfixture(t)
		hostRoot := t.TempDir()
		devDir := filepath.Join(hostRoot, "sys", "bus", "pci", "devices", "0000:01:00.0")
		hwmonDir := filepath.Join(devDir, "hwmon", "hwmon0")
		if err := os.MkdirAll(hwmonDir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(devDir, "vendor"), []byte("0x1002\n"), 0o644)
		_ = os.WriteFile(filepath.Join(devDir, "class"), []byte("0x030000\n"), 0o644)
		_ = os.WriteFile(filepath.Join(hwmonDir, "temp1_max"), []byte("85000\n"), 0o644)
		_ = os.WriteFile(filepath.Join(hwmonDir, "temp1_input"), []byte("88000\n"), 0o644)
		f.r.deps.HostRoot = hostRoot

		// 2 consecutive ticks of thermal throttling -> latch.
		f.r.updateGPUFabric(context.Background())
		if f.r.deps.Store.Exists(latchdefs.LatchGPUFabricDegraded) {
			t.Fatal("must not latch on single thermal sample")
		}
		f.r.updateGPUFabric(context.Background())
		if !f.r.deps.Store.Exists(latchdefs.LatchGPUFabricDegraded) {
			t.Fatal("expected latch on 2nd consecutive thermal throttle sample")
		}
	})

	t.Run("preinstalled_fabricmanager_gated_on_gpus_nvswitch_and_enabled_or_failed", func(t *testing.T) {
		addPCI := func(t *testing.T, hostRoot, slot, vendor, class string) {
			t.Helper()
			devDir := filepath.Join(hostRoot, "sys", "bus", "pci", "devices", slot)
			if err := os.MkdirAll(devDir, 0o755); err != nil {
				t.Fatal(err)
			}
			_ = os.WriteFile(filepath.Join(devDir, "vendor"), []byte(vendor+"\n"), 0o644)
			_ = os.WriteFile(filepath.Join(devDir, "class"), []byte(class+"\n"), 0o644)
		}
		addFMUnit := func(t *testing.T, hostRoot string) {
			t.Helper()
			unitFile := filepath.Join(hostRoot, "usr", "lib", "systemd", "system", gpuFabricManagerUnit)
			if err := os.MkdirAll(filepath.Dir(unitFile), 0o755); err != nil {
				t.Fatal(err)
			}
			_ = os.WriteFile(unitFile, []byte("[Unit]\n"), 0o644)
		}
		newSD := func(enabledOut, activeOut string, cmds *[]string) *systemd.Client {
			return systemd.New(systemd.Config{
				HostRoot: "/",
				RunCmd: func(_ context.Context, argv []string) (string, error) {
					cmd := strings.Join(argv, " ")
					*cmds = append(*cmds, cmd)
					switch {
					case strings.HasPrefix(cmd, "systemctl is-active "):
						if activeOut != "active" {
							return activeOut + "\n", context.DeadlineExceeded
						}
						return "active\n", nil
					case strings.HasPrefix(cmd, "systemctl is-enabled "):
						if enabledOut != "enabled" {
							return enabledOut + "\n", context.DeadlineExceeded
						}
						return "enabled\n", nil
					case strings.Contains(cmd, "ActiveState"):
						return activeOut + "\n", nil
					default:
						return "", nil
					}
				},
			})
		}

		// (a) CPU-only node with pre-installed nvidia-fabricmanager.service: zero systemd calls, no latch.
		{
			f := kfixture(t)
			hostRoot := t.TempDir()
			if err := os.MkdirAll(filepath.Join(hostRoot, "sys", "bus", "pci", "devices"), 0o755); err != nil {
				t.Fatal(err)
			}
			addFMUnit(t, hostRoot)
			f.r.deps.HostRoot = hostRoot
			var cmds []string
			f.r.deps.Systemd = newSD("enabled", "inactive", &cmds)
			f.r.updateGPUFabric(context.Background())
			if len(cmds) != 0 {
				t.Fatalf("CPU-only node ran systemd commands despite 0 GPUs: %v", cmds)
			}
			if f.r.deps.Store.Exists(latchdefs.LatchGPUFabricDegraded) {
				t.Fatal("CPU-only node falsely latched GPUFabricDegraded")
			}
		}

		// (b) 1-GPU node without NVSwitch: pre-installed inactive unit must NOT latch or restart.
		{
			f := kfixture(t)
			hostRoot := t.TempDir()
			addPCI(t, hostRoot, "0000:01:00.0", "0x10de", "0x030200")
			addFMUnit(t, hostRoot)
			f.r.deps.HostRoot = hostRoot
			var cmds []string
			f.r.deps.Systemd = newSD("enabled", "inactive", &cmds)
			f.r.updateGPUFabric(context.Background())
			if len(cmds) != 0 {
				t.Fatalf("1-GPU node ran fabricmanager systemd commands: %v", cmds)
			}
			if f.r.deps.Store.Exists(latchdefs.LatchGPUFabricDegraded) {
				t.Fatal("1-GPU node falsely latched GPUFabricDegraded")
			}
		}

		// (c) Multi-GPU PCIe node without NVSwitch: pre-installed inactive unit must NOT latch or restart.
		{
			f := kfixture(t)
			hostRoot := t.TempDir()
			addPCI(t, hostRoot, "0000:01:00.0", "0x10de", "0x030200")
			addPCI(t, hostRoot, "0000:02:00.0", "0x10de", "0x030200")
			addFMUnit(t, hostRoot)
			f.r.deps.HostRoot = hostRoot
			var cmds []string
			f.r.deps.Systemd = newSD("enabled", "inactive", &cmds)
			f.r.updateGPUFabric(context.Background())
			if len(cmds) != 0 {
				t.Fatalf("non-NVSwitch multi-GPU node ran fabricmanager systemd commands: %v", cmds)
			}
			if f.r.deps.Store.Exists(latchdefs.LatchGPUFabricDegraded) {
				t.Fatal("non-NVSwitch multi-GPU node falsely latched GPUFabricDegraded")
			}
		}

		// (d) NVSwitch node where unit is disabled+inactive -> no latch, no restart;
		//     if it enters failed state -> latches and restarts.
		{
			f := kfixture(t)
			hostRoot := t.TempDir()
			addPCI(t, hostRoot, "0000:01:00.0", "0x10de", "0x030200")
			addPCI(t, hostRoot, "0000:e0:00.0", "0x10de", "0x068000")
			addFMUnit(t, hostRoot)
			f.r.deps.HostRoot = hostRoot

			var cmds []string
			f.r.deps.Systemd = newSD("disabled", "inactive", &cmds)
			f.r.updateGPUFabric(context.Background())
			if f.r.deps.Store.Exists(latchdefs.LatchGPUFabricDegraded) {
				t.Fatal("disabled+inactive fabricmanager falsely latched GPUFabricDegraded")
			}
			if strings.Contains(strings.Join(cmds, "\n"), "restart ") {
				t.Fatalf("restarted disabled+inactive fabricmanager: %v", cmds)
			}

			cmds = nil
			f.r.deps.Systemd = newSD("disabled", "failed", &cmds)
			f.r.updateGPUFabric(context.Background())
			if !f.r.deps.Store.Exists(latchdefs.LatchGPUFabricDegraded) {
				t.Fatal("expected GPUFabricDegraded when fabricmanager state is failed")
			}
			if !strings.Contains(strings.Join(cmds, "\n"), "restart "+gpuFabricManagerUnit) {
				t.Fatalf("expected restart when fabricmanager failed: %v", cmds)
			}
			if logBytes, rerr := os.ReadFile(f.deps.Store.LogFile); rerr != nil || !strings.Contains(string(logBytes), latchdefs.ActionEntryPrefix(latchdefs.LatchGPUFabricDegraded)) {
				t.Fatalf("missing ActionEntryPrefix in log (err=%v):\n%s", rerr, logBytes)
			}
		}
	})
}
