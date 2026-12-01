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
				if strings.HasPrefix(cmd, "systemctl is-active ") {
					if activeOut != "active" {
						return activeOut + "\n", context.DeadlineExceeded
					}
					return "active\n", nil
				}
				return "", nil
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
}
