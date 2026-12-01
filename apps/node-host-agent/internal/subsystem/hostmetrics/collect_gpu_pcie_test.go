package hostmetrics

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func seedHostmetricsGPUPCIe(t *testing.T, hostRoot, slot, vendor, class, curSpeed, maxSpeed, curWidth, maxWidth string) {
	t.Helper()
	realDir := filepath.Join(hostRoot, "sys", "devices", "pci0000:00", slot)
	linkPath := filepath.Join(hostRoot, "sys", "bus", "pci", "devices", slot)
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(realDir, "vendor"), vendor+"\n")
	testutil.WriteFile(t, filepath.Join(realDir, "class"), class+"\n")
	testutil.WriteFile(t, filepath.Join(realDir, "current_link_speed"), curSpeed+"\n")
	testutil.WriteFile(t, filepath.Join(realDir, "max_link_speed"), maxSpeed+"\n")
	testutil.WriteFile(t, filepath.Join(realDir, "current_link_width"), curWidth+"\n")
	testutil.WriteFile(t, filepath.Join(realDir, "max_link_width"), maxWidth+"\n")
	if err := os.Symlink("../../../bus/pci/drivers/nvidia", filepath.Join(realDir, "driver")); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(filepath.Dir(linkPath), realDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, linkPath); err != nil {
		t.Fatal(err)
	}
}

func TestCollectGPUPCIeDegradedWatchdogState(t *testing.T) {
	cfg, dirs := fixture(t)
	now := time.Unix(1760000000, 0)
	cfg.Clock = timex.NewCell(func() time.Time { return now })

	seedHostmetricsGPUPCIe(t, cfg.HostRoot, "0000:01:00.0", "0x10de", "0x030200",
		"5.0 GT/s PCIe", "16.0 GT/s PCIe", "16", "16")

	c := New(cfg)
	l := c.Latches()

	// Initial tick: transient (<5m), no latch or metric yet.
	l.refreshLatches(context.Background())
	if _, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": latchdefs.LatchGPUPCIeDegraded}); ok {
		t.Fatal("gpu-pcie-degraded metric emitted before 5m sustain")
	}

	// Sustained >=5m: latch created and watchdog_state=1 emitted.
	now = now.Add(5 * time.Minute)
	l.refreshLatches(context.Background())
	if _, err := os.Stat(filepath.Join(dirs["state"], latchdefs.LatchFilePrefix+latchdefs.LatchGPUPCIeDegraded)); err != nil {
		t.Fatalf("expected latch file on disk: %v", err)
	}
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": latchdefs.LatchGPUPCIeDegraded}); !ok || v != 1 {
		t.Fatalf("watchdog_state{gpu-pcie-degraded} = (%v, %v), want (1, true)", v, ok)
	}

	// Recovery: link returns to Gen4x16 -> latch clears and watchdog_state emits 0.
	realDir := filepath.Join(cfg.HostRoot, "sys", "devices", "pci0000:00", "0000:01:00.0")
	testutil.WriteFile(t, filepath.Join(realDir, "current_link_speed"), "16.0 GT/s PCIe\n")
	now = now.Add(30 * time.Second)
	l.refreshLatches(context.Background())
	if v, ok := metricValue(t, c, "node_host_agent_watchdog_state",
		map[string]string{"node": "node-a", "state": latchdefs.LatchGPUPCIeDegraded}); !ok || v != 0 {
		t.Fatalf("watchdog_state{gpu-pcie-degraded} after recovery = (%v, %v), want (0, true)", v, ok)
	}
}
