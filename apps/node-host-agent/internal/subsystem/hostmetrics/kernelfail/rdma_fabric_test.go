package kernelfail

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

func TestRDMAFabricDegradedPresenceGateAndSustainedWindow(t *testing.T) {
	t.Run("missing_or_empty_infiniband_dir_is_noop", func(t *testing.T) {
		f := kfixture(t)
		f.r.deps.SysInfiniBandDir = filepath.Join(t.TempDir(), "missing")
		f.r.updateRDMAFabric()
		if f.r.deps.Store.Exists(latchdefs.LatchRDMAFabricDegraded) {
			t.Fatal("unexpected latch on missing /sys/class/infiniband")
		}

		emptyDir := t.TempDir()
		f.r.deps.SysInfiniBandDir = emptyDir
		f.r.updateRDMAFabric()
		if f.r.deps.Store.Exists(latchdefs.LatchRDMAFabricDegraded) {
			t.Fatal("unexpected latch on empty /sys/class/infiniband")
		}
	})

	t.Run("sustained_5m_port_down_latches_and_recovers", func(t *testing.T) {
		f := kfixture(t)
		now := time.Unix(1700000000, 0)
		f.r.deps.Clock.Set(func() time.Time { return now })
		ibDir := t.TempDir()
		f.r.deps.SysInfiniBandDir = ibDir
		portDir := filepath.Join(ibDir, "mlx5_0", "ports", "1")
		if err := os.MkdirAll(filepath.Join(portDir, "counters"), 0o755); err != nil {
			t.Fatal(err)
		}
		writePort := func(state, phys, rate string) {
			for k, v := range map[string]string{
				"state":                       state,
				"phys_state":                  phys,
				"rate":                        rate,
				"counters/symbol_error":       "0",
				"counters/port_xmit_discards": "0",
				"counters/link_downed":        "0",
			} {
				if err := os.WriteFile(filepath.Join(portDir, k), []byte(v+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}

		// Healthy first.
		writePort("4: ACTIVE", "5: LinkUp", "200 Gb/sec (4X HDR)")
		f.r.updateRDMAFabric()
		if f.r.deps.Store.Exists(latchdefs.LatchRDMAFabricDegraded) {
			t.Fatal("unexpected latch on healthy RDMA port")
		}

		// Degraded (DOWN) at t=0: must NOT latch before 5m.
		writePort("1: DOWN", "2: Polling", "200 Gb/sec (4X HDR)")
		f.r.updateRDMAFabric()
		if f.r.deps.Store.Exists(latchdefs.LatchRDMAFabricDegraded) {
			t.Fatal("latched before 5m degradation window")
		}

		// At t=+3m: still inside 5m window.
		now = now.Add(3 * time.Minute)
		f.r.updateRDMAFabric()
		if f.r.deps.Store.Exists(latchdefs.LatchRDMAFabricDegraded) {
			t.Fatal("latched at 3m (<5m)")
		}

		// At t=+5m: latches.
		now = now.Add(2 * time.Minute)
		f.r.updateRDMAFabric()
		if !f.r.deps.Store.Exists(latchdefs.LatchRDMAFabricDegraded) {
			t.Fatal("expected state-rdma-fabric-degraded latch after 5m")
		}

		// Recovery for 2 clean ticks clears latch.
		writePort("4: ACTIVE", "5: LinkUp", "200 Gb/sec (4X HDR)")
		f.r.updateRDMAFabric()
		f.r.updateRDMAFabric()
		if f.r.deps.Store.Exists(latchdefs.LatchRDMAFabricDegraded) {
			t.Fatal("expected latch to clear after 2 clean ticks")
		}
	})
}
