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

		// Hardware disappearing while latch is held exits symmetrically.
		f.r.deps.Store.Enter(latchdefs.LatchRDMAFabricDegraded, "test-degraded")
		f.r.deps.SysInfiniBandDir = filepath.Join(t.TempDir(), "gone")
		f.r.updateRDMAFabric()
		if f.r.deps.Store.Exists(latchdefs.LatchRDMAFabricDegraded) {
			t.Fatal("expected latch to exit when RDMA hardware is absent")
		}
	})

	t.Run("unused_uncabled_second_port_does_not_false_latch", func(t *testing.T) {
		setupDualPort := func(t *testing.T) (*fixture, *time.Time, func(port, state, phys, linkDown string)) {
			t.Helper()
			f := kfixture(t)
			now := time.Unix(1700000000, 0)
			f.r.deps.Clock.Set(func() time.Time { return now })
			ibDir := t.TempDir()
			f.r.deps.SysInfiniBandDir = ibDir
			f.r.deps.SysClassNetDir = t.TempDir()

			writePort := func(port, state, phys, linkDown string) {
				portDir := filepath.Join(ibDir, "mlx5_0", "ports", port)
				if err := os.MkdirAll(filepath.Join(portDir, "counters"), 0o755); err != nil {
					t.Fatal(err)
				}
				for k, v := range map[string]string{
					"state":                       state,
					"phys_state":                  phys,
					"rate":                        "200 Gb/sec (4X HDR)",
					"counters/symbol_error":       "0",
					"counters/port_xmit_discards": "0",
					"counters/link_downed":        linkDown,
				} {
					if err := os.WriteFile(filepath.Join(portDir, k), []byte(v+"\n"), 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			return f, &now, writePort
		}

		// Case 1: Port 1 active, port 2 uncabled (1: DOWN / 2: Polling, never active) for 10m -> no latch.
		f, now, writePort := setupDualPort(t)
		writePort("1", "4: ACTIVE", "5: LinkUp", "0")
		writePort("2", "1: DOWN", "2: Polling", "0")
		f.r.updateRDMAFabric()
		*now = now.Add(6 * time.Minute)
		f.r.updateRDMAFabric()
		if f.r.deps.Store.Exists(latchdefs.LatchRDMAFabricDegraded) {
			t.Fatal("uncabled unused second port falsely latched RDMAFabricDegraded")
		}

		// Case 2: Port 2 has an IFF_UP bound netdev while DOWN -> latches after 5m.
		f2, now2, writePort2 := setupDualPort(t)
		writePort2("1", "4: ACTIVE", "5: LinkUp", "0")
		writePort2("2", "1: DOWN", "2: Polling", "0")
		ndevPath := filepath.Join(f2.r.deps.SysInfiniBandDir, "mlx5_0", "ports", "2", "gid_attrs", "ndevs", "0")
		if err := os.MkdirAll(filepath.Dir(ndevPath), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(ndevPath, []byte("roce1\n"), 0o644)
		netFlags := filepath.Join(f2.r.deps.SysClassNetDir, "roce1", "flags")
		if err := os.MkdirAll(filepath.Dir(netFlags), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(netFlags, []byte("0x1003\n"), 0o644) // IFF_UP set
		f2.r.updateRDMAFabric()
		*now2 = now2.Add(6 * time.Minute)
		f2.r.updateRDMAFabric()
		if !f2.r.deps.Store.Exists(latchdefs.LatchRDMAFabricDegraded) {
			t.Fatal("expected RDMAFabricDegraded when DOWN port has IFF_UP bound netdev")
		}

		// Case 3: HCA with zero active ports and a non-disabled DOWN port -> latches after 5m.
		f3, now3, writePort3 := setupDualPort(t)
		writePort3("1", "1: DOWN", "2: Polling", "0")
		f3.r.updateRDMAFabric()
		*now3 = now3.Add(6 * time.Minute)
		f3.r.updateRDMAFabric()
		if !f3.r.deps.Store.Exists(latchdefs.LatchRDMAFabricDegraded) {
			t.Fatal("expected RDMAFabricDegraded when HCA has zero active ports")
		}

		// Case 4: Uncabled port 2 experiences a link_downed counter delta -> latches after 5m.
		f4, now4, writePort4 := setupDualPort(t)
		writePort4("1", "4: ACTIVE", "5: LinkUp", "0")
		writePort4("2", "1: DOWN", "2: Polling", "0")
		f4.r.updateRDMAFabric()
		writePort4("2", "1: DOWN", "2: Polling", "1")
		f4.r.updateRDMAFabric()
		*now4 = now4.Add(6 * time.Minute)
		f4.r.updateRDMAFabric()
		if !f4.r.deps.Store.Exists(latchdefs.LatchRDMAFabricDegraded) {
			t.Fatal("expected RDMAFabricDegraded when DOWN port has link_downed delta")
		}
	})
}
