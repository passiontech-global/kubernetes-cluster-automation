package kernelfail

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

func TestStorageFabricAndRAIDPresenceGate(t *testing.T) {
	t.Run("missing_all_sources_is_noop_and_clears_stale_latches", func(t *testing.T) {
		f := kfixture(t)
		f.r.deps.SysISCSISessionDir = filepath.Join(t.TempDir(), "missing-iscsi")
		f.r.deps.SysNVMeDir = filepath.Join(t.TempDir(), "missing-nvme")
		f.r.deps.ProcMDStatFile = filepath.Join(t.TempDir(), "missing-mdstat")

		// Seed stale latches to verify presence gate cleans them up.
		f.r.deps.Store.Enter(latchdefs.LatchStorageFabricDegraded, "stale")
		f.r.deps.Store.Enter(latchdefs.LatchRAIDArrayDegraded, "stale")

		f.r.Refresh(context.Background())

		if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("expected stale StorageFabricDegraded latch to clear when absent")
		}
		if f.r.deps.Store.Exists(latchdefs.LatchRAIDArrayDegraded) {
			t.Fatal("expected stale RAIDArrayDegraded latch to clear when absent")
		}
	})

	t.Run("local_pcie_nvme_is_ignored", func(t *testing.T) {
		f := kfixture(t)
		now := time.Unix(1700000000, 0)
		f.r.deps.Clock.Set(func() time.Time { return now })
		nvmeDir := t.TempDir()
		f.r.deps.SysNVMeDir = nvmeDir

		pcieDir := filepath.Join(nvmeDir, "nvme0")
		if err := os.MkdirAll(pcieDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pcieDir, "transport"), []byte("pcie\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pcieDir, "state"), []byte("resetting\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		f.r.updateStorageFabric()
		now = now.Add(10 * time.Minute)
		f.r.updateStorageFabric()
		if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("local PCIe NVMe controller must be ignored by NVMe-oF storage fabric guard")
		}
	})
}

func TestISCSIAndNVMeOFSustainedWindowAndRecovery(t *testing.T) {
	t.Run("iscsi_session_degraded_5m_latches_and_2_clean_ticks_clear", func(t *testing.T) {
		f := kfixture(t)
		now := time.Unix(1700000000, 0)
		f.r.deps.Clock.Set(func() time.Time { return now })
		iscsiDir := t.TempDir()
		f.r.deps.SysISCSISessionDir = iscsiDir

		sessDir := filepath.Join(iscsiDir, "session1")
		if err := os.MkdirAll(sessDir, 0o755); err != nil {
			t.Fatal(err)
		}
		setState := func(s string) {
			if err := os.WriteFile(filepath.Join(sessDir, "state"), []byte(s+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		// Healthy session: no latch.
		setState("LOGGED_IN")
		f.r.updateStorageFabric()
		if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("unexpected latch on LOGGED_IN iSCSI session")
		}

		// Transition to FAILED: must not latch before 5m.
		setState("FAILED")
		f.r.updateStorageFabric()
		now = now.Add(4 * time.Minute)
		f.r.updateStorageFabric()
		if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("latched iSCSI degradation before 5m sustained window")
		}

		// Cross 5m boundary -> latches.
		now = now.Add(time.Minute)
		f.r.updateStorageFabric()
		if !f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("expected LatchStorageFabricDegraded after >=5m sustained iSCSI failure")
		}

		// 1 clean tick -> still held (hysteresis >= 2 clean ticks).
		setState("LOGGED_IN")
		now = now.Add(30 * time.Second)
		f.r.updateStorageFabric()
		if !f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("cleared StorageFabricDegraded after only 1 clean tick")
		}

		// 2nd consecutive clean tick -> clears.
		now = now.Add(30 * time.Second)
		f.r.updateStorageFabric()
		if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("expected StorageFabricDegraded to clear after 2 consecutive clean ticks")
		}
	})

	t.Run("nvme_tcp_and_rdma_states", func(t *testing.T) {
		for _, tc := range []struct {
			transport string
			badState  string
		}{
			{transport: "tcp", badState: "connecting"},
			{transport: "rdma", badState: "resetting"},
			{transport: "tcp", badState: "deleting"},
			{transport: "tcp", badState: "deleting (no io)"},
			{transport: "rdma", badState: "Deleting (no IO)"},
			{transport: "tcp", badState: "dead"},
			{transport: "rdma", badState: "DEAD"},
		} {
			t.Run(tc.transport+"_"+tc.badState, func(t *testing.T) {
				f := kfixture(t)
				now := time.Unix(1700000000, 0)
				f.r.deps.Clock.Set(func() time.Time { return now })
				nvmeDir := t.TempDir()
				f.r.deps.SysNVMeDir = nvmeDir

				ctrlDir := filepath.Join(nvmeDir, "nvme1")
				if err := os.MkdirAll(ctrlDir, 0o755); err != nil {
					t.Fatal(err)
				}
				_ = os.WriteFile(filepath.Join(ctrlDir, "transport"), []byte(tc.transport+"\n"), 0o644)
				_ = os.WriteFile(filepath.Join(ctrlDir, "state"), []byte(tc.badState+"\n"), 0o644)

				f.r.updateStorageFabric()
				if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
					t.Fatal("latched before 5m window")
				}
				now = now.Add(5 * time.Minute)
				f.r.updateStorageFabric()
				if !f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
					t.Fatalf("expected LatchStorageFabricDegraded for nvme %s state=%s >=5m", tc.transport, tc.badState)
				}

				_ = os.WriteFile(filepath.Join(ctrlDir, "state"), []byte("live\n"), 0o644)
				f.r.updateStorageFabric()
				f.r.updateStorageFabric()
				if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
					t.Fatal("expected latch clear after 2 live ticks")
				}
			})
		}
	})

	t.Run("nvme_ctrl_loss_tmo_expiry_connecting_to_dead_stays_latched", func(t *testing.T) {
		f := kfixture(t)
		now := time.Unix(1700000000, 0)
		f.r.deps.Clock.Set(func() time.Time { return now })
		nvmeDir := t.TempDir()
		f.r.deps.SysNVMeDir = nvmeDir

		ctrlDir := filepath.Join(nvmeDir, "nvme2")
		if err := os.MkdirAll(ctrlDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ctrlDir, "transport"), []byte("tcp\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ctrlDir, "state"), []byte("connecting\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		f.r.updateStorageFabric()
		now = now.Add(5 * time.Minute)
		f.r.updateStorageFabric()
		if !f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("expected LatchStorageFabricDegraded after 5m in connecting")
		}

		// ctrl_loss_tmo expires -> controller transitions to "dead": must stay latched.
		if err := os.WriteFile(filepath.Join(ctrlDir, "state"), []byte("dead\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			now = now.Add(30 * time.Second)
			f.r.updateStorageFabric()
			if !f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
				t.Fatalf("tick %d: LatchStorageFabricDegraded cleared on dead NVMe-oF controller", i)
			}
		}

		// "deleting (no io)" must also keep the latch held.
		if err := os.WriteFile(filepath.Join(ctrlDir, "state"), []byte("deleting (no io)\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			now = now.Add(30 * time.Second)
			f.r.updateStorageFabric()
			if !f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
				t.Fatalf("tick %d: LatchStorageFabricDegraded cleared on deleting (no io) NVMe-oF controller", i)
			}
		}
	})
}

func TestRAIDArrayDegraded(t *testing.T) {
	t.Run("healthy_mdstat_no_latch", func(t *testing.T) {
		f := kfixture(t)
		mdPath := filepath.Join(t.TempDir(), "mdstat")
		f.r.deps.ProcMDStatFile = mdPath
		content := "Personalities : [raid1] [raid0]\n" +
			"md0 : active raid1 nvme0n1p1[0] nvme1n1p1[1]\n" +
			"      1047552 blocks super 1.2 [2/2] [UU]\n\n" +
			"md1 : active raid0 nvme2n1[0] nvme3n1[1]\n" +
			"      2097152 blocks super 1.2 512k chunks\n"
		if err := os.WriteFile(mdPath, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		f.r.updateRAIDArrays()
		if f.r.deps.Store.Exists(latchdefs.LatchRAIDArrayDegraded) {
			t.Fatal("unexpected RAIDArrayDegraded latch on healthy mdstat")
		}
	})

	t.Run("degraded_vector_or_failed_disk_latches_and_recovers", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			content string
		}{
			{
				name: "missing_member_UU_",
				content: "Personalities : [raid5]\n" +
					"md0 : active raid5 sda1[0] sdb1[1]\n" +
					"      1047552 blocks super 1.2 level 5, 512k chunk, algorithm 2 [3/2] [UU_]\n",
			},
			{
				name: "missing_member__U",
				content: "Personalities : [raid1]\n" +
					"md0 : active raid1 sdb1[1]\n" +
					"      1047552 blocks super 1.2 [2/1] [_U]\n",
			},
			{
				name: "failed_disk_marker_F",
				content: "Personalities : [raid1]\n" +
					"md1 : active raid1 sda2[0] sdb2[2](F)\n" +
					"      2097152 blocks super 1.2 [2/2] [UU]\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := kfixture(t)
				mdPath := filepath.Join(t.TempDir(), "mdstat")
				f.r.deps.ProcMDStatFile = mdPath
				if err := os.WriteFile(mdPath, []byte(tc.content), 0o644); err != nil {
					t.Fatal(err)
				}
				f.r.updateRAIDArrays()
				if !f.r.deps.Store.Exists(latchdefs.LatchRAIDArrayDegraded) {
					t.Fatalf("expected LatchRAIDArrayDegraded for %s", tc.name)
				}

				healthy := "Personalities : [raid1]\nmd0 : active raid1 sda1[0] sdb1[1]\n      1047552 blocks super 1.2 [2/2] [UU]\n"
				if err := os.WriteFile(mdPath, []byte(healthy), 0o644); err != nil {
					t.Fatal(err)
				}
				f.r.updateRAIDArrays()
				if f.r.deps.Store.Exists(latchdefs.LatchRAIDArrayDegraded) {
					t.Fatal("expected LatchRAIDArrayDegraded to clear once mdstat is healthy")
				}
			})
		}
	})

	t.Run("no_active_arrays_clears_stale_latch", func(t *testing.T) {
		f := kfixture(t)
		mdPath := filepath.Join(t.TempDir(), "mdstat")
		f.r.deps.ProcMDStatFile = mdPath
		_ = os.WriteFile(mdPath, []byte("Personalities : \nunused devices: <none>\n"), 0o644)
		f.r.deps.Store.Enter(latchdefs.LatchRAIDArrayDegraded, "stale")
		f.r.updateRAIDArrays()
		if f.r.deps.Store.Exists(latchdefs.LatchRAIDArrayDegraded) {
			t.Fatal("expected stale RAIDArrayDegraded latch to clear when no active md* arrays exist")
		}
	})

	t.Run("non_enoent_readdir_error_preserves_storage_fabric_latch", func(t *testing.T) {
		// L5: arbitrary ReadDir error (ENOTDIR/EACCES) must NOT Exit LatchStorageFabricDegraded.
		f := kfixture(t)
		blocker := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		f.r.deps.SysISCSISessionDir = blocker // ENOTDIR on ReadDir
		f.r.deps.SysNVMeDir = filepath.Join(t.TempDir(), "absent")
		f.r.deps.Store.Enter(latchdefs.LatchStorageFabricDegraded, "iscsi:session0=FAILED")

		f.r.updateStorageFabric()
		if !f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("non-ENOENT ReadDir error falsely exited LatchStorageFabricDegraded")
		}
	})
}
