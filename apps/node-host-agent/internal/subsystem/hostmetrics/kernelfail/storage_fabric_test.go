package kernelfail

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
		f.r.deps.MountinfoFile = filepath.Join(f.r.deps.ProcRoot, "1", "mountinfo")
		if err := os.MkdirAll(filepath.Dir(f.r.deps.MountinfoFile), 0o755); err != nil {
			t.Fatal(err)
		}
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

		f.r.updateStorageFabric(context.Background())
		now = now.Add(10 * time.Minute)
		f.r.updateStorageFabric(context.Background())
		if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("local PCIe NVMe controller must be ignored by NVMe-oF storage fabric guard")
		}
	})
}

func TestISCSIAndNVMeOFSustainedWindowAndRecovery(t *testing.T) {
	t.Run("iscsi_session_degraded_5m_latches_and_2_clean_ticks_clear", func(t *testing.T) {
		f := kfixture(t)
		f.r.deps.MountinfoFile = filepath.Join(f.r.deps.ProcRoot, "1", "mountinfo")
		if err := os.MkdirAll(filepath.Dir(f.r.deps.MountinfoFile), 0o755); err != nil {
			t.Fatal(err)
		}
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
		f.r.updateStorageFabric(context.Background())
		if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("unexpected latch on LOGGED_IN iSCSI session")
		}

		// Transition to FAILED: must not latch before 5m.
		setState("FAILED")
		f.r.updateStorageFabric(context.Background())
		now = now.Add(4 * time.Minute)
		f.r.updateStorageFabric(context.Background())
		if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("latched iSCSI degradation before 5m sustained window")
		}

		// Cross 5m boundary -> latches.
		now = now.Add(time.Minute)
		f.r.updateStorageFabric(context.Background())
		if !f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("expected LatchStorageFabricDegraded after >=5m sustained iSCSI failure")
		}

		// 1 clean tick -> still held (hysteresis >= 2 clean ticks).
		setState("LOGGED_IN")
		now = now.Add(30 * time.Second)
		f.r.updateStorageFabric(context.Background())
		if !f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("cleared StorageFabricDegraded after only 1 clean tick")
		}

		// 2nd consecutive clean tick -> clears.
		now = now.Add(30 * time.Second)
		f.r.updateStorageFabric(context.Background())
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

				f.r.updateStorageFabric(context.Background())
				if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
					t.Fatal("latched before 5m window")
				}
				now = now.Add(5 * time.Minute)
				f.r.updateStorageFabric(context.Background())
				if !f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
					t.Fatalf("expected LatchStorageFabricDegraded for nvme %s state=%s >=5m", tc.transport, tc.badState)
				}

				_ = os.WriteFile(filepath.Join(ctrlDir, "state"), []byte("live\n"), 0o644)
				f.r.updateStorageFabric(context.Background())
				f.r.updateStorageFabric(context.Background())
				if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
					t.Fatal("expected latch clear after 2 live ticks")
				}
			})
		}
	})

	t.Run("nvme_ctrl_loss_tmo_expiry_connecting_to_dead_stays_latched", func(t *testing.T) {
		f := kfixture(t)
		f.r.deps.MountinfoFile = filepath.Join(f.r.deps.ProcRoot, "1", "mountinfo")
		if err := os.MkdirAll(filepath.Dir(f.r.deps.MountinfoFile), 0o755); err != nil {
			t.Fatal(err)
		}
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

		f.r.updateStorageFabric(context.Background())
		now = now.Add(5 * time.Minute)
		f.r.updateStorageFabric(context.Background())
		if !f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("expected LatchStorageFabricDegraded after 5m in connecting")
		}

		// ctrl_loss_tmo expires -> controller transitions to "dead": must stay latched.
		if err := os.WriteFile(filepath.Join(ctrlDir, "state"), []byte("dead\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			now = now.Add(30 * time.Second)
			f.r.updateStorageFabric(context.Background())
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
			f.r.updateStorageFabric(context.Background())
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

		f.r.updateStorageFabric(context.Background())
		if !f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("non-ENOENT ReadDir error falsely exited LatchStorageFabricDegraded")
		}
	})
}

func TestDMMultipathDegradedAndOrphanRBD(t *testing.T) {
	t.Run("dm_multipath_50pct_failed_or_0_active_latches_after_5m", func(t *testing.T) {
		f := kfixture(t)
		f.r.deps.MountinfoFile = filepath.Join(f.r.deps.ProcRoot, "1", "mountinfo")
		if err := os.MkdirAll(filepath.Dir(f.r.deps.MountinfoFile), 0o755); err != nil {
			t.Fatal(err)
		}
		now := time.Unix(1700000000, 0)
		f.r.deps.Clock.Set(func() time.Time { return now })
		dmDir := filepath.Join(f.r.deps.SysBlockDir, "dm-0")
		if err := os.MkdirAll(filepath.Join(dmDir, "dm"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dmDir, "slaves", "sda"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dmDir, "dm", "uuid"), []byte("mpath-36001405\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		status := "mpatha: 0 20971520 multipath 3 queue_if_no_path pg_init_retries 50 0 1 1 A 0 2 0 8:16 A 0 8:32 A 0\n"
		f.r.deps.DMSetupStatusFn = func(context.Context) (string, error) {
			return status, nil
		}

		f.r.updateStorageFabric(context.Background())
		if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("unexpected latch on healthy multipath map")
		}

		// 1 of 2 paths failed (50%) -> must latch after 5m.
		status = "mpatha: 0 20971520 multipath 3 queue_if_no_path pg_init_retries 50 0 1 1 A 0 2 0 8:16 A 0 8:32 F 1\n"
		f.r.updateStorageFabric(context.Background())
		now = now.Add(4 * time.Minute)
		f.r.updateStorageFabric(context.Background())
		if f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("latched before 5m sustained window")
		}
		now = now.Add(time.Minute)
		f.r.updateStorageFabric(context.Background())
		if !f.r.deps.Store.Exists(latchdefs.LatchStorageFabricDegraded) {
			t.Fatal("expected LatchStorageFabricDegraded for >=50% failed multipath paths")
		}
	})

	t.Run("orphan_rbd_detect_only_30m_threshold", func(t *testing.T) {
		f := kfixture(t)
		f.r.deps.MountinfoFile = filepath.Join(f.r.deps.ProcRoot, "1", "mountinfo")
		if err := os.MkdirAll(filepath.Dir(f.r.deps.MountinfoFile), 0o755); err != nil {
			t.Fatal(err)
		}
		now := time.Unix(1700000000, 0)
		f.r.deps.Clock.Set(func() time.Time { return now })
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			t.Fatalf("orphan RBD detector must NEVER execute host commands (rbd unmap), got %v", argv)
			return "", nil
		}

		rbd0 := filepath.Join(f.r.deps.SysRBDDevicesDir, "0")
		rbd1 := filepath.Join(f.r.deps.SysRBDDevicesDir, "1")
		for _, d := range []string{rbd0, rbd1} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(rbd0, "dev"), []byte("252:0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rbd1, "dev"), []byte("252:16\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// rbd0 is mounted in mountinfo; rbd1 is unmounted and unreferenced.
		if err := os.WriteFile(f.r.deps.MountinfoFile, []byte("50 1 252:0 / /var/lib/kubelet/pods/p1/volumes/kubernetes.io~csi/vol/mount rw - ext4 /dev/rbd0 rw\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		f.r.updateOrphanRBD()
		if snap := f.r.LatestOrphanRBD(); !snap.Present || snap.Count != 0 {
			t.Fatalf("at t=0 got snap=%+v want Present=true Count=0", snap)
		}

		now = now.Add(29 * time.Minute)
		f.r.updateOrphanRBD()
		if snap := f.r.LatestOrphanRBD(); snap.Count != 0 {
			t.Fatalf("at t=29m got Count=%d want 0", snap.Count)
		}

		now = now.Add(2 * time.Minute)
		f.r.updateOrphanRBD()
		if snap := f.r.LatestOrphanRBD(); snap.Count != 1 {
			t.Fatalf("at t=31m got Count=%d want 1", snap.Count)
		}
	})

	t.Run("multipath_merges_0_slaves_when_maps_present", func(t *testing.T) {
		f := kfixture(t)
		dm0 := filepath.Join(f.r.deps.SysBlockDir, "dm-0")
		if err := os.MkdirAll(filepath.Join(dm0, "dm"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dm0, "slaves"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dm0, "dm", "uuid"), []byte("mpath-36000000000000000\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// dmsetup status reports an active map, yet dm-0 has 0 slaves in sysfs.
		f.r.deps.DMSetupStatusFn = func(context.Context) (string, error) {
			return "mpatha: 0 20971520 multipath 3 queue_if_no_path pg_init_retries 50 0 1 1 A 0 2 0 8:16 A 0 8:32 A 0\n", nil
		}
		total, issues, ok := f.r.scanDMMultipath(context.Background())
		if !ok || total != 1 {
			t.Fatalf("scanDMMultipath=(%d, %v, %v) want total=1 ok=true", total, issues, ok)
		}
		if !slices.Contains(issues, "multipath:dm-0=0_slaves") {
			t.Fatalf("expected multipath:dm-0=0_slaves merged into issues, got %v", issues)
		}
	})

	t.Run("rbd_vol_data_boundary_does_not_match_rbd10_for_rbd1", func(t *testing.T) {
		f := kfixture(t)
		volDir := filepath.Join(f.r.deps.KubeletPodsDir, "pod-1", "volumes", "kubernetes.io~csi", "pvc-10")
		if err := os.MkdirAll(volDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(volDir, "vol_data.json"), []byte(`{"devicePath":"/dev/rbd10"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		ref := f.r.collectReferencedRBDDevices([]string{"1", "10"})
		if ref["1"] {
			t.Fatal("rbd1 falsely matched /dev/rbd10 in vol_data.json")
		}
		if !ref["10"] {
			t.Fatal("rbd10 should match /dev/rbd10 in vol_data.json")
		}
	})

	t.Run("rbd_partitioned_mountinfo_and_symlink_boundary", func(t *testing.T) {
		f := kfixture(t)
		f.r.deps.MountinfoFile = filepath.Join(f.r.deps.ProcRoot, "1", "mountinfo")
		if err := os.MkdirAll(filepath.Dir(f.r.deps.MountinfoFile), 0o755); err != nil {
			t.Fatal(err)
		}
		// Partitioned /dev/rbd1p1 and /dev/rbd10p2 in mountinfo (with non-matching maj:min).
		mi := strings.Join([]string{
			"50 1 259:1 / /var/lib/kubelet/pods/p1/volumes/kubernetes.io~csi/vol1/mount rw - ext4 /dev/rbd1p1 rw",
			"51 1 259:2 / /var/lib/kubelet/pods/p2/volumes/kubernetes.io~csi/vol2/mount rw - ext4 /dev/rbd10p2 rw",
		}, "\n") + "\n"
		if err := os.WriteFile(f.r.deps.MountinfoFile, []byte(mi), 0o644); err != nil {
			t.Fatal(err)
		}

		// Kubelet block volume symlinks: /dev/rbd2p1 and /dev/rbd20.
		volTypeDir := filepath.Join(f.r.deps.KubeletPodsDir, "pod-2", "volumes", "kubernetes.io~csi")
		if err := os.MkdirAll(volTypeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/dev/rbd2p1", filepath.Join(volTypeDir, "pvc-2")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/dev/rbd20", filepath.Join(volTypeDir, "pvc-20")); err != nil {
			t.Fatal(err)
		}

		ref := f.r.collectReferencedRBDDevices([]string{"1", "2", "10", "20"})
		for _, want := range []string{"1", "2", "10", "20"} {
			if !ref[want] {
				t.Fatalf("expected rbd%s to be referenced, got ref=%v", want, ref)
			}
		}
		// Ensure rbd1 does NOT match /dev/rbd10p2 alone, and rbd2 does NOT match /dev/rbd20 alone.
		if matchesRBDDeviceRef("/dev/rbd10p2", "1") {
			t.Fatal("rbd1 falsely matched /dev/rbd10p2")
		}
		if matchesRBDDeviceRef("/dev/rbd20", "2") {
			t.Fatal("rbd2 falsely matched /dev/rbd20")
		}
	})
}
