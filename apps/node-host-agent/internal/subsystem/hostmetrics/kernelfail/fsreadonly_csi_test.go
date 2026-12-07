package kernelfail

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func writeProc1Mounts(t *testing.T, procRoot, content string) {
	t.Helper()
	p := filepath.Join(procRoot, "1")
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(p, "mounts"), content)
}

func TestFSReadonlyIsolatedCSIVsNodeWideHostAnd3CSIs(t *testing.T) {
	t.Run("isolated_single_and_two_csi_pvc_ro_does_not_latch_node_and_prunes_on_recovery", func(t *testing.T) {
		f := kfixture(t)
		writeProc1Mounts(t, f.deps.ProcRoot,
			"/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n"+
				"/dev/nvme0n1p2 /var/lib/k0s/kubelet xfs rw,relatime 0 0\n"+
				"/dev/rbd0 /var/lib/k0s/kubelet/pods/pod-aaa/volumes/kubernetes.io~csi/pvc-111/mount ext4 ro,relatime 0 0\n"+
				"/dev/rbd1 /var/lib/k0s/kubelet/pods/pod-bbb/volumes/kubernetes.io~csi/pvc-222/mount xfs ro,relatime 0 0\n",
		)

		// Cycle 1: streak=1 (<2) -> neither node latch nor confirmed CSI RO metric yet.
		f.r.updateFSReadonlyEvidence()
		if f.r.deps.Store.Exists(latchdefs.LatchFSReadonly) {
			t.Fatal("LatchFSReadonly entered on isolated CSI PVC RO mounts")
		}
		if got := f.r.LatestReadonlyCSIVolumes(); len(got) != 0 {
			t.Fatalf("confirmed on cycle 1 before >=2 cycles: %+v", got)
		}

		// Cycle 2: streak=2 -> exports BOTH CSI RO entries + logs CSIVolumeReadOnly event lines,
		// WITHOUT latching node-wide LatchFSReadonly!
		f.r.updateFSReadonlyEvidence()
		if f.r.deps.Store.Exists(latchdefs.LatchFSReadonly) {
			t.Fatal("LatchFSReadonly entered on isolated 2x CSI PVC RO mounts")
		}
		got := f.r.LatestReadonlyCSIVolumes()
		if len(got) != 2 {
			t.Fatalf("LatestReadonlyCSIVolumes len = %d, want 2: %+v", len(got), got)
		}
		logData, err := os.ReadFile(f.log)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(logData), latchdefs.LogPrefixCSIVolumeReadOnly+" pod_uid=pod-aaa pv=pvc-111") ||
			!strings.Contains(string(logData), latchdefs.LogPrefixCSIVolumeReadOnly+" pod_uid=pod-bbb pv=pvc-222") {
			t.Fatalf("missing CSIVolumeReadOnly event trigger lines in log:\n%s", string(logData))
		}

		// Remount pvc-111 back to rw -> pvc-111 immediately pruned while pvc-222 remains!
		writeProc1Mounts(t, f.deps.ProcRoot,
			"/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n"+
				"/dev/nvme0n1p2 /var/lib/k0s/kubelet xfs rw,relatime 0 0\n"+
				"/dev/rbd0 /var/lib/k0s/kubelet/pods/pod-aaa/volumes/kubernetes.io~csi/pvc-111/mount ext4 rw,relatime 0 0\n"+
				"/dev/rbd1 /var/lib/k0s/kubelet/pods/pod-bbb/volumes/kubernetes.io~csi/pvc-222/mount xfs ro,relatime 0 0\n",
		)
		f.r.updateFSReadonlyEvidence()
		got = f.r.LatestReadonlyCSIVolumes()
		if len(got) != 1 || got[0].PV != "pvc-222" {
			t.Fatalf("expected only pvc-222 after pvc-111 recovery, got %+v", got)
		}

		// Remount pvc-222 back to rw -> slice completely empty (pruned).
		writeProc1Mounts(t, f.deps.ProcRoot,
			"/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n"+
				"/dev/nvme0n1p2 /var/lib/k0s/kubelet xfs rw,relatime 0 0\n",
		)
		f.r.updateFSReadonlyEvidence()
		if got := f.r.LatestReadonlyCSIVolumes(); len(got) != 0 {
			t.Fatalf("expected all CSI RO series pruned after recovery, got %+v", got)
		}
	})

	t.Run("three_distinct_csi_pvcs_ro_latches_node_fs_readonly", func(t *testing.T) {
		f := kfixture(t)
		writeProc1Mounts(t, f.deps.ProcRoot,
			"/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n"+
				"/dev/rbd0 /var/lib/k0s/kubelet/pods/pod-1/volumes/kubernetes.io~csi/pvc-1/mount ext4 ro 0 0\n"+
				"/dev/rbd1 /var/lib/k0s/kubelet/pods/pod-2/volumes/kubernetes.io~csi/pvc-2/mount ext4 ro 0 0\n"+
				"/dev/rbd2 /var/lib/k0s/kubelet/pods/pod-3/volumes/kubernetes.io~csi/pvc-3/mount ext4 ro 0 0\n",
		)
		f.r.updateFSReadonlyEvidence()
		if !f.r.deps.Store.Exists(latchdefs.LatchFSReadonly) {
			t.Fatal("expected LatchFSReadonly when >=3 distinct CSI PVCs go RO")
		}
	})

	t.Run("host_rootfs_ro_with_one_csi_pvc_latches_node_fs_readonly", func(t *testing.T) {
		f := kfixture(t)
		writeProc1Mounts(t, f.deps.ProcRoot,
			"/dev/nvme0n1p1 / ext4 ro,relatime 0 0\n"+
				"/dev/rbd0 /var/lib/k0s/kubelet/pods/pod-1/volumes/kubernetes.io~csi/pvc-1/mount ext4 ro 0 0\n",
		)
		f.r.updateFSReadonlyEvidence()
		if !f.r.deps.Store.Exists(latchdefs.LatchFSReadonly) {
			t.Fatal("expected LatchFSReadonly when host rootfs / is ro")
		}
	})
}

func writeProc1Mountinfo(t *testing.T, procRoot, content string) {
	t.Helper()
	p := filepath.Join(procRoot, "1")
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(p, "mountinfo"), content)
}

func TestKmsgFSErrorIsolatedCSIVsNodeWideEscalation(t *testing.T) {
	const baseMountinfo = "24 1 259:1 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p1 rw\n" +
		"25 24 259:2 / /var/lib/kubelet rw,relatime shared:2 - xfs /dev/nvme0n1p2 rw\n" +
		"30 25 252:0 / /var/lib/k0s/kubelet/pods/pod-aaa/volumes/kubernetes.io~csi/pvc-111/mount rw,relatime shared:3 - ext4 /dev/rbd0 rw\n" +
		"31 25 252:1 / /var/openebs/local/pvc-local rw,relatime shared:4 - ext4 /dev/sdb1 rw\n"

	t.Run("isolated_csi_device_kmsg_fs_error_scopes_to_csi_without_node_latch", func(t *testing.T) {
		f := kfixture(t)
		writeProc1Mounts(t, f.deps.ProcRoot,
			"/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n"+
				"/dev/nvme0n1p2 /var/lib/kubelet xfs rw,relatime 0 0\n"+
				"/dev/rbd0 /var/lib/k0s/kubelet/pods/pod-aaa/volumes/kubernetes.io~csi/pvc-111/mount ext4 ro,relatime 0 0\n",
		)
		writeProc1Mountinfo(t, f.deps.ProcRoot, baseMountinfo)

		f.r.noteKernelFsError("EXT4-fs error (device rbd0): ext4_journal_check_start: Detected aborted journal")
		marker, err := os.ReadFile(f.r.statePath(kmsgFsErrorFile))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(marker), "dev=rbd0") {
			t.Fatalf("kmsg-fs-error missing dev=rbd0: %q", string(marker))
		}

		f.r.updateFSReadonlyEvidence()
		if f.r.deps.Store.Exists(latchdefs.LatchFSReadonly) {
			t.Fatal("isolated CSI kmsg-fs-error must not escalate node-wide LatchFSReadonly")
		}
		logData, err := os.ReadFile(f.log)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(logData), latchdefs.LogPrefixCSIVolumeReadOnly+" pod_uid=pod-aaa pv=pvc-111") {
			t.Fatalf("expected CSIVolumeReadOnly event log line, got:\n%s", string(logData))
		}
	})

	t.Run("non_csi_device_kmsg_fs_error_escalates_node_latch", func(t *testing.T) {
		f := kfixture(t)
		writeProc1Mounts(t, f.deps.ProcRoot,
			"/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n"+
				"/dev/nvme0n1p2 /var/lib/kubelet xfs rw,relatime 0 0\n",
		)
		writeProc1Mountinfo(t, f.deps.ProcRoot, baseMountinfo)

		f.r.noteKernelFsError("EXT4-fs error (device sdb1): ext4_find_entry: reading directory")
		f.r.updateFSReadonlyEvidence()
		if !f.r.deps.Store.Exists(latchdefs.LatchFSReadonly) {
			t.Fatal("expected LatchFSReadonly for non-CSI device sdb1")
		}
	})

	t.Run("csi_device_with_ro_host_root_escalates_node_latch", func(t *testing.T) {
		f := kfixture(t)
		writeProc1Mounts(t, f.deps.ProcRoot,
			"/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n",
		)
		writeProc1Mountinfo(t, f.deps.ProcRoot,
			"24 1 259:1 / / ro,relatime shared:1 - ext4 /dev/nvme0n1p1 ro\n"+
				"30 24 252:0 / /var/lib/k0s/kubelet/pods/pod-aaa/volumes/kubernetes.io~csi/pvc-111/mount rw,relatime shared:3 - ext4 /dev/rbd0 rw\n",
		)
		f.r.noteKernelFsError("EXT4-fs error (device rbd0): aborted journal")
		f.r.updateFSReadonlyEvidence()
		if !f.r.deps.Store.Exists(latchdefs.LatchFSReadonly) {
			t.Fatal("expected LatchFSReadonly when host / is ro")
		}
	})

	t.Run("unmapped_device_escalates_node_latch", func(t *testing.T) {
		f := kfixture(t)
		writeProc1Mounts(t, f.deps.ProcRoot, "/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n")
		writeProc1Mountinfo(t, f.deps.ProcRoot, baseMountinfo)

		f.r.noteKernelFsError("Buffer I/O error on dev sdz9, logical block 0, async page read")
		f.r.updateFSReadonlyEvidence()
		if !f.r.deps.Store.Exists(latchdefs.LatchFSReadonly) {
			t.Fatal("expected LatchFSReadonly when errored device is missing from mountinfo")
		}
	})

	t.Run("SUB-06: staged CSI globalmount alongside pod mount stays isolated", func(t *testing.T) {
		f := kfixture(t)
		writeProc1Mounts(t, f.deps.ProcRoot,
			"/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n"+
				"/dev/nvme0n1p2 /var/lib/k0s/kubelet xfs rw,relatime 0 0\n"+
				"/dev/rbd0 /var/lib/k0s/kubelet/pods/pod-aaa/volumes/kubernetes.io~csi/pvc-111/mount ext4 ro,relatime 0 0\n",
		)
		writeProc1Mountinfo(t, f.deps.ProcRoot,
			"24 1 259:1 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p1 rw\n"+
				"25 24 259:2 / /var/lib/k0s/kubelet rw,relatime shared:2 - xfs /dev/nvme0n1p2 rw\n"+
				"29 25 252:0 / /var/lib/k0s/kubelet/plugins/kubernetes.io/csi/rook-ceph.rbd.csi.ceph.com/volhash123/globalmount rw,relatime shared:3 - ext4 /dev/rbd0 rw\n"+
				"30 25 252:0 / /var/lib/k0s/kubelet/pods/pod-aaa/volumes/kubernetes.io~csi/pvc-111/mount rw,relatime shared:3 - ext4 /dev/rbd0 rw\n",
		)
		f.r.noteKernelFsError("EXT4-fs error (device rbd0): ext4_journal_check_start: Detected aborted journal")
		f.r.updateFSReadonlyEvidence()
		if f.r.deps.Store.Exists(latchdefs.LatchFSReadonly) {
			t.Fatal("CSI staging globalmount alongside pod publish mount must not escalate node-wide LatchFSReadonly")
		}
	})

	t.Run("SUB-18: mixed CSI and unknown-dev host error in same kmsg batch fails closed", func(t *testing.T) {
		f := kfixture(t)
		writeProc1Mounts(t, f.deps.ProcRoot,
			"/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n"+
				"/dev/rbd0 /var/lib/k0s/kubelet/pods/pod-aaa/volumes/kubernetes.io~csi/pvc-111/mount ext4 ro,relatime 0 0\n",
		)
		writeProc1Mountinfo(t, f.deps.ProcRoot, baseMountinfo)

		f.r.beginKmsgBatch(&f.r.kscan)
		f.r.noteKernelFsError("EXT4-fs error (device rbd0): ext4_journal_check_start: Detected aborted journal")
		f.r.noteKernelFsError("Remounting filesystem read-only")
		f.r.endKmsgBatch(&f.r.kscan)

		f.r.updateFSReadonlyEvidence()
		if !f.r.deps.Store.Exists(latchdefs.LatchFSReadonly) {
			t.Fatal("expected LatchFSReadonly when unknown-dev host error landed in same batch as CSI dev error")
		}
	})
}
