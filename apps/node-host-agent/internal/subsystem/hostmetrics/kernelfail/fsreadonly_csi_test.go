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
