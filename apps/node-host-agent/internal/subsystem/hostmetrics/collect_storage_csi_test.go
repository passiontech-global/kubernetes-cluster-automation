package hostmetrics

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestCollectReadonlyCSIVolumesMetricAndPruning(t *testing.T) {
	cfg, _ := fixture(t)
	c := New(cfg)

	mountsFile := filepath.Join(cfg.ProcRoot, "1", "mounts")
	if err := os.MkdirAll(filepath.Dir(mountsFile), 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, mountsFile,
		"/dev/sda1 / ext4 rw 0 0\n"+
			"/dev/rbd0 /var/lib/k0s/kubelet/pods/pod-xyz/volumes/kubernetes.io~csi/pvc-abc/mount ext4 ro 0 0\n",
	)

	// Cycle 1 (<2 cycles): metric absent.
	c.kf.Refresh(t.Context())
	labels := map[string]string{"node": "node-a", "pod_uid": "pod-xyz", "pv": "pvc-abc"}
	if _, ok := metricValue(t, c, "node_host_agent_csi_volume_readonly", labels); ok {
		t.Fatal("metric emitted on cycle 1 before >=2 cycles")
	}

	// Cycle 2 (>=2 cycles): metric = 1.
	c.kf.Refresh(t.Context())
	if v, ok := metricValue(t, c, "node_host_agent_csi_volume_readonly", labels); !ok || v != 1 {
		t.Fatalf("csi_volume_readonly = (%v, %v), want (1, true)", v, ok)
	}

	// Recovery -> metric cleanly pruned.
	testutil.WriteFile(t, mountsFile,
		"/dev/sda1 / ext4 rw 0 0\n"+
			"/dev/rbd0 /var/lib/k0s/kubelet/pods/pod-xyz/volumes/kubernetes.io~csi/pvc-abc/mount ext4 rw 0 0\n",
	)
	c.kf.Refresh(t.Context())
	if _, ok := metricValue(t, c, "node_host_agent_csi_volume_readonly", labels); ok {
		t.Fatal("csi_volume_readonly series still emitted after volume remounted rw")
	}
}
