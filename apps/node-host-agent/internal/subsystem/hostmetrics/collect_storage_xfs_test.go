package hostmetrics

import (
	"context"
	"math"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func TestCollectXFSFragmentationMetricEndToEnd(t *testing.T) {
	cfg, _ := fixture(t)
	now := time.Unix(1760000000, 0)
	cfg.Clock = timex.NewCell(func() time.Time { return now })
	testutil.WriteFile(t, cfg.MountinfoFile,
		"36 1 259:1 / /var/lib/k0s rw - xfs /dev/nvme0n1p1 rw\n")

	freeBlocks := uint64(200)
	cfg.statfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 1000
		st.Bavail = freeBlocks
		return nil
	}
	xfsOut := `   from      to extents  blocks    pct
      1       1   90000   90000  90.00
      8      15    1000   10000  10.00
total free extents 91000
total free blocks 100000
`
	cfg.runHostCmd = func(_ context.Context, _ ...string) (string, error) {
		return xfsOut, nil
	}

	c := New(cfg)
	lbl := map[string]string{"node": "node-a", "mount": "/var/lib/k0s"}

	// Sample 1: not yet confirmed across 2 consecutive 30m samples -> absent.
	c.Latches().refreshLatches(context.Background())
	if _, ok := metricValue(t, c, "node_host_agent_xfs_free_fragmentation_ratio", lbl); ok {
		t.Fatal("expected gauge absent after 1 sample")
	}

	// Sample 2 (+30m): confirmed -> exports 0.90.
	now = now.Add(30 * time.Minute)
	c.Latches().refreshLatches(context.Background())
	v, ok := metricValue(t, c, "node_host_agent_xfs_free_fragmentation_ratio", lbl)
	if !ok || math.Abs(v-0.90) > 1e-6 {
		t.Fatalf("node_host_agent_xfs_free_fragmentation_ratio = (%v, %v), want (0.90, true)", v, ok)
	}

	// Recovery (+30m): pruned cleanly.
	now = now.Add(30 * time.Minute)
	freeBlocks = 500
	c.Latches().refreshLatches(context.Background())
	if _, ok := metricValue(t, c, "node_host_agent_xfs_free_fragmentation_ratio", lbl); ok {
		t.Fatal("expected gauge pruned on recovery")
	}
}
