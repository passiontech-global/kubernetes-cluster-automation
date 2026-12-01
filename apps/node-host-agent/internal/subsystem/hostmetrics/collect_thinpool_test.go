package hostmetrics

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func TestCollectThinPoolMetrics(t *testing.T) {
	t.Run("omits metrics when no thin-pool or zfs sampled", func(t *testing.T) {
		cfg, _ := fixture(t)
		c := New(cfg)
		c.Latches().refreshLatches(context.Background())
		for _, metric := range []string{
			"node_host_agent_storage_thinpool_data_percent",
			"node_host_agent_storage_thinpool_metadata_percent",
			"node_host_agent_zfs_pool_capacity_percent",
		} {
			if _, ok := metricValue(t, c, metric, map[string]string{"node": "node-a"}); ok {
				t.Fatalf("metric %s emitted unexpectedly", metric)
			}
		}
	})

	t.Run("emits cached LVM and ZFS metrics after latch tick", func(t *testing.T) {
		cfg, _ := fixture(t)
		now := time.Unix(1760000000, 0)
		cfg.Clock = timex.NewCell(func() time.Time { return now })

		testutil.WriteFile(t, filepath.Join(cfg.HostRoot, "dev", "mapper", "vg0-tp-tpool"), "")
		if err := os.MkdirAll(filepath.Join(cfg.HostRoot, "sys", "module", "zfs"), 0o755); err != nil {
			t.Fatal(err)
		}
		cfg.runHostCmd = func(_ context.Context, argv ...string) (string, error) {
			if len(argv) > 0 && argv[0] == "lvs" {
				return "  vg0 tp twi-aotz-- 72.50 19.25\n", nil
			}
			if len(argv) > 0 && argv[0] == "zpool" {
				return "tank\t68\n", nil
			}
			return "", nil
		}

		c := New(cfg)
		c.Latches().refreshLatches(context.Background())

		if v, ok := metricValue(t, c, "node_host_agent_storage_thinpool_data_percent",
			map[string]string{"node": "node-a", "pool": "vg0/tp"}); !ok || v != 72.5 {
			t.Fatalf("thinpool data%% = (%v, %v), want (72.5, true)", v, ok)
		}
		if v, ok := metricValue(t, c, "node_host_agent_storage_thinpool_metadata_percent",
			map[string]string{"node": "node-a", "pool": "vg0/tp"}); !ok || v != 19.25 {
			t.Fatalf("thinpool meta%% = (%v, %v), want (19.25, true)", v, ok)
		}
		if v, ok := metricValue(t, c, "node_host_agent_zfs_pool_capacity_percent",
			map[string]string{"node": "node-a", "pool": "tank"}); !ok || v != 68 {
			t.Fatalf("zfs cap%% = (%v, %v), want (68, true)", v, ok)
		}
	})
}
