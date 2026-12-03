package hostmetrics

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func TestOrphanRBDMetricEndToEnd(t *testing.T) {
	cfg, _ := fixture(t)
	now := time.Unix(1_700_000_000, 0)
	cfg.Clock = timex.NewCell(func() time.Time { return now })

	rbdDir := filepath.Join(cfg.HostRoot, "sys", "bus", "rbd", "devices", "0")
	if err := os.MkdirAll(rbdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rbdDir, "dev"), []byte("252:0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(cfg.MountinfoFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.MountinfoFile, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}

	c := New(cfg)
	l := c.Latches()
	l.refreshLatches(context.Background())

	if v, ok := metricValue(t, c, "node_host_agent_orphan_rbd_devices", map[string]string{"node": "node-a"}); !ok || v != 0 {
		t.Fatalf("t=0 orphan_rbd_devices=%v ok=%v want 0", v, ok)
	}

	now = now.Add(31 * time.Minute)
	l.refreshLatches(context.Background())

	if v, ok := metricValue(t, c, "node_host_agent_orphan_rbd_devices", map[string]string{"node": "node-a"}); !ok || v != 1 {
		t.Fatalf("t=31m orphan_rbd_devices=%v ok=%v want 1", v, ok)
	}
}
