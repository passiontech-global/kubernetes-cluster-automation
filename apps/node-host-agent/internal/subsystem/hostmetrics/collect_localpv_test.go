// collect_localpv_test.go — OpenEBS LocalPV pvc-* dir bytes and the du-walk cache.

package hostmetrics

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

// TestLocalPVDirBytes: node_host_agent_localpv_dir_bytes sums the
// regular-file bytes under each pvc-* dir; non-pvc entries are
// ignored.
func TestLocalPVDirBytes(t *testing.T) {
	cfg, _ := fixture(t)
	root := t.TempDir()
	cfg.OpenEBSLocalDir = root
	// pvc-aaa: 1000 + 500 (nested) = 1500; pvc-bbb: 2000.
	for _, d := range []string{"pvc-aaa", "pvc-aaa/sub", "pvc-bbb", "provisioning"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	testutil.WriteFile(t, filepath.Join(root, "pvc-aaa", "data.bin"), strings.Repeat("x", 1000))
	testutil.WriteFile(t, filepath.Join(root, "pvc-aaa", "sub", "more.bin"), strings.Repeat("y", 500))
	testutil.WriteFile(t, filepath.Join(root, "pvc-bbb", "vol.bin"), strings.Repeat("z", 2000))
	// Not a pvc-* dir → ignored entirely.
	testutil.WriteFile(t, filepath.Join(root, "provisioning", "junk.bin"), strings.Repeat("j", 9999))

	c := New(cfg)
	got, ok := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-aaa"})
	if !ok || got != 1500 {
		t.Fatalf("pvc-aaa bytes=%v ok=%v want 1500", got, ok)
	}
	got, ok = metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-bbb"})
	if !ok || got != 2000 {
		t.Fatalf("pvc-bbb bytes=%v ok=%v want 2000", got, ok)
	}
	if _, ok := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "provisioning"}); ok {
		t.Fatal("non-pvc dir emitted a series")
	}
}

func TestLocalPVWalkReclaimsSlabOnlyOnWalk(t *testing.T) {
	cfg, _ := fixture(t)
	root := t.TempDir()
	cfg.OpenEBSLocalDir = root
	cfg.LocalPVScanInterval = 15 * time.Minute
	_, cell := newFakeClock(time.Now())
	cfg.Clock = cell
	reclaims := 0
	cfg.reclaimSlabFn = func() { reclaims++ }

	for _, pvc := range []string{"pvc-111", "pvc-222"} {
		if err := os.MkdirAll(filepath.Join(root, pvc), 0o755); err != nil {
			t.Fatal(err)
		}
		testutil.WriteFile(t, filepath.Join(root, pvc, "data.bin"), strings.Repeat("a", 64))
	}

	c := New(cfg)
	if got, ok := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-111"}); !ok || got != 64 {
		t.Fatalf("pvc-111 bytes=%v ok=%v want 64", got, ok)
	}
	if reclaims != 2 {
		t.Fatalf("reclaims after initial walk = %d, want 2 (once per pvc-*)", reclaims)
	}

	// Within cache window: no fresh walk, no extra slab reclaim.
	if _, ok := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-222"}); !ok {
		t.Fatal("missing pvc-222 metric")
	}
	if reclaims != 2 {
		t.Fatalf("reclaims changed on cached scrape: got %d, want 2", reclaims)
	}
}

// TestLocalPVDirBytesMissingRoot: an absent OpenEBS root emits no
// series at all — "no local-path volumes" stays distinguishable
// from "zero bytes".
func TestLocalPVDirBytesMissingRoot(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.OpenEBSLocalDir = filepath.Join(t.TempDir(), "no-such-dir")
	c := New(cfg)
	if _, ok := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-x"}); ok {
		t.Fatal("series emitted for a missing localpv root")
	}
}

// TestLocalPVDirBytesCache: the du walk is cached for
// LocalPVScanInterval — scrapes inside the window reuse the
// snapshot; past it a fresh walk runs.
func TestLocalPVDirBytesCache(t *testing.T) {
	cfg, _ := fixture(t)
	root := t.TempDir()
	cfg.OpenEBSLocalDir = root
	cfg.LocalPVScanInterval = 15 * time.Minute
	fc, cell := newFakeClock(time.Now())
	cfg.Clock = cell
	vol := filepath.Join(root, "pvc-cache")
	if err := os.MkdirAll(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(vol, "a.bin"), strings.Repeat("x", 100))

	c := New(cfg)
	got, _ := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-cache"})
	if got != 100 {
		t.Fatalf("initial bytes=%v want 100", got)
	}
	// Grow the volume — inside the cache window the old snapshot
	// is still served.
	testutil.WriteFile(t, filepath.Join(vol, "b.bin"), strings.Repeat("y", 400))
	got, _ = metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-cache"})
	if got != 100 {
		t.Fatalf("cached bytes=%v want 100 (stale snapshot expected)", got)
	}
	// Past the interval a fresh walk picks up the new file.
	fc.Advance(16 * time.Minute)
	got, _ = metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-cache"})
	if got != 500 {
		t.Fatalf("post-cache bytes=%v want 500", got)
	}
}

// TestLocalPVDirBytesFailedWalkKeepsSnapshot: when the root becomes
// unreadable after a good walk, the last snapshot keeps serving
// rather than blanking every series.
func TestLocalPVDirBytesFailedWalkKeepsSnapshot(t *testing.T) {
	cfg, _ := fixture(t)
	root := t.TempDir()
	cfg.OpenEBSLocalDir = root
	fc, cell := newFakeClock(time.Now())
	cfg.Clock = cell
	vol := filepath.Join(root, "pvc-keep")
	if err := os.MkdirAll(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(vol, "a.bin"), strings.Repeat("x", 100))

	c := New(cfg)
	got, _ := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-keep"})
	if got != 100 {
		t.Fatalf("initial bytes=%v want 100", got)
	}
	// Root vanishes + cache expires → failed walk keeps the snapshot.
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	fc.Advance(16 * time.Minute)
	got, ok := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-keep"})
	if !ok || got != 100 {
		t.Fatalf("after failed walk bytes=%v ok=%v want 100 (kept snapshot)", got, ok)
	}
}

// TestLocalPVDirBytesStaleSnapshotBound: the kept snapshot is a
// BOUNDED grace — after localPVMaxStaleWalks consecutive failed
// walks the series stop (a deleted PVC must not emit stale bytes
// forever), and a successful walk brings them back.
func TestLocalPVDirBytesStaleSnapshotBound(t *testing.T) {
	cfg, _ := fixture(t)
	root := t.TempDir()
	cfg.OpenEBSLocalDir = root
	fc, cell := newFakeClock(time.Now())
	cfg.Clock = cell
	vol := filepath.Join(root, "pvc-doomed")
	if err := os.MkdirAll(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(vol, "a.bin"), strings.Repeat("x", 100))

	c := New(cfg)
	got, _ := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-doomed"})
	if got != 100 {
		t.Fatalf("initial bytes=%v want 100", got)
	}
	// Root vanishes + cache expires → the snapshot survives the
	// grace window (3 consecutive failed walks).
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	for i := range localPVMaxStaleWalks {
		fc.Advance(16 * time.Minute)
		got, ok := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
			map[string]string{"node": "node-a", "pvc_volume": "pvc-doomed"})
		if !ok || got != 100 {
			t.Fatalf("failed walk %d: bytes=%v ok=%v want 100 (kept snapshot)", i+1, got, ok)
		}
	}
	// Past the grace window the series stop.
	fc.Advance(16 * time.Minute)
	if _, ok := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-doomed"}); ok {
		t.Fatal("stale snapshot served past the failed-walk bound")
	}
	// Still stopped on subsequent failed walks — not a per-cycle flake.
	fc.Advance(16 * time.Minute)
	if _, ok := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-doomed"}); ok {
		t.Fatal("stale series reappeared while the root stayed unreadable")
	}
	// A successful walk is the only way back.
	vol = filepath.Join(root, "pvc-new")
	if err := os.MkdirAll(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(vol, "b.bin"), strings.Repeat("z", 500))
	fc.Advance(16 * time.Minute)
	got, ok := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-new"})
	if !ok || got != 500 {
		t.Fatalf("recovered bytes=%v ok=%v want 500 (fresh walk)", got, ok)
	}
	if _, ok := metricValue(t, c, "node_host_agent_localpv_dir_bytes",
		map[string]string{"node": "node-a", "pvc_volume": "pvc-doomed"}); ok {
		t.Fatal("deleted PVC series resurrected after recovery")
	}
}

func TestLocalPVCtxCancelMidLoopDoesNotCachePartialSnapshot(t *testing.T) {
	cfg, _ := fixture(t)
	root := t.TempDir()
	cfg.OpenEBSLocalDir = root
	fc, cell := newFakeClock(time.Now())
	cfg.Clock = cell

	for _, name := range []string{"pvc-aaa", "pvc-bbb"} {
		vol := filepath.Join(root, name)
		if err := os.MkdirAll(vol, 0o755); err != nil {
			t.Fatal(err)
		}
		testutil.WriteFile(t, filepath.Join(vol, "data.bin"), strings.Repeat("a", 128))
	}

	c := New(cfg)
	// Seed complete 2-PVC snapshot.
	snap1 := c.refreshLocalPVCtx(context.Background())
	if len(snap1) != 2 || snap1["pvc-aaa"] != 128 || snap1["pvc-bbb"] != 128 {
		t.Fatalf("initial snapshot = %v, want both pvc-aaa and pvc-bbb = 128", snap1)
	}

	// Expire cache and cancel ctx mid-loop right after the first PVC is walked.
	fc.Advance(16 * time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	c.cfg.reclaimSlabFn = func() { cancel() }
	snap2 := c.refreshLocalPVCtx(ctx)
	if len(snap2) != 2 || snap2["pvc-aaa"] != 128 || snap2["pvc-bbb"] != 128 {
		t.Fatalf("mid-loop cancel overwrote cache with partial map: %v", snap2)
	}

	// Next tick (only 1m later, well under 15m TTL) with live ctx MUST retry
	// immediately because the failed walk did not stamp the 15m cache fresh.
	c.cfg.reclaimSlabFn = nil
	testutil.WriteFile(t, filepath.Join(root, "pvc-bbb", "data.bin"), strings.Repeat("b", 256))
	fc.Advance(time.Minute)
	snap3 := c.refreshLocalPVCtx(context.Background())
	if snap3["pvc-bbb"] != 256 {
		t.Fatalf("cache was stamped fresh on partial walk (expected immediate retry): %v", snap3)
	}
}
