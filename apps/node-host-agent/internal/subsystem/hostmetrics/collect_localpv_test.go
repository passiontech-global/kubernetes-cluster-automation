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

func TestLocalPVSkipsTrashAndTopLevelOverlaysWithoutSpendingBudget(t *testing.T) {
	cfg, _ := fixture(t)
	root := t.TempDir()
	cfg.OpenEBSLocalDir = root
	cfg.localPVTotalBudget = 10 // tight budget that would be exhausted if .trash-* or overlays were walked

	pvc := filepath.Join(root, "pvc-concourse")
	for _, d := range []string{
		"shared-cache",
		"data/overlays", // nested non-root "overlays" inside normal PVC data IS walked
		"overlays/layer1/node_modules/.bun",
		".trash-123456/overlays/layer2/node_modules/.bun",
		"sub/.trash-nested/junk",
	} {
		if err := os.MkdirAll(filepath.Join(pvc, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	testutil.WriteFile(t, filepath.Join(pvc, "shared-cache", "cache.bin"), strings.Repeat("a", 300))
	testutil.WriteFile(t, filepath.Join(pvc, "data", "overlays", "nested.bin"), strings.Repeat("b", 200))
	// Populate >20 files inside skipped .trash-* and top-level overlays/ subtrees.
	for i := range 15 {
		testutil.WriteFile(t, filepath.Join(pvc, "overlays", "layer1", "node_modules", ".bun", strings.Repeat("o", i+1)), strings.Repeat("x", 1000))
		testutil.WriteFile(t, filepath.Join(pvc, ".trash-123456", "overlays", "layer2", "node_modules", ".bun", strings.Repeat("t", i+1)), strings.Repeat("y", 1000))
	}
	testutil.WriteFile(t, filepath.Join(pvc, "sub", ".trash-nested", "junk", "skip.bin"), strings.Repeat("z", 1000))

	c := New(cfg)
	got := c.walkLocalPVDirsCtx(context.Background(), nil)
	if got["pvc-concourse"] != 500 {
		t.Fatalf("pvc-concourse bytes = %d, want 500 (shared-cache 300 + data/overlays 200; .trash-* & top-level overlays skipped)", got["pvc-concourse"])
	}
}

func TestLocalPVConcurrentWalksDeduplicated(t *testing.T) {
	var cache localpvCache
	now := time.Now()
	started := make(chan struct{})
	release := make(chan struct{})
	var walks int

	walkFn := func(_ map[string]int64) (map[string]int64, bool) {
		walks++
		close(started)
		<-release
		return map[string]int64{"pvc-1": 42}, false
	}

	type res struct {
		bytes    map[string]int64
		stopped  bool
		timedOut bool
	}
	ch1 := make(chan res, 1)
	go func() {
		b, st, to := cache.get(context.Background(), now, 15*time.Minute, walkFn, nil)
		ch1 <- res{b, st, to}
	}()
	<-started

	// Second concurrent caller joins the single in-flight walk instead of
	// launching a duplicate walk.
	ch2 := make(chan res, 1)
	go func() {
		b, st, to := cache.get(context.Background(), now, 15*time.Minute, walkFn, nil)
		ch2 <- res{b, st, to}
	}()

	// Third concurrent caller with an already-cancelled ctx returns immediately
	// without aborting the leader's walk.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	b3, _, to3 := cache.get(cancelCtx, now, 15*time.Minute, walkFn, nil)
	if !to3 || b3 != nil {
		t.Fatalf("cancelled waiter = (%v, %v), want (nil, true)", b3, to3)
	}

	close(release)
	r1 := <-ch1
	r2 := <-ch2
	if walks != 1 {
		t.Fatalf("walkFn invoked %d times for concurrent callers, want 1", walks)
	}
	if r1.bytes["pvc-1"] != 42 || r2.bytes["pvc-1"] != 42 {
		t.Fatalf("concurrent callers got (%v, %v), want pvc-1=42", r1.bytes, r2.bytes)
	}
}

func TestLocalPVTimedOutWaiterDoesNotClobberLeaderSnapshot(t *testing.T) {
	cfg, _ := fixture(t)
	root := t.TempDir()
	cfg.OpenEBSLocalDir = root
	fc, cell := newFakeClock(time.Now())
	cfg.Clock = cell

	vol := filepath.Join(root, "pvc-race")
	if err := os.MkdirAll(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(vol, "a.bin"), strings.Repeat("a", 100))

	c := New(cfg)
	// Seed initial snapshot (100B).
	if snap := c.refreshLocalPVCtx(context.Background()); snap["pvc-race"] != 100 {
		t.Fatalf("seed snapshot = %v, want 100", snap)
	}

	// Expire cache and grow volume to 500B.
	fc.Advance(16 * time.Minute)
	testutil.WriteFile(t, filepath.Join(vol, "b.bin"), strings.Repeat("b", 400))

	// Block the leader mid-walk inside reclaimSlabFn while a waiter joins
	// refreshLocalPVCtx with a context that cancels.
	inWalk := make(chan struct{})
	releaseLeader := make(chan struct{})
	c.cfg.reclaimSlabFn = func() {
		close(inWalk)
		<-releaseLeader
	}

	leaderDone := make(chan map[string]int64, 1)
	go func() {
		leaderDone <- c.refreshLocalPVCtx(context.Background())
	}()
	<-inWalk

	waiterCtx, cancelWaiter := context.WithCancel(context.Background())
	cancelWaiter()
	waiterSnap := c.refreshLocalPVCtx(waiterCtx)
	if waiterSnap["pvc-race"] != 100 {
		t.Fatalf("timed-out waiter returned %v, want stale 100", waiterSnap)
	}

	// Release leader -> leader publishes 500B; timed-out waiter must NOT
	// overwrite c.lpvCached with the stale 100B snapshot.
	close(releaseLeader)
	leaderSnap := <-leaderDone
	if leaderSnap["pvc-race"] != 500 {
		t.Fatalf("leader snapshot = %v, want 500", leaderSnap)
	}
	if cached := c.cachedLocalPV(); cached["pvc-race"] != 500 {
		t.Fatalf("cachedLocalPV after leader finish = %v, want 500", cached)
	}

	// Even if a waiter joins right before finish and cancels AFTER leader
	// completes, c.lpvCached stays at 500B (never clobbered).
	fc.Advance(16 * time.Minute)
	testutil.WriteFile(t, filepath.Join(vol, "c.bin"), strings.Repeat("c", 200))
	inWalk2 := make(chan struct{})
	releaseLeader2 := make(chan struct{})
	c.cfg.reclaimSlabFn = func() {
		close(inWalk2)
		<-releaseLeader2
	}
	leaderDone2 := make(chan map[string]int64, 1)
	go func() {
		leaderDone2 <- c.refreshLocalPVCtx(context.Background())
	}()
	<-inWalk2

	waiterCtx2, cancelWaiter2 := context.WithCancel(context.Background())
	waiterDone2 := make(chan map[string]int64, 1)
	go func() {
		waiterDone2 <- c.refreshLocalPVCtx(waiterCtx2)
	}()
	cancelWaiter2()
	<-waiterDone2
	close(releaseLeader2)
	<-leaderDone2

	if cached := c.cachedLocalPV(); cached["pvc-race"] != 700 {
		t.Fatalf("cachedLocalPV after concurrent timed-out waiter = %v, want 700", cached)
	}
}

func TestLocalPVTimeoutDoesNotWipeCachedSnapshot(t *testing.T) {
	cfg, _ := fixture(t)
	root := t.TempDir()
	cfg.OpenEBSLocalDir = root
	fc, cell := newFakeClock(time.Now())
	cfg.Clock = cell

	vol := filepath.Join(root, "pvc-live")
	if err := os.MkdirAll(vol, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(vol, "data.bin"), strings.Repeat("a", 128))

	c := New(cfg)
	snap := c.refreshLocalPVCtx(context.Background())
	if snap["pvc-live"] != 128 {
		t.Fatalf("initial snapshot = %v, want 128", snap)
	}

	// Simulate >localPVMaxStaleWalks consecutive ctx timeouts: valid cached
	// snapshot is preserved (not treated as an unreadable root).
	for i := range localPVMaxStaleWalks + 2 {
		fc.Advance(16 * time.Minute)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got := c.refreshLocalPVCtx(ctx)
		if got["pvc-live"] != 128 {
			t.Fatalf("timeout %d wiped cached snapshot: %v", i+1, got)
		}
	}
}
