// singlewalk_reclaim_test.go — tests covering single-walk shared-cache
// size accounting (including ci-tool / pr / collapsed empty dirs),
// combined age+cap passes for build & turbo, the 75% slow-scan threshold,
// and incremental self-cgroup slab reclaim invocations.
package concoursecache

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestSharedCacheBytesSingleWalkMatchesDiskUsageAndReclaimsSlab(t *testing.T) {
	root := t.TempDir()
	pvc := ccPVCName("singlewalk")
	sc := mkSharedCache(t, root, pvc)

	// Build bucket: one expired dir (emptied & collapsed), two surviving key dirs (older gets trimmed).
	ccFile(t, filepath.Join(sc, "build", "expired-key", "sub", "old.tar"), 32, 72*time.Hour)
	buildOldDir := filepath.Join(sc, "build", "k-old")
	ccFile(t, filepath.Join(buildOldDir, "bundle.tar"), 4096, 10*time.Hour)
	ccDir(t, buildOldDir, 10*time.Hour)
	buildNewDir := filepath.Join(sc, "build", "k-new")
	ccFile(t, filepath.Join(buildNewDir, "bundle.tar"), 4096, 1*time.Hour)
	ccDir(t, buildNewDir, 1*time.Hour)

	// Turbo bucket: one expired file inside a nested dir (collapses), plus active files capped.
	ccFile(t, filepath.Join(sc, "turbo", "dead", "old.tar.zst"), 64, 10*24*time.Hour)
	turboMid := ccFile(t, filepath.Join(sc, "turbo", "mid.tar.zst"), 4096, 3*24*time.Hour)
	turboNew := ccFile(t, filepath.Join(sc, "turbo", "new.tar.zst"), 4096, 1*24*time.Hour)

	// Go-build cache: one stale entry + one fresh entry.
	ccFile(t, filepath.Join(sc, "go-build", "aa", "stale"), 64, 80*time.Hour)
	ccFile(t, filepath.Join(sc, "go-build", "bb", "fresh"), 512, 1*time.Hour)

	// Proto bucket: cache (expired + fresh), temp (expired), bin & tools (protected).
	ccFile(t, filepath.Join(sc, "proto", "cache", "sub", "old.tgz"), 64, 20*24*time.Hour)
	ccFile(t, filepath.Join(sc, "proto", "cache", "keep.tgz"), 256, 24*time.Hour)
	ccFile(t, filepath.Join(sc, "proto", "temp", "stale"), 64, 20*24*time.Hour)
	ccFile(t, filepath.Join(sc, "proto", "bin", "proto"), 512, 45*24*time.Hour)
	ccFile(t, filepath.Join(sc, "proto", "tools", "bun", "1.4.5", "bun"), 512, 45*24*time.Hour)

	// Node-deps with single snapshot (<2) so it exercises non-capped slow-scan walk.
	ccFile(t, filepath.Join(sc, "node-deps", "cksum1", "mod.js"), 1024, time.Hour)

	// Unhandled tree (ci-tool) + loose file + pr partition.
	ccFile(t, filepath.Join(sc, "ci-tool", "bin", "ci-tool"), 2048, 60*24*time.Hour)
	ccFile(t, filepath.Join(sc, "README.txt"), 128, time.Hour)
	ccFile(t, filepath.Join(sc, "pr", "nx", "dead", "old"), 32, 10*24*time.Hour)
	ccFile(t, filepath.Join(sc, "pr", "ci-tool", "bin"), 1024, 60*24*time.Hour)

	turboDirFi, err := os.Lstat(filepath.Join(sc, "turbo"))
	if err != nil {
		t.Fatal(err)
	}
	midFi, err := os.Lstat(turboMid)
	if err != nil {
		t.Fatal(err)
	}
	newFi, err := os.Lstat(turboNew)
	if err != nil {
		t.Fatal(err)
	}
	// Set caps to turbo dir + new.tar.zst blocks so ext4 (non-zero dir blocks)
	// and tmpfs (zero dir blocks) both trim exactly mid.tar.zst and keep new.tar.zst.
	turboKeepSz := int64(entryBlocks(turboDirFi)) + int64(entryBlocks(newFi))

	var reclaims atomic.Int64
	p := ccPruner(t, func(c *Config) {
		c.BuildHighMark = 100
		c.BuildLowMark = 100
		c.TurboHighMark = turboKeepSz
		c.TurboLowMark = turboKeepSz
		c.reclaimSlabFn = func() { reclaims.Add(1) }
	})

	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep failed: %v (mid size=%d)", err, entryBlocks(midFi))
	}

	ccMissing(t, buildOldDir)
	ccPresent(t, buildNewDir)
	ccMissing(t, filepath.Join(sc, "build", "expired-key"))
	ccMissing(t, turboMid)
	ccPresent(t, turboNew)
	ccMissing(t, filepath.Join(sc, "turbo", "dead"))
	ccMissing(t, filepath.Join(sc, "pr", "nx", "dead"))

	wantSCBytes := float64(diskUsage(context.Background(), sc))
	gotSCBytes := testutil.ToFloat64(p.sharedCacheBytes)
	if gotSCBytes != wantSCBytes {
		t.Fatalf("sharedCacheBytes = %v, want exact post-prune diskUsage %v", gotSCBytes, wantSCBytes)
	}
	if reclaims.Load() == 0 {
		t.Fatal("expected reclaimSlabFn to be invoked during Sweep")
	}
}

func TestSlowScanPressureThresholdAt75(t *testing.T) {
	root := t.TempDir()
	pvc := ccPVCName("pct75")
	pvcPath := filepath.Join(root, pvc)
	_ = mkSharedCache(t, root, pvc)
	ccFile(t, filepath.Join(pvcPath, "overlays", "layer1", "blob"), 4096, time.Hour)

	pct := uint64(65) // above old 60% threshold, below new 75% threshold
	p := ccPruner(t, func(c *Config) {
		c.statfsFn = func(path string, st *syscall.Statfs_t) error {
			return ccStatfs(pct, 20)(path, st)
		}
		c.SlowScanInterval = time.Hour
		c.TrashMinAge = -1
	})

	// Sweep 1 runs initial slow scan (lastSlowScan is zero).
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	firstBC := testutil.ToFloat64(p.baggageclaimBytes)
	if firstBC <= 0 {
		t.Fatalf("first sweep baggageclaimBytes=%v want > 0", firstBC)
	}

	// Add second overlay layer; at 65% (< 75% default SlowScanPressurePct), Sweep 2 stays fast.
	ccFile(t, filepath.Join(pvcPath, "overlays", "layer2", "blob"), 65536, time.Hour)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(p.baggageclaimBytes); got != firstBC {
		t.Fatalf("65%% pressure re-walked baggageclaim: got %v want cached %v", got, firstBC)
	}

	// Cross 75% threshold -> slow scan triggers immediately and observes layer2.
	pct = 75
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(p.baggageclaimBytes); got <= firstBC {
		t.Fatalf("75%% pressure did not trigger slow scan: got %v <= %v", got, firstBC)
	}
}
