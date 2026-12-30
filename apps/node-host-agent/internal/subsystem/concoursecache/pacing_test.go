// pacing_test.go — unit tests for CPU PSI sweep backoff, disk-pressure
// safety overrides, adaptive walk/trash pacing, directory-visit/rmdir
// yielding, and env/config tuning.
package concoursecache

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func writeCPUPSI(t *testing.T, path string, avg10, avg60 float64) {
	t.Helper()
	body := fmt.Sprintf("some avg10=%.2f avg60=%.2f avg300=5.00 total=100\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n", avg10, avg60)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixedStatfs(usedPct uint64) func(string, *syscall.Statfs_t) error {
	return func(_ string, st *syscall.Statfs_t) error {
		st.Blocks = 100
		st.Bavail = 100 - usedPct
		st.Files = 100
		st.Ffree = 100 - usedPct
		return nil
	}
}

func TestConfigFromEnvPacingDefaultsAndOverrides(t *testing.T) {
	k := ConfigFromEnv()
	if k.Interval != 30*time.Minute || DefaultInterval != 30*time.Minute {
		t.Fatalf("default Interval=%v DefaultInterval=%v, want 30m", k.Interval, DefaultInterval)
	}
	if k.Config.PSIFile != defaultPSIFile {
		t.Fatalf("PSIFile=%q, want %q", k.Config.PSIFile, defaultPSIFile)
	}
	if k.Config.PSICPUBackoffPct != ccPSICPUBackoffPct {
		t.Fatalf("PSICPUBackoffPct=%v, want %v", k.Config.PSICPUBackoffPct, ccPSICPUBackoffPct)
	}
	if k.Config.TrashWorkers != ccTrashCalmWorkers {
		t.Fatalf("TrashWorkers=%d, want %d", k.Config.TrashWorkers, ccTrashCalmWorkers)
	}
	if k.Config.TrashYieldEvery != ccTrashYieldEvery || k.Config.TrashYieldSleep != ccTrashYieldSleep {
		t.Fatalf("trash yield=(%d,%v), want (%d,%v)",
			k.Config.TrashYieldEvery, k.Config.TrashYieldSleep, ccTrashYieldEvery, ccTrashYieldSleep)
	}
	if k.Config.WalkYieldEvery != ccWalkYieldEvery || k.Config.WalkYieldSleep != ccWalkYieldSleep {
		t.Fatalf("walk yield=(%d,%v), want (%d,%v)",
			k.Config.WalkYieldEvery, k.Config.WalkYieldSleep, ccWalkYieldEvery, ccWalkYieldSleep)
	}

	t.Setenv(envnames.EnvPsiFile, "/custom/psi/cpu")
	t.Setenv(envnames.EnvConcourseCachePSICPUBackoff, "35.5")
	t.Setenv(envnames.EnvConcourseCacheWalkYieldEvery, "1024")
	t.Setenv(envnames.EnvConcourseCacheWalkYieldSleep, "8ms")
	t.Setenv(envnames.EnvConcourseTrashWorkers, "2")
	t.Setenv(envnames.EnvConcourseTrashYieldEvery, "128")
	t.Setenv(envnames.EnvConcourseTrashYieldSleep, "15ms")

	k2 := ConfigFromEnv()
	if k2.Config.PSIFile != "/custom/psi/cpu" || k2.Config.PSICPUBackoffPct != 35.5 {
		t.Fatalf("PSI override=(%q, %v)", k2.Config.PSIFile, k2.Config.PSICPUBackoffPct)
	}
	if k2.Config.WalkYieldEvery != 1024 || k2.Config.WalkYieldSleep != 8*time.Millisecond {
		t.Fatalf("walk override=(%d, %v)", k2.Config.WalkYieldEvery, k2.Config.WalkYieldSleep)
	}
	if k2.Config.TrashWorkers != 2 || k2.Config.TrashYieldEvery != 128 || k2.Config.TrashYieldSleep != 15*time.Millisecond {
		t.Fatalf("trash override=(%d, %d, %v)", k2.Config.TrashWorkers, k2.Config.TrashYieldEvery, k2.Config.TrashYieldSleep)
	}

	// Explicit 0 disables CPU PSI backoff and survives New()/currentConfig() idempotently.
	t.Setenv(envnames.EnvConcourseCachePSICPUBackoff, "0")
	k3 := ConfigFromEnv()
	p, err := New(k3.Config, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.currentConfig().PSICPUBackoffPct > 0 {
		t.Fatalf("disabled PSICPUBackoffPct re-enabled after New/currentConfig: %v", p.currentConfig().PSICPUBackoffPct)
	}
}

func TestSweepDefersUnderCPUPressureAndRespectsMaxDefer(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("psidefer"))
	oldFile := ccFile(t, filepath.Join(sc, "build", "k1", "artifact.bin"), 4096, 72*time.Hour)
	psiFile := filepath.Join(t.TempDir(), "cpu.pressure")
	writeCPUPSI(t, psiFile, 30.0, 35.0) // >= 25% backoff threshold

	p := ccPruner(t, func(c *Config) {
		c.PSIFile = psiFile
		c.PSICPUBackoffPct = 25.0
		c.PSICPUDeferMax = 2
		c.statfsFn = fixedStatfs(40) // calm disk (< 75%)
	})

	// First 2 sweeps defer under high CPU PSI while disk is calm.
	for i := range 2 {
		if err := p.Sweep(context.Background(), root); err != nil {
			t.Fatalf("sweep %d failed: %v", i+1, err)
		}
		ccPresent(t, oldFile)
	}
	if got := testutil.ToFloat64(p.cycles.WithLabelValues("ok")); got != 2 {
		t.Fatalf("cycles{ok} after 2 deferrals = %v, want 2", got)
	}

	// 3rd sweep exceeds PSICPUDeferMax -> must execute and prune oldFile.
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatalf("forced sweep failed: %v", err)
	}
	ccMissing(t, oldFile)
}

func TestSweepBypassesCPUPressureBackoffWhenDiskPressured(t *testing.T) {
	for _, tc := range []struct {
		name    string
		usedPct uint64
	}{
		{name: "disk_high", usedPct: 76},
		{name: "disk_crit", usedPct: 90},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ccNoPerms(t)
			root := t.TempDir()
			sc := mkSharedCache(t, root, ccPVCName("psicrit"))
			oldFile := ccFile(t, filepath.Join(sc, "build", "k1", "artifact.bin"), 4096, 72*time.Hour)
			psiFile := filepath.Join(t.TempDir(), "cpu.pressure")
			writeCPUPSI(t, psiFile, 80.0, 80.0) // extreme CPU PSI

			p := ccPruner(t, func(c *Config) {
				c.PSIFile = psiFile
				c.PSICPUBackoffPct = 25.0
				c.PSICPUDeferMax = 10
				c.statfsFn = fixedStatfs(tc.usedPct)
			})

			// Must NOT defer when disk is high or critical.
			if err := p.Sweep(context.Background(), root); err != nil {
				t.Fatalf("Sweep failed: %v", err)
			}
			ccMissing(t, oldFile)
		})
	}
}

func TestWalkPacerAdaptsToDiskPressureAndCPUPressure(t *testing.T) {
	psiFile := filepath.Join(t.TempDir(), "cpu.pressure")
	writeCPUPSI(t, psiFile, 5.0, 5.0) // calm CPU

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	clock := timex.NewCell(func() time.Time { return now })

	var usedPct atomic.Uint64
	usedPct.Store(40)

	cfg := Config{
		PSIFile:          psiFile,
		PSICPUBackoffPct: 25.0,
		WalkYieldEvery:   512,
		WalkYieldSleep:   5 * time.Millisecond,
		TrashYieldEvery:  64,
		TrashYieldSleep:  20 * time.Millisecond,
		Clock:            clock,
		statfsFn: func(_ string, st *syscall.Statfs_t) error {
			u := usedPct.Load()
			st.Blocks = 100
			st.Bavail = 100 - u
			st.Files = 100
			st.Ffree = 100 - u
			return nil
		},
	}
	cfg.applyDefaults()

	// Sweep pacer: calm -> 5ms, CPU PSI -> 20ms, DiskHigh -> 0ms.
	sp := newWalkPacer(cfg, "/unused", pacerModeSweep, false, false)
	if every, sleep := sp.effectivePacing(); every != 512 || sleep != 5*time.Millisecond {
		t.Fatalf("sweep calm pacing = (%d, %v), want (512, 5ms)", every, sleep)
	}
	writeCPUPSI(t, psiFile, 30.0, 10.0) // avg10 elevated
	now = now.Add(ccPaceRefreshInterval + time.Second)
	if every, sleep := sp.effectivePacing(); every != 512 || sleep != 20*time.Millisecond {
		t.Fatalf("sweep CPU PSI pacing = (%d, %v), want (512, 20ms)", every, sleep)
	}
	usedPct.Store(80) // DiskHigh
	now = now.Add(ccPaceRefreshInterval + time.Second)
	if every, sleep := sp.effectivePacing(); every != 0 || sleep != 0 {
		t.Fatalf("sweep DiskHigh pacing = (%d, %v), want (0, 0)", every, sleep)
	}

	// Trash pacer: calm -> (64, 20ms), CPU PSI -> (64, 80ms), DiskHigh -> (256, 5ms), DiskCrit -> (0, 0).
	usedPct.Store(40)
	writeCPUPSI(t, psiFile, 5.0, 5.0)
	tp := newWalkPacer(cfg, "/unused", pacerModeTrash, false, false)
	if every, sleep := tp.effectivePacing(); every != 64 || sleep != 20*time.Millisecond {
		t.Fatalf("trash calm pacing = (%d, %v), want (64, 20ms)", every, sleep)
	}
	writeCPUPSI(t, psiFile, 40.0, 30.0)
	now = now.Add(ccPaceRefreshInterval + time.Second)
	if every, sleep := tp.effectivePacing(); every != 64 || sleep != 80*time.Millisecond {
		t.Fatalf("trash CPU PSI pacing = (%d, %v), want (64, 80ms)", every, sleep)
	}
	usedPct.Store(78) // DiskHigh
	now = now.Add(ccPaceRefreshInterval + time.Second)
	if every, sleep := tp.effectivePacing(); every != ccTrashHighYieldEvery || sleep != ccTrashHighYieldSleep {
		t.Fatalf("trash DiskHigh pacing = (%d, %v), want (%d, %v)", every, sleep, ccTrashHighYieldEvery, ccTrashHighYieldSleep)
	}
	usedPct.Store(90) // DiskCrit -> zero sleep
	now = now.Add(ccPaceRefreshInterval + time.Second)
	if every, sleep := tp.effectivePacing(); every != 0 || sleep != 0 {
		t.Fatalf("trash DiskCrit pacing = (%d, %v), want (0, 0)", every, sleep)
	}
}

func TestRemoveSubtreeOneFSYieldsOnDirsAndRmdirs(t *testing.T) {
	base := t.TempDir()
	// Create a directory-only nested tree (zero regular files) mimicking
	// deep empty node_modules/.bun directories.
	target := filepath.Join(base, "trash-dirs")
	cur := target
	for i := range 10 {
		cur = filepath.Join(cur, fmt.Sprintf("d%d", i))
	}
	if err := os.MkdirAll(cur, 0o755); err != nil {
		t.Fatal(err)
	}

	parent, err := openDirRootNoSymlink(base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Close() }()
	parentDev, ok := rootDevID(parent)
	if !ok {
		t.Fatal("rootDevID failed")
	}

	var yieldCalls int
	var count int
	err = removeSubtreeOneFS(context.Background(), parent, "trash-dirs", subtreeRemoveOpts{
		parentDev:        parentDev,
		requireParentDev: true,
		allowChmod:       true,
		yieldCount:       &count,
		yieldFn: func(_ context.Context, c *int) error {
			*c++
			yieldCalls++
			return nil
		},
	})
	if err != nil {
		t.Fatalf("removeSubtreeOneFS failed: %v", err)
	}
	// 10 nested dirs visited during walk + 10 dirs removed in reverse rmdir loop = 20 yield calls.
	if yieldCalls != 20 {
		t.Fatalf("yieldCalls on 10 nested dirs = %d, want 20 (10 visits + 10 rmdirs)", yieldCalls)
	}
	ccMissing(t, target)
}

func TestSweepTrashDeletesUnderDiskCritAndHighCPUPressure(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	pvc := filepath.Join(root, ccPVCName("trashcrit"))
	trashDir := filepath.Join(pvc, ".trash-12345")
	ccFile(t, filepath.Join(trashDir, "overlays", "layer1", "node_modules", ".bun", "pkg.js"), 4096, time.Minute)
	psiFile := filepath.Join(t.TempDir(), "cpu.pressure")
	writeCPUPSI(t, psiFile, 90.0, 90.0)

	var reclaims atomic.Int32
	p := ccPruner(t, func(c *Config) {
		c.PSIFile = psiFile
		c.PSICPUBackoffPct = 25.0
		c.TrashMinAge = -1           // immediate delete
		c.statfsFn = fixedStatfs(90) // DiskCrit -> zero sleep, 2 workers
		c.reclaimSlabFn = func() { reclaims.Add(1) }
	})

	if err := p.SweepTrash(context.Background(), root); err != nil {
		t.Fatalf("SweepTrash failed: %v", err)
	}
	ccMissing(t, trashDir)
	if reclaims.Load() < 1 {
		t.Fatalf("expected reclaimSlabFn called after trash removal, got %d", reclaims.Load())
	}
}

func TestYieldTrashNilPacerAndNonDivisorDiskHighStride(t *testing.T) {
	// Nil pacer must delegate to yieldEvery without double-incrementing count.
	var nilPacer *walkPacer
	var count int
	if err := nilPacer.yieldTrash(context.Background(), &count); err != nil {
		t.Fatalf("nil pacer yieldTrash err: %v", err)
	}
	if count != 1 {
		t.Fatalf("nil pacer count = %d, want 1 (must not double-increment)", count)
	}

	// Custom TrashYieldEvery=100 (does not divide ccTrashHighYieldEvery=256)
	// under DiskHighPct must yield at exact multiples of 256 (not lcm=6400).
	cfg := Config{
		TrashYieldEvery: 100,
		TrashYieldSleep: 20 * time.Millisecond,
		statfsFn:        fixedStatfs(78), // DiskHigh (< DiskCrit 85%)
	}
	cfg.applyDefaults()
	tp := newWalkPacer(cfg, "/unused", pacerModeTrash, true, false)

	var yieldAt []int
	var sleeps []time.Duration
	op := 0
	tp.sleepFn = func(_ context.Context, d time.Duration) error {
		yieldAt = append(yieldAt, op)
		sleeps = append(sleeps, d)
		return nil
	}

	count = 0
	for i := 1; i <= 600; i++ {
		op = i
		if err := tp.yieldTrash(context.Background(), &count); err != nil {
			t.Fatalf("yieldTrash op %d err: %v", i, err)
		}
	}
	if len(yieldAt) != 2 || yieldAt[0] != ccTrashHighYieldEvery || yieldAt[1] != ccTrashHighYieldEvery*2 {
		t.Fatalf("DiskHigh yields with TrashYieldEvery=100 occurred at ops %v, want [%d %d]",
			yieldAt, ccTrashHighYieldEvery, ccTrashHighYieldEvery*2)
	}
	for i, d := range sleeps {
		if d != ccTrashHighYieldSleep {
			t.Fatalf("sleep[%d] = %v, want %v", i, d, ccTrashHighYieldSleep)
		}
	}
}
