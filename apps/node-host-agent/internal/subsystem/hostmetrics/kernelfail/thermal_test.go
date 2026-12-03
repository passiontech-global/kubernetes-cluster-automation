package kernelfail

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func seedCPUFreq(t *testing.T, sysCPU, cpu string, curKHz, maxKHz uint64) {
	t.Helper()
	dir := filepath.Join(sysCPU, cpu, "cpufreq")
	testutil.WriteFile(t, filepath.Join(dir, "scaling_cur_freq"), fmt.Sprintf("%d\n", curKHz))
	testutil.WriteFile(t, filepath.Join(dir, "cpuinfo_max_freq"), fmt.Sprintf("%d\n", maxKHz))
}

func seedCPUFreqCapAndGov(t *testing.T, sysCPU, cpu string, curKHz, scalingMaxKHz, cpuinfoMaxKHz uint64, gov string) {
	t.Helper()
	seedCPUFreq(t, sysCPU, cpu, curKHz, cpuinfoMaxKHz)
	dir := filepath.Join(sysCPU, cpu, "cpufreq")
	testutil.WriteFile(t, filepath.Join(dir, "scaling_max_freq"), fmt.Sprintf("%d\n", scalingMaxKHz))
	if gov != "" {
		testutil.WriteFile(t, filepath.Join(dir, "scaling_governor"), gov+"\n")
	}
}

func seedThermalProcStat(t *testing.T, procRoot string, busy, idle uint64) {
	t.Helper()
	testutil.WriteFile(t, filepath.Join(procRoot, "stat"),
		fmt.Sprintf("cpu  %d 0 0 %d 0 0 0 0 0 0\n", busy, idle))
}

func seedThermalCount(t *testing.T, sysCPU, cpu, file string, count uint64) {
	t.Helper()
	p := filepath.Join(sysCPU, cpu, "thermal_throttle", file)
	testutil.WriteFile(t, p, fmt.Sprintf("%d\n", count))
}

func thermalLatchExists(f *fixture) bool {
	_, err := os.Stat(f.r.deps.Store.Path(latchdefs.LatchCPUThermalThrottled))
	return err == nil
}

func TestThermalFreqPinningSustainedAndHysteresis(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })
	sysCPU := f.r.deps.SysCPUDir

	// Pin both CPUs via scaling_max_freq to 800 MHz / 3000 MHz = 0.267 (< 0.60).
	seedCPUFreqCapAndGov(t, sysCPU, "cpu0", 800000, 800000, 3000000, "schedutil")
	seedCPUFreqCapAndGov(t, sysCPU, "cpu1", 800000, 800000, 3000000, "schedutil")

	// Tick 1 (t=0): starts timer, must not latch yet.
	f.r.updateThermal()
	if thermalLatchExists(f) {
		t.Fatal("latched on tick 1 before 5m sustain window")
	}

	// Tick 2 (t=4m59s): still under 5m, must not latch yet.
	now = now.Add(4*time.Minute + 59*time.Second)
	f.r.updateThermal()
	if thermalLatchExists(f) {
		t.Fatal("latched at 4m59s before 5m sustain window")
	}

	// Tick 3 (t=5m00s): sustained >= 5m -> enters latch + STATE-ENTER log.
	now = now.Add(1 * time.Second)
	f.r.updateThermal()
	if !thermalLatchExists(f) {
		t.Fatal("expected cpu-thermal-throttled latch after 5m sustained freq pinning")
	}
	log := testutil.ReadFile(t, f.log)
	if !strings.Contains(log, latchdefs.StateEnterPrefix+latchdefs.LatchCPUThermalThrottled) {
		t.Fatalf("missing STATE-ENTER log:\n%s", log)
	}

	// Move scaling_max_freq into hysteresis band [0.60, 0.70): 1950 MHz / 3000 MHz = 0.65.
	// Latch must remain held across multiple ticks.
	seedCPUFreqCapAndGov(t, sysCPU, "cpu0", 800000, 1950000, 3000000, "schedutil")
	seedCPUFreqCapAndGov(t, sysCPU, "cpu1", 800000, 1950000, 3000000, "schedutil")
	now = now.Add(1 * time.Minute)
	f.r.updateThermal()
	if !thermalLatchExists(f) {
		t.Fatal("latch cleared inside hysteresis band [0.60, 0.70)")
	}

	// Recover scaling_max_freq >= 0.70 (2400 / 3000 = 0.80) even while idle cur_freq stays 800 MHz:
	// 1st clean tick keeps latch, 2nd clears.
	seedCPUFreqCapAndGov(t, sysCPU, "cpu0", 800000, 2400000, 3000000, "schedutil")
	seedCPUFreqCapAndGov(t, sysCPU, "cpu1", 800000, 2400000, 3000000, "schedutil")
	now = now.Add(30 * time.Second)
	f.r.updateThermal()
	if !thermalLatchExists(f) {
		t.Fatal("latch cleared after only 1 clean tick")
	}
	now = now.Add(30 * time.Second)
	f.r.updateThermal()
	if thermalLatchExists(f) {
		t.Fatal("latch remained after 2 consecutive clean ticks >= 0.70")
	}
	log = testutil.ReadFile(t, f.log)
	if !strings.Contains(log, latchdefs.StateExitPrefix+latchdefs.LatchCPUThermalThrottled) {
		t.Fatalf("missing STATE-EXIT log:\n%s", log)
	}
}

func TestThermalThrottleCountDeltaSustainedAndWrap(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })
	sysCPU := f.r.deps.SysCPUDir

	// No cpufreq files, only thermal_throttle counters.
	seedThermalCount(t, sysCPU, "cpu0", "package_throttle_count", 100)
	f.r.updateThermal() // baseline seed — delta=0
	if thermalLatchExists(f) {
		t.Fatal("latched on baseline seed")
	}

	// Counter wraps/resets downwards (100 -> 5): must not treat as positive delta.
	now = now.Add(5 * time.Minute)
	seedThermalCount(t, sysCPU, "cpu0", "package_throttle_count", 5)
	f.r.updateThermal()
	if thermalLatchExists(f) {
		t.Fatal("latched on counter wrap/reset")
	}

	// Sustained positive deltas across >= 5m.
	now = now.Add(30 * time.Second)
	seedThermalCount(t, sysCPU, "cpu0", "package_throttle_count", 10)
	f.r.updateThermal() // t=0 of throttle episode
	if thermalLatchExists(f) {
		t.Fatal("latched on single delta tick")
	}

	now = now.Add(5 * time.Minute)
	seedThermalCount(t, sysCPU, "cpu0", "package_throttle_count", 25)
	f.r.updateThermal()
	if !thermalLatchExists(f) {
		t.Fatal("expected cpu-thermal-throttled latch after sustained throttle_count deltas >= 5m")
	}

	// Delta drops to 0 for 2 ticks -> exits cleanly.
	now = now.Add(30 * time.Second)
	f.r.updateThermal()
	if !thermalLatchExists(f) {
		t.Fatal("exited after single 0-delta tick")
	}
	now = now.Add(30 * time.Second)
	f.r.updateThermal()
	if thermalLatchExists(f) {
		t.Fatal("did not exit after 2 consecutive 0-delta ticks")
	}
}

func TestThermalTransientSpikeResetsAndInconclusivePreservesLatch(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })
	sysCPU := f.r.deps.SysCPUDir

	// Non-cpu dirs (cpufreq/cpuidle) must be ignored cleanly.
	testutil.WriteFile(t, filepath.Join(sysCPU, "cpufreq", "scaling_cur_freq"), "100\n")

	// Transient 3m freq drop under performance governor -> recovers -> drops 3m again -> never latches.
	seedCPUFreqCapAndGov(t, sysCPU, "cpu0", 900000, 3000000, 3000000, "performance")
	f.r.updateThermal()
	now = now.Add(3 * time.Minute)
	f.r.updateThermal()
	seedCPUFreqCapAndGov(t, sysCPU, "cpu0", 2500000, 3000000, 3000000, "performance")
	now = now.Add(30 * time.Second)
	f.r.updateThermal()
	seedCPUFreqCapAndGov(t, sysCPU, "cpu0", 900000, 3000000, 3000000, "performance")
	now = now.Add(3 * time.Minute)
	f.r.updateThermal()
	if thermalLatchExists(f) {
		t.Fatal("transient non-contiguous drops falsely latched")
	}

	// Arm the latch legitimately, then remove sysCPU -> inconclusive must preserve latch.
	now = now.Add(5 * time.Minute)
	f.r.updateThermal()
	if !thermalLatchExists(f) {
		t.Fatal("expected latch after 5m sustained drop")
	}
	if err := os.RemoveAll(sysCPU); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	f.r.updateThermal()
	f.r.updateThermal()
	if !thermalLatchExists(f) {
		t.Fatal("inconclusive missing sysfs cleared active latch")
	}
}

func TestThermalIdleGovernorsDoNotFalsePositiveAndLoadOrPerfGatesDetectThrottling(t *testing.T) {
	for _, gov := range []string{"powersave", "schedutil", "ondemand", ""} {
		t.Run("idle node low scaling_cur_freq never latches under governor="+gov, func(t *testing.T) {
			f := kfixture(t)
			now := time.Unix(1760000000, 0)
			f.deps.Clock.Set(func() time.Time { return now })
			sysCPU := f.r.deps.SysCPUDir

			if gov == "" {
				// No scaling_governor, no scaling_max_freq, idle /proc/stat (10% busy).
				seedCPUFreq(t, sysCPU, "cpu0", 800000, 3000000)
				seedCPUFreq(t, sysCPU, "cpu1", 900000, 3000000)
			} else {
				seedCPUFreqCapAndGov(t, sysCPU, "cpu0", 800000, 3000000, 3000000, gov)
				seedCPUFreqCapAndGov(t, sysCPU, "cpu1", 900000, 3000000, 3000000, gov)
			}
			// Seed /proc/stat baseline, then advance with 10% busy (<25%).
			seedThermalProcStat(t, f.deps.ProcRoot, 100, 900)
			f.r.updateThermal()
			now = now.Add(3 * time.Minute)
			seedThermalProcStat(t, f.deps.ProcRoot, 200, 1800)
			f.r.updateThermal()
			now = now.Add(10 * time.Minute)
			seedThermalProcStat(t, f.deps.ProcRoot, 300, 2700)
			f.r.updateThermal()
			if thermalLatchExists(f) {
				t.Fatalf("idle node under governor=%q falsely latched CPUThermalThrottled", gov)
			}
		})
	}

	t.Run("busy /proc/stat (>25%) + low cur_freq under schedutil latches and clears when idle", func(t *testing.T) {
		f := kfixture(t)
		now := time.Unix(1760000000, 0)
		f.deps.Clock.Set(func() time.Time { return now })
		sysCPU := f.r.deps.SysCPUDir

		seedCPUFreqCapAndGov(t, sysCPU, "cpu0", 900000, 3000000, 3000000, "schedutil")
		seedThermalProcStat(t, f.deps.ProcRoot, 100, 900)
		f.r.updateThermal() // seeds /proc/stat baseline -> must not start throttle timer on baseline

		// Tick 2: 60% busy (>25%) + low cur_freq starts sustain window.
		now = now.Add(30 * time.Second)
		seedThermalProcStat(t, f.deps.ProcRoot, 700, 1300) // delta busy=600, total=1000 -> 60%
		f.r.updateThermal()
		if thermalLatchExists(f) {
			t.Fatal("latched on first busy tick")
		}

		// Tick 3 at +5m: still 60% busy + low cur_freq -> latches.
		now = now.Add(5 * time.Minute)
		seedThermalProcStat(t, f.deps.ProcRoot, 1300, 1700) // delta busy=600, total=1000 -> 60%
		f.r.updateThermal()
		if !thermalLatchExists(f) {
			t.Fatal("expected latch when busy >25% and cur_freq < minRatio for >=5m")
		}

		// Workload stops (5% busy) while schedutil leaves cur_freq low: clears after 2 clean ticks.
		now = now.Add(30 * time.Second)
		seedThermalProcStat(t, f.deps.ProcRoot, 1350, 2650) // delta busy=50, total=1000 -> 5%
		f.r.updateThermal()
		if !thermalLatchExists(f) {
			t.Fatal("cleared on single idle tick")
		}
		now = now.Add(30 * time.Second)
		seedThermalProcStat(t, f.deps.ProcRoot, 1400, 3600)
		f.r.updateThermal()
		if thermalLatchExists(f) {
			t.Fatal("latch remained after CPU returned idle for 2 ticks")
		}
	})

	t.Run("performance governor + low cur_freq latches even when CPU is idle", func(t *testing.T) {
		f := kfixture(t)
		now := time.Unix(1760000000, 0)
		f.deps.Clock.Set(func() time.Time { return now })
		sysCPU := f.r.deps.SysCPUDir

		seedCPUFreqCapAndGov(t, sysCPU, "cpu0", 900000, 3000000, 3000000, "performance")
		seedThermalProcStat(t, f.deps.ProcRoot, 100, 9900)
		f.r.updateThermal()
		now = now.Add(5 * time.Minute)
		seedThermalProcStat(t, f.deps.ProcRoot, 110, 19890)
		f.r.updateThermal()
		if !thermalLatchExists(f) {
			t.Fatal("expected latch when scaling_governor==performance and cur_freq < minRatio")
		}
	})
}

func TestRefreshSharesProcStatAndCachesMaxFreq(t *testing.T) {
	// OPT-3.1.6: Refresh() caches /proc/stat across steal-entropy and thermal
	// on the same tick, and thermal caches static cpuinfo_max_freq.
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })
	sysCPU := f.r.deps.SysCPUDir
	seedCPUFreqCapAndGov(t, sysCPU, "cpu0", 3000000, 3000000, 3000000, "performance")
	seedThermalProcStat(t, f.deps.ProcRoot, 100, 900)

	f.r.Refresh(context.Background())
	// Remove cpuinfo_max_freq after first read: cached maxFreq keeps FreqReadable true.
	if err := os.Remove(filepath.Join(sysCPU, "cpu0", "cpufreq", "cpuinfo_max_freq")); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Second)
	seedThermalProcStat(t, f.deps.ProcRoot, 200, 1800)
	f.r.Refresh(context.Background())
	if snap := f.r.LatestThermal(); !snap.FreqReadable || snap.AvgFreqRatio != 1 {
		t.Fatalf("cached cpuinfo_max_freq failed: %+v", snap)
	}
}
