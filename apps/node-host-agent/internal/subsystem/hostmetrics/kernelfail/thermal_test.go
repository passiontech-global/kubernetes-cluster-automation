package kernelfail

import (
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

	// Pin both CPUs to 800 MHz / 3000 MHz = 0.267 (< 0.60).
	seedCPUFreq(t, sysCPU, "cpu0", 800000, 3000000)
	seedCPUFreq(t, sysCPU, "cpu1", 800000, 3000000)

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

	// Move into hysteresis band [0.60, 0.70): 1950 MHz / 3000 MHz = 0.65.
	// Latch must remain held across multiple ticks.
	seedCPUFreq(t, sysCPU, "cpu0", 1950000, 3000000)
	seedCPUFreq(t, sysCPU, "cpu1", 1950000, 3000000)
	now = now.Add(1 * time.Minute)
	f.r.updateThermal()
	if !thermalLatchExists(f) {
		t.Fatal("latch cleared inside hysteresis band [0.60, 0.70)")
	}

	// Recover >= 0.70 (2400 / 3000 = 0.80): 1st clean tick keeps latch, 2nd clears.
	seedCPUFreq(t, sysCPU, "cpu0", 2400000, 3000000)
	seedCPUFreq(t, sysCPU, "cpu1", 2400000, 3000000)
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

	// Transient 3m freq drop -> recovers -> drops 3m again -> never latches.
	seedCPUFreq(t, sysCPU, "cpu0", 900000, 3000000)
	f.r.updateThermal()
	now = now.Add(3 * time.Minute)
	f.r.updateThermal()
	seedCPUFreq(t, sysCPU, "cpu0", 2500000, 3000000)
	now = now.Add(30 * time.Second)
	f.r.updateThermal()
	seedCPUFreq(t, sysCPU, "cpu0", 900000, 3000000)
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
