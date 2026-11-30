// thermal.go — Wave-9 #16A: CPU thermal throttling and frequency-pinning guard.
//
// Monitors /sys/devices/system/cpu/cpu*/thermal_throttle/*_throttle_count
// deltas, cpufreq scaling_max_freq / cpuinfo_max_freq capping, and
// scaling_cur_freq / cpuinfo_max_freq under active load (/proc/stat busy >25%
// or scaling_governor == "performance"). Idle CPUs under powersave/schedutil/
// ondemand governors naturally drop scaling_cur_freq and must never trigger
// CPUThermalThrottled on raw scaling_cur_freq alone. When either thermal
// throttle events increment, scaling_max_freq is capped below
// CPUThermalFreqMinRatio (default 0.60), or non-idle/performance CPU
// frequency stays below CPUThermalFreqMinRatio for >= CPUThermalThrottleWindow
// (default 5m) across >= 2 samples, sets state-cpu-thermal-throttled
// (CPUThermalThrottled NodeCondition). Clears with hysteresis once throttle
// deltas stop AND capping/active low-freq clear for 2 consecutive ticks.
package kernelfail

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
)

const (
	// DefaultCPUThermalFreqMinRatio is the frequency ratio floor below which
	// a capped or non-idle/performance CPU is considered throttled.
	DefaultCPUThermalFreqMinRatio = 0.60
	// DefaultCPUThermalThrottleWindow is the minimum sustained duration of
	// thermal throttling or frequency pinning before latching.
	DefaultCPUThermalThrottleWindow = 5 * time.Minute

	thermalCPUBusyThreshold = 0.25
	thermalHysteresisBand   = 0.10
	thermalClearTicks       = 2
)

// ThermalSnapshot is the read-only CPU thermal/frequency census exposed to
// hostmetrics' Prometheus collector so scrapes reuse the latch-tick walk.
type ThermalSnapshot struct {
	Sampled          bool
	At               time.Time
	FreqReadable     bool
	AvgFreqRatio     float64
	MinFreqRatio     float64
	MaxFreqReadable  bool
	AvgMaxFreqRatio  float64
	GovernorReadable bool
	PerfGovernor     bool
	ThrottleReadable bool
	ThrottleTotal    uint64
	ThrottleDelta    uint64
}

type thermalState struct {
	mu             sync.Mutex
	latest         ThermalSnapshot
	prevCounts     map[string]uint64
	prevStatIdle   uint64
	prevStatTotal  uint64
	prevStatOK     bool
	throttledSince time.Time
	throttledTicks int
	cleanTicks     int
}

// ReadThermalStats reads cpufreq ratios and thermal_throttle counters under
// sysCPUDir without mutating Runner state.
func ReadThermalStats(sysCPUDir string) ThermalSnapshot {
	snap, _ := readThermalDetailed(sysCPUDir)
	return snap
}

func readThermalDetailed(sysCPUDir string) (ThermalSnapshot, map[string]uint64) {
	var snap ThermalSnapshot
	if sysCPUDir == "" {
		return snap, nil
	}
	ents, err := os.ReadDir(sysCPUDir)
	if err != nil {
		return snap, nil
	}
	counts := map[string]uint64{}
	var freqSum, maxFreqSum float64
	var freqCount, maxFreqCount int
	var govCount, perfGovCount int
	minRatio := 0.0

	for _, e := range ents {
		name := e.Name()
		if !strings.HasPrefix(name, "cpu") {
			continue
		}
		suffix := strings.TrimPrefix(name, "cpu")
		if suffix == "" || !procfs.IsDigits(suffix) {
			continue
		}
		if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			continue
		}
		cpuDir := filepath.Join(sysCPUDir, name)

		// 1. thermal_throttle/*_throttle_count
		ttDir := filepath.Join(cpuDir, "thermal_throttle")
		if ttEnts, terr := os.ReadDir(ttDir); terr == nil {
			for _, te := range ttEnts {
				tn := te.Name()
				if !strings.HasSuffix(tn, "_throttle_count") {
					continue
				}
				p := filepath.Join(ttDir, tn)
				if v, ok := readUintSysfsFile(p); ok {
					snap.ThrottleReadable = true
					snap.ThrottleTotal += v
					counts[p] = v
				}
			}
		}

		// 2. cpufreq/scaling_cur_freq, scaling_max_freq, cpuinfo_max_freq, scaling_governor
		cpufreqDir := filepath.Join(cpuDir, "cpufreq")
		cur, curOK := readUintSysfsFile(filepath.Join(cpufreqDir, "scaling_cur_freq"))
		scalingMax, scalingMaxOK := readUintSysfsFile(filepath.Join(cpufreqDir, "scaling_max_freq"))
		maxF, maxOK := readUintSysfsFile(filepath.Join(cpufreqDir, "cpuinfo_max_freq"))
		if curOK && maxOK && maxF > 0 {
			ratio := float64(cur) / float64(maxF)
			if !snap.FreqReadable || ratio < minRatio {
				minRatio = ratio
			}
			snap.FreqReadable = true
			freqSum += ratio
			freqCount++
		}
		if scalingMaxOK && maxOK && maxF > 0 {
			snap.MaxFreqReadable = true
			maxFreqSum += float64(scalingMax) / float64(maxF)
			maxFreqCount++
		}
		if govData, gerr := os.ReadFile(filepath.Join(cpufreqDir, "scaling_governor")); gerr == nil {
			if gov := strings.TrimSpace(string(govData)); gov != "" {
				govCount++
				if gov == "performance" {
					perfGovCount++
				}
			}
		}
	}

	if snap.FreqReadable && freqCount > 0 {
		snap.AvgFreqRatio = freqSum / float64(freqCount)
		snap.MinFreqRatio = minRatio
	}
	if snap.MaxFreqReadable && maxFreqCount > 0 {
		snap.AvgMaxFreqRatio = maxFreqSum / float64(maxFreqCount)
	}
	if govCount > 0 {
		snap.GovernorReadable = true
		snap.PerfGovernor = perfGovCount == govCount
	}
	snap.Sampled = snap.ThrottleReadable || snap.FreqReadable || snap.MaxFreqReadable
	return snap, counts
}

// procStatCPUBusy reads the aggregate "cpu " line of /proc/stat and returns
// (idle+iowait, total, ok). Uses the same 8-column contract as procStatCPUSums
// so guest/guest_nice subsets never inflate total.
func procStatCPUBusy(path string) (idle, total uint64, ok bool) {
	if path == "" {
		return 0, 0, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		var rowIdle, rowTotal uint64
		for i := 0; i < cpuTotalThru && i < len(f)-1; i++ {
			v, perr := strconv.ParseUint(f[i+1], 10, 64)
			if perr != nil {
				return 0, 0, false
			}
			rowTotal += v
			if i == 3 || i == 4 { // idle + iowait
				rowIdle += v
			}
		}
		return rowIdle, rowTotal, rowTotal > 0
	}
	return 0, 0, false
}

func (s *thermalState) busyRatioLocked(procRoot string) (float64, bool) {
	if procRoot == "" {
		return 0, false
	}
	idle, total, ok := procStatCPUBusy(filepath.Join(procRoot, "stat"))
	if !ok {
		return 0, false
	}
	if !s.prevStatOK || total <= s.prevStatTotal || idle < s.prevStatIdle {
		s.prevStatIdle, s.prevStatTotal, s.prevStatOK = idle, total, true
		return 0, false
	}
	dTotal := total - s.prevStatTotal
	dIdle := idle - s.prevStatIdle
	s.prevStatIdle, s.prevStatTotal = idle, total
	if dIdle > dTotal {
		dIdle = dTotal
	}
	return float64(dTotal-dIdle) / float64(dTotal), true
}

func readUintSysfsFile(path string) (uint64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// LatestThermal returns the most recent ThermalSnapshot recorded by the
// latch ticker (safe for concurrent Prometheus scrapes).
func (r *Runner) LatestThermal() ThermalSnapshot {
	r.thermal.mu.Lock()
	defer r.thermal.mu.Unlock()
	return r.thermal.latest
}

func (r *Runner) updateThermal() {
	snap, counts := readThermalDetailed(r.deps.SysCPUDir)
	now := r.deps.Clock.Now()
	snap.At = now

	r.thermal.mu.Lock()
	if r.thermal.prevCounts == nil {
		r.thermal.prevCounts = make(map[string]uint64, len(counts))
	}
	var throttleDelta uint64
	for p, cur := range counts {
		if prev, seen := r.thermal.prevCounts[p]; seen && cur > prev {
			throttleDelta += cur - prev
		}
		r.thermal.prevCounts[p] = cur
	}
	snap.ThrottleDelta = throttleDelta
	r.thermal.latest = snap
	busyRatio, busyOK := r.thermal.busyRatioLocked(r.deps.ProcRoot)
	r.thermal.mu.Unlock()

	if !snap.ThrottleReadable && !snap.FreqReadable && !snap.MaxFreqReadable {
		// Inconclusive (missing sysfs cpu dirs): preserve state and any held latch.
		return
	}

	minRatio := r.deps.CPUThermalFreqMinRatio
	if minRatio <= 0 || minRatio > 1 {
		minRatio = DefaultCPUThermalFreqMinRatio
	}
	clearRatio := minRatio + thermalHysteresisBand
	if clearRatio > 0.95 {
		clearRatio = 0.95
	}
	sustain := r.deps.CPUThermalThrottleWindow
	if sustain <= 0 {
		sustain = DefaultCPUThermalThrottleWindow
	}

	cpuBusy := busyOK && busyRatio > thermalCPUBusyThreshold
	capThrottled := snap.MaxFreqReadable && snap.AvgMaxFreqRatio < minRatio
	curThrottled := snap.FreqReadable && snap.AvgFreqRatio < minRatio && (cpuBusy || snap.PerfGovernor)
	throttledNow := throttleDelta > 0 || capThrottled || curThrottled

	capClear := !snap.MaxFreqReadable || snap.AvgMaxFreqRatio >= clearRatio
	curClear := !snap.FreqReadable || (!cpuBusy && !snap.PerfGovernor) || snap.AvgFreqRatio >= clearRatio
	recoveredNow := throttleDelta == 0 && capClear && curClear

	latchName := latchdefs.LatchFilePrefix + latchdefs.LatchCPUThermalThrottled
	latchPath := r.statePath(latchName)

	switch {
	case throttledNow:
		r.thermal.cleanTicks = 0
		if r.thermal.throttledSince.IsZero() {
			r.thermal.throttledSince = now
		}
		r.thermal.throttledTicks++
		if r.thermal.throttledTicks >= 2 && now.Sub(r.thermal.throttledSince) >= sustain {
			ev := fmt.Sprintf("throttle_delta=%d", throttleDelta)
			if snap.FreqReadable {
				ev += fmt.Sprintf(" avg_freq_ratio=%.3f min_freq_ratio=%.3f", snap.AvgFreqRatio, snap.MinFreqRatio)
			}
			if snap.MaxFreqReadable {
				ev += fmt.Sprintf(" avg_max_freq_ratio=%.3f", snap.AvgMaxFreqRatio)
			}
			r.ensureStateLatch(latchPath, latchName, ev)
		} else {
			r.touchHeldLatch(latchdefs.LatchCPUThermalThrottled)
		}
	case recoveredNow:
		r.thermal.throttledSince = time.Time{}
		r.thermal.throttledTicks = 0
		r.thermal.cleanTicks++
		if r.thermal.cleanTicks >= thermalClearTicks {
			if r.deps.Store != nil {
				r.deps.Store.Exit(latchdefs.LatchCPUThermalThrottled, nil)
			}
			r.thermal.cleanTicks = 0
		} else {
			r.touchHeldLatch(latchdefs.LatchCPUThermalThrottled)
		}
	default:
		// Inside the hysteresis band [minRatio, clearRatio) with zero throttle delta:
		// reset streaks and keep an active latch refreshed.
		r.thermal.throttledSince = time.Time{}
		r.thermal.throttledTicks = 0
		r.thermal.cleanTicks = 0
		r.touchHeldLatch(latchdefs.LatchCPUThermalThrottled)
	}
}
