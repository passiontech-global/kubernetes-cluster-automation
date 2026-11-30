// thermal.go — Wave-9 #16A: CPU thermal throttling and frequency-pinning guard.
//
// Monitors /sys/devices/system/cpu/cpu*/thermal_throttle/*_throttle_count
// deltas and cpufreq scaling_cur_freq / cpuinfo_max_freq ratios. When either
// thermal throttle events increment or average CPU frequency stays pinned
// below CPUThermalFreqMinRatio (default 0.60) for >= CPUThermalThrottleWindow
// (default 5m) across >= 2 samples, sets state-cpu-thermal-throttled
// (CPUThermalThrottled NodeCondition). Clears with hysteresis once throttle
// deltas stop AND (cpufreq absent or avg ratio >= minRatio+0.10) for 2
// consecutive ticks.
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
	// DefaultCPUThermalFreqMinRatio is the scaling_cur_freq/cpuinfo_max_freq
	// floor below which the node is considered frequency-pinned.
	DefaultCPUThermalFreqMinRatio = 0.60
	// DefaultCPUThermalThrottleWindow is the minimum sustained duration of
	// thermal throttling or frequency pinning before latching.
	DefaultCPUThermalThrottleWindow = 5 * time.Minute

	thermalHysteresisBand = 0.10
	thermalClearTicks     = 2
)

// ThermalSnapshot is the read-only CPU thermal/frequency census exposed to
// hostmetrics' Prometheus collector so scrapes reuse the latch-tick walk.
type ThermalSnapshot struct {
	Sampled          bool
	At               time.Time
	FreqReadable     bool
	AvgFreqRatio     float64
	MinFreqRatio     float64
	ThrottleReadable bool
	ThrottleTotal    uint64
	ThrottleDelta    uint64
}

type thermalState struct {
	mu             sync.Mutex
	latest         ThermalSnapshot
	prevCounts     map[string]uint64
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
	var freqSum float64
	var freqCount int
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

		// 2. cpufreq/scaling_cur_freq & cpufreq/cpuinfo_max_freq
		cur, curOK := readUintSysfsFile(filepath.Join(cpuDir, "cpufreq", "scaling_cur_freq"))
		maxF, maxOK := readUintSysfsFile(filepath.Join(cpuDir, "cpufreq", "cpuinfo_max_freq"))
		if curOK && maxOK && maxF > 0 {
			ratio := float64(cur) / float64(maxF)
			if !snap.FreqReadable || ratio < minRatio {
				minRatio = ratio
			}
			snap.FreqReadable = true
			freqSum += ratio
			freqCount++
		}
	}

	if snap.FreqReadable && freqCount > 0 {
		snap.AvgFreqRatio = freqSum / float64(freqCount)
		snap.MinFreqRatio = minRatio
	}
	snap.Sampled = snap.ThrottleReadable || snap.FreqReadable
	return snap, counts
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
	r.thermal.mu.Unlock()

	if !snap.ThrottleReadable && !snap.FreqReadable {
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

	throttledNow := throttleDelta > 0 || (snap.FreqReadable && snap.AvgFreqRatio < minRatio)
	recoveredNow := throttleDelta == 0 && (!snap.FreqReadable || snap.AvgFreqRatio >= clearRatio)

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
