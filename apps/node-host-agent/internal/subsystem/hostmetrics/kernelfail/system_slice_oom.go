// system_slice_oom.go — 12A.6 cgroup v2 system.slice OOM & high memory
// pressure detector (SystemSliceOOMPressure).
//
// Presence-gated on cgroup v2 memory.events files under
// <CgroupRoot>/system.slice/{kubelet,containerd,k0sworker}.service.
// When none of those cgroup v2 files exist (cgroup v1 or units absent),
// immediately no-ops with zero further work. Latches
// state-system-slice-oom-pressure on oom_kill/oom_group_kill delta (held
// for a 15m episode window) or sustained high memory pressure (>=3
// consecutive ticks with memory.events:high delta).
package kernelfail

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

const (
	systemSliceHighConfirmTicks = 3
	systemSliceClearTicks       = 2
	systemSliceOOMHoldWindow    = 15 * time.Minute
)

var defaultSystemSliceOOMUnits = []string{
	"kubelet.service",
	"containerd.service",
	"k0sworker.service",
}

type sliceMemSample struct {
	high         uint64
	oomKill      uint64
	oomGroupKill uint64
}

type systemSliceOOMState struct {
	prev         map[string]sliceMemSample
	highStreak   int
	cleanTicks   int
	oomHoldUntil time.Time
}

func (r *Runner) updateSystemSliceOOMPressure() {
	cgRoot := r.deps.CgroupRoot
	if cgRoot == "" {
		return
	}
	units := r.deps.SystemSliceUnits
	if len(units) == 0 {
		units = defaultSystemSliceOOMUnits
	}
	if r.sysSliceOOM.prev == nil {
		r.sysSliceOOM.prev = map[string]sliceMemSample{}
	}

	now := time.Now()
	if r.deps.Clock != nil {
		now = r.deps.Clock.Now()
	}

	present := 0
	var oomDelta uint64
	var highDelta uint64
	var worstUnit string
	var worstOOM, worstHigh uint64

	seen := make(map[string]bool, len(units))
	for _, unit := range units {
		p := filepath.Join(cgRoot, "system.slice", unit, "memory.events")
		samp, ok := readCgroupMemoryEvents(p)
		if !ok {
			continue
		}
		present++
		seen[unit] = true

		prev, hasPrev := r.sysSliceOOM.prev[unit]
		r.sysSliceOOM.prev[unit] = samp
		if !hasPrev {
			continue
		}
		duOOM := counterDelta(samp.oomKill, prev.oomKill) + counterDelta(samp.oomGroupKill, prev.oomGroupKill)
		duHigh := counterDelta(samp.high, prev.high)
		oomDelta += duOOM
		highDelta += duHigh
		if duOOM > worstOOM || (duOOM == worstOOM && duHigh > worstHigh) {
			worstUnit = unit
			worstOOM = duOOM
			worstHigh = duHigh
		}
	}

	for u := range r.sysSliceOOM.prev {
		if !seen[u] {
			delete(r.sysSliceOOM.prev, u)
		}
	}

	// Presence gate: no cgroup v2 system.slice memory.events files present -> no-op
	// and symmetric latch exit.
	if present == 0 {
		r.sysSliceOOM.highStreak = 0
		r.sysSliceOOM.cleanTicks = 0
		r.sysSliceOOM.oomHoldUntil = time.Time{}
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchSystemSliceOOMPressure, nil)
		}
		return
	}

	latchName := latchdefs.LatchFilePrefix + latchdefs.LatchSystemSliceOOMPressure
	latchPath := r.statePath(latchName)

	if oomDelta > 0 {
		r.sysSliceOOM.cleanTicks = 0
		r.sysSliceOOM.oomHoldUntil = now.Add(systemSliceOOMHoldWindow)
		r.ensureStateLatch(latchPath, latchName, fmt.Sprintf(
			"unit=%s oom_kill_delta=%d high_delta=%d", worstUnit, oomDelta, highDelta))
		return
	}

	if highDelta > 0 {
		r.sysSliceOOM.cleanTicks = 0
		r.sysSliceOOM.highStreak++
		if r.sysSliceOOM.highStreak >= systemSliceHighConfirmTicks {
			r.ensureStateLatch(latchPath, latchName, fmt.Sprintf(
				"unit=%s sustained_high_delta=%d streak=%d",
				worstUnit, highDelta, r.sysSliceOOM.highStreak))
		} else {
			r.touchHeldLatch(latchdefs.LatchSystemSliceOOMPressure)
		}
		return
	}

	r.sysSliceOOM.highStreak = 0
	if !r.sysSliceOOM.oomHoldUntil.IsZero() && now.Before(r.sysSliceOOM.oomHoldUntil) {
		r.touchHeldLatch(latchdefs.LatchSystemSliceOOMPressure)
		return
	}
	r.sysSliceOOM.oomHoldUntil = time.Time{}
	r.sysSliceOOM.cleanTicks++
	if r.sysSliceOOM.cleanTicks >= systemSliceClearTicks {
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchSystemSliceOOMPressure, nil)
		}
		r.sysSliceOOM.cleanTicks = 0
	} else {
		r.touchHeldLatch(latchdefs.LatchSystemSliceOOMPressure)
	}
}

func readCgroupMemoryEvents(path string) (sliceMemSample, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return sliceMemSample{}, false
	}
	var s sliceMemSample
	parsed := false
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "high":
			s.high = v
			parsed = true
		case "oom_kill":
			s.oomKill = v
			parsed = true
		case "oom_group_kill":
			s.oomGroupKill = v
			parsed = true
		}
	}
	return s, parsed
}
