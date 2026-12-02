// swap_thrash.go — Wave-14A swap thrashing detector.
//
// Reads SwapTotal/SwapFree from <ProcRoot>/meminfo and pswpin/pswpout from
// <ProcRoot>/vmstat. Clean no-op when SwapTotal == 0 (nodes without swap).
// When sustained swap paging rate >= 2000 pages/s AND SwapFree < 50% of
// SwapTotal across 3 consecutive ticks, enters LatchSwapThrashing
// (SwapThrashing, StormGateNames). Clears cleanly on recovery; unreadable
// files remain inconclusive.
package kernelfail

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

const (
	swapThrashMinRatePagesPerSec = 2000.0
	swapThrashMaxFreeRatio       = 0.50
	swapThrashConfirmTicks       = 3
)

type swapThrashState struct {
	hasPrev bool
	prevIn  uint64
	prevOut uint64
	prevAt  time.Time
	streak  int
}

func (s *swapThrashState) reset() {
	*s = swapThrashState{}
}

func readSwapMeminfo(procRoot string) (totalKB, freeKB uint64, ok bool) {
	if procRoot == "" {
		return 0, 0, false
	}
	f, err := os.Open(filepath.Join(procRoot, "meminfo"))
	if err != nil {
		return 0, 0, false
	}
	defer func() { _ = f.Close() }()

	var hasTotal, hasFree bool
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "SwapTotal:":
			if v, perr := strconv.ParseUint(fields[1], 10, 64); perr == nil {
				totalKB, hasTotal = v, true
			}
		case "SwapFree:":
			if v, perr := strconv.ParseUint(fields[1], 10, 64); perr == nil {
				freeKB, hasFree = v, true
			}
		}
		if hasTotal && hasFree {
			return totalKB, freeKB, true
		}
	}
	return totalKB, freeKB, hasTotal && hasFree
}

func readVMStatSwapPages(procRoot string) (pswpIn, pswpOut uint64, ok bool) {
	if procRoot == "" {
		return 0, 0, false
	}
	f, err := os.Open(filepath.Join(procRoot, "vmstat"))
	if err != nil {
		return 0, 0, false
	}
	defer func() { _ = f.Close() }()

	var hasIn, hasOut bool
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "pswpin":
			if v, perr := strconv.ParseUint(fields[1], 10, 64); perr == nil {
				pswpIn, hasIn = v, true
			}
		case "pswpout":
			if v, perr := strconv.ParseUint(fields[1], 10, 64); perr == nil {
				pswpOut, hasOut = v, true
			}
		}
		if hasIn && hasOut {
			return pswpIn, pswpOut, true
		}
	}
	return pswpIn, pswpOut, hasIn && hasOut
}

func (r *Runner) updateSwapThrash() {
	swapTotal, swapFree, memOK := readSwapMeminfo(r.deps.ProcRoot)
	if !memOK {
		r.touchHeldLatch(latchdefs.LatchSwapThrashing)
		return
	}
	if swapTotal == 0 {
		// Clean no-op on swapless Kubernetes nodes.
		r.swapThrash.reset()
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchSwapThrashing, nil)
		}
		return
	}

	curIn, curOut, vmOK := readVMStatSwapPages(r.deps.ProcRoot)
	if !vmOK {
		r.touchHeldLatch(latchdefs.LatchSwapThrashing)
		return
	}

	now := r.deps.Clock.Now()
	if !r.swapThrash.hasPrev || !now.After(r.swapThrash.prevAt) ||
		curIn < r.swapThrash.prevIn || curOut < r.swapThrash.prevOut {
		r.swapThrash.hasPrev = true
		r.swapThrash.prevIn = curIn
		r.swapThrash.prevOut = curOut
		r.swapThrash.prevAt = now
		r.swapThrash.streak = 0
		r.touchHeldLatch(latchdefs.LatchSwapThrashing)
		return
	}

	dt := now.Sub(r.swapThrash.prevAt).Seconds()
	deltaPages := (curIn - r.swapThrash.prevIn) + (curOut - r.swapThrash.prevOut)
	rate := float64(deltaPages) / dt

	r.swapThrash.prevIn = curIn
	r.swapThrash.prevOut = curOut
	r.swapThrash.prevAt = now

	freeRatio := float64(swapFree) / float64(swapTotal)
	if rate >= swapThrashMinRatePagesPerSec && freeRatio < swapThrashMaxFreeRatio {
		r.swapThrash.streak++
		if r.swapThrash.streak >= swapThrashConfirmTicks {
			latchName := latchdefs.LatchFilePrefix + latchdefs.LatchSwapThrashing
			r.ensureStateLatch(r.statePath(latchName), latchName,
				fmt.Sprintf("swap_io=%.0f pages/s (>=%.0f) swap_free=%.1f%% (<50%%)",
					rate, swapThrashMinRatePagesPerSec, freeRatio*100))
		}
		return
	}

	r.swapThrash.streak = 0
	if r.deps.Store != nil {
		r.deps.Store.Exit(latchdefs.LatchSwapThrashing, nil)
	}
}
