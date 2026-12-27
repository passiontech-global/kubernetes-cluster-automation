// ebpf_pressure.go — Wave-3 #10 + Wave-14A: kernel eBPF prog/map/bpffs-pin
// and bpf_jit_limit pressure latch + auto-bump.
//
// Consumes the Collector's cached ebpfSnapshotAt closure (0 extra I/O),
// enters LatchEBPFPressure after 3 consecutive FRESH SCANS >=
// DefaultEBPFProgsMax (8192) or DefaultEBPFMapsMax (16384), or after 3
// consecutive ticks with bpf_jit_alloc_exec >= 80% of net.core.bpf_jit_limit
// (and auto-bumps net.core.bpf_jit_limit via SysctlWriter capped at
// min(RAM/16, 1 GiB) on a 1h cooldown), and clears only once all active
// signals drop below their 75% hysteresis bands.
//
// EBPFResourcePressure is a storm-gate/heartbeat condition only (it is
// NOT in nodecond.HangPreCordonNames): cordon never shrinks BPF maps,
// so the old 2m hang fuse started a cluster-wide cordon domino.
package kernelfail

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
)

const (
	// DefaultEBPFProgsMax / DefaultEBPFMapsMax are the eBPF leak ceilings.
	// Raised from 2048/4096 to 8192/16384: a normal Cilium datapath
	// already carries thousands of progs/pins, and the maps figure
	// intentionally double-counts an object that is both fd-open and
	// pinned (the node_host_agent_ebpf_maps_count contract). Hysteresis
	// clear sits at 3/4 (6144 progs / 12288 maps).
	DefaultEBPFProgsMax = 8192
	DefaultEBPFMapsMax  = 16384
	ebpfConfirmTicks    = 3

	bpfJITEnterRatio      = 0.80
	bpfJITClearRatio      = 0.60
	bpfJITMaxCeilingBytes = uint64(1 << 30) // 1 GiB
	bpfJITBumpBudgetFile  = "last-bpf-jit-limit-bump"
	bpfJITBumpCooldown    = time.Hour
)

// ReadBPFJITLimitStatus reads net.core.bpf_jit_limit under procRoot,
// distinguishing an absent sysctl (ok=false, err=nil) from a real read or
// parse error (ok=false, err!=nil).
func ReadBPFJITLimitStatus(procRoot string) (uint64, bool, error) {
	if procRoot == "" {
		return 0, false, nil
	}
	p := filepath.Join(procRoot, "sys", "net", "core", "bpf_jit_limit")
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, err
	}
	limit, perr := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if perr != nil {
		return 0, false, perr
	}
	if limit == 0 {
		return 0, false, errors.New("bpf_jit_limit is zero")
	}
	return limit, true, nil
}

// ReadBPFJITLimit reads net.core.bpf_jit_limit under procRoot.
func ReadBPFJITLimit(procRoot string) (uint64, bool) {
	limit, ok, _ := ReadBPFJITLimitStatus(procRoot)
	return limit, ok
}

// SumVMallocBPFExecStatus sums bpf_jit_alloc_exec allocations from
// <procRoot>/vmallocinfo, returning err=nil on ENOENT and err!=nil on read
// errors.
func SumVMallocBPFExecStatus(procRoot string) (uint64, bool, error) {
	if procRoot == "" {
		return 0, false, nil
	}
	return sumVMallocBPFExec(filepath.Join(procRoot, "vmallocinfo"))
}

// SumVMallocBPFExec sums bpf_jit_alloc_exec allocations from <procRoot>/vmallocinfo.
func SumVMallocBPFExec(procRoot string) (uint64, bool) {
	alloc, ok, _ := SumVMallocBPFExecStatus(procRoot)
	return alloc, ok
}

// ReadEBPFJITUsageStatus reads net.core.bpf_jit_limit and sums bpf_jit_alloc_exec
// bytes from <procRoot>/vmallocinfo, preserving read errors separately from
// absent files.
func ReadEBPFJITUsageStatus(procRoot string) (allocBytes, limitBytes uint64, ok bool, err error) {
	limit, lok, lerr := ReadBPFJITLimitStatus(procRoot)
	if !lok {
		return 0, 0, false, lerr
	}
	alloc, aok, aerr := SumVMallocBPFExecStatus(procRoot)
	if !aok {
		return 0, 0, false, aerr
	}
	return alloc, limit, true, nil
}

// ReadEBPFJITUsage reads net.core.bpf_jit_limit and sums bpf_jit_alloc_exec
// bytes from <procRoot>/vmallocinfo. Returns ok=false if either file is
// unreadable or bpf_jit_limit == 0.
func ReadEBPFJITUsage(procRoot string) (allocBytes, limitBytes uint64, ok bool) {
	alloc, limit, ok, _ := ReadEBPFJITUsageStatus(procRoot)
	return alloc, limit, ok
}

func sumVMallocBPFExec(path string) (uint64, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, err
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var total uint64
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, "bpf_jit_alloc_exec") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sz, perr := strconv.ParseUint(fields[1], 10, 64)
		if perr != nil {
			continue
		}
		if ^uint64(0)-total < sz {
			total = ^uint64(0)
		} else {
			total += sz
		}
	}
	if serr := sc.Err(); serr != nil {
		return 0, false, serr
	}
	return total, true, nil
}

func (r *Runner) readMemTotalBytes() (uint64, bool) {
	s := r.readProcMeminfo()
	if !s.hasMemTotal || s.memTotalKB == 0 {
		return 0, false
	}
	if s.memTotalKB > (^uint64(0))/1024 {
		return ^uint64(0), true
	}
	return s.memTotalKB * 1024, true
}

func (r *Runner) maybeBumpBPFJITLimit(ctx context.Context, alloc, limit uint64) {
	if r.deps.ProcRoot == "" || r.deps.Store == nil {
		return
	}
	ramBytes, ok := r.readMemTotalBytes()
	if !ok || ramBytes == 0 {
		return
	}
	ceiling := min(ramBytes/16, bpfJITMaxCeilingBytes)
	if ceiling == 0 || limit >= ceiling {
		return
	}
	if r.holdLocalAction(ctx) {
		logger().Info("hostmetrics: bpf_jit_limit bump held during cluster maintenance")
		return
	}
	if !r.deps.Store.RateTrySpend(bpfJITBumpBudgetFile, bpfJITBumpCooldown) {
		return
	}
	next := limit * 2
	if next < limit || next > ceiling {
		next = ceiling
	}
	target := filepath.Join(r.deps.ProcRoot, "sys", "net", "core", "bpf_jit_limit")
	w := hostexec.SysctlWriter{
		HostRoot:   r.deps.HostRoot,
		ProcRoot:   r.deps.ProcRoot,
		RunHostCmd: r.deps.RunHostCmd,
	}
	if err := w.Write(ctx, target, strconv.FormatUint(next, 10)+"\n"); err != nil {
		logger().Warn("hostmetrics: bpf_jit_limit bump failed",
			"path", target, "from", limit, "to", next, "error", err)
		return
	}
	r.deps.Store.AppendLog(latchdefs.ActionEntryPrefix(latchdefs.LatchEBPFPressure) +
		fmt.Sprintf("bumped net.core.bpf_jit_limit %d -> %d (bpf_jit_alloc=%d/%d, ceiling=%d)",
			limit, next, alloc, limit, ceiling))
}

func (r *Runner) updateEBPFPressure(ctx context.Context) {
	var progs, maps int
	var scanned, progsFresh bool
	if r.deps.EBPFSnapshot != nil {
		var scanAt time.Time
		progs, maps, scanned, scanAt = r.deps.EBPFSnapshot()
		if scanned && (scanAt.IsZero() || scanAt.After(r.ebpfLastScanAt)) {
			r.ebpfLastScanAt = scanAt
			progsFresh = true
		}
	}

	var jitAlloc, jitLimit uint64
	var jitOK, jitFresh bool
	var jitErr error
	if r.deps.EBPFJITSnapshot != nil {
		var jitScanAt time.Time
		jitAlloc, jitLimit, jitOK, jitScanAt, jitErr = r.deps.EBPFJITSnapshot()
		if jitOK && (jitScanAt.IsZero() || jitScanAt.After(r.ebpfJITLastScanAt)) {
			r.ebpfJITLastScanAt = jitScanAt
			jitFresh = true
		}
	} else {
		jitAlloc, jitLimit, jitOK, jitErr = ReadEBPFJITUsageStatus(r.deps.ProcRoot)
		jitFresh = jitOK
	}

	if !progsFresh && !jitFresh && jitErr == nil {
		return
	}

	progsMax := r.deps.EBPFProgsMax
	if progsMax <= 0 {
		progsMax = DefaultEBPFProgsMax
	}
	mapsMax := r.deps.EBPFMapsMax
	if mapsMax <= 0 {
		mapsMax = DefaultEBPFMapsMax
	}
	progsClear := progsMax * 3 / 4
	mapsClear := mapsMax * 3 / 4

	var evidence []string
	mapsHot := false
	mapsHealthy := false
	if r.deps.EBPFSnapshot == nil {
		mapsHealthy = true
	} else if scanned {
		switch {
		case progs >= progsMax || maps >= mapsMax:
			mapsHot = true
			if progsFresh {
				r.ebpfStreak++
			}
			if r.ebpfStreak >= ebpfConfirmTicks {
				evidence = append(evidence, fmt.Sprintf("progs=%d/%d maps=%d/%d", progs, progsMax, maps, mapsMax))
			}
		case progs < progsClear && maps < mapsClear:
			mapsHealthy = true
			if progsFresh {
				r.ebpfStreak = 0
			}
		default:
			if progsFresh {
				r.ebpfStreak = 0
			}
		}
	}

	jitHot := false
	jitHealthy := false
	switch {
	case !jitOK && jitErr != nil:
		// Read error: inconclusive — preserve r.ebpfJITStreak and hold any active latch.
	case !jitOK:
		// Feature/sysctl absent (ENOENT): does not hold or arm the latch.
		jitHealthy = true
	default:
		ratio := float64(jitAlloc) / float64(jitLimit)
		switch {
		case ratio >= bpfJITEnterRatio:
			jitHot = true
			if jitFresh {
				r.ebpfJITStreak++
			}
			if r.ebpfJITStreak >= ebpfConfirmTicks {
				evidence = append(evidence, fmt.Sprintf("bpf_jit_alloc=%d/%d (%.1f%%)", jitAlloc, jitLimit, ratio*100))
			}
		case ratio < bpfJITClearRatio:
			jitHealthy = true
			if jitFresh {
				r.ebpfJITStreak = 0
			}
		default:
			if jitFresh {
				r.ebpfJITStreak = 0
			}
		}
	}

	latchName := latchdefs.LatchFilePrefix + latchdefs.LatchEBPFPressure
	latchPath := r.statePath(latchName)

	switch {
	case len(evidence) > 0:
		r.ensureStateLatch(latchPath, latchName, strings.Join(evidence, " "))
		if jitHot && r.ebpfJITStreak >= ebpfConfirmTicks {
			r.maybeBumpBPFJITLimit(ctx, jitAlloc, jitLimit)
		}
	case mapsHealthy && jitHealthy:
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchEBPFPressure, nil)
		}
	case !mapsHot && !jitHot:
		// Inside the hysteresis band [clear, max): keep held latch if any,
		// refresh its mtime so janitor cannot reap a live episode.
		r.touchHeldLatch(latchdefs.LatchEBPFPressure)
	}
}
