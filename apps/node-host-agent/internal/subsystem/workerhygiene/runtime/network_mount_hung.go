// network_mount_hung.go — Wave-4 #10-L1: Network/FUSE mount hung guard.
//
// Parses the per-cycle mountinfo snapshot for network and FUSE filesystems
// (nfs, nfs4, cifs, smb3, ceph, fuse.* excluding fusectl and fuse.lxcfs) and
// probes each unique topmost mountpoint via Host.StatfsSubprocess (`stat -f`).
// Each mountpoint is guarded by a 1-in-flight-probe mutex map so an
// uninterruptible D-state hang never spawns duplicate goroutines across cycles
// and instead immediately counts as hung while the original probe remains
// wedged. Streak >= max(ConsecNeeded, 2) raises LatchNetworkMountHung and
// populates node_agent_network_mount_hung{mountpoint,fstype} 1.
//
// Pure mountinfo/PID helpers live in network_mount_hung_parse.go; orphan
// stale-mount lazy-umount actuation lives in network_mount_umount.go.
package runtime

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

const (
	defaultMountProbeTimeout       = 3 * time.Second
	defaultMountRoundBudget        = 15 * time.Second
	mountHungSuspectGap            = 30 * time.Minute
	maxMountHungDetailLen          = 200
	waitDelayFallbackHold          = 5 * time.Minute
	staleMountUmountMaxPerCycle    = 2
	staleMountUmountCooldown       = 15 * time.Minute
	staleMountUmountCooldownPrefix = "last-stale-mount-umount-"
	staleMountUmountSigName        = "stale-mount-umount"
)

type mountProbeOutcome uint8

const (
	mountProbeHealthy mountProbeOutcome = iota
	mountProbeHung
	mountProbeStale
	mountProbeInconclusive
)

type mountProbeFlight struct {
	done          chan struct{}
	err           error
	waitDelay     bool
	leakedPIDs    []leakedPID
	fallbackUntil time.Time
}

// NetworkMountHungCheck is the Wave-4 #10-L1 hung network/FUSE mount guard.
type NetworkMountHungCheck struct {
	d *wdeps.Deps
	// ProbeTimeout bounds each statfs probe attempt; <= 0 defaults to 3s.
	// Exported so external -race tests can run fast deterministic hangs.
	ProbeTimeout time.Duration
	// RoundBudget bounds total wall time spent probing across all mounts in one
	// cycle so multi-mount outages cannot blow the 60s cycle budget; <= 0
	// defaults to 15s. Remaining mounts preserve prior state until next cycle.
	RoundBudget time.Duration
	// WaitDelayHold bounds how long an unkillable ErrWaitDelay flight holds its
	// inflight slot when no leaked child PID could be matched in /proc;
	// <= 0 defaults to 5m.
	WaitDelayHold time.Duration

	mu           sync.Mutex
	inflight     map[string]*mountProbeFlight
	streaks      ledger.StreakLedger
	staleStreaks ledger.StreakLedger
}

// Name returns the check label / WD_SIG key.
func (c *NetworkMountHungCheck) Name() string { return wdeps.CheckNetworkMountHung }

// Run executes one network/FUSE mount health probe round.
func (c *NetworkMountHungCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckNetworkMountHung) {
		return
	}
	if ctx.Err() != nil {
		c.d.CycleResult(wdeps.CheckNetworkMountHung, "abort")
		return
	}

	entries, _, err := c.d.MountinfoEntries(e)
	if err != nil {
		c.d.State.SuspectLog(wdeps.CheckNetworkMountHung+"-mountinfo",
			fmt.Sprintf("suspect: network-mount-hung read mountinfo %s failed: %v",
				c.d.Cfg.MountinfoFile, err),
			mountHungSuspectGap)
		c.d.CycleResult(wdeps.CheckNetworkMountHung, "abort")
		return
	}

	targets := parseNetworkMounts(entries)
	c.pruneInflightUnmounted(targets)
	if len(targets) == 0 {
		c.streaks.Clear()
		c.staleStreaks.Clear()
		c.d.Series.NetworkMountHung = nil
		c.d.Series.NetworkMountStale = nil
		c.d.State.ExitClearSuspect(latchdefs.LatchNetworkMountHung)
		c.d.State.ExitClearSuspect(latchdefs.LatchNetworkMountStale)
		c.d.CycleResult(wdeps.CheckNetworkMountHung, "ok")
		return
	}

	outcomes := make([]mountProbeOutcome, len(targets))
	roundBudget := c.RoundBudget
	if roundBudget <= 0 {
		roundBudget = defaultMountRoundBudget
	}
	roundCtx, roundCancel := context.WithTimeout(ctx, roundBudget)
	defer roundCancel()

	var prePIDs map[int]leakedPID
	getPrePIDs := func() map[int]leakedPID {
		if prePIDs == nil {
			prePIDs = snapshotProbePIDs(c.d.Proc)
		}
		return prePIDs
	}
	conclusiveCount := 0
	var inconclusiveMounts []string
	for i, target := range targets {
		if ctx.Err() != nil {
			break
		}
		if roundCtx.Err() != nil {
			outcomes[i] = mountProbeInconclusive
			inconclusiveMounts = append(inconclusiveMounts, target.Mountpoint)
			continue
		}
		outcomes[i] = c.probeMount(roundCtx, target.Mountpoint, getPrePIDs)
		if outcomes[i] == mountProbeHung {
			// Force a fresh /proc baseline for subsequent mounts so any child PID
			// leaked by this hung mount cannot be attributed to later targets.
			prePIDs = nil
		}
		if outcomes[i] == mountProbeInconclusive {
			inconclusiveMounts = append(inconclusiveMounts, target.Mountpoint)
		} else {
			conclusiveCount++
		}
	}
	if ctx.Err() != nil || conclusiveCount == 0 {
		if ctx.Err() == nil {
			c.d.State.SuspectLog(wdeps.CheckNetworkMountHung+"-probe",
				"suspect: network-mount-hung statfs probe inconclusive — preserving state",
				mountHungSuspectGap)
		}
		c.d.CycleResult(wdeps.CheckNetworkMountHung, "abort")
		return
	}
	if len(inconclusiveMounts) > 0 {
		c.d.State.SuspectLog(wdeps.CheckNetworkMountHung+"-probe",
			fmt.Sprintf("suspect: network-mount-hung statfs probe inconclusive for %s — preserving state for inconclusive mount(s)",
				strings.Join(inconclusiveMounts, ",")),
			mountHungSuspectGap)
	}

	prevHung := make(map[string]wdeps.NetworkMountHungEntry, len(c.d.Series.NetworkMountHung))
	for _, h := range c.d.Series.NetworkMountHung {
		prevHung[h.Mountpoint] = h
	}
	prevStale := make(map[string]wdeps.NetworkMountStaleEntry, len(c.d.Series.NetworkMountStale))
	for _, s := range c.d.Series.NetworkMountStale {
		prevStale[s.Mountpoint] = s
	}

	consecNeeded := max(c.d.Cfg.ConsecNeeded, 2)
	live := make(map[string]bool, len(targets))
	var confirmed []wdeps.NetworkMountHungEntry
	var staleConfirmed []wdeps.NetworkMountStaleEntry
	for i, target := range targets {
		live[target.Mountpoint] = true
		switch outcomes[i] {
		case mountProbeInconclusive:
			// Preserve prior streak and confirmed series for this mount without
			// blinding sibling mounts (e.g. rootless FUSE EACCES alongside hung NFS).
			if prev, ok := prevHung[target.Mountpoint]; ok {
				confirmed = append(confirmed, prev)
			}
			if prev, ok := prevStale[target.Mountpoint]; ok {
				staleConfirmed = append(staleConfirmed, prev)
			}
		case mountProbeHealthy:
			c.streaks.Reset(target.Mountpoint)
			c.staleStreaks.Reset(target.Mountpoint)
		case mountProbeHung:
			c.staleStreaks.Reset(target.Mountpoint)
			n := c.streaks.Hit(target.Mountpoint)
			if n < consecNeeded {
				c.d.State.AppendLog(fmt.Sprintf("suspect: network mount hung mount=%s fstype=%s%s",
					target.Mountpoint, target.FSType, subframe.Progress(n, consecNeeded)))
			} else {
				confirmed = append(confirmed, target)
			}
		case mountProbeStale:
			c.streaks.Reset(target.Mountpoint)
			podUID := extractPodUIDFromMountPath(target.Mountpoint, c.d.Cfg.PodsDir)
			n := c.staleStreaks.Hit(target.Mountpoint)
			if n < consecNeeded {
				c.d.State.AppendLog(fmt.Sprintf("suspect: network mount stale mount=%s fstype=%s pod_uid=%s%s",
					target.Mountpoint, target.FSType, podUID, subframe.Progress(n, consecNeeded)))
			} else {
				staleConfirmed = append(staleConfirmed, wdeps.NetworkMountStaleEntry{
					Mountpoint: target.Mountpoint,
					FSType:     target.FSType,
					PodUID:     podUID,
				})
			}
		}
	}
	c.streaks.Prune(func(k string) bool { return live[k] })
	c.staleStreaks.Prune(func(k string) bool { return live[k] })
	c.d.Series.NetworkMountHung = confirmed

	if len(confirmed) > 0 {
		detail := formatMountHungDetail(confirmed)
		// nodereporter/events_rules.go emits the NetworkMountHung Warning Event on
		// STATE-ENTER: network-mount-hung and NetworkMountsHealthy Normal Event on
		// STATE-EXIT; do not double-emit via EmitCheckEvent here.
		c.d.State.Enter(latchdefs.LatchNetworkMountHung, detail)
		c.d.State.SuspectLog(latchdefs.LatchNetworkMountHung,
			"suspect: network-mount-hung "+detail, mountHungSuspectGap)
	} else {
		c.d.State.ExitClearSuspect(latchdefs.LatchNetworkMountHung)
	}

	if len(staleConfirmed) > 0 && c.staleMountUmountEnabled() {
		staleConfirmed = c.tryUmountOrphanStaleMounts(ctx, e, staleConfirmed)
	}
	c.d.Series.NetworkMountStale = staleConfirmed
	if len(staleConfirmed) > 0 {
		detail := formatMountStaleDetail(staleConfirmed)
		c.d.State.Enter(latchdefs.LatchNetworkMountStale, detail)
		c.d.State.SuspectLog(latchdefs.LatchNetworkMountStale,
			"suspect: network-mount-stale "+detail, mountHungSuspectGap)
	} else {
		c.d.State.ExitClearSuspect(latchdefs.LatchNetworkMountStale)
	}
	c.d.CycleResult(wdeps.CheckNetworkMountHung, "ok")
}

func (c *NetworkMountHungCheck) now() time.Time {
	return c.d.Cfg.Seams.Host.Clock.Now()
}

func (c *NetworkMountHungCheck) pruneInflightUnmounted(targets []wdeps.NetworkMountHungEntry) {
	live := make(map[string]bool, len(targets))
	for _, t := range targets {
		live[t.Mountpoint] = true
	}
	c.mu.Lock()
	for mp, f := range c.inflight {
		if !live[mp] && !c.flightStillActiveLocked(f) {
			delete(c.inflight, mp)
		}
	}
	c.mu.Unlock()
}

func (c *NetworkMountHungCheck) isPIDAlive(lp leakedPID) bool {
	st, ok := c.d.Proc.Stat(lp.pid)
	if !ok {
		return false
	}
	if len(st.Fields) > 0 && (st.Fields[0] == "Z" || st.Fields[0] == "X" || st.Fields[0] == "x") {
		return false
	}
	if lp.comm != "" && st.Comm != lp.comm {
		return false
	}
	if lp.start != "" && procfs.StatStartTime(st) != lp.start {
		return false
	}
	return true
}

func (c *NetworkMountHungCheck) flightStillActiveLocked(f *mountProbeFlight) bool {
	if f == nil {
		return false
	}
	if !f.waitDelay {
		return true
	}
	if len(f.leakedPIDs) > 0 {
		var alive []leakedPID
		for _, lp := range f.leakedPIDs {
			if c.isPIDAlive(lp) {
				alive = append(alive, lp)
			}
		}
		f.leakedPIDs = alive
		return len(alive) > 0
	}
	return !f.fallbackUntil.IsZero() && c.now().Before(f.fallbackUntil)
}

func (c *NetworkMountHungCheck) probeMount(ctx context.Context, mp string, getPrePIDs func() map[int]leakedPID) mountProbeOutcome {
	c.mu.Lock()
	if c.inflight == nil {
		c.inflight = make(map[string]*mountProbeFlight)
	}
	if prev := c.inflight[mp]; prev != nil {
		if c.flightStillActiveLocked(prev) {
			c.mu.Unlock()
			return mountProbeHung
		}
		delete(c.inflight, mp)
	}
	if c.d.Cfg.Seams.Host.HostExecFn == nil {
		c.mu.Unlock()
		return mountProbeInconclusive
	}
	f := &mountProbeFlight{done: make(chan struct{})}
	c.inflight[mp] = f
	c.mu.Unlock()

	var prePIDs map[int]leakedPID
	if getPrePIDs != nil {
		prePIDs = getPrePIDs()
	} else {
		prePIDs = snapshotProbePIDs(c.d.Proc)
	}
	timeout := c.ProbeTimeout
	if timeout <= 0 {
		timeout = defaultMountProbeTimeout
	}
	host := c.d.Cfg.Seams.Host
	pctx, cancel := context.WithTimeout(ctx, timeout)
	go func() {
		defer cancel()
		err := host.StatfsSubprocess(pctx, mp)
		if errors.Is(err, exec.ErrWaitDelay) {
			leaked := findNewProbePIDs(c.d.Proc, prePIDs)
			hold := c.WaitDelayHold
			if hold <= 0 {
				hold = waitDelayFallbackHold
			}
			fallbackUntil := c.now().Add(hold)
			logger().Warn("workerhygiene: statfs probe WaitDelay expired (unkillable child) — holding inflight slot",
				"mountpoint", mp, "tracked_pids", len(leaked), "fallback_hold", hold)
			c.mu.Lock()
			f.err = err
			f.waitDelay = true
			f.leakedPIDs = leaked
			f.fallbackUntil = fallbackUntil
			c.mu.Unlock()
			close(f.done)
			return
		}
		c.mu.Lock()
		f.err = err
		if c.inflight[mp] == f {
			delete(c.inflight, mp)
		}
		c.mu.Unlock()
		close(f.done)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-f.done:
		if ctx.Err() != nil {
			return mountProbeInconclusive
		}
		if f.err == nil {
			return mountProbeHealthy
		}
		if errors.Is(f.err, exec.ErrWaitDelay) ||
			errors.Is(f.err, context.DeadlineExceeded) ||
			errors.Is(pctx.Err(), context.DeadlineExceeded) {
			return mountProbeHung
		}
		if isStaleMountErr(f.err) {
			return mountProbeStale
		}
		return mountProbeInconclusive
	case <-timer.C:
		return mountProbeHung
	case <-ctx.Done():
		return mountProbeInconclusive
	}
}
