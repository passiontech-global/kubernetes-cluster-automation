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
package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

const (
	defaultMountProbeTimeout       = 3 * time.Second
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

type leakedPID struct {
	pid   int
	comm  string
	start string
}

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
	anyInconclusive := false
	var prePIDs map[int]leakedPID
	getPrePIDs := func() map[int]leakedPID {
		if prePIDs == nil {
			prePIDs = snapshotProbePIDs(c.d.Proc)
		}
		return prePIDs
	}
	for i, target := range targets {
		outcomes[i] = c.probeMount(ctx, target.Mountpoint, getPrePIDs)
		if outcomes[i] == mountProbeHung {
			// Force a fresh /proc baseline for subsequent mounts so any child PID
			// leaked by this hung mount cannot be attributed to later targets.
			prePIDs = nil
		}
		if outcomes[i] == mountProbeInconclusive {
			anyInconclusive = true
		}
	}
	if anyInconclusive || ctx.Err() != nil {
		if ctx.Err() == nil {
			c.d.State.SuspectLog(wdeps.CheckNetworkMountHung+"-probe",
				"suspect: network-mount-hung statfs probe inconclusive — preserving state",
				mountHungSuspectGap)
		}
		c.d.CycleResult(wdeps.CheckNetworkMountHung, "abort")
		return
	}

	consecNeeded := max(c.d.Cfg.ConsecNeeded, 2)
	live := make(map[string]bool, len(targets))
	var confirmed []wdeps.NetworkMountHungEntry
	var staleConfirmed []wdeps.NetworkMountStaleEntry
	for i, target := range targets {
		live[target.Mountpoint] = true
		switch outcomes[i] {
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
	if lp.start != "" {
		if len(st.Fields) <= 19 || st.Fields[19] != lp.start {
			return false
		}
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

func snapshotProbePIDs(fs procfs.FS) map[int]leakedPID {
	pids, err := fs.PIDs()
	if err != nil {
		return nil
	}
	out := make(map[int]leakedPID)
	for _, pid := range pids {
		st, ok := fs.Stat(pid)
		if !ok {
			continue
		}
		if st.Comm != "stat" && st.Comm != "nsenter" {
			continue
		}
		start := ""
		if len(st.Fields) > 19 {
			start = st.Fields[19]
		}
		out[pid] = leakedPID{pid: pid, comm: st.Comm, start: start}
	}
	return out
}

func findNewProbePIDs(fs procfs.FS, pre map[int]leakedPID) []leakedPID {
	post := snapshotProbePIDs(fs)
	if len(post) == 0 {
		return nil
	}
	var leaked []leakedPID
	for pid, cur := range post {
		if prev, existed := pre[pid]; !existed || prev.start != cur.start || prev.comm != cur.comm {
			leaked = append(leaked, cur)
		}
	}
	return leaked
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

func parseNetworkMounts(entries []wdeps.MountEntry) []wdeps.NetworkMountHungEntry {
	lastByMount := make(map[string]string)
	for _, ent := range entries {
		if !ent.HasMount || !ent.HasSep || ent.Mountpoint == "" || ent.FSType == "" {
			continue
		}
		lastByMount[ent.Mountpoint] = ent.FSType
	}
	var out []wdeps.NetworkMountHungEntry
	for mp, fsType := range lastByMount {
		if isNetworkOrFUSEFSType(fsType) {
			out = append(out, wdeps.NetworkMountHungEntry{
				Mountpoint: mp,
				FSType:     fsType,
			})
		}
	}
	slices.SortFunc(out, func(a, b wdeps.NetworkMountHungEntry) int {
		if cmp := strings.Compare(a.Mountpoint, b.Mountpoint); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.FSType, b.FSType)
	})
	return out
}

func isNetworkOrFUSEFSType(fsType string) bool {
	switch fsType {
	case "nfs", "nfs4", "cifs", "smb3", "ceph":
		return true
	case "fusectl", "fuse.lxcfs":
		return false
	}
	return strings.HasPrefix(fsType, "fuse.")
}

func formatMountHungDetail(confirmed []wdeps.NetworkMountHungEntry) string {
	parts := make([]string, 0, len(confirmed))
	for _, m := range confirmed {
		parts = append(parts, fmt.Sprintf("%s(%s)", m.Mountpoint, m.FSType))
	}
	detail := "mounts=" + strings.Join(parts, ",")
	if len(detail) > maxMountHungDetailLen {
		return detail[:maxMountHungDetailLen]
	}
	return detail
}

func formatMountStaleDetail(confirmed []wdeps.NetworkMountStaleEntry) string {
	parts := make([]string, 0, len(confirmed))
	for _, m := range confirmed {
		if m.PodUID != "" {
			parts = append(parts, fmt.Sprintf("%s(%s,pod=%s)", m.Mountpoint, m.FSType, m.PodUID))
		} else {
			parts = append(parts, fmt.Sprintf("%s(%s)", m.Mountpoint, m.FSType))
		}
	}
	detail := "mounts=" + strings.Join(parts, ",")
	if len(detail) > maxMountHungDetailLen {
		return detail[:maxMountHungDetailLen]
	}
	return detail
}

func isStaleMountErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ESTALE) || errors.Is(err, syscall.ENOTCONN) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "stale file handle") ||
		strings.Contains(low, "transport endpoint is not connected")
}

func extractPodUIDFromMountPath(mp, podsDir string) string {
	cleanMP := filepath.Clean(mp)
	if podsDir != "" {
		hostPodsDir := filepath.Clean(fsx.HostSidePath(podsDir))
		if hostPodsDir != "" && hostPodsDir != "/" {
			if rel, ok := strings.CutPrefix(cleanMP, hostPodsDir+"/"); ok {
				if uid := podUIDFromPodsRel(rel); uid != "" {
					return uid
				}
			}
		}
	}
	if _, afterPods, ok := strings.Cut(cleanMP, "/pods/"); ok {
		return podUIDFromPodsRel(afterPods)
	}
	return ""
}

func podUIDFromPodsRel(rel string) string {
	parts := strings.SplitN(rel, "/", 3)
	if len(parts) < 3 {
		return ""
	}
	uid, sub := parts[0], parts[1]
	if uid == "" || uid == "." || uid == ".." {
		return ""
	}
	switch sub {
	case "volumes", "volumeDevices", "volume-subpaths":
		return uid
	}
	return ""
}

func (c *NetworkMountHungCheck) staleMountUmountEnabled() bool {
	if wd := c.d.Cfg.Watchdog; wd != nil {
		if !wd.SignalEnabled(staleMountUmountSigName) {
			return false
		}
		if wd.SignalOptInEnabled(staleMountUmountSigName) {
			return true
		}
	}
	return c.d.Cfg.Runtime.StaleMountUmountEnabled
}

func mountCooldownKey(mp string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(mp)))
	return staleMountUmountCooldownPrefix + hex.EncodeToString(sum[:4])
}

func pathMatchesMount(target, mountpoint string) bool {
	cleanTarget := strings.TrimSuffix(target, " (deleted)")
	cleanTarget = filepath.Clean(cleanTarget)
	cleanMP := filepath.Clean(mountpoint)
	return cleanTarget == cleanMP || strings.HasPrefix(cleanTarget, cleanMP+"/")
}

func (c *NetworkMountHungCheck) scanPinnedStaleMounts(e *wdeps.CycleEnv, mounts map[string]bool) (map[string]int, bool) {
	fdSnap := c.d.CycleProcFDs(e)
	if !fdSnap.OK || fdSnap.NonGone {
		return nil, true
	}
	pids, pidsOK := c.d.CyclePIDs(e)
	if !pidsOK {
		return nil, true
	}
	pinned := make(map[string]int)
	for pid, entries := range fdSnap.ByPID {
		for _, ent := range entries {
			for mp := range mounts {
				if pathMatchesMount(ent.Target, mp) {
					if _, exists := pinned[mp]; !exists {
						pinned[mp] = pid
					}
				}
			}
		}
	}
	for _, pid := range pids {
		for _, linkName := range []string{"cwd", "root"} {
			link, err := os.Readlink(c.d.Proc.File(pid, linkName))
			if err != nil {
				if !procfs.IsGone(err) {
					return nil, true
				}
				continue
			}
			for mp := range mounts {
				if pathMatchesMount(link, mp) {
					if _, exists := pinned[mp]; !exists {
						pinned[mp] = pid
					}
				}
			}
		}
	}
	return pinned, false
}

func (c *NetworkMountHungCheck) tryUmountOrphanStaleMounts(
	ctx context.Context, e *wdeps.CycleEnv, confirmed []wdeps.NetworkMountStaleEntry,
) []wdeps.NetworkMountStaleEntry {
	hasPodMount := false
	for _, m := range confirmed {
		if m.PodUID != "" {
			hasPodMount = true
			break
		}
	}
	if !hasPodMount {
		return confirmed
	}
	if e == nil || !e.APIOK {
		c.d.State.SuspectLog(wdeps.CheckNetworkMountHung+"-stale-api",
			"suspect: network-mount-stale orphan umount aborted — pod LIST inconclusive",
			mountHungSuspectGap)
		return confirmed
	}
	livePods := make(map[string]bool, len(e.Pods))
	for i := range e.Pods {
		livePods[string(e.Pods[i].UID)] = true
	}
	hasGonePodMount := false
	for _, m := range confirmed {
		if m.PodUID != "" && !livePods[m.PodUID] {
			hasGonePodMount = true
			break
		}
	}
	if !hasGonePodMount {
		return confirmed
	}

	tasks, tasksComplete := c.d.CycleTasks(e)
	if !tasksComplete {
		c.d.State.SuspectLog(wdeps.CheckNetworkMountHung+"-stale-tasks",
			"suspect: network-mount-stale orphan umount aborted — containerd task scan incomplete",
			mountHungSuspectGap)
		return confirmed
	}

	orphanMounts := make(map[string]bool)
	for _, m := range confirmed {
		if m.PodUID != "" && !livePods[m.PodUID] && len(tasks[m.PodUID]) == 0 {
			orphanMounts[m.Mountpoint] = true
		}
	}
	if len(orphanMounts) == 0 {
		return confirmed
	}

	pinnedByFD, fdInconclusive := c.scanPinnedStaleMounts(e, orphanMounts)
	if fdInconclusive {
		c.d.State.SuspectLog(wdeps.CheckNetworkMountHung+"-stale-fdscan",
			"suspect: network-mount-stale orphan umount aborted — /proc/*/fd scan incomplete",
			mountHungSuspectGap)
		return confirmed
	}

	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.SuspectLog(wdeps.CheckNetworkMountHung+"-stale-held",
			"suspect: network-mount-stale orphan umount held — cluster maintenance in progress",
			mountHungSuspectGap)
		return confirmed
	}

	if c.d.Cfg.HostExec == nil {
		c.d.State.SuspectLog(wdeps.CheckNetworkMountHung+"-stale-nohx",
			"suspect: network-mount-stale orphan umount skipped — no hostexec runner configured",
			mountHungSuspectGap)
		return confirmed
	}

	c.d.State.PruneExpiredBudgets(staleMountUmountCooldownPrefix, staleMountUmountCooldown)

	remaining := make([]wdeps.NetworkMountStaleEntry, 0, len(confirmed))
	unmounted := 0
	for _, m := range confirmed {
		if unmounted >= staleMountUmountMaxPerCycle || !orphanMounts[m.Mountpoint] {
			remaining = append(remaining, m)
			continue
		}
		if holderPID, pinned := pinnedByFD[m.Mountpoint]; pinned {
			c.d.State.SuspectLog(wdeps.CheckNetworkMountHung+"-stale-pinned-"+m.PodUID,
				fmt.Sprintf("suspect: network-mount-stale skip umount %s — open fd held by pid=%d",
					m.Mountpoint, holderPID),
				mountHungSuspectGap)
			remaining = append(remaining, m)
			continue
		}
		cdKey := mountCooldownKey(m.Mountpoint)
		if !c.d.State.RateOK(cdKey, staleMountUmountCooldown) {
			remaining = append(remaining, m)
			continue
		}
		out, uerr := c.d.LazyUmount(ctx, m.Mountpoint)
		if uerr != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: network-mount-stale umount -l %s failed: %v (%s)",
				m.Mountpoint, uerr, strings.TrimSpace(out)))
			remaining = append(remaining, m)
			continue
		}
		unmounted++
		c.d.State.RateSpend(cdKey)
		c.staleStreaks.Reset(m.Mountpoint)
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: network-mount-hung umount -l orphan stale mount %s (fstype=%s pod_uid=%s)",
			m.Mountpoint, m.FSType, m.PodUID))
		c.d.Actions.WithLabelValues(wdeps.CheckNetworkMountHung, "stale_umount").Inc()
	}
	return remaining
}
