// network_mount_umount.go — gated orphan stale-mount lazy unmount actuation
// (FD/cwd/root pin scan, pod/containerd-task verification, and cooldown-bounded
// umount -l) for NetworkMountHungCheck. Split out of network_mount_hung.go.
package runtime

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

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

func (c *NetworkMountHungCheck) scanPinnedStaleMounts(e *wdeps.CycleEnv, mounts map[string]bool) (map[string]int, bool) {
	fdSnap := c.d.FreshProcFDs(e)
	if !fdSnap.OK || fdSnap.NonGone {
		return nil, true
	}
	pids, pidsOK := c.d.FreshPIDs(e)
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

	freshEntries, ferr := c.d.FreshMountinfoEntries()
	if ferr != nil {
		c.d.State.SuspectLog(wdeps.CheckNetworkMountHung+"-stale-freshmountinfo",
			fmt.Sprintf("suspect: network-mount-stale fresh mountinfo read %s failed before umount: %v — fail closed",
				c.d.Cfg.MountinfoFile, ferr),
			mountHungSuspectGap)
		return confirmed
	}
	freshMounts := make(map[string]bool)
	for _, t := range parseNetworkMounts(freshEntries) {
		freshMounts[t.Mountpoint] = true
	}

	c.d.State.PruneExpiredBudgets(staleMountUmountCooldownPrefix, staleMountUmountCooldown)

	remaining := make([]wdeps.NetworkMountStaleEntry, 0, len(confirmed))
	unmounted := 0
	for _, m := range confirmed {
		if unmounted >= staleMountUmountMaxPerCycle || !orphanMounts[m.Mountpoint] {
			remaining = append(remaining, m)
			continue
		}
		if !freshMounts[m.Mountpoint] {
			// Disappeared or remounted as non-network FS mid-cycle — skip umount.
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
