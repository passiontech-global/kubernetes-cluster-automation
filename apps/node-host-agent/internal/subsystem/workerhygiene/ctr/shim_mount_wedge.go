// shim_mount_wedge.go — K3 containerd-shim EBUSY mount-namespace wedge
// detector & healer inside MountinfoCheck.
//
// Detects dead-pod volume mounts (<hostPodsDir>/<uid>/volumes/...) present in
// host mountinfo (with procfs.UnescapeMountPath) that are still pinned by a
// process's /proc/<pid>/fd or /proc/<pid>/mountinfo. Fast-paths to a no-op
// when no dead-pod volume mounts appear in host mountinfo, avoids cmdline/
// environ reads on all processes (D-state safe), gates remediation/escalation
// on ConsecNeeded + HoldLocalAction, enforces host-root anti-spoof before any
// SIGKILL, and enters/exits the shared pod-teardown-wedged latch under
// wdeps.CheckMountinfo.
package ctr

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	shimWedgeMaxActionsPerCycle = 5
	shimWedgeCooldown           = 10 * time.Minute
	shimWedgeCooldownPrefix     = "last-shim-wedge-"
)

type deadPodMount struct {
	mount string
	uid   string
}

type shimWedgeIncident struct {
	pid              int
	comm             string
	state            string
	startTime        string
	isShim           bool
	hostRootVerified bool
	mount            string
	uid              string
}

func statStartTime(st procfs.Stat) string {
	if len(st.Fields) > 19 {
		return st.Fields[19]
	}
	return ""
}

func extractDeadPodMountsEntries(entries []wdeps.MountEntry, hostPodsDir string, podLive map[string]bool) []deadPodMount {
	cleanPodsDir := filepath.Clean(hostPodsDir)
	if cleanPodsDir == "" || cleanPodsDir == "." || cleanPodsDir == "/" {
		return nil
	}
	prefix := cleanPodsDir + "/"
	seen := map[string]bool{}
	var out []deadPodMount
	for _, ent := range entries {
		if !ent.HasMount {
			continue
		}
		mount := filepath.Clean(ent.Mountpoint)
		rel, ok := strings.CutPrefix(mount, prefix)
		if !ok {
			continue
		}
		parts := strings.SplitN(rel, "/", 3)
		if len(parts) < 3 || !strings.HasPrefix(parts[1], "volumes") {
			continue
		}
		uid := parts[0]
		if uid == "" || uid == "." || uid == ".." || podLive[uid] {
			continue
		}
		if seen[mount] {
			continue
		}
		seen[mount] = true
		out = append(out, deadPodMount{mount: mount, uid: uid})
	}
	return out
}

func matchDeadPodMount(target string, deadMounts []deadPodMount) (deadPodMount, bool) {
	for _, dm := range deadMounts {
		if target == dm.mount || strings.HasPrefix(target, dm.mount+"/") {
			return dm, true
		}
	}
	return deadPodMount{}, false
}

func (c *MountinfoCheck) reconcileShimMountWedges(
	ctx context.Context,
	e *wdeps.CycleEnv,
	entries []wdeps.MountEntry,
	hostPodsDir string,
	podLive map[string]bool,
) bool {
	if e == nil || !e.APIOK {
		// Fail closed when API is unreachable: do not scan, act, clear
		// streak, or release any held pod-teardown-wedged latch.
		return true
	}
	c.d.State.PruneExpiredBudgets(shimWedgeCooldownPrefix, shimWedgeCooldown)

	deadMounts := extractDeadPodMountsEntries(entries, hostPodsDir, podLive)
	if len(deadMounts) == 0 {
		c.shimWedgeStreak = 0
		c.d.State.ExitFrom(latchdefs.LatchPodTeardownWedged, wdeps.CheckMountinfo, nil)
		return true
	}

	pids, pidsOK := c.d.CyclePIDs(e)
	if !pidsOK {
		return false
	}

	var stats map[int]procfs.Stat
	if e.StatsOnce != nil {
		stats = e.StatsOnce()
	}

	inconclusive := false
	var incidents []shimWedgeIncident
	for _, pid := range pids {
		if pid <= 1 {
			continue
		}
		var st procfs.Stat
		var sok bool
		if stats != nil {
			st, sok = stats[pid]
		} else {
			st, sok = c.d.Proc.Stat(pid)
		}
		if !sok || len(st.Fields) == 0 {
			if procFileReadNonENOENT(c.d.Proc.File(pid, "stat")) {
				inconclusive = true
			}
			continue
		}
		state := st.Fields[0]
		if state == "X" || state == "x" {
			continue
		}
		if !st.HasComm || !runtimeKillComm(st.Comm) {
			continue
		}

		var matched deadPodMount
		pinned := false
		fdDir := c.d.Proc.File(pid, "fd")
		fds, fdErr := os.ReadDir(fdDir)
		if fdErr != nil {
			if !os.IsNotExist(fdErr) {
				inconclusive = true
			}
		} else {
			for _, fd := range fds {
				target, lerr := os.Readlink(filepath.Join(fdDir, fd.Name()))
				if lerr != nil {
					if !os.IsNotExist(lerr) {
						inconclusive = true
					}
					continue
				}
				cleanTarget := filepath.Clean(strings.TrimSuffix(target, " (deleted)"))
				if dm, ok := matchDeadPodMount(cleanTarget, deadMounts); ok {
					matched = dm
					pinned = true
					break
				}
			}
		}

		if !pinned {
			miBytes, miErr := os.ReadFile(c.d.Proc.File(pid, "mountinfo"))
			if miErr != nil {
				if !os.IsNotExist(miErr) {
					inconclusive = true
				}
			} else {
				for ln := range strings.SplitSeq(string(miBytes), "\n") {
					f := strings.Fields(ln)
					if len(f) < 5 {
						continue
					}
					mp := filepath.Clean(procfs.UnescapeMountPath(f[4]))
					if dm, ok := matchDeadPodMount(mp, deadMounts); ok {
						matched = dm
						pinned = true
						break
					}
				}
			}
		}

		if !pinned {
			continue
		}

		hostRootOK, shimInc := verifyHostRootShim(c.d, pid)
		if shimInc {
			inconclusive = true
		}
		incidents = append(incidents, shimWedgeIncident{
			pid:              pid,
			comm:             st.Comm,
			state:            state,
			startTime:        statStartTime(st),
			isShim:           strings.HasPrefix(st.Comm, "containerd-shim"),
			hostRootVerified: hostRootOK,
			mount:            matched.mount,
			uid:              matched.uid,
		})
	}

	if len(incidents) == 0 {
		if !inconclusive {
			c.shimWedgeStreak = 0
			c.d.State.ExitFrom(latchdefs.LatchPodTeardownWedged, wdeps.CheckMountinfo, nil)
		}
		return !inconclusive
	}

	c.shimWedgeStreak++
	need := c.d.Cfg.ConsecNeeded
	if need <= 0 {
		need = 1
	}
	if c.shimWedgeStreak < need {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: mountinfo-hygiene dead-pod mount %s (uid=%s) pinned by pid=%d%s",
			incidents[0].mount, incidents[0].uid, incidents[0].pid,
			subframe.Progress(c.shimWedgeStreak, need)))
		return !inconclusive
	}

	c.d.State.EnterFrom(latchdefs.LatchPodTeardownWedged, wdeps.CheckMountinfo,
		fmt.Sprintf("ebusy-mount=%s pid=%d uid=%s", incidents[0].mount, incidents[0].pid, incidents[0].uid))

	held := c.d.HoldLocalAction(ctx)
	umountResult := map[string]bool{}
	actions := 0
	for _, inc := range incidents {
		if actions >= shimWedgeMaxActionsPerCycle {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: mountinfo-hygiene EBUSY shim-wedge actions capped at %d this cycle",
				shimWedgeMaxActionsPerCycle))
			break
		}
		if held {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: mountinfo-hygiene EBUSY dead-pod mount %s (uid=%s) pinned by pid=%d held by maintenance",
				inc.mount, inc.uid, inc.pid))
			continue
		}
		if inc.state == "D" || inc.state == "Z" {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: mountinfo-hygiene EBUSY dead-pod mount %s (uid=%s) pinned by %s-state shim pid=%d — escalated to pod-teardown-wedged",
				inc.mount, inc.uid, inc.state, inc.pid))
			c.d.Actions.WithLabelValues(wdeps.CheckMountinfo, "ebusy_escalate").Inc()
			continue
		}
		cdKey := shimWedgeCooldownKey(inc.mount, inc.pid)
		if !c.d.State.RateOK(cdKey, shimWedgeCooldown) {
			continue
		}
		if !inc.isShim || !inc.hostRootVerified {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: mountinfo-hygiene EBUSY dead-pod mount %s (uid=%s) pinned by non-host-root pid=%d — shim kill refused",
				inc.mount, inc.uid, inc.pid))
			if c.d.Cfg.Systemd != nil {
				if _, attempted := umountResult[inc.mount]; !attempted {
					umountResult[inc.mount] = c.ebusyLazyUmount(ctx, inc)
					actions++
					c.d.State.RateSpend(cdKey)
				}
			}
			continue
		}

		unmounted := false
		if c.d.Cfg.Systemd != nil {
			if res, attempted := umountResult[inc.mount]; !attempted {
				res = c.ebusyLazyUmount(ctx, inc)
				umountResult[inc.mount] = res
				unmounted = res
				actions++
			} else {
				unmounted = res
			}
		}
		if !unmounted && runtimeKillComm(inc.comm) && c.d.Cfg.Seams.Host.KillFn != nil {
			if !c.reverifyShimBeforeKill(inc) {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: mountinfo-hygiene EBUSY shim pid=%d identity changed before kill — skipped",
					inc.pid))
				continue
			}
			c.d.State.AppendLog(fmt.Sprintf(
				"ACTION: mountinfo-hygiene EBUSY kill wedged shim pid=%d mount=%s uid=%s",
				inc.pid, inc.mount, inc.uid))
			actions++
			if kerr := c.d.Cfg.Seams.Host.KillFn(inc.pid, syscall.SIGKILL); kerr != nil {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: mountinfo-hygiene EBUSY kill shim pid=%d failed: %v",
					inc.pid, kerr))
			} else {
				c.d.Actions.WithLabelValues(wdeps.CheckMountinfo, "ebusy_shim_kill").Inc()
			}
		}
		c.d.State.RateSpend(cdKey)
	}

	return !inconclusive
}

func shimWedgeCooldownKey(mount string, pid int) string {
	sum := sha256.Sum256([]byte(mount + "\x00" + strconv.Itoa(pid)))
	return shimWedgeCooldownPrefix + hex.EncodeToString(sum[:8])
}

// reverifyShimBeforeKill re-reads /proc/<pid>/stat and host-root proof
// immediately before SIGKILL so PID reuse or S->D transitions across
// HoldLocalAction / umount exec cannot signal an unrelated process.
func (c *MountinfoCheck) reverifyShimBeforeKill(inc shimWedgeIncident) bool {
	st, ok := c.d.Proc.Stat(inc.pid)
	if !ok || !st.HasComm || len(st.Fields) == 0 {
		return false
	}
	if !strings.HasPrefix(st.Comm, "containerd-shim") || !runtimeKillComm(st.Comm) {
		return false
	}
	switch st.Fields[0] {
	case "D", "Z", "X", "x":
		return false
	}
	if inc.startTime != "" && statStartTime(st) != inc.startTime {
		return false
	}
	hostRootOK, _ := verifyHostRootShim(c.d, inc.pid)
	return hostRootOK
}

func (c *MountinfoCheck) ebusyLazyUmount(ctx context.Context, inc shimWedgeIncident) bool {
	if c.d.Cfg.HostExec == nil {
		return false
	}
	out, err := c.d.Cfg.HostExec.Exec(ctx, hostexec.NSAll, "umount", "-l", inc.mount)
	if err != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: mountinfo-hygiene EBUSY umount -l %s (uid=%s, pid=%d) failed: %v (%s)",
			inc.mount, inc.uid, inc.pid, err, strings.TrimSpace(out)))
		return false
	}
	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: mountinfo-hygiene EBUSY umount -l dead-pod mount %s (uid=%s, pid=%d)",
		inc.mount, inc.uid, inc.pid))
	c.d.Actions.WithLabelValues(wdeps.CheckMountinfo, "ebusy_umount").Inc()
	return true
}
