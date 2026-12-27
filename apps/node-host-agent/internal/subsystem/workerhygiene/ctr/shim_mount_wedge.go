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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	shimWedgeMaxActionsPerCycle = 5
	shimWedgeCooldown           = 10 * time.Minute
	shimWedgeCooldownPrefix     = "last-shim-wedge-"
	shimWedgeMarkerPrefix       = "shim-wedge-seen-"
	shimWedgeOrphanAgePrefix    = "shim-wedge-orphan-"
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
	shimInScope      bool
	hostRootVerified bool
	belongsToLivePod bool
	mount            string
	mountKey         string
	uid              string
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

func shimWedgeMountKey(mount string) string {
	sum := sha256.Sum256([]byte(mount))
	return hex.EncodeToString(sum[:8])
}

func (c *MountinfoCheck) reconcileShimMountWedges(
	ctx context.Context,
	e *wdeps.CycleEnv,
	entries []wdeps.MountEntry,
	hostPodsDir string,
	podLive map[string]bool,
	tasksOnce func() (map[string][]wdeps.CtrTask, bool),
) bool {
	if e == nil || !e.APIOK {
		// Fail closed when API is unreachable: do not scan, act, clear
		// markers, or release any held pod-teardown-wedged latch.
		return true
	}
	c.d.State.PruneExpiredBudgets(shimWedgeCooldownPrefix, shimWedgeCooldown)

	deadMounts := extractDeadPodMountsEntries(entries, hostPodsDir, podLive)
	if len(deadMounts) == 0 {
		c.d.State.PruneMarkers(shimWedgeMarkerPrefix, nil)
		c.d.State.PruneMarkers(shimWedgeOrphanAgePrefix, nil)
		c.d.State.ExitFrom(latchdefs.LatchPodTeardownWedged, wdeps.CheckMountinfo, nil)
		return true
	}

	var taskByUID map[string][]wdeps.CtrTask
	var taskByID map[string]wdeps.CtrTask
	taskByIDComplete := false
	taskByIDLoaded := false
	loadTaskByID := func() (map[string]wdeps.CtrTask, bool) {
		if taskByIDLoaded {
			return taskByID, taskByIDComplete
		}
		taskByIDLoaded = true
		var tm map[string][]wdeps.CtrTask
		if tasksOnce != nil {
			tm, taskByIDComplete = tasksOnce()
		} else {
			tm, taskByIDComplete = c.d.CycleTasks(e)
		}
		taskByUID = tm
		taskByID = make(map[string]wdeps.CtrTask)
		for _, list := range tm {
			for _, t := range list {
				if t.ID != "" {
					taskByID[t.ID] = t
				}
			}
		}
		return taskByID, taskByIDComplete
	}

	// Gate dead-pod mount candidates on zero live containerd tasks (!t.Live),
	// podDir mtime >= 30m (when present on disk), AND either a linearizable
	// quorum API confirmation that the pod UID is NotFound (eliminating stale
	// RV="0" watch-cache omissions) or a 30m ConfirmMarker (including when
	// podDir is missing on disk) before any lazy-unmount or shim SIGKILL.
	now := c.d.Cfg.Seams.Host.Clock.Now()
	_, tasksOK := loadTaskByID()
	inconclusive := !tasksOK

	quorumChecked := false
	quorumOK := false
	quorumLiveUIDs := map[string]bool{}
	ensureQuorumPodUIDs := func() {
		if quorumChecked {
			return
		}
		quorumChecked = true
		if c.d.Cfg.Client == nil {
			return
		}
		qctx, cancel := context.WithTimeout(ctx, wdeps.ProbeTimeout)
		defer cancel()
		opts := metav1.ListOptions{} // empty ResourceVersion = linearizable quorum read
		if c.d.Cfg.NodeName != "" {
			opts.FieldSelector = "spec.nodeName=" + c.d.Cfg.NodeName
		}
		list, err := c.d.Cfg.Client.CoreV1().Pods("").List(qctx, opts)
		if err != nil {
			return
		}
		quorumOK = true
		for i := range list.Items {
			p := &list.Items[i]
			if c.d.Cfg.NodeName != "" && p.Spec.NodeName != "" && p.Spec.NodeName != c.d.Cfg.NodeName {
				continue
			}
			quorumLiveUIDs[string(p.UID)] = true
		}
	}

	seenOrphanUIDs := map[string]bool{}
	filteredDead := make([]deadPodMount, 0, len(deadMounts))
	for _, dm := range deadMounts {
		if !tasksOK {
			continue
		}
		hasLiveTask := false
		for _, t := range taskByUID[dm.uid] {
			if t.Live {
				hasLiveTask = true
				break
			}
		}
		if hasLiveTask {
			continue
		}
		ensureQuorumPodUIDs()
		if quorumOK && quorumLiveUIDs[dm.uid] {
			// Pod still exists at quorum despite missing from RV="0" cache.
			continue
		}
		podDirMissing := false
		if c.d.Cfg.PodsDir != "" {
			podDir := filepath.Join(c.d.Cfg.PodsDir, dm.uid)
			if fi, serr := os.Stat(podDir); serr == nil {
				if now.Sub(fi.ModTime()) < mountinfoOrphanAge {
					continue
				}
			} else if os.IsNotExist(serr) {
				podDirMissing = true
			} else {
				inconclusive = true
				continue
			}
		} else {
			podDirMissing = true
		}
		if !quorumOK {
			// Quorum API confirmation unavailable: require a 30m ConfirmMarker
			// (including when podDir is missing on disk).
			seenOrphanUIDs[dm.uid] = true
			if _, confirmed := c.d.State.ConfirmMarker(shimWedgeOrphanAgePrefix+dm.uid, mountinfoOrphanAge); !confirmed {
				_ = podDirMissing
				continue
			}
		}
		filteredDead = append(filteredDead, dm)
	}
	if !inconclusive {
		c.d.State.PruneMarkers(shimWedgeOrphanAgePrefix, func(id string) bool {
			return seenOrphanUIDs[id]
		})
	}
	deadMounts = filteredDead
	if len(deadMounts) == 0 {
		if !inconclusive {
			c.d.State.PruneMarkers(shimWedgeMarkerPrefix, nil)
			c.d.State.ExitFrom(latchdefs.LatchPodTeardownWedged, wdeps.CheckMountinfo, nil)
		}
		return !inconclusive
	}

	pids, pidsOK := c.d.CyclePIDs(e)
	if !pidsOK {
		return false
	}

	deadMountByUID := make(map[string]deadPodMount, len(deadMounts))
	for _, dm := range deadMounts {
		if _, exists := deadMountByUID[dm.uid]; !exists {
			deadMountByUID[dm.uid] = dm
		}
	}

	pid1MntNS, pid1MntErr := os.Readlink(c.d.Proc.File(1, "ns", "mnt"))
	if pid1MntErr != nil && !procfs.IsGone(pid1MntErr) {
		pid1MntNS = ""
	}

	var stats map[int]procfs.Stat
	if e.StatsOnce != nil {
		stats = e.StatsOnce()
	}

	var (
		fdSnap       wdeps.ProcFDSnapshot
		fdSnapLoaded bool
	)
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
			if procfs.FileReadNonENOENT(c.d.Proc.File(pid, "stat")) {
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
		if !fdSnapLoaded {
			fdSnap = c.d.CycleProcFDs(e)
			fdSnapLoaded = true
			if !fdSnap.OK {
				inconclusive = true
			}
		}
		if fdSnap.NonGoneByPID[pid] {
			inconclusive = true
		}
		for _, fd := range fdSnap.ByPID[pid] {
			cleanTarget := filepath.Clean(strings.TrimSuffix(fd.Target, " (deleted)"))
			if dm, ok := matchDeadPodMount(cleanTarget, deadMounts); ok {
				matched = dm
				pinned = true
				break
			}
		}

		if !pinned {
			for _, linkName := range []string{"cwd", "root"} {
				target, lerr := os.Readlink(c.d.Proc.File(pid, linkName))
				if lerr != nil {
					if !procfs.IsGone(lerr) {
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

		isShim := strings.HasPrefix(st.Comm, "containerd-shim")
		var sid string
		shimInScope := false
		if isShim {
			if state != "D" && state != "Z" {
				argv := c.d.Proc.CmdlineIfUnblocked(pid, st, true)
				if _, scopedID, inScope := ctrShimScope(c.d, argv); inScope {
					sid = scopedID
					shimInScope = true
				}
			} else {
				_, dzSid, dzOK, dzInc := dzShimScopeChecked(c.d, pid)
				if dzInc {
					inconclusive = true
				}
				if dzOK {
					sid = dzSid
					shimInScope = true
				}
			}
		}

		if !pinned && sid != "" {
			tMap, tComplete := loadTaskByID()
			if !tComplete {
				inconclusive = true
			}
			if t, ok := tMap[sid]; ok {
				if dm, isDead := deadMountByUID[t.UID]; isDead {
					matched = dm
					pinned = true
				}
			} else if dm, isDead := deadMountByUID[sid]; isDead {
				matched = dm
				pinned = true
			}
		}

		// Only scan /proc/<pid>/mountinfo when /proc/<pid>/ns/mnt succeeds AND
		// differs from /proc/1/ns/mnt; host-mnt-ns shims share PID 1's mount
		// table and would otherwise match every dead mount on the node.
		if !pinned && pid1MntErr == nil && pid1MntNS != "" {
			procMntNS, mErr := os.Readlink(c.d.Proc.File(pid, "ns", "mnt"))
			if mErr != nil {
				if !procfs.IsGone(mErr) {
					inconclusive = true
				}
			} else if procMntNS != pid1MntNS {
				miBytes, miErr := os.ReadFile(c.d.Proc.File(pid, "mountinfo"))
				if miErr != nil {
					if !procfs.IsGone(miErr) {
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
		}

		if !pinned {
			continue
		}

		belongsToLivePod := podLive[matched.uid]
		if sid != "" && !belongsToLivePod {
			tMap, tComplete := loadTaskByID()
			if !tComplete {
				inconclusive = true
				belongsToLivePod = true
			} else if t, ok := tMap[sid]; ok && (podLive[t.UID] || (quorumOK && quorumLiveUIDs[t.UID]) || t.Live) {
				belongsToLivePod = true
			}
		}

		hostRootOK, shimInc := verifyHostRootShim(c.d, pid)
		if shimInc {
			inconclusive = true
		}
		incidents = append(incidents, shimWedgeIncident{
			pid:              pid,
			comm:             st.Comm,
			state:            state,
			startTime:        procfs.StatStartTime(st),
			isShim:           isShim,
			shimInScope:      shimInScope,
			hostRootVerified: hostRootOK,
			belongsToLivePod: belongsToLivePod,
			mount:            matched.mount,
			mountKey:         shimWedgeMountKey(matched.mount),
			uid:              matched.uid,
		})
	}

	if len(incidents) == 0 {
		if !inconclusive {
			c.d.State.PruneMarkers(shimWedgeMarkerPrefix, nil)
			c.d.State.ExitFrom(latchdefs.LatchPodTeardownWedged, wdeps.CheckMountinfo, nil)
		}
		return !inconclusive
	}

	need := c.d.Cfg.ConsecNeeded
	if need <= 0 {
		need = 1
	}
	seenMounts := make(map[string]bool, len(incidents))
	confirmedMount := make(map[string]bool, len(incidents))
	loggedPending := make(map[string]bool, len(incidents))
	var confirmedIncidents []shimWedgeIncident
	for _, inc := range incidents {
		seenMounts[inc.mountKey] = true
		if need <= 1 {
			confirmedMount[inc.mountKey] = true
			confirmedIncidents = append(confirmedIncidents, inc)
			continue
		}
		if conf, checked := confirmedMount[inc.mountKey]; checked {
			if conf {
				confirmedIncidents = append(confirmedIncidents, inc)
			}
			continue
		}
		minAge := time.Duration(max(need-1, 1))*c.d.Cfg.Interval - c.d.Cfg.Interval/4
		_, confirmed := c.d.State.ConfirmMarker(shimWedgeMarkerPrefix+inc.mountKey, minAge)
		confirmedMount[inc.mountKey] = confirmed
		if confirmed {
			confirmedIncidents = append(confirmedIncidents, inc)
		} else if !loggedPending[inc.mountKey] {
			loggedPending[inc.mountKey] = true
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: mountinfo-hygiene dead-pod mount %s (uid=%s) pinned by pid=%d — confirming next cycle",
				inc.mount, inc.uid, inc.pid))
		}
	}
	if !inconclusive {
		c.d.State.PruneMarkers(shimWedgeMarkerPrefix, func(id string) bool {
			return seenMounts[id]
		})
	}

	if len(confirmedIncidents) == 0 {
		return !inconclusive
	}

	c.d.State.EnterFrom(latchdefs.LatchPodTeardownWedged, wdeps.CheckMountinfo,
		fmt.Sprintf("ebusy-mount=%s pid=%d uid=%s",
			confirmedIncidents[0].mount, confirmedIncidents[0].pid, confirmedIncidents[0].uid))

	held := c.d.CycleHoldLocalAction(ctx, e)
	umountResult := map[string]bool{}
	actions := 0
	for _, inc := range confirmedIncidents {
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
		if !inc.isShim || !inc.hostRootVerified || !inc.shimInScope || inc.belongsToLivePod {
			reason := "non-host-root"
			switch {
			case inc.belongsToLivePod:
				reason = "live-pod"
			case inc.isShim && inc.hostRootVerified && !inc.shimInScope:
				reason = "foreign-shim"
			}
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: mountinfo-hygiene EBUSY dead-pod mount %s (uid=%s) pinned by %s pid=%d — shim kill refused",
				inc.mount, inc.uid, reason, inc.pid))
			if c.d.Cfg.HostExec != nil {
				if _, attempted := umountResult[inc.mount]; !attempted {
					umountResult[inc.mount] = c.ebusyLazyUmount(ctx, inc)
					actions++
					c.d.State.RateSpend(cdKey)
				}
			}
			continue
		}

		unmounted := false
		if c.d.Cfg.HostExec != nil {
			if res, attempted := umountResult[inc.mount]; !attempted {
				res = c.ebusyLazyUmount(ctx, inc)
				umountResult[inc.mount] = res
				unmounted = res
				actions++
			} else {
				unmounted = res
			}
		}
		if !unmounted && c.d.Cfg.HostExec != nil && runtimeKillComm(inc.comm) && c.d.Cfg.Seams.Host.KillFn != nil {
			if ctx.Err() != nil {
				return false
			}
			present, miOK := mountPresentInMountinfo(c.d.Cfg.MountinfoFile, inc.mount)
			if !miOK {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: mountinfo-hygiene EBUSY mountinfo re-read failed before shim pid=%d kill — skipped",
					inc.pid))
				inconclusive = true
				continue
			}
			if !present {
				c.d.State.AppendLog(fmt.Sprintf(
					"mountinfo-hygiene: EBUSY dead-pod mount %s cleared before shim pid=%d kill — skipped",
					inc.mount, inc.pid))
				c.d.State.RateSpend(cdKey)
				continue
			}
			if !c.reverifyShimBeforeKill(inc) {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: mountinfo-hygiene EBUSY shim pid=%d identity changed before kill — skipped",
					inc.pid))
				continue
			}
			if kerr := c.d.Cfg.Seams.Host.KillFn(inc.pid, syscall.SIGKILL); kerr != nil {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: mountinfo-hygiene EBUSY kill shim pid=%d failed: %v",
					inc.pid, kerr))
			} else {
				c.d.State.AppendLog(fmt.Sprintf(
					"ACTION: mountinfo-hygiene EBUSY kill wedged shim pid=%d mount=%s uid=%s",
					inc.pid, inc.mount, inc.uid))
				actions++
				c.d.Actions.WithLabelValues(wdeps.CheckMountinfo, "ebusy_shim_kill").Inc()
			}
		}
		c.d.State.RateSpend(cdKey)
	}

	return !inconclusive
}

func mountPresentInMountinfo(mountinfoFile, mount string) (present, ok bool) {
	if mountinfoFile == "" {
		return false, false
	}
	miBytes, err := os.ReadFile(mountinfoFile)
	if err != nil {
		return false, false
	}
	cleanTarget := filepath.Clean(mount)
	entries, _ := wdeps.ParseMountinfo(miBytes)
	hasAnyMount := false
	for _, ent := range entries {
		if !ent.HasMount {
			continue
		}
		hasAnyMount = true
		if filepath.Clean(ent.Mountpoint) == cleanTarget {
			return true, true
		}
	}
	if !hasAnyMount {
		return false, false
	}
	return false, true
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
	if inc.startTime != "" && procfs.StatStartTime(st) != inc.startTime {
		return false
	}
	hostRootOK, _ := verifyHostRootShim(c.d, inc.pid)
	if !hostRootOK {
		return false
	}
	argv := c.d.Proc.CmdlineIfUnblocked(inc.pid, st, true)
	_, _, inScope := ctrShimScope(c.d, argv)
	return inScope
}

func (c *MountinfoCheck) ebusyLazyUmount(ctx context.Context, inc shimWedgeIncident) bool {
	out, err := c.d.LazyUmount(ctx, inc.mount)
	if errors.Is(err, wdeps.ErrNoHostExec) {
		return false
	}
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
