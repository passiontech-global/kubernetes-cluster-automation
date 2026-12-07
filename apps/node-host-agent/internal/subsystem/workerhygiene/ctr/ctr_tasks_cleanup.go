// ctr_tasks_cleanup.go — wedged task dir scan/cleanup, orphan CRI sandbox
// reaper, and rootfs lazy-umount split out of ctr_tasks.go.
package ctr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

var (
	// cri.container-type=sandbox inside task config.json — pause
	// tasks legitimately lack log.json (shell grep -q parity).
	sandboxTypeRe = regexp.MustCompile(`cri\.container-type[^,]*sandbox`)
	// hexTaskIDRe — a CRI task id is 64 lowercase hex (the container
	// ID containerd mints). Anything else under the task root is not
	// a task dir, and the wedged-cleanup path is kill-shaped: it
	// SIGKILLs init.pid and every process whose cmdline CONTAINS the
	// id (pkill -f parity). Gate the id first, or a stray dir named
	// "kubelet" would make that scan SIGKILL the kubelet itself.
	hexTaskIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

const wedgedInitPrefix = "wedged-init-"

func readWedgedInitIdentity(stateDir, id string) (int, string) {
	if stateDir == "" {
		return 0, ""
	}
	data, err := os.ReadFile(filepath.Join(stateDir, wedgedInitPrefix+id))
	if err != nil {
		return 0, ""
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0, ""
	}
	pid, err := strconv.Atoi(fields[0])
	if err != nil || pid <= 0 {
		return 0, ""
	}
	return pid, fields[1]
}

func (c *CtrTasksCheck) cleanupWedgedTasksAndSandboxes(
	ctx context.Context,
	ce *wdeps.CycleEnv,
	entries []os.DirEntry,
	pids []int,
	liveDirs, sbDirs, shimIDs map[string]bool,
	shimEscalated, killCapHit, shimScanInconclusive bool,
) bool {
	taskReadErr := false
	// Prune wedged-seen markers for dirs that disappeared between
	// runs (teardown finished or a previous cleanup won the race).
	c.d.State.PruneMarkers("wedged-seen-", func(id string) bool {
		return liveDirs[id]
	})
	c.d.State.PruneMarkers(wedgedInitPrefix, func(id string) bool {
		return liveDirs[id]
	})
	// Scan task dirs → wedge candidates confirmed by a >=5m marker.
	var wedged []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		id := e.Name()
		if !hexTaskIDRe.MatchString(id) {
			continue
		}
		d := filepath.Join(c.d.Cfg.CtrTaskRoot, id)
		marker := "wedged-seen-" + id
		dead := false
		liveInitPID := 0
		pidData, err := os.ReadFile(filepath.Join(d, "init.pid"))
		if err != nil {
			if !os.IsNotExist(err) {
				taskReadErr = true
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: ctr task %.12s init.pid unreadable: %v — skipped (marker preserved)",
					id, err))
				continue
			}
			dead = true
		} else {
			ipid, _ := strconv.Atoi(strings.TrimSpace(string(pidData)))
			if ipid <= 0 || !c.d.PidLive(ipid) {
				dead = true
			} else if _, lerr := os.Stat(filepath.Join(d, "log.json")); lerr != nil {
				if !os.IsNotExist(lerr) {
					taskReadErr = true
					c.d.State.AppendLog(fmt.Sprintf(
						"suspect: ctr task %.12s log.json unreadable: %v — skipped (marker preserved)",
						id, lerr))
					continue
				}
				cfg, cerr := os.ReadFile(filepath.Join(d, "config.json"))
				if cerr != nil {
					if !os.IsNotExist(cerr) {
						taskReadErr = true
						c.d.State.AppendLog(fmt.Sprintf(
							"suspect: ctr task %.12s config.json unreadable: %v — skipped (marker preserved)",
							id, cerr))
						continue
					}
					c.d.State.AppendLog(fmt.Sprintf(
						"suspect: ctr task %.12s config.json missing while init pid=%d live — skipped (fail closed)",
						id, ipid))
					continue
				}
				if !sandboxTypeRe.Match(cfg) {
					dead = true
					liveInitPID = ipid
				}
			}
		}
		if !dead {
			c.d.State.ClearBudget(marker)
			c.d.State.ClearBudget(wedgedInitPrefix + id)
			continue
		}
		firstSeen, confirmed := c.d.State.ConfirmMarker(marker, 5*time.Minute)
		if firstSeen {
			if liveInitPID > 0 && c.d.State.Dir != "" &&
				c.d.Proc.CgroupContains(liveInitPID, podCgroupSubstr) &&
				c.d.Proc.CgroupContains(liveInitPID, id) {
				if _, st, ok := c.d.Proc.Identity(liveInitPID); ok && st != "" {
					_ = fsx.WriteFileAtomic(
						filepath.Join(c.d.State.Dir, wedgedInitPrefix+id),
						fmt.Sprintf("%d %s\n", liveInitPID, st),
					)
				}
			}
			c.d.State.AppendLog(fmt.Sprintf("ctr-task-dead candidate %.12s - confirm next run", id))
			continue
		}
		if !confirmed {
			continue
		}
		wedged = append(wedged, d)
	}
	nClean := 0
	var killablePIDs []int
	killableBuilt := false
	for _, d := range wedged {
		id := filepath.Base(d)
		if nClean >= c.d.Cfg.Ctr.MaxTaskClean {
			c.d.State.AppendLog(fmt.Sprintf("suspect: "+latchdefs.ReasonCtrTaskWedged+
				" still pending cap=%d",
				c.d.Cfg.Ctr.MaxTaskClean))
			break
		}
		if c.d.CycleHoldLocalAction(ctx, ce) {
			c.d.State.AppendLog(fmt.Sprintf(
				"cleanup: ctr-tasks wedged task cleanup %.12s held — cluster maintenance in progress",
				id))
			break
		}
		initKillFailed := false
		if pidData, err := os.ReadFile(filepath.Join(d, "init.pid")); err != nil && !os.IsNotExist(err) {
			taskReadErr = true
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: ctr task %.12s init.pid unreadable before cleanup: %v — skipped",
				id, err))
			continue
		} else {
			wantPID, wantStart := readWedgedInitIdentity(c.d.State.Dir, id)
			initHandled := false
			if err == nil {
				if pid, err := strconv.Atoi(strings.TrimSpace(string(pidData))); err == nil &&
					pid > 0 && c.d.PidLive(pid) {
					switch {
					case !c.d.Proc.CgroupContains(pid, podCgroupSubstr) || !c.d.Proc.CgroupContains(pid, id):
						c.d.State.AppendLog(fmt.Sprintf(
							"suspect: init pid=%d of %.12s not in a pod cgroup for container — kill refused (recycled pid?)",
							pid, id))
					default:
						initHandled = true
						comm, startTime, ok := c.d.Proc.Identity(pid)
						switch {
						case !ok:
							if procfs.FileReadNonENOENT(c.d.Proc.File(pid, "stat")) {
								taskReadErr = true
							}
							c.d.State.AppendLog(fmt.Sprintf(
								"suspect: init pid=%d of %.12s stat unreadable — kill refused",
								pid, id))
							initKillFailed = true
						case wantPID > 0 && wantStart != "" && (pid != wantPID || startTime != wantStart):
							c.d.State.AppendLog(fmt.Sprintf(
								"suspect: init pid=%d starttime=%s of %.12s changed from pid=%d starttime=%s — kill refused (recycled pid?)",
								pid, startTime, id, wantPID, wantStart))
							initKillFailed = true
							c.d.State.RateSpend("wedged-seen-" + id)
						case wantPID == 0 && startTime != "":
							c.d.State.AppendLog(fmt.Sprintf(
								"suspect: init pid=%d of %.12s in container cgroup without recorded initial identity — kill refused, refreshing marker",
								pid, id))
							initKillFailed = true
							if c.d.State.Dir != "" {
								_ = fsx.WriteFileAtomic(
									filepath.Join(c.d.State.Dir, wedgedInitPrefix+id),
									fmt.Sprintf("%d %s\n", pid, startTime),
								)
							}
							c.d.State.RateSpend("wedged-seen-" + id)
						default:
							if err := c.d.KillPIDVerified(pid, syscall.SIGKILL, comm, startTime); err != nil {
								if !errors.Is(err, syscall.ESRCH) && !procfs.IsGone(err) {
									c.d.State.AppendLog(fmt.Sprintf(
										"suspect: kill init %d of %.12s failed: %v — skip rm", pid, id, err))
									initKillFailed = true
								}
							} else {
								c.d.State.AppendLog(fmt.Sprintf(
									"ACTION: kill -9 init %d of %.12s - log.json missing", pid, id))
							}
						}
					}
				}
			}
			if !initKillFailed && !initHandled && wantPID == 0 {
				if livePID := c.liveProcInContainerCgroup(pids, id); livePID > 0 {
					c.d.State.AppendLog(fmt.Sprintf(
						"suspect: ctr task %.12s has live pid=%d in container cgroup without recorded init identity — skip rm, refreshing marker",
						id, livePID))
					initKillFailed = true
					c.d.State.RateSpend("wedged-seen-" + id)
				}
			}
		}
		if initKillFailed {
			continue
		}
		if !killableBuilt {
			killableBuilt = true
			for _, pid := range pids {
				if c.commKillable(pid) {
					killablePIDs = append(killablePIDs, pid)
				}
			}
		}
		for _, pid := range c.d.PidsWithCmdline(id, killablePIDs) {
			comm, startTime, ok := c.d.Proc.Identity(pid)
			if !ok {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: kill leftover pid=%d holding task %.12s skipped - stat unreadable",
					pid, id))
				continue
			}
			if err := c.d.KillPIDVerified(pid, syscall.SIGKILL, comm, startTime); err != nil {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: kill leftover pid=%d holding task %.12s failed: %v",
					pid, id, err))
			}
		}
		if !c.lazyUnmountRootfs(ctx, d, id) {
			continue
		}
		if hasMountOrSubmount(d, c.d.Cfg.MountinfoFile) {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: ctr-tasks dir %.12s still has active mountpoint — skip rm", id))
			continue
		}
		if err := os.RemoveAll(d); err != nil {
			c.d.State.AppendLog(fmt.Sprintf("suspect: rm task dir %.12s failed: %v", id, err))
			continue
		}
		c.d.State.ClearBudget("wedged-seen-" + id)
		c.d.State.ClearBudget(wedgedInitPrefix + id)
		c.d.State.AppendLog(fmt.Sprintf("ACTION: rm wedged task dir %.12s - dead >=5m", id))
		nClean++
		c.d.Actions.WithLabelValues(wdeps.CheckCtrTasks, "rm_dir").Inc()
	}
	// cri-sandbox-reaper — orphan CRI sandbox reaper.
	if !killCapHit && !shimScanInconclusive {
		const orphanSandboxAge = 30 * time.Minute
		now := c.d.Cfg.Seams.Host.Clock.Now()
		for id := range sbDirs {
			if !hexTaskIDRe.MatchString(id) {
				continue
			}
			if liveDirs[id] || shimIDs[id] {
				continue
			}
			d := filepath.Join(c.d.Cfg.SandboxCtlRoot, id)
			info, err := os.Stat(d)
			if err != nil {
				continue
			}
			if now.Sub(info.ModTime()) < orphanSandboxAge {
				continue
			}
			marker := "sandbox-orphan-seen-" + id
			firstSeen, confirmed := c.d.State.ConfirmMarker(marker, orphanSandboxAge)
			if firstSeen {
				c.d.State.AppendLog(fmt.Sprintf(
					"orphan sandbox candidate %.12s - no task dir, no shim - confirm next run", id))
				continue
			}
			if !confirmed {
				continue
			}
			if nClean >= c.d.Cfg.Ctr.MaxTaskClean {
				c.d.State.AppendLog(fmt.Sprintf("suspect: orphan sandbox dir still pending cap=%d",
					c.d.Cfg.Ctr.MaxTaskClean))
				break
			}
			if c.d.CycleHoldLocalAction(ctx, ce) {
				c.d.State.AppendLog(fmt.Sprintf(
					"cleanup: ctr-tasks orphan sandbox cleanup %.12s held — cluster maintenance in progress",
					id))
				break
			}
			if hasMountOrSubmount(d, c.d.Cfg.MountinfoFile) {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: orphan sandbox dir %.12s still has active submounts — skip rm", id))
				continue
			}
			if err := os.RemoveAll(d); err != nil {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: rm orphan sandbox dir %.12s failed: %v", id, err))
				continue
			}
			c.d.State.ClearBudget(marker)
			c.d.State.AppendLog(fmt.Sprintf(
				"ACTION: rm orphan sandbox dir %.12s - no task dir, no shim, dir+marker >=30m", id))
			nClean++
			c.d.Actions.WithLabelValues(wdeps.CheckCtrTasks, "rm_orphan_sandbox").Inc()
		}
	}
	c.d.State.PruneMarkers("sandbox-orphan-seen-", func(id string) bool {
		return sbDirs[id]
	})
	if !shimEscalated && !killCapHit && !shimScanInconclusive {
		c.d.State.ExitFrom(latchdefs.LatchPodTeardownWedged,
			wdeps.CheckCtrTasks, nil)
	}
	return taskReadErr
}

func (c *CtrTasksCheck) liveProcInContainerCgroup(pids []int, id string) int {
	for _, pid := range pids {
		if pid <= 1 || !c.d.PidLive(pid) {
			continue
		}
		if c.d.Proc.CgroupContains(pid, podCgroupSubstr) && c.d.Proc.CgroupContains(pid, id) {
			return pid
		}
	}
	return 0
}

// mountinfoReadable reports whether mountinfoFile exists and parses at least
// one real mount entry, so lazyUnmountRootfs never treats a missing/empty
// mountinfo as proof that rootfs is unmounted.
func mountinfoReadable(mountinfoFile string) bool {
	if mountinfoFile == "" {
		return false
	}
	miBytes, err := os.ReadFile(mountinfoFile)
	if err != nil {
		return false
	}
	entries, _ := wdeps.ParseMountinfo(miBytes)
	for _, ent := range entries {
		if ent.HasMount {
			return true
		}
	}
	return false
}

// lazyUnmountRootfs lazily unmounts <d>/rootfs in the HOST mount
// namespace when it exists and is still mounted. Returns false if the
// rootfs exists and could not be verified/unmounted so os.RemoveAll
// never deletes into a still-mounted filesystem.
func (c *CtrTasksCheck) lazyUnmountRootfs(ctx context.Context, d, id string) bool {
	rootfs := filepath.Join(d, "rootfs")
	if _, err := os.Stat(rootfs); err != nil {
		return os.IsNotExist(err)
	}
	if mountinfoReadable(c.d.Cfg.MountinfoFile) && !hasMountOrSubmount(rootfs, c.d.Cfg.MountinfoFile) {
		return true
	}
	host := fsx.HostSidePath(rootfs)
	out, err := c.d.LazyUmount(ctx, host)
	if errors.Is(err, wdeps.ErrNoHostExec) {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: ctr-tasks rootfs %s of task %.12s still mounted but no hostexec runner — skip umount",
			host, id))
		return false
	}
	if err != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: ctr-tasks umount -l %s failed: %v (%s)",
			host, err, strings.TrimSpace(out)))
		return false
	}
	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: umount -l rootfs of task %.12s - stale mount cleared before rm", id))
	c.d.Actions.WithLabelValues(wdeps.CheckCtrTasks, "umount_rootfs").Inc()
	return true
}

// hasMountOrSubmount reports true fail-closed if d or any direct child
// (such as <d>/rootfs) has a different Stat_t.Dev than d (or parent) or
// appears in an uncached read of mountinfoFile.
func hasMountOrSubmount(d, mountinfoFile string) bool {
	dStat, err := os.Lstat(d)
	if err != nil {
		return !os.IsNotExist(err)
	}
	dSys, ok := dStat.Sys().(*syscall.Stat_t)
	if ok {
		if pStat, perr := os.Lstat(filepath.Dir(d)); perr == nil {
			if pSys, pok := pStat.Sys().(*syscall.Stat_t); pok && dSys.Dev != pSys.Dev {
				return true
			}
		}
		if ents, rerr := os.ReadDir(d); rerr == nil {
			for _, ent := range ents {
				if cStat, cerr := os.Lstat(filepath.Join(d, ent.Name())); cerr == nil {
					if cSys, cok := cStat.Sys().(*syscall.Stat_t); cok && cSys.Dev != dSys.Dev {
						return true
					}
				}
			}
		}
	}
	if mountinfoFile == "" {
		return false
	}
	miBytes, miErr := os.ReadFile(mountinfoFile)
	if miErr != nil {
		return !os.IsNotExist(miErr)
	}
	hostD := filepath.Clean(fsx.HostSidePath(d))
	cleanD := filepath.Clean(d)
	entries, _ := wdeps.ParseMountinfo(miBytes)
	for _, ent := range entries {
		if !ent.HasMount {
			continue
		}
		mp := filepath.Clean(ent.Mountpoint)
		if mp == hostD || strings.HasPrefix(mp, hostD+"/") ||
			mp == cleanD || strings.HasPrefix(mp, cleanD+"/") {
			return true
		}
	}
	return false
}
