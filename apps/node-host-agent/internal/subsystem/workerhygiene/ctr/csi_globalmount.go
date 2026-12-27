// csi_globalmount.go — Wave-8 L1 CSIStaleGlobalMount detector and opt-in
// globalmount reaper (wdeps.CheckCSIGlobalMount, latchdefs.LatchCSIStaleGlobalMount).
//
// Scans /proc/1/mountinfo for CSI plugin globalmounts
// (<kubelet>/plugins/kubernetes.io/csi/<driver>/<hash>/globalmount),
// verifies fail-closed against conclusive apiserver pods (e.APIOK),
// complete containerd task map (TasksOnce), pod volume sub-mounts, and
// a 30m ConfirmMarker window, then enters/exits LatchCSIStaleGlobalMount.
// When NODE_HOST_AGENT_CSI_GLOBALMOUNT_UNMOUNT_ENABLED=true, additionally
// verifies 0 open references across /proc/<pid>/{fd,cwd,root,maps}, 0 pod
// sub-mounts, maintenance gate (!HoldLocalAction), per-mount cooldown, and
// per-cycle cap before issuing `umount -l` inside the host mount namespace.
package ctr

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	csiGlobalMountConfirmAge          = 30 * time.Minute
	csiGlobalMountMarkerPrefix        = "csi-gm-"
	csiGlobalMountCooldownPrefix      = "last-csi-gm-umount-"
	csiGlobalMountPinnedSuspectPrefix = hoststate.SuspectBudgetPrefix + wdeps.CheckCSIGlobalMount + "-pinned-"
	csiGlobalMountUnmountCooldown     = 10 * time.Minute
	csiGlobalMountMaxUmountCycle      = 3
	csiGlobalMountLogCadence          = 30 * time.Minute
)

// CSIGlobalMountCheck detects and optionally unmounts stale CSI globalmounts.
type CSIGlobalMountCheck struct{ d *wdeps.Deps }

// NewCSIGlobalMount builds the Wave-8 csi-stale-globalmount check.
func NewCSIGlobalMount(d *wdeps.Deps) *CSIGlobalMountCheck { return &CSIGlobalMountCheck{d: d} }

// Name returns the check label / WD_SIG key.
func (c *CSIGlobalMountCheck) Name() string { return wdeps.CheckCSIGlobalMount }

type csiGlobalMount struct {
	mount  string
	driver string
	hash   string
	source string
	key    string
}

type podSubMount struct {
	uid    string
	mount  string
	source string
	pvName string
	isCSI  bool
}

type activeCSIState struct {
	handles              map[string]bool
	subDrivers           map[string]string // "<uid>/<pvName>" -> driverName
	hasPendingPVC        bool
	unresolvedPendingPVC bool
}

type csiVolData struct {
	DriverName   string `json:"driverName"`
	VolumeHandle string `json:"volumeHandle"`
	SpecVolumeID string `json:"specVolID"`
}

// Run executes one csi-stale-globalmount round.
func (c *CSIGlobalMountCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCSIGlobalMount) {
		return
	}
	c.d.State.PruneExpiredBudgets(csiGlobalMountCooldownPrefix, csiGlobalMountUnmountCooldown)
	entries, _, err := c.d.MountinfoEntries(e)
	if err != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: %s read %s failed: %v — scan skipped",
			wdeps.CheckCSIGlobalMount, c.d.Cfg.MountinfoFile, err))
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "abort")
		return
	}

	hostPodsDir := filepath.Clean(fsx.HostSidePath(c.d.Cfg.PodsDir))
	hostCSIRoot := filepath.Join(filepath.Dir(hostPodsDir), "plugins", "kubernetes.io", "csi")
	containerCSIRoot := filepath.Join(filepath.Dir(filepath.Clean(c.d.Cfg.PodsDir)), "plugins", "kubernetes.io", "csi")

	globalMounts, podSubs := collectCSIMounts(entries, hostCSIRoot, hostPodsDir)
	if len(globalMounts) == 0 {
		c.setGauge(0)
		c.d.State.PruneMarkers(csiGlobalMountMarkerPrefix, nil)
		c.d.State.PruneMarkers(csiGlobalMountPinnedSuspectPrefix, nil)
		c.d.State.ExitClearSuspect(latchdefs.LatchCSIStaleGlobalMount)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "ok")
		return
	}

	if e == nil || !e.APIOK {
		c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-api",
			fmt.Sprintf("suspect: %s pod LIST inconclusive — scan skipped", wdeps.CheckCSIGlobalMount),
			csiGlobalMountLogCadence)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "abort")
		return
	}

	tasks, tasksComplete := c.d.CycleTasks(e)
	if !tasksComplete {
		c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-tasks",
			fmt.Sprintf("suspect: %s containerd task map incomplete — scan skipped", wdeps.CheckCSIGlobalMount),
			csiGlobalMountLogCadence)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "abort")
		return
	}

	activeInfo, activeErr := collectActiveCSIHandles(ctx, c.d, c.d.Cfg.PodsDir, c.d.Cfg.Client, e, tasks)
	if activeErr != nil {
		c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-voldata",
			fmt.Sprintf("suspect: %s read active pod CSI vol_data failed: %v — fail closed",
				wdeps.CheckCSIGlobalMount, activeErr),
			csiGlobalMountLogCadence)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "abort")
		return
	}
	if activeInfo.unresolvedPendingPVC {
		c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-pending",
			fmt.Sprintf("suspect: %s non-terminating Pending PVC/Ephemeral pod has unresolved CSI volume handle — fail closed",
				wdeps.CheckCSIGlobalMount),
			csiGlobalMountLogCadence)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "abort")
		return
	}

	seen := make(map[string]bool, len(globalMounts))
	var confirmed []csiGlobalMount
	for _, gm := range globalMounts {
		ref, rerr := csiMountReferenced(gm, containerCSIRoot, podSubs, activeInfo)
		if rerr != nil {
			c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-gmmeta",
				fmt.Sprintf("suspect: %s inspect %s vol_data failed: %v — fail closed",
					wdeps.CheckCSIGlobalMount, gm.mount, rerr),
				csiGlobalMountLogCadence)
			c.d.CycleResult(wdeps.CheckCSIGlobalMount, "abort")
			return
		}
		if ref {
			c.d.State.ClearBudget(csiGlobalMountMarkerPrefix + gm.key)
			continue
		}
		seen[gm.key] = true
		marker := csiGlobalMountMarkerPrefix + gm.key
		first, ok := c.d.State.ConfirmMarker(marker, csiGlobalMountConfirmAge)
		if first {
			c.d.State.AppendLog(fmt.Sprintf(
				"%s: candidate globalmount %s (driver=%s) — confirm in %dm",
				wdeps.CheckCSIGlobalMount, gm.mount, gm.driver, int(csiGlobalMountConfirmAge.Minutes())))
			continue
		}
		if !ok {
			continue
		}
		confirmed = append(confirmed, gm)
	}
	c.d.State.PruneMarkers(csiGlobalMountMarkerPrefix, func(id string) bool { return seen[id] })

	if len(confirmed) == 0 {
		c.setGauge(0)
		c.d.State.PruneMarkers(csiGlobalMountPinnedSuspectPrefix, nil)
		c.d.State.ExitClearSuspect(latchdefs.LatchCSIStaleGlobalMount)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "ok")
		return
	}

	detail := fmt.Sprintf("count=%d sample=%s driver=%s", len(confirmed), confirmed[0].mount, confirmed[0].driver)
	c.setGauge(len(confirmed))
	c.d.State.Enter(latchdefs.LatchCSIStaleGlobalMount, detail)
	c.d.State.SuspectLog(latchdefs.LatchCSIStaleGlobalMount,
		fmt.Sprintf("suspect: %s detected %d stale CSI globalmount(s) (%s)",
			wdeps.CheckCSIGlobalMount, len(confirmed), detail),
		csiGlobalMountLogCadence)

	if !c.d.Cfg.Ctr.CSIGlobalMountUnmountEnabled {
		c.d.State.PruneMarkers(csiGlobalMountPinnedSuspectPrefix, nil)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "ok")
		return
	}

	pinnedByFD, fdInconclusive := c.openFDGlobalMountSet(e, confirmed)
	if fdInconclusive {
		c.d.State.PruneExpiredBudgets(csiGlobalMountPinnedSuspectPrefix, csiGlobalMountLogCadence)
		c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-fdscan",
			fmt.Sprintf("suspect: %s /proc/<pid>/{fd,cwd,root,maps} scan inconclusive — unmount aborted",
				wdeps.CheckCSIGlobalMount),
			csiGlobalMountLogCadence)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "abort")
		return
	}
	activePinned := make(map[string]bool, len(pinnedByFD))
	for _, gm := range confirmed {
		if _, pinned := pinnedByFD[gm.mount]; pinned {
			activePinned[gm.key] = true
		}
	}
	c.d.State.PruneMarkers(csiGlobalMountPinnedSuspectPrefix, func(id string) bool {
		return activePinned[id]
	})

	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-held",
			fmt.Sprintf("suspect: %s unmount held — cluster maintenance in progress",
				wdeps.CheckCSIGlobalMount),
			csiGlobalMountLogCadence)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "ok")
		return
	}

	if c.d.Cfg.HostExec == nil {
		c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-nohx",
			fmt.Sprintf("suspect: %s stale globalmount confirmed but no hostexec runner — skip umount",
				wdeps.CheckCSIGlobalMount),
			csiGlobalMountLogCadence)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "ok")
		return
	}

	freshEntries, ferr := c.d.FreshMountinfoEntries()
	if ferr != nil {
		c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-freshmountinfo",
			fmt.Sprintf("suspect: %s fresh mountinfo read %s failed before umount: %v — fail closed",
				wdeps.CheckCSIGlobalMount, c.d.Cfg.MountinfoFile, ferr),
			csiGlobalMountLogCadence)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "abort")
		return
	}
	freshGMs, freshSubs := collectCSIMounts(freshEntries, hostCSIRoot, hostPodsDir)
	freshGMSet := make(map[string]bool, len(freshGMs))
	for _, fgm := range freshGMs {
		freshGMSet[fgm.mount] = true
	}

	remaining := len(confirmed)
	unmounted := 0
	for _, gm := range confirmed {
		if unmounted >= csiGlobalMountMaxUmountCycle {
			break
		}
		if !freshGMSet[gm.mount] {
			remaining--
			c.d.State.ClearBudget(csiGlobalMountMarkerPrefix + gm.key)
			continue
		}
		if ref, rerr := csiMountReferenced(gm, containerCSIRoot, freshSubs, activeInfo); rerr != nil {
			c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-freshgmmeta-"+gm.key,
				fmt.Sprintf("suspect: %s fresh inspect %s vol_data failed: %v — skip umount",
					wdeps.CheckCSIGlobalMount, gm.mount, rerr),
				csiGlobalMountLogCadence)
			continue
		} else if ref {
			c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-freshref-"+gm.key,
				fmt.Sprintf("suspect: %s skip umount %s — became referenced in fresh mountinfo",
					wdeps.CheckCSIGlobalMount, gm.mount),
				csiGlobalMountLogCadence)
			remaining--
			c.d.State.ClearBudget(csiGlobalMountMarkerPrefix + gm.key)
			continue
		}
		if holderPID, pinned := pinnedByFD[gm.mount]; pinned {
			c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-pinned-"+gm.key,
				fmt.Sprintf("suspect: %s skip umount %s — open fd held by pid=%d",
					wdeps.CheckCSIGlobalMount, gm.mount, holderPID),
				csiGlobalMountLogCadence)
			continue
		}
		cdKey := csiGlobalMountCooldownPrefix + gm.key
		// Spend cooldown atomically BEFORE exec so persistent umount failures
		// cannot trigger a 2m retry storm.
		if !c.d.State.RateTrySpend(cdKey, csiGlobalMountUnmountCooldown) {
			continue
		}
		unmounted++
		out, uerr := c.d.LazyUmount(ctx, gm.mount)
		if uerr != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: %s umount -l %s failed: %v (%s)",
				wdeps.CheckCSIGlobalMount, gm.mount, uerr, strings.TrimSpace(out)))
			continue
		}
		remaining--
		c.d.State.ClearBudget(csiGlobalMountMarkerPrefix + gm.key)
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: %s umount -l stale globalmount %s (driver=%s)",
			wdeps.CheckCSIGlobalMount, gm.mount, gm.driver))
		c.d.Actions.WithLabelValues(wdeps.CheckCSIGlobalMount, "umount").Inc()
	}

	c.setGauge(remaining)
	if remaining == 0 {
		c.d.State.ExitClearSuspect(latchdefs.LatchCSIStaleGlobalMount)
	}
	c.d.CycleResult(wdeps.CheckCSIGlobalMount, "ok")
}

func (c *CSIGlobalMountCheck) setGauge(n int) {
	if c.d.CSIGlobalMountStaleCount != nil {
		c.d.CSIGlobalMountStaleCount.Set(float64(n))
	}
}

func collectCSIMounts(entries []wdeps.MountEntry, hostCSIRoot, hostPodsDir string) ([]csiGlobalMount, []podSubMount) {
	seenGM := map[string]bool{}
	var gms []csiGlobalMount
	var subs []podSubMount
	podsPrefix := hostPodsDir + "/"
	csiPrefix := hostCSIRoot + "/"
	for _, ent := range entries {
		if !ent.HasMount {
			continue
		}
		mp := filepath.Clean(ent.Mountpoint)
		if rel, ok := strings.CutPrefix(mp, csiPrefix); ok {
			if mid, ok := strings.CutSuffix(rel, "/globalmount"); ok && mid != "" {
				if slash := strings.LastIndexByte(mid, '/'); slash > 0 && slash < len(mid)-1 {
					if !seenGM[mp] {
						seenGM[mp] = true
						sum := sha256.Sum256([]byte(mp))
						gms = append(gms, csiGlobalMount{
							mount:  mp,
							driver: mid[:slash],
							hash:   mid[slash+1:],
							source: ent.Source,
							key:    hex.EncodeToString(sum[:8]),
						})
					}
					continue
				}
			}
		}
		if rel, ok := strings.CutPrefix(mp, podsPrefix); ok {
			parts := strings.SplitN(rel, "/", 3)
			if len(parts) >= 3 && parts[0] != "" && (parts[1] == "volumes" || parts[1] == "volumeDevices") {
				isCSI := false
				pvName := ""
				if rest, ok := strings.CutPrefix(parts[2], "kubernetes.io~csi/"); ok {
					isCSI = true
					pvName, _, _ = strings.Cut(rest, "/")
				}
				subs = append(subs, podSubMount{
					uid:    parts[0],
					mount:  mp,
					source: ent.Source,
					pvName: pvName,
					isCSI:  isCSI,
				})
			}
		}
	}
	return gms, subs
}
