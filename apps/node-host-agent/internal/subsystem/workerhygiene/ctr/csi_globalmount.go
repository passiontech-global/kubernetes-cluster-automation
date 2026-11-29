// csi_globalmount.go — Wave-8 L1 CSIStaleGlobalMount detector and opt-in
// globalmount reaper (wdeps.CheckCSIGlobalMount, latchdefs.LatchCSIStaleGlobalMount).
//
// Scans /proc/1/mountinfo for CSI plugin globalmounts
// (<kubelet>/plugins/kubernetes.io/csi/<driver>/<hash>/globalmount),
// verifies fail-closed against conclusive apiserver pods (e.APIOK),
// complete containerd task map (TasksOnce), pod volume sub-mounts, and
// a 30m ConfirmMarker window, then enters/exits LatchCSIStaleGlobalMount.
// When NODE_HOST_AGENT_CSI_GLOBALMOUNT_UNMOUNT_ENABLED=true, additionally
// verifies 0 open FDs across /proc/<pid>/fd, 0 pod sub-mounts, maintenance
// gate (!HoldLocalAction), per-mount cooldown, and per-cycle cap before
// issuing `umount -l` inside the host mount namespace.
package ctr

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	csiGlobalMountConfirmAge      = 30 * time.Minute
	csiGlobalMountMarkerPrefix    = "csi-gm-"
	csiGlobalMountCooldownPrefix  = "last-csi-gm-umount-"
	csiGlobalMountUnmountCooldown = 10 * time.Minute
	csiGlobalMountMaxUmountCycle  = 3
	csiGlobalMountLogCadence      = 30 * time.Minute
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

	activeHandles, activeErr := collectActiveCSIHandles(c.d.Cfg.PodsDir, e, tasks)
	if activeErr != nil {
		c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-voldata",
			fmt.Sprintf("suspect: %s read active pod CSI vol_data failed: %v — fail closed",
				wdeps.CheckCSIGlobalMount, activeErr),
			csiGlobalMountLogCadence)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "abort")
		return
	}

	seen := make(map[string]bool, len(globalMounts))
	var confirmed []csiGlobalMount
	for _, gm := range globalMounts {
		ref, rerr := csiMountReferenced(gm, containerCSIRoot, podSubs, activeHandles)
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
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "ok")
		return
	}

	pinnedByFD, fdInconclusive := c.openFDGlobalMountSet(e, confirmed)
	if fdInconclusive {
		c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-fdscan",
			fmt.Sprintf("suspect: %s /proc/<pid>/fd scan inconclusive — unmount aborted",
				wdeps.CheckCSIGlobalMount),
			csiGlobalMountLogCadence)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "abort")
		return
	}

	if c.d.HoldLocalAction(ctx) {
		c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-held",
			fmt.Sprintf("suspect: %s unmount held — cluster maintenance in progress",
				wdeps.CheckCSIGlobalMount),
			csiGlobalMountLogCadence)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "ok")
		return
	}

	if c.d.Cfg.Systemd == nil {
		c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-nosd",
			fmt.Sprintf("suspect: %s stale globalmount confirmed but no systemd client — skip umount",
				wdeps.CheckCSIGlobalMount),
			csiGlobalMountLogCadence)
		c.d.CycleResult(wdeps.CheckCSIGlobalMount, "ok")
		return
	}

	remaining := len(confirmed)
	unmounted := 0
	for _, gm := range confirmed {
		if unmounted >= csiGlobalMountMaxUmountCycle {
			break
		}
		if holderPID, pinned := pinnedByFD[gm.mount]; pinned {
			c.d.State.SuspectLog(wdeps.CheckCSIGlobalMount+"-pinned-"+gm.key,
				fmt.Sprintf("suspect: %s skip umount %s — open fd held by pid=%d",
					wdeps.CheckCSIGlobalMount, gm.mount, holderPID),
				csiGlobalMountLogCadence)
			continue
		}
		cdKey := csiGlobalMountCooldownPrefix + gm.key
		if !c.d.State.RateOK(cdKey, csiGlobalMountUnmountCooldown) {
			continue
		}
		out, uerr := c.d.Cfg.Systemd.Exec(ctx, "umount", "-l", gm.mount)
		if uerr != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: %s umount -l %s failed: %v (%s)",
				wdeps.CheckCSIGlobalMount, gm.mount, uerr, strings.TrimSpace(out)))
			continue
		}
		unmounted++
		remaining--
		c.d.State.RateSpend(cdKey)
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
			if len(parts) >= 3 && parts[0] != "" && strings.HasPrefix(parts[1], "volumes") {
				subs = append(subs, podSubMount{
					uid:    parts[0],
					mount:  mp,
					source: ent.Source,
				})
			}
		}
	}
	return gms, subs
}

func collectActiveCSIHandles(podsDir string, e *wdeps.CycleEnv, tasks map[string][]wdeps.CtrTask) (map[string]bool, error) {
	handles := map[string]bool{}
	activeUIDs := map[string]bool{}
	for i := range e.Pods {
		p := &e.Pods[i]
		activeUIDs[string(p.UID)] = true
		for j := range p.Spec.Volumes {
			v := &p.Spec.Volumes[j]
			if v.Name != "" {
				handles[v.Name] = true
			}
			if v.CSI != nil && v.CSI.VolumeAttributes["volumeHandle"] != "" {
				handles[v.CSI.VolumeAttributes["volumeHandle"]] = true
			}
			if v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName != "" {
				handles[v.PersistentVolumeClaim.ClaimName] = true
			}
		}
	}
	for uid, ts := range tasks {
		if len(ts) > 0 {
			activeUIDs[uid] = true
		}
	}
	for uid := range activeUIDs {
		csiVolDir := filepath.Join(podsDir, uid, "volumes", "kubernetes.io~csi")
		ents, err := os.ReadDir(csiVolDir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, ent := range ents {
			if !ent.IsDir() {
				continue
			}
			vdPath := filepath.Join(csiVolDir, ent.Name(), "vol_data.json")
			raw, rerr := os.ReadFile(vdPath)
			if rerr != nil {
				if os.IsNotExist(rerr) {
					continue
				}
				return nil, rerr
			}
			var vd csiVolData
			if jerr := json.Unmarshal(raw, &vd); jerr != nil {
				return nil, jerr
			}
			if vd.VolumeHandle != "" {
				handles[vd.VolumeHandle] = true
			}
			if vd.SpecVolumeID != "" {
				handles[vd.SpecVolumeID] = true
			}
			handles[ent.Name()] = true
		}
	}
	return handles, nil
}

func csiMountReferenced(gm csiGlobalMount, containerCSIRoot string, subs []podSubMount, activeHandles map[string]bool) (bool, error) {
	for _, sub := range subs {
		if gm.source != "" && gm.source != "none" && sub.source == gm.source {
			return true, nil
		}
		if gm.hash != "" && (strings.Contains(sub.mount, gm.hash) || strings.Contains(sub.source, gm.hash)) {
			return true, nil
		}
	}
	if gm.hash != "" && activeHandles[gm.hash] {
		return true, nil
	}
	vdPath := filepath.Join(containerCSIRoot, gm.driver, gm.hash, "vol_data.json")
	raw, err := os.ReadFile(vdPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	var vd csiVolData
	if jerr := json.Unmarshal(raw, &vd); jerr != nil {
		return false, jerr
	}
	if (vd.VolumeHandle != "" && activeHandles[vd.VolumeHandle]) ||
		(vd.SpecVolumeID != "" && activeHandles[vd.SpecVolumeID]) {
		return true, nil
	}
	return false, nil
}

func (c *CSIGlobalMountCheck) openFDGlobalMountSet(e *wdeps.CycleEnv, targets []csiGlobalMount) (map[string]int, bool) {
	pids, pidsOK := c.d.CyclePIDs(e)
	if !pidsOK {
		return nil, true
	}
	var stats map[int]procfs.Stat
	if e != nil && e.StatsOnce != nil {
		stats = e.StatsOnce()
	}
	pinned := map[string]int{}
	inconclusive := false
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
		if sok && len(st.Fields) > 0 && (st.Fields[0] == "X" || st.Fields[0] == "x") {
			continue
		}
		fdDir := c.d.Proc.File(pid, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			if !os.IsNotExist(err) {
				inconclusive = true
			}
			continue
		}
		for _, fd := range fds {
			link, lerr := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if lerr != nil {
				if !os.IsNotExist(lerr) {
					inconclusive = true
				}
				continue
			}
			cleanLink := filepath.Clean(strings.TrimSuffix(link, " (deleted)"))
			for _, gm := range targets {
				if cleanLink == gm.mount || strings.HasPrefix(cleanLink, gm.mount+"/") {
					if _, exists := pinned[gm.mount]; !exists {
						pinned[gm.mount] = pid
					}
				}
			}
		}
	}
	return pinned, inconclusive
}
