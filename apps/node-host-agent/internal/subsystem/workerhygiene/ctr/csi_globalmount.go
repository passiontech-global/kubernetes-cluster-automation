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
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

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

	activeInfo, activeErr := collectActiveCSIHandles(ctx, c.d.Cfg.PodsDir, c.d.Cfg.Client, e, tasks)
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
			fmt.Sprintf("suspect: %s /proc/<pid>/{fd,cwd,root,maps} scan inconclusive — unmount aborted",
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

type pvcLookupEntry struct {
	pvc *corev1.PersistentVolumeClaim
	err error
}

type pvLookupEntry struct {
	pv  *corev1.PersistentVolume
	err error
}

func collectActiveCSIHandles(
	ctx context.Context,
	podsDir string,
	client kubernetes.Interface,
	e *wdeps.CycleEnv,
	tasks map[string][]wdeps.CtrTask,
) (activeCSIState, error) {
	state := activeCSIState{
		handles:    map[string]bool{},
		subDrivers: map[string]string{},
	}
	pvcCache := map[string]pvcLookupEntry{}
	pvCache := map[string]pvLookupEntry{}
	activeUIDs := map[string]bool{}
	for i := range e.Pods {
		p := &e.Pods[i]
		activeUIDs[string(p.UID)] = true
		pendingPod := p.DeletionTimestamp == nil && p.Status.Phase == corev1.PodPending
		for j := range p.Spec.Volumes {
			v := &p.Spec.Volumes[j]
			if v.Name != "" {
				state.handles[v.Name] = true
			}
			if v.CSI != nil && v.CSI.VolumeAttributes["volumeHandle"] != "" {
				state.handles[v.CSI.VolumeAttributes["volumeHandle"]] = true
			}
			claimName := ""
			if v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName != "" {
				claimName = v.PersistentVolumeClaim.ClaimName
				state.handles[claimName] = true
			} else if v.Ephemeral != nil && p.Name != "" && v.Name != "" {
				claimName = p.Name + "-" + v.Name
				state.handles[claimName] = true
			}
			if pendingPod && (v.PersistentVolumeClaim != nil || v.Ephemeral != nil) {
				resolved, isCSI := resolvePendingPVCHandle(
					ctx, client, p.Namespace, claimName, state.handles, pvcCache, pvCache)
				if isCSI {
					state.hasPendingPVC = true
				}
				if !resolved {
					state.unresolvedPendingPVC = true
				}
			}
		}
	}
	for uid, ts := range tasks {
		if len(ts) > 0 {
			activeUIDs[uid] = true
		}
	}
	for uid := range activeUIDs {
		for _, volKind := range []string{"volumes", "volumeDevices"} {
			csiVolDir := filepath.Join(podsDir, uid, volKind, "kubernetes.io~csi")
			ents, err := os.ReadDir(csiVolDir)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return activeCSIState{}, err
			}
			for _, ent := range ents {
				if !ent.IsDir() {
					continue
				}
				state.handles[ent.Name()] = true
				vdPath := filepath.Join(csiVolDir, ent.Name(), "vol_data.json")
				raw, rerr := os.ReadFile(vdPath)
				if rerr != nil {
					if os.IsNotExist(rerr) {
						continue
					}
					return activeCSIState{}, rerr
				}
				var vd csiVolData
				if jerr := json.Unmarshal(raw, &vd); jerr != nil {
					return activeCSIState{}, jerr
				}
				if vd.VolumeHandle != "" {
					state.handles[vd.VolumeHandle] = true
				}
				if vd.SpecVolumeID != "" {
					state.handles[vd.SpecVolumeID] = true
				}
				if vd.DriverName != "" {
					state.subDrivers[uid+"/"+ent.Name()] = vd.DriverName
				}
			}
		}
	}
	return state, nil
}

// resolvePendingPVCHandle resolves a Pending pod's PVC/PV volume handle.
// It returns (resolved, isCSI): a Bound PV with pv.Spec.CSI == nil (e.g.,
// LocalPV/hostPath) is resolved as non-CSI so it neither aborts the scan
// nor shields unrelated stale CSI globalmounts. API errors, unbound claims,
// and CSI PVs missing VolumeHandle fail closed (resolved=false).
func resolvePendingPVCHandle(
	ctx context.Context,
	client kubernetes.Interface,
	namespace, claimName string,
	handles map[string]bool,
	pvcCache map[string]pvcLookupEntry,
	pvCache map[string]pvLookupEntry,
) (resolved, isCSI bool) {
	if client == nil || namespace == "" || claimName == "" {
		return false, true
	}
	pvcKey := namespace + "/" + claimName
	pvcEnt, cached := pvcCache[pvcKey]
	if !cached {
		pvc, err := client.CoreV1().PersistentVolumeClaims(namespace).Get(ctx, claimName, metav1.GetOptions{ResourceVersion: "0"})
		pvcEnt = pvcLookupEntry{pvc: pvc, err: err}
		pvcCache[pvcKey] = pvcEnt
	}
	if pvcEnt.err != nil || pvcEnt.pvc == nil || pvcEnt.pvc.Spec.VolumeName == "" {
		return false, true
	}
	pvName := pvcEnt.pvc.Spec.VolumeName
	handles[pvName] = true
	pvEnt, pvCached := pvCache[pvName]
	if !pvCached {
		pv, pvErr := client.CoreV1().PersistentVolumes().Get(ctx, pvName, metav1.GetOptions{ResourceVersion: "0"})
		pvEnt = pvLookupEntry{pv: pv, err: pvErr}
		pvCache[pvName] = pvEnt
	}
	if pvEnt.err != nil || pvEnt.pv == nil {
		return false, true
	}
	if pvEnt.pv.Spec.CSI == nil {
		return true, false
	}
	if pvEnt.pv.Spec.CSI.VolumeHandle == "" {
		return false, true
	}
	handles[pvEnt.pv.Spec.CSI.VolumeHandle] = true
	return true, true
}

func csiMountReferenced(gm csiGlobalMount, containerCSIRoot string, subs []podSubMount, active activeCSIState) (bool, error) {
	for _, sub := range subs {
		if gm.source != "" && sub.source == gm.source {
			if gm.source != "none" {
				return true, nil
			}
			if sub.isCSI {
				subDrv := active.subDrivers[sub.uid+"/"+sub.pvName]
				if subDrv == "" || gm.driver == "" || subDrv == gm.driver {
					return true, nil
				}
			}
		}
		if gm.hash != "" && (strings.Contains(sub.mount, gm.hash) || strings.Contains(sub.source, gm.hash)) {
			return true, nil
		}
	}
	if gm.hash != "" && active.handles[gm.hash] {
		return true, nil
	}
	vdPath := filepath.Join(containerCSIRoot, gm.driver, gm.hash, "vol_data.json")
	raw, err := os.ReadFile(vdPath)
	if err != nil {
		if os.IsNotExist(err) {
			// If a non-terminating Pending PVC/Ephemeral pod exists and globalmount
			// lacks vol_data.json, fail closed rather than clearing/unmounting.
			if active.hasPendingPVC {
				return true, nil
			}
			return false, nil
		}
		return false, err
	}
	var vd csiVolData
	if jerr := json.Unmarshal(raw, &vd); jerr != nil {
		return false, jerr
	}
	if (vd.VolumeHandle != "" && active.handles[vd.VolumeHandle]) ||
		(vd.SpecVolumeID != "" && active.handles[vd.SpecVolumeID]) {
		return true, nil
	}
	return false, nil
}

func (c *CSIGlobalMountCheck) openFDGlobalMountSet(e *wdeps.CycleEnv, targets []csiGlobalMount) (map[string]int, bool) {
	if len(targets) == 0 {
		return nil, false
	}
	pids, pidsOK := c.d.CyclePIDs(e)
	if !pidsOK {
		return nil, true
	}
	var stats map[int]procfs.Stat
	if e != nil && e.StatsOnce != nil {
		stats = e.StatsOnce()
	}
	pinned := make(map[string]int, len(targets))
	inconclusive := false
	scanBuf := make([]byte, 0, 64*1024)
	for _, pid := range pids {
		if len(pinned) == len(targets) {
			return pinned, false
		}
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
			if !isProcGoneErr(err) {
				inconclusive = true
			}
		} else {
			for _, fd := range fds {
				link, lerr := os.Readlink(filepath.Join(fdDir, fd.Name()))
				if lerr != nil {
					if !isProcGoneErr(lerr) {
						inconclusive = true
					}
					continue
				}
				matchGlobalMountPath(link, targets, pid, pinned)
				if len(pinned) == len(targets) {
					return pinned, false
				}
			}
		}
		for _, linkName := range []string{"cwd", "root"} {
			link, lerr := os.Readlink(c.d.Proc.File(pid, linkName))
			if lerr != nil {
				if !isProcGoneErr(lerr) {
					inconclusive = true
				}
				continue
			}
			matchGlobalMountPath(link, targets, pid, pinned)
			if len(pinned) == len(targets) {
				return pinned, false
			}
		}
		mapsFile, merr := os.Open(c.d.Proc.File(pid, "maps"))
		if merr != nil {
			if !isProcGoneErr(merr) {
				inconclusive = true
			}
			continue
		}
		sc := bufio.NewScanner(mapsFile)
		sc.Buffer(scanBuf, 1024*1024)
		for sc.Scan() {
			if path := parseProcMapsPath(sc.Text()); path != "" {
				matchGlobalMountPath(path, targets, pid, pinned)
				if len(pinned) == len(targets) {
					_ = mapsFile.Close()
					return pinned, false
				}
			}
		}
		if serr := sc.Err(); serr != nil && !isProcGoneErr(serr) {
			inconclusive = true
		}
		_ = mapsFile.Close()
	}
	return pinned, inconclusive
}

func isProcGoneErr(err error) bool {
	return os.IsNotExist(err) || errors.Is(err, syscall.ESRCH)
}

func matchGlobalMountPath(raw string, targets []csiGlobalMount, pid int, pinned map[string]int) {
	cleaned := filepath.Clean(strings.TrimSuffix(raw, " (deleted)"))
	if !strings.HasPrefix(cleaned, "/") {
		return
	}
	for _, gm := range targets {
		if cleaned == gm.mount || strings.HasPrefix(cleaned, gm.mount+"/") {
			if _, exists := pinned[gm.mount]; !exists {
				pinned[gm.mount] = pid
			}
		}
	}
}

func parseProcMapsPath(line string) string {
	i := 0
	n := len(line)
	for range 5 {
		for i < n && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= n {
			return ""
		}
		for i < n && line[i] != ' ' && line[i] != '\t' {
			i++
		}
	}
	for i < n && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= n {
		return ""
	}
	return strings.TrimRight(line[i:], "\r\n")
}
