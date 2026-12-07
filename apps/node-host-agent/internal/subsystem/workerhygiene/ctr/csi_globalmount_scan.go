// csi_globalmount_scan.go — active CSI handle resolution, globalmount reference
// matching, and /proc/<pid>/{fd,cwd,root,maps} open-FD pinning scan split out
// of csi_globalmount.go.
package ctr

import (
	"bufio"
	"context"
	json "encoding/json/v2"
	"os"
	"path/filepath"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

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
	d *wdeps.Deps,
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
	pvcSnapOK := false
	pvSnapOK := false
	pvcSnapLoaded := false
	pvSnapLoaded := false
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
				if !pvcSnapLoaded && d != nil && e != nil && e.MemoPV {
					pvcSnapLoaded = true
					if pvcs, perr := d.CyclePVCs(ctx, e); perr == nil {
						pvcSnapOK = true
						for k := range pvcs {
							pvc := pvcs[k]
							pvcCache[pvc.Namespace+"/"+pvc.Name] = pvcLookupEntry{pvc: &pvc}
						}
					}
				}
				if !pvSnapLoaded && d != nil && e != nil && e.MemoPV {
					pvSnapLoaded = true
					if pvs, perr := d.CyclePVs(ctx, e); perr == nil {
						pvSnapOK = true
						for k := range pvs {
							pv := pvs[k]
							pvCache[pv.Name] = pvLookupEntry{pv: &pv}
						}
					}
				}
				resolved, isCSI := resolvePendingPVCHandle(
					ctx, client, p.Namespace, claimName, state.handles,
					pvcCache, pvCache, pvcSnapOK, pvSnapOK)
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
	pvcSnapOK, pvSnapOK bool,
) (resolved, isCSI bool) {
	if client == nil || namespace == "" || claimName == "" {
		return false, true
	}
	pvcKey := namespace + "/" + claimName
	pvcEnt, cached := pvcCache[pvcKey]
	if !cached {
		if pvcSnapOK {
			return false, true
		}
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
		if pvSnapOK {
			return false, true
		}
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
	fdSnap := c.d.CycleProcFDs(e)
	if !fdSnap.OK {
		return nil, true
	}
	var stats map[int]procfs.Stat
	if e != nil && e.StatsOnce != nil {
		stats = e.StatsOnce()
	}
	pinned := make(map[string]int, len(targets))
	inconclusive := fdSnap.NonGone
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
		if sok && len(st.Fields) > 0 && (st.Fields[0] == "Z" || st.Fields[0] == "X" || st.Fields[0] == "x") {
			continue
		}
		for _, fd := range fdSnap.ByPID[pid] {
			matchGlobalMountPath(fd.Target, targets, pid, pinned)
			if len(pinned) == len(targets) {
				return pinned, false
			}
		}
		for _, linkName := range []string{"cwd", "root"} {
			link, lerr := os.Readlink(c.d.Proc.File(pid, linkName))
			if lerr != nil {
				if !procfs.IsGone(lerr) {
					inconclusive = true
				}
				continue
			}
			matchGlobalMountPath(link, targets, pid, pinned)
			if len(pinned) == len(targets) {
				return pinned, false
			}
		}
		// Re-read live /proc/<pid>/stat immediately before opening maps so a
		// D-state process holding mm->mmap_lock cannot deadlock the cycle.
		liveSt, liveOK := c.d.Proc.Stat(pid)
		if !liveOK || len(liveSt.Fields) == 0 {
			if procfs.FileReadNonENOENT(c.d.Proc.File(pid, "stat")) {
				inconclusive = true
			}
			continue
		}
		switch liveSt.Fields[0] {
		case "D":
			inconclusive = true
			continue
		case "Z", "X", "x":
			continue
		}
		mapsFile, merr := os.Open(c.d.Proc.File(pid, "maps"))
		if merr != nil {
			if !procfs.IsGone(merr) {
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
		if serr := sc.Err(); serr != nil && !procfs.IsGone(serr) {
			inconclusive = true
		}
		_ = mapsFile.Close()
	}
	return pinned, inconclusive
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
