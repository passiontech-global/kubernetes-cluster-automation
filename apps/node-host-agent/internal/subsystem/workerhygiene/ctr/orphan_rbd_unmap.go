// orphan_rbd_unmap.go — P2-2 guarded opt-in orphan kernel RBD unmap
// (wdeps.CheckOrphanRBDUnmap).
//
// Reuses the shared procfs RBD sysfs/mountinfo/pod-dir scanner while keeping
// hostmetrics/kernelfail strictly detect-only. Strictly opt-in (default OFF;
// requires WD_SIG_ORPHAN_RBD_UNMAP=on or NODE_HOST_AGENT_ORPHAN_RBD_UNMAP=true)
// and executes graceful `rbd unmap /dev/rbd<id>` (NEVER `--force`) ONLY when
// all 5 invariants are proven:
//  1. /sys/bus/rbd/devices/<id> aged >= 30m unmounted in /proc/1/mountinfo and
//     absent from active pod volume dirs across 3 consecutive hygiene cycles;
//  2. /sys/block/rbd<id>/holders/ (and partition holders/) is empty;
//  3. Zero open FDs referencing /dev/rbd<id> across /proc/*/fd (fail-closed
//     if FD scan is incomplete);
//  4. Live Kubernetes API confirm (fail-closed if !e.APIOK or query fails):
//     zero VolumeAttachment on this node maps to that RBD image/PV;
//  5. Cap at 2 unmaps/cycle, 30m cooldown, respect HoldLocalAction; log
//     ACTION: only after `rbd unmap` succeeds.
package ctr

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	orphanRBDUnmapSigName      = "orphan-rbd-unmap"
	orphanRBDMinAge            = 30 * time.Minute
	orphanRBDConfirmCycles     = 3
	orphanRBDUnmapCooldown     = 30 * time.Minute
	orphanRBDMaxUnmapsPerCycle = 2
	orphanRBDUnmapTimeout      = 15 * time.Second
	orphanRBDLogCadence        = 30 * time.Minute
	orphanRBDMarkerPrefix      = "orphan-rbd-unmap-"
	orphanRBDCooldownPrefix    = "last-orphan-rbd-unmap-"
)

// OrphanRBDUnmapCheck detects aged orphan kernel RBD mappings and performs
// guarded opt-in graceful `rbd unmap` when all 5 safety invariants pass.
type OrphanRBDUnmapCheck struct {
	d      *wdeps.Deps
	streak map[string]int
}

// Name returns the check label / WD_SIG key.
func (c *OrphanRBDUnmapCheck) Name() string { return wdeps.CheckOrphanRBDUnmap }

// Run executes one orphan-rbd-unmap round.
func (c *OrphanRBDUnmapCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckOrphanRBDUnmap) {
		return
	}
	c.d.State.PruneExpiredBudgets(orphanRBDCooldownPrefix, orphanRBDUnmapCooldown)

	devIDs, idsOK, idsErr := procfs.ListRBDDeviceIDs(c.d.Cfg.Ctr.SysRBDDevicesDir)
	if !idsOK {
		c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-sysfs",
			fmt.Sprintf("suspect: %s read %s failed: %v — scan skipped",
				wdeps.CheckOrphanRBDUnmap, c.d.Cfg.Ctr.SysRBDDevicesDir, idsErr),
			orphanRBDLogCadence)
		c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "abort")
		return
	}
	if len(devIDs) == 0 {
		c.streak = nil
		c.d.State.PruneMarkers(orphanRBDMarkerPrefix, nil)
		c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "ok")
		return
	}

	miData, miErr := c.d.ReadMountinfo(e)
	if miErr != nil {
		c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-mountinfo",
			fmt.Sprintf("suspect: %s read %s failed: %v — scan skipped",
				wdeps.CheckOrphanRBDUnmap, c.d.Cfg.MountinfoFile, miErr),
			orphanRBDLogCadence)
		c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "abort")
		return
	}

	referenced, refOK := procfs.CollectReferencedRBDDevicesFromBytes(
		c.d.Cfg.Ctr.SysRBDDevicesDir, miData, c.d.Cfg.PodsDir, devIDs)
	if !refOK {
		c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-podsdir",
			fmt.Sprintf("suspect: %s read %s failed — fail closed",
				wdeps.CheckOrphanRBDUnmap, c.d.Cfg.PodsDir),
			orphanRBDLogCadence)
		c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "abort")
		return
	}

	if c.streak == nil {
		c.streak = map[string]int{}
	}
	seen := make(map[string]bool, len(devIDs))
	var candidates []string
	for _, id := range devIDs {
		if referenced[id] {
			delete(c.streak, id)
			c.d.State.ClearBudget(orphanRBDMarkerPrefix + id)
			continue
		}
		seen[id] = true
		first, aged := c.d.State.ConfirmMarker(orphanRBDMarkerPrefix+id, orphanRBDMinAge)
		c.streak[id]++
		if first {
			c.d.State.AppendLog(fmt.Sprintf(
				"%s: candidate /dev/rbd%s unmounted and unreferenced — confirm in %dm and %d cycles",
				wdeps.CheckOrphanRBDUnmap, id, int(orphanRBDMinAge.Minutes()), orphanRBDConfirmCycles))
			continue
		}
		if !aged || c.streak[id] < orphanRBDConfirmCycles {
			continue
		}
		candidates = append(candidates, id)
	}
	for id := range c.streak {
		if !seen[id] {
			delete(c.streak, id)
		}
	}
	c.d.State.PruneMarkers(orphanRBDMarkerPrefix, func(id string) bool { return seen[id] })

	if len(candidates) == 0 {
		c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "ok")
		return
	}

	if !c.unmapEnabled() {
		c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-optin",
			fmt.Sprintf("suspect: %s detected %d aged orphan RBD device(s) (sample=/dev/rbd%s) — opt-in unmap disabled",
				wdeps.CheckOrphanRBDUnmap, len(candidates), candidates[0]),
			orphanRBDLogCadence)
		c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "ok")
		return
	}

	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-held",
			fmt.Sprintf("suspect: %s unmap held — cluster maintenance in progress", wdeps.CheckOrphanRBDUnmap),
			orphanRBDLogCadence)
		c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "ok")
		return
	}

	// Invariant 4: Live Kubernetes API confirm (fail-closed if unavailable).
	if e == nil || !e.APIOK || c.d.Cfg.NodeName == "" || c.d.Cfg.Seams.Probe.NodeVolumeAttachmentsFn == nil {
		c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-api",
			fmt.Sprintf("suspect: %s Kubernetes API inconclusive — fail closed, unmap aborted",
				wdeps.CheckOrphanRBDUnmap),
			orphanRBDLogCadence)
		c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "abort")
		return
	}
	vaSnap, vaOK := c.loadNodeVolumeAttachments(ctx)
	if !vaOK {
		c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "abort")
		return
	}

	// Invariant 3: Zero open FDs referencing /dev/rbd<id> across /proc/*/fd (fail-closed, uncached).
	fdSnap := c.d.FreshProcFDs(e)
	if !fdSnap.OK || fdSnap.NonGone {
		c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-fdscan",
			fmt.Sprintf("suspect: %s /proc/*/fd scan incomplete — fail closed, unmap aborted",
				wdeps.CheckOrphanRBDUnmap),
			orphanRBDLogCadence)
		c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "abort")
		return
	}

	if c.d.Cfg.Seams.Host.HostExecFn == nil {
		c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-nohx",
			fmt.Sprintf("suspect: %s hostexec seam nil — skip unmap", wdeps.CheckOrphanRBDUnmap),
			orphanRBDLogCadence)
		c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "ok")
		return
	}

	// Re-verify uncached mountinfo + podsDir immediately before rbd unmap (fail closed on error or 0-entry mountinfo).
	freshMI, _, ferr := c.d.FreshMountinfoRaw()
	if ferr != nil {
		c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-freshmountinfo",
			fmt.Sprintf("suspect: %s fresh mountinfo read %s failed before unmap: %v — fail closed",
				wdeps.CheckOrphanRBDUnmap, c.d.Cfg.MountinfoFile, ferr),
			orphanRBDLogCadence)
		c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "abort")
		return
	}
	freshReferenced, freshRefOK := procfs.CollectReferencedRBDDevicesFromBytes(
		c.d.Cfg.Ctr.SysRBDDevicesDir, freshMI, c.d.Cfg.PodsDir, candidates)
	if !freshRefOK {
		c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-freshpodsdir",
			fmt.Sprintf("suspect: %s fresh pod/mountinfo scan failed — fail closed, unmap aborted",
				wdeps.CheckOrphanRBDUnmap),
			orphanRBDLogCadence)
		c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "abort")
		return
	}

	unmapped := 0
	for _, id := range candidates {
		if unmapped >= orphanRBDMaxUnmapsPerCycle {
			break
		}
		if freshReferenced[id] {
			c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-freshref-"+id,
				fmt.Sprintf("suspect: %s skip /dev/rbd%s — became referenced in fresh mountinfo/pods",
					wdeps.CheckOrphanRBDUnmap, id),
				orphanRBDLogCadence)
			delete(c.streak, id)
			c.d.State.ClearBudget(orphanRBDMarkerPrefix + id)
			continue
		}
		cdKey := orphanRBDCooldownPrefix + id
		if !c.d.State.RateOK(cdKey, orphanRBDUnmapCooldown) {
			continue
		}
		// Invariant 2: /sys/block/rbd<id>/holders/ must exist and be empty.
		if holdersReason := rbdHoldersBlocking(c.d.Cfg.Wave3.SysBlockDir, id); holdersReason != "" {
			c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-holders-"+id,
				fmt.Sprintf("suspect: %s skip /dev/rbd%s — %s",
					wdeps.CheckOrphanRBDUnmap, id, holdersReason),
				orphanRBDLogCadence)
			continue
		}
		// Invariant 3: zero open FDs referencing /dev/rbd<id>.
		if holderPID, pinned := rbdPinnedByOpenFD(fdSnap, id); pinned {
			c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-openfd-"+id,
				fmt.Sprintf("suspect: %s skip /dev/rbd%s — open FD held by pid=%d",
					wdeps.CheckOrphanRBDUnmap, id, holderPID),
				orphanRBDLogCadence)
			continue
		}
		// Invariant 4: zero VolumeAttachment on this node maps to this RBD image/PV.
		rbdName := procfs.ReadTrimmedSysfs(filepath.Join(c.d.Cfg.Ctr.SysRBDDevicesDir, id, "name"))
		rbdPool := procfs.ReadTrimmedSysfs(filepath.Join(c.d.Cfg.Ctr.SysRBDDevicesDir, id, "pool"))
		if vaReason := vaSnap.matchReason(rbdName, rbdPool); vaReason != "" {
			c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-va-"+id,
				fmt.Sprintf("suspect: %s skip /dev/rbd%s — %s",
					wdeps.CheckOrphanRBDUnmap, id, vaReason),
				orphanRBDLogCadence)
			continue
		}
		// Spend cooldown atomically BEFORE exec so persistent failures cannot
		// trigger a 2m retry storm.
		if !c.d.State.RateTrySpend(cdKey, orphanRBDUnmapCooldown) {
			continue
		}
		unmapped++
		devPath := "/dev/rbd" + id
		out, uerr := c.d.Cfg.Seams.Host.HostExecFn(ctx, orphanRBDUnmapTimeout, "rbd", "unmap", devPath)
		if uerr != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: %s rbd unmap %s failed: %v (%s)",
				wdeps.CheckOrphanRBDUnmap, devPath, uerr, strings.TrimSpace(out)))
			continue
		}

		c.d.State.ClearBudget(orphanRBDMarkerPrefix + id)
		delete(c.streak, id)
		c.d.Actions.WithLabelValues(wdeps.CheckOrphanRBDUnmap, "unmap").Inc()
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: %s rbd unmap %s (image=%s pool=%s)",
			wdeps.CheckOrphanRBDUnmap, devPath, rbdName, rbdPool))
	}

	c.d.CycleResult(wdeps.CheckOrphanRBDUnmap, "ok")
}

func (c *OrphanRBDUnmapCheck) unmapEnabled() bool {
	return c.d.Cfg.Watchdog.OptInActive(
		orphanRBDUnmapSigName,
		c.d.Cfg.Ctr.OrphanRBDUnmapEnabled,
	)
}

func rbdHoldersBlocking(sysBlockDir, id string) string {
	if sysBlockDir == "" {
		return "sys/block dir unset (fail closed)"
	}
	devDir := filepath.Join(sysBlockDir, "rbd"+id)
	holdersDir := filepath.Join(devDir, "holders")
	ents, err := os.ReadDir(holdersDir)
	if err != nil {
		return fmt.Sprintf("read %s failed: %v (fail closed)", holdersDir, err)
	}
	if len(ents) > 0 {
		return fmt.Sprintf("non-empty holders (%s)", ents[0].Name())
	}
	// Also verify any partition subdirectories (rbd<id>p*) have empty holders/.
	devEnts, derr := os.ReadDir(devDir)
	if derr != nil && !os.IsNotExist(derr) {
		return fmt.Sprintf("read %s failed: %v (fail closed)", devDir, derr)
	}
	partPrefix := "rbd" + id + "p"
	for _, de := range devEnts {
		if !de.IsDir() || !strings.HasPrefix(de.Name(), partPrefix) {
			continue
		}
		pHolders := filepath.Join(devDir, de.Name(), "holders")
		pEnts, perr := os.ReadDir(pHolders)
		if perr != nil {
			if os.IsNotExist(perr) {
				continue
			}
			return fmt.Sprintf("read %s failed: %v (fail closed)", pHolders, perr)
		}
		if len(pEnts) > 0 {
			return fmt.Sprintf("non-empty partition holders %s (%s)", de.Name(), pEnts[0].Name())
		}
	}
	return ""
}

func rbdPinnedByOpenFD(snap wdeps.ProcFDSnapshot, id string) (int, bool) {
	for pid, entries := range snap.ByPID {
		for _, ent := range entries {
			target := strings.TrimSuffix(ent.Target, " (deleted)")
			if procfs.MatchesRBDDeviceRef(target, id) {
				return pid, true
			}
		}
	}
	return 0, false
}

type nodeVASnapshot struct {
	vas          []storagev1.VolumeAttachment
	pvs          map[string]*corev1.PersistentVolume
	unresolvedPV string
}

func (c *OrphanRBDUnmapCheck) loadNodeVolumeAttachments(ctx context.Context) (nodeVASnapshot, bool) {
	vas, err := c.d.Cfg.Seams.Probe.NodeVolumeAttachmentsFn(ctx, c.d.Cfg.NodeName)
	if err != nil {
		c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-valist",
			fmt.Sprintf("suspect: %s live VolumeAttachment list failed: %v — fail closed",
				wdeps.CheckOrphanRBDUnmap, err),
			orphanRBDLogCadence)
		return nodeVASnapshot{}, false
	}

	snap := nodeVASnapshot{
		pvs: map[string]*corev1.PersistentVolume{},
	}
	for i := range vas {
		va := vas[i]
		if va.Spec.NodeName != c.d.Cfg.NodeName {
			continue
		}
		snap.vas = append(snap.vas, va)
		if va.Spec.Source.PersistentVolumeName != nil && *va.Spec.Source.PersistentVolumeName != "" {
			pvName := *va.Spec.Source.PersistentVolumeName
			if _, seen := snap.pvs[pvName]; seen {
				continue
			}
			if c.d.Cfg.Client == nil {
				c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-pvclient",
					fmt.Sprintf("suspect: %s live PV lookup unavailable for VolumeAttachment %s — fail closed",
						wdeps.CheckOrphanRBDUnmap, va.Name),
					orphanRBDLogCadence)
				return nodeVASnapshot{}, false
			}
			pv, pvErr := c.d.Cfg.Client.CoreV1().PersistentVolumes().Get(ctx, pvName, metav1.GetOptions{})
			if pvErr != nil {
				if apierrors.IsNotFound(pvErr) {
					if snap.unresolvedPV == "" {
						snap.unresolvedPV = fmt.Sprintf("VolumeAttachment %s references missing PV %s", va.Name, pvName)
					}
					snap.pvs[pvName] = nil
					continue
				}
				c.d.State.SuspectLog(wdeps.CheckOrphanRBDUnmap+"-pvget",
					fmt.Sprintf("suspect: %s live PV %s get failed: %v — fail closed",
						wdeps.CheckOrphanRBDUnmap, pvName, pvErr),
					orphanRBDLogCadence)
				return nodeVASnapshot{}, false
			}
			snap.pvs[pvName] = pv
		}
	}
	return snap, true
}

func (s nodeVASnapshot) matchReason(rbdName, rbdPool string) string {
	if len(s.vas) == 0 {
		return ""
	}
	if rbdName == "" {
		return fmt.Sprintf("sysfs image name empty while %d VolumeAttachment(s) exist on node (fail closed)", len(s.vas))
	}
	if s.unresolvedPV != "" {
		return s.unresolvedPV + " (fail closed)"
	}
	for i := range s.vas {
		va := &s.vas[i]
		if va.Spec.Source.PersistentVolumeName != nil {
			pvName := *va.Spec.Source.PersistentVolumeName
			if pvName == rbdName {
				return fmt.Sprintf("VolumeAttachment %s PV=%s matches RBD image", va.Name, pvName)
			}
			if pv := s.pvs[pvName]; pv != nil && pvMatchesRBD(pv, rbdName, rbdPool) {
				return fmt.Sprintf("VolumeAttachment %s PV=%s maps to RBD image %s", va.Name, pv.Name, rbdName)
			}
		}
		if inline := va.Spec.Source.InlineVolumeSpec; inline != nil {
			if inline.RBD != nil && inline.RBD.RBDImage == rbdName &&
				(rbdPool == "" || inline.RBD.RBDPool == "" || inline.RBD.RBDPool == rbdPool) {
				return fmt.Sprintf("VolumeAttachment %s inline RBD matches %s", va.Name, rbdName)
			}
			if inline.CSI != nil && csiAttrsMatchRBD(inline.CSI.VolumeHandle, inline.CSI.VolumeAttributes, rbdName, rbdPool) {
				return fmt.Sprintf("VolumeAttachment %s inline CSI matches %s", va.Name, rbdName)
			}
		}
		for _, v := range va.Status.AttachmentMetadata {
			if rbdHandleMatchesName(v, rbdName) {
				return fmt.Sprintf("VolumeAttachment %s attachmentMetadata matches %s", va.Name, rbdName)
			}
		}
	}
	return ""
}

func pvMatchesRBD(pv *corev1.PersistentVolume, rbdName, rbdPool string) bool {
	if pv.Spec.RBD != nil && pv.Spec.RBD.RBDImage == rbdName &&
		(rbdPool == "" || pv.Spec.RBD.RBDPool == "" || pv.Spec.RBD.RBDPool == rbdPool) {
		return true
	}
	if pv.Spec.CSI != nil && csiAttrsMatchRBD(pv.Spec.CSI.VolumeHandle, pv.Spec.CSI.VolumeAttributes, rbdName, rbdPool) {
		return true
	}
	return false
}

func csiAttrsMatchRBD(handle string, attrs map[string]string, rbdName, rbdPool string) bool {
	if pool := attrs["pool"]; pool != "" && rbdPool != "" && pool != rbdPool {
		return false
	}
	if img := attrs["imageName"]; img != "" && img == rbdName {
		return true
	}
	return rbdHandleMatchesName(handle, rbdName)
}

func rbdHandleMatchesName(handle, rbdName string) bool {
	if handle == "" || rbdName == "" {
		return false
	}
	if handle == rbdName {
		return true
	}
	// Ceph-CSI names RBD images "csi-vol-<uuid>" while PV VolumeHandle ends with "-<uuid>".
	if uuid, ok := strings.CutPrefix(rbdName, "csi-vol-"); ok && uuid != "" {
		if handle == uuid || strings.HasSuffix(handle, "-"+uuid) {
			return true
		}
	}
	return false
}
