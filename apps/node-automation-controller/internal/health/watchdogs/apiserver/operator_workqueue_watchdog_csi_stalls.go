// operator_workqueue_watchdog_csi_stalls.go — CSI stalled VolumeAttachment,
// Pending PVC, Resize PVC, and VolumeSnapshot object detectors and class
// indexers for operator-workqueue-watchdog's CSI sidecar leader watchdog.
package apiserver

import (
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func (p *operatorWorkqueueCheck) csiStalledVolumeAttachments(
	now time.Time,
	entry csiLeaseEntry,
	vas []storagev1.VolumeAttachment,
	liveObjFSKeys map[string]bool,
) []csiStalledItem {
	var out []csiStalledItem
	for i := range vas {
		va := &vas[i]
		if va.DeletionTimestamp != nil || va.Status.Attached {
			continue
		}
		if !csiDriverMatchesLease(va.Spec.Attacher, entry.suffix) {
			continue
		}
		fsKey := "csi/va/" + va.Name
		if !p.csiObjectStalledAtLeast(fsKey, va.CreationTimestamp.Time, now, csiObjectStallMinAge, liveObjFSKeys) {
			continue
		}
		sig := va.ResourceVersion + "|attached=false"
		out = append(out, csiStalledItem{
			objKey: "va/" + va.Name,
			sig:    sig,
			reason: csiReasonAttacherStalled,
			desc:   fmt.Sprintf("VolumeAttachment %s attached=false (attacher=%s)", va.Name, va.Spec.Attacher),
			regarding: corev1.ObjectReference{
				APIVersion: "storage.k8s.io/v1",
				Kind:       "VolumeAttachment",
				Name:       va.Name,
				UID:        va.UID,
			},
		})
	}
	return out
}

func (p *operatorWorkqueueCheck) csiStalledPendingPVCs(
	now time.Time,
	entry csiLeaseEntry,
	pvcs []corev1.PersistentVolumeClaim,
	scByName map[string]*storagev1.StorageClass,
	defaultSC *storagev1.StorageClass,
	liveObjFSKeys map[string]bool,
) []csiStalledItem {
	var out []csiStalledItem
	for i := range pvcs {
		pvc := &pvcs[i]
		if pvc.DeletionTimestamp != nil || pvc.Status.Phase != corev1.ClaimPending || pvc.Spec.VolumeName != "" {
			continue
		}
		sc := resolvePVCStorageClass(pvc, scByName, defaultSC)
		if sc == nil {
			continue
		}
		if sc.VolumeBindingMode != nil && *sc.VolumeBindingMode == storagev1.VolumeBindingWaitForFirstConsumer {
			continue
		}
		if !csiDriverMatchesLease(sc.Provisioner, entry.suffix) {
			continue
		}
		fsKey := "csi/pvc-pending/" + pvc.Namespace + "/" + pvc.Name
		if !p.csiObjectStalledAtLeast(fsKey, pvc.CreationTimestamp.Time, now, csiObjectStallMinAge, liveObjFSKeys) {
			continue
		}
		sig := pvc.ResourceVersion + "|phase=Pending"
		out = append(out, csiStalledItem{
			objKey: "pvc-pending/" + pvc.Namespace + "/" + pvc.Name,
			sig:    sig,
			reason: csiReasonProvPVCPending,
			desc:   fmt.Sprintf("PVC %s/%s Pending (non-WFFC)", pvc.Namespace, pvc.Name),
			regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "PersistentVolumeClaim",
				Namespace:  pvc.Namespace,
				Name:       pvc.Name,
				UID:        pvc.UID,
			},
		})
	}
	return out
}

func (p *operatorWorkqueueCheck) csiStalledResizePVCs(
	now time.Time,
	entry csiLeaseEntry,
	pvcs []corev1.PersistentVolumeClaim,
	scByName map[string]*storagev1.StorageClass,
	defaultSC *storagev1.StorageClass,
	liveObjFSKeys map[string]bool,
) []csiStalledItem {
	var out []csiStalledItem
	for i := range pvcs {
		pvc := &pvcs[i]
		if pvc.DeletionTimestamp != nil || pvc.Status.Phase != corev1.ClaimBound {
			continue
		}
		resizingSince, isResizing := pvcResizePendingSince(pvc)
		if !isResizing {
			continue
		}
		sc := resolvePVCStorageClass(pvc, scByName, defaultSC)
		if sc == nil || !csiDriverMatchesLease(sc.Provisioner, entry.suffix) {
			continue
		}
		fsKey := "csi/pvc-resize/" + pvc.Namespace + "/" + pvc.Name
		if !p.csiObjectStalledAtLeast(fsKey, resizingSince, now, csiObjectStallMinAge, liveObjFSKeys) {
			continue
		}
		req := pvc.Spec.Resources.Requests[corev1.ResourceStorage]
		capQ := pvc.Status.Capacity[corev1.ResourceStorage]
		sig := fmt.Sprintf("%s|req=%s|cap=%s", pvc.ResourceVersion, req.String(), capQ.String())
		out = append(out, csiStalledItem{
			objKey: "pvc-resize/" + pvc.Namespace + "/" + pvc.Name,
			sig:    sig,
			reason: csiReasonResizerStalled,
			desc:   fmt.Sprintf("PVC %s/%s resize pending (req=%s cap=%s)", pvc.Namespace, pvc.Name, req.String(), capQ.String()),
			regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "PersistentVolumeClaim",
				Namespace:  pvc.Namespace,
				Name:       pvc.Name,
				UID:        pvc.UID,
			},
		})
	}
	return out
}

func (p *operatorWorkqueueCheck) csiStalledSnapshots(
	now time.Time,
	entry csiLeaseEntry,
	snaps []unstructured.Unstructured,
	vscDriverByName map[string]string,
	defaultVSCDriver string,
	vsContentDriverByName map[string]string,
	liveObjFSKeys map[string]bool,
) []csiStalledItem {
	var out []csiStalledItem
	for i := range snaps {
		vs := &snaps[i]
		if vs.GetDeletionTimestamp() != nil {
			continue
		}
		ready, found, _ := unstructured.NestedBool(vs.Object, "status", "readyToUse")
		if found && ready {
			continue
		}
		driver := resolveVolumeSnapshotDriver(vs, vscDriverByName, defaultVSCDriver, vsContentDriverByName)
		if !csiDriverMatchesLease(driver, entry.suffix) {
			continue
		}
		fsKey := "csi/vs/" + vs.GetNamespace() + "/" + vs.GetName()
		if !p.csiObjectStalledAtLeast(fsKey, vs.GetCreationTimestamp().Time, now, csiSnapshotStallMinAge, liveObjFSKeys) {
			continue
		}
		sig := vs.GetResourceVersion() + "|readyToUse=false"
		out = append(out, csiStalledItem{
			objKey: "vs/" + vs.GetNamespace() + "/" + vs.GetName(),
			sig:    sig,
			reason: csiReasonSnapshotStalled,
			desc:   fmt.Sprintf("VolumeSnapshot %s/%s readyToUse!=true (driver=%s)", vs.GetNamespace(), vs.GetName(), driver),
			regarding: corev1.ObjectReference{
				APIVersion: "snapshot.storage.k8s.io/v1",
				Kind:       "VolumeSnapshot",
				Namespace:  vs.GetNamespace(),
				Name:       vs.GetName(),
				UID:        vs.GetUID(),
			},
		})
	}
	return out
}

func indexCSIVolumeSnapshotClasses(vscs []unstructured.Unstructured) (map[string]string, string) {
	byName := make(map[string]string, len(vscs))
	var defDriver string
	for i := range vscs {
		vsc := &vscs[i]
		driver, _, _ := unstructured.NestedString(vsc.Object, "driver")
		if driver == "" {
			continue
		}
		byName[vsc.GetName()] = driver
		annos := vsc.GetAnnotations()
		if annos["snapshot.storage.kubernetes.io/is-default-class"] == "true" && defDriver == "" {
			defDriver = driver
		}
	}
	return byName, defDriver
}

func indexCSIVolumeSnapshotContents(contents []unstructured.Unstructured) map[string]string {
	byName := make(map[string]string, len(contents))
	for i := range contents {
		c := &contents[i]
		if driver, _, _ := unstructured.NestedString(c.Object, "spec", "driver"); driver != "" {
			byName[c.GetName()] = driver
		}
	}
	return byName
}

func resolveVolumeSnapshotDriver(
	vs *unstructured.Unstructured,
	vscDriverByName map[string]string,
	defaultVSCDriver string,
	vsContentDriverByName map[string]string,
) string {
	className, _, _ := unstructured.NestedString(vs.Object, "spec", "volumeSnapshotClassName")
	if className != "" {
		if d := vscDriverByName[className]; d != "" {
			return d
		}
	} else if defaultVSCDriver != "" {
		return defaultVSCDriver
	}
	if boundName, _, _ := unstructured.NestedString(vs.Object, "status", "boundVolumeSnapshotContentName"); boundName != "" {
		if d := vsContentDriverByName[boundName]; d != "" {
			return d
		}
	}
	if srcName, _, _ := unstructured.NestedString(vs.Object, "spec", "source", "volumeSnapshotContentName"); srcName != "" {
		if d := vsContentDriverByName[srcName]; d != "" {
			return d
		}
	}
	return ""
}

func (p *operatorWorkqueueCheck) csiObjectStalledAtLeast(
	fsKey string,
	since time.Time,
	now time.Time,
	minAge time.Duration,
	liveKeys map[string]bool,
) bool {
	if !since.IsZero() {
		return now.Sub(since) >= minAge
	}
	liveKeys[fsKey] = true
	first, ok := p.csiObjFirstSeen.Observe(fsKey, now)
	return ok && now.Sub(first) >= minAge
}

func csiDriverMatchesLease(driver, leaseSuffix string) bool {
	if driver == "" || leaseSuffix == "" {
		return false
	}
	norm := func(s string) string {
		s = strings.ToLower(s)
		s = strings.NewReplacer(".", "-", "_", "-", "/", "-").Replace(s)
		return s
	}
	d := norm(driver)
	ls := norm(leaseSuffix)
	return d == ls || strings.Contains(ls, d) || strings.Contains(d, ls)
}

func indexCSIStorageClasses(scs []storagev1.StorageClass) (map[string]*storagev1.StorageClass, *storagev1.StorageClass) {
	byName := make(map[string]*storagev1.StorageClass, len(scs))
	var defSC *storagev1.StorageClass
	for i := range scs {
		sc := &scs[i]
		byName[sc.Name] = sc
		if sc.Annotations["storageclass.kubernetes.io/is-default-class"] == "true" ||
			sc.Annotations["storageclass.beta.kubernetes.io/is-default-class"] == "true" {
			if defSC == nil {
				defSC = sc
			}
		}
	}
	return byName, defSC
}

func resolvePVCStorageClass(
	pvc *corev1.PersistentVolumeClaim,
	byName map[string]*storagev1.StorageClass,
	defSC *storagev1.StorageClass,
) *storagev1.StorageClass {
	if pvc.Spec.StorageClassName != nil {
		if *pvc.Spec.StorageClassName == "" {
			return nil
		}
		return byName[*pvc.Spec.StorageClassName]
	}
	return defSC
}

func pvcResizePendingSince(pvc *corev1.PersistentVolumeClaim) (time.Time, bool) {
	var fsPending bool
	var resizingSince time.Time
	resizingCond := false
	for _, c := range pvc.Status.Conditions {
		if c.Status != corev1.ConditionTrue {
			continue
		}
		switch c.Type {
		case corev1.PersistentVolumeClaimFileSystemResizePending:
			fsPending = true
		case corev1.PersistentVolumeClaimResizing:
			resizingCond = true
			resizingSince = c.LastTransitionTime.Time
		}
	}
	if fsPending {
		return time.Time{}, false
	}
	if resizingCond {
		if resizingSince.IsZero() {
			resizingSince = pvc.CreationTimestamp.Time
		}
		return resizingSince, true
	}
	req, hasReq := pvc.Spec.Resources.Requests[corev1.ResourceStorage]
	capQ, hasCap := pvc.Status.Capacity[corev1.ResourceStorage]
	if hasReq && hasCap && req.Cmp(capQ) > 0 {
		return time.Time{}, true
	}
	return time.Time{}, false
}
