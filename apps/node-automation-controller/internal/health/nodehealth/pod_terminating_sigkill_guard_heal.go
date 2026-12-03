// pod_terminating_sigkill_guard_heal.go — volume/finalizer safety checks,
// Warning Event emission, and opt-in force-delete remediation for
// pod-terminating-sigkill-guard.
package nodehealth

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func indexNodePVAttachments(vas []storagev1.VolumeAttachment) map[string]bool {
	out := make(map[string]bool, len(vas))
	for i := range vas {
		va := &vas[i]
		if va.Spec.NodeName == "" || va.Spec.Source.PersistentVolumeName == nil || *va.Spec.Source.PersistentVolumeName == "" {
			continue
		}
		out[va.Spec.NodeName+"/"+*va.Spec.Source.PersistentVolumeName] = true
	}
	return out
}

func pvcIsRWOOrRWOP(pvc *corev1.PersistentVolumeClaim) bool {
	for _, m := range pvc.Spec.AccessModes {
		if m == corev1.ReadWriteOnce || m == corev1.ReadWriteOncePod {
			return true
		}
	}
	for _, m := range pvc.Status.AccessModes {
		if m == corev1.ReadWriteOnce || m == corev1.ReadWriteOncePod {
			return true
		}
	}
	return false
}

func anyAttachedWithPrefixAndToken(nodeAttached map[string]bool, prefix, token string) bool {
	for k := range nodeAttached {
		if strings.HasPrefix(k, prefix) && (token == "" || strings.Contains(k, token)) {
			return true
		}
	}
	return false
}

func pvMatchesNodeAttached(pv *corev1.PersistentVolume, nodeAttached map[string]bool) (matched, knownShape bool) {
	s := &pv.Spec.PersistentVolumeSource
	switch {
	case s.CSI != nil:
		uniq := "kubernetes.io/csi/" + s.CSI.Driver + "^" + s.CSI.VolumeHandle
		return nodeAttached[uniq], true
	case s.Local != nil:
		return nodeAttached["kubernetes.io/local-volume/"+pv.Name], true
	case s.AWSElasticBlockStore != nil:
		return nodeAttached["kubernetes.io/aws-ebs/"+s.AWSElasticBlockStore.VolumeID] ||
			anyAttachedWithPrefixAndToken(nodeAttached, "kubernetes.io/aws-ebs/", s.AWSElasticBlockStore.VolumeID), true
	case s.GCEPersistentDisk != nil:
		return nodeAttached["kubernetes.io/gce-pd/"+s.GCEPersistentDisk.PDName], true
	case s.Cinder != nil:
		return nodeAttached["kubernetes.io/cinder/"+s.Cinder.VolumeID], true
	case s.AzureDisk != nil:
		return nodeAttached["kubernetes.io/azure-disk/"+s.AzureDisk.DiskName], true
	case s.AzureFile != nil:
		return nodeAttached["kubernetes.io/azure-file/"+pv.Name] ||
			nodeAttached["kubernetes.io/azure-file/"+s.AzureFile.SecretName+"-"+s.AzureFile.ShareName], true
	case s.VsphereVolume != nil:
		return nodeAttached["kubernetes.io/vsphere-volume/"+s.VsphereVolume.VolumePath], true
	case s.RBD != nil:
		return nodeAttached["kubernetes.io/rbd/"+pv.Name] ||
			anyAttachedWithPrefixAndToken(nodeAttached, "kubernetes.io/rbd/", s.RBD.RBDImage), true
	case s.ISCSI != nil:
		return nodeAttached["kubernetes.io/iscsi/"+pv.Name] ||
			anyAttachedWithPrefixAndToken(nodeAttached, "kubernetes.io/iscsi/", s.ISCSI.IQN), true
	case s.FC != nil:
		if nodeAttached["kubernetes.io/fc/"+pv.Name] {
			return true, true
		}
		for _, wwn := range s.FC.TargetWWNs {
			if anyAttachedWithPrefixAndToken(nodeAttached, "kubernetes.io/fc/", wwn) {
				return true, true
			}
		}
		return false, true
	case s.NFS != nil:
		return nodeAttached["kubernetes.io/nfs/"+pv.Name], true
	case s.HostPath != nil:
		return nodeAttached["kubernetes.io/host-path/"+pv.Name], true
	case s.CephFS != nil:
		return nodeAttached["kubernetes.io/cephfs/"+pv.Name], true
	case s.Glusterfs != nil:
		return nodeAttached["kubernetes.io/glusterfs/"+pv.Name], true
	default:
		return false, false
	}
}

func podHasAttachedVolume(
	pod *corev1.Pod,
	node *corev1.Node,
	pvcByKey map[string]*corev1.PersistentVolumeClaim,
	pvByName map[string]*corev1.PersistentVolume,
	vaAttached map[string]bool,
	vaVerified, pvcVerified, pvVerified bool,
) (attached, unverifiable bool) {
	// Inline CSI ephemeral volumes have no PVC/VolumeAttachment; block force-delete.
	for _, v := range pod.Spec.Volumes {
		if v.CSI != nil {
			return true, false
		}
	}
	claims := kube.PodClaimedPVCs(pod)
	if len(claims) == 0 {
		return false, false
	}
	if !vaVerified || !pvcVerified || !pvVerified {
		return false, true
	}

	nodeAttached := map[string]bool{}
	for _, av := range node.Status.VolumesAttached {
		nodeAttached[string(av.Name)] = true
	}
	for _, u := range node.Status.VolumesInUse {
		nodeAttached[string(u)] = true
	}

	for _, claim := range claims {
		pvc := pvcByKey[pod.Namespace+"/"+claim]
		if pvc == nil {
			continue
		}
		// Any Bound RWO/RWOP PVC risks multi-attach / split-brain on GracePeriodSeconds=0,
		// even for CSI drivers with attachRequired: false and zero VolumeAttachments.
		if pvc.Status.Phase == corev1.ClaimBound && pvcIsRWOOrRWOP(pvc) {
			return true, false
		}
		pvName := pvc.Spec.VolumeName
		if pvName == "" {
			continue
		}
		if vaAttached[node.Name+"/"+pvName] {
			return true, false
		}
		if pv := pvByName[pvName]; pv != nil {
			matched, knownShape := pvMatchesNodeAttached(pv, nodeAttached)
			if matched {
				return true, false
			}
			if !knownShape && len(nodeAttached) > 0 {
				return false, true
			}
		} else if len(nodeAttached) > 0 {
			return false, true
		}
	}
	return false, false
}

func hasStorageFinalizerSlice(fins []string) bool {
	for _, f := range fins {
		fl := strings.ToLower(f)
		if strings.Contains(fl, "pvc-protection") ||
			strings.Contains(fl, "pv-protection") ||
			strings.Contains(fl, "csi") {
			return true
		}
	}
	return false
}

func hasStorageProtectionFinalizer(
	pod *corev1.Pod,
	pvcByKey map[string]*corev1.PersistentVolumeClaim,
	pvByName map[string]*corev1.PersistentVolume,
) bool {
	if hasStorageFinalizerSlice(pod.Finalizers) {
		return true
	}
	for _, claim := range kube.PodClaimedPVCs(pod) {
		pvc := pvcByKey[pod.Namespace+"/"+claim]
		if pvc == nil {
			continue
		}
		if hasStorageFinalizerSlice(pvc.Finalizers) {
			return true
		}
		if pvc.Spec.VolumeName != "" {
			if pv := pvByName[pvc.Spec.VolumeName]; pv != nil && hasStorageFinalizerSlice(pv.Finalizers) {
				return true
			}
		}
	}
	return false
}

func isStatefulSetPod(pod *corev1.Pod) bool {
	for _, ref := range pod.OwnerReferences {
		if ref.Kind == "StatefulSet" {
			return true
		}
	}
	return false
}

func (c *podTerminatingSigkillGuardCheck) emitTerminatingAndSigkillEvents(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	termFindings []podTerminatingFinding,
	sigkillFindings []podSigkillFinding,
) {
	emitted := 0
	for _, f := range termFindings {
		if emitted >= podTerminatingMaxEventsPerSweep {
			log.Info("SKIP rest: pod-terminating-sigkill-guard event cap reached",
				"cap", podTerminatingMaxEventsPerSweep)
			return
		}
		cooldownKey := "termstuck." + f.pod.Namespace + "." + f.pod.Name
		note := fmt.Sprintf(
			"Pod %s/%s stuck Terminating %s past grace period on Ready node %s (PodTeardownWedged=%v, attachedVol=%v, storageFinalizer=%v, finalizers=%v)",
			f.pod.Namespace, f.pod.Name, f.pastGrace.Truncate(time.Second), f.node.Name,
			f.teardownWedged, f.attachedVol, f.storageFin, f.pod.Finalizers)
		if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cooldownKey, podTerminatingEventCooldown, now, kube.WarningEvent{
			Namespace: f.pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  f.pod.Namespace,
				Name:       f.pod.Name,
				UID:        f.pod.UID,
			},
			Reason:            podTerminatingEventReason,
			Note:              note,
			ReportingInstance: cmp.Or(c.Name, CheckNamePodTerminatingSigkillGuard),
		}) {
			emitted++
		}
	}

	for _, f := range sigkillFindings {
		if emitted >= podTerminatingMaxEventsPerSweep {
			log.Info("SKIP rest: pod-terminating-sigkill-guard event cap reached",
				"cap", podTerminatingMaxEventsPerSweep)
			return
		}
		cooldownKey := "sigkill137." + f.pod.Namespace + "." + f.pod.Name + "." + f.container
		note := fmt.Sprintf(
			"Container %s in Pod %s/%s exited with non-OOM SIGKILL (exitCode=137, reason=%s, graceExhausted=%v, runDuration=%s)",
			f.container, f.pod.Namespace, f.pod.Name, f.reason, f.graceExhausted, f.runDuration.Truncate(time.Second))
		if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cooldownKey, podTerminatingEventCooldown, now, kube.WarningEvent{
			Namespace: f.pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  f.pod.Namespace,
				Name:       f.pod.Name,
				UID:        f.pod.UID,
			},
			Reason:            podSigkillEventReason,
			Note:              note,
			ReportingInstance: cmp.Or(c.Name, CheckNamePodTerminatingSigkillGuard),
		}) {
			emitted++
		}
	}
}

func (c *podTerminatingSigkillGuardCheck) maybeForceDeleteStuckTerminatingPods(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	findings []podTerminatingFinding,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNamePodTerminatingSigkillGuard)
	cleaned := 0
	for _, f := range findings {
		if cleaned >= podTerminatingMaxCleanupsSweep {
			log.Info("SKIP rest: pod-terminating-sigkill-guard cleanup cap reached",
				"cap", podTerminatingMaxCleanupsSweep)
			break
		}
		if f.pastGrace <= podTerminatingForceCleanupMinAge {
			continue
		}
		if f.attachedVol || f.storageFin || f.unverifiable {
			log.Info("skip force-delete of stuck Terminating pod — volume/finalizer safety guard",
				"pod", f.pod.Namespace+"/"+f.pod.Name,
				"attachedVol", f.attachedVol, "storageFinalizer", f.storageFin, "unverifiable", f.unverifiable)
			continue
		}
		if probefw.IsProtectedSystemNamespace(f.pod.Namespace) ||
			probefw.IsDBQuorumWorkload(f.pod.Labels) ||
			isStatefulSetPod(f.pod) {
			log.Info("skip force-delete of stuck Terminating pod — workload/namespace safety guard",
				"pod", f.pod.Namespace+"/"+f.pod.Name)
			continue
		}

		ck := probefw.SelfHealKey(CheckNamePodTerminatingSigkillGuard, f.pod.Namespace+"/"+f.pod.Name)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: ck, Cooldown: podTerminatingHealCooldown, Now: now})
		switch {
		case unverifiable:
			c.IncError(ctx)
			return
		case !proceed:
			continue
		}

		opts := metav1.DeleteOptions{
			GracePeriodSeconds: ptr.To(int64(0)),
			Preconditions:      &metav1.Preconditions{UID: ptr.To(f.pod.UID)},
		}
		var rawErr error
		executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           f.pod,
			Action:        "force-delete-terminating-pod",
			Now:           now,
			BudgetGranted: true,
		}, func(dctx context.Context) error {
			rawErr = c.CS.CoreV1().Pods(f.pod.Namespace).Delete(dctx, f.pod.Name, opts)
			return rawErr
		})
		switch {
		case apierrors.IsNotFound(rawErr):
			kube.MarkPodDeleted(ctx, f.pod.UID)
			continue
		case apierrors.IsConflict(rawErr):
			continue
		case apierrors.IsForbidden(rawErr):
			log.V(1).Info("WARN: stuck Terminating pod force-delete forbidden",
				"pod", f.pod.Namespace+"/"+f.pod.Name, "error", rawErr)
			continue
		case err != nil:
			c.IncError(ctx)
			log.Error(err, "stuck Terminating pod force-delete failed",
				"pod", f.pod.Namespace+"/"+f.pod.Name)
			continue
		case !executed:
			continue
		}

		kube.MarkPodDeleted(ctx, f.pod.UID)
		c.Heals.Stamp(ck, now)
		metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNamePodTerminatingSigkillGuard).Inc()
		cleaned++
		log.Info("ACTION: force-deleted stuck Terminating pod on Ready node",
			"pod", f.pod.Namespace+"/"+f.pod.Name, "node", f.node.Name,
			"pastGrace", f.pastGrace.Truncate(time.Second))
	}
}
