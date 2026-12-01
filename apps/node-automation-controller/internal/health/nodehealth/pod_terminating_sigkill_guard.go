// pod_terminating_sigkill_guard.go — health check "pod-terminating-sigkill-guard":
// detects:
//
//	(a) pods stuck Terminating past deletionTimestamp + 15m
//	    on Ready nodes, correlating nodecond.PodTeardownWedged, VolumeAttachments,
//	    and pod/PVC/PV storage-protection finalizers;
//	(b) containers hitting non-OOM SIGKILL (ExitCode == 137 && Reason != "OOMKilled")
//	    from recent termination status or grace-period exhaustion.
//
// Emits node_automation_pod_terminating_stuck{namespace,pod,node} and
// node_automation_pod_non_oom_sigkill{namespace,pod,container}, plus cooldown-deduped
// Warning Events (PodTerminatingStuck, ContainerNonOOMSigkill).
//
// Opt-in heal (NODE_AUTOMATION_READY_TERMINATING_CLEANUP_ENABLED=true): for (a),
// ONLY when stuck > 30m past grace, zero attached volumes, and zero
// storage-protection finalizers (pvc-protection/pv-protection/csi), performs a
// UID-preconditioned force-delete (GracePeriodSeconds=0) gated on HealAllowed
// (maintenance mutex + budget + 15m cooldown) and cap 5/sweep.
package nodehealth

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// CheckNamePodTerminatingSigkillGuard is the registry check name for pod-terminating-sigkill-guard.
	CheckNamePodTerminatingSigkillGuard = "pod-terminating-sigkill-guard"

	podTerminatingStuckMinAge        = 15 * time.Minute
	podTerminatingForceCleanupMinAge = 30 * time.Minute
	podSigkillRecentWindow           = 30 * time.Minute
	podTerminatingEventCooldown      = 30 * time.Minute
	podTerminatingHealCooldown       = 15 * time.Minute
	podTerminatingMaxEventsPerSweep  = 20
	podTerminatingMaxCleanupsSweep   = 5

	podTerminatingEventReason = "PodTerminatingStuck"
	podSigkillEventReason     = "ContainerNonOOMSigkill"
)

var (
	podTerminatingStuckGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pod_terminating_stuck",
		Help: "1 while a pod on a Ready node is stuck Terminating past deletionTimestamp + effectiveGracePeriod + 15m.",
	}, []string{"namespace", "pod", "node"})

	podNonOOMSigkillGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pod_non_oom_sigkill",
		Help: "1 while a pod container recently exited with non-OOM SIGKILL (exit code 137, reason != OOMKilled).",
	}, []string{"namespace", "pod", "container"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		podTerminatingStuckGauge,
		podNonOOMSigkillGauge,
	)
}

type podTerminatingSigkillGuardCheck struct {
	*probefw.Deps

	cleanupEnabled bool

	termEmitted    state.GaugeLedger[string]
	sigkillEmitted state.GaugeLedger[string]
	eventCooldown  state.CooldownSet
}

// NewPodTerminatingSigkillGuard constructs the pod-terminating-sigkill-guard check,
// resolving NODE_AUTOMATION_READY_TERMINATING_CLEANUP_ENABLED once at construction.
func NewPodTerminatingSigkillGuard(d *probefw.Deps) probefw.Check {
	return &podTerminatingSigkillGuardCheck{
		Deps:           d,
		cleanupEnabled: envx.Gate("NODE_AUTOMATION_READY_TERMINATING_CLEANUP_ENABLED", false),
	}
}

type podTerminatingFinding struct {
	pod            *corev1.Pod
	node           *corev1.Node
	pastGrace      time.Duration
	teardownWedged bool
	attachedVol    bool
	storageFin     bool
	unverifiable   bool
}

type podSigkillFinding struct {
	pod            *corev1.Pod
	container      string
	reason         string
	graceExhausted bool
	runDuration    time.Duration
}

func (c *podTerminatingSigkillGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, podTerminatingEventCooldown)

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list nodes: %w", err)}
	}
	pods, err := c.AllPods(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
	}

	var termRep, sigkillRep, summaryRep probefw.SweepReport

	vas, vaErr := c.AllVolumeAttachments(ctx)
	vaVerified := vaErr == nil || kube.IsCRDAbsent(vaErr)
	if vaErr != nil && !apierrors.IsForbidden(vaErr) && !kube.IsCRDAbsent(vaErr) {
		summaryRep.InfraErr(fmt.Errorf("list volumeattachments: %w", vaErr))
	}
	pvcs, pvcErr := c.AllPVCs(ctx)
	pvcVerified := pvcErr == nil
	if pvcErr != nil && !apierrors.IsForbidden(pvcErr) {
		summaryRep.InfraErr(fmt.Errorf("list pvcs: %w", pvcErr))
	}
	pvs, pvErr := c.AllPersistentVolumes(ctx)
	pvVerified := pvErr == nil
	if pvErr != nil && !apierrors.IsForbidden(pvErr) {
		summaryRep.InfraErr(fmt.Errorf("list pvs: %w", pvErr))
	}

	readyNodes := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		if kube.NodeReady(&nodes[i]) {
			readyNodes[nodes[i].Name] = &nodes[i]
		}
	}

	pvcByKey := make(map[string]*corev1.PersistentVolumeClaim, len(pvcs))
	for i := range pvcs {
		pvcByKey[pvcs[i].Namespace+"/"+pvcs[i].Name] = &pvcs[i]
	}
	pvByName := make(map[string]*corev1.PersistentVolume, len(pvs))
	for i := range pvs {
		pvByName[pvs[i].Name] = &pvs[i]
	}
	vaAttachedByNodePV := indexNodePVAttachments(vas)

	var termFindings []podTerminatingFinding
	var sigkillFindings []podSigkillFinding

	for i := range pods {
		pod := &pods[i]
		if kube.IsPodDeleted(ctx, pod.UID) {
			continue
		}

		// (a) Pods stuck Terminating past deletionTimestamp + 15m on Ready nodes.
		// In Kubernetes, metadata.deletionTimestamp already includes the pod's
		// grace period (deleteRequestTime + DeletionGracePeriodSeconds).
		if pod.DeletionTimestamp != nil && pod.Spec.NodeName != "" {
			if node := readyNodes[pod.Spec.NodeName]; node != nil {
				pastGrace := now.Sub(pod.DeletionTimestamp.Time)
				if pastGrace >= podTerminatingStuckMinAge {
					attached, unverified := podHasAttachedVolume(
						pod, node, pvcByKey, pvByName, vaAttachedByNodePV,
						vaVerified, pvcVerified, pvVerified)
					termFindings = append(termFindings, podTerminatingFinding{
						pod:            pod,
						node:           node,
						pastGrace:      pastGrace,
						teardownWedged: nodeCondTrue(node, nodecond.PodTeardownWedged),
						attachedVol:    attached,
						storageFin:     hasStorageProtectionFinalizer(pod, pvcByKey, pvByName),
						unverifiable:   unverified,
					})
				}
			}
		}

		// (b) Containers hitting non-OOM SIGKILL (ExitCode == 137 && Reason != "OOMKilled").
		for _, cs := range allContainerStatuses(pod) {
			term := selectNonOOMSigkillStatus(cs)
			if term == nil {
				continue
			}
			if !sigkillStatusIsRecent(pod, term, now) {
				continue
			}
			var runDur time.Duration
			if !term.StartedAt.IsZero() && !term.FinishedAt.IsZero() {
				runDur = term.FinishedAt.Time.Sub(term.StartedAt.Time)
			}
			graceExhausted := false
			if pod.DeletionTimestamp != nil && !term.FinishedAt.IsZero() {
				if term.FinishedAt.Time.Sub(pod.DeletionTimestamp.Time) >= -2*time.Second {
					graceExhausted = true
				}
			}
			sigkillFindings = append(sigkillFindings, podSigkillFinding{
				pod:            pod,
				container:      cs.Name,
				reason:         cmp.Or(term.Reason, "SIGKILL"),
				graceExhausted: graceExhausted,
				runDuration:    runDur,
			})
		}
	}

	slices.SortFunc(termFindings, func(a, b podTerminatingFinding) int {
		if x := cmp.Compare(a.pod.Namespace, b.pod.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})
	slices.SortFunc(sigkillFindings, func(a, b podSigkillFinding) int {
		if x := cmp.Compare(a.pod.Namespace, b.pod.Namespace); x != 0 {
			return x
		}
		if x := cmp.Compare(a.pod.Name, b.pod.Name); x != 0 {
			return x
		}
		return cmp.Compare(a.container, b.container)
	})

	for _, f := range termFindings {
		key := f.pod.Namespace + "/" + f.pod.Name + "/" + f.node.Name
		detail := fmt.Sprintf("terminating:%s/%s(node=%s,past_grace=%s,wedged=%v,vol=%v,storage_fin=%v)",
			f.pod.Namespace, f.pod.Name, f.node.Name, f.pastGrace.Truncate(time.Second),
			f.teardownWedged, f.attachedVol, f.storageFin)
		termRep.Flag(podTerminatingStuckGauge, key, []string{f.pod.Namespace, f.pod.Name, f.node.Name})
		summaryRep.Find(detail)
	}
	for _, f := range sigkillFindings {
		key := f.pod.Namespace + "/" + f.pod.Name + "/" + f.container
		detail := fmt.Sprintf("sigkill137:%s/%s/%s(reason=%s,grace_exhausted=%v)",
			f.pod.Namespace, f.pod.Name, f.container, f.reason, f.graceExhausted)
		sigkillRep.Flag(podNonOOMSigkillGauge, key, []string{f.pod.Namespace, f.pod.Name, f.container})
		summaryRep.Find(detail)
	}

	c.emitTerminatingAndSigkillEvents(ctx, log, now, termFindings, sigkillFindings)

	if c.cleanupEnabled && len(termFindings) > 0 {
		c.maybeForceDeleteStuckTerminatingPods(ctx, log, now, termFindings)
	}

	termRep.Close(&c.termEmitted, podTerminatingStuckGauge.DeleteLabelValues)
	sigkillRep.Close(&c.sigkillEmitted, podNonOOMSigkillGauge.DeleteLabelValues)
	return summaryRep.Verdict("pod terminating/sigkill issues: ", ", ")
}

func nodeCondTrue(n *corev1.Node, condType string) bool {
	c := kube.NodeCondition(n, corev1.NodeConditionType(condType))
	return c != nil && c.Status == corev1.ConditionTrue
}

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

func allContainerStatuses(pod *corev1.Pod) []corev1.ContainerStatus {
	out := make([]corev1.ContainerStatus, 0,
		len(pod.Status.InitContainerStatuses)+len(pod.Status.ContainerStatuses)+len(pod.Status.EphemeralContainerStatuses))
	out = append(out, pod.Status.InitContainerStatuses...)
	out = append(out, pod.Status.ContainerStatuses...)
	out = append(out, pod.Status.EphemeralContainerStatuses...)
	return out
}

func selectNonOOMSigkillStatus(cs corev1.ContainerStatus) *corev1.ContainerStateTerminated {
	if t := cs.State.Terminated; t != nil && t.ExitCode == 137 && t.Reason != "OOMKilled" {
		return t
	}
	if t := cs.LastTerminationState.Terminated; t != nil && t.ExitCode == 137 && t.Reason != "OOMKilled" {
		return t
	}
	return nil
}

func sigkillStatusIsRecent(pod *corev1.Pod, term *corev1.ContainerStateTerminated, now time.Time) bool {
	if !term.FinishedAt.IsZero() {
		age := now.Sub(term.FinishedAt.Time)
		return age <= podSigkillRecentWindow && term.FinishedAt.Time.Sub(now) <= 5*time.Minute
	}
	if !pod.CreationTimestamp.IsZero() && now.Sub(pod.CreationTimestamp.Time) > 24*time.Hour {
		return false
	}
	return true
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
		proceed, unverifiable := c.HealAllowed(ctx, log, &c.Heals, ck, podTerminatingHealCooldown, now)
		switch {
		case unverifiable:
			metrics.IncError(c.Name)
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
			metrics.IncError(c.Name)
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
