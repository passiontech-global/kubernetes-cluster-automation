// pod_terminating_sigkill_guard_heal.go — volume/finalizer safety checks,
// Warning Event emission, and opt-in force-delete remediation for
// pod-terminating-sigkill-guard.
package lifecycle

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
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
	em *k8sevents.EventEmitter,
	termFindings []podTerminatingFinding,
	sigkillFindings []podSigkillFinding,
) {
	for _, f := range termFindings {
		if em.Capped() {
			return
		}
		cooldownKey := "termstuck." + f.pod.Namespace + "." + f.pod.Name
		note := fmt.Sprintf(
			"Pod %s/%s stuck Terminating %s past grace period on Ready node %s (PodTeardownWedged=%v, attachedVol=%v, storageFinalizer=%v, finalizers=%v)",
			f.pod.Namespace, f.pod.Name, f.pastGrace.Truncate(time.Second), f.node.Name,
			f.teardownWedged, f.attachedVol, f.storageFin, f.pod.Finalizers)
		em.Emit(ctx, cooldownKey, k8sevents.WarningEvent{
			Namespace: f.pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  f.pod.Namespace,
				Name:       f.pod.Name,
				UID:        f.pod.UID,
			},
			Reason: podTerminatingEventReason,
			Note:   note,
		})
	}

	for _, f := range sigkillFindings {
		if em.Capped() {
			return
		}
		cooldownKey := "sigkill137." + f.pod.Namespace + "." + f.pod.Name + "." + f.container
		note := fmt.Sprintf(
			"Container %s in Pod %s/%s exited with non-OOM SIGKILL (exitCode=137, reason=%s, graceExhausted=%v, runDuration=%s)",
			f.container, f.pod.Namespace, f.pod.Name, f.reason, f.graceExhausted, f.runDuration.Truncate(time.Second))
		em.Emit(ctx, cooldownKey, k8sevents.WarningEvent{
			Namespace: f.pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  f.pod.Namespace,
				Name:       f.pod.Name,
				UID:        f.pod.UID,
			},
			Reason: podSigkillEventReason,
			Note:   note,
		})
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
			probefw.IsK0smotronHostedCPNamespace(f.pod.Namespace) ||
			probefw.IsDBQuorumWorkload(f.pod.Labels) ||
			isStatefulSetPod(f.pod) {
			log.Info("skip force-delete of stuck Terminating pod — workload/namespace safety guard",
				"pod", f.pod.Namespace+"/"+f.pod.Name)
			continue
		}

		ck := probefw.SelfHealKey(CheckNamePodTerminatingSigkillGuard, f.pod.Namespace+"/"+f.pod.Name)
		proceed, unverifiable := c.deps.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.deps.Heals, Key: ck, Cooldown: podTerminatingHealCooldown, Now: now})
		switch {
		case unverifiable:
			c.deps.IncError(ctx)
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
			CS:            c.deps.CS,
			Obj:           f.pod,
			Action:        "force-delete-terminating-pod",
			Now:           now,
			BudgetGranted: true,
			Policy:        c.deps.Policy,
		}, func(dctx context.Context) error {
			rawErr = c.deps.CS.CoreV1().Pods(f.pod.Namespace).Delete(dctx, f.pod.Name, opts)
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
			c.deps.IncError(ctx)
			log.Error(err, "stuck Terminating pod force-delete failed",
				"pod", f.pod.Namespace+"/"+f.pod.Name)
			continue
		case !executed:
			continue
		}

		kube.MarkPodDeleted(ctx, f.pod.UID)
		c.deps.Census.MarkPodDeleted(f.pod.UID)
		c.deps.Heals.Stamp(ck, now)
		metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNamePodTerminatingSigkillGuard).Inc()
		cleaned++
		log.Info("ACTION: force-deleted stuck Terminating pod on Ready node",
			"pod", f.pod.Namespace+"/"+f.pod.Name, "node", f.node.Name,
			"pastGrace", f.pastGrace.Truncate(time.Second))
	}
}

const (
	jobTrackingFinalizer        = "batch.kubernetes.io/job-tracking"
	jobTrackingCompletionIndex  = "batch.kubernetes.io/job-completion-index"
	jobTrackingOrphanMinAge     = 10 * time.Minute
	indexedJobStallMinAge       = 30 * time.Minute
	jobTrackingConfirmSweeps    = 2
	jobTrackingMaxStripPerSweep = 5
	jobTrackingEventReason      = "JobTrackingWedged"
	jobTrackingReasonOrphan     = "job_tracking_orphan"
	jobTrackingReasonIndexed    = "indexed_job_stalled"
)

var jobTrackingWedgeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_job_tracking_wedge",
	Help: "1 while a Pod holds batch.kubernetes.io/job-tracking for a deleted Job (>=10m) or an IndexedJob is stalled at partial completions (>=30m).",
}, []string{"namespace", "kind", "name", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(jobTrackingWedgeGauge)
}

type jobTrackingFinding struct {
	kind    string
	ns      string
	name    string
	reason  string
	uid     types.UID
	apiVer  string
	pod     *corev1.Pod
	jobName string
	detail  string
}

func (c *podTerminatingSigkillGuardCheck) scanJobTrackingAndIndexedDeadlocks(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	em *k8sevents.EventEmitter,
	pods []corev1.Pod,
	jtRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	jobs, err := c.deps.AllJobs(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("list jobs: %w", err))
		}
		jtRep.CarryLedgerTo(&c.jobTrackingEmitted, "job list error", summaryRep, nil)
		return
	}

	jobByKey := make(map[string]*batchv1.Job, len(jobs))
	for i := range jobs {
		jobByKey[jobs[i].Namespace+"/"+jobs[i].Name] = &jobs[i]
	}

	podsByJob := map[string][]*corev1.Pod{}
	liveFS := map[string]bool{}
	liveStreaks := map[string]bool{}
	var findings []jobTrackingFinding

	for i := range pods {
		pod := &pods[i]
		if kube.IsPodDeleted(ctx, pod.UID) {
			continue
		}
		jobOwner := podJobOwnerName(pod)
		if jobOwner != "" {
			podsByJob[pod.Namespace+"/"+jobOwner] = append(podsByJob[pod.Namespace+"/"+jobOwner], pod)
		}
		if jobOwner == "" || !slices.Contains(pod.Finalizers, jobTrackingFinalizer) {
			continue
		}
		if jobByKey[pod.Namespace+"/"+jobOwner] != nil {
			continue
		}
		var aged bool
		if pod.DeletionTimestamp != nil && !pod.DeletionTimestamp.IsZero() {
			aged = now.Sub(pod.DeletionTimestamp.Time) >= jobTrackingOrphanMinAge
		} else {
			fsKey := "jt-fin/" + pod.Namespace + "/" + pod.Name
			liveFS[fsKey] = true
			aged = probefw.Persisted(&c.jobTrackingFirstSeen, fsKey, now, jobTrackingOrphanMinAge, log)
		}
		if !aged {
			continue
		}
		findings = append(findings, jobTrackingFinding{
			kind:    "Pod",
			ns:      pod.Namespace,
			name:    pod.Name,
			reason:  jobTrackingReasonOrphan,
			uid:     pod.UID,
			apiVer:  "v1",
			pod:     pod,
			jobName: jobOwner,
			detail:  fmt.Sprintf("finalizer %s pinned while owner Job %s/%s is NotFound", jobTrackingFinalizer, pod.Namespace, jobOwner),
		})
	}

	for i := range jobs {
		job := &jobs[i]
		if job.DeletionTimestamp != nil || kube.JobTerminal(job) {
			continue
		}
		if job.Spec.CompletionMode == nil || *job.Spec.CompletionMode != batchv1.IndexedCompletion ||
			job.Spec.Completions == nil || *job.Spec.Completions <= 0 {
			continue
		}
		if job.Status.Succeeded >= *job.Spec.Completions {
			continue
		}
		since := job.CreationTimestamp.Time
		if job.Status.StartTime != nil && !job.Status.StartTime.IsZero() {
			since = job.Status.StartTime.Time
		}
		if since.IsZero() || now.Sub(since) < indexedJobStallMinAge {
			continue
		}
		stuckIdx := findStuckIndexedJobPod(podsByJob[job.Namespace+"/"+job.Name], now, indexedJobStallMinAge)
		if stuckIdx == "" {
			continue
		}
		detail := fmt.Sprintf("IndexedJob succeeded=%d/%d >=30m (stuck index=%s failed=%d)",
			job.Status.Succeeded, *job.Spec.Completions, cmp.Or(stuckIdx, "unknown"), job.Status.Failed)
		findings = append(findings, jobTrackingFinding{
			kind:   "Job",
			ns:     job.Namespace,
			name:   job.Name,
			reason: jobTrackingReasonIndexed,
			uid:    job.UID,
			apiVer: "batch/v1",
			detail: detail,
		})
	}

	slices.SortFunc(findings, func(a, b jobTrackingFinding) int {
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		return cmp.Compare(a.name, b.name)
	})

	var stripCands []jobTrackingFinding
	for _, f := range findings {
		tupleKey := f.kind + "/" + f.ns + "/" + f.name + "/" + f.reason
		jtRep.Flag(jobTrackingWedgeGauge, tupleKey, []string{f.ns, f.kind, f.name, f.reason})
		summaryRep.Find(fmt.Sprintf("%s:%s/%s(%s)", f.reason, f.ns, f.name, f.detail))
		if !em.Capped() {
			cdKey := "jobtrack." + f.kind + "." + f.ns + "." + f.name + "." + f.reason
			em.Emit(ctx, cdKey, k8sevents.WarningEvent{
				Namespace: f.ns,
				Regarding: corev1.ObjectReference{
					APIVersion: f.apiVer,
					Kind:       f.kind,
					Namespace:  f.ns,
					Name:       f.name,
					UID:        f.uid,
				},
				Reason: jobTrackingEventReason,
				Note:   fmt.Sprintf("%s %s/%s: %s", f.kind, f.ns, f.name, f.detail),
			})
		}

		if f.reason == jobTrackingReasonOrphan && f.pod != nil {
			sk := f.ns + "/" + f.name
			liveStreaks[sk] = true
			if c.jobTrackingStreak.Hit(sk) >= jobTrackingConfirmSweeps {
				stripCands = append(stripCands, f)
			}
		}
	}

	c.jobTrackingFirstSeen.Prune(func(k string) bool { return liveFS[k] })
	c.jobTrackingStreak.Prune(func(k string) bool { return liveStreaks[k] })

	if c.jobTrackingStripEnabled && len(stripCands) > 0 {
		c.stripOrphanJobTrackingFinalizers(ctx, log, now, stripCands)
	}
}

func podJobOwnerName(pod *corev1.Pod) string {
	for _, ref := range pod.OwnerReferences {
		if ref.Kind == "Job" && ref.Name != "" {
			return ref.Name
		}
	}
	return ""
}

func findStuckIndexedJobPod(pods []*corev1.Pod, now time.Time, minAge time.Duration) string {
	for _, p := range pods {
		if p.DeletionTimestamp != nil || p.CreationTimestamp.IsZero() || now.Sub(p.CreationTimestamp.Time) < minAge {
			continue
		}
		idx := p.Annotations[jobTrackingCompletionIndex]
		if idx == "" {
			idx = p.Labels[jobTrackingCompletionIndex]
		}
		if p.Status.Phase == corev1.PodPending {
			return cmp.Or(idx, p.Name)
		}
		for _, cs := range allContainerStatuses(p) {
			if w := cs.State.Waiting; w != nil {
				switch w.Reason {
				case "CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError":
					return cmp.Or(idx, p.Name)
				}
			}
		}
	}
	return ""
}

func (c *podTerminatingSigkillGuardCheck) stripOrphanJobTrackingFinalizers(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	cands []jobTrackingFinding,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNamePodTerminatingSigkillGuard)
	stripped := 0
	for _, f := range cands {
		if stripped >= jobTrackingMaxStripPerSweep {
			break
		}
		ck := probefw.SelfHealKey(CheckNamePodTerminatingSigkillGuard, "jobtracking/"+f.ns+"/"+f.name)
		proceed, unverifiable := c.deps.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.deps.Heals, Key: ck, Cooldown: podTerminatingHealCooldown, Now: now})
		if unverifiable {
			c.deps.IncError(ctx)
			if stripped > 0 {
				c.deps.InvalidatePods(ctx)
			}
			return
		}
		if !proceed {
			continue
		}

		// Live Jobs.Get fail-closed check: only strip when owner Job is confirmed NotFound.
		_, jobErr := c.deps.CS.BatchV1().Jobs(f.ns).Get(ctx, f.jobName, metav1.GetOptions{})
		if !apierrors.IsNotFound(jobErr) {
			c.deps.RefundGrant(ctx, now)
			log.Info("ABORT: job-tracking finalizer strip deferred (owner Job still present or unreadable)",
				"pod", f.ns+"/"+f.name, "job", f.jobName, "error", jobErr)
			continue
		}

		livePod, podErr := c.deps.CS.CoreV1().Pods(f.ns).Get(ctx, f.name, metav1.GetOptions{})
		if podErr != nil || !slices.Contains(livePod.Finalizers, jobTrackingFinalizer) {
			c.deps.RefundGrant(ctx, now)
			continue
		}
		remaining := make([]string, 0, len(livePod.Finalizers)-1)
		for _, fin := range livePod.Finalizers {
			if fin != jobTrackingFinalizer {
				remaining = append(remaining, fin)
			}
		}
		patchDoc := map[string]any{
			"metadata": map[string]any{
				"resourceVersion": livePod.ResourceVersion,
				"finalizers":      remaining,
			},
		}
		payload, merr := json.Marshal(patchDoc)
		if merr != nil {
			c.deps.RefundGrant(ctx, now)
			c.deps.IncError(ctx)
			continue
		}

		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.deps.CS,
			Obj:           livePod,
			Action:        "strip-job-tracking-finalizer",
			Now:           now,
			BudgetGranted: true,
			Policy:        c.deps.Policy,
		}, func(pctx context.Context) error {
			_, err := c.deps.CS.CoreV1().Pods(f.ns).Patch(pctx, f.name, types.MergePatchType, payload, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			if !apierrors.IsNotFound(perr) && !apierrors.IsConflict(perr) && !apierrors.IsForbidden(perr) {
				c.deps.IncError(ctx)
				log.Error(perr, "strip job-tracking finalizer patch failed", "pod", f.ns+"/"+f.name)
			}
			continue
		}
		if !executed {
			continue
		}
		c.deps.Heals.Stamp(ck, now)
		stripped++
		log.Info("PATCH: stripped orphaned batch.kubernetes.io/job-tracking finalizer",
			"pod", f.ns+"/"+f.name, "missingJob", f.jobName)
	}
	if stripped > 0 {
		c.deps.InvalidatePods(ctx)
	}
}
