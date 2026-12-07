// pvc_terminal_reap.go — P1-4 fast unblock: reaps finished terminal pods
// (>=15m since completion, Succeeded or Failed on Ready node) holding
// kubernetes.io/pvc-protection on Terminating PVCs (>=10m) so KCM drops
// the finalizer organically. Split from stuck_terminating.go.
package failedjobsjanitor

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func (j *failedJobsJanitor) reapBlockingTerminalPVCPodsWithCensus(
	ctx context.Context,
	pvc *metav1.PartialObjectMetadata,
	census *pvcCensus,
	now time.Time,
	remainingCap int,
) int {
	if remainingCap <= 0 || pvc.DeletionTimestamp == nil ||
		now.Sub(pvc.DeletionTimestamp.Time) < pvcFastUnblockMinAge ||
		!slices.Contains(pvc.Finalizers, pvcProtectionFinalizer) {
		return 0
	}
	if census == nil {
		census = &pvcCensus{}
	}
	log := logf.FromContext(ctx)

	pr, err, cached := census.probeNamespacePodClaims(ctx, j, pvc.Namespace)
	if err != nil {
		if !cached {
			metrics.IncError(j.queue)
		}
		log.Error(err, "pod census failed — keeping terminal pods (fail closed)",
			"pvc", pvc.Namespace+"/"+pvc.Name, "cached", cached)
		return 0
	}
	if pr.liveClaims[pvc.Name] {
		return 0
	}

	rawCandidates := pr.terminalPodsByPVC[pvc.Name]
	if len(rawCandidates) == 0 {
		return 0
	}

	var agedCandidates []*corev1.Pod
	for _, cand := range rawCandidates {
		if cand.DeletionTimestamp != nil {
			continue
		}
		finishedAt, ok := terminalPodFinishedAt(cand)
		if !ok || finishedAt.After(now) || now.Sub(finishedAt) < pvcTerminalPodMinAge {
			continue
		}
		agedCandidates = append(agedCandidates, cand)
	}
	if len(agedCandidates) == 0 {
		return 0
	}

	// Confirm PVC still exists, is Terminating, carries pvc-protection, and
	// resolve its bound PV name before querying VolumeAttachments or pods.
	fullPVC, err := j.cs.CoreV1().PersistentVolumeClaims(pvc.Namespace).
		Get(ctx, pvc.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return 0
	}
	if err != nil {
		metrics.IncError(j.queue)
		log.Error(err, "full pvc read failed — skipping terminal pod reap (fail closed)",
			"pvc", pvc.Namespace+"/"+pvc.Name)
		return 0
	}
	if fullPVC.DeletionTimestamp == nil ||
		!slices.Contains(fullPVC.Finalizers, pvcProtectionFinalizer) {
		return 0
	}

	if pvName := fullPVC.Spec.VolumeName; pvName != "" {
		attached, vaErr, vaCached := j.vaAttachedToPVWithCensus(ctx, census, pvName)
		if vaErr != nil {
			if !vaCached {
				metrics.IncError(j.queue)
			}
			log.Error(vaErr, "volumeattachment check failed — skipping terminal pod reap (fail closed)",
				"pvc", pvc.Namespace+"/"+pvc.Name, "pv", pvName)
			return 0
		}
		if attached {
			log.Info("SKIP: volumeattachment still attached to bound PV — keeping blocking terminal pod(s)",
				"pvc", pvc.Namespace+"/"+pvc.Name, "pv", pvName)
			return 0
		}
	}

	// Live quorum check against namespace pods right before deleting: any
	// non-terminal pod scheduled since the census aborts the reap.
	freshLive, err := j.claimedPVCNamesLive(ctx, pvc.Namespace)
	if err != nil {
		metrics.IncError(j.queue)
		log.Error(err, "fresh live-pod check failed — skipping terminal pod reap (fail closed)",
			"pvc", pvc.Namespace+"/"+pvc.Name)
		return 0
	}
	if freshLive[pvc.Name] {
		log.Info("SKIP: live pod now references Terminating PVC — keeping terminal pod(s)",
			"pvc", pvc.Namespace+"/"+pvc.Name)
		return 0
	}

	slices.SortFunc(agedCandidates, func(a, b *corev1.Pod) int {
		if x := cmp.Compare(a.Namespace, b.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.Name, b.Name)
	})

	deleted := 0
	for _, cand := range agedCandidates {
		if deleted >= remainingCap {
			break
		}
		live, err := j.cs.CoreV1().Pods(cand.Namespace).Get(ctx, cand.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			metrics.IncError(j.queue)
			log.Error(err, "live pod Get failed — skipping terminal pod reap",
				"pod", cand.Namespace+"/"+cand.Name, "pvc", pvc.Namespace+"/"+pvc.Name)
			continue
		}
		if live.DeletionTimestamp != nil || !slices.Contains(kube.PodClaimedPVCs(live), pvc.Name) {
			continue
		}

		// HARD GUARD: ONLY delete Succeeded pods OR Failed pods whose node
		// currently exists AND is NodeReady=True. NEVER delete a Failed pod on
		// a NotReady, unscheduled, or missing node.
		switch live.Status.Phase {
		case corev1.PodSucceeded:
		case corev1.PodFailed:
			if live.Spec.NodeName == "" || !pr.readyNodes[live.Spec.NodeName] {
				continue
			}
			nodeObj, nerr := j.cs.CoreV1().Nodes().Get(ctx, live.Spec.NodeName, metav1.GetOptions{})
			if nerr != nil || !kube.NodeReady(nodeObj) {
				log.Info("SKIP: Failed pod's node is no longer Ready — keeping pod (hard guard)",
					"pod", live.Namespace+"/"+live.Name, "node", live.Spec.NodeName,
					"pvc", pvc.Namespace+"/"+pvc.Name)
				continue
			}
		default:
			continue
		}

		finishedAt, ok := terminalPodFinishedAt(live)
		if !ok || finishedAt.After(now) || now.Sub(finishedAt) < pvcTerminalPodMinAge {
			continue
		}

		ledgerKey := "pvc-term-pod/" + live.Namespace + "/" + live.Name + "/" + string(live.UID)
		proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{
			Verdict:  j.verdict,
			CS:       j.cs,
			Dyn:      j.dyn,
			Heals:    &j.stuckPVCReapHeals,
			Key:      ledgerKey,
			Cooldown: pvcTerminalPodReapCooldown,
			Now:      now,
		})
		if unverifiable {
			metrics.IncError(j.queue)
			return deleted
		}
		if !proceed {
			continue
		}

		delOpts := kube.UIDDeleteOptions(live.UID, "")
		if rv := live.ResourceVersion; rv != "" {
			delOpts.Preconditions.ResourceVersion = &rv
		}
		executed, delErr := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:            j.cs,
			Obj:           live,
			Action:        "reap-blocking-terminal-pvc-pod",
			Now:           now,
			BudgetGranted: true,
		}, func(ctx context.Context) error {
			return j.cs.CoreV1().Pods(live.Namespace).Delete(ctx, live.Name, delOpts)
		})
		if delErr != nil {
			if apierrors.IsNotFound(delErr) || apierrors.IsConflict(delErr) {
				continue
			}
			metrics.IncError(j.queue)
			log.Error(delErr, "terminal pod reap failed",
				"pod", live.Namespace+"/"+live.Name, "pvc", pvc.Namespace+"/"+pvc.Name)
			continue
		}
		if !executed {
			continue
		}

		j.stuckPVCReapHeals.Stamp(ledgerKey, now)
		j.census.MarkPodDeleted(live.UID)
		deleted++
		log.Info("REAP: deleted blocking terminal pod on Terminating PVC",
			"pod", live.Namespace+"/"+live.Name, "phase", live.Status.Phase,
			"pvc", pvc.Namespace+"/"+pvc.Name,
			"finishedFor", now.Sub(finishedAt).Truncate(time.Minute))
		if evErr := k8sevents.EmitWarningEvent(ctx, j.cs, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("pvc-term-pod."+live.Name, ledgerKey, now),
			Namespace: live.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "PersistentVolumeClaim",
				Namespace:  fullPVC.Namespace,
				Name:       fullPVC.Name,
				UID:        fullPVC.UID,
			},
			Reason: pvcTerminalPodReapEventReason,
			Note: fmt.Sprintf("Reaped blocking %s pod %s/%s (finished %s ago) holding kubernetes.io/pvc-protection on Terminating PVC %s/%s",
				live.Status.Phase, live.Namespace, live.Name, now.Sub(finishedAt).Truncate(time.Minute), fullPVC.Namespace, fullPVC.Name),
			ReportingInstance: cmp.Or(j.queue, "failed-jobs-janitor"),
			Now:               now,
		}); evErr != nil {
			log.Error(evErr, "StuckPVCTerminalPodReaped event create failed",
				"pod", live.Namespace+"/"+live.Name, "pvc", pvc.Namespace+"/"+pvc.Name)
		}
	}
	if deleted > 0 && census.nsPodClaimsLive != nil {
		delete(census.nsPodClaimsLive, pvc.Namespace)
	}
	return deleted
}

func terminalPodFinishedAt(p *corev1.Pod) (time.Time, bool) {
	var latest time.Time
	record := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if latest.IsZero() || t.After(latest) {
			latest = t
		}
	}
	for _, csList := range [][]corev1.ContainerStatus{
		p.Status.ContainerStatuses,
		p.Status.InitContainerStatuses,
		p.Status.EphemeralContainerStatuses,
	} {
		for i := range csList {
			if csList[i].State.Terminated != nil {
				record(csList[i].State.Terminated.FinishedAt.Time)
			}
		}
	}
	if !latest.IsZero() {
		return latest, true
	}
	for _, c := range p.Status.Conditions {
		if (c.Type == corev1.PodReady || c.Type == corev1.ContainersReady) &&
			c.Status == corev1.ConditionFalse {
			record(c.LastTransitionTime.Time)
		}
	}
	if !latest.IsZero() {
		return latest, true
	}
	return time.Time{}, false
}
