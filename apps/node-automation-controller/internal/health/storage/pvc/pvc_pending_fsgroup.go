// pvc_pending_fsgroup.go — Pending PVC deadlock classification (>=10m) and
// Pod fsGroup recursive chown stall detection (>=5m) for pvc-lifecycle-guard.
package pvc

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *pvcLifecycleGuardCheck) scanPVCsAndFSGroup(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pendingRep *probefw.SweepReport,
	fsgroupRep *probefw.SweepReport,
	runtimeFSGroupRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	pvcs, err := c.AllPVCs(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("PVC list skipped (403)", "error", err)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list pvcs: %w", err))
		}
		pendingRep.CarryLedgerTo(&c.pendingEmitted, "pvc list skipped", summaryRep, nil)
		fsgroupRep.CarryLedgerTo(&c.fsgroupEmitted, "pvc list skipped", summaryRep, nil)
		runtimeFSGroupRep.CarryLedgerTo(&c.runtimeFSGroupEmitted, "pvc list skipped", summaryRep, nil)
		return
	}

	var pendingPVCs []*corev1.PersistentVolumeClaim
	boundPVCs := map[string]*corev1.PersistentVolumeClaim{}
	pendingSeenKeep := map[string]bool{}

	for i := range pvcs {
		pvc := &pvcs[i]
		if pvc.DeletionTimestamp != nil {
			continue
		}
		switch pvc.Status.Phase {
		case corev1.ClaimBound:
			boundPVCs[pvc.Namespace+"/"+pvc.Name] = pvc
		case corev1.ClaimPending:
			key := pvc.Namespace + "/" + pvc.Name
			if probefw.ConditionAgeOrPersisted(&c.pendingSeen, key, pvc.CreationTimestamp.Time, now, pvcPendingDeadlockMinAge, pendingSeenKeep, log) {
				pendingPVCs = append(pendingPVCs, pvc)
			}
		}
	}
	c.pendingSeen.Prune(func(k string) bool { return pendingSeenKeep[k] })

	if len(pendingPVCs) == 0 && len(boundPVCs) == 0 {
		c.fsgroupSeen.Prune(func(string) bool { return false })
		c.runtimeFSGroupSeen.Prune(func(string) bool { return false })
		return
	}

	// Lazily fetch Pods & Events only when at least 1 Pending or Bound PVC exists
	// (keeps empty-cluster TestRunInfraErrorMarksFail clean).
	pods, podsErr := c.AllPods(ctx)
	if podsErr != nil {
		if apierrors.IsForbidden(podsErr) {
			log.V(1).Info("Pod list skipped (403)", "error", podsErr)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list pods: %w", podsErr))
		}
	}
	events, eventsErr := c.AllEvents(ctx)
	if eventsErr != nil {
		if apierrors.IsForbidden(eventsErr) {
			log.V(1).Info("Event list skipped (403)", "error", eventsErr)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list events: %w", eventsErr))
		}
	}

	var scMap map[string]*storagev1.StorageClass
	scKnown := false
	if len(pendingPVCs) > 0 {
		scs, scErr := c.AllStorageClasses(ctx)
		switch {
		case scErr == nil:
			scKnown = true
			scMap = make(map[string]*storagev1.StorageClass, len(scs))
			for i := range scs {
				sc := &scs[i]
				scMap[sc.Name] = sc
			}
		case apierrors.IsForbidden(scErr) || kube.IsCRDAbsent(scErr):
			log.V(1).Info("StorageClass list skipped", "error", scErr)
		default:
			summaryRep.InfraErr(fmt.Errorf("list storageclasses: %w", scErr))
		}
	}

	var pvcEvents map[string][]*corev1.Event
	var podEvents map[string][]*corev1.Event
	if eventsErr == nil {
		pvcEvents = map[string][]*corev1.Event{}
		podEvents = map[string][]*corev1.Event{}
		for i := range events {
			ev := &events[i]
			ns := ev.InvolvedObject.Namespace
			if ns == "" {
				ns = ev.Namespace
			}
			key := ns + "/" + ev.InvolvedObject.Name
			switch ev.InvolvedObject.Kind {
			case "PersistentVolumeClaim":
				pvcEvents[key] = append(pvcEvents[key], ev)
			case "Pod":
				podEvents[key] = append(podEvents[key], ev)
			}
		}
	}

	// Build Pending Pod -> claimed PVC map for WaitForFirstConsumer correlation.
	pendingPodsByPVC := map[string][]*corev1.Pod{}
	if podsErr == nil {
		for i := range pods {
			pod := &pods[i]
			if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodPending {
				continue
			}
			for _, claim := range kube.PodClaimedPVCs(pod) {
				pendingPodsByPVC[pod.Namespace+"/"+claim] = append(pendingPodsByPVC[pod.Namespace+"/"+claim], pod)
			}
		}
	}

	for _, pvc := range pendingPVCs {
		pvcKey := pvc.Namespace + "/" + pvc.Name
		reason := classifyPendingPVC(pvc, scMap, scKnown, pvcEvents[pvcKey], pendingPodsByPVC[pvcKey], podEvents)
		pendingRep.Flag(pvcPendingDeadlockGauge, pvcKey+"/"+reason, []string{pvc.Namespace, pvc.Name, reason})
		summaryRep.Find(fmt.Sprintf("pvc/%s (%s)", pvcKey, reason))
	}

	if len(boundPVCs) == 0 {
		c.fsgroupSeen.Prune(func(string) bool { return false })
		c.runtimeFSGroupSeen.Prune(func(string) bool { return false })
		return
	}
	if podsErr != nil || eventsErr != nil {
		fsgroupRep.CarryLedgerTo(&c.fsgroupEmitted, "pods/events list skipped", summaryRep, nil)
		runtimeFSGroupRep.CarryLedgerTo(&c.runtimeFSGroupEmitted, "pods/events list skipped", summaryRep, nil)
		return
	}

	type runtimeFSGroupHit struct {
		pod  *corev1.Pod
		pvcs []string
	}
	var runtimeHits []runtimeFSGroupHit
	runtimeSeenKeep := map[string]bool{}
	fsgroupSeenKeep := map[string]bool{}
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodPending {
			continue
		}
		if !podHasContainerCreating(pod) {
			continue
		}
		if pod.Spec.SecurityContext == nil || pod.Spec.SecurityContext.FSGroup == nil {
			continue
		}
		if pod.Spec.SecurityContext.FSGroupChangePolicy != nil &&
			*pod.Spec.SecurityContext.FSGroupChangePolicy == corev1.FSGroupChangeOnRootMismatch {
			continue
		}
		claims := kube.PodClaimedPVCs(pod)
		if len(claims) == 0 {
			continue
		}
		allBound := true
		var largeOrRWXPVCs []string
		for _, claim := range claims {
			boundPVC := boundPVCs[pod.Namespace+"/"+claim]
			if boundPVC == nil {
				allBound = false
				break
			}
			if isLargeOrRWXBoundPVC(boundPVC) {
				largeOrRWXPVCs = append(largeOrRWXPVCs, claim)
			}
		}
		if !allBound {
			continue
		}
		podKey := pod.Namespace + "/" + pod.Name
		if hasRecentMountError(podEvents[podKey], now) {
			continue
		}

		scheduledSince, hasSched := podScheduledSince(pod)
		// G9 runtime fsGroup recursive chown stall (>3m) on large (>=50GiB) or RWX PVCs.
		if len(largeOrRWXPVCs) > 0 {
			runtimeExceeded := false
			if hasSched && !scheduledSince.IsZero() {
				runtimeExceeded = now.Sub(scheduledSince) > pvcRuntimeFSGroupStallMinAge
			} else {
				runtimeSeenKeep[podKey] = true
				if first, _ := c.runtimeFSGroupSeen.Observe(podKey, now); now.Sub(first) > pvcRuntimeFSGroupStallMinAge {
					runtimeExceeded = true
				}
			}
			if runtimeExceeded {
				runtimeHits = append(runtimeHits, runtimeFSGroupHit{pod: pod, pvcs: largeOrRWXPVCs})
			}
		}

		if !probefw.ConditionAgeOrPersisted(&c.fsgroupSeen, podKey, scheduledSince, now, podFSGroupStallMinAge, fsgroupSeenKeep, log) {
			continue
		}
		fsgroupRep.Flag(podFSGroupStallGauge, podKey, []string{pod.Namespace, pod.Name})
		summaryRep.Find(fmt.Sprintf("pod/%s (fsgroup_chown_stall)", podKey))
	}
	c.fsgroupSeen.Prune(func(k string) bool { return fsgroupSeenKeep[k] })
	c.runtimeFSGroupSeen.Prune(func(k string) bool { return runtimeSeenKeep[k] })

	if len(runtimeHits) > 0 {
		volOpSummary := c.queryVolumeOpCorrelation(ctx)
		for _, h := range runtimeHits {
			pod := h.pod
			podKey := pod.Namespace + "/" + pod.Name
			detail := fmt.Sprintf("pod/%s (runtime_fsgroup_chown_stall >%s pvcs=[%s]%s)",
				podKey, pvcRuntimeFSGroupStallMinAge, strings.Join(h.pvcs, ","), volOpSummary)
			runtimeFSGroupRep.Flag(pvcRuntimeFSGroupStallPostureGauge, podKey, []string{pod.Namespace, pod.Name})
			summaryRep.Find(detail)
			probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "runtime-fsgroup-stall/"+podKey,
				pvcExtEventCooldown, now, k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("fsgroup-stall."+pod.Name, podKey, now),
					Namespace: pod.Namespace,
					Reason:    pvcRuntimeFSGroupEventReason,
					Note:      detail,
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Pod",
						Namespace:  pod.Namespace,
						Name:       pod.Name,
						UID:        pod.UID,
					},
					ReportingInstance: c.Name,
				})
		}
	}
}

func (c *pvcLifecycleGuardCheck) queryVolumeOpCorrelation(ctx context.Context) string {
	samples, err := c.PromQuery(ctx, `max by (operation_name) (volume_operation_total_seconds_sum or volume_operation_total_seconds) > 0`)
	if err != nil || len(samples) == 0 {
		return ""
	}
	bestVal := 0.0
	bestOp := ""
	for _, s := range samples {
		if s.Value > bestVal {
			bestVal = s.Value
			bestOp = s.Label("operation_name")
		}
	}
	if bestVal <= 0 {
		return ""
	}
	if bestOp == "" {
		bestOp = "volume_op"
	}
	return fmt.Sprintf(" volume_operation_total_seconds[%s]=%.1fs", bestOp, bestVal)
}

func classifyPendingPVC(
	pvc *corev1.PersistentVolumeClaim,
	scMap map[string]*storagev1.StorageClass,
	scKnown bool,
	evs []*corev1.Event,
	claimingPods []*corev1.Pod,
	podEvents map[string][]*corev1.Event,
) string {
	scName := ""
	if pvc.Spec.StorageClassName != nil {
		scName = *pvc.Spec.StorageClassName
	}
	if scKnown && scName != "" && scMap[scName] == nil {
		return pvcDeadlockStorageClassNotFound
	}
	for _, ev := range evs {
		msgLower := strings.ToLower(ev.Message)
		if strings.Contains(msgLower, "storageclass") &&
			(strings.Contains(msgLower, "not found") || strings.Contains(msgLower, "does not exist")) {
			return pvcDeadlockStorageClassNotFound
		}
	}

	for _, ev := range evs {
		if ev.Reason == "ProvisioningFailed" ||
			ev.Reason == "FailedProvisioning" ||
			ev.Reason == "VolumeFailedProvisioning" ||
			strings.Contains(strings.ToLower(ev.Message), "failed to provision") {
			return pvcDeadlockFailedProvisioning
		}
	}

	for _, ev := range evs {
		if ev.Reason == "WaitForFirstConsumer" {
			return pvcDeadlockWaitForFirstConsumer
		}
	}
	scKnownImmediate := false
	if scKnown && scName != "" {
		if sc := scMap[scName]; sc != nil && sc.VolumeBindingMode != nil {
			if *sc.VolumeBindingMode == storagev1.VolumeBindingWaitForFirstConsumer {
				return pvcDeadlockWaitForFirstConsumer
			}
			if *sc.VolumeBindingMode == storagev1.VolumeBindingImmediate {
				scKnownImmediate = true
			}
		}
	}
	for _, pod := range claimingPods {
		for _, pev := range podEvents[pod.Namespace+"/"+pod.Name] {
			msgLower := strings.ToLower(pev.Message)
			if strings.Contains(msgLower, "volume node affinity conflict") ||
				strings.Contains(msgLower, "didn't match persistentvolume") {
				return pvcDeadlockWaitForFirstConsumer
			}
			if !scKnownImmediate && pev.Reason == "FailedScheduling" {
				return pvcDeadlockWaitForFirstConsumer
			}
		}
		if !scKnownImmediate {
			for _, cond := range pod.Status.Conditions {
				if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionFalse {
					return pvcDeadlockWaitForFirstConsumer
				}
			}
		}
	}

	return pvcDeadlockPendingTimeout
}

func podHasContainerCreating(pod *corev1.Pod) bool {
	for i := range pod.Status.ContainerStatuses {
		w := pod.Status.ContainerStatuses[i].State.Waiting
		if w != nil && w.Reason == "ContainerCreating" {
			return true
		}
	}
	for i := range pod.Status.InitContainerStatuses {
		w := pod.Status.InitContainerStatuses[i].State.Waiting
		if w != nil && w.Reason == "ContainerCreating" {
			return true
		}
	}
	return false
}

func podScheduledSince(pod *corev1.Pod) (time.Time, bool) {
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodScheduled &&
			cond.Status == corev1.ConditionTrue &&
			!cond.LastTransitionTime.IsZero() {
			return cond.LastTransitionTime.Time, true
		}
	}
	return time.Time{}, false
}

func hasRecentMountError(evs []*corev1.Event, now time.Time) bool {
	for _, ev := range evs {
		if ev.Reason != "FailedAttachVolume" && ev.Reason != "FailedMount" {
			continue
		}
		d := now.Sub(k8sevents.EventTime(ev))
		if d >= 0 && d <= podFSGroupMountErrMaxAge {
			return true
		}
	}
	return false
}
