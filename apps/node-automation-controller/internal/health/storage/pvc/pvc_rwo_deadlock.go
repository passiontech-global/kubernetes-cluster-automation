// pvc_rwo_deadlock.go — Deployment(RollingUpdate) + RWO/RWOP PVC
// Multi-Attach deadlock detection (>=10m) and opt-in old-pod UID deletion.
package pvc

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const rwoDeadlockMaxHealsPerSweep = 3

func isRWOPVC(pvc *corev1.PersistentVolumeClaim) bool {
	for _, m := range pvc.Spec.AccessModes {
		if m == corev1.ReadWriteOnce || m == corev1.ReadWriteOncePod {
			return true
		}
	}
	return false
}

func (c *pvcLifecycleGuardCheck) scanRWORollingUpdateDeadlocks(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rwoRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	pvcs, err := c.AllPVCs(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("rwo deadlock pvc list: %w", err))
		}
		rwoRep.CarryLedgerTo(&c.rwoEmitted, "pvc list skipped", summaryRep, nil)
		return
	}

	var pendRWO []*corev1.PersistentVolumeClaim
	for i := range pvcs {
		p := &pvcs[i]
		if p.DeletionTimestamp != nil || !isRWOPVC(p) {
			continue
		}
		if p.Status.Phase == corev1.ClaimBound {
			// Also include Bound PVCs: an RWO PVC already Bound on an old pod's node
			// stays Bound while the RollingUpdate replacement Pending pod Multi-Attaches.
			pendRWO = append(pendRWO, p)
		}
	}
	if len(pendRWO) == 0 {
		c.rwoSeen.Prune(func(string) bool { return false })
		return
	}

	pods, podsErr := c.AllPods(ctx)
	events, eventsErr := c.AllEvents(ctx)
	deps, depsErr := c.AllDeployments(ctx)
	rss, rssErr := c.AllReplicaSets(ctx)
	nodes, nodesErr := c.AllNodes(ctx)
	if podsErr != nil || eventsErr != nil || depsErr != nil || rssErr != nil || nodesErr != nil {
		for _, lerr := range []error{podsErr, eventsErr, depsErr, rssErr, nodesErr} {
			if lerr != nil && !apierrors.IsForbidden(lerr) {
				summaryRep.InfraErr(fmt.Errorf("rwo deadlock census: %w", lerr))
				break
			}
		}
		rwoRep.CarryLedgerTo(&c.rwoEmitted, "rwo deadlock census skipped", summaryRep, nil)
		return
	}

	liveReadyNodes := make(map[string]bool, len(nodes))
	for i := range nodes {
		if kube.NodeReady(&nodes[i]) {
			liveReadyNodes[nodes[i].Name] = true
		}
	}

	rollingDeps := map[string]*appsv1.Deployment{}
	for i := range deps {
		d := &deps[i]
		if d.DeletionTimestamp != nil {
			continue
		}
		if d.Spec.Strategy.Type == "" || d.Spec.Strategy.Type == appsv1.RollingUpdateDeploymentStrategyType {
			rollingDeps[d.Namespace+"/"+d.Name] = d
		}
	}

	rsToDep := map[string]string{}
	for i := range rss {
		rs := &rss[i]
		for _, ref := range rs.OwnerReferences {
			if ref.Kind == "Deployment" && ref.Name != "" {
				rsToDep[rs.Namespace+"/"+rs.Name] = rs.Namespace + "/" + ref.Name
				break
			}
		}
	}

	multiAttachByPod := map[string]*corev1.Event{}
	for i := range events {
		ev := &events[i]
		if ev.InvolvedObject.Kind != "Pod" {
			continue
		}
		msgLower := strings.ToLower(ev.Message)
		if ev.Reason != "FailedAttachVolume" && !strings.Contains(msgLower, "multi-attach") {
			continue
		}
		if !strings.Contains(msgLower, "multi-attach") && !strings.Contains(msgLower, "already exclusively attached") {
			continue
		}
		ns := ev.InvolvedObject.Namespace
		if ns == "" {
			ns = ev.Namespace
		}
		pk := ns + "/" + ev.InvolvedObject.Name
		if prev, ok := multiAttachByPod[pk]; !ok || k8sevents.EventTime(ev).After(k8sevents.EventTime(prev)) {
			multiAttachByPod[pk] = ev
		}
	}

	podsByPVC := map[string][]*corev1.Pod{}
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, pod.UID) {
			continue
		}
		for _, claim := range kube.PodClaimedPVCs(pod) {
			podsByPVC[pod.Namespace+"/"+claim] = append(podsByPVC[pod.Namespace+"/"+claim], pod)
		}
	}

	podDep := func(pod *corev1.Pod) string {
		for _, ref := range pod.OwnerReferences {
			if ref.Kind == "ReplicaSet" && ref.Name != "" {
				return rsToDep[pod.Namespace+"/"+ref.Name]
			}
		}
		return ""
	}

	rwoKeep := map[string]bool{}
	rwoHealedCount := 0
	for _, pvc := range pendRWO {
		pvcKey := pvc.Namespace + "/" + pvc.Name
		claimPods := podsByPVC[pvcKey]
		if len(claimPods) < 2 {
			continue
		}
		var newPod *corev1.Pod
		var multiEv *corev1.Event
		var depKey string
		for _, pod := range claimPods {
			if pod.Status.Phase != corev1.PodPending {
				continue
			}
			ev := multiAttachByPod[pod.Namespace+"/"+pod.Name]
			if ev == nil {
				continue
			}
			dk := podDep(pod)
			if dk == "" || rollingDeps[dk] == nil {
				continue
			}
			newPod, multiEv, depKey = pod, ev, dk
			break
		}
		if newPod == nil {
			continue
		}

		// Find an older pod from a DIFFERENT ReplicaSet of the same Deployment
		// still holding the PVC on a live node (H8).
		newCtrl := metav1.GetControllerOf(newPod)
		var oldPod *corev1.Pod
		for _, pod := range claimPods {
			if pod.UID == newPod.UID && pod.Name == newPod.Name {
				continue
			}
			if pod.DeletionTimestamp != nil ||
				pod.Status.Phase == corev1.PodSucceeded ||
				pod.Status.Phase == corev1.PodFailed {
				continue
			}
			if pod.Spec.NodeName == "" || !liveReadyNodes[pod.Spec.NodeName] {
				continue
			}
			if podDep(pod) != depKey {
				continue
			}
			oldCtrl := metav1.GetControllerOf(pod)
			if newCtrl == nil || oldCtrl == nil || oldCtrl.Kind != "ReplicaSet" || newCtrl.Kind != "ReplicaSet" || oldCtrl.UID == newCtrl.UID {
				continue
			}
			if oldPod == nil || pod.CreationTimestamp.Before(&oldPod.CreationTimestamp) {
				oldPod = pod
			}
		}
		if oldPod == nil {
			continue
		}

		evAt := multiEv.FirstTimestamp.Time
		if evAt.IsZero() {
			evAt = k8sevents.EventTime(multiEv)
		}
		if !probefw.ConditionAgeOrPersisted(&c.rwoSeen, pvcKey, evAt, now, rwoDeadlockMinAge, rwoKeep, log) {
			continue
		}

		dep := rollingDeps[depKey]
		rwoRep.Flag(rwoRollingUpdateDeadlockGauge, pvcKey, []string{pvc.Namespace, dep.Name, pvc.Name})
		summaryRep.Find(fmt.Sprintf("pvc/%s (rwo_rollingupdate_deadlock dep=%s)", pvcKey, dep.Name))
		probefw.EmitWarningDeduped(ctx, c.CS, log, c.eventCooldown, "rwo/"+pvcKey,
			pvcExtEventCooldown, now, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("rwo-deadlock."+pvc.Name, pvcKey, now),
				Namespace: pvc.Namespace,
				Reason:    "RWORollingUpdateDeadlock",
				Note: fmt.Sprintf(
					"Deployment %s/%s RollingUpdate is deadlocked on RWO/RWOP PVC %s: pod %s Multi-Attach blocked by pod %s on live node %s",
					dep.Namespace, dep.Name, pvc.Name, newPod.Name, oldPod.Name, oldPod.Spec.NodeName),
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "PersistentVolumeClaim",
					Namespace:  pvc.Namespace,
					Name:       pvc.Name,
					UID:        pvc.UID,
				},
				ReportingInstance: c.Name,
			})

		if c.rwoHealEnabled && rwoHealedCount < rwoDeadlockMaxHealsPerSweep {
			if c.maybeDeleteOldRWOPod(ctx, log, now, dep, oldPod) {
				rwoHealedCount++
			}
		}
	}
	c.rwoSeen.Prune(func(k string) bool { return rwoKeep[k] })
}

func (c *pvcLifecycleGuardCheck) maybeDeleteOldRWOPod(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	dep *appsv1.Deployment,
	oldPod *corev1.Pod,
) bool {
	// Live GET/UID confirmation before deleting the old RWO-holding pod so a
	// pod recreated, terminating, or already gone since snapshot is skipped.
	livePod := oldPod
	if c.CS != nil {
		fetched, err := c.CS.CoreV1().Pods(oldPod.Namespace).Get(ctx, oldPod.Name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) {
				log.V(1).Info("SKIP: old RWO pod live confirm skipped",
					"pod", oldPod.Namespace+"/"+oldPod.Name, "error", err)
				return false
			}
			c.IncError(ctx)
			log.Error(err, "old RWO pod live confirm failed", "pod", oldPod.Namespace+"/"+oldPod.Name)
			return false
		}
		if (oldPod.UID != "" && fetched.UID != oldPod.UID) ||
			fetched.DeletionTimestamp != nil ||
			fetched.Status.Phase == corev1.PodSucceeded ||
			fetched.Status.Phase == corev1.PodFailed {
			log.Info("SKIP: old RWO pod changed state since snapshot",
				"pod", oldPod.Namespace+"/"+oldPod.Name)
			return false
		}
		livePod = fetched
	}

	ck := probefw.SelfHealKey(CheckNamePVCLifecycleGuard, "rwo/"+livePod.Namespace+"/"+dep.Name)
	if c.DeletePodHealOutcome(ctx, log, probefw.PodHealOpts{
		Check:             CheckNamePVCLifecycleGuard,
		HealKey:           ck,
		TargetKey:         "rwo/" + livePod.Namespace + "/" + dep.Name,
		Pod:               livePod,
		OwnerObj:          dep,
		Heals:             &c.rwoHeals,
		Cooldown:          rwoDeadlockHealCooldown,
		Now:               now,
		SkipDefaultMetric: true,
		RefundOnForbidden: true,
	}) == probefw.DeleteApplied {
		log.Info("ACTION: deleted old RWO-holding pod to unblock Deployment RollingUpdate",
			"pod", livePod.Namespace+"/"+livePod.Name, "deployment", dep.Name, "node", livePod.Spec.NodeName)
		return true
	}
	return false
}
