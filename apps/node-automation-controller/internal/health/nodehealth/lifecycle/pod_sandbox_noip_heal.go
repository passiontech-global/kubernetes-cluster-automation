// pod_sandbox_noip_heal.go — auto-remediation for controller-owned Ready-node
// pods wedged with PodReadyToStartContainers=False (PodSandboxNotReady /
// "pod sandbox has no IP address") and empty PodIP after CNI/Cilium restarts.
//
// Safety invariants:
//   - Controller-owned only (ReplicaSet, StatefulSet, DaemonSet) — standalone
//     and Job pods are never recycled here.
//   - Persistence window >= 4m (LastTransitionTime or FirstSeenLedger fallback)
//     to ignore transient pod startup CNI allocation.
//   - Rate-limited to at most 1 pod per normalized workload per sweep (plus
//     per-workload cooldown, HealAllowed maintenance mutex, budget, circuit
//     breaker, and WorkloadDisruptedThisSweep lock) so multi-replica workloads
//     like StatefulSet/RabbitMQ recover one member at a time.
//   - Terminating pods stuck beyond grace or hung in preStop with an IP-less
//     sandbox are force-deleted (GracePeriodSeconds=0 via heal.ForceDeletePod)
//     ONLY when verified free of claimed/attached PVCs and storage finalizers,
//     and never inside protected system namespaces.
package lifecycle

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	podSandboxNoIPMinAge           = 4 * time.Minute
	podSandboxNoIPHealCooldown     = 4 * time.Minute
	podSandboxNoIPMaxHealsSweep    = 5
	podSandboxNoIPEventReason      = "PodSandboxNoIPStuck"
	podSandboxNoIPTermEventReason  = "PodSandboxNoIPTerminatingStuck"
	podSandboxNoIPVolumeMountGrace = 15 * time.Minute
)

type sandboxNoIPCandidates struct {
	pod          *corev1.Pod
	node         *corev1.Node
	cond         corev1.PodCondition
	workloadKey  string
	controllerK  string
	terminating  bool
	hasStorage   bool
	hasPreStop   bool
	stuckReason  string
	terminatingD time.Duration
}

func (c *podTerminatingSigkillGuardCheck) reconcilePodSandboxNoIP(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	em *k8sevents.EventEmitter,
	pods []corev1.Pod,
	readyNodes map[string]*corev1.Node,
	pvcByKey map[string]*corev1.PersistentVolumeClaim,
	pvByName map[string]*corev1.PersistentVolume,
	vaAttachedByNodePV map[string]bool,
	vaVerified, pvcVerified, pvVerified bool,
	existingTermFindings []podTerminatingFinding,
	termRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	seenTerm := make(map[string]bool, len(existingTermFindings))
	for _, f := range existingTermFindings {
		seenTerm[f.pod.Namespace+"/"+f.pod.Name] = true
	}

	liveFS := map[string]bool{}
	var candidates []sandboxNoIPCandidates

	var (
		eventsLoaded bool
		podEvents    map[string][]corev1.Event
	)
	getPodEvents := func(pod *corev1.Pod) []corev1.Event {
		if !eventsLoaded {
			eventsLoaded = true
			if evs, err := c.deps.AllEvents(ctx); err == nil {
				podEvents = make(map[string][]corev1.Event, len(evs))
				for _, ev := range evs {
					if ev.InvolvedObject.Kind != "" && ev.InvolvedObject.Kind != "Pod" {
						continue
					}
					key := ev.InvolvedObject.Namespace + "/" + ev.InvolvedObject.Name
					podEvents[key] = append(podEvents[key], ev)
				}
			}
		}
		return podEvents[pod.Namespace+"/"+pod.Name]
	}

	for i := range pods {
		pod := &pods[i]
		if kube.IsPodDeleted(ctx, pod.UID) {
			continue
		}
		if pod.Annotations["kubernetes.io/config.mirror"] != "" || isCNIAgentPod(pod) {
			continue
		}
		if !isRecreatableSandboxControllerPod(pod) {
			continue
		}
		node := readyNodes[pod.Spec.NodeName]
		if node == nil {
			continue
		}
		cond, ok := kube.PodSandboxNoIPCondition(pod)
		if !ok {
			continue
		}
		terminating := pod.DeletionTimestamp != nil && !pod.DeletionTimestamp.IsZero()
		if !terminating && isVolumePermissionOrMountInProgress(now, pod, cond, pvcByKey, pvcVerified, getPodEvents) {
			log.V(1).Info("SKIP sandbox-noip check: fsGroup volume permission/mount setup in progress",
				"pod", pod.Namespace+"/"+pod.Name, "node", node.Name)
			continue
		}

		fsKey := "sandbox-noip/" + pod.Namespace + "/" + pod.Name + "/" + string(pod.UID)
		liveFS[fsKey] = true

		condAged := probefw.ConditionAgeOrPersisted(&c.sandboxNoIPFirstSeen, fsKey, cond.LastTransitionTime.Time, now, podSandboxNoIPMinAge, liveFS, log)

		if terminating {
			pastGrace := now.Sub(pod.DeletionTimestamp.Time)
			reqAge := now.Sub(deletionRequestedAt(pod))
			hasPreStop := podHasPreStopHook(pod)
			stuckPastGrace := pastGrace >= 0
			stuckPreStop := reqAge >= podSandboxNoIPMinAge && (hasPreStop || deletionGraceDur(pod) > podSandboxNoIPMinAge)
			if (!stuckPastGrace && !stuckPreStop) || (!condAged && reqAge < podSandboxNoIPMinAge) {
				continue
			}
			attachedVol, unverifiable := podHasAttachedVolume(pod, node, pvcByKey, pvByName, vaAttachedByNodePV, vaVerified, pvcVerified, pvVerified)
			storageFin := hasStorageProtectionFinalizer(pod, pvcByKey, pvByName)
			hasStorage := attachedVol || unverifiable || storageFin || len(kube.PodClaimedPVCs(pod)) > 0 ||
				!vaVerified || !pvcVerified || !pvVerified
			reason := "past_grace"
			if !stuckPastGrace {
				reason = "prestop_hung_no_ip"
			}
			candidates = append(candidates, sandboxNoIPCandidates{
				pod:          pod,
				node:         node,
				cond:         cond,
				workloadKey:  normalizedSandboxWorkloadKey(pod),
				controllerK:  kube.PodControllerKey(pod),
				terminating:  true,
				hasStorage:   hasStorage,
				hasPreStop:   hasPreStop,
				stuckReason:  reason,
				terminatingD: reqAge,
			})
			continue
		}

		if !condAged {
			continue
		}
		candidates = append(candidates, sandboxNoIPCandidates{
			pod:         pod,
			node:        node,
			cond:        cond,
			workloadKey: normalizedSandboxWorkloadKey(pod),
			controllerK: kube.PodControllerKey(pod),
			stuckReason: cmp.Or(cond.Reason, "PodSandboxNotReady"),
		})
	}

	c.sandboxNoIPFirstSeen.Prune(func(k string) bool { return liveFS[k] })

	if len(candidates) == 0 {
		return
	}

	slices.SortFunc(candidates, func(a, b sandboxNoIPCandidates) int {
		if x := cmp.Compare(a.pod.Namespace, b.pod.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})

	healedWorkloads := map[string]bool{}
	healsThisSweep := 0

	for _, cand := range candidates {
		pod := cand.pod
		podKey := pod.Namespace + "/" + pod.Name

		if cand.terminating {
			detail := fmt.Sprintf("sandbox-noip-terminating:%s(node=%s,reason=%s,storage=%v)",
				podKey, cand.node.Name, cand.stuckReason, cand.hasStorage)
			if !seenTerm[podKey] {
				termKey := pod.Namespace + "/" + pod.Name + "/" + cand.node.Name
				termRep.Flag(podTerminatingStuckGauge, termKey, []string{pod.Namespace, pod.Name, cand.node.Name})
				summaryRep.Find(detail)
			}
			em.Emit(ctx, "sandbox-noip-term."+pod.Namespace+"."+pod.Name, k8sevents.WarningEvent{
				Namespace: pod.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  pod.Namespace,
					Name:       pod.Name,
					UID:        pod.UID,
				},
				Reason: podSandboxNoIPTermEventReason,
				Note: fmt.Sprintf("Terminating Pod %s on Ready node %s is stuck with PodSandboxNotReady (empty PodIP, reason=%s, hasStorage=%v)",
					podKey, cand.node.Name, cand.stuckReason, cand.hasStorage),
			})
			if c.sandboxNoIPHealDisabled {
				continue
			}
			if cand.hasStorage ||
				isStatefulSetPod(pod) ||
				probefw.IsDBQuorumWorkload(pod.Labels) ||
				podHasHostPathVolume(pod) ||
				probefw.IsProtectedSystemNamespace(pod.Namespace) ||
				probefw.IsK0smotronHostedCPNamespace(pod.Namespace) {
				log.V(1).Info("SKIP force-delete for PodSandboxNotReady terminating pod due to storage/workload/system guard",
					"pod", podKey, "hasStorage", cand.hasStorage, "namespace", pod.Namespace)
				continue
			}
			if healedWorkloads[cand.workloadKey] || healsThisSweep >= podSandboxNoIPMaxHealsSweep {
				continue
			}
			healedWorkloads[cand.workloadKey] = true
			if c.forceDeleteSandboxNoIPPod(ctx, log, now, cand) {
				healsThisSweep++
			}
			continue
		}

		summaryRep.Find(fmt.Sprintf("sandbox-noip:%s(node=%s,reason=%s)",
			podKey, cand.node.Name, cand.stuckReason))
		em.Emit(ctx, "sandbox-noip."+pod.Namespace+"."+pod.Name, k8sevents.WarningEvent{
			Namespace: pod.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  pod.Namespace,
				Name:       pod.Name,
				UID:        pod.UID,
			},
			Reason: podSandboxNoIPEventReason,
			Note: fmt.Sprintf("Pod %s on Ready node %s stuck >=%s with %s and empty PodIP",
				podKey, cand.node.Name, podSandboxNoIPMinAge, cmp.Or(cand.cond.Message, cand.stuckReason)),
		})
		if c.sandboxNoIPHealDisabled {
			continue
		}
		if probefw.IsProtectedSystemNamespace(pod.Namespace) ||
			probefw.IsK0smotronHostedCPNamespace(pod.Namespace) {
			log.V(1).Info("SKIP delete for PodSandboxNotReady pod due to protected system namespace guard",
				"pod", podKey, "namespace", pod.Namespace)
			continue
		}
		if healedWorkloads[cand.workloadKey] || healsThisSweep >= podSandboxNoIPMaxHealsSweep {
			continue
		}
		healedWorkloads[cand.workloadKey] = true
		if c.deps.DeletePodHeal(ctx, log, probefw.PodHealOpts{
			Check:     CheckNamePodTerminatingSigkillGuard,
			TargetKey: "sandbox-noip/" + cand.controllerK,
			Pod:       pod,
			Cooldown:  podSandboxNoIPHealCooldown,
			Now:       now,
			Scope:     probefw.ScopeForPodOwner(pod),
		}) {
			healsThisSweep++
			log.Info("DELETE: recycled controller pod stuck with IP-less PodSandboxNotReady",
				"pod", podKey, "node", cand.node.Name, "workload", cand.workloadKey)
		}
	}
}

func (c *podTerminatingSigkillGuardCheck) forceDeleteSandboxNoIPPod(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	cand sandboxNoIPCandidates,
) bool {
	pod := cand.pod
	podKey := pod.Namespace + "/" + pod.Name
	targetKey := "sandbox-noip-term/" + cand.controllerK
	ck := probefw.SelfHealKey(CheckNamePodTerminatingSigkillGuard, targetKey)
	proceed, unverifiable := c.deps.HealAllowed(ctx, log, heal.GateOpts{
		Heals:    &c.deps.Heals,
		Key:      ck,
		Cooldown: podSandboxNoIPHealCooldown,
		Now:      now,
		Scope:    probefw.ScopeForPodOwner(pod),
		NodeName: pod.Spec.NodeName,
	})
	if unverifiable {
		c.deps.IncError(ctx)
		return false
	}
	if !proceed {
		return false
	}
	if allowed, reason := c.deps.TryAcquireTarget(ctx, CheckNamePodTerminatingSigkillGuard, targetKey, now); !allowed {
		c.deps.RefundGrant(ctx, now)
		log.Info("DEFER: sandbox-noip terminating heal target circuit open",
			"pod", podKey, "target", targetKey, "reason", reason)
		return false
	}

	deleted, err := heal.ForceDeletePod(heal.WithPolicy(ctx, c.deps.Policy), c.deps.CS, &c.deps.Heals, ck, pod, now)
	if err != nil {
		if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
			c.deps.RefundTarget(ctx, CheckNamePodTerminatingSigkillGuard, targetKey, now)
			c.deps.RefundGrant(ctx, now)
		}
		if apierrors.IsForbidden(err) {
			log.Info("SKIP: force-delete PodSandboxNotReady terminating pod forbidden (403)", "pod", podKey, "error", err)
		} else if !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			c.deps.IncError(ctx)
			log.Error(err, "force-delete PodSandboxNotReady terminating pod failed", "pod", podKey)
		}
		return false
	}
	if !deleted {
		c.deps.RefundTarget(ctx, CheckNamePodTerminatingSigkillGuard, targetKey, now)
		c.deps.RefundGrant(ctx, now)
		return false
	}
	c.deps.Census.MarkPodDeleted(pod.UID)
	log.Info("FORCE_DELETE: unblocked Terminating controller pod stuck with IP-less PodSandboxNotReady",
		"pod", podKey, "node", cand.node.Name, "reason", cand.stuckReason, "terminatingAge", cand.terminatingD.Round(time.Second))
	return true
}

func podHasHostPathVolume(pod *corev1.Pod) bool {
	for i := range pod.Spec.Volumes {
		if pod.Spec.Volumes[i].HostPath != nil {
			return true
		}
	}
	return false
}

func isRecreatableSandboxControllerPod(pod *corev1.Pod) bool {
	ctrl := metav1.GetControllerOf(pod)
	if ctrl == nil || ctrl.Name == "" {
		return false
	}
	switch ctrl.Kind {
	case "ReplicaSet", "StatefulSet", "DaemonSet":
		return true
	}
	return false
}

func normalizedSandboxWorkloadKey(pod *corev1.Pod) string {
	ctrl := metav1.GetControllerOf(pod)
	if ctrl == nil || ctrl.Name == "" {
		return pod.Namespace + "/Pod/" + pod.Name
	}
	normKind, normName := kube.NormalizeOwnerWorkload(ctrl.Kind, ctrl.Name)
	return pod.Namespace + "/" + normKind + "/" + normName
}

func isCNIAgentPod(pod *corev1.Pod) bool {
	if pod.Namespace != "kube-system" && pod.Namespace != "cilium" {
		return false
	}
	return strings.HasPrefix(pod.Name, "cilium-") ||
		strings.HasPrefix(pod.Name, "calico-") ||
		pod.Labels["k8s-app"] == "cilium" ||
		pod.Labels["k8s-app"] == "calico-node" ||
		pod.Labels["app.kubernetes.io/name"] == "cilium-agent"
}

func deletionRequestedAt(pod *corev1.Pod) time.Time {
	if pod.DeletionTimestamp == nil || pod.DeletionTimestamp.IsZero() {
		return time.Time{}
	}
	grace := deletionGraceDur(pod)
	return pod.DeletionTimestamp.Time.Add(-grace)
}

func deletionGraceDur(pod *corev1.Pod) time.Duration {
	if pod.DeletionGracePeriodSeconds != nil && *pod.DeletionGracePeriodSeconds >= 0 {
		return time.Duration(*pod.DeletionGracePeriodSeconds) * time.Second
	}
	if pod.Spec.TerminationGracePeriodSeconds != nil && *pod.Spec.TerminationGracePeriodSeconds >= 0 {
		return time.Duration(*pod.Spec.TerminationGracePeriodSeconds) * time.Second
	}
	return 30 * time.Second
}

func podHasPreStopHook(pod *corev1.Pod) bool {
	for i := range pod.Spec.Containers {
		if lc := pod.Spec.Containers[i].Lifecycle; lc != nil && lc.PreStop != nil {
			return true
		}
	}
	for i := range pod.Spec.InitContainers {
		if lc := pod.Spec.InitContainers[i].Lifecycle; lc != nil && lc.PreStop != nil {
			return true
		}
	}
	return false
}

func isVolumePermissionOrMountInProgress(
	now time.Time,
	pod *corev1.Pod,
	cond corev1.PodCondition,
	pvcByKey map[string]*corev1.PersistentVolumeClaim,
	pvcVerified bool,
	getEvents func(*corev1.Pod) []corev1.Event,
) bool {
	if !podHasFSGroupWithBoundPVC(pod, pvcByKey, pvcVerified) {
		return false
	}
	if podHasContainerProgressOrError(pod) {
		return false
	}
	for _, ev := range getEvents(pod) {
		if ev.InvolvedObject.UID != "" && pod.UID != "" && ev.InvolvedObject.UID != pod.UID {
			continue
		}
		reason := strings.ToLower(ev.Reason)
		if strings.Contains(reason, "volumepermissionchange") {
			return true
		}
		if (reason == "successfulattachvolume" || reason == "successfulmountvolume" || strings.Contains(reason, "mountvolume")) &&
			!hasExplicitCNIOrSandboxError(cond) {
			evTime := sandboxEventTime(ev)
			if evTime.IsZero() || now.Sub(evTime) <= podSandboxNoIPVolumeMountGrace {
				return true
			}
		}
	}
	return !hasExplicitCNIOrSandboxError(cond) && podInitializedFalse(pod)
}

func podHasFSGroupWithBoundPVC(pod *corev1.Pod, pvcByKey map[string]*corev1.PersistentVolumeClaim, pvcVerified bool) bool {
	if pod.Spec.SecurityContext == nil || pod.Spec.SecurityContext.FSGroup == nil {
		return false
	}
	claims := kube.PodClaimedPVCs(pod)
	if len(claims) == 0 {
		return false
	}
	if !pvcVerified {
		return true
	}
	for _, claim := range claims {
		if pvc := pvcByKey[pod.Namespace+"/"+claim]; pvc != nil && pvc.Status.Phase == corev1.ClaimBound {
			return true
		}
	}
	return false
}

func hasExplicitCNIOrSandboxError(cond corev1.PodCondition) bool {
	msg := strings.ToLower(strings.TrimSpace(cond.Message))
	return strings.Contains(msg, "cni") ||
		strings.Contains(msg, "network") ||
		strings.Contains(msg, "sandbox has no ip") ||
		strings.Contains(msg, "no ip address") ||
		strings.Contains(msg, "failed to create pod sandbox")
}

func podInitializedFalse(pod *corev1.Pod) bool {
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodInitialized && c.Status == corev1.ConditionFalse {
			return true
		}
	}
	return false
}

func podHasContainerProgressOrError(pod *corev1.Pod) bool {
	check := func(statuses []corev1.ContainerStatus) bool {
		for _, cs := range statuses {
			if cs.State.Running != nil || cs.State.Terminated != nil {
				return true
			}
			if w := cs.State.Waiting; w != nil && w.Reason != "" && w.Reason != "PodInitializing" {
				return true
			}
		}
		return false
	}
	return check(pod.Status.InitContainerStatuses) || check(pod.Status.ContainerStatuses)
}

func sandboxEventTime(ev corev1.Event) time.Time {
	if !ev.EventTime.IsZero() {
		return ev.EventTime.Time
	}
	if !ev.LastTimestamp.IsZero() {
		return ev.LastTimestamp.Time
	}
	if !ev.FirstTimestamp.IsZero() {
		return ev.FirstTimestamp.Time
	}
	return ev.CreationTimestamp.Time
}
