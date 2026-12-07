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
package lifecycle

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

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
	deps *probefw.Deps

	cleanupEnabled          bool
	jobTrackingStripEnabled bool
	sandboxNoIPHealDisabled bool

	sigkillEmitted       state.GaugeLedger[string]
	jobTrackingEmitted   state.GaugeLedger[string]
	jobTrackingFirstSeen state.FirstSeenLedger
	jobTrackingStreak    state.StreakLedger
	sandboxNoIPFirstSeen state.FirstSeenLedger
}

// NewPodTerminatingSigkillGuard constructs the pod-terminating-sigkill-guard check,
// resolving NODE_AUTOMATION_READY_TERMINATING_CLEANUP_ENABLED,
// NODE_AUTOMATION_JOB_TRACKING_STRIP_ENABLED, and
// NODE_AUTOMATION_POD_SANDBOX_NOIP_HEAL_ENABLED once at construction.
func NewPodTerminatingSigkillGuard(d *probefw.Deps) probefw.Check {
	c := &podTerminatingSigkillGuardCheck{
		deps:                    d,
		cleanupEnabled:          envx.Gate("NODE_AUTOMATION_READY_TERMINATING_CLEANUP_ENABLED", false),
		jobTrackingStripEnabled: envx.Gate("NODE_AUTOMATION_JOB_TRACKING_STRIP_ENABLED", true),
		sandboxNoIPHealDisabled: !envx.Gate("NODE_AUTOMATION_POD_SANDBOX_NOIP_HEAL_ENABLED", true),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNamePodTerminatingSigkillGuard,
		Gauge:         podTerminatingStuckGauge,
		Delete:        podTerminatingStuckGauge.DeleteLabelValues,
		WhyPrefix:     "pod terminating/sigkill issues: ",
		EventCooldown: podTerminatingEventCooldown,
		EventMaxSweep: podTerminatingMaxEventsPerSweep,
		Run:           c.run,
	})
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

func (c *podTerminatingSigkillGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	now := sc.Now
	em := sc.Events

	nodes, err := c.deps.AllNodes(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list nodes: %w", err)}
	}
	pods, err := c.deps.AllPods(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
	}

	var termRep, sigkillRep, jobTrackingRep, summaryRep probefw.SweepReport

	vas, vaErr := c.deps.AllVolumeAttachments(ctx)
	vaVerified := vaErr == nil || kube.IsCRDAbsent(vaErr)
	if vaErr != nil && !apierrors.IsForbidden(vaErr) && !kube.IsCRDAbsent(vaErr) {
		summaryRep.InfraErr(fmt.Errorf("list volumeattachments: %w", vaErr))
	}
	pvcs, pvcErr := c.deps.AllPVCs(ctx)
	pvcVerified := pvcErr == nil
	if pvcErr != nil && !apierrors.IsForbidden(pvcErr) {
		summaryRep.InfraErr(fmt.Errorf("list pvcs: %w", pvcErr))
	}
	pvs, pvErr := c.deps.AllPersistentVolumes(ctx)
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

	c.emitTerminatingAndSigkillEvents(ctx, em, termFindings, sigkillFindings)

	if c.cleanupEnabled && len(termFindings) > 0 {
		c.maybeForceDeleteStuckTerminatingPods(ctx, log, now, termFindings)
	}

	c.reconcilePodSandboxNoIP(
		ctx, log, now, em, pods, readyNodes,
		pvcByKey, pvByName, vaAttachedByNodePV,
		vaVerified, pvcVerified, pvVerified,
		termFindings, &termRep, &summaryRep,
	)

	c.scanJobTrackingAndIndexedDeadlocks(ctx, log, now, em, pods, &jobTrackingRep, &summaryRep)

	termRep.Close(sc.Check.Emitted(), podTerminatingStuckGauge.DeleteLabelValues)
	sigkillRep.Close(&c.sigkillEmitted, podNonOOMSigkillGauge.DeleteLabelValues)
	jobTrackingRep.Close(&c.jobTrackingEmitted, jobTrackingWedgeGauge.DeleteLabelValues)
	return summaryRep.Verdict("pod terminating/sigkill issues: ", ", ")
}

func nodeCondTrue(n *corev1.Node, condType string) bool {
	c := kube.NodeCondition(n, corev1.NodeConditionType(condType))
	return c != nil && c.Status == corev1.ConditionTrue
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
