// state_machine.go — DRAINING, REBOOTING, and SOAKING state machine passes
// for P13 Coordinated Graceful Drain & Maintenance Reboot Orchestrator.
package rebootorchestrator

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

func (o *Orchestrator) driveActiveLease(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	nodes []corev1.Node,
	now time.Time,
) error {
	targetName := *lease.Spec.HolderIdentity
	live, err := o.cs.CoreV1().Nodes().Get(ctx, targetName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		log.Info("reboot-orchestrator target node vanished — releasing singleton Lease", "node", targetName)
		o.releaseLeaseBestEffort(ctx, log, lease, nil, now)
		return nil
	}
	if err != nil {
		return fmt.Errorf("get active reboot node %s: %w", targetName, err)
	}

	st := lease.Annotations[leaseAnnoState]
	if st == "" {
		st = StateLocked
	}
	o.setActiveGauge(targetName, st)

	// Emergency freeze kill-switch takes absolute precedence across ALL
	// active states (LOCKED, DRAINING, REBOOTING, SOAKING): halt immediately
	// without patching the Node (no reboot nonce re-stamp, lock clear, or
	// uncordon) or mutating/deleting the Lease.
	if o.verdict != nil {
		scope, verr := o.verdict.Scope(ctx, o.cs, o.dyn, now)
		if verr != nil {
			return fmt.Errorf("maintenance verdict unverifiable: %w", verr)
		}
		if scope.Signal == maintenance.SignalEmergencyFreeze {
			log.Info("FREEZE reboot-orchestrator: emergency freeze active — halting without node patch or lease mutation",
				"node", targetName, "state", st, "why", scope.Why)
			return nil
		}
	}

	switch st {
	case StateLocked:
		aborted, aerr := o.checkPreRebootAbort(ctx, log, lease, live, nodes, st, now)
		if aerr != nil || aborted {
			return aerr
		}
		if !live.Spec.Unschedulable || live.Annotations[kube.AnnoRebootOrchestratorLock] == "" {
			cordoned, cerr := o.cordonAndLockNode(ctx, live, StateLocked, lease.Annotations[leaseAnnoTrigger], now)
			if cerr != nil {
				return cerr
			}
			if !cordoned {
				o.releaseLeaseBestEffort(ctx, log, lease, live, now)
				return nil
			}
		}
		updatedLease, leaseUpdated, uerr := o.updateLeaseState(ctx, log, lease, live, map[string]string{
			leaseAnnoState:        StateDraining,
			leaseAnnoStateSince:   now.UTC().Format(time.RFC3339),
			leaseAnnoDrainStarted: now.UTC().Format(time.RFC3339),
		}, now)
		if uerr != nil {
			return uerr
		}
		if !leaseUpdated {
			return nil
		}
		o.recordState(live.Name, StateDraining)
		return o.runDrainPass(ctx, log, updatedLease, live, now)

	case StateDraining:
		aborted, aerr := o.checkPreRebootAbort(ctx, log, lease, live, nodes, st, now)
		if aerr != nil || aborted {
			return aerr
		}
		return o.runDrainPass(ctx, log, lease, live, now)

	case StateRebooting:
		return o.runRebootingPass(ctx, log, lease, live, now)

	case StateSoaking:
		return o.runSoakingPass(ctx, log, lease, live, now)

	default:
		log.Info("WARN: unknown reboot-orchestrator state — resetting Lease", "node", targetName, "state", st)
		o.releaseLeaseBestEffort(ctx, log, lease, live, now)
		return nil
	}
}

func (o *Orchestrator) runDrainPass(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	node *corev1.Node,
	now time.Time,
) error {
	o.setActiveGauge(node.Name, StateDraining)

	evictable, remaining, err := o.listNodeDrainPods(ctx, node.Name)
	if err != nil {
		return fmt.Errorf("list pods on %s for drain: %w", node.Name, err)
	}

	if len(evictable) == 0 && remaining == 0 {
		return o.enterRebootingState(ctx, log, lease, node, now)
	}

	pdbRefused := false
	for i := range evictable {
		pod := &evictable[i]
		evicted, refused, _, eerr := heal.EvictPodNotFound(ctx, o.cs, nil, "", pod, now)
		if eerr != nil {
			log.Error(eerr, "pod eviction error during node drain", "node", node.Name, "pod", pod.Namespace+"/"+pod.Name)
			metrics.IncError(o.queue)
			continue
		}
		if refused && !evicted {
			pdbRefused = true
		}
	}

	drainStarted := now
	if ts, perr := time.Parse(time.RFC3339, lease.Annotations[leaseAnnoDrainStarted]); perr == nil {
		drainStarted = ts
	}
	if now.Sub(drainStarted) >= o.cfg.DrainTimeout {
		return o.abortDrainTimeout(ctx, log, lease, node, remaining, pdbRefused, now)
	}

	// Renew Lease timestamp so heartbeat stays fresh while draining.
	if _, _, uerr := o.updateLeaseState(ctx, log, lease, node, map[string]string{
		leaseAnnoState: StateDraining,
	}, now); uerr != nil {
		return uerr
	}
	return nil
}

func (o *Orchestrator) listNodeDrainPods(ctx context.Context, nodeName string) (evictable []corev1.Pod, remaining int, err error) {
	err = kube.ListEach(ctx, metav1.ListOptions{
		FieldSelector: "spec.nodeName=" + nodeName,
		Limit:         kube.DefaultListPageSize,
	}, kube.Pods(o.cs, metav1.NamespaceAll), func(items []corev1.Pod) error {
		for i := range items {
			p := &items[i]
			if p.Spec.NodeName != nodeName {
				continue
			}
			if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			if p.Annotations[mirrorPodAnno] != "" || isDaemonSetPod(p) {
				continue
			}
			if metav1.GetControllerOf(p) == nil {
				// Refuse/skip standalone controller-less pods so they are
				// never evicted or permanently destroyed by rebooting the
				// node underneath them.
				remaining++
				continue
			}
			remaining++
			if p.DeletionTimestamp == nil {
				evictable = append(evictable, *p)
			}
		}
		return nil
	})
	return evictable, remaining, err
}

func isDaemonSetPod(p *corev1.Pod) bool {
	for _, ref := range p.OwnerReferences {
		if ref.Kind == "DaemonSet" {
			return true
		}
	}
	return false
}

func (o *Orchestrator) abortDrainTimeout(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	node *corev1.Node,
	remaining int,
	pdbRefused bool,
	now time.Time,
) error {
	rebootDrainBlocksTotal.WithLabelValues(node.Name).Inc()
	o.drainBackoffs.Stamp(node.Name, now)

	msg := fmt.Sprintf("Drain timed out after %s on node %s (%d non-DaemonSet pod(s) remaining, pdbRefused=%t); aborting reboot orchestration and releasing Lease",
		o.cfg.DrainTimeout, node.Name, remaining, pdbRefused)
	log.Info("ABORT DRAIN: "+msg, "node", node.Name)

	_ = k8sevents.EmitWarningEvent(ctx, o.cs, k8sevents.WarningEvent{
		Namespace:         "default",
		Name:              k8sevents.TruncatedEventName("reboot-drain-blocked", node.Name, now),
		Regarding:         nodeObjRef(node),
		Reason:            "RebootDrainBlocked",
		Note:              msg,
		ReportingInstance: o.queue,
		Now:               now,
	})

	pol := heal.ResolvePolicy(ctx, o.policy)
	forensics := o.captureForensicsIfEnabled(ctx, pol, "reboot_drain_blocked", node, now, map[string]string{
		"drain_timeout":  o.cfg.DrainTimeout.String(),
		"remaining_pods": strconv.Itoa(remaining),
		"pdb_refused":    strconv.FormatBool(pdbRefused),
	})
	pol.Escalate(ctx, heal.EscalationEvent{
		SourceModule:      o.queue,
		Severity:          "critical",
		GuardrailReason:   "reboot_drain_blocked",
		TargetKind:        "Node",
		TargetName:        node.Name,
		EvidenceSummary:   msg,
		ManualRunbookHint: fmt.Sprintf("Inspect PodDisruptionBudgets blocking eviction on node %s before retrying reboot", node.Name),
		Forensics:         forensics,
		Node:              node,
	})

	unschedulable := shouldUncordonOnAbort(node, "drain_timeout")
	executed, perr := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-abort-drain", map[string]any{
		kube.AnnoRebootOrchestratorLock: nil,
		kube.AnnoRebootRequestNonce:     nil,
		kube.AnnoRebootRequestBootID:    nil,
	}, unschedulable, now)
	if perr != nil {
		return fmt.Errorf("clear reboot-orchestrator lock on drain abort for %s: %w", node.Name, perr)
	}
	if !executed {
		return nil
	}
	o.releaseLeaseBestEffort(ctx, log, lease, node, now)
	return nil
}

func (o *Orchestrator) enterRebootingState(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	node *corev1.Node,
	now time.Time,
) error {
	nonce := lease.Annotations[leaseAnnoNonce]
	if nonce == "" {
		nonce = o.nonceFn()
	}
	bootID := lease.Annotations[leaseAnnoBootID]
	if bootID == "" {
		bootID = node.Status.NodeInfo.BootID
	}

	_, leaseExecuted, uerr := o.updateLeaseState(ctx, log, lease, node, map[string]string{
		leaseAnnoState:      StateRebooting,
		leaseAnnoStateSince: now.UTC().Format(time.RFC3339),
		leaseAnnoNonce:      nonce,
		leaseAnnoBootID:     bootID,
	}, now)
	if uerr != nil {
		return uerr
	}
	if !leaseExecuted {
		return nil
	}
	executed, err := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-stamp-nonce", map[string]any{
		kube.AnnoRebootRequestNonce:  nonce,
		kube.AnnoRebootRequestBootID: bootID,
	}, nil, now)
	if err != nil {
		return fmt.Errorf("stamp reboot request nonce on %s: %w", node.Name, err)
	}
	if !executed {
		return nil
	}
	o.recordState(node.Name, StateRebooting)
	log.Info("reboot-orchestrator REBOOTING: stamped nonce-authenticated reboot request",
		"node", node.Name, "bootID", bootID)
	return nil
}

func (o *Orchestrator) runRebootingPass(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	node *corev1.Node,
	now time.Time,
) error {
	o.setActiveGauge(node.Name, StateRebooting)
	recordedBootID := lease.Annotations[leaseAnnoBootID]
	curBootID := node.Status.NodeInfo.BootID

	if recordedBootID != "" && curBootID != "" && curBootID != recordedBootID && kube.NodeReady(node) {
		log.Info("reboot-orchestrator BootID changed + Ready=True -> SOAKING",
			"node", node.Name, "prevBootID", recordedBootID, "newBootID", curBootID)
		_, err := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-clear-request-nonce", map[string]any{
			kube.AnnoRebootRequestNonce:  nil,
			kube.AnnoRebootRequestBootID: nil,
		}, nil, now)
		if err != nil {
			return fmt.Errorf("clear reboot request annotations on %s: %w", node.Name, err)
		}
		soakStart := ""
		if o.anyTriggerActive(node) == "" {
			soakStart = now.UTC().Format(time.RFC3339)
		}
		updatedLease, executed, uerr := o.updateLeaseState(ctx, log, lease, node, map[string]string{
			leaseAnnoState:       StateSoaking,
			leaseAnnoStateSince:  now.UTC().Format(time.RFC3339),
			leaseAnnoSoakStarted: soakStart,
			leaseAnnoBootID:      curBootID,
		}, now)
		if uerr != nil {
			return uerr
		}
		if !executed {
			return nil
		}
		o.recordState(node.Name, StateSoaking)
		_ = updatedLease
		return nil
	}

	since := now
	if ts, perr := time.Parse(time.RFC3339, lease.Annotations[leaseAnnoStateSince]); perr == nil {
		since = ts
	}
	if now.Sub(since) >= o.cfg.RebootTimeout {
		msg := fmt.Sprintf("Reboot timed out after %s waiting for BootID change on node %s (bootID=%s)",
			o.cfg.RebootTimeout, node.Name, curBootID)
		log.Info("ABORT REBOOT: "+msg, "node", node.Name)
		_ = k8sevents.EmitWarningEvent(ctx, o.cs, k8sevents.WarningEvent{
			Namespace:         "default",
			Name:              k8sevents.TruncatedEventName("reboot-timed-out", node.Name, now),
			Regarding:         nodeObjRef(node),
			Reason:            "RebootTimedOut",
			Note:              msg,
			ReportingInstance: o.queue,
			Now:               now,
		})
		pol := heal.ResolvePolicy(ctx, o.policy)
		pol.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      o.queue,
			Severity:          "critical",
			GuardrailReason:   "reboot_timed_out",
			TargetKind:        "Node",
			TargetName:        node.Name,
			EvidenceSummary:   msg,
			ManualRunbookHint: "Check node-host-agent reboot execution and host console on " + node.Name,
			Forensics:         o.captureForensicsIfEnabled(ctx, pol, "reboot_timed_out", node, now, nil),
			Node:              node,
		})
		executed, perr := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-timeout-cleanup", map[string]any{
			kube.AnnoRebootOrchestratorLock: nil,
			kube.AnnoRebootRequestNonce:     nil,
			kube.AnnoRebootRequestBootID:    nil,
			kube.AnnoLastRebootOrchestrated: now.UTC().Format(time.RFC3339),
		}, nil, now)
		if perr != nil {
			return fmt.Errorf("clear reboot-orchestrator lock on reboot timeout for %s: %w", node.Name, perr)
		}
		if !executed {
			return nil
		}
		o.nodeCooldowns.Stamp(node.Name, now)
		o.releaseLeaseBestEffort(ctx, log, lease, node, now)
		return nil
	}

	// Recover idempotently if enterRebootingState transitioned the Lease to
	// StateRebooting before a transient Node PATCH failure prevented stamping
	// AnnoRebootRequestNonce / AnnoRebootRequestBootID onto the Node.
	if recordedBootID != "" && curBootID == recordedBootID {
		leaseNonce := lease.Annotations[leaseAnnoNonce]
		if leaseNonce != "" &&
			(node.Annotations[kube.AnnoRebootRequestNonce] != leaseNonce ||
				node.Annotations[kube.AnnoRebootRequestBootID] != recordedBootID) {
			executed, err := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-stamp-nonce", map[string]any{
				kube.AnnoRebootRequestNonce:  leaseNonce,
				kube.AnnoRebootRequestBootID: recordedBootID,
			}, nil, now)
			if err != nil {
				return fmt.Errorf("re-stamp reboot request nonce on %s: %w", node.Name, err)
			}
			if executed {
				o.recordState(node.Name, StateRebooting)
				log.Info("reboot-orchestrator REBOOTING: re-stamped nonce-authenticated reboot request",
					"node", node.Name, "bootID", recordedBootID)
			}
		}
	}

	return o.renewLeaseIfNeeded(ctx, log, lease, node, now)
}

func (o *Orchestrator) runSoakingPass(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	node *corev1.Node,
	now time.Time,
) error {
	o.setActiveGauge(node.Name, StateSoaking)
	if !kube.NodeReady(node) {
		soakEntry := now
		if ts, perr := time.Parse(time.RFC3339, lease.Annotations[leaseAnnoStateSince]); perr == nil {
			soakEntry = ts
		}
		if now.Sub(soakEntry) >= 3*o.cfg.SoakDuration {
			msg := fmt.Sprintf("Node %s remained NotReady during post-reboot soak for %s; keeping cordoned and releasing Lease",
				node.Name, now.Sub(soakEntry).Truncate(time.Second))
			log.Info("ABORT SOAK: "+msg, "node", node.Name)
			_ = k8sevents.EmitWarningEvent(ctx, o.cs, k8sevents.WarningEvent{
				Namespace:         "default",
				Name:              k8sevents.TruncatedEventName("reboot-soak-not-ready", node.Name, now),
				Regarding:         nodeObjRef(node),
				Reason:            "RebootSoakNotReadyTimedOut",
				Note:              msg,
				ReportingInstance: o.queue,
				Now:               now,
			})
			pol := heal.ResolvePolicy(ctx, o.policy)
			pol.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      o.queue,
				Severity:          "critical",
				GuardrailReason:   "reboot_soak_not_ready_timed_out",
				TargetKind:        "Node",
				TargetName:        node.Name,
				EvidenceSummary:   msg,
				ManualRunbookHint: fmt.Sprintf("Investigate why cordoned node %s went NotReady during post-reboot soak", node.Name),
				Forensics:         o.captureForensicsIfEnabled(ctx, pol, "reboot_soak_not_ready_timed_out", node, now, nil),
				Node:              node,
			})
			executed, perr := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-soak-notready-abort", map[string]any{
				kube.AnnoRebootOrchestratorLock: nil,
				kube.AnnoRebootRequestNonce:     nil,
				kube.AnnoRebootRequestBootID:    nil,
				kube.AnnoLastRebootOrchestrated: now.UTC().Format(time.RFC3339),
			}, nil, now)
			if perr != nil {
				return fmt.Errorf("clear reboot-orchestrator lock on soak NotReady abort for %s: %w", node.Name, perr)
			}
			if !executed {
				return nil
			}
			o.nodeCooldowns.Stamp(node.Name, now)
			o.releaseLeaseBestEffort(ctx, log, lease, node, now)
			return nil
		}
		if lease.Annotations[leaseAnnoSoakStarted] != "" {
			_, _, err := o.updateLeaseState(ctx, log, lease, node, map[string]string{
				leaseAnnoSoakStarted: "",
			}, now)
			return err
		}
		return o.renewLeaseIfNeeded(ctx, log, lease, node, now)
	}
	if activeCond := o.anyTriggerActive(node); activeCond != "" {
		soakEntry := now
		if ts, perr := time.Parse(time.RFC3339, lease.Annotations[leaseAnnoStateSince]); perr == nil {
			soakEntry = ts
		}
		if now.Sub(soakEntry) >= 3*o.cfg.SoakDuration {
			msg := fmt.Sprintf("Trigger condition %s persisted after reboot on node %s; keeping cordoned and releasing Lease", activeCond, node.Name)
			log.Info("ABORT SOAK: "+msg, "node", node.Name)
			_ = k8sevents.EmitWarningEvent(ctx, o.cs, k8sevents.WarningEvent{
				Namespace:         "default",
				Name:              k8sevents.TruncatedEventName("reboot-condition-persisted", node.Name, now),
				Regarding:         nodeObjRef(node),
				Reason:            "RebootConditionPersisted",
				Note:              msg,
				ReportingInstance: o.queue,
				Now:               now,
			})
			pol := heal.ResolvePolicy(ctx, o.policy)
			pol.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      o.queue,
				Severity:          "warning",
				GuardrailReason:   "reboot_condition_persisted",
				TargetKind:        "Node",
				TargetName:        node.Name,
				EvidenceSummary:   msg,
				ManualRunbookHint: fmt.Sprintf("Investigate persistent %s on cordoned node %s", activeCond, node.Name),
				Forensics:         o.captureForensicsIfEnabled(ctx, pol, "reboot_condition_persisted", node, now, nil),
				Node:              node,
			})
			executed, perr := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-soak-abort", map[string]any{
				kube.AnnoRebootOrchestratorLock: nil,
				kube.AnnoRebootRequestNonce:     nil,
				kube.AnnoRebootRequestBootID:    nil,
				kube.AnnoLastRebootOrchestrated: now.UTC().Format(time.RFC3339),
			}, nil, now)
			if perr != nil {
				return fmt.Errorf("clear reboot-orchestrator lock on soak abort for %s: %w", node.Name, perr)
			}
			if !executed {
				return nil
			}
			o.nodeCooldowns.Stamp(node.Name, now)
			o.releaseLeaseBestEffort(ctx, log, lease, node, now)
			return nil
		}
		if lease.Annotations[leaseAnnoSoakStarted] != "" {
			_, _, err := o.updateLeaseState(ctx, log, lease, node, map[string]string{
				leaseAnnoSoakStarted: "",
			}, now)
			return err
		}
		return o.renewLeaseIfNeeded(ctx, log, lease, node, now)
	}

	soakStartRaw := lease.Annotations[leaseAnnoSoakStarted]
	if soakStartRaw == "" {
		_, _, err := o.updateLeaseState(ctx, log, lease, node, map[string]string{
			leaseAnnoSoakStarted: now.UTC().Format(time.RFC3339),
		}, now)
		return err
	}
	soakStart, err := time.Parse(time.RFC3339, soakStartRaw)
	if err != nil {
		_, _, uerr := o.updateLeaseState(ctx, log, lease, node, map[string]string{
			leaseAnnoSoakStarted: now.UTC().Format(time.RFC3339),
		}, now)
		return uerr
	}
	if now.Sub(soakStart) < o.cfg.SoakDuration {
		return o.renewLeaseIfNeeded(ctx, log, lease, node, now)
	}

	// SOAKING -> COMPLETE: uncordon, clear annotations, stamp cooldown, release Lease.
	unschedulable := false
	executed, perr := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-complete-uncordon", map[string]any{
		kube.AnnoRebootOrchestratorLock: nil,
		kube.AnnoRebootRequestNonce:     nil,
		kube.AnnoRebootRequestBootID:    nil,
		kube.AnnoLastRebootOrchestrated: now.UTC().Format(time.RFC3339),
	}, &unschedulable, now)
	if perr != nil {
		return fmt.Errorf("complete uncordon on %s: %w", node.Name, perr)
	}
	if !executed {
		return nil
	}
	o.nodeCooldowns.Stamp(node.Name, now)
	o.recordState(node.Name, StateComplete)
	o.releaseLeaseBestEffort(ctx, log, lease, node, now)
	log.Info("reboot-orchestrator COMPLETE: post-reboot soak passed -> uncordoned & Lease released",
		"node", node.Name, "bootID", node.Status.NodeInfo.BootID)
	return nil
}

func (o *Orchestrator) checkPreRebootAbort(
	ctx context.Context,
	log logr.Logger,
	lease *coordinationv1.Lease,
	live *corev1.Node,
	nodes []corev1.Node,
	st string,
	now time.Time,
) (bool, error) {
	targetName := live.Name
	safe, why, serr := o.checkSafetyGates(ctx, targetName, nodes, now)
	if serr != nil {
		return false, serr
	}
	if !safe {
		log.Info("ABORT reboot-orchestrator pre-reboot: safety gate tripped",
			"node", targetName, "state", st, "reason", why)
		unsched := shouldUncordonOnAbort(live, why)
		executed, perr := o.patchNodeAnnos(ctx, live, "reboot-orchestrator-abort-clear-lock", map[string]any{
			kube.AnnoRebootOrchestratorLock: nil,
			kube.AnnoRebootRequestNonce:     nil,
			kube.AnnoRebootRequestBootID:    nil,
		}, unsched, now)
		if perr != nil {
			return false, fmt.Errorf("abort clear lock/uncordon on %s: %w", targetName, perr)
		}
		if !executed {
			return true, nil
		}
		o.releaseLeaseBestEffort(ctx, log, lease, live, now)
		return true, nil
	}
	if kube.IsControlPlane(live) {
		cpCount, cpHealthy := controlPlaneHealthyQuorum(nodes)
		if !o.cfg.AllowCP || !cpHealthy || cpCount < 3 {
			log.Info("ABORT reboot-orchestrator: control-plane quorum/policy check failed", "node", targetName)
			unsched := shouldUncordonOnAbort(live, "cp_quorum_lost")
			executed, perr := o.patchNodeAnnos(ctx, live, "reboot-orchestrator-abort-cp", map[string]any{
				kube.AnnoRebootOrchestratorLock: nil,
				kube.AnnoRebootRequestNonce:     nil,
				kube.AnnoRebootRequestBootID:    nil,
			}, unsched, now)
			if perr != nil {
				return false, fmt.Errorf("abort cp clear lock/uncordon on %s: %w", targetName, perr)
			}
			if !executed {
				return true, nil
			}
			o.releaseLeaseBestEffort(ctx, log, lease, live, now)
			return true, nil
		}
	}
	return false, nil
}

// shouldUncordonOnAbort returns &false (uncordon) ONLY when this orchestrator
// holds AnnoRebootOrchestratorLock on the node, the node is Ready, no medik8s
// or out-of-service taints are present, and the abort reason is NOT a
// target-node / external-remediation / partition / CP-quorum hold.
func shouldUncordonOnAbort(node *corev1.Node, abortReason string) *bool {
	if node == nil {
		return nil
	}
	if node.Annotations[kube.AnnoRebootOrchestratorLock] == "" {
		return nil
	}
	if !kube.NodeReady(node) {
		return nil
	}
	if kube.NodeHasOutOfServiceTaint(node) || hasMedik8sTaint(node) {
		return nil
	}
	if isHoldAbortReason(abortReason) {
		return nil
	}
	unsched := false
	return &unsched
}

func isHoldAbortReason(reason string) bool {
	return strings.HasPrefix(reason, "medik8s_remediation_active") ||
		strings.HasPrefix(reason, "kured_lock_active") ||
		strings.HasPrefix(reason, "maintenance_target_node") ||
		strings.HasPrefix(reason, "maintenance_cluster_wide") ||
		strings.HasPrefix(reason, "autopilot_plan_active") ||
		strings.HasPrefix(reason, "partition_guard_frozen") ||
		reason == "cp_quorum_lost"
}

func (o *Orchestrator) captureForensicsIfEnabled(
	ctx context.Context,
	pol *heal.Policy,
	reason string,
	node *corev1.Node,
	now time.Time,
	extra map[string]string,
) *httpx.ForensicBundle {
	if !pol.EscalationEnabled() {
		return nil
	}
	return heal.CaptureNodeForensics(ctx, o.cs, reason, node, node.Name, now, extra)
}
