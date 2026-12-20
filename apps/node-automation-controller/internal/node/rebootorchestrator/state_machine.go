// state_machine.go — DRAINING, REBOOTING, and SOAKING state machine passes
// for P13 Coordinated Graceful Drain & Maintenance Reboot Orchestrator.
package rebootorchestrator

import (
	"context"
	"fmt"
	"strconv"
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
		st = StateDraining
	}
	o.setActiveGauge(targetName, st)

	switch st {
	case StateLocked, StateDraining:
		safe, why, serr := o.checkSafetyGates(ctx, targetName, nodes, now)
		if serr != nil {
			return serr
		}
		if !safe {
			log.Info("ABORT reboot-orchestrator pre-reboot: safety gate tripped",
				"node", targetName, "state", st, "reason", why)
			unschedulable := false
			executed, perr := o.patchNodeAnnos(ctx, live, "reboot-orchestrator-abort-clear-lock", map[string]any{
				kube.AnnoRebootOrchestratorLock: nil,
				kube.AnnoRebootRequestNonce:     nil,
				kube.AnnoRebootRequestBootID:    nil,
			}, &unschedulable, now)
			if perr != nil {
				return fmt.Errorf("abort clear lock/uncordon on %s: %w", targetName, perr)
			}
			if !executed {
				return nil
			}
			o.releaseLeaseBestEffort(ctx, log, lease, live, now)
			return nil
		}
		if kube.IsControlPlane(live) {
			cpCount, cpHealthy := controlPlaneHealthyQuorum(nodes)
			if !o.cfg.AllowCP || !cpHealthy || cpCount < 3 {
				log.Info("ABORT reboot-orchestrator: control-plane quorum/policy check failed", "node", targetName)
				unschedulable := false
				executed, perr := o.patchNodeAnnos(ctx, live, "reboot-orchestrator-abort-cp", map[string]any{
					kube.AnnoRebootOrchestratorLock: nil,
				}, &unschedulable, now)
				if perr != nil {
					return fmt.Errorf("abort cp clear lock/uncordon on %s: %w", targetName, perr)
				}
				if !executed {
					return nil
				}
				o.releaseLeaseBestEffort(ctx, log, lease, live, now)
				return nil
			}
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
	forensics := heal.CaptureNodeForensics(ctx, o.cs, "reboot_drain_blocked", node, node.Name, now, map[string]string{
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

	unschedulable := false
	executed, perr := o.patchNodeAnnos(ctx, node, "reboot-orchestrator-abort-drain", map[string]any{
		kube.AnnoRebootOrchestratorLock: nil,
		kube.AnnoRebootRequestNonce:     nil,
		kube.AnnoRebootRequestBootID:    nil,
	}, &unschedulable, now)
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
		heal.ResolvePolicy(ctx, o.policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      o.queue,
			Severity:          "critical",
			GuardrailReason:   "reboot_timed_out",
			TargetKind:        "Node",
			TargetName:        node.Name,
			EvidenceSummary:   msg,
			ManualRunbookHint: "Check node-host-agent reboot execution and host console on " + node.Name,
			Forensics:         heal.CaptureNodeForensics(ctx, o.cs, "reboot_timed_out", node, node.Name, now, nil),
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
			heal.ResolvePolicy(ctx, o.policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      o.queue,
				Severity:          "critical",
				GuardrailReason:   "reboot_soak_not_ready_timed_out",
				TargetKind:        "Node",
				TargetName:        node.Name,
				EvidenceSummary:   msg,
				ManualRunbookHint: fmt.Sprintf("Investigate why cordoned node %s went NotReady during post-reboot soak", node.Name),
				Forensics:         heal.CaptureNodeForensics(ctx, o.cs, "reboot_soak_not_ready_timed_out", node, node.Name, now, nil),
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
			heal.ResolvePolicy(ctx, o.policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      o.queue,
				Severity:          "warning",
				GuardrailReason:   "reboot_condition_persisted",
				TargetKind:        "Node",
				TargetName:        node.Name,
				EvidenceSummary:   msg,
				ManualRunbookHint: fmt.Sprintf("Investigate persistent %s on cordoned node %s", activeCond, node.Name),
				Forensics:         heal.CaptureNodeForensics(ctx, o.cs, "reboot_condition_persisted", node, node.Name, now, nil),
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
