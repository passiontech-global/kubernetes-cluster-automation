// dead-node-sweeper — port of hooks/90-dead-node-sweeper.sh.
//
// This file holds the sweep driver: the per-cycle run() and its
// verdict loop. The safety story (why the out-of-service taint, the
// fail-closed evidence ladder, the stateful split-brain gate) lives in
// doc.go — read it before touching any of this. Wiring is setup.go,
// the verdict is verdict.go, the stateful holder checks and the fence
// application are stateful_holders.go, and the two per-cycle read
// phases are sweep_phases.go.
package deadnodesweeper

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/fencecfg"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// deadNodeCap: nodes tainted per cycle — wrong verdicts must
	// never take more than one node at a time.
	deadNodeCap = 1
	// outOfServiceTaintValue is the taint's effect — the Kubernetes
	// native "node is fenced" signal lives in
	// kube.TaintNodeOutOfService: node lifecycle controller
	// force-deletes the pods, attach-detach controller
	// force-detaches the volumes.
	outOfServiceTaintValue = "nodeshutdown"
)

func (s *deadNodeSweeper) run(ctx context.Context) error {
	log := logf.FromContext(ctx)
	// Drop any aborted sweep's leftover emissions so this sweep's
	// ledger state reflects only what THIS run measured.
	s.statefulSkipEmitted.Begin()
	s.fencedWithoutSNREmitted.Begin()

	nodes, err := kube.ListNodesCached(ctx, s.nodeReader, s.cs)
	if err != nil {
		return fmt.Errorf("list nodes: %w", err)
	}
	nodeByName, nodeNames, notReadyNodes, untainted :=
		s.reconcileRecoveredNodes(ctx, nodes)

	// Carry-forward: a without-SNR fence counter series stays alive
	// while its node still exists — re-emit every tracked tuple whose
	// node this census listed so the end-of-sweep Prune keeps it.
	// "Node absent" is the only resolve signal a fence counter has,
	// and only a sweep that actually listed the cluster may claim it.
	for key, lv := range s.fencedWithoutSNREmitted.Last() {
		if nodeNames[lv[0]] {
			s.fencedWithoutSNREmitted.Emit(key, lv...)
		}
	}

	// Every node Ready = nothing can be fenced this cycle, so skip
	// the pod census entirely: it is by far the biggest read this
	// module makes and the all-Ready happy path never consumes it.
	// A stuck pod on a since-deleted node could only produce a
	// skip-log anyway.
	if len(notReadyNodes) == 0 {
		log.Info("sweep done — all nodes Ready", "untainted", untainted)
		s.statefulSkipEmitted.Prune(metrics.DeadNodeUnfencedStatefulSkipped.DeleteLabelValues)
		s.fencedWithoutSNREmitted.Prune(metrics.DeadNodeFencedWithoutSNRTotal.DeleteLabelValues)
		return nil
	}

	// Early PartitionGuard short-circuit: when the cluster partition guard is
	// frozen, no out-of-service fencing may execute. Bail before expensive
	// cluster-wide Pod/CRD/VA/PVC/PV LISTs and kubelet/BMC probes, carrying
	// forward active stateful-skip gauges for live nodes.
	if frozen, why := heal.ResolvePolicy(ctx, nil).PartitionFrozen(); frozen {
		for nodeName, lv := range s.statefulSkipEmitted.Last() {
			if nodeNames[nodeName] {
				s.statefulSkipEmitted.Emit(nodeName, lv...)
			}
		}
		log.Info("SKIP: cluster partition guard frozen — skipping pod census, probes, and out-of-service fencing",
			"notReadyNodes", len(notReadyNodes), "reason", why)
		s.statefulSkipEmitted.Prune(metrics.DeadNodeUnfencedStatefulSkipped.DeleteLabelValues)
		s.fencedWithoutSNREmitted.Prune(metrics.DeadNodeFencedWithoutSNRTotal.DeleteLabelValues)
		return nil
	}

	// One "now" pins the whole sweep — a stuck verdict measured
	// against a drifting wall clock inside a thousands-pod page loop
	// could straddle the threshold mid-pass.
	now := s.now.Now()
	stuck, names, podHolders, err := s.stuckTerminatingCensus(ctx, notReadyNodes, now)
	if err != nil {
		return fmt.Errorf("list pods: %w", err)
	}
	if len(stuck) == 0 {
		log.Info("sweep done — no stuck Terminating pods", "untainted", untainted)
		s.statefulSkipEmitted.Prune(metrics.DeadNodeUnfencedStatefulSkipped.DeleteLabelValues)
		s.fencedWithoutSNREmitted.Prune(metrics.DeadNodeFencedWithoutSNRTotal.DeleteLabelValues)
		return nil
	}

	// The two medik8s remediation CRD lists are fetched once per
	// sweep — lazily on the first death check — and shared by every
	// suspect node (previously one List pair PER node).
	remCache := &remediationCache{}
	// The VolumeAttachment census is likewise fetched once per sweep
	// and shared by the stateful-holder check and the fence's
	// forensics log (previously two full cluster lists per fence).
	vaCache := &volumeAttachmentCache{}
	pvcCache := &pvcCache{}
	// The PV access-mode census is likewise fetched once per sweep —
	// every non-SNR suspect resolves attachment volume names off it.
	pvModes := &pvCache{}
	tplCache := &fenceTemplateCache{}
	secretCache := make(map[fencecfg.SecretRef]*corev1.Secret)
	// Up to 2 Ready worker canaries for the whole sweep: transport-level
	// probe verdicts must be certified against a Ready worker kubelet
	// (control-plane nodes are excluded because k0s CPs run no kubelet;
	// 2 candidates prevent one flaky worker from masking a dead node).
	lastStatefulSkip := s.statefulSkipEmitted.Last()
	carryStatefulSkip := func(nodeName string) {
		if lv, ok := lastStatefulSkip[nodeName]; ok {
			s.statefulSkipEmitted.Emit(nodeName, lv...)
		}
	}

	canaries := healthyCanaryNames(nodes, 2)
	fleetCorr := probefw.CorrelateFleetFaults(nodes, now)
	probes := make(probeMemo)
	tainted := 0
	for _, nodeName := range names {
		count := stuck[nodeName]

		n := nodeByName[nodeName]
		if n == nil {
			log.Info("SKIP: node object gone — apiserver already force-removed it?",
				"node", nodeName, "stuckPods", count)
			continue
		}
		if kube.NodeReady(n) {
			// Node is alive: Terminating pods there are a wedged
			// runtime/finalizer problem — the host watchdog's job,
			// not a fencing decision.
			log.Info("SKIP: node still Ready", "node", nodeName, "stuckPods", count)
			continue
		}
		if kube.HasTaint(n.Spec.Taints, kube.TaintNodeOutOfService) {
			// Already fenced — the node controller is working on
			// the force-deletes; does not consume the cap.
			log.Info("KEEP-TAINT: already out-of-service", "node", nodeName, "stuckPods", count)
			continue
		}
		if !s.hardwareBreakerDisabled && kube.HasTaint(n.Spec.Taints, kube.TaintHardwareFailed) {
			log.Info("SKIP: hardware-failed breaker taint active — refusing automated out-of-service fencing",
				"node", nodeName, "stuckPods", count)
			continue
		}
		if skip, cwCond := s.checkClockWarpLeaseRegression(ctx, n, now, probes); skip {
			s.emitClockWarpSkip(ctx, n, cwCond, count, now)
			continue
		}
		if tainted >= deadNodeCap {
			carryStatefulSkip(nodeName)
			log.Info("SKIP rest: cap reached", "cap", deadNodeCap, "node", nodeName, "stuckPods", count)
			continue
		}

		dead, viaSNR, reason, err := s.confirmedDeadWithProbes(ctx, n, remCache, nodeNames, probes, canaries...)
		if err != nil {
			carryStatefulSkip(nodeName)
			log.Error(err, "death check failed — node skipped (fail closed)",
				"node", nodeName, "stuckPods", count)
			metrics.IncError(s.queue)
			continue
		}
		if !dead {
			log.Info("SKIP: no fencing evidence — fail closed",
				"node", nodeName, "stuckPods", count)
			continue
		}

		// Branch (b) (dead without a medik8s SNR CR): the
		// evidence is one-sided — we cannot hear the node, but the
		// node may simply not hear US. A node holding an RWO
		// VolumeAttachment or a StatefulSet pod could come back and
		// write over its re-bound volumes: exactly the split-brain a
		// fencer CR exists to rule out. Fail closed and leave the
		// decision to medik8s unless the operator's override says
		// otherwise.
		hasVolumes := false
		if !viaSNR {
			if vetoReason, vetoSummary := deadNodeCorrelatedVeto(fleetCorr, n); vetoReason != "" {
				carryStatefulSkip(nodeName)
				log.Info("VETO: correlated fleet fault freezes heuristic node fencing",
					"node", nodeName, "reason", vetoReason, "summary", vetoSummary)
				var fb *httpx.ForensicBundle
				if heal.ResolvePolicy(ctx, nil).EscalationEnabled() {
					fb = heal.CaptureNodeForensics(ctx, s.cs, vetoReason, n, nodeName, now, map[string]string{
						"correlated_veto": vetoSummary,
					})
				}
				heal.Escalate(ctx, heal.EscalationEvent{
					SourceModule:      s.queue,
					Severity:          "critical",
					GuardrailReason:   vetoReason,
					TargetKind:        "Node",
					TargetName:        nodeName,
					EvidenceSummary:   vetoSummary,
					ManualRunbookHint: "Verify shared network/storage/zone infrastructure before fencing individual nodes",
					Forensics:         fb,
					Node:              n,
				})
				continue
			}
			holds, holdsErr := s.nodeHasStatefulHolders(ctx, nodeName, vaCache, pvcCache, pvModes, podHolders[nodeName])
			if holdsErr != nil {
				carryStatefulSkip(nodeName)
				log.Error(holdsErr, "stateful-holder check failed — node skipped (fail closed)",
					"node", nodeName, "stuckPods", count)
				metrics.IncError(s.queue)
				continue
			}
			hasVolumes = holds

			verdict, hwSource := s.confirmHardwarePower(ctx, n, count, tplCache, secretCache)
			switch verdict {
			case hardwarePowerBlocked:
				carryStatefulSkip(nodeName)
				continue
			case hardwarePowerOff:
				reason = fmt.Sprintf("%s; hardware fenceprobe PowerOff (%s)", reason, hwSource)
			default:
				if holds && !fenceUnfencedStateful() {
					s.statefulSkipEmitted.Set(metrics.DeadNodeUnfencedStatefulSkipped, 1,
						nodeName, nodeName)
					log.Info("SKIP: dead node holds stateful volumes/pods without medik8s SNR CR — fail closed against split-brain",
						"node", nodeName, "stuckPods", count)
					var fb *httpx.ForensicBundle
					if heal.ResolvePolicy(ctx, nil).EscalationEnabled() {
						fb = s.captureStatefulBlockedForensics(ctx, n, nodeName, vaCache, podHolders[nodeName], count)
					}
					heal.Escalate(ctx, heal.EscalationEvent{
						SourceModule:      s.queue,
						Severity:          "critical",
						GuardrailReason:   "unfenced_stateful_blocked",
						TargetKind:        "Node",
						TargetName:        nodeName,
						EvidenceSummary:   fmt.Sprintf("Dead node %s holds %d stuck stateful volume/pod attachment(s) without medik8s SNR CR; out-of-service taint blocked to prevent split-brain", nodeName, count),
						ManualRunbookHint: fmt.Sprintf("Verify host %s is powered off out-of-band via BMC/Fencing before creating SelfNodeRemediation or tainting node out-of-service", nodeName),
						Forensics:         fb,
						Node:              n,
					})
					continue
				}
			}
		}

		fenced, err := s.fenceNode(ctx, n, count, viaSNR, hasVolumes, reason, vaCache)
		if err != nil {
			carryStatefulSkip(nodeName)
			continue // error logged + IncError'd inside
		}
		if !fenced {
			continue // suppressed by dry-run, vanished, or recovered live
		}
		tainted++
	}
	log.Info("sweep done", "tainted", tainted, "untainted", untainted,
		"stuckNodes", len(stuck))
	// Full sweep, every suspect evaluated — stale skip tuples that no
	// node re-asserted are resolved, not carried; fence counter
	// tuples whose node the census no longer lists are deleted.
	s.statefulSkipEmitted.Prune(metrics.DeadNodeUnfencedStatefulSkipped.DeleteLabelValues)
	s.fencedWithoutSNREmitted.Prune(metrics.DeadNodeFencedWithoutSNRTotal.DeleteLabelValues)
	return nil
}

// fenceUnfencedStateful reads the split-brain override EVERY cycle —
// the same hot-reload ops-lever convention as the webhookguard gates.
// Opt-in (exactly "true"), default off: it authorizes fencing a
// branch-(b) node that holds stateful volumes/pods without a medik8s
// SNR CR, an operator's explicit "I know the node is really dead".
func fenceUnfencedStateful() bool {
	return envx.Gate("DEAD_NODE_SWEEPER_FENCE_UNFENCED_STATEFUL", false)
}

func deadNodeCorrelatedVeto(corr probefw.FleetFaultReport, n *corev1.Node) (reason, summary string) {
	if corr.SharedNetworkFault {
		return "correlated_shared_network_fault", corr.NetworkEvidence
	}
	if corr.SharedStorageFault {
		return "correlated_shared_storage_fault", corr.StorageEvidence
	}
	if z, zf := corr.NodeInFaultedZone(n); zf {
		return "correlated_zone_fault", corr.ZoneFaults[z].Evidence
	}
	return "", ""
}

func (s *deadNodeSweeper) captureStatefulBlockedForensics(
	ctx context.Context,
	node *corev1.Node,
	nodeName string,
	vac *volumeAttachmentCache,
	sig *podHolderSignals,
	stuckCount int,
) *httpx.ForensicBundle {
	var parts []string
	parts = append(parts, fmt.Sprintf("stuck_terminating_pods=%d", stuckCount))
	if attachments, err := s.volumeAttachments(ctx, vac); err == nil {
		var vaNames []string
		for i := range attachments {
			if attachments[i].Spec.NodeName == nodeName {
				vaNames = append(vaNames, attachments[i].Name)
			}
		}
		if len(vaNames) > 0 {
			slices.Sort(vaNames)
			parts = append(parts, "volume_attachments="+strings.Join(vaNames, ","))
		}
	}
	if sig != nil {
		parts = append(parts, fmt.Sprintf("has_statefulset_pod=%t", sig.hasStatefulSetPod))
		if len(sig.claimedPVCs) > 0 {
			pvcs := slices.Sorted(maps.Keys(sig.claimedPVCs))
			parts = append(parts, "claimed_pvcs="+strings.Join(pvcs, ","))
		}
	}
	return heal.CaptureNodeForensics(ctx, s.cs, "unfenced_stateful_blocked", node, nodeName, s.now.Now(), map[string]string{
		"stateful_holders": strings.Join(parts, "; "),
	})
}
