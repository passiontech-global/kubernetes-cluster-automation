// gpu_fleet_straggler_guard_xid.go — G4 GPU Xid 63 (GPURowRemapPending) and
// fatal Xid (GPUHardwareError) observation and opt-in remediations.
//
// Observes nodecond.GPURowRemapPending and nodecond.GPUHardwareError (fresh
// heartbeat) on GPU nodes. When NODE_AUTOMATION_GPU_XID_REMEDIATE_ENABLED is
// true (opt-in, default false):
//   - Fatal Xid (GPUHardwareError=True on a cordoned GPU node): fast-evict
//     running nvidia.com/gpu pods (controller-owned or explicit GPU job pods,
//     excluding protected system and kmc-* namespaces) via EvictPodHeal
//     (UIDDeleteOptions), capped at max 1 GPU node per sweep with cooldown &
//     TargetBreaker.
//   - Xid 63 (GPURowRemapPending=True): cordon node, stamp kured/reboot sentinel
//     annotations (respecting d.Maintenance, max 1 GPU node per sweep), and
//     escalate to holmesgpt-bridge. If GPURowRemapPending recurs after reboot
//     (new BootID or TargetBreaker), keep cordoned and escalate RMA.
package aiworkload

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"sort"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	gpuXidRemediateEnv = "NODE_AUTOMATION_GPU_XID_REMEDIATE_ENABLED"

	gpuXidReasonRowRemapPending = "gpu_row_remap_pending"
	gpuXidReasonHardwareError   = "gpu_hardware_error"

	gpuXidCordonAnno          = "passiontech.dev/gpu-xid-cordoned-at"
	gpuXidRebootRequestedAnno = "passiontech.dev/gpu-xid-reboot-requested"
	gpuXidRebootBootIDAnno    = "passiontech.dev/gpu-xid63-boot-id"
	gpuXidRMARequiredAnno     = "passiontech.dev/gpu-xid63-rma-required"

	gpuXidEvictCooldown    = 10 * time.Minute
	gpuXidRMAEscalateCool  = 6 * time.Hour
	gpuXidCondHeartbeatTTL = 10 * time.Minute
)

var gpuXidActionsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_gpu_xid_remediations_total",
	Help: "Cumulative GPU Xid remediation actions (fatal_xid_evict, xid63_cordon_reboot, xid63_rma_escalate).",
}, []string{"action"})

func init() {
	ctrlmetrics.Registry.MustRegister(gpuXidActionsTotal)
}

func (c *gpuFleetStragglerGuardCheck) reconcileGPUXidRemediations(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	nodes []corev1.Node,
	gpuPodsByNode map[string][]*corev1.Pod,
	summaryRep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) {
	sortedNodes := make([]*corev1.Node, 0, len(nodes))
	for i := range nodes {
		n := &nodes[i]
		if gpuStragglerIsGPUNode(n) {
			sortedNodes = append(sortedNodes, n)
		}
	}
	c.xidEvictCooldown.PruneExpired(now, gpuXidEvictCooldown)
	c.xidPodCooldown.PruneExpired(now, gpuXidEvictCooldown)
	c.xidCordonCooldown.PruneExpired(now, gpuXidEvictCooldown)
	c.xidRMACooldown.PruneExpired(now, gpuXidRMAEscalateCool)
	sort.Slice(sortedNodes, func(i, j int) bool {
		return sortedNodes[i].Name < sortedNodes[j].Name
	})

	fatalEvictedNode := false
	xid63CordonedNode := false

	for _, n := range sortedNodes {
		if cond := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.GPUHardwareError)); cond != nil &&
			cond.Status == corev1.ConditionTrue && kube.CondHeartbeatLive(cond, gpuXidCondHeartbeatTTL, now) {
			detail := fmt.Sprintf("node %s %s=True (%s)", n.Name, nodecond.GPUHardwareError, cmp.Or(cond.Reason, cond.Message, "fatal Xid"))
			key := "strag/" + n.Name + "/" + gpuXidReasonHardwareError
			summaryRep.Emit(gpuStragglerNodeGauge, key, []string{n.Name, gpuXidReasonHardwareError}, detail)
			if em != nil {
				_ = em.Emit(ctx, "xid-fatal/"+n.Name, k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("gpu-xid-fatal", n.Name, now),
					Namespace: corev1.NamespaceDefault,
					Regarding: corev1.ObjectReference{Kind: "Node", Name: n.Name, UID: n.UID},
					Reason:    "GPUHardwareError",
					Note:      detail,
				})
			}

			if c.xidRemediateEnabled && !fatalEvictedNode && n.Spec.Unschedulable {
				if c.fastEvictFatalXidNode(ctx, d, log, now, n, gpuPodsByNode[n.Name], em) {
					fatalEvictedNode = true
				}
			}
		}

		if cond := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.GPURowRemapPending)); cond != nil &&
			cond.Status == corev1.ConditionTrue && kube.CondHeartbeatLive(cond, gpuXidCondHeartbeatTTL, now) {
			detail := fmt.Sprintf("node %s %s=True (%s)", n.Name, nodecond.GPURowRemapPending, cmp.Or(cond.Reason, cond.Message, "Xid 63 row remap pending"))
			key := "strag/" + n.Name + "/" + gpuXidReasonRowRemapPending
			summaryRep.Emit(gpuStragglerNodeGauge, key, []string{n.Name, gpuXidReasonRowRemapPending}, detail)
			if em != nil {
				_ = em.Emit(ctx, "xid63/"+n.Name, k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("gpu-xid63", n.Name, now),
					Namespace: corev1.NamespaceDefault,
					Regarding: corev1.ObjectReference{Kind: "Node", Name: n.Name, UID: n.UID},
					Reason:    "GPURowRemapPending",
					Note:      detail,
				})
			}

			if c.xidRemediateEnabled && !xid63CordonedNode {
				if c.handleXid63Node(ctx, d, log, now, n, em) {
					xid63CordonedNode = true
				}
			}
		}
	}
}

func (c *gpuFleetStragglerGuardCheck) fastEvictFatalXidNode(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	n *corev1.Node,
	nodeGPUPods []*corev1.Pod,
	em *k8sevents.EventEmitter,
) bool {
	if c.xidEvictCooldown.CooledDown("xid-evict-node/"+n.Name, gpuXidEvictCooldown, now) {
		return false
	}
	if nodeHasKuredLock(ctx, n, now) {
		log.Info("DEFER: kured lock active on fatal-Xid GPU node — fast-evict deferred", "node", n.Name)
		return false
	}

	var candidates []*corev1.Pod
	for _, pod := range nodeGPUPods {
		if pod == nil || pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
			continue
		}
		if probefw.IsProtectedSystemNamespace(pod.Namespace) || probefw.IsK0smotronHostedCPNamespace(pod.Namespace) {
			continue
		}
		if !podRequestsNvidiaGPU(pod) {
			continue
		}
		if metav1.GetControllerOf(pod) == nil && !isExplicitGPUJobPod(pod) {
			continue
		}
		candidates = append(candidates, pod)
	}
	if len(candidates) == 0 {
		return false
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Namespace != candidates[j].Namespace {
			return candidates[i].Namespace < candidates[j].Namespace
		}
		return candidates[i].Name < candidates[j].Name
	})

	breakerKey := "xid-evict/" + n.Name
	if allowed, reason := d.TryAcquireTarget(ctx, CheckNameGPUFleetStragglerGuard, breakerKey, now); !allowed {
		log.Info("DEFER: fatal-Xid target breaker open", "node", n.Name, "reason", reason)
		heal.ResolvePolicy(ctx, d.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameGPUFleetStragglerGuard,
			Severity:          "critical",
			GuardrailReason:   cmp.Or(reason, "target_circuit_open"),
			TargetKind:        "Node",
			TargetName:        n.Name,
			EvidenceSummary:   fmt.Sprintf("GPU node %s fatal Xid fast-evict circuit open (%s)", n.Name, reason),
			ManualRunbookHint: "Inspect GPU hardware error logs (nvidia-smi / dmesg) and drain/replace failing GPU.",
		})
		return false
	}

	evicted := 0
	for _, pod := range candidates {
		allowUnowned := metav1.GetControllerOf(pod) == nil && isExplicitGPUJobPod(pod)
		out := d.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
			Check:            CheckNameGPUFleetStragglerGuard,
			HealKey:          fmt.Sprintf("xid-evict-pod/%s/%s", pod.Namespace, pod.Name),
			TargetKey:        breakerKey,
			Pod:              pod,
			Heals:            &c.xidPodCooldown,
			Cooldown:         gpuXidEvictCooldown,
			Now:              now,
			Scope:            heal.ScopeClusterWideOnly,
			SkipBudget:       evicted > 0,
			AllowUnowned:     allowUnowned,
			UseTargetBreaker: false,
		})
		if out == probefw.EvictApplied {
			evicted++
			gpuXidActionsTotal.WithLabelValues("fatal_xid_evict").Inc()
			if em != nil {
				_ = em.Emit(ctx, "xid-evict/"+pod.Namespace+"/"+pod.Name, k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("gpu-xid-evict", pod.Name, now),
					Namespace: pod.Namespace,
					Regarding: corev1.ObjectReference{Kind: "Pod", Namespace: pod.Namespace, Name: pod.Name, UID: pod.UID},
					Reason:    "GPUFatalXidFastEvict",
					Note:      fmt.Sprintf("Fast-evicted GPU pod %s/%s from cordoned fatal-Xid node %s", pod.Namespace, pod.Name, n.Name),
				})
			}
		} else {
			log.Info("GPU fatal Xid pod eviction non-applied", "node", n.Name, "pod", pod.Namespace+"/"+pod.Name, "outcome", out)
			if out == probefw.EvictUnverifiable || out == probefw.EvictDryRun {
				break
			}
		}
	}

	if evicted == 0 {
		d.RefundTarget(ctx, CheckNameGPUFleetStragglerGuard, breakerKey, now)
		return false
	}

	c.xidEvictCooldown.Stamp("xid-evict-node/"+n.Name, now)
	return true
}

func (c *gpuFleetStragglerGuardCheck) handleXid63Node(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	n *corev1.Node,
	em *k8sevents.EventEmitter,
) bool {
	if kube.IsControlPlane(n) || n.DeletionTimestamp != nil {
		return false
	}
	prevBootID := kube.EffectiveAnno(ctx, n, gpuXidRebootBootIDAnno)
	curBootID := n.Status.NodeInfo.BootID
	recurredAfterReboot := kube.EffectiveAnno(ctx, n, gpuXidRMARequiredAnno) != "" ||
		(prevBootID != "" && curBootID != "" && prevBootID != curBootID)

	if recurredAfterReboot {
		return c.handleXid63RMARecurrence(ctx, d, log, now, n, prevBootID, curBootID, em)
	}

	// Already cordoned and reboot-requested on the SAME boot -> wait for kured/operator reboot
	// without burning TargetBreaker or budget slots across consecutive sweeps.
	if n.Spec.Unschedulable && kube.EffectiveAnno(ctx, n, gpuXidRebootRequestedAnno) != "" {
		return false
	}

	breakerKey := "xid63/" + n.Name
	cooldownKey := probefw.SelfHealKey(CheckNameGPUFleetStragglerGuard, breakerKey)
	proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{
		Scope:    heal.ScopeAny,
		NodeName: n.Name,
		Obj:      n,
		Action:   "gpu-xid63-cordon-reboot",
		Heals:    &c.xidCordonCooldown,
		Key:      cooldownKey,
		Cooldown: gpuXidEvictCooldown,
		Now:      now,
	})
	if unverifiable {
		d.IncError(ctx)
	}
	if unverifiable || !proceed {
		return false
	}

	if allowed, _ := d.TryAcquireTarget(ctx, CheckNameGPUFleetStragglerGuard, breakerKey, now); !allowed {
		d.RefundGrantForAction(ctx, "gpu-xid63-cordon-reboot", now)
		return c.handleXid63RMARecurrence(ctx, d, log, now, n, prevBootID, curBootID, em)
	}

	bootStamp := cmp.Or(curBootID, "unknown-boot")
	ts := now.UTC().Format(time.RFC3339)
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            d.CS,
		Obj:           n,
		Action:        "gpu-xid63-cordon-reboot",
		Now:           now,
		BudgetGranted: true,
		TargetModule:  CheckNameGPUFleetStragglerGuard,
		TargetKey:     breakerKey,
		Policy:        d.Policy,
	}, func(pctx context.Context) error {
		patch, mErr := json.Marshal(map[string]any{
			"spec": map[string]any{"unschedulable": true},
			"metadata": map[string]any{
				"annotations": map[string]any{
					gpuXidCordonAnno:          ts,
					gpuXidRebootRequestedAnno: ts,
					gpuXidRebootBootIDAnno:    bootStamp,
				},
			},
		})
		if mErr != nil {
			return mErr
		}
		_, pErr := d.CS.CoreV1().Nodes().Patch(pctx, n.Name, types.MergePatchType, patch, metav1.PatchOptions{})
		return pErr
	})
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("Xid 63 cordon+reboot patch forbidden", "node", n.Name, "err", err)
		} else if !apierrors.IsNotFound(err) {
			d.IncError(ctx)
			log.Error(err, "Xid 63 cordon+reboot patch failed", "node", n.Name)
		}
		return false
	}
	if !executed {
		return false
	}

	c.xidCordonCooldown.Stamp(cooldownKey, now)
	d.InvalidateNodes(ctx)
	gpuXidActionsTotal.WithLabelValues("xid63_cordon_reboot").Inc()
	if em != nil {
		_ = em.Emit(ctx, "xid63-cordon/"+n.Name, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("gpu-xid63-reboot", n.Name, now),
			Namespace: corev1.NamespaceDefault,
			Regarding: corev1.ObjectReference{Kind: "Node", Name: n.Name, UID: n.UID},
			Reason:    "GPURowRemapRebootRequested",
			Note:      fmt.Sprintf("Cordoned GPU node %s and marked for reboot due to GPURowRemapPending (Xid 63, bootID=%s)", n.Name, bootStamp),
		})
	}
	heal.ResolvePolicy(ctx, d.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      CheckNameGPUFleetStragglerGuard,
		Severity:          "warning",
		GuardrailReason:   "gpu_row_remap_pending_reboot",
		TargetKind:        "Node",
		TargetName:        n.Name,
		EvidenceSummary:   fmt.Sprintf("Node %s reported GPURowRemapPending (Xid 63); cordoned and marked for kured/node reboot (bootID=%s)", n.Name, bootStamp),
		ManualRunbookHint: "Drain remaining GPU workloads and reboot node to activate GPU row-remapping; if Xid 63 recurs post-reboot, RMA the GPU.",
	})
	return true
}

func (c *gpuFleetStragglerGuardCheck) handleXid63RMARecurrence(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	n *corev1.Node,
	prevBootID, curBootID string,
	em *k8sevents.EventEmitter,
) bool {
	if kube.IsControlPlane(n) || n.DeletionTimestamp != nil {
		return false
	}
	needPatch := !n.Spec.Unschedulable || kube.EffectiveAnno(ctx, n, gpuXidRMARequiredAnno) == ""
	mutated := false
	if needPatch {
		proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{
			Scope:              heal.ScopeAny,
			NodeName:           n.Name,
			Obj:                n,
			SkipBudget:         true,
			SkipPartitionGuard: true,
			Now:                now,
		})
		if unverifiable {
			d.IncError(ctx)
		}
		if unverifiable || !proceed {
			log.Info("DEFER: maintenance hold deferred Xid 63 RMA cordon patch", "node", n.Name)
		} else {
			ts := now.UTC().Format(time.RFC3339)
			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:             d.CS,
				Obj:            n,
				Action:         "gpu-xid63-rma-cordon",
				Now:            now,
				DisruptionKind: heal.DisruptionKindNodeCordon,
				TargetModule:   CheckNameGPUFleetStragglerGuard,
				TargetKey:      "xid63-rma/" + n.Name,
				Policy:         d.Policy,
			}, func(pctx context.Context) error {
				patch, mErr := json.Marshal(map[string]any{
					"spec": map[string]any{"unschedulable": true},
					"metadata": map[string]any{
						"annotations": map[string]any{
							gpuXidRMARequiredAnno: ts,
						},
					},
				})
				if mErr != nil {
					return mErr
				}
				_, pErr := d.CS.CoreV1().Nodes().Patch(pctx, n.Name, types.MergePatchType, patch, metav1.PatchOptions{})
				return pErr
			})
			if err != nil {
				if !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) {
					d.IncError(ctx)
				}
				log.Error(err, "Xid 63 RMA cordon patch failed", "node", n.Name)
			} else if executed {
				mutated = true
				d.InvalidateNodes(ctx)
			}
		}
	}

	if !c.xidRMACooldown.CooledDown("xid63-rma/"+n.Name, gpuXidRMAEscalateCool, now) {
		c.xidRMACooldown.Stamp("xid63-rma/"+n.Name, now)
		gpuXidActionsTotal.WithLabelValues("xid63_rma_escalate").Inc()
		if em != nil {
			_ = em.Emit(ctx, "xid63-rma/"+n.Name, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("gpu-xid63-rma", n.Name, now),
				Namespace: corev1.NamespaceDefault,
				Regarding: corev1.ObjectReference{Kind: "Node", Name: n.Name, UID: n.UID},
				Reason:    "GPURowRemapRMARequired",
				Note:      fmt.Sprintf("GPURowRemapPending (Xid 63) recurred after reboot on node %s (prevBoot=%s curBoot=%s); keeping cordoned & escalating RMA", n.Name, prevBootID, curBootID),
			})
		}
		heal.ResolvePolicy(ctx, d.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameGPUFleetStragglerGuard,
			Severity:          "critical",
			GuardrailReason:   "gpu_row_remap_rma_required",
			TargetKind:        "Node",
			TargetName:        n.Name,
			EvidenceSummary:   fmt.Sprintf("Node %s GPURowRemapPending (Xid 63) recurred post-reboot (prevBoot=%s, curBoot=%s); node kept cordoned", n.Name, prevBootID, curBootID),
			ManualRunbookHint: "Do NOT uncordon node. Collect nvidia-bug-report.sh and file hardware RMA for GPU memory row remap exhaustion.",
		})
		mutated = true
	}
	return mutated
}

func podRequestsNvidiaGPU(pod *corev1.Pod) bool {
	hasGPU := func(cs []corev1.Container) bool {
		for i := range cs {
			if q, ok := cs[i].Resources.Requests[gpuResourceNvidia]; ok && q.Value() > 0 {
				return true
			}
			if q, ok := cs[i].Resources.Limits[gpuResourceNvidia]; ok && q.Value() > 0 {
				return true
			}
		}
		return false
	}
	return hasGPU(pod.Spec.Containers) || hasGPU(pod.Spec.InitContainers)
}

func isExplicitGPUJobPod(pod *corev1.Pod) bool {
	if pod.Labels["job-name"] != "" ||
		pod.Labels["batch.kubernetes.io/job-name"] != "" ||
		pod.Labels["training.kubeflow.org/job-name"] != "" {
		return true
	}
	return false
}

func nodeHasKuredLock(ctx context.Context, n *corev1.Node, now time.Time) bool {
	if n == nil {
		return false
	}
	taintKeys := make([]string, 0, len(n.Spec.Taints))
	for _, t := range n.Spec.Taints {
		taintKeys = append(taintKeys, t.Key)
	}
	return nodecond.EvaluateCoord(kube.EffectiveAnnos(ctx, n), taintKeys, now).KuredLocked
}
