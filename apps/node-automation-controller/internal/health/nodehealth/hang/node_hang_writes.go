// node_hang_writes.go — cordon, uncordon, stale-stamp clear, and local-remediation
// yield helpers extracted from node_hang_precordon.go.
package hang

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func (p *nodeHangCheck) pacer() *heal.RecoveryPacer {
	if p.recoveryPacer == nil {
		p.recoveryPacer = heal.NewRecoveryPacer(heal.RecoveryPacerConfig{
			Clock: func() time.Time {
				if p.deps != nil {
					return p.deps.Now.Now()
				}
				return time.Now()
			},
			StormCheck: heal.ActiveStormSignals,
		})
	}
	return p.recoveryPacer
}

// uncordonCleared lifts the cordon this check stamped on nodes
// whose latches all cleared (transient recovery, or a post-SNR
// reboot that came back healthy but kept spec.unschedulable). Runs
// BEFORE the cordon pass so freed capacity counts toward the 35%
// ratio. Returns the updated cordoned-worker count.
func (p *nodeHangCheck) uncordonCleared(ctx context.Context, log logr.Logger,
	uncordon []string, cordoned int, nodes []corev1.Node) (int, bool) {
	if len(uncordon) == 0 {
		return cordoned, false
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameNodeHang)
	now := p.deps.Now()
	ds, dsErr := p.deps.DaemonSet(ctx, kuredDaemonSetNS, kuredDaemonSetName)
	if dsErr != nil {
		if apierrors.IsForbidden(dsErr) {
			log.Info("SKIP: kured DaemonSet lookup forbidden (403) — deferring hang precordon uncordon",
				"error", dsErr)
			return cordoned, false
		}
		log.Info("WARN: kured DaemonSet lookup failed — deferring hang precordon uncordon",
			"error", dsErr)
		p.deps.IncError(ctx)
		return cordoned, false
	}
	var dsLockRaw string
	if ds != nil {
		dsLockRaw = ds.Annotations[nodecond.KuredLockAnno]
	}
	slices.Sort(uncordon)
	var eligible []string
	for _, name := range uncordon {
		target := kube.NodeByName(nodes, name)
		if target == nil {
			continue
		}
		if !kube.NodeReady(target) ||
			kube.HasRemediationOrFenceTaint(target) ||
			nodeLocalRemediationActive(ctx, target, now) ||
			nodecond.EvaluateCoord(kube.EffectiveAnnos(ctx, target), nodeTaintKeys(target), now).Active ||
			kuredLockBlocksNode(dsLockRaw, name) {
			log.V(1).Info("DEFER: skip hang precordon uncordon while node not ready or remediation/maintenance lock active", "node", name)
			continue
		}
		eligible = append(eligible, name)
	}
	if len(eligible) == 0 {
		return cordoned, false
	}

	workerFleet, readySchedulable := heal.FleetCapacityFromNodes(nodes)
	paceRes := p.pacer().Plan(ctx, log, heal.RecoveryPaceInput{
		Eligible:         eligible,
		WorkerFleet:      workerFleet,
		ReadySchedulable: readySchedulable,
	})

	nodesDirty := false
	for _, name := range paceRes.Allowed {
		target := kube.NodeByName(nodes, name)
		if target == nil {
			continue
		}
		ck := probefw.SelfHealKey(CheckNameNodeHang, "uncordon/"+name)
		proceed, unverifiable := p.deps.HealAllowed(ctx, log, heal.GateOpts{
			Key:                ck,
			Now:                now,
			Scope:              heal.ScopeNode,
			NodeName:           name,
			Obj:                target,
			SkipBudget:         true,
			SkipPartitionGuard: true,
		})
		if unverifiable {
			p.deps.IncError(ctx)
			return cordoned, nodesDirty
		}
		if !proceed {
			continue
		}
		payload, err := kube.MergePatchAnnos(map[string]any{
			nodeHangPreCordonAnno: nil, // merge-patch delete — lift our stamp
		})
		if err == nil {
			// The spec half rides ahead of the annotations doc so
			// the cordon lift and the stamp delete land in ONE merge
			// patch — bytes identical to the hand-marshalled shape.
			payload = append([]byte(`{"spec":{"unschedulable":false},`),
				payload[1:]...)
		}
		if err != nil {
			p.deps.IncError(ctx)
			log.Error(err, "hang precordon uncordon patch marshal failed", "node", name)
			continue
		}
		var obj metav1.Object = target
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     p.deps.CS,
			Obj:    obj,
			Action: "node-hang-uncordon",
			Now:    now,
			Policy: p.deps.Policy,
		}, func(pctx context.Context) error {
			_, err := p.deps.CS.CoreV1().Nodes().Patch(pctx, name,
				types.MergePatchType, payload, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				log.Info("SKIP: hang precordon uncordon patch forbidden (403)", "node", name, "error", perr)
				continue
			}
			p.deps.IncError(ctx)
			log.Error(perr, "hang precordon uncordon patch failed", "node", name)
			continue
		}
		if !executed {
			continue
		}
		nodesDirty = true
		if target != nil {
			// Record the stamp lift on the sweep overlay — a later
			// check reading EffectiveAnno must not resurrect the
			// cleared stamp off the pre-patch snapshot.
			kube.RecordAnnoPatch(ctx, target, payload)
		}
		cordoned--
		nodeHangUncordonsTotal.WithLabelValues(name).Inc()
		p.hangCounters.Mark(name, name)
		log.Info("UNCORDON: node hang condition cleared",
			"node", name)
	}
	return cordoned, nodesDirty
}

// clearStaleStamps drops the precordon stamp from schedulable
// nodes — a stamp left behind by a manual `kubectl uncordon` is
// ours to clean, otherwise a later deliberate cordon would inherit
// the auto-uncordon.
func (p *nodeHangCheck) clearStaleStamps(ctx context.Context, log logr.Logger,
	staleStamp []string, nodes []corev1.Node) bool {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameNodeHang)
	now := p.deps.Now()
	slices.Sort(staleStamp)
	nodesDirty := false
	for _, name := range staleStamp {
		target := kube.NodeByName(nodes, name)
		payload, err := kube.MergePatchAnnos(map[string]any{
			nodeHangPreCordonAnno: nil,
		})
		if err != nil {
			p.deps.IncError(ctx)
			log.Error(err, "hang precordon stale-stamp patch marshal failed", "node", name)
			continue
		}
		var obj metav1.Object
		if target != nil {
			obj = target
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     p.deps.CS,
			Obj:    obj,
			Action: "node-hang-clear-stale-stamp",
			Now:    now,
			Policy: p.deps.Policy,
		}, func(pctx context.Context) error {
			_, err := p.deps.CS.CoreV1().Nodes().Patch(pctx, name,
				types.MergePatchType, payload, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				log.Info("SKIP: hang precordon stale-stamp patch forbidden (403)", "node", name, "error", perr)
				continue
			}
			p.deps.IncError(ctx)
			log.Error(perr, "hang precordon stale-stamp patch failed", "node", name)
			continue
		}
		if !executed {
			continue
		}
		nodesDirty = true
		if target != nil {
			kube.RecordAnnoPatch(ctx, target, payload)
		}
		log.Info("CORDON STAMP CLEARED: schedulable node carried a stale pre-cordon annotation",
			"node", name)
	}
	return nodesDirty
}

// nodeHangLocalRemediationLease matches node-host-agent's
// LocalRemediationLease / heal.localRemediationLease: L3 yields
// precordoning while L1 is actively remediating within its 3m lease.
const nodeHangLocalRemediationLease = 3 * time.Minute

func nodeLocalRemediationActive(ctx context.Context, n *corev1.Node, now time.Time) bool {
	if until, ok := kube.AnnoTimeCtx(ctx, n, nodecond.AnnoLocalRemediationUntil); ok &&
		until.After(now) {
		return true
	}
	if c := kube.NodeCondition(n, nodecond.CondLocalRemediation); c != nil &&
		c.Status == corev1.ConditionTrue &&
		kube.CondHeartbeatLive(c, nodeHangLocalRemediationLease, now) {
		return true
	}
	return false
}

// cordonLatched patches spec.unschedulable=true + the precordon
// stamp onto every latch-positive, still-schedulable worker —
// bounded by the 35% cordoned-worker ratio so the guard cannot
// unnode the fleet during a correlated event (bad kernel rollout,
// storage backend outage). Returns the updated cordoned count.
func (p *nodeHangCheck) cordonLatched(ctx context.Context, log logr.Logger,
	rep *probefw.SweepReport, nodes []corev1.Node, workers, cordoned int,
	now time.Time) (int, bool) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameNodeHang)
	nodesDirty := false
	for _, entry := range rep.Sorted() {
		name, _, _ := strings.Cut(entry, ":")
		target := kube.NodeByName(nodes, name)
		if target == nil || target.Spec.Unschedulable {
			continue
		}
		if nodeLocalRemediationActive(ctx, target, now) {
			log.Info("YIELD: node-host-agent local remediation in flight — precordon deferred",
				"node", name, "condition", entry)
			continue
		}
		ck := probefw.SelfHealKey(CheckNameNodeHang, "cordon/"+name)
		proceed, unverifiable := p.deps.HealAllowed(ctx, log, heal.GateOpts{
			Key:                ck,
			Now:                now,
			Scope:              heal.ScopeClusterWideOnly,
			NodeName:           name,
			Obj:                target,
			Action:             "node-hang-precordon",
			SkipBudget:         true,
			SkipPartitionGuard: true,
		})
		if unverifiable {
			p.deps.IncError(ctx)
			return cordoned, nodesDirty
		}
		if !proceed {
			continue
		}
		// Cap invariant: after this cordon at most
		// max(1, floor(nodeHangMaxCordonedRatio*workers)) workers
		// are cordoned. The post-increment count (cordoned+1) is
		// what must stay inside the ratio — testing the
		// pre-increment count with >= let the fleet reach exactly
		// 35%+one, over-cap by one. The cordoned==0 exception lets
		// the FIRST cordon through regardless of ratio, so a
		// 2-worker cluster (floor(0.35*2)=0) keeps pre-cordon
		// ability: without it a 2-node fleet could never precordon.
		if workers > 0 && cordoned > 0 &&
			float64(cordoned+1)/float64(workers) > nodeHangMaxCordonedRatio {
			log.Info("skip precordon: cordoned-worker ratio at cap — refusing to unnode the fleet",
				"cordoned", cordoned, "workers", workers)
			heal.ResolvePolicy(ctx, p.deps.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameNodeHang,
				Severity:          "critical",
				GuardrailReason:   "fleet_cordon_cap_35pct",
				TargetKind:        "Node",
				TargetName:        name,
				EvidenceSummary:   fmt.Sprintf("Refusing precordon on %s: %d/%d workers already cordoned (>35%% fleet cap)", name, cordoned, workers),
				ManualRunbookHint: fmt.Sprintf("Inspect cordoned workers and clear hung node %s once capacity recovers", name),
			})
			continue
		}
		payload, err := kube.MergePatchAnnos(map[string]any{
			nodeHangPreCordonAnno: nodeHangPreCordonValue,
		})
		if err == nil {
			// Same one-patch shape as the uncordon half — the spec
			// write ahead of the annotations doc keeps the ported
			// byte order.
			payload = append([]byte(`{"spec":{"unschedulable":true},`),
				payload[1:]...)
		}
		if err != nil {
			p.deps.IncError(ctx)
			log.Error(err, "hang precordon patch marshal failed", "node", name)
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:             p.deps.CS,
			Obj:            target,
			Action:         "node-hang-precordon",
			Now:            now,
			DisruptionKind: heal.DisruptionKindNodeCordon,
			Policy:         p.deps.Policy,
		}, func(pctx context.Context) error {
			_, err := p.deps.CS.CoreV1().Nodes().Patch(pctx, name,
				types.MergePatchType, payload, metav1.PatchOptions{})
			return err
		})
		if perr != nil {
			if apierrors.IsForbidden(perr) {
				log.Info("SKIP: hang precordon patch forbidden (403)", "node", name, "error", perr)
				continue
			}
			p.deps.IncError(ctx)
			log.Error(perr, "hang precordon patch failed", "node", name)
			continue
		}
		if !executed {
			continue
		}
		nodesDirty = true
		// Record the landed stamp on the sweep overlay — later
		// checks must see the cordon evidence this pass wrote.
		kube.RecordAnnoPatch(ctx, target, payload)
		cordoned++
		nodeHangCordonsTotal.WithLabelValues(name).Inc()
		p.hangCounters.Mark(name, name)
		log.Info("CORDON: node carrying a sustained hang latch — unschedulable before NHC/SNR reboots it",
			"node", name, "condition", entry)
	}
	return cordoned, nodesDirty
}
