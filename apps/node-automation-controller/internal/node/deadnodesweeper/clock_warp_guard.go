// clock_warp_guard.go — W17-P0-1 backward-clock-step lease regression guard
// for dead-node-sweeper: when a NotReady/Unknown node carries a fresh
// clock-warp/clock-skew condition (<15m) AND kubelet /healthz still returns
// 200 OK ("ok"), treat the node status as a kubernetes#113081 lease timestamp
// regression rather than node death and skip applying the out-of-service taint.
package deadnodesweeper

import (
	"cmp"
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// clockWarpMaxAge bounds how recent a clock-warp/clock-skew condition
	// must be to count as an active kubernetes#113081 lease-regression signal.
	clockWarpMaxAge = 15 * time.Minute
	// clockWarpFutureSkewTolerance tolerates minor clock skew when a node's
	// LastTransitionTime sits slightly ahead of the controller's wall clock.
	clockWarpFutureSkewTolerance = 5 * time.Minute

	clockWarpEventReason         = "ClockWarpOutOfServiceSkipped"
	clockWarpEventCooldownWindow = 30 * time.Minute
	clockWarpEventMaxSweep       = 10
)

// clockWarpConditionTypes enumerates the node conditions indicating a recent
// wall-clock warp or NTP step/drift event: NodeClockWarpDetected plus the
// nodecond clock-skew condition family emitted by node-host-agent.
var clockWarpConditionTypes = []corev1.NodeConditionType{
	"NodeClockWarpDetected",
	corev1.NodeConditionType(nodecond.ClockSkewDetected),
	corev1.NodeConditionType(nodecond.ClockUnsynchronized),
	corev1.NodeConditionType(nodecond.ClocksourceUnstable),
}

// freshClockWarpCondition reports whether n carries a Status=True clock-warp
// or clock-skew condition whose LastTransitionTime is within < 15m of now.
func freshClockWarpCondition(n *corev1.Node, now time.Time) (corev1.NodeCondition, bool) {
	if n == nil {
		return corev1.NodeCondition{}, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	for _, ct := range clockWarpConditionTypes {
		c := kube.NodeCondition(n, ct)
		if c == nil || c.Status != corev1.ConditionTrue || c.LastTransitionTime.IsZero() {
			continue
		}
		age := now.Sub(c.LastTransitionTime.Time)
		if age >= -clockWarpFutureSkewTolerance && age < clockWarpMaxAge {
			return *c, true
		}
	}
	return corev1.NodeCondition{}, false
}

type probeOutcome struct {
	alive bool
	err   error
}

type probeMemo map[string]probeOutcome

func (s *deadNodeSweeper) probeWithMemo(ctx context.Context, memo probeMemo, nodeName string) (bool, error) {
	if memo != nil {
		if res, ok := memo[nodeName]; ok {
			return res.alive, res.err
		}
	}
	probeFn := s.probeFn
	if probeFn == nil {
		probeFn = s.probe
	}
	alive, err := probeFn(ctx, nodeName)
	if memo != nil {
		memo[nodeName] = probeOutcome{alive: alive, err: err}
	}
	return alive, err
}

// checkClockWarpLeaseRegression checks whether a NotReady/Unknown node has a
// fresh clock-warp condition (<15m) AND a live kubelet /healthz (200 OK).
// When both hold, dead-node-sweeper skips out-of-service tainting to avoid
// fencing a live node suffering from kubernetes#113081 backward-clock-step
// lease timestamp regression.
func (s *deadNodeSweeper) checkClockWarpLeaseRegression(
	ctx context.Context,
	n *corev1.Node,
	now time.Time,
	memo probeMemo,
) (bool, corev1.NodeCondition) {
	if n == nil || kube.NodeReady(n) {
		return false, corev1.NodeCondition{}
	}
	cwCond, ok := freshClockWarpCondition(n, now)
	if !ok {
		return false, corev1.NodeCondition{}
	}
	alive, err := s.probeWithMemo(ctx, memo, n.Name)
	if err != nil || !alive {
		return false, corev1.NodeCondition{}
	}
	return true, cwCond
}

func (s *deadNodeSweeper) emitClockWarpSkip(
	ctx context.Context,
	n *corev1.Node,
	cwCond corev1.NodeCondition,
	stuckCount int,
	now time.Time,
) {
	log := logf.FromContext(ctx)
	age := now.Sub(cwCond.LastTransitionTime.Time).Round(time.Second)
	msg := fmt.Sprintf(
		"Skipping out-of-service taint for NotReady/Unknown node %s (%d stuck pods): fresh %s=True (age=%s < %s) with live kubelet /healthz 200 OK indicates kubernetes#113081 backward-clock-step lease timestamp regression",
		n.Name, stuckCount, cwCond.Type, age, clockWarpMaxAge,
	)
	log.Info("SKIP: fresh clock-warp condition with live kubelet /healthz (kubernetes#113081 lease timestamp regression) — out-of-service taint skipped",
		"node", n.Name,
		"condition", cwCond.Type,
		"conditionAge", age,
		"stuckPods", stuckCount,
	)
	if s.cs == nil {
		return
	}
	emitter := k8sevents.NewEventEmitter(
		s.cs,
		log,
		&s.clockWarpEventCooldown,
		clockWarpEventCooldownWindow,
		clockWarpEventMaxSweep,
		cmp.Or(s.queue, "dead-node-sweeper"),
		now,
	)
	emitter.Emit(ctx, "clockwarp/"+n.Name, k8sevents.WarningEvent{
		Namespace: "default",
		Name:      k8sevents.TruncatedEventName("node-clock-warp-guard", n.Name, now),
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Node",
			Name:       n.Name,
			UID:        n.UID,
		},
		Reason:            clockWarpEventReason,
		Note:              msg,
		ReportingInstance: cmp.Or(s.queue, "dead-node-sweeper"),
		Now:               now,
	})
}
