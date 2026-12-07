// fence_breaker.go — P15 Dead-Hardware Fence-Loop Breaker for
// dead-node-sweeper: persists per-node fence timestamps in
// passiontech.dev/fence-history (capped to last 10 entries), caps automated
// out-of-service fencing at max 1 per 60m AND max 2 per 24h per node, and on
// exhaustion taints passiontech.dev/hardware-failed=true:NoSchedule, emits
// Warning Event NodeHardwareFailed, and escalates with P03 forensics.
package deadnodesweeper

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// AnnoFenceHistory persists RFC3339 fence timestamps (capped to 10) on the Node.
	// Local constant matching Sprint 3B kube/annos.go contract.
	AnnoFenceHistory = "passiontech.dev/fence-history"
	// TaintHardwareFailed marks a node whose automated fence budget exhausted.
	// Local constant matching Sprint 3B kube/annos.go contract.
	TaintHardwareFailed = "passiontech.dev/hardware-failed"

	fenceBreakerWindowShort = 60 * time.Minute
	fenceBreakerWindowDay   = 24 * time.Hour
	fenceBreakerMax60m      = 1
	fenceBreakerMax24h      = 2
	fenceHistoryMaxEntries  = 10
)

var deadNodeHardwareBreakerTripsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_dead_node_hardware_breaker_trips_total",
	Help: "Total dead-hardware fence-loop breaker trips per node.",
}, []string{"node"})

func init() {
	ctrlmetrics.Registry.MustRegister(deadNodeHardwareBreakerTripsTotal)
}

// parseFenceHistory parses passiontech.dev/fence-history from either a JSON
// string array or a comma-separated list of RFC3339 timestamps, sorted oldest
// to newest and capped to the last fenceHistoryMaxEntries entries.
func parseFenceHistory(raw string) []time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var tokens []string
	if strings.HasPrefix(raw, "[") {
		_ = json.Unmarshal([]byte(raw), &tokens)
	} else {
		tokens = strings.Split(raw, ",")
	}
	out := make([]time.Time, 0, len(tokens))
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if ts, err := time.Parse(time.RFC3339Nano, tok); err == nil {
			out = append(out, ts.UTC())
		}
	}
	slices.SortFunc(out, func(a, b time.Time) int {
		return a.Compare(b)
	})
	if len(out) > fenceHistoryMaxEntries {
		out = out[len(out)-fenceHistoryMaxEntries:]
	}
	return out
}

func formatFenceHistory(entries []time.Time) (string, error) {
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b time.Time) int {
		return a.Compare(b)
	})
	if len(sorted) > fenceHistoryMaxEntries {
		sorted = sorted[len(sorted)-fenceHistoryMaxEntries:]
	}
	strs := make([]string, len(sorted))
	for i, ts := range sorted {
		strs[i] = ts.UTC().Format(time.RFC3339)
	}
	b, err := json.Marshal(strs)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func fenceBreakerTripped(history []time.Time, now time.Time) (tripped bool, reason string, count60m, count24h int) {
	for _, ts := range history {
		age := now.Sub(ts)
		if age < 0 {
			continue
		}
		if age < fenceBreakerWindowShort {
			count60m++
		}
		if age < fenceBreakerWindowDay {
			count24h++
		}
	}
	switch {
	case count60m >= fenceBreakerMax60m:
		return true, fmt.Sprintf("max %d automated fence per 60m reached (observed %d in last 60m, %d in last 24h)",
			fenceBreakerMax60m, count60m, count24h), count60m, count24h
	case count24h >= fenceBreakerMax24h:
		return true, fmt.Sprintf("max %d automated fences per 24h reached (observed %d in last 24h)",
			fenceBreakerMax24h, count24h), count60m, count24h
	default:
		return false, "", count60m, count24h
	}
}

func (s *deadNodeSweeper) tripHardwareBreaker(
	ctx context.Context,
	live *corev1.Node,
	history []time.Time,
	breakerReason string,
	stuckCount int,
	now time.Time,
) {
	log := logf.FromContext(ctx)
	nodeName := live.Name

	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     s.cs,
		Obj:    live,
		Action: "taint-node-hardware-failed",
		Now:    now,
	}, func(pctx context.Context) error {
		return kube.TaintNode(pctx, s.cs, nodeName, TaintHardwareFailed,
			"true", corev1.TaintEffectNoSchedule)
	})
	if err != nil {
		log.Error(err, "hardware-failed taint failed", "node", nodeName)
		metrics.IncError(s.queue)
		return
	}
	if !executed {
		return
	}

	deadNodeHardwareBreakerTripsTotal.WithLabelValues(nodeName).Inc()

	histStr, _ := formatFenceHistory(history)
	msg := fmt.Sprintf("Dead-hardware fence-loop breaker tripped for node %s (%s; stuckPods=%d); tainted %s=true:NoSchedule and halting automated out-of-service fencing",
		nodeName, breakerReason, stuckCount, TaintHardwareFailed)
	log.Info("BREAKER: "+msg, "node", nodeName, "history", histStr)

	if evErr := k8sevents.EmitWarningEvent(ctx, s.cs, k8sevents.WarningEvent{
		Namespace: "default",
		Name:      k8sevents.TruncatedEventName("node-hardware-failed", nodeName, now),
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Node",
			Name:       nodeName,
			UID:        live.UID,
		},
		Reason:            "NodeHardwareFailed",
		Note:              msg,
		ReportingInstance: s.queue,
		Now:               now,
	}); evErr != nil {
		log.Info("WARN: NodeHardwareFailed event create failed", "node", nodeName, "error", evErr)
	}

	var fb = func() *httpx.ForensicBundle {
		if !heal.ResolvePolicy(ctx, nil).EscalationEnabled() {
			return nil
		}
		return heal.CaptureNodeForensics(ctx, s.cs, "hardware_fence_loop_breaker", live, nodeName, now, map[string]string{
			"fence_history":  histStr,
			"breaker_reason": breakerReason,
			"stuck_pods":     strconv.Itoa(stuckCount),
		})
	}()
	heal.Escalate(ctx, heal.EscalationEvent{
		SourceModule:      s.queue,
		Severity:          "critical",
		GuardrailReason:   "hardware_fence_loop_breaker",
		TargetKind:        "Node",
		TargetName:        nodeName,
		EvidenceSummary:   msg,
		ManualRunbookHint: fmt.Sprintf("Inspect hardware/BMC/chassis health for %s before removing %s=true:NoSchedule taint", nodeName, TaintHardwareFailed),
		Forensics:         fb,
		Node:              live,
	})
}

func (s *deadNodeSweeper) recordFenceHistory(
	ctx context.Context,
	live *corev1.Node,
	history []time.Time,
	now time.Time,
) {
	updated := append(slices.Clone(history), now.UTC())
	formatted, err := formatFenceHistory(updated)
	if err != nil {
		logf.FromContext(ctx).Error(err, "marshal fence-history failed", "node", live.Name)
		metrics.IncError(s.queue)
		return
	}
	payload, err := kube.MergePatchAnnos(map[string]any{
		AnnoFenceHistory: formatted,
	})
	if err != nil {
		logf.FromContext(ctx).Error(err, "merge patch fence-history failed", "node", live.Name)
		metrics.IncError(s.queue)
		return
	}
	_, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     s.cs,
		Obj:    live,
		Action: "record-node-fence-history",
		Now:    now,
	}, func(pctx context.Context) error {
		_, err := s.cs.CoreV1().Nodes().Patch(pctx, live.Name, types.MergePatchType, payload, metav1.PatchOptions{})
		return err
	})
	if perr != nil {
		logf.FromContext(ctx).Error(perr, "patch fence-history annotation failed", "node", live.Name)
		metrics.IncError(s.queue)
	}
}
