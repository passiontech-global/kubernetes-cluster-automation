// autoscaler_nodeclaim_guard_karpenter_drift.go — Wave 19 #14 strictly
// observe-only Karpenter & cloud-API resilience extensions:
//  1. HeavyCadence audit of karpenter.sh/v1 NodePool spec.disruption.budgets
//     (missing budgets or unbounded >25% budgets without opt-out annotation
//     passiontech.dev/karpenter-budget-exempt="true").
//  2. Concurrent active Drift wave storm detection: NodeClaims with
//     Drifted=True AND (DeletionTimestamp != nil OR Disrupting=True) exceeding
//     max(2, 20% of Ready workers) -> karpenter_drift_wave_storm + Warning
//     Event + heal.Escalate (NEVER patches karpenter.sh/do-not-disrupt on
//     NodePool, which is unsupported in Karpenter v1).
//  3. Cross-component Cloud API throttling detector: PromQL
//     (karpenter_cloudprovider_errors_total{error=~".*Throttl.*|.*Limit.*"},
//     cloudprovider_aws_api_request_errors) plus CSI/CCM Kubernetes Warning
//     Events (FailedAttachVolume / SyncLoadBalancerFailed with throttling
//     messages) -> node_automation_cloud_api_throttled{component,reason}.
//
// SYMBOL HYGIENE: every package-private symbol uses the nodeClaim* prefix.
package autoscaler

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	nodeClaimAnnoBudgetExempt = "passiontech.dev/karpenter-budget-exempt"

	nodeClaimMaxSafeBudgetPercent = 25
	nodeClaimDriftWaveMinFloor    = 2
	nodeClaimDriftWaveRatio       = 0.20
	nodeClaimCloudThrottleWindow  = 15 * time.Minute
	nodeClaimBudgetEscalateCool   = 6 * time.Hour
	nodeClaimAlertEscalateCool    = 30 * time.Minute

	nodeClaimReasonMissingBudgets  = "missing_disruption_budgets"
	nodeClaimReasonUnboundedBudget = "unbounded_disruption_budget"
	nodeClaimReasonDriftWaveStorm  = "karpenter_drift_wave_storm"

	nodeClaimEventBudgetRisk     = "KarpenterDisruptionBudgetRisk"
	nodeClaimEventDriftWaveStorm = "KarpenterDriftWaveStorm"
	nodeClaimEventCloudThrottle  = "CloudAPIThrottled"

	nodeClaimPromKarpenterThrottleQuery = `sum by (error) (increase(karpenter_cloudprovider_errors_total{error=~".*Throttl.*|.*Limit.*"}[15m])) > 0`
	nodeClaimPromAWSCCMErrorQuery       = `sum by (operation) (increase(cloudprovider_aws_api_request_errors[15m])) > 0`
)

var (
	nodeClaimDisruptionBudgetRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_karpenter_disruption_budget_risk",
		Help: "1 while a karpenter.sh/v1 NodePool lacks spec.disruption.budgets or configures an unbounded >25% budget without opt-out (observe-only).",
	}, []string{"nodepool", "reason"})

	nodeClaimDriftWaveStormGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_karpenter_drift_wave_storm",
		Help: "1 while concurrent active Karpenter Drift disruptions exceed max(2, 20% of Ready workers) (observe-only).",
	}, []string{"reason"})

	nodeClaimCloudAPIThrottledGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cloud_api_throttled",
		Help: "1 while Karpenter, AWS CCM, or CSI components report cloud provider API throttling (observe-only).",
	}, []string{"component", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		nodeClaimDisruptionBudgetRiskGauge,
		nodeClaimDriftWaveStormGauge,
		nodeClaimCloudAPIThrottledGauge,
	)
}

type nodeClaimBudgetFinding struct {
	nodepool string
	uid      types.UID
	reason   string
	detail   string
}

func (c *nodeClaimGuardCheck) scanKarpenterDisruptionBudgetsDue(
	ctx context.Context,
	sc *probefw.SweepContext,
	poolGVR schema.GroupVersionResource,
	pools []unstructured.Unstructured,
	budgetRep *probefw.SweepReport,
) {
	if poolGVR.Version != "v1" || len(pools) == 0 {
		c.lastBudgetFindings = nil
		return
	}

	if c.budgetCadence.Interval <= 0 {
		c.budgetCadence = probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameAutoscalerNodeClaimGuard + "-karpenter-budgets",
		}
	}

	now := sc.Now
	if due, _ := c.budgetCadence.DueIn(ctx, now); due {
		readyWorkers := nodeClaimCountReadyWorkers(ctx, sc)
		var findings []nodeClaimBudgetFinding
		for i := range pools {
			np := &pools[i]
			if np.GetDeletionTimestamp() != nil {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, np, nodeClaimAnnoBudgetExempt)), "true") {
				continue
			}
			if reason, detail, risky := nodeClaimEvalDisruptionBudgets(np, readyWorkers); risky {
				findings = append(findings, nodeClaimBudgetFinding{
					nodepool: np.GetName(),
					uid:      np.GetUID(),
					reason:   reason,
					detail:   detail,
				})
			}
		}
		slices.SortFunc(findings, func(a, b nodeClaimBudgetFinding) int {
			if d := cmp.Compare(a.nodepool, b.nodepool); d != 0 {
				return d
			}
			return cmp.Compare(a.reason, b.reason)
		})
		c.lastBudgetFindings = findings
		c.budgetCadence.Record(now, probefw.Result{Pass: true})
	}

	c.escalateCooldown.PruneExpired(now, nodeClaimBudgetEscalateCool)
	policy := heal.ResolvePolicy(ctx, sc.Deps.Policy)
	for _, f := range c.lastBudgetFindings {
		key := f.nodepool + "/" + f.reason
		budgetRep.Flag(nodeClaimDisruptionBudgetRiskGauge, key, []string{f.nodepool, f.reason})
		if sc.Events != nil {
			sc.Events.Emit(ctx, "nodepool.budget."+key, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: nodeClaimGVRNodePool.GroupVersion().String(),
					Kind:       "NodePool",
					Name:       f.nodepool,
					UID:        f.uid,
				},
				Reason:            nodeClaimEventBudgetRisk,
				Note:              fmt.Sprintf("Karpenter NodePool %s disruption budget posture risk (%s): %s", f.nodepool, f.reason, f.detail),
				ReportingInstance: cmp.Or(sc.Check.CheckName(), CheckNameAutoscalerNodeClaimGuard),
			})
		}
		escKey := "nodepool.budget." + key
		if !c.escalateCooldown.CooledDown(escKey, nodeClaimBudgetEscalateCool, now) {
			c.escalateCooldown.Stamp(escKey, now)
			policy.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameAutoscalerNodeClaimGuard,
				Severity:          "warning",
				GuardrailReason:   "karpenter_" + f.reason,
				TargetKind:        "NodePool",
				TargetName:        f.nodepool,
				EvidenceSummary:   f.detail,
				ManualRunbookHint: fmt.Sprintf("Configure spec.disruption.budgets (<=%d%%) on NodePool %s or annotate %s=true if unbounded disruption is intended.", nodeClaimMaxSafeBudgetPercent, f.nodepool, nodeClaimAnnoBudgetExempt),
			})
		}
	}
}

func nodeClaimEvalDisruptionBudgets(np *unstructured.Unstructured, readyWorkers int) (reason, detail string, risky bool) {
	budgets, found := k8smeta.NestedSlice(np.Object, "spec", "disruption", "budgets")
	if !found || len(budgets) == 0 {
		return nodeClaimReasonMissingBudgets,
			"spec.disruption.budgets is empty or unset (defaults to unbounded disruption)", true
	}

	for _, raw := range budgets {
		bm, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		nodesRaw, _ := k8smeta.NestedString(bm, "nodes")
		nodesStr := strings.TrimSpace(nodesRaw)
		if nodesStr == "" {
			continue
		}
		if pctStr, isPct := strings.CutSuffix(nodesStr, "%"); isPct {
			pct, err := strconv.Atoi(strings.TrimSpace(pctStr))
			if err == nil && pct > nodeClaimMaxSafeBudgetPercent {
				return nodeClaimReasonUnboundedBudget,
					fmt.Sprintf("spec.disruption.budgets contains nodes=%q (>%d%%)", nodesStr, nodeClaimMaxSafeBudgetPercent), true
			}
			continue
		}
		if cnt, err := strconv.Atoi(nodesStr); err == nil && cnt > nodeClaimDriftWaveMinFloor && readyWorkers > 0 {
			if cnt*100 > nodeClaimMaxSafeBudgetPercent*readyWorkers {
				return nodeClaimReasonUnboundedBudget,
					fmt.Sprintf("spec.disruption.budgets contains nodes=%q (>%d%% of %d Ready workers)", nodesStr, nodeClaimMaxSafeBudgetPercent, readyWorkers), true
			}
		}
	}
	return "", "", false
}

func (c *nodeClaimGuardCheck) scanKarpenterDriftWaveStorm(
	ctx context.Context,
	sc *probefw.SweepContext,
	claims []unstructured.Unstructured,
	ncOK bool,
	driftWaveRep *probefw.SweepReport,
) {
	if !ncOK {
		driftWaveRep.CarryLedgerTo(&c.emittedDriftWave, "nodeclaim list error", &sc.Report, nil)
		return
	}
	if len(claims) == 0 {
		return
	}

	var activeDrifting []string
	for i := range claims {
		nc := &claims[i]
		if !nodeClaimIsActiveDrifting(nc) {
			continue
		}
		activeDrifting = append(activeDrifting, nc.GetName())
	}
	if len(activeDrifting) == 0 {
		return
	}

	readyWorkers := nodeClaimCountReadyWorkers(ctx, sc)
	threshold := max(nodeClaimDriftWaveMinFloor, int(math.Floor(float64(readyWorkers)*nodeClaimDriftWaveRatio)))
	if len(activeDrifting) <= threshold {
		return
	}

	slices.Sort(activeDrifting)
	sample := activeDrifting
	if len(sample) > 5 {
		sample = sample[:5]
	}
	detail := fmt.Sprintf("Karpenter active Drift wave storm: %d NodeClaims concurrently Drifted+Disrupting/Deleting (threshold >%d for %d Ready workers; sample=%s)",
		len(activeDrifting), threshold, readyWorkers, strings.Join(sample, ","))

	driftWaveRep.Flag(nodeClaimDriftWaveStormGauge, nodeClaimReasonDriftWaveStorm, []string{nodeClaimReasonDriftWaveStorm})
	sc.Report.Find(detail)
	if sc.Events != nil {
		sc.Events.Emit(ctx, "nodeclaim.driftwave", k8sevents.WarningEvent{
			Namespace: metav1.NamespaceDefault,
			Regarding: corev1.ObjectReference{
				APIVersion: k8smeta.GVRKarpenterNodeClaim.GroupVersion().String(),
				Kind:       "NodeClaim",
				Name:       activeDrifting[0],
			},
			Reason:            nodeClaimEventDriftWaveStorm,
			Note:              detail,
			ReportingInstance: cmp.Or(sc.Check.CheckName(), CheckNameAutoscalerNodeClaimGuard),
		})
	}
	// Strictly observe-only: karpenter.sh/do-not-disrupt does NOT work on NodePool in v1.
	escKey := "nodeclaim.driftwave"
	if !c.escalateCooldown.CooledDown(escKey, nodeClaimAlertEscalateCool, sc.Now) {
		c.escalateCooldown.Stamp(escKey, sc.Now)
		heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameAutoscalerNodeClaimGuard,
			Severity:          "critical",
			GuardrailReason:   nodeClaimReasonDriftWaveStorm,
			TargetKind:        "NodeClaim",
			TargetName:        "cluster",
			EvidenceSummary:   detail,
			ManualRunbookHint: "Observe-only (do-not-disrupt on NodePool is unsupported in Karpenter v1). Tighten spec.disruption.budgets on affected NodePools or pause AMI/EC2NodeClass rollout.",
		})
	}
}

func nodeClaimIsActiveDrifting(nc *unstructured.Unstructured) bool {
	driftedCond, hasDrifted := nodeClaimFindCond(nc, "Drifted")
	if !hasDrifted || !strings.EqualFold(driftedCond.Status, "True") {
		return false
	}
	if nc.GetDeletionTimestamp() != nil {
		return true
	}
	disruptingCond, hasDisrupting := nodeClaimFindCond(nc, "Disrupting")
	return hasDisrupting && strings.EqualFold(disruptingCond.Status, "True")
}

func nodeClaimCountReadyWorkers(ctx context.Context, sc *probefw.SweepContext) int {
	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		return 0
	}
	readyWorkers := 0
	readyTotal := 0
	for i := range nodes {
		n := &nodes[i]
		if !kube.NodeReady(n) {
			continue
		}
		readyTotal++
		if _, isCP := n.Labels["node-role.kubernetes.io/control-plane"]; isCP {
			continue
		}
		if _, isMaster := n.Labels["node-role.kubernetes.io/master"]; isMaster {
			continue
		}
		readyWorkers++
	}
	if readyWorkers == 0 {
		return readyTotal
	}
	return readyWorkers
}

func (c *nodeClaimGuardCheck) scanCloudAPIThrottling(
	ctx context.Context,
	sc *probefw.SweepContext,
	hasAutoscalerObjs bool,
	throttleRep *probefw.SweepReport,
) {
	d := sc.Deps
	now := sc.Now

	present := hasAutoscalerObjs || len(c.emittedCloudThrottle.Last()) > 0
	if !present {
		nodes, err := d.AllNodes(ctx)
		if err == nil {
			for i := range nodes {
				if isCloudProviderID(nodes[i].Spec.ProviderID) {
					present = true
					break
				}
			}
		}
	}
	if !present {
		return
	}

	type throttleHit struct {
		component string
		reason    string
		detail    string
	}
	hits := map[string]throttleHit{}
	record := func(component, reason, detail string) {
		k := component + "/" + reason
		if _, exists := hits[k]; !exists {
			hits[k] = throttleHit{component: component, reason: reason, detail: detail}
		}
	}

	// 1. Optional PromQL batch when Prometheus is configured.
	sw := probefw.PromSweep(ctx, d, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "karpenter_cloudprovider_throttle", Query: nodeClaimPromKarpenterThrottleQuery, Optional: true},
			{Name: "aws_ccm_api_request_errors", Query: nodeClaimPromAWSCCMErrorQuery, Optional: true},
		},
	})
	if sw.Skipped() {
		throttleRep.CarryLedgerWhere(&c.emittedCloudThrottle, "cloud api throttle prom unavailable", func(_ string, lv []string) bool {
			return len(lv) >= 2 && (lv[0] == "karpenter" || lv[0] == "aws-ccm")
		})
	} else {
		if q := sw.At(0); q.Err != nil {
			throttleRep.CarryLedgerWhere(&c.emittedCloudThrottle, "karpenter throttle prom error", func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[0] == "karpenter"
			})
		} else {
			for _, s := range q.Samples {
				if s.Value <= 0 {
					continue
				}
				errLabel := cmp.Or(strings.TrimSpace(s.Metric["error"]), "throttled")
				record("karpenter", "cloudprovider_throttled",
					fmt.Sprintf("karpenter_cloudprovider_errors_total{error=%q} increased by %.0f in 15m", errLabel, s.Value))
			}
		}
		if q := sw.At(1); q.Err != nil {
			throttleRep.CarryLedgerWhere(&c.emittedCloudThrottle, "aws ccm prom error", func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[0] == "aws-ccm"
			})
		} else {
			for _, s := range q.Samples {
				if s.Value <= 0 {
					continue
				}
				op := cmp.Or(strings.TrimSpace(s.Metric["operation"]), "api")
				record("aws-ccm", "api_request_errors",
					fmt.Sprintf("cloudprovider_aws_api_request_errors{operation=%q} increased by %.0f in 15m", op, s.Value))
			}
		}
	}

	// 2. CSI / CCM throttling Events (FailedAttachVolume / SyncLoadBalancerFailed) in the last 15m.
	events, evErr := d.AllEvents(ctx)
	if evErr != nil {
		if !apierrors.IsForbidden(evErr) {
			sc.Report.InfraErr(fmt.Errorf("list events for cloud API throttling: %w", evErr))
		}
		throttleRep.CarryLedgerWhere(&c.emittedCloudThrottle, "events list failed (cloud api throttle)", func(_ string, lv []string) bool {
			return len(lv) >= 2 && (lv[0] == "csi" || lv[0] == "ccm")
		})
	} else {
		for i := range events {
			ev := &events[i]
			age := now.Sub(k8sevents.EventTime(ev))
			if age < 0 || age > nodeClaimCloudThrottleWindow {
				continue
			}
			if !nodeClaimMessageIndicatesThrottle(ev.Message) {
				continue
			}
			switch ev.Reason {
			case "FailedAttachVolume":
				record("csi", "failed_attach_volume_throttled",
					fmt.Sprintf("CSI FailedAttachVolume throttled on %s/%s: %s",
						ev.InvolvedObject.Namespace, ev.InvolvedObject.Name, nodeClaimTruncateMsg(ev.Message, 160)))
			case "SyncLoadBalancerFailed":
				record("ccm", "sync_loadbalancer_failed_throttled",
					fmt.Sprintf("CCM SyncLoadBalancerFailed throttled on %s/%s: %s",
						ev.InvolvedObject.Namespace, ev.InvolvedObject.Name, nodeClaimTruncateMsg(ev.Message, 160)))
			}
		}
	}

	if len(hits) == 0 {
		return
	}
	keys := make([]string, 0, len(hits))
	for k := range hits {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	policy := heal.ResolvePolicy(ctx, sc.Deps.Policy)
	for _, k := range keys {
		h := hits[k]
		throttleRep.Flag(nodeClaimCloudAPIThrottledGauge, k, []string{h.component, h.reason})
		sc.Report.Find(fmt.Sprintf("cloud API throttled (%s/%s: %s)", h.component, h.reason, h.detail))
		if sc.Events != nil {
			sc.Events.Emit(ctx, "cloud.throttle."+k, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceSystem,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       metav1.NamespaceSystem,
				},
				Reason:            nodeClaimEventCloudThrottle,
				Note:              fmt.Sprintf("Cloud API throttling detected in %s (%s): %s", h.component, h.reason, h.detail),
				ReportingInstance: cmp.Or(sc.Check.CheckName(), CheckNameAutoscalerNodeClaimGuard),
			})
		}
		escKey := "cloud.throttle." + k
		if !c.escalateCooldown.CooledDown(escKey, nodeClaimAlertEscalateCool, now) {
			c.escalateCooldown.Stamp(escKey, now)
			policy.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameAutoscalerNodeClaimGuard,
				Severity:          "warning",
				GuardrailReason:   "cloud_api_throttled_" + h.component,
				TargetKind:        "Component",
				TargetName:        h.component,
				EvidenceSummary:   h.detail,
				ManualRunbookHint: "Check cloud provider API quotas/rate limits and reduce concurrent Karpenter/CSI/CCM churn.",
			})
		}
	}
}

func nodeClaimMessageIndicatesThrottle(msg string) bool {
	l := strings.ToLower(msg)
	return strings.Contains(l, "throttl") ||
		strings.Contains(l, "requestlimitexceeded") ||
		strings.Contains(l, "rate exceeded") ||
		strings.Contains(l, "ratelimit") ||
		strings.Contains(l, "too many requests") ||
		strings.Contains(l, "status code: 429")
}

func nodeClaimTruncateMsg(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
