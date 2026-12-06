// apiserver_audit_pipeline_guard.go — health check "apiserver-audit-pipeline-guard":
// detect-only PromQL guard monitoring kube-apiserver audit pipeline reliability
// and control-plane audit configuration safety:
//  1. webhook_rejected: apiserver_audit_event_rejected_total rate > 0
//  2. webhook_slow: apiserver_audit_webhook_duration_seconds p99 > 1.0s
//  3. blocking_mode_risk: node_host_agent_apiserver_audit_blocking_mode > 0
//     (fail-closed audit webhook mode can halt ALL apiserver write requests)
//  4. rotation_unbounded: node_host_agent_apiserver_audit_rotation_unbounded > 0
//
// Optional PromQL queries: clean no-op when Prometheus is unconfigured or when
// metrics are absent; carries prior gauges with InfraErr on circuit-open or
// individual query failure. Emits node_automation_apiserver_audit_degraded{reason},
// cooldown-deduped Warning Events, and escalates webhook_rejected and
// blocking_mode_risk via heal.Escalate.
//
// SYMBOL HYGIENE: package-private symbols use the apiserverAudit* prefix.
package apiserver

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameAPIServerAuditPipelineGuard is the registry check name for
	// apiserver-audit-pipeline-guard.
	CheckNameAPIServerAuditPipelineGuard = "apiserver-audit-pipeline-guard"

	apiserverAuditReasonWebhookRejected   = "webhook_rejected"
	apiserverAuditReasonWebhookSlow       = "webhook_slow"
	apiserverAuditReasonBlockingModeRisk  = "blocking_mode_risk"
	apiserverAuditReasonRotationUnbounded = "rotation_unbounded"

	apiserverAuditWebhookRejectedQuery   = `sum(rate(apiserver_audit_event_rejected_total[5m])) > 0`
	apiserverAuditWebhookSlowQuery       = `histogram_quantile(0.99, sum by (le) (rate(apiserver_audit_webhook_duration_seconds_bucket[5m]))) > 1.0`
	apiserverAuditBlockingModeQuery      = `node_host_agent_apiserver_audit_blocking_mode > 0`
	apiserverAuditRotationUnboundedQuery = `node_host_agent_apiserver_audit_rotation_unbounded > 0`

	apiserverAuditWebhookSlowThresholdSec = 1.0
	apiserverAuditEventCooldown           = 30 * time.Minute
	apiserverAuditMaxEventsSweep          = 20
	apiserverAuditEventReason             = "APIServerAuditPipelineDegraded"
	apiserverAuditEventNamespace          = "kube-system"
)

var apiserverAuditDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_apiserver_audit_degraded",
	Help: "1 while kube-apiserver audit pipeline shows rejected events, slow webhook (>1s p99), fail-closed blocking mode risk, or unbounded log rotation.",
}, []string{"reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(apiserverAuditDegradedGauge)
}

type apiserverAuditQuerySpec struct {
	reason      string
	query       string
	minValue    float64
	escalate    bool
	severity    string
	runbookHint string
}

var apiserverAuditQueries = []apiserverAuditQuerySpec{
	{
		reason:      apiserverAuditReasonWebhookRejected,
		query:       apiserverAuditWebhookRejectedQuery,
		minValue:    0,
		escalate:    true,
		severity:    "critical",
		runbookHint: "Inspect kube-apiserver audit webhook endpoint health, receiver throughput, and --audit-webhook-batch-* settings; audit events are being dropped or rejected.",
	},
	{
		reason:      apiserverAuditReasonWebhookSlow,
		query:       apiserverAuditWebhookSlowQuery,
		minValue:    apiserverAuditWebhookSlowThresholdSec,
		escalate:    false,
		severity:    "warning",
		runbookHint: "Inspect audit webhook backend latency (>1s p99); sustained webhook stalls risk overflowing apiserver audit buffers.",
	},
	{
		reason:      apiserverAuditReasonBlockingModeRisk,
		query:       apiserverAuditBlockingModeQuery,
		minValue:    0,
		escalate:    true,
		severity:    "critical",
		runbookHint: "Switch kube-apiserver --audit-webhook-mode off blocking/blocking-strict toward batch; blocking mode wedges ALL control-plane writes when the audit sink stalls.",
	},
	{
		reason:      apiserverAuditReasonRotationUnbounded,
		query:       apiserverAuditRotationUnboundedQuery,
		minValue:    0,
		escalate:    false,
		severity:    "warning",
		runbookHint: "Configure explicit --audit-log-maxage, --audit-log-maxbackup, and --audit-log-maxsize on kube-apiserver so audit logs cannot fill control-plane disks.",
	},
}

// NewAPIServerAuditPipelineGuardCheck constructs the apiserver-audit-pipeline-guard check.
func NewAPIServerAuditPipelineGuardCheck(d *probefw.Deps) probefw.Check {
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameAPIServerAuditPipelineGuard,
		Gauge:         apiserverAuditDegradedGauge,
		WhyPrefix:     "apiserver audit pipeline degraded: ",
		EventCooldown: apiserverAuditEventCooldown,
		EventMaxSweep: apiserverAuditMaxEventsSweep,
		Run:           runAPIServerAuditPipelineGuard,
	})
}

func runAPIServerAuditPipelineGuard(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	topo := sc.Deps.ClusterTopology(ctx)
	if topo.IsHostedControlPlane() {
		runAPIServer, gateErr := sc.Deps.ShouldRunAPIServerPromQL(ctx)
		if !runAPIServer {
			if errors.Is(gateErr, probefw.ErrNoPromEndpoint) {
				sc.Log.V(1).Info("apiserver-audit-pipeline-guard skipped: prometheus unconfigured")
				return sc.CarryFinish("prometheus unconfigured")
			}
			if gateErr != nil {
				sc.Log.V(1).Info("apiserver-audit-pipeline-guard skipped: prometheus unavailable", "error", gateErr)
				return sc.CarryInfraFinish("prometheus unavailable", gateErr)
			}
			sc.Log.V(1).Info("apiserver-audit-pipeline-guard skipped: hosted control plane without apiserver metrics")
			return sc.Finish()
		}
	}

	specs := make([]apiserverAuditQuerySpec, 0, len(apiserverAuditQueries))
	for _, q := range apiserverAuditQueries {
		if topo.IsHostedControlPlane() &&
			(q.reason == apiserverAuditReasonBlockingModeRisk || q.reason == apiserverAuditReasonRotationUnbounded) {
			continue
		}
		specs = append(specs, q)
	}
	queries := make([]probefw.PromSweepQuery, len(specs))
	for i, q := range specs {
		queries[i] = probefw.PromSweepQuery{
			Name:     q.reason,
			Query:    q.query,
			Optional: true,
		}
	}

	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{Queries: queries})
	if sw.Unconfigured {
		sc.Log.V(1).Info("apiserver-audit-pipeline-guard skipped: prometheus unconfigured")
		return sc.CarryFinish("prometheus unconfigured")
	}
	if sw.CircuitOpen || sw.Err != nil {
		sc.Log.V(1).Info("apiserver-audit-pipeline-guard skipped: prometheus unavailable", "error", sw.Err)
		return sc.CarryInfraFinish("prometheus unavailable", sw.Err)
	}

	policy := heal.ResolvePolicy(ctx, sc.Deps.Policy)

	for i, q := range specs {
		qres := sw.At(i)
		if qres.Err != nil {
			sc.Report.InfraErr(fmt.Errorf("promql %s: %w", q.reason, qres.Err))
			sc.CarryLedgerWhere("promql error", func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == q.reason
			})
			continue
		}

		maxVal := -1.0
		triggered := false
		nodeSet := map[string]bool{}
		for _, s := range qres.Samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= q.minValue {
				continue
			}
			triggered = true
			if s.Value > maxVal {
				maxVal = s.Value
			}
			if n := s.Node(); n != "" {
				nodeSet[n] = true
			}
		}
		if !triggered {
			continue
		}

		nodes := make([]string, 0, len(nodeSet))
		for n := range nodeSet {
			nodes = append(nodes, n)
		}
		slices.Sort(nodes)

		detail := fmt.Sprintf("%s (%.2f)", q.reason, maxVal)
		if len(nodes) > 0 {
			detail = fmt.Sprintf("%s on %s (%.2f)", q.reason, strings.Join(nodes, ","), maxVal)
		}
		sc.Emit(q.reason, []string{q.reason}, detail)

		regarding := corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Namespace",
			Name:       apiserverAuditEventNamespace,
		}
		targetKind := "Namespace"
		targetNamespace := apiserverAuditEventNamespace
		targetName := "kube-apiserver"
		if len(nodes) == 1 {
			regarding = corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       nodes[0],
			}
			targetKind = "Node"
			targetNamespace = ""
			targetName = nodes[0]
		} else if len(nodes) > 1 {
			targetName = strings.Join(nodes, ",")
		}

		note := fmt.Sprintf("kube-apiserver audit pipeline degraded (%s): %s", q.reason, detail)
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "apiserver.audit."+q.reason, k8sevents.WarningEvent{
				Namespace: apiserverAuditEventNamespace,
				Regarding: regarding,
				Reason:    apiserverAuditEventReason,
				Note:      note,
			})
		}

		if q.escalate {
			policy.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameAPIServerAuditPipelineGuard,
				Severity:          q.severity,
				GuardrailReason:   q.reason,
				TargetKind:        targetKind,
				TargetNamespace:   targetNamespace,
				TargetName:        targetName,
				EvidenceSummary:   note,
				ManualRunbookHint: q.runbookHint,
			})
		}
	}

	return sc.Finish()
}
