// runtime_security_drift_guard_tetragon.go — W20-5 Cilium Tetragon
// (TracingPolicy) load error, Sigkill storm, eBPF ringbuffer drop, and
// DaemonSet/OOM guard (plus optional Falco kernel event drop check) inside
// runtime-security-drift-guard.
//
// Strictly presence-gated (zero PromQL queries when neither Tetragon nor Falco
// workloads are present) and strictly observe-only (never deletes a
// TracingPolicy, Pod, or DaemonSet).
package security

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

const (
	ebpfEngineTetragon = "tetragon"
	ebpfEngineFalco    = "falco"

	ebpfReasonDaemonSetUnavailable = "daemonset_unavailable"
	ebpfReasonPodOOMKilled         = "pod_oom_killed"
	ebpfReasonPodCrashLoop         = "pod_crashloop"
	ebpfReasonPolicyLoadError      = "tracingpolicy_load_error"
	ebpfReasonRingbufDrops         = "ringbuf_drops"
	ebpfReasonHandlerErrors        = "handler_errors"
	ebpfReasonSigkillStorm         = "sigkill_storm"
	ebpfReasonFalcoKernelDrops     = "kernel_event_drops"

	ebpfSecurityEventReason       = "EBPFSecurityDegraded"
	ebpfOOMRecencyWindow          = 30 * time.Minute
	tetragonSigkillStormThreshold = 10.0

	promQueryTetragonPolicyLoadError = `tetragon_tracingpolicy_loaded{state=~"error|load_error"} > 0`
	promQueryTetragonRingbufDrops    = `increase(tetragon_observer_ringbuf_events_lost_total[10m]) > 0 or increase(tetragon_ringbuf_perf_event_lost_total[10m]) > 0`
	promQueryTetragonHandlerErrors   = `increase(tetragon_handler_errors_total[10m]) > 0`
	promQueryTetragonSigkillStorm    = `increase(tetragon_policy_events_total{action="Sigkill"}[10m]) >= 10`
	promQueryFalcoKernelDrops        = `increase(falco_kernel_side_evt_drops_total[10m]) > 0`
)

type ebpfSecurityFinding struct {
	engine     string
	node       string
	reason     string
	detail     string
	namespace  string
	apiVersion string
	kind       string
	name       string
	uid        types.UID
}

func (g *runtimeSecurityDriftGuard) auditEBPFSecurity(
	ctx context.Context,
	sc *probefw.SweepContext,
	pods []corev1.Pod,
) {
	var ebpfRep probefw.SweepReport
	defer ebpfRep.Close(&g.ebpfEmitted, metrics.EBPFSecurityDegraded.DeleteLabelValues)

	var tetragonPods []*corev1.Pod
	hasFalco := false
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		if isTetragonPod(p) {
			tetragonPods = append(tetragonPods, p)
		}
		if isFalcoPod(p) {
			hasFalco = true
		}
	}

	var tetragonDSs []appsv1.DaemonSet
	dsListFailed := false
	dss, dsErr := sc.Deps.AllDaemonSets(ctx)
	if dsErr != nil {
		if !apierrors.IsForbidden(dsErr) {
			dsListFailed = true
			sc.Report.InfraErr(fmt.Errorf("list daemonsets for ebpf security guard: %w", dsErr))
			ebpfRep.CarryLedgerTo(&g.ebpfEmitted, "daemonset list error", &sc.Report, func(_ string, lv []string) bool {
				return len(lv) >= 3 && lv[2] == ebpfReasonDaemonSetUnavailable
			})
		} else {
			sc.Log.V(1).Info("DaemonSet list skipped (403) in ebpf security guard", "error", dsErr)
			ebpfRep.CarryLedgerTo(&g.ebpfEmitted, "daemonset list forbidden (403)", &sc.Report, func(_ string, lv []string) bool {
				return len(lv) >= 3 && lv[2] == ebpfReasonDaemonSetUnavailable
			})
		}
	} else {
		for i := range dss {
			ds := &dss[i]
			if ds.DeletionTimestamp != nil {
				continue
			}
			if isTetragonDaemonSet(ds) {
				tetragonDSs = append(tetragonDSs, *ds)
			}
			if isFalcoDaemonSet(ds) {
				hasFalco = true
			}
		}
	}

	hasTetragon := len(tetragonPods) > 0 || len(tetragonDSs) > 0
	if !hasTetragon && !hasFalco {
		return
	}

	var findings []ebpfSecurityFinding

	if !dsListFailed {
		for i := range tetragonDSs {
			ds := &tetragonDSs[i]
			if ds.Status.DesiredNumberScheduled > 0 &&
				(ds.Status.NumberUnavailable > 0 || ds.Status.NumberReady < ds.Status.DesiredNumberScheduled) {
				findings = append(findings, ebpfSecurityFinding{
					engine:     ebpfEngineTetragon,
					node:       "cluster",
					reason:     ebpfReasonDaemonSetUnavailable,
					namespace:  ds.Namespace,
					apiVersion: "apps/v1",
					kind:       "DaemonSet",
					name:       ds.Name,
					uid:        ds.UID,
					detail: fmt.Sprintf("Tetragon DaemonSet %s/%s unavailable (ready=%d/%d unavailable=%d)",
						ds.Namespace, ds.Name, ds.Status.NumberReady, ds.Status.DesiredNumberScheduled, ds.Status.NumberUnavailable),
				})
			}
		}
	}

	for _, p := range tetragonPods {
		if p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		node := cmp.Or(p.Spec.NodeName, "unscheduled")
		oom, crashLoop := ebpfPodDegradation(p, sc.Now)
		if oom {
			findings = append(findings, ebpfSecurityFinding{
				engine:     ebpfEngineTetragon,
				node:       node,
				reason:     ebpfReasonPodOOMKilled,
				namespace:  p.Namespace,
				apiVersion: "v1",
				kind:       "Pod",
				name:       p.Name,
				uid:        p.UID,
				detail:     fmt.Sprintf("Tetragon Pod %s/%s on node %s OOMKilled", p.Namespace, p.Name, node),
			})
		}
		if crashLoop {
			findings = append(findings, ebpfSecurityFinding{
				engine:     ebpfEngineTetragon,
				node:       node,
				reason:     ebpfReasonPodCrashLoop,
				namespace:  p.Namespace,
				apiVersion: "v1",
				kind:       "Pod",
				name:       p.Name,
				uid:        p.UID,
				detail:     fmt.Sprintf("Tetragon Pod %s/%s on node %s in CrashLoopBackOff", p.Namespace, p.Name, node),
			})
		}
	}

	var queries []probefw.PromSweepQuery
	if hasTetragon {
		queries = append(queries,
			probefw.PromSweepQuery{Name: ebpfReasonPolicyLoadError, Query: promQueryTetragonPolicyLoadError, Optional: true},
			probefw.PromSweepQuery{Name: ebpfReasonRingbufDrops, Query: promQueryTetragonRingbufDrops, Optional: true},
			probefw.PromSweepQuery{Name: ebpfReasonHandlerErrors, Query: promQueryTetragonHandlerErrors, Optional: true},
			probefw.PromSweepQuery{Name: ebpfReasonSigkillStorm, Query: promQueryTetragonSigkillStorm, Optional: true},
		)
	}
	if hasFalco {
		queries = append(queries,
			probefw.PromSweepQuery{Name: ebpfReasonFalcoKernelDrops, Query: promQueryFalcoKernelDrops, Optional: true},
		)
	}

	if len(queries) > 0 {
		promRes := sc.PromSweep(ctx, probefw.PromSweepOpts{Queries: queries})
		if promRes.Degraded() {
			ebpfRep.CarryLedgerTo(&g.ebpfEmitted, "prometheus unavailable", &sc.Report, func(_ string, lv []string) bool {
				return len(lv) >= 3 && isEBPFPromReason(lv[2])
			})
		} else if !promRes.Unconfigured {
			findings = append(findings, collectEBPFPromFindings(promRes, &ebpfRep, &sc.Report, &g.ebpfEmitted)...)
		}
	}

	deduped := dedupAndSortEBPFFindings(findings)
	pol := heal.ResolvePolicy(ctx, sc.Deps.Policy)
	for _, f := range deduped {
		key := f.engine + "/" + f.node + "/" + f.reason
		ebpfRep.Emit(metrics.EBPFSecurityDegraded, key, []string{f.engine, f.node, f.reason}, f.detail)
		sc.Report.Find(f.detail)

		if sc.Events != nil && !sc.Events.Capped() {
			eventNS := cmp.Or(f.namespace, "kube-system")
			sc.Events.Emit(ctx, "ebpf."+f.engine+"."+f.node+"."+f.reason, k8sevents.WarningEvent{
				Namespace: eventNS,
				Regarding: corev1.ObjectReference{
					APIVersion: cmp.Or(f.apiVersion, "v1"),
					Kind:       cmp.Or(f.kind, "Node"),
					Namespace:  f.namespace,
					Name:       cmp.Or(f.name, f.node),
					UID:        f.uid,
				},
				Reason: ebpfSecurityEventReason,
				Note:   f.detail,
			})
		}

		pol.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      sc.Check.SpecName(),
			Severity:          "warning",
			GuardrailReason:   "ebpf_security_degraded",
			TargetKind:        cmp.Or(f.kind, "Node"),
			TargetNamespace:   f.namespace,
			TargetName:        cmp.Or(f.name, f.node),
			EvidenceSummary:   f.detail,
			ManualRunbookHint: fmt.Sprintf("Inspect %s agent logs, TracingPolicy status, and ringbuffer sizing on %s (observe-only: never auto-delete TracingPolicy)", f.engine, f.node),
		})
	}
}

func collectEBPFPromFindings(
	promRes probefw.PromSweepResult,
	ebpfRep *probefw.SweepReport,
	summary *probefw.SweepReport,
	ledger *state.GaugeLedger[string],
) []ebpfSecurityFinding {
	var findings []ebpfSecurityFinding

	type querySpec struct {
		name      string
		engine    string
		minValue  float64
		detailFmt func(node string, s promq.Sample) string
	}

	specs := []querySpec{
		{
			name:     ebpfReasonPolicyLoadError,
			engine:   ebpfEngineTetragon,
			minValue: 0,
			detailFmt: func(node string, s promq.Sample) string {
				policy := cmp.Or(s.Metric["policy"], s.Metric["tracingpolicy"], "unknown")
				return fmt.Sprintf("Tetragon TracingPolicy %q load error on %s (count=%.0f)", policy, node, s.Value)
			},
		},
		{
			name:     ebpfReasonRingbufDrops,
			engine:   ebpfEngineTetragon,
			minValue: 0,
			detailFmt: func(node string, s promq.Sample) string {
				return fmt.Sprintf("Tetragon eBPF ringbuffer/perf event drops on %s (10m increase=%.0f)", node, s.Value)
			},
		},
		{
			name:     ebpfReasonHandlerErrors,
			engine:   ebpfEngineTetragon,
			minValue: 0,
			detailFmt: func(node string, s promq.Sample) string {
				return fmt.Sprintf("Tetragon handler errors on %s (10m increase=%.0f)", node, s.Value)
			},
		},
		{
			name:     ebpfReasonSigkillStorm,
			engine:   ebpfEngineTetragon,
			minValue: tetragonSigkillStormThreshold - 0.001,
			detailFmt: func(node string, s promq.Sample) string {
				policy := cmp.Or(s.Metric["policy"], "all")
				return fmt.Sprintf("Tetragon Sigkill storm on %s (policy=%s, 10m increase=%.0f)", node, policy, s.Value)
			},
		},
		{
			name:     ebpfReasonFalcoKernelDrops,
			engine:   ebpfEngineFalco,
			minValue: 0,
			detailFmt: func(node string, s promq.Sample) string {
				return fmt.Sprintf("Falco kernel-side event drops on %s (10m increase=%.0f)", node, s.Value)
			},
		},
	}

	for _, sp := range specs {
		qr, ok := promRes.ByName(sp.name)
		if !ok {
			continue
		}
		if qr.Err != nil {
			reason := sp.name
			ebpfRep.CarryLedgerTo(ledger, "prom query "+sp.name+" failed", summary, func(_ string, lv []string) bool {
				return len(lv) >= 3 && lv[2] == reason
			})
			continue
		}
		for _, s := range qr.Samples {
			if s.Value <= sp.minValue {
				continue
			}
			node := ebpfSampleNode(s)
			findings = append(findings, ebpfSecurityFinding{
				engine: sp.engine,
				node:   node,
				reason: sp.name,
				detail: sp.detailFmt(node, s),
			})
		}
	}

	return findings
}

func ebpfSampleNode(s promq.Sample) string {
	return cmp.Or(
		strings.TrimSpace(s.Metric["node"]),
		strings.TrimSpace(s.Metric["node_name"]),
		strings.TrimSpace(s.Metric["kubernetes_node"]),
		strings.TrimSpace(s.Metric["instance"]),
		strings.TrimSpace(s.Metric["pod"]),
		"cluster",
	)
}

func isEBPFPromReason(reason string) bool {
	switch reason {
	case ebpfReasonPolicyLoadError,
		ebpfReasonRingbufDrops,
		ebpfReasonHandlerErrors,
		ebpfReasonSigkillStorm,
		ebpfReasonFalcoKernelDrops:
		return true
	default:
		return false
	}
}

func isTetragonPod(p *corev1.Pod) bool {
	if matchesComponentName(p.Name, "tetragon") ||
		matchesComponentLabel(p.Labels, "tetragon") {
		return true
	}
	for i := range p.Spec.Containers {
		if p.Spec.Containers[i].Name == "tetragon" {
			return true
		}
	}
	return false
}

func isTetragonDaemonSet(ds *appsv1.DaemonSet) bool {
	return matchesComponentName(ds.Name, "tetragon") ||
		matchesComponentLabel(ds.Labels, "tetragon")
}

func isFalcoPod(p *corev1.Pod) bool {
	if matchesComponentName(p.Name, "falco") ||
		matchesComponentLabel(p.Labels, "falco") {
		return true
	}
	for i := range p.Spec.Containers {
		if p.Spec.Containers[i].Name == "falco" {
			return true
		}
	}
	return false
}

func isFalcoDaemonSet(ds *appsv1.DaemonSet) bool {
	return matchesComponentName(ds.Name, "falco") ||
		matchesComponentLabel(ds.Labels, "falco")
}

func matchesComponentName(name, token string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return lower == token || strings.HasPrefix(lower, token+"-")
}

func matchesComponentLabel(labels map[string]string, token string) bool {
	for _, k := range []string{"app.kubernetes.io/name", "k8s-app", "app"} {
		if strings.EqualFold(strings.TrimSpace(labels[k]), token) {
			return true
		}
	}
	return false
}

func ebpfPodDegradation(p *corev1.Pod, now time.Time) (oom, crashLoop bool) {
	inspect := func(statuses []corev1.ContainerStatus) {
		for i := range statuses {
			cs := &statuses[i]
			if cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
				oom = true
			}
			if cs.LastTerminationState.Terminated != nil && cs.LastTerminationState.Terminated.Reason == "OOMKilled" {
				fin := cs.LastTerminationState.Terminated.FinishedAt
				if fin.IsZero() || now.Sub(fin.Time) <= ebpfOOMRecencyWindow {
					oom = true
				}
			}
			if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
				crashLoop = true
			}
		}
	}
	inspect(p.Status.InitContainerStatuses)
	inspect(p.Status.ContainerStatuses)
	return oom, crashLoop
}

func dedupAndSortEBPFFindings(in []ebpfSecurityFinding) []ebpfSecurityFinding {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]ebpfSecurityFinding, 0, len(in))
	for _, f := range in {
		k := f.engine + "/" + f.node + "/" + f.reason
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b ebpfSecurityFinding) int {
		if x := cmp.Compare(a.engine, b.engine); x != 0 {
			return x
		}
		if x := cmp.Compare(a.node, b.node); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return out
}
