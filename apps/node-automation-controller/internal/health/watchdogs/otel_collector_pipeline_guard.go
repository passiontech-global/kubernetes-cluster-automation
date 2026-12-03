// otel_collector_pipeline_guard.go — health check "otel-collector-pipeline-guard"
// (Wave 13B.1): strictly presence-gated guard for OpenTelemetry Collector
// pipelines (opentelemetry.io/v1beta1 OpenTelemetryCollector CRs and
// otel-collector / opentelemetry-collector pods).
//
// When neither CRDs/CRs nor collector pods exist, returns Pass=true with zero
// PromQL queries. When present, inspects collector pods for OOMKilled /
// CrashLoopBackOff and queries Prometheus (via probefw.PromSweep) for refused
// spans/metrics/logs, exporter queue saturation (>90%), and exporter send
// failures.
//
// Emits node_automation_otel_collector_degraded{namespace,workload,reason} and
// cooldown-deduped Warning Events (OTelCollectorDegraded).
//
// Default-on remediation (NODE_AUTOMATION_OTEL_COLLECTOR_HEAL_ENABLED, default
// true; opt-out with "false"): evicts 1 wedged collector pod via heal.EvictPodNotFound gated on
// ReadySiblings >= 1, HealAllowed, TargetBreaker, dry-run, and self-heal.
// Never bounces collector pods experiencing 401/403 authentication/authorization
// errors (restarting cannot fix bad credentials/RBAC).
//
// SYMBOL HYGIENE: every package-private symbol uses the otelCol* prefix.
package watchdogs

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameOTelCollectorPipelineGuard is the registry check name for 13B.1.
	CheckNameOTelCollectorPipelineGuard = "otel-collector-pipeline-guard"

	otelColHealEnv        = "NODE_AUTOMATION_OTEL_COLLECTOR_HEAL_ENABLED"
	otelColEventCooldown  = 30 * time.Minute
	otelColMaxEventsSweep = 20
	otelColHealCooldown   = 30 * time.Minute
	otelColOOMWindow      = 15 * time.Minute
	otelColEventReason    = "OTelCollectorDegraded"

	otelColReasonRefused      = "refused_data"
	otelColReasonQueueSat     = "queue_saturated"
	otelColReasonExportFailed = "export_failed"
	otelColReasonOOMKilled    = "oom_killed"
	otelColReasonCrashLoop    = "crashloop"
)

var otelColGVR = schema.GroupVersionResource{
	Group:    "opentelemetry.io",
	Version:  "v1beta1",
	Resource: "opentelemetrycollectors",
}

var otelColPromQueries = []probefw.PromSweepQuery{
	{
		Name:     "refused_spans",
		Query:    `sum by (namespace, exported_namespace, pod, job, service) (increase(otelcol_processor_refused_spans_total[10m])) > 0`,
		Optional: false,
	},
	{
		Name:     "refused_metrics",
		Query:    `sum by (namespace, exported_namespace, pod, job, service) (increase(otelcol_processor_refused_metric_points_total[10m])) > 0`,
		Optional: false,
	},
	{
		Name:     "refused_logs",
		Query:    `sum by (namespace, exported_namespace, pod, job, service) (increase(otelcol_processor_refused_log_records_total[10m])) > 0`,
		Optional: false,
	},
	{
		Name:     "queue_sat",
		Query:    `sum by (namespace, exported_namespace, pod, job, service) (otelcol_exporter_queue_size) / clamp_min(sum by (namespace, exported_namespace, pod, job, service) (otelcol_exporter_queue_capacity), 1) > 0.9`,
		Optional: false,
	},
	{
		Name:     "send_failed_spans",
		Query:    `sum by (namespace, exported_namespace, pod, job, service, status_code, http_status_code, code, reason, error) (increase(otelcol_exporter_send_failed_spans_total[10m])) > 0`,
		Optional: false,
	},
	{
		Name:     "send_failed_metrics",
		Query:    `sum by (namespace, exported_namespace, pod, job, service, status_code, http_status_code, code, reason, error) (increase(otelcol_exporter_send_failed_metric_points_total[10m])) > 0`,
		Optional: false,
	},
	{
		Name:     "send_failed_logs",
		Query:    `sum by (namespace, exported_namespace, pod, job, service, status_code, http_status_code, code, reason, error) (increase(otelcol_exporter_send_failed_log_records_total[10m])) > 0`,
		Optional: false,
	},
}

var otelColDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_otel_collector_degraded",
	Help: "1 while an OpenTelemetry Collector pipeline or pod is degraded (refused data, queue saturated, export failed, OOMKilled, crashloop).",
}, []string{"namespace", "workload", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(otelColDegradedGauge)
}

type otelColGuardCheck struct {
	*probefw.Deps

	healEnabled   bool
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
	oomBaselines  map[string]*probefw.ContainerTerminationBaseline
}

// NewOTelCollectorPipelineGuardCheck constructs the otel-collector-pipeline-guard check.
func NewOTelCollectorPipelineGuardCheck(d *probefw.Deps) probefw.Check {
	return &otelColGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate(otelColHealEnv, true),
	}
}

type otelColFinding struct {
	ns       string
	workload string
	reason   string
	detail   string
	uid      types.UID
	apiVer   string
	kind     string
	objName  string
	pod      *corev1.Pod
}

func (c *otelColGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, otelColEventCooldown)

	var rep probefw.SweepReport
	var crs []unstructured.Unstructured
	crListOK := true
	if c.Dyn != nil {
		items, err := c.SafeAllUnstructured(ctx, otelColGVR)
		switch {
		case err == nil:
			crs = items
		case kube.IsCRDAbsent(err):
		case apierrors.IsForbidden(err):
			log.V(1).Info("OpenTelemetryCollector list skipped (403)", "error", err)
			crListOK = false
		default:
			rep.InfraErr(fmt.Errorf("list opentelemetrycollectors: %w", err))
			crListOK = false
		}
	}

	allPods, podsErr := c.AllPods(ctx)
	if podsErr != nil {
		if apierrors.IsForbidden(podsErr) {
			log.V(1).Info("Pod list skipped (403) in otel-collector-pipeline-guard", "error", podsErr)
			rep.CarryLedger(&c.emitted, "pod list forbidden (403)")
			return rep.Result(&c.emitted, otelColDegradedGauge.DeleteLabelValues,
				"otel collector degraded: ", ", ")
		}
		rep.CarryLedger(&c.emitted, "pod list error")
		rep.InfraErr(fmt.Errorf("list pods: %w", podsErr))
		return rep.Result(&c.emitted, otelColDegradedGauge.DeleteLabelValues,
			"otel collector degraded: ", ", ")
	}

	var otelPods []*corev1.Pod
	for i := range allPods {
		if otelColIsCollectorPod(&allPods[i]) {
			otelPods = append(otelPods, &allPods[i])
		}
	}

	// Strictly presence-gated: if neither OpenTelemetryCollector CRs nor
	// otel-collector pods exist, return Pass=true with ZERO PromQL queries.
	if len(crs) == 0 && len(otelPods) == 0 {
		probefw.PruneTerminationBaselines(c.oomBaselines, nil)
		if !crListOK {
			rep.CarryLedger(&c.emitted, "opentelemetrycollector list error")
		}
		return rep.Result(&c.emitted, otelColDegradedGauge.DeleteLabelValues,
			"otel collector degraded: ", ", ")
	}

	var findings []otelColFinding
	liveOOMKeys := map[string]bool{}
	podByNSName := make(map[string]*corev1.Pod, len(otelPods))
	podsByWorkload := map[string][]*corev1.Pod{}
	crByNSName := make(map[string]*unstructured.Unstructured, len(crs))
	for i := range crs {
		cr := &crs[i]
		crByNSName[cr.GetNamespace()+"/"+cr.GetName()] = cr
	}

	for _, pod := range otelPods {
		podByNSName[pod.Namespace+"/"+pod.Name] = pod
		wl := otelColPodWorkload(pod)
		podsByWorkload[pod.Namespace+"/"+wl] = append(podsByWorkload[pod.Namespace+"/"+wl], pod)
		findings = append(findings, c.inspectCollectorPod(pod, wl, now, liveOOMKeys)...)
	}
	probefw.PruneTerminationBaselines(c.oomBaselines, liveOOMKeys)

	promRes := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
		Queries: otelColPromQueries,
		Report:  &rep,
		Ledger:  &c.emitted,
		CarryPred: func(_ string, lv []string) bool {
			return len(lv) >= 3 && otelColIsPromReason(lv[2])
		},
		UnconfiguredReason: "prometheus unconfigured",
		CircuitOpenReason:  "prometheus circuit open",
		QueryErrorReason:   "prometheus unavailable",
	})
	if promRes.OK() {
		findings = append(findings, otelColEvalProm(promRes, podByNSName, podsByWorkload, crByNSName, crs)...)
	}

	// Deduplicate findings by (ns, workload, reason).
	seenTuple := map[string]bool{}
	deduped := findings[:0]
	for _, f := range findings {
		tk := f.ns + "/" + f.workload + "/" + f.reason
		if seenTuple[tk] {
			continue
		}
		seenTuple[tk] = true
		deduped = append(deduped, f)
	}
	slices.SortFunc(deduped, func(a, b otelColFinding) int {
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.workload, b.workload); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})

	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, otelColEventCooldown,
		otelColMaxEventsSweep, cmp.Or(c.Name, CheckNameOTelCollectorPipelineGuard), now)
	for _, f := range deduped {
		tk := f.ns + "/" + f.workload + "/" + f.reason
		rep.Emit(otelColDegradedGauge, tk, []string{f.ns, f.workload, f.reason}, f.detail)
		c.emitWarning(ctx, em, f)
	}

	if c.healEnabled && len(deduped) > 0 {
		c.healDegradedPods(ctx, log, now, allPods, otelPods, podsByWorkload, deduped, promRes)
	}

	return rep.Result(&c.emitted, otelColDegradedGauge.DeleteLabelValues,
		"otel collector degraded: ", ", ")
}

func otelColIsCollectorPod(pod *corev1.Pod) bool {
	if pod.DeletionTimestamp != nil {
		return false
	}
	for _, k := range []string{"app.kubernetes.io/name", "app.kubernetes.io/component", "app", "k8s-app"} {
		v := strings.ToLower(pod.Labels[k])
		if strings.Contains(v, "otel-collector") || strings.Contains(v, "opentelemetry-collector") {
			return true
		}
	}
	if strings.EqualFold(pod.Labels["app.kubernetes.io/managed-by"], "opentelemetry-operator") &&
		strings.EqualFold(pod.Labels["app.kubernetes.io/component"], "opentelemetry-collector") {
		return true
	}
	nameLower := strings.ToLower(pod.Name)
	return strings.Contains(nameLower, "otel-collector") || strings.Contains(nameLower, "opentelemetry-collector")
}

func otelColPodWorkload(pod *corev1.Pod) string {
	if inst := pod.Labels["app.kubernetes.io/instance"]; inst != "" {
		return inst
	}
	if ctrl := metav1.GetControllerOf(pod); ctrl != nil && ctrl.Name != "" {
		if _, name := probefw.ResolvePodWorkloadOwner(pod, nil); name != "" {
			return name
		}
	}
	if name := pod.Labels["app.kubernetes.io/name"]; name != "" {
		return name
	}
	return pod.Name
}

func (c *otelColGuardCheck) inspectCollectorPod(
	pod *corev1.Pod,
	workload string,
	now time.Time,
	liveOOMKeys map[string]bool,
) []otelColFinding {
	if c.oomBaselines == nil {
		c.oomBaselines = map[string]*probefw.ContainerTerminationBaseline{}
	}
	var out []otelColFinding
	hasOOM, hasCrashLoop := false, false
	for _, cs := range pod.Status.ContainerStatuses {
		key := pod.Namespace + "/" + pod.Name + "/" + cs.Name
		liveOOMKeys[key] = true
		if hits := probefw.RecentContainerTerminations(c.oomBaselines, pod, cs, key, now, probefw.TerminationWindowOpts{
			Window: otelColOOMWindow,
			Reason: "OOMKilled",
		}); hits > 0 {
			hasOOM = true
		}
		if cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
			hasOOM = true
		}
		if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
			hasCrashLoop = true
		}
	}
	if hasOOM {
		out = append(out, otelColFinding{
			ns:       pod.Namespace,
			workload: workload,
			reason:   otelColReasonOOMKilled,
			detail:   fmt.Sprintf("otel collector %s/%s OOMKilled (pod=%s)", pod.Namespace, workload, pod.Name),
			apiVer:   "v1",
			kind:     "Pod",
			objName:  pod.Name,
			uid:      pod.UID,
			pod:      pod,
		})
	}
	if hasCrashLoop {
		out = append(out, otelColFinding{
			ns:       pod.Namespace,
			workload: workload,
			reason:   otelColReasonCrashLoop,
			detail:   fmt.Sprintf("otel collector %s/%s CrashLoopBackOff (pod=%s)", pod.Namespace, workload, pod.Name),
			apiVer:   "v1",
			kind:     "Pod",
			objName:  pod.Name,
			uid:      pod.UID,
			pod:      pod,
		})
	}
	return out
}

func otelColEvalProm(
	promRes probefw.PromSweepResult,
	podByNSName map[string]*corev1.Pod,
	podsByWorkload map[string][]*corev1.Pod,
	crByNSName map[string]*unstructured.Unstructured,
	crs []unstructured.Unstructured,
) []otelColFinding {
	type qRule struct {
		qName  string
		reason string
		desc   string
	}
	rules := []qRule{
		{"refused_spans", otelColReasonRefused, "refusing spans"},
		{"refused_metrics", otelColReasonRefused, "refusing metric points"},
		{"refused_logs", otelColReasonRefused, "refusing log records"},
		{"queue_sat", otelColReasonQueueSat, "exporter queue >90% saturated"},
		{"send_failed_spans", otelColReasonExportFailed, "exporter failing to send spans"},
		{"send_failed_metrics", otelColReasonExportFailed, "exporter failing to send metric points"},
		{"send_failed_logs", otelColReasonExportFailed, "exporter failing to send log records"},
	}

	var out []otelColFinding
	for _, r := range rules {
		qr, ok := promRes.ByName(r.qName)
		if !ok || qr.Err != nil {
			continue
		}
		for _, s := range qr.Samples {
			ns, wl, pod := otelColResolveSampleTarget(s, podByNSName, podsByWorkload, crByNSName, crs)
			f := otelColFinding{
				ns:       ns,
				workload: wl,
				reason:   r.reason,
				detail:   fmt.Sprintf("otel collector %s/%s %s (val=%.2f)", ns, wl, r.desc, s.Value),
				pod:      pod,
			}
			if pod != nil {
				f.apiVer = "v1"
				f.kind = "Pod"
				f.objName = pod.Name
				f.uid = pod.UID
			} else if cr := crByNSName[ns+"/"+wl]; cr != nil {
				f.apiVer = otelColGVR.GroupVersion().String()
				f.kind = "OpenTelemetryCollector"
				f.objName = cr.GetName()
				f.uid = cr.GetUID()
			} else {
				f.kind = "OpenTelemetryCollector"
				f.objName = wl
			}
			out = append(out, f)
		}
	}
	return out
}

func otelColResolveSampleTarget(
	s promq.Sample,
	podByNSName map[string]*corev1.Pod,
	podsByWorkload map[string][]*corev1.Pod,
	crByNSName map[string]*unstructured.Unstructured,
	crs []unstructured.Unstructured,
) (ns, workload string, pod *corev1.Pod) {
	ns = cmp.Or(s.Label("exported_namespace"), s.Label("namespace"))
	podName := cmp.Or(s.Label("exported_pod"), s.Label("pod"))
	if ns != "" && podName != "" {
		if p := podByNSName[ns+"/"+podName]; p != nil {
			return ns, otelColPodWorkload(p), p
		}
	}
	wl := cmp.Or(s.Label("otelcol_instance"), s.Label("service"), s.Label("exported_job"), s.Label("job"))
	if ns == "" && len(crs) > 0 {
		ns = crs[0].GetNamespace()
	}
	if ns == "" {
		for _, k := range slices.Sorted(maps.Keys(podByNSName)) {
			ns = podByNSName[k].Namespace
			break
		}
	}
	if ns == "" {
		ns = "default"
	}
	if wl == "" {
		if cr := crByNSName[ns+"/"+podName]; cr != nil {
			wl = cr.GetName()
		} else if len(crs) > 0 {
			wl = crs[0].GetName()
		} else {
			wl = cmp.Or(podName, "otel-collector")
		}
	}
	if candidates := podsByWorkload[ns+"/"+wl]; len(candidates) > 0 {
		pod = candidates[0]
	}
	return ns, wl, pod
}

func otelColIsPromReason(reason string) bool {
	return reason == otelColReasonRefused || reason == otelColReasonQueueSat || reason == otelColReasonExportFailed
}
