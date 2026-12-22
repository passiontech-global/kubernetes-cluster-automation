// observability_pipeline_guard.go — the observability-pipeline-guard
// check: "monitoring the monitor". A Prometheus/Alertmanager/Fluent
// Bit outage is invisible exactly when it matters — alerts stop
// firing because the pipeline that would page is the thing that is
// down. The check verifies the in-cluster Dead-Man's-Switch — the
// always-firing Watchdog alert must be present (its absence means
// alerting or rule evaluation is wedged) — plus the error counters
// of every pipeline stage: alertmanager_notifications_failed_total,
// prometheus_notifications_dropped_total,
// prometheus_notifications_alertmanagers_discovered == 0,
// prometheus_tsdb_wal_corruptions_total,
// prometheus_target_scrapes_exceeded_sample_limit_total, and
// fluentbit_output_dropped_records_total/_retries_failed_total.
// Each degraded component emits
// node_automation_observability_pipeline_degraded{component} and a
// deduped ObservabilityPipelineDegraded Warning Event.
package watchdogs

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// observabilityPipelineCheck is the monitoring-the-monitor watchdog.
type observabilityPipelineCheck struct {
	*probefw.Deps

	// evented dedupes the ObservabilityPipelineDegraded K8s Event —
	// one emission per component episode, re-armed when it clears.
	evented state.SeenSet

	// Cardinality early-breaker config & state (observability_cardinality.go).
	cardCfg        obsCardinalityConfig
	culpritEmitted state.GaugeLedger[culpritKey]
	growthStreak   state.StreakLedger
	cardEvented    state.SeenSet

	// Ring & vmagent persistent-queue healer config & state (observability_ring_healer.go).
	ringHealEnabled     bool
	vmQueueEvictEnabled bool
	ringEndpoints       []obsRingEndpoint
	ringPeerSeen        state.FirstSeenLedger
	ringEmitted         state.GaugeLedger[ringPeerKey]
	ringHeals           state.CooldownSet
	ringHTTPMu          sync.Mutex
	ringFallbackClient  *http.Client
	vmQueueSeen         state.FirstSeenLedger
	vmQueueHeals        state.CooldownSet

	// Wave 20 observe-only sub-audits (observability_pipeline_guard_wave20.go).
	w20 obsPipelineWave20State
}

// NewObservabilityPipelineGuardCheck builds the
// observability-pipeline-guard check.
func NewObservabilityPipelineGuardCheck(d *probefw.Deps) probefw.Check {
	c := &observabilityPipelineCheck{
		Deps: d,
		cardCfg: obsCardinalityConfig{
			headSeriesWarn:    envx.GetenvFloatPositive("NODE_AUTOMATION_OBS_HEAD_SERIES_WARN", defaultObsHeadSeriesWarn),
			growthPerHourWarn: envx.GetenvFloatPositive("NODE_AUTOMATION_OBS_HEAD_SERIES_GROWTH_PER_HOUR", defaultObsHeadSeriesGrowthPerHour),
		},
		ringHealEnabled:     envx.Gate("NODE_AUTOMATION_OBS_RING_HEAL_ENABLED", false),
		vmQueueEvictEnabled: envx.Gate("NODE_AUTOMATION_VMAGENT_QUEUE_EVICT_ENABLED", false),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameObservabilityPipelineGuard,
		Gauge:     obsPipelineDegradedGauge,
		WhyPrefix: "observability pipeline degraded: ",
		JoinSep:   ", ",
		Run:       c.run,
	})
}

const (
	CheckNameObservabilityPipelineGuard = "observability-pipeline-guard"

	// obsPipelineEventReason is the Warning Event reason — the
	// byte-stable reason the alert runbook references.
	obsPipelineEventReason = "ObservabilityPipelineDegraded"
	// obsPipelineEventNS / obsVMEventNS anchor the event where operators
	// look: prometheus-operator for kube-prometheus-stack, or
	// victoria-metrics for victoria-metrics-k8s-stack.
	obsPipelineEventNS = "prometheus-operator"
	obsVMEventNS       = "victoria-metrics"
)

// obsWatchdogQuery is the Dead-Man's-Switch: both kube-prometheus-stack
// and victoria-metrics-k8s-stack ship an always-firing Watchdog alert
// precisely so its ABSENCE proves the alert pipeline is broken.
// count() >= 1 keeps the pipeline alive; an empty vector is the worst
// signal here.
const (
	obsWatchdogQuery          = `count(ALERTS{alertname="Watchdog",alertstate="firing"})`
	obsVMDownTargetsByNSQuery = `count by (namespace) (up == 0)`
	labelPlatformTier         = "platform.passiontech.dev/tier"
	tierTenant                = "tenant"
)

type obsPipelineCounter struct {
	component string
	query     string
	desc      string
}

// obsPipelineSharedCounters are pipeline stages common to both
// Prometheus and VictoriaMetrics stacks.
var obsPipelineSharedCounters = []obsPipelineCounter{
	{"alertmanager_notifications",
		`sum(increase(alertmanager_notifications_failed_total[10m])) > 0`,
		"alert notifications failing to deliver"},
	{"fluentbit_drops",
		`sum(increase(fluentbit_output_dropped_records_total[10m])) > 0`,
		"fluent-bit dropping log records on a backed-up output"},
	{"fluentbit_retries",
		`sum(increase(fluentbit_output_retries_failed_total[10m])) > 0`,
		"fluent-bit output retries exhausted"},
}

// obsPipelinePrometheusCounters are Prometheus-specific pipeline stages.
var obsPipelinePrometheusCounters = []obsPipelineCounter{
	{"prometheus_notifications_dropped",
		`sum(increase(prometheus_notifications_dropped_total[10m])) > 0`,
		"prometheus dropping alert notifications before delivery"},
	{"prometheus_alertmanagers_discovered",
		`max(prometheus_notifications_alertmanagers_discovered) == 0`,
		"prometheus discovered zero alertmanagers — notifications have nowhere to go"},
	{"prometheus_tsdb_wal",
		`sum(increase(prometheus_tsdb_wal_corruptions_total[10m])) > 0`,
		"prometheus WAL corrupting (hard-reset replay damage)"},
	{"prometheus_sample_limit",
		`sum(increase(prometheus_target_scrapes_exceeded_sample_limit_total[10m])) > 0`,
		"scrapes exceeding the sample limit — metrics silently dropped"},
}

// obsPipelineVMCounters are VictoriaMetrics-specific pipeline stages.
var obsPipelineVMCounters = []obsPipelineCounter{
	{"vmalert_notifications_dropped",
		`sum(increase(vmalert_alerts_send_errors_total[10m])) > 0`,
		"vmalert failing to send alerts to alertmanager"},
	{"vmalert_rule_eval_errors",
		`sum(increase(vmalert_execution_errors_total[10m])) > 0`,
		"vmalert failing to evaluate alerting/recording rules"},
	{"vmstorage_rows_ignored",
		`sum(increase(vm_rows_ignored_total[10m])) > 0`,
		"vmstorage ignoring incoming metric rows"},
	{"vmagent_remotewrite_errors",
		`sum(increase(vmagent_remotewrite_errors_total[10m])) > 0`,
		"vmagent failing remote-write delivery to vmstorage/hub"},
	{"vmagent_scrapes_failed",
		`(sum(increase(vm_promscrape_scrapes_failed_total[10m])) / clamp_min(sum(increase(vm_promscrape_scrape_requests_total[10m])) or vector(1), 1)) > 0.05 and sum(increase(vm_promscrape_scrapes_failed_total[10m])) > 10`,
		"vmagent target scrapes failing (>5% failure rate and >10 failures in 10m)"},
}

func obsCountersForBackend(backend promq.BackendKind) []obsPipelineCounter {
	if backend == promq.BackendVictoriaMetrics {
		out := make([]obsPipelineCounter, 0, len(obsPipelineSharedCounters)+len(obsPipelineVMCounters))
		out = append(out, obsPipelineSharedCounters...)
		out = append(out, obsPipelineVMCounters...)
		return out
	}
	out := make([]obsPipelineCounter, 0, len(obsPipelineSharedCounters)+len(obsPipelinePrometheusCounters))
	out = append(out, obsPipelineSharedCounters...)
	out = append(out, obsPipelinePrometheusCounters...)
	return out
}

var (
	// observability-pipeline-guard — 1 while a monitoring-pipeline
	// stage is degraded, by component.
	obsPipelineDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_observability_pipeline_degraded",
		Help: "1 while an observability-pipeline component is degraded (watchdog heartbeat, alertmanager delivery, TSDB, sample limit, fluent-bit output), by component.",
	}, []string{"component"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		obsPipelineDegradedGauge)
}

// checkObservabilityPipeline verifies the alert/log pipeline's own
// health: a missing Watchdog heartbeat is the strongest degraded
// signature there is, and each error-counter increase is a stage
// silently failing. Prometheus-unreachable is itself inconclusive —
// the check carries last verdicts forward and reports the Infra
// error rather than reading "cannot verify" as "healthy".
func (p *observabilityPipelineCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	last := sc.Last()
	// The components judged degraded this sweep + whether every
	// query answered: the evented set may only be pruned on a
	// conclusive cycle, else a Prometheus flap would re-arm the
	// deduped Warning Event and re-page the same episode.
	degraded := map[string]bool{}
	inconclusive := false

	rawBackend := p.PromBackend(ctx)
	backend := rawBackend
	if backend == promq.BackendUnknown {
		// Fall back to Prometheus queries when the backend could not be
		// determined (e.g. generic mock or transport failure), so
		// inconclusive checks behave identically.
		backend = promq.BackendPrometheus
	}
	counters := obsCountersForBackend(backend)
	headQuery, growthQuery := obsCardinalityQueries(backend)

	// Phase 1 — issue all baseline queries concurrently via PromSweep
	// (bounded 8): unconfigured Prometheus cleanly skips without InfraErr,
	// while circuit-open carries held verdicts + signals InfraErr.
	queries := make([]probefw.PromSweepQuery, 0, 3+len(counters))
	queries = append(queries, probefw.PromSweepQuery{Name: "watchdog", Query: obsWatchdogQuery, Optional: true})
	for _, q := range counters {
		queries = append(queries, probefw.PromSweepQuery{Name: q.component, Query: q.query, Optional: true})
	}
	headIdx := 1 + len(counters)
	growthIdx := 2 + len(counters)
	queries = append(queries,
		probefw.PromSweepQuery{Name: "head_series", Query: headQuery, Optional: true},
		probefw.PromSweepQuery{Name: "head_growth", Query: growthQuery, Optional: true},
	)
	vmQueueIdx := -1
	if rawBackend == promq.BackendVictoriaMetrics {
		vmQueueIdx = len(queries)
		queries = append(queries, probefw.PromSweepQuery{Name: "vmagent_pending", Query: obsVMAgentPendingPromQL, Optional: true})
	}
	queries = appendWave20Queries(queries)
	sw := sc.PromSweepManaged(ctx, probefw.PromSweepOpts{
		Queries: queries,
	})
	if sw.Skipped() {
		p.culpritEmitted.Begin()
		for k, lv := range p.culpritEmitted.Last() {
			p.culpritEmitted.Emit(k, lv...)
		}
		p.culpritEmitted.Prune(prometheusCardinalityCulpritGauge.DeleteLabelValues)
		p.reconcileObsRings(ctx, log, &sc.Report, sc.Now)
		p.reconcileWave20OnPromSkip(ctx, log, &sc.Report, backend, sc.Now)
		return sc.Finish()
	}
	results := sw.Results

	// Phase 2 — evaluate in declared order.

	// Dead-Man's-Switch — the always-firing Watchdog alert.
	wd := results[0]
	series, err := wd.Samples, wd.Err
	switch {
	case err != nil:
		inconclusive = true
		log.Info("WARN: watchdog heartbeat query failed — pipeline signal inconclusive",
			"error", err)
		sc.Report.InfraErr(err)
		if lv, held := last["watchdog_heartbeat"]; held {
			sc.Report.Carry("watchdog_heartbeat", lv)
		}
	case len(series) == 0 || series[0].Value < 1:
		degraded["watchdog_heartbeat"] = true
		p.degrade(ctx, log, &sc.Report, backend, "watchdog_heartbeat",
			"always-firing Watchdog alert absent — alert evaluation or routing is wedged")
	}

	for i, q := range counters {
		series, err := results[1+i].Samples, results[1+i].Err
		if err != nil {
			inconclusive = true
			log.Info("WARN: pipeline counter query failed — stage inconclusive",
				"component", q.component, "error", err)
			sc.Report.InfraErr(err)
			if lv, held := last[q.component]; held {
				sc.Report.Carry(q.component, lv)
			}
			continue
		}
		if len(series) == 0 {
			continue
		}
		if backend == promq.BackendVictoriaMetrics &&
			q.component == "vmagent_scrapes_failed" &&
			p.vmScrapeFailuresTenantOnly(ctx, log) {
			continue
		}
		degraded[q.component] = true
		p.degrade(ctx, log, &sc.Report, backend, q.component, q.desc)
	}
	p.evalCardinality(ctx, log, &sc.Report, backend, last, degraded, &inconclusive,
		results[headIdx].Samples, results[headIdx].Err,
		results[growthIdx].Samples, results[growthIdx].Err)
	p.reconcileObsRings(ctx, log, &sc.Report, sc.Now)
	if rawBackend == promq.BackendVictoriaMetrics && vmQueueIdx >= 0 {
		p.reconcileVMAgentQueue(ctx, log, &sc.Report, sc.Now, results[vmQueueIdx])
	}
	p.reconcileWave20(ctx, log, &sc.Report, backend, sc.Now, sw)
	// Recovery prune — a conclusive cycle in which a component is no
	// longer degraded clears its episode marker so a later relapse
	// emits a fresh Warning Event instead of being deduped against
	// the stale one.
	if !inconclusive {
		p.evented.Prune(func(c string) bool { return degraded[c] })
	}
	return sc.Finish()
}

// vmScrapeFailuresTenantOnly reports whether every currently down scrape
// target (`up == 0`) belongs exclusively to namespaces labeled
// platform.passiontech.dev/tier=tenant. Fails closed (returns false) on any
// query or list error, empty result, unlabeled/cluster-scoped target, or
// non-tenant namespace so real platform scrape outages still degrade
// ObservabilityPipelineDegraded (incident 2026-11-27 production & nonprod:
// 67-83 tenant pods with VMServiceScrape enabled without /metrics returned
// HTTP 404 and fired CRITICAL 24/7 with zero platform targets down).
func (p *observabilityPipelineCheck) vmScrapeFailuresTenantOnly(
	ctx context.Context, log logr.Logger,
) bool {
	sw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{Name: "down_targets", Query: obsVMDownTargetsByNSQuery}},
	})
	if !sw.OK() {
		log.V(1).Info("vmagent_scrapes_failed tenant-only check query failed — failing closed",
			"error", sw.Err)
		return false
	}
	downSeries := sw.At(0).Samples
	if len(downSeries) == 0 {
		return false
	}
	namespaces, err := p.AllNamespaces(ctx)
	if err != nil {
		log.V(1).Info("vmagent_scrapes_failed tenant-only namespace list failed — failing closed",
			"error", err)
		return false
	}
	tenantNS := make(map[string]bool, len(namespaces))
	for i := range namespaces {
		ns := &namespaces[i]
		if ns.Labels[labelPlatformTier] == tierTenant {
			tenantNS[ns.Name] = true
		}
	}
	seen := make(map[string]struct{}, len(downSeries))
	var tenantNames []string
	for _, s := range downSeries {
		ns := s.Namespace()
		if ns == "" || !tenantNS[ns] {
			return false
		}
		if _, dup := seen[ns]; !dup {
			seen[ns] = struct{}{}
			tenantNames = append(tenantNames, ns)
		}
	}
	slices.Sort(tenantNames)
	log.Info("INFO: vmagent_scrapes_failed confined exclusively to tenant-tier namespaces — suppressing platform pipeline degradation",
		"namespaces", tenantNames)
	return true
}

// degrade flags one pipeline component — the gauge emission plus the
// finding plus the deduped Warning Event.
func (p *observabilityPipelineCheck) degrade(ctx context.Context,
	log logr.Logger, rep *probefw.SweepReport, backend promq.BackendKind, component, desc string) {

	rep.Emit(obsPipelineDegradedGauge, component,
		[]string{component},
		fmt.Sprintf("%s (%s)", component, desc))
	// Mark evented ONLY after the Event lands — a failed send must
	// retry next sweep, not dedupe against an episode marker that
	// never produced an event.
	if !p.evented.Has(component) &&
		p.emitDegradedEvent(ctx, log, backend, component, desc) == nil {
		p.evented.Add(component)
	}
}

func (p *observabilityPipelineCheck) obsTargetRef(
	ctx context.Context, backend promq.BackendKind,
) (string, corev1.ObjectReference) {
	if backend == promq.BackendVictoriaMetrics {
		kind := "VMCluster"
		if pods, err := p.AllPods(ctx); err == nil {
			hasStorage := false
			hasSingle := false
			for i := range pods {
				pod := &pods[i]
				if pod.Namespace != obsVMEventNS {
					continue
				}
				if strings.HasPrefix(pod.Name, "vmstorage-") ||
					pod.Labels["app.kubernetes.io/name"] == "vmstorage" {
					hasStorage = true
					break
				}
				if strings.HasPrefix(pod.Name, "vmsingle-") ||
					pod.Labels["app.kubernetes.io/name"] == "vmsingle" {
					hasSingle = true
				}
			}
			if !hasStorage && hasSingle {
				kind = "VMSingle"
			}
		}
		return obsVMEventNS, corev1.ObjectReference{
			APIVersion: "operator.victoriametrics.com/v1beta1",
			Kind:       kind,
			Namespace:  obsVMEventNS,
			Name:       "victoria-metrics-k8s-stack",
		}
	}
	return obsPipelineEventNS, corev1.ObjectReference{
		APIVersion: "monitoring.coreos.com/v1",
		Kind:       "Prometheus",
		Namespace:  obsPipelineEventNS,
		Name:       "kube-prometheus-stack-prometheus",
	}
}

// emitDegradedEvent stamps the ObservabilityPipelineDegraded Warning
// Event — best-effort like every check emitter: a Forbidden is
// logged, never escalated; the gauge stays the signal. The event
// anchors on the monitoring namespace so it surfaces where the
// on-call actually watches.
func (p *observabilityPipelineCheck) emitDegradedEvent(
	ctx context.Context, log logr.Logger, backend promq.BackendKind, component, desc string) error {

	now := p.Now()
	ns, regarding := p.obsTargetRef(ctx, backend)
	if err := k8sevents.EmitWarningEvent(ctx, p.CS, k8sevents.WarningEvent{
		// The component rides the name (underscores are not
		// DNS-1123 — map them to dashes): one sweep can degrade
		// several components and every emission shares this
		// sweep's `now` — without the component in the name the
		// second Create hits 409 AlreadyExists.
		Name: fmt.Sprintf("observability-pipeline.%s.%x",
			strings.ReplaceAll(component, "_", "-"), now.UnixNano()),
		Namespace:         ns,
		Regarding:         regarding,
		Reason:            obsPipelineEventReason,
		Note:              fmt.Sprintf("observability pipeline component %s degraded: %s — alerts and logs may be silently lost", component, desc),
		ReportingInstance: p.Name,
		Now:               now,
	}); err != nil {
		log.Info("WARN: ObservabilityPipelineDegraded event create failed (RBAC?)",
			"component", component, "error", err)
		return err
	}
	log.Info("EVENT: ObservabilityPipelineDegraded — monitoring pipeline stage failing",
		"component", component)
	return nil
}
