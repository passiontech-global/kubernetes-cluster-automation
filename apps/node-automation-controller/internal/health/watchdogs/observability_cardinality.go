// observability_cardinality.go — Prometheus TSDB cardinality explosion
// early-breaker inside observability-pipeline-guard.
//
// Strictly O(targets) PromQL only (NEVER full-series scans such as
// {__name__=~".+"}): monitors max(prometheus_tsdb_head_series) and
// 2-cycle sustained max(deriv(prometheus_tsdb_head_series[15m])) * 3600,
// and runs topk(5, ...) scrape attribution ONLY when a threshold is
// breached.
package watchdogs

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	defaultObsHeadSeriesWarn          = 1500000
	defaultObsHeadSeriesGrowthPerHour = 200000

	obsCardinalityComponent   = "prometheus_cardinality"
	obsCardinalityEventReason = "ObservabilityCardinalityExplosion"
	obsCardinalityEventKey    = "cardinality"
	obsCardinalityGrowthKey   = "head_series_growth"
	obsCardinalityMinCycles   = 2

	obsHeadSeriesQuery                = `max(prometheus_tsdb_head_series)`
	obsHeadSeriesGrowthQuery          = `max(deriv(prometheus_tsdb_head_series[15m])) * 3600`
	vmHeadSeriesQuery                 = `max(vm_cache_entries{type="storage/tsid"})`
	vmHeadSeriesGrowthQuery           = `max(deriv(vm_cache_entries{type="storage/tsid"}[15m])) * 3600`
	obsCardinalitySeriesAddedQuery    = `topk(5, sum by (job, namespace) (scrape_series_added))`
	obsCardinalitySamplesScrapedQuery = `topk(5, sum by (job, namespace) (scrape_samples_scraped))`
)

func obsCardinalityQueries(backend promq.BackendKind) (headQuery, growthQuery string) {
	if backend == promq.BackendVictoriaMetrics {
		return vmHeadSeriesQuery, vmHeadSeriesGrowthQuery
	}
	return obsHeadSeriesQuery, obsHeadSeriesGrowthQuery
}

type obsCardinalityConfig struct {
	headSeriesWarn    float64
	growthPerHourWarn float64
}

type culpritKey struct {
	job, ns string
}

var (
	prometheusHeadSeriesGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_prometheus_head_series",
		Help: "Current maximum prometheus_tsdb_head_series observed across Prometheus targets.",
	})
	prometheusCardinalityCulpritGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_prometheus_cardinality_culprit",
		Help: "Top scrape targets contributing scrape_series_added during a Prometheus TSDB cardinality surge.",
	}, []string{"job", "namespace"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		prometheusHeadSeriesGauge,
		prometheusCardinalityCulpritGauge,
	)
}

func (p *observabilityPipelineCheck) evalCardinality(
	ctx context.Context,
	log logr.Logger,
	rep *probefw.SweepReport,
	backend promq.BackendKind,
	last map[string][]string,
	degraded map[string]bool,
	inconclusive *bool,
	headSeries []promq.Sample, headErr error,
	growthSeries []promq.Sample, growthErr error,
) {
	p.culpritEmitted.Begin()

	if headErr != nil || growthErr != nil {
		*inconclusive = true
		if headErr != nil {
			log.Info("WARN: prometheus head_series query failed — cardinality signal inconclusive", "error", headErr)
			rep.InfraErr(headErr)
		}
		if growthErr != nil {
			log.Info("WARN: prometheus head_series growth query failed — cardinality signal inconclusive", "error", growthErr)
			rep.InfraErr(growthErr)
		}
		if lv, held := last[obsCardinalityComponent]; held {
			rep.Carry(obsCardinalityComponent, lv)
		}
		for k, lv := range p.culpritEmitted.Last() {
			p.culpritEmitted.Emit(k, lv...)
		}
		p.culpritEmitted.Prune(prometheusCardinalityCulpritGauge.DeleteLabelValues)
		return
	}

	var headMax float64
	if len(headSeries) > 0 {
		headMax = headSeries[0].Value
	}
	prometheusHeadSeriesGauge.Set(headMax)
	headBreached := len(headSeries) > 0 && headMax > p.cardCfg.headSeriesWarn

	var growthMax float64
	var growthBreached bool
	if len(growthSeries) > 0 && growthSeries[0].Value > p.cardCfg.growthPerHourWarn {
		growthMax = growthSeries[0].Value
		growthBreached = p.growthStreak.Hit(obsCardinalityGrowthKey) >= obsCardinalityMinCycles
	} else {
		if len(growthSeries) > 0 {
			growthMax = growthSeries[0].Value
		}
		p.growthStreak.Reset(obsCardinalityGrowthKey)
	}

	if !headBreached && !growthBreached {
		p.cardEvented.Prune(func(string) bool { return false })
		p.culpritEmitted.Prune(prometheusCardinalityCulpritGauge.DeleteLabelValues)
		return
	}

	degraded[obsCardinalityComponent] = true
	var reasons []string
	if headBreached {
		reasons = append(reasons, fmt.Sprintf("head_series=%.0f (>%.0f)", headMax, p.cardCfg.headSeriesWarn))
	}
	if growthBreached {
		reasons = append(reasons, fmt.Sprintf("growth=%.0f/h (>%.0f/h)", growthMax, p.cardCfg.growthPerHourWarn))
	}
	detail := fmt.Sprintf("%s (%s)", obsCardinalityComponent, strings.Join(reasons, ", "))
	rep.Emit(obsPipelineDegradedGauge, obsCardinalityComponent, []string{obsCardinalityComponent}, detail)

	// Run attribution queries ONLY when threshold breached.
	var addedSamples, scrapedSamples []promq.Sample
	var addedErr, scrapedErr error
	if backend == promq.BackendVictoriaMetrics {
		// vmagent exports scrape_samples_scraped (not scrape_series_added).
		attrSw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
			Queries: []probefw.PromSweepQuery{
				{Name: "samples_scraped", Query: obsCardinalitySamplesScrapedQuery},
			},
		})
		if !attrSw.OK() {
			*inconclusive = true
			log.Info("WARN: scrape_samples_scraped attribution query failed", "error", attrSw.Err)
			if attrSw.Err != nil {
				rep.InfraErr(attrSw.Err)
			}
			for k, lv := range p.culpritEmitted.Last() {
				p.culpritEmitted.Emit(k, lv...)
			}
		} else {
			scrapedSamples = attrSw.At(0).Samples
			p.emitCulpritSamples(scrapedSamples)
		}
	} else {
		attrSw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
			Queries: []probefw.PromSweepQuery{
				{Name: "series_added", Query: obsCardinalitySeriesAddedQuery, Optional: true},
				{Name: "samples_scraped", Query: obsCardinalitySamplesScrapedQuery, Optional: true},
			},
		})
		switch {
		case attrSw.CircuitOpen:
			*inconclusive = true
			log.Info("WARN: cardinality attribution queries skipped — prometheus circuit open", "error", attrSw.Err)
			rep.InfraErr(attrSw.Err)
			for k, lv := range p.culpritEmitted.Last() {
				p.culpritEmitted.Emit(k, lv...)
			}
		case attrSw.Unconfigured:
			log.V(1).Info("cardinality attribution queries skipped — prometheus unconfigured")
			for k, lv := range p.culpritEmitted.Last() {
				p.culpritEmitted.Emit(k, lv...)
			}
		default:
			addedSamples, addedErr = attrSw.At(0).Samples, attrSw.At(0).Err
			scrapedSamples, scrapedErr = attrSw.At(1).Samples, attrSw.At(1).Err
			if addedErr != nil {
				*inconclusive = true
				log.Info("WARN: scrape_series_added attribution query failed", "error", addedErr)
				rep.InfraErr(addedErr)
				for k, lv := range p.culpritEmitted.Last() {
					p.culpritEmitted.Emit(k, lv...)
				}
			} else {
				p.emitCulpritSamples(addedSamples)
			}
			if scrapedErr != nil {
				*inconclusive = true
				log.Info("WARN: scrape_samples_scraped attribution query failed", "error", scrapedErr)
				rep.InfraErr(scrapedErr)
			}
		}
	}

	if !p.cardEvented.Has(obsCardinalityEventKey) {
		summary := formatCardinalityCulprits(addedSamples, scrapedSamples)
		backendName := "Prometheus"
		if backend == promq.BackendVictoriaMetrics {
			backendName = "VictoriaMetrics"
		}
		note := fmt.Sprintf("%s TSDB cardinality surge (%s); top culprits: %s",
			backendName, strings.Join(reasons, ", "), summary)
		if topMetrics := p.fetchTopTSDBMetricsSummary(ctx, log); topMetrics != "" {
			note += "; top metrics: " + topMetrics
		}
		if p.emitCardinalityEvent(ctx, log, backend, note) == nil {
			p.cardEvented.Add(obsCardinalityEventKey)
		}
	}

	p.culpritEmitted.Prune(prometheusCardinalityCulpritGauge.DeleteLabelValues)
}

const (
	obsCardinalityTSDBStatusTimeout  = 5 * time.Second
	obsCardinalityTSDBStatusMaxBytes = 2 << 20
	obsCardinalityTopMetricsLimit    = 3
)

func resolveTSDBStatusEndpoint(queryEndpoint string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(queryEndpoint))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	trimmed := strings.TrimRight(u.EscapedPath(), "/")
	base := strings.TrimSuffix(trimmed, "/api/v1/query")
	if base == trimmed {
		return "", false
	}
	statusURL, err := url.JoinPath(u.Scheme+"://"+u.Host+base, "api", "v1", "status", "tsdb")
	if err != nil {
		return "", false
	}
	return statusURL + fmt.Sprintf("?topN=%d", obsCardinalityTopMetricsLimit), true
}

func (p *observabilityPipelineCheck) fetchTopTSDBMetricsSummary(ctx context.Context, log logr.Logger) string {
	if p.Deps == nil {
		return ""
	}
	baseURL, err := p.Deps.PromEndpointCtx(ctx)
	if err != nil {
		return ""
	}
	tsdbURL, ok := resolveTSDBStatusEndpoint(baseURL)
	if !ok {
		return ""
	}
	client := p.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: obsCardinalityTSDBStatusTimeout}
	}
	tctx, cancel := context.WithTimeout(ctx, obsCardinalityTSDBStatusTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(tctx, http.MethodGet, tsdbURL, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		log.V(1).Info("TSDB status top-metrics lookup skipped", "url", path.Base(tsdbURL), "error", err)
		return ""
	}
	defer httpx.DrainAndClose(resp.Body, 64<<10)
	if resp.StatusCode != http.StatusOK {
		log.V(1).Info("TSDB status top-metrics lookup returned non-200", "status", resp.StatusCode)
		return ""
	}
	body, truncated, err := httpx.ReadBounded(resp.Body, obsCardinalityTSDBStatusMaxBytes)
	if err != nil || truncated {
		return ""
	}
	var parsed struct {
		Status string `json:"status"`
		Data   struct {
			SeriesCountByMetricName []struct {
				Name  string `json:"name"`
				Value int64  `json:"value"`
			} `json:"seriesCountByMetricName"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed, jsontext.AllowInvalidUTF8(true), jsontext.AllowDuplicateNames(true)); err != nil || parsed.Status != "success" {
		return ""
	}
	items := parsed.Data.SeriesCountByMetricName
	if len(items) == 0 {
		return ""
	}
	if len(items) > obsCardinalityTopMetricsLimit {
		items = items[:obsCardinalityTopMetricsLimit]
	}
	parts := make([]string, 0, len(items))
	for _, it := range items {
		if it.Name == "" {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s(%d)", it.Name, it.Value))
	}
	return strings.Join(parts, ", ")
}

func (p *observabilityPipelineCheck) emitCulpritSamples(samples []promq.Sample) {
	for _, s := range samples {
		job := s.Label("job")
		if job == "" {
			job = "-"
		}
		ns := s.Label("namespace")
		if ns == "" {
			ns = "-"
		}
		p.culpritEmitted.Set(prometheusCardinalityCulpritGauge, s.Value, culpritKey{job: job, ns: ns}, job, ns)
	}
}

func formatCardinalityCulprits(added, scraped []promq.Sample) string {
	var parts []string
	for _, s := range added {
		job := s.Label("job")
		if job == "" {
			job = "-"
		}
		ns := s.Label("namespace")
		if ns == "" {
			ns = "-"
		}
		parts = append(parts, fmt.Sprintf("%s/%s(series_added=%.0f)", ns, job, s.Value))
	}
	if len(parts) == 0 {
		for _, s := range scraped {
			job := s.Label("job")
			if job == "" {
				job = "-"
			}
			ns := s.Label("namespace")
			if ns == "" {
				ns = "-"
			}
			parts = append(parts, fmt.Sprintf("%s/%s(samples=%.0f)", ns, job, s.Value))
		}
	}
	if len(parts) == 0 {
		return "none reported"
	}
	return strings.Join(parts, ", ")
}

func (p *observabilityPipelineCheck) emitCardinalityEvent(
	ctx context.Context, log logr.Logger, backend promq.BackendKind, note string,
) error {
	now := p.Now()
	ns, regarding := p.obsTargetRef(ctx, backend)
	if err := k8sevents.EmitWarningEvent(ctx, p.CS, k8sevents.WarningEvent{
		Name:              fmt.Sprintf("observability-cardinality.%x", now.UnixNano()),
		Namespace:         ns,
		Regarding:         regarding,
		Reason:            obsCardinalityEventReason,
		Note:              note,
		ReportingInstance: p.Name,
		Now:               now,
	}); err != nil {
		log.Info("WARN: ObservabilityCardinalityExplosion event create failed (RBAC?)", "error", err)
		return err
	}
	log.Info("EVENT: ObservabilityCardinalityExplosion — TSDB cardinality threshold breached")
	return nil
}
