package watchdogs

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func TestObservabilityCardinalityGuard(t *testing.T) {
	t.Run("absolute head_series breach emits gauges culprit and event, then cleans up on recovery", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_OBS_HEAD_SERIES_WARN", "1000")
		t.Setenv("NODE_AUTOMATION_OBS_HEAD_SERIES_GROWTH_PER_HOUR", "500")

		var breached atomic.Bool
		breached.Store(true)
		var mu sync.Mutex
		var seenQueries []string

		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			mu.Lock()
			seenQueries = append(seenQueries, query)
			mu.Unlock()
			switch {
			case strings.Contains(query, "Watchdog"):
				return []probetest.PromTestSample{{Value: 1}}
			case query == obsHeadSeriesQuery:
				if breached.Load() {
					return []probetest.PromTestSample{{Value: 2000}}
				}
				return []probetest.PromTestSample{{Value: 500}}
			case query == obsHeadSeriesGrowthQuery:
				return []probetest.PromTestSample{{Value: 100}}
			case query == obsCardinalitySeriesAddedQuery:
				return []probetest.PromTestSample{
					{Labels: map[string]string{"job": "noisy-app", "namespace": "prod"}, Value: 1200},
					{Labels: map[string]string{"job": "other-app", "namespace": "staging"}, Value: 300},
				}
			case query == obsCardinalitySamplesScrapedQuery:
				return []probetest.PromTestSample{
					{Labels: map[string]string{"job": "noisy-app", "namespace": "prod"}, Value: 50000},
				}
			}
			return nil
		})

		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPObservabilityPipelineCheck := NewObservabilityPipelineGuardCheck(p).(*probefw.ManagedCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		chk := chkPObservabilityPipelineCheck
		// Cycle 1: breached.
		res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if res.Pass {
			t.Fatal("expected check FAIL when head_series exceeds warn threshold")
		}
		if m := probetest.FindMetric(t, "node_automation_prometheus_head_series", nil); m == nil || m.GetGauge().GetValue() != 2000 {
			t.Fatalf("head_series gauge = %v, want 2000", m)
		}
		if m := probetest.FindMetric(t, "node_automation_observability_pipeline_degraded", map[string]string{"component": "prometheus_cardinality"}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("degraded{component=prometheus_cardinality} = %v, want 1", m)
		}
		if m := probetest.FindMetric(t, "node_automation_prometheus_cardinality_culprit", map[string]string{"job": "noisy-app", "namespace": "prod"}); m == nil || m.GetGauge().GetValue() != 1200 {
			t.Fatalf("culprit gauge missing or wrong value: %v", m)
		}
		evs, err := cs.EventsV1().Events(obsPipelineEventNS).List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(evs.Items) != 1 || evs.Items[0].Reason != obsCardinalityEventReason || evs.Items[0].Type != corev1.EventTypeWarning {
			t.Fatalf("unexpected events: %+v", evs.Items)
		}
		if !strings.Contains(evs.Items[0].Note, "prod/noisy-app") {
			t.Fatalf("event note missing culprit: %q", evs.Items[0].Note)
		}

		// Cycle 2 (still breached): event must be deduped (still 1 event).
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		evs, _ = cs.EventsV1().Events(obsPipelineEventNS).List(t.Context(), metav1.ListOptions{})
		if len(evs.Items) != 1 {
			t.Fatalf("events = %d, want 1 (deduped)", len(evs.Items))
		}

		// Recovery: below threshold -> PASS, culprit series deleted, attribution NOT queried.
		breached.Store(false)
		mu.Lock()
		seenQueries = nil
		mu.Unlock()

		res = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if !res.Pass {
			t.Fatalf("expected PASS on recovery, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_prometheus_cardinality_culprit", map[string]string{"job": "noisy-app", "namespace": "prod"}); m != nil {
			t.Fatalf("stale culprit series not deleted on recovery: %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_observability_pipeline_degraded", map[string]string{"component": "prometheus_cardinality"}); m != nil {
			t.Fatalf("stale degraded series not deleted on recovery: %v", m)
		}
		mu.Lock()
		queried := slices.Clone(seenQueries)
		mu.Unlock()
		for _, q := range queried {
			if q == obsCardinalitySeriesAddedQuery || q == obsCardinalitySamplesScrapedQuery {
				t.Fatalf("attribution query %q called when below thresholds", q)
			}
		}
	})

	t.Run("growth deriv requires 2 consecutive cycles and skips attribution below threshold", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_OBS_HEAD_SERIES_WARN", "1500000")
		t.Setenv("NODE_AUTOMATION_OBS_HEAD_SERIES_GROWTH_PER_HOUR", "200000")

		var mu sync.Mutex
		var seenQueries []string
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			mu.Lock()
			seenQueries = append(seenQueries, query)
			mu.Unlock()
			switch {
			case strings.Contains(query, "Watchdog"):
				return []probetest.PromTestSample{{Value: 1}}
			case query == obsHeadSeriesQuery:
				return []probetest.PromTestSample{{Value: 100000}}
			case query == obsHeadSeriesGrowthQuery:
				return []probetest.PromTestSample{{Value: 350000}}
			case query == obsCardinalitySeriesAddedQuery:
				return []probetest.PromTestSample{{Labels: map[string]string{"job": "spike", "namespace": "ns"}, Value: 500}}
			}
			return nil
		})

		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPObservabilityPipelineCheck := NewObservabilityPipelineGuardCheck(p).(*probefw.ManagedCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		chk := chkPObservabilityPipelineCheck
		// Cycle 1: 1st growth breach -> PASS, no attribution query called.
		res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if !res.Pass {
			t.Fatalf("single-cycle deriv spike must not fail (hysteresis): %+v", res)
		}
		mu.Lock()
		for _, q := range seenQueries {
			if q == obsCardinalitySeriesAddedQuery || q == obsCardinalitySamplesScrapedQuery {
				t.Fatalf("attribution query %q called on single-cycle growth spike", q)
			}
		}
		mu.Unlock()

		// Cycle 2: 2nd consecutive growth breach -> FAIL + attribution + event.
		res = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if res.Pass {
			t.Fatal("expected FAIL on 2nd consecutive growth breach")
		}
		if m := probetest.FindMetric(t, "node_automation_prometheus_cardinality_culprit", map[string]string{"job": "spike", "namespace": "ns"}); m == nil {
			t.Fatal("expected culprit series on 2nd consecutive growth breach")
		}
	})

	t.Run("inconclusive error preserves held culprit series and streak", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_OBS_HEAD_SERIES_WARN", "1000")
		t.Setenv("NODE_AUTOMATION_OBS_HEAD_SERIES_GROWTH_PER_HOUR", "500")

		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			switch {
			case strings.Contains(query, "Watchdog"):
				return []probetest.PromTestSample{{Value: 1}}
			case query == obsHeadSeriesQuery:
				return []probetest.PromTestSample{{Value: 2000}}
			case query == obsHeadSeriesGrowthQuery:
				return []probetest.PromTestSample{{Value: 700}}
			case query == obsCardinalitySeriesAddedQuery:
				return []probetest.PromTestSample{{Labels: map[string]string{"job": "held", "namespace": "ns"}, Value: 999}}
			}
			return nil
		})
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		c, chk := newObsPipelineTestPair(p)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		// Cycle 1: establishes culprit series + growthStreak=1.
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if c.growthStreak.Count(obsCardinalityGrowthKey) != 1 {
			t.Fatalf("growthStreak = %d, want 1", c.growthStreak.Count(obsCardinalityGrowthKey))
		}

		// Cycle 2: Prometheus unreachable -> inconclusive, preserves culprit + streak.
		p.HTTPClient = failingHTTPClient(t)
		res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if res.Pass || res.Infra == nil {
			t.Fatalf("expected inconclusive Infra failure, got %+v", res)
		}
		if c.growthStreak.Count(obsCardinalityGrowthKey) != 1 {
			t.Fatalf("growthStreak mutated on inconclusive cycle: %d", c.growthStreak.Count(obsCardinalityGrowthKey))
		}
		if m := probetest.FindMetric(t, "node_automation_prometheus_cardinality_culprit", map[string]string{"job": "held", "namespace": "ns"}); m == nil {
			t.Fatal("held culprit series was pruned on inconclusive cycle")
		}
	})

	t.Run("culprit jobs containing slash do not collide", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_OBS_HEAD_SERIES_WARN", "1000")
		t.Setenv("NODE_AUTOMATION_OBS_HEAD_SERIES_GROWTH_PER_HOUR", "500")

		var breached atomic.Bool
		breached.Store(true)
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			switch {
			case strings.Contains(query, "Watchdog"):
				return []probetest.PromTestSample{{Value: 1}}
			case query == obsHeadSeriesQuery:
				if breached.Load() {
					return []probetest.PromTestSample{{Value: 2000}}
				}
				return []probetest.PromTestSample{{Value: 500}}
			case query == obsHeadSeriesGrowthQuery:
				return []probetest.PromTestSample{{Value: 100}}
			case query == obsCardinalitySeriesAddedQuery:
				return []probetest.PromTestSample{
					{Labels: map[string]string{"job": "a/b", "namespace": "c"}, Value: 700},
					{Labels: map[string]string{"job": "a", "namespace": "b/c"}, Value: 300},
				}
			}
			return nil
		})
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPObservabilityPipelineCheck := NewObservabilityPipelineGuardCheck(p).(*probefw.ManagedCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		chk := chkPObservabilityPipelineCheck
		res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if res.Pass {
			t.Fatal("expected FAIL when head_series exceeds warn")
		}
		if m := probetest.FindMetric(t, "node_automation_prometheus_cardinality_culprit", map[string]string{"job": "a/b", "namespace": "c"}); m == nil || m.GetGauge().GetValue() != 700 {
			t.Fatalf("expected culprit job=a/b ns=c value 700, got %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_prometheus_cardinality_culprit", map[string]string{"job": "a", "namespace": "b/c"}); m == nil || m.GetGauge().GetValue() != 300 {
			t.Fatalf("expected culprit job=a ns=b/c value 300, got %v", m)
		}

		breached.Store(false)
		res = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if !res.Pass {
			t.Fatalf("expected PASS on recovery, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_prometheus_cardinality_culprit", map[string]string{"job": "a/b", "namespace": "c"}); m != nil {
			t.Fatalf("stale series job=a/b ns=c not pruned: %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_prometheus_cardinality_culprit", map[string]string{"job": "a", "namespace": "b/c"}); m != nil {
			t.Fatalf("stale series job=a ns=b/c not pruned: %v", m)
		}
	})

	t.Run("VictoriaMetrics backend queries vm_cache_entries and scrape_samples_scraped with dynamic Regarding", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_OBS_HEAD_SERIES_WARN", "1000")
		t.Setenv("NODE_AUTOMATION_OBS_HEAD_SERIES_GROWTH_PER_HOUR", "500")

		var breached atomic.Bool
		breached.Store(true)
		var mu sync.Mutex
		var seenQueries []string

		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			mu.Lock()
			seenQueries = append(seenQueries, query)
			mu.Unlock()
			switch {
			case query == "count(vm_app_version)":
				return []probetest.PromTestSample{{Value: 1}}
			case strings.Contains(query, "Watchdog"):
				return []probetest.PromTestSample{{Value: 1}}
			case query == vmHeadSeriesQuery:
				if breached.Load() {
					return []probetest.PromTestSample{{Value: 2500}}
				}
				return []probetest.PromTestSample{{Value: 400}}
			case query == vmHeadSeriesGrowthQuery:
				return []probetest.PromTestSample{{Value: 100}}
			case query == obsCardinalitySamplesScrapedQuery:
				return []probetest.PromTestSample{
					{Labels: map[string]string{"job": "vm-noisy", "namespace": "apps"}, Value: 88000},
				}
			}
			return nil
		})

		vmStoragePod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: obsVMEventNS, Name: "vmstorage-victoria-metrics-k8s-stack-0",
		}}
		cs := fake.NewSimpleClientset(vmStoragePod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPObservabilityPipelineCheck := NewObservabilityPipelineGuardCheck(p).(*probefw.ManagedCheck)
		p.Cfg.HTTPContent.URL = srv.URL + "/health"
		p.HTTPClient = srv.Client()
		chk := chkPObservabilityPipelineCheck
		res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if res.Pass {
			t.Fatal("expected check FAIL when vm_cache_entries exceeds warn threshold")
		}
		if m := probetest.FindMetric(t, "node_automation_prometheus_head_series", nil); m == nil || m.GetGauge().GetValue() != 2500 {
			t.Fatalf("head_series gauge = %v, want 2500", m)
		}
		if m := probetest.FindMetric(t, "node_automation_prometheus_cardinality_culprit", map[string]string{"job": "vm-noisy", "namespace": "apps"}); m == nil || m.GetGauge().GetValue() != 88000 {
			t.Fatalf("culprit gauge missing or wrong value: %v", m)
		}
		mu.Lock()
		for _, q := range seenQueries {
			if q == obsCardinalitySeriesAddedQuery || q == obsHeadSeriesQuery {
				t.Fatalf("Prometheus-only query %q issued on VictoriaMetrics backend", q)
			}
		}
		mu.Unlock()

		evs, err := cs.EventsV1().Events(obsVMEventNS).List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(evs.Items) != 1 || evs.Items[0].Reason != obsCardinalityEventReason {
			t.Fatalf("unexpected events in %s: %+v", obsVMEventNS, evs.Items)
		}
		if evs.Items[0].Regarding.Kind != "VMCluster" || evs.Items[0].Regarding.Name != "victoria-metrics-k8s-stack" {
			t.Fatalf("unexpected Regarding: %+v", evs.Items[0].Regarding)
		}
		if !strings.Contains(evs.Items[0].Note, "apps/vm-noisy") {
			t.Fatalf("event note missing culprit: %q", evs.Items[0].Note)
		}

		// Recovery prunes gauges.
		breached.Store(false)
		res = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if !res.Pass {
			t.Fatalf("expected PASS on VM cardinality recovery, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_prometheus_cardinality_culprit", map[string]string{"job": "vm-noisy", "namespace": "apps"}); m != nil {
			t.Fatalf("stale VM culprit series not deleted on recovery: %v", m)
		}
	})
}

func TestObservabilityCardinalityAttributionCircuitOpenVsUnconfigured(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_OBS_HEAD_SERIES_WARN", "1000")
	t.Setenv("NODE_AUTOMATION_OBS_HEAD_SERIES_GROWTH_PER_HOUR", "500")

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "Watchdog"):
			return []probetest.PromTestSample{{Value: 1}}
		case query == obsHeadSeriesQuery:
			return []probetest.PromTestSample{{Value: 2000}}
		case query == obsHeadSeriesGrowthQuery:
			return []probetest.PromTestSample{{Value: 100}}
		case query == obsCardinalitySeriesAddedQuery:
			return []probetest.PromTestSample{{Labels: map[string]string{"job": "noisy-app", "namespace": "prod"}, Value: 1200}}
		}
		return nil
	})

	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	c, chk := newObsPipelineTestPair(p)

	// Populate active culprit gauge on cycle 1.
	res1 := probetest.Drive(t, t.Context(), chk.Deps(), chk)
	if res1.Pass {
		t.Fatal("expected FAIL when head_series exceeds warn threshold")
	}

	// Circuit-open during attribution PromSweep must set inconclusive + InfraErr and carry culprit gauge.
	promq.InvalidateAutoDetectCache()
	t.Cleanup(promq.InvalidateAutoDetectCache)
	p.Cfg.HTTPContent = probefw.HTTPContentConfig{AutoDetect: true}
	p.Cfg.ObsBackendMode = promq.ObsBackendAuto
	p.HTTPClient = &http.Client{Transport: obsRTFunc(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/api/v1/query") {
			return nil, errors.New("dial tcp: connection refused")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("OK")),
			Header:     make(http.Header),
		}, nil
	})}
	sctxOpen := probetest.SweepCtx(t.Context(), chk.Deps())
	for i := range 3 {
		_, _ = p.PromQuery(sctxOpen, "up{c=\""+string(rune('a'+i))+"\"}")
	}
	var repOpen probefw.SweepReport
	inconclusiveOpen := false
	c.evalCardinality(sctxOpen, logr.Discard(), &repOpen, promq.BackendPrometheus, nil, map[string]bool{}, &inconclusiveOpen,
		[]promq.Sample{{Value: 2000}}, nil, []promq.Sample{{Value: 100}}, nil)
	verdictOpen := repOpen.Result(chk.Emitted(), obsPipelineDegradedGauge.DeleteLabelValues, "obs: ", ", ")
	if !inconclusiveOpen || verdictOpen.Infra == nil || !strings.Contains(verdictOpen.Infra.Error(), "prometheus circuit open") {
		t.Fatalf("expected inconclusive=true + circuit-open InfraErr, got inconclusive=%v verdict=%+v", inconclusiveOpen, verdictOpen)
	}
	if m := probetest.FindMetric(t, "node_automation_prometheus_cardinality_culprit", map[string]string{"job": "noisy-app", "namespace": "prod"}); m == nil {
		t.Fatal("expected culprit gauge carried on circuit-open")
	}

	// Unconfigured PromSweep during attribution must clean-skip without InfraErr.
	p.Cfg.HTTPContent = probefw.HTTPContentConfig{URL: ""}
	var repUnconf probefw.SweepReport
	inconclusiveUnconf := false
	c.evalCardinality(probetest.SweepCtx(t.Context(), chk.Deps()), logr.Discard(), &repUnconf, promq.BackendPrometheus, nil, map[string]bool{}, &inconclusiveUnconf,
		[]promq.Sample{{Value: 2000}}, nil, []promq.Sample{{Value: 100}}, nil)
	verdictUnconf := repUnconf.Result(chk.Emitted(), obsPipelineDegradedGauge.DeleteLabelValues, "obs: ", ", ")
	if inconclusiveUnconf || verdictUnconf.Infra != nil {
		t.Fatalf("expected clean skip without InfraErr when unconfigured, got inconclusive=%v verdict=%+v", inconclusiveUnconf, verdictUnconf)
	}
}

func TestObservabilityCardinalityTopMetricsAttribution(t *testing.T) {
	t.Run("resolveTSDBStatusEndpoint preserves subpath", func(t *testing.T) {
		got, ok := resolveTSDBStatusEndpoint("http://vmselect:8481/select/0/prometheus/api/v1/query")
		if !ok || got != "http://vmselect:8481/select/0/prometheus/api/v1/status/tsdb?topN=3" {
			t.Fatalf("got (%q, %v)", got, ok)
		}
	})

	t.Run("appends top-3 metrics when tsdb status succeeds", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = "http://vm:8428/health"
		p.HTTPClient = &http.Client{Transport: obsRTFunc(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Path, "/api/v1/status/tsdb") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body: io.NopCloser(strings.NewReader(`{"status":"success","data":{"seriesCountByMetricName":[
						{"name":"m_alpha","value":12000},
						{"name":"m_beta","value":9000},
						{"name":"m_gamma","value":5000},
						{"name":"m_ignored","value":100}
					]}}`)),
					Header: make(http.Header),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"status":"success","data":{"result":[]}}`)),
				Header:     make(http.Header),
			}, nil
		})}
		chk := NewObservabilityPipelineGuardCheck(p).(*probefw.ManagedCheck)
		c := &observabilityPipelineCheck{Deps: chk.Deps(), cardCfg: obsCardinalityConfig{headSeriesWarn: 1000, growthPerHourWarn: 500}}
		var rep probefw.SweepReport
		inconc := false
		c.evalCardinality(probetest.SweepCtx(t.Context(), chk.Deps()), logr.Discard(), &rep, promq.BackendVictoriaMetrics, nil, map[string]bool{}, &inconc,
			[]promq.Sample{{Value: 2000}}, nil, []promq.Sample{{Value: 100}}, nil)
		evs, err := cs.EventsV1().Events(obsVMEventNS).List(t.Context(), metav1.ListOptions{})
		if err != nil || len(evs.Items) != 1 {
			t.Fatalf("events = %+v, err=%v", evs.Items, err)
		}
		want := "top metrics: m_alpha(12000), m_beta(9000), m_gamma(5000)"
		if !strings.Contains(evs.Items[0].Note, want) || strings.Contains(evs.Items[0].Note, "m_ignored") {
			t.Fatalf("event note = %q, want %q", evs.Items[0].Note, want)
		}
	})

	t.Run("graceful fallback when tsdb status returns 500", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = "http://vm:8428/health"
		p.HTTPClient = &http.Client{Transport: obsRTFunc(func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Path, "/api/v1/status/tsdb") {
				return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader("err")), Header: make(http.Header)}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"status":"success","data":{"result":[]}}`)), Header: make(http.Header)}, nil
		})}
		chk := NewObservabilityPipelineGuardCheck(p).(*probefw.ManagedCheck)
		c := &observabilityPipelineCheck{Deps: chk.Deps(), cardCfg: obsCardinalityConfig{headSeriesWarn: 1000, growthPerHourWarn: 500}}
		var rep probefw.SweepReport
		inconc := false
		c.evalCardinality(probetest.SweepCtx(t.Context(), chk.Deps()), logr.Discard(), &rep, promq.BackendVictoriaMetrics, nil, map[string]bool{}, &inconc,
			[]promq.Sample{{Value: 2000}}, nil, []promq.Sample{{Value: 100}}, nil)
		evs, err := cs.EventsV1().Events(obsVMEventNS).List(t.Context(), metav1.ListOptions{})
		if err != nil || len(evs.Items) != 1 || strings.Contains(evs.Items[0].Note, "top metrics:") {
			t.Fatalf("unexpected events on 500 fallback: %+v, err=%v", evs.Items, err)
		}
	})
}
