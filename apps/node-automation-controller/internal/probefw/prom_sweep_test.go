// prom_sweep_test.go — comprehensive unit tests for PromSweep covering
// unconfigured clean skip, concurrent errgroup execution, optional
// queries, partial errors with CarryLedgerWhere, and circuit-open
// CarryAsInfra.
package probefw

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

func newPromSweepTestGauge() *prometheus.GaugeVec {
	return prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "test_prom_sweep_gauge",
		Help: "test-only gauge for PromSweep unit tests",
	}, []string{"kind", "target"})
}

func seedTestLedger(g *prometheus.GaugeVec) state.GaugeLedger[string] {
	var l state.GaugeLedger[string]
	l.Begin()
	l.Set(g, 1, "prom/a", "prom", "a")
	l.Set(g, 1, "k8s/b", "k8s", "b")
	l.Prune(g.DeleteLabelValues)
	return l
}

func TestPromSweepUnconfiguredCleanSkip(t *testing.T) {
	g := newPromSweepTestGauge()

	t.Run("nil Deps and empty ledger produce Pass=true with no InfraErr", func(t *testing.T) {
		var rep SweepReport
		var ledger state.GaugeLedger[string]
		res := PromSweep(t.Context(), nil, PromSweepOpts{
			Queries: []PromSweepQuery{{Name: "q1", Query: "up"}},
			Report:  &rep,
			Ledger:  &ledger,
		})
		if !res.Unconfigured || !res.Skipped() || res.OK() || res.Err != nil {
			t.Fatalf("unexpected PromSweepResult: %+v", res)
		}
		out := rep.Result(&ledger, g.DeleteLabelValues, "issues: ", ", ")
		if !out.Pass || out.Infra != nil {
			t.Fatalf("Result = %+v, want Pass=true Infra=nil", out)
		}
	})

	t.Run("unconfigured Deps skips cleanly without touching wire or recording InfraErr", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
		}))
		defer srv.Close()

		d := &Deps{HTTPClient: srv.Client()}
		ledger := seedTestLedger(g)
		var rep SweepReport
		res := PromSweep(WithSweepSnapshot(t.Context(), d), d, PromSweepOpts{
			Queries: []PromSweepQuery{{Name: "q1", Query: "up"}},
			Report:  &rep,
			Ledger:  &ledger,
			CarryPred: func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "prom"
			},
		})
		if !res.Unconfigured || !res.Skipped() || res.Err != nil {
			t.Fatalf("unexpected result: %+v", res)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 HTTP calls when unconfigured, got %d", calls.Load())
		}
		out := rep.Result(&ledger, g.DeleteLabelValues, "issues: ", ", ")
		if out.Infra != nil {
			t.Fatalf("expected nil Infra on unconfigured skip, got %v", out.Infra)
		}
		if out.Pass || !strings.Contains(out.Why, "prom/a (prometheus unconfigured)") || strings.Contains(out.Why, "k8s/b") {
			t.Fatalf("unexpected Why = %q (want only prom/a carried)", out.Why)
		}
	})
}

func TestPromSweepConcurrentQueriesSuccessAndOptional(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	release := make(chan struct{})
	twoReached := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		q := r.FormValue("query")
		if q == "opt_fail" {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		if cur >= 2 {
			select {
			case <-twoReached:
			default:
				close(twoReached)
			}
		}
		<-release
		inFlight.Add(-1)
		_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"q":%q},"value":[1,"1"]}]}}`, q)
	}))
	defer srv.Close()

	d := NewDeps("test", nil, nil, nil, Config{
		Timeouts:    TimeoutsConfig{Check: 5 * time.Second},
		HTTPContent: HTTPContentConfig{URL: srv.URL + "/-/healthy", URLExplicit: true},
	})
	d.HTTPClient = srv.Client()

	go func() {
		<-twoReached
		close(release)
	}()

	res := PromSweep(WithSweepSnapshot(t.Context(), d), d, PromSweepOpts{
		Queries: []PromSweepQuery{
			{Name: "q1", Query: "metric_one"},
			{Name: "q2", Query: "metric_two"},
			{Name: "opt", Query: "opt_fail", Optional: true},
		},
	})
	if !res.OK() || res.Err != nil || res.Skipped() || res.Partial {
		t.Fatalf("expected OK sweep with optional failure tolerated, got %+v", res)
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("expected concurrent execution (maxInFlight >= 2), got %d", maxInFlight.Load())
	}
	q1, ok := res.ByName("q1")
	if !ok || q1.Err != nil || len(q1.Samples) != 1 || q1.Samples[0].Metric["q"] != "metric_one" {
		t.Fatalf("q1 = (%+v, %v)", q1, ok)
	}
	opt, ok := res.ByName("opt")
	if !ok || opt.Err == nil {
		t.Fatalf("expected optional query error recorded on slot, got (%+v, %v)", opt, ok)
	}
}

func TestPromSweepPartialErrorCarryLedgerWhereVsCircuitOpenCarryAsInfra(t *testing.T) {
	g := newPromSweepTestGauge()

	t.Run("partial query error carries matching tuples with CarryLedgerWhere and sets InfraErr", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			if r.FormValue("query") == "fail_me" {
				http.Error(w, "err", http.StatusBadGateway)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"42"]}]}}`)
		}))
		defer srv.Close()

		d := NewDeps("test", nil, nil, nil, Config{
			Timeouts:    TimeoutsConfig{Check: 2 * time.Second},
			HTTPContent: HTTPContentConfig{URL: srv.URL + "/-/healthy", URLExplicit: true},
		})
		d.HTTPClient = srv.Client()

		ledger := seedTestLedger(g)
		var rep SweepReport
		res := PromSweep(WithSweepSnapshot(t.Context(), d), d, PromSweepOpts{
			Queries: []PromSweepQuery{
				{Name: "okq", Query: "pass_me"},
				{Name: "badq", Query: "fail_me"},
			},
			Report: &rep,
			Ledger: &ledger,
			CarryPred: func(_ string, lv []string) bool {
				return len(lv) > 0 && lv[0] == "prom"
			},
		})
		if res.OK() || !res.Partial || res.Err == nil {
			t.Fatalf("expected Partial=true and non-nil Err, got %+v", res)
		}
		if okq, ok := res.ByName("okq"); !ok || len(okq.Samples) != 1 || okq.Samples[0].Value != 42 {
			t.Fatalf("expected succeeded sibling query result preserved, got (%+v, %v)", okq, ok)
		}
		out := rep.Result(&ledger, g.DeleteLabelValues, "issues: ", ", ")
		if out.Infra == nil || out.Pass {
			t.Fatalf("expected Infra != nil and Pass=false, got %+v", out)
		}
		if !strings.Contains(out.Why, "prom/a (prometheus unavailable)") || strings.Contains(out.Why, "k8s/b") {
			t.Fatalf("Why = %q, want only prom/a carried via CarryLedgerWhere", out.Why)
		}
	})

	t.Run("circuit-open triggers CarryAsInfra with no extra wire calls", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
		}))
		defer srv.Close()

		d := NewDeps("test", nil, nil, nil, Config{
			Timeouts:    TimeoutsConfig{Check: 2 * time.Second},
			HTTPContent: HTTPContentConfig{AutoDetect: true},
		})
		d.HTTPClient = srv.Client()
		sctx := WithSweepSnapshot(t.Context(), d)
		// Trip the per-sweep Prometheus circuit directly on the snapshot.
		s := sweepSnap(sctx)
		s.promMu.Lock()
		s.promOpen = true
		s.promMu.Unlock()

		ledger := seedTestLedger(g)
		var rep SweepReport
		res := PromSweep(sctx, d, PromSweepOpts{
			Queries: []PromSweepQuery{{Name: "q1", Query: "up"}},
			Report:  &rep,
			Ledger:  &ledger,
		})
		if !res.CircuitOpen || !res.Skipped() || res.Err == nil {
			t.Fatalf("expected CircuitOpen=true Skipped=true Err!=nil, got %+v", res)
		}
		if calls.Load() != 0 {
			t.Fatalf("expected 0 HTTP calls when circuit open, got %d", calls.Load())
		}
		out := rep.Result(&ledger, g.DeleteLabelValues, "issues: ", ", ")
		if out.Infra == nil || out.Pass {
			t.Fatalf("expected Infra != nil and Pass=false on circuit open, got %+v", out)
		}
		if !strings.Contains(out.Why, "prom/a (prometheus circuit open)") || !strings.Contains(out.Why, "k8s/b (prometheus circuit open)") {
			t.Fatalf("expected CarryAsInfra to carry all ledger tuples, Why = %q", out.Why)
		}
	})

	t.Run("malformed explicit HEALTH_HTTP_CONTENT_URL surfaces InfraErr instead of unconfigured skip", func(t *testing.T) {
		d := NewDeps("test", nil, nil, nil, Config{
			Timeouts: TimeoutsConfig{Check: 2 * time.Second},
			HTTPContent: HTTPContentConfig{
				URL:         "no-scheme",
				URLExplicit: true,
			},
		})
		ledger := seedTestLedger(g)
		var rep SweepReport
		res := PromSweep(WithSweepSnapshot(t.Context(), d), d, PromSweepOpts{
			Queries: []PromSweepQuery{{Name: "q1", Query: "up"}},
			Report:  &rep,
			Ledger:  &ledger,
		})
		if res.Unconfigured || res.CircuitOpen || res.OK() || res.Skipped() || res.Err == nil {
			t.Fatalf("expected non-unconfigured Err result for malformed explicit URL, got %+v", res)
		}
		out := rep.Result(&ledger, g.DeleteLabelValues, "issues: ", ", ")
		if out.Infra == nil || out.Pass {
			t.Fatalf("expected Infra != nil and Pass=false, got %+v", out)
		}
		if !strings.Contains(out.Why, "prom/a (prometheus unavailable)") || !strings.Contains(out.Why, "k8s/b (prometheus unavailable)") {
			t.Fatalf("expected CarryAsInfra to carry all tuples, Why = %q", out.Why)
		}
	})

	t.Run("explicit HEALTH_PROMETHEUS_QUERY_URL and URLExplicit respect tripped circuit breaker", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			override string
			cfg      HTTPContentConfig
			optional bool
		}{
			{
				name:     "HEALTH_PROMETHEUS_QUERY_URL optional",
				override: "http://127.0.0.1:9999/api/v1/query",
				optional: true,
			},
			{
				name:     "HEALTH_PROMETHEUS_QUERY_URL required",
				override: "http://127.0.0.1:9999/api/v1/query",
				optional: false,
			},
			{
				name:     "URLExplicit optional",
				cfg:      HTTPContentConfig{URL: "http://127.0.0.1:9999/-/healthy", URLExplicit: true},
				optional: true,
			},
			{
				name:     "URLExplicit required",
				cfg:      HTTPContentConfig{URL: "http://127.0.0.1:9999/-/healthy", URLExplicit: true},
				optional: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var calls atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					calls.Add(1)
				}))
				defer srv.Close()

				if tc.override != "" {
					t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", srv.URL+"/api/v1/query")
				} else {
					t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", "")
					tc.cfg.URL = srv.URL + "/-/healthy"
				}
				d := NewDeps("test", nil, nil, nil, Config{
					Timeouts:    TimeoutsConfig{Check: 2 * time.Second},
					HTTPContent: tc.cfg,
				})
				d.HTTPClient = srv.Client()

				sctx := WithSweepSnapshot(t.Context(), d)
				s := sweepSnap(sctx)
				s.promMu.Lock()
				s.promOpen = true
				s.promMu.Unlock()

				ledger := seedTestLedger(g)
				var rep SweepReport
				res := PromSweep(sctx, d, PromSweepOpts{
					Queries: []PromSweepQuery{{Name: "q1", Query: "up", Optional: tc.optional}},
					Report:  &rep,
					Ledger:  &ledger,
				})
				if !res.CircuitOpen || !res.Skipped() || !res.Degraded() || res.OK() || res.Err == nil {
					t.Fatalf("expected CircuitOpen=true Skipped=true Degraded=true OK=false Err!=nil, got %+v", res)
				}
				if calls.Load() != 0 {
					t.Fatalf("expected 0 HTTP dials when circuit open, got %d", calls.Load())
				}
				out := rep.Result(&ledger, g.DeleteLabelValues, "issues: ", ", ")
				if out.Infra == nil || out.Pass {
					t.Fatalf("expected Infra!=nil and Pass=false, got %+v", out)
				}
			})
		}
	})

	t.Run("Degraded semantics distinguish unconfigured from circuit-open and query error", func(t *testing.T) {
		if (PromSweepResult{Unconfigured: true, Err: fmt.Errorf("ignored")}).Degraded() {
			t.Fatal("Degraded must be strictly false when Unconfigured")
		}
		if (PromSweepResult{Unconfigured: true, CircuitOpen: true}).Degraded() {
			t.Fatal("Degraded must be strictly false when Unconfigured even if CircuitOpen")
		}
		if !(PromSweepResult{CircuitOpen: true}).Degraded() {
			t.Fatal("Degraded must be true when CircuitOpen")
		}
		if !(PromSweepResult{Err: fmt.Errorf("boom")}).Degraded() {
			t.Fatal("Degraded must be true when Err != nil")
		}
		if (PromSweepResult{}).Degraded() {
			t.Fatal("Degraded must be false on clean success")
		}
	})
}
