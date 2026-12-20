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
	"sync"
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

	t.Run("optional query or concurrent circuit trip does not discard required query success", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			_ = r.ParseForm()
			if r.FormValue("query") == "req_ok" {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"7"]}]}}`)
				return
			}
			http.Error(w, "boom", http.StatusBadGateway)
		}))
		defer srv.Close()

		d := NewDeps("test", nil, nil, nil, Config{
			Timeouts:    TimeoutsConfig{Check: 2 * time.Second},
			HTTPContent: HTTPContentConfig{URL: srv.URL + "/-/healthy", URLExplicit: true},
		})
		d.HTTPClient = srv.Client()

		sctx := WithSweepSnapshot(t.Context(), d)
		// Pre-memoize req_ok before circuit trips so we also verify PromQuery
		// serves memoized hits even when promCircuitOpen() is true.
		samples, err := d.PromQuery(sctx, "req_ok")
		if err != nil || len(samples) != 1 || samples[0].Value != 7 {
			t.Fatalf("initial PromQuery = (%+v, %v)", samples, err)
		}

		// Trip the circuit concurrently, then run PromSweep with memoized required
		// query + optional query that hits errPromCircuitOpen.
		s := sweepSnap(sctx)
		s.promMu.Lock()
		s.promOpen = true
		s.promMu.Unlock()

		// Bypass PromEndpointCtx pre-check by running PromQuery directly for memoized hit:
		memoSamples, memoErr := d.PromQuery(sctx, "req_ok")
		if memoErr != nil || len(memoSamples) != 1 || memoSamples[0].Value != 7 {
			t.Fatalf("memoized PromQuery with open circuit = (%+v, %v), want cached hit", memoSamples, memoErr)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected 0 extra wire calls for memoized query after circuit open, got %d", calls.Load())
		}

		// Now test PromSweep where circuit is NOT open at PromEndpointCtx time,
		// required query succeeds, and optional query fails or concurrent circuit opens.
		s.promMu.Lock()
		s.promOpen = false
		s.promMu.Unlock()

		ledger := seedTestLedger(g)
		var rep SweepReport
		// Simulate concurrent circuit trip during an optional query failure by
		// tripping the circuit after PromEndpointCtx (when optional query runs).
		var tripCalls atomic.Int32
		tripSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			if r.FormValue("query") == "req_concurrent" {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"9"]}]}}`)
				return
			}
			// Trip circuit on optional query.
			tripCalls.Add(1)
			s2 := sweepSnap(sctx)
			s2.promMu.Lock()
			s2.promOpen = true
			s2.promMu.Unlock()
			http.Error(w, "optional boom", http.StatusBadGateway)
		}))
		defer tripSrv.Close()

		d2 := NewDeps("test", nil, nil, nil, Config{
			Timeouts:    TimeoutsConfig{Check: 2 * time.Second},
			HTTPContent: HTTPContentConfig{URL: tripSrv.URL + "/-/healthy", URLExplicit: true},
		})
		d2.HTTPClient = tripSrv.Client()
		sctx2 := WithSweepSnapshot(t.Context(), d2)
		res := PromSweep(sctx2, d2, PromSweepOpts{
			Queries: []PromSweepQuery{
				{Name: "req", Query: "req_concurrent"},
				{Name: "opt", Query: "opt_trip", Optional: true},
			},
			Report: &rep,
			Ledger: &ledger,
		})
		if !res.OK() || res.CircuitOpen || res.Err != nil {
			t.Fatalf("expected OK sweep when required query succeeded despite optional failure, got %+v", res)
		}
		if reqRes, ok := res.ByName("req"); !ok || len(reqRes.Samples) != 1 || reqRes.Samples[0].Value != 9 {
			t.Fatalf("req = (%+v, %v)", reqRes, ok)
		}
		// Also test when sweepSnap(sctx2).promOpen is tripped concurrently while required succeeds:
		s3 := sweepSnap(sctx2)
		// Synchronize so opt_trip2 waits until req_concurrent2 has entered the
		// handler (past the pre-flight promOpen check) before tripping s3.promOpen.
		reqEntered := make(chan struct{})
		var reqOnce sync.Once
		srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			if r.FormValue("query") == "req_concurrent2" {
				reqOnce.Do(func() { close(reqEntered) })
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"11"]}]}}`)
				return
			}
			select {
			case <-reqEntered:
			case <-r.Context().Done():
			}
			s3.promMu.Lock()
			s3.promOpen = true
			s3.promMu.Unlock()
			http.Error(w, "opt err", http.StatusBadGateway)
		}))
		defer srv3.Close()
		d3 := NewDeps("test", nil, nil, nil, Config{
			Timeouts:    TimeoutsConfig{Check: 2 * time.Second},
			HTTPContent: HTTPContentConfig{URL: srv3.URL + "/-/healthy", URLExplicit: true},
		})
		d3.HTTPClient = srv3.Client()
		res3 := PromSweep(sctx2, d3, PromSweepOpts{
			Queries: []PromSweepQuery{
				{Name: "req", Query: "req_concurrent2"},
				{Name: "opt", Query: "opt_trip2", Optional: true},
			},
		})
		if !res3.OK() || res3.CircuitOpen || res3.Err != nil {
			t.Fatalf("concurrent circuit trip during optional query must not discard required success: %+v", res3)
		}
		_ = tripCalls.Load()
	})
}
