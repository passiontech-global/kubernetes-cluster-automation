// endpoint_resolver_test.go — unit tests for EndpointResolver (B6 fix
// and 2m negative-probe cache).
package promq

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

type erRTFunc func(*http.Request) (*http.Response, error)

func (f erRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNewEndpointResolverFromEnv(t *testing.T) {
	t.Run("arms AutoDetect with empty ExplicitEndpoint when URLs unset", func(t *testing.T) {
		t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", "")
		t.Setenv("HEALTH_HTTP_CONTENT_URL", "")
		t.Setenv("NODE_AUTOMATION_OBS_BACKEND", "victoriametrics")

		r := NewEndpointResolverFromEnv("http://fallback:9090/-/healthy")
		if !r.AutoDetect || r.ExplicitEndpoint != "" || r.Mode != ObsBackendVictoriaMetrics {
			t.Fatalf("resolver = %+v, want AutoDetect=true ExplicitEndpoint='' Mode=victoriametrics", r)
		}
	})

	t.Run("explicit HEALTH_HTTP_CONTENT_URL disables AutoDetect and derives query URL", func(t *testing.T) {
		t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", "")
		t.Setenv("HEALTH_HTTP_CONTENT_URL", "http://custom:8427/vm/health")
		t.Setenv("NODE_AUTOMATION_OBS_BACKEND", "")

		r := NewEndpointResolverFromEnv("http://fallback:9090/-/healthy")
		if r.AutoDetect || r.ExplicitEndpoint != "http://custom:8427/vm/api/v1/query" {
			t.Fatalf("resolver = %+v", r)
		}
		ep, ok := r.Resolve(context.Background(), nil)
		if !ok || ep != "http://custom:8427/vm/api/v1/query" {
			t.Fatalf("Resolve = (%q, %v)", ep, ok)
		}
	})

	t.Run("explicit HEALTH_PROMETHEUS_QUERY_URL wins verbatim", func(t *testing.T) {
		t.Setenv("HEALTH_PROMETHEUS_QUERY_URL", "http://prom-override:9090/api/v1/query")
		t.Setenv("HEALTH_HTTP_CONTENT_URL", "http://ignored:8427/health")

		r := NewEndpointResolverFromEnv("http://fallback:9090/-/healthy")
		if r.AutoDetect || r.ExplicitEndpoint != "http://prom-override:9090/api/v1/query" {
			t.Fatalf("resolver = %+v", r)
		}
	})
}

func TestEndpointResolverNegativeCacheAndNeverFallback(t *testing.T) {
	InvalidateAutoDetectCache()
	t.Cleanup(InvalidateAutoDetectCache)

	var probeCalls atomic.Int32
	var healthy atomic.Bool
	client := &http.Client{Transport: erRTFunc(func(r *http.Request) (*http.Response, error) {
		probeCalls.Add(1)
		if healthy.Load() && r.URL.Host == DefaultVMAuthTarget().HealthURL[len("http://"):len("http://")+len("vmauth-victoria-metrics-k8s-stack.victoria-metrics.svc:8427")] {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("OK")), Header: make(http.Header)}, nil
		}
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("down")), Header: make(http.Header)}, nil
	})}

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	r := &EndpointResolver{
		AutoDetect: true,
		Mode:       ObsBackendAuto,
		Now:        func() time.Time { return now },
	}

	// Absent Prometheus/VM: MUST return ("", false) — never DefaultTargetForMode().QueryURL.
	ep, ok := r.Resolve(context.Background(), client)
	if ok || ep != "" {
		t.Fatalf("Resolve when absent = (%q, %v), want ('', false)", ep, ok)
	}
	firstCalls := probeCalls.Load()
	if firstCalls == 0 {
		t.Fatal("expected initial probe calls")
	}

	// Within 2m negative cache TTL: must not probe again.
	now = now.Add(90 * time.Second)
	ep, ok = r.Resolve(context.Background(), client)
	if ok || ep != "" {
		t.Fatalf("Resolve inside negative TTL = (%q, %v), want ('', false)", ep, ok)
	}
	if probeCalls.Load() != firstCalls {
		t.Fatalf("expected negative cache hit (calls=%d, want %d)", probeCalls.Load(), firstCalls)
	}

	// Cancelled ctx must not extend negative cache if probed after TTL.
	healthy.Store(true)
	now = now.Add(31 * time.Second) // past 2m
	ep, ok = r.Resolve(context.Background(), client)
	if !ok || ep != DefaultVMAuthTarget().QueryURL {
		t.Fatalf("Resolve after negative TTL expiry = (%q, %v), want VMAuth", ep, ok)
	}
}

func TestEndpointResolverCancelledCtxDoesNotPoisonNegativeCache(t *testing.T) {
	var calls atomic.Int32
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	r := &EndpointResolver{
		AutoDetect: true,
		Mode:       ObsBackendAuto,
		Now:        func() time.Time { return now },
		DetectFn: func(ctx context.Context, _ *http.Client, _ ObsBackendMode) (ObsTarget, bool) {
			calls.Add(1)
			if ctx.Err() != nil {
				return DefaultPrometheusTarget(), false
			}
			return DefaultPrometheusTarget(), true
		},
	}

	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ep, ok := r.Resolve(cctx, nil); ok || ep != "" {
		t.Fatalf("Resolve with cancelled ctx = (%q, %v)", ep, ok)
	}

	ep, ok := r.Resolve(context.Background(), nil)
	if !ok || ep != DefaultPrometheusTarget().QueryURL {
		t.Fatalf("Resolve after cancelled ctx = (%q, %v), want Prometheus", ep, ok)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 DetectFn call (cancelled ctx skipped DetectFn and was not cached), got %d", calls.Load())
	}
}

func TestEndpointResolverInFlightCancelDoesNotPoisonNegativeCache(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	started := make(chan struct{})
	detectFinished := make(chan struct{})
	nowHooked := make(chan struct{}, 2)
	var calls atomic.Int32

	r := &EndpointResolver{
		AutoDetect:  true,
		Mode:        ObsBackendAuto,
		NegativeTTL: 2 * time.Minute,
		Now: func() time.Time {
			select {
			case nowHooked <- struct{}{}:
			default:
			}
			return now
		},
		DetectFn: func(ctx context.Context, _ *http.Client, _ ObsBackendMode) (ObsTarget, bool) {
			n := calls.Add(1)
			if n == 1 {
				close(started)
				<-ctx.Done()
				close(detectFinished)
				return ObsTarget{}, false
			}
			return DefaultPrometheusTarget(), true
		},
	}

	cctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	var canceledEP string
	var canceledOK bool
	go func() {
		defer wg.Done()
		canceledEP, canceledOK = r.Resolve(cctx, nil)
	}()

	<-started
	cancel()
	wg.Wait()
	if canceledOK || canceledEP != "" {
		t.Fatalf("canceled in-flight Resolve = (%q, %v), want ('', false)", canceledEP, canceledOK)
	}
	<-detectFinished
	// Wait until the detached singleflight goroutine passes nowFn() and releases r.mu.
	<-nowHooked
	time.Sleep(20 * time.Millisecond)
	r.mu.Lock()
	negLen := len(r.negUntil)
	r.mu.Unlock()
	if negLen != 0 {
		t.Fatalf("in-flight cancellation poisoned negUntil with %d entries", negLen)
	}

	ep, ok := r.Resolve(context.Background(), nil)
	if !ok || ep != DefaultPrometheusTarget().QueryURL {
		t.Fatalf("subsequent Resolve after in-flight cancellation = (%q, %v), want (%q, true)",
			ep, ok, DefaultPrometheusTarget().QueryURL)
	}
	if calls.Load() != 2 {
		t.Fatalf("DetectFn calls = %d, want 2 (second Resolve must not hit negative cache)", calls.Load())
	}
}

func TestEndpointResolverSingleflightColdStartAndExpiredNegCache(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	var healthy atomic.Bool
	var detectCalls atomic.Int32
	var gateMu sync.Mutex
	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once

	r := &EndpointResolver{
		AutoDetect:  true,
		Mode:        ObsBackendAuto,
		NegativeTTL: 2 * time.Minute,
		Now:         nowFn,
		DetectFn: func(context.Context, *http.Client, ObsBackendMode) (ObsTarget, bool) {
			detectCalls.Add(1)
			gateMu.Lock()
			s, rel := started, release
			startOnce.Do(func() { close(s) })
			gateMu.Unlock()
			<-rel
			if healthy.Load() {
				return DefaultPrometheusTarget(), true
			}
			return DefaultPrometheusTarget(), false
		},
	}

	runBurst := func(n int) ([]string, []bool) {
		var entered sync.WaitGroup
		var wg sync.WaitGroup
		eps := make([]string, n)
		oks := make([]bool, n)
		for i := range n {
			entered.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				entered.Done()
				eps[i], oks[i] = r.Resolve(context.Background(), nil)
			}()
		}
		entered.Wait()
		<-started
		time.Sleep(25 * time.Millisecond)
		close(release)
		wg.Wait()
		return eps, oks
	}

	// 1. Cold start while backend down: 8 concurrent callers share 1 probe burst and populate negUntil.
	eps, oks := runBurst(8)
	if got := detectCalls.Load(); got != 1 {
		t.Fatalf("cold-start concurrent Resolve issued %d probes, want 1", got)
	}
	for i := range eps {
		if oks[i] || eps[i] != "" {
			t.Fatalf("caller %d = (%q, %v), want ('', false)", i, eps[i], oks[i])
		}
	}

	// 2. Inside NegativeTTL: cached negative result serves without probing.
	advance(90 * time.Second)
	if ep, ok := r.Resolve(context.Background(), nil); ok || ep != "" {
		t.Fatalf("Resolve inside NegativeTTL = (%q, %v), want ('', false)", ep, ok)
	}
	if got := detectCalls.Load(); got != 1 {
		t.Fatalf("Resolve inside NegativeTTL probed (%d calls), want 1", got)
	}

	// 3. Past NegativeTTL with backend healthy: 8 concurrent callers share 1 recovery probe burst.
	gateMu.Lock()
	started = make(chan struct{})
	release = make(chan struct{})
	startOnce = sync.Once{}
	gateMu.Unlock()
	healthy.Store(true)
	advance(31 * time.Second)

	eps, oks = runBurst(8)
	if got := detectCalls.Load(); got != 2 {
		t.Fatalf("post-expiry concurrent Resolve issued %d total probes, want 2", got)
	}
	wantEP := DefaultPrometheusTarget().QueryURL
	for i := range eps {
		if !oks[i] || eps[i] != wantEP {
			t.Fatalf("caller %d = (%q, %v), want (%q, true)", i, eps[i], oks[i], wantEP)
		}
	}
}

func TestEndpointResolverNegativeCacheClockRollback(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var healthy atomic.Bool
	var calls atomic.Int32
	r := &EndpointResolver{
		AutoDetect:  true,
		Mode:        ObsBackendAuto,
		NegativeTTL: 2 * time.Minute,
		Now:         func() time.Time { return now },
		DetectFn: func(context.Context, *http.Client, ObsBackendMode) (ObsTarget, bool) {
			calls.Add(1)
			if healthy.Load() {
				return DefaultPrometheusTarget(), true
			}
			return DefaultPrometheusTarget(), false
		},
	}

	if ep, ok := r.Resolve(context.Background(), nil); ok || ep != "" {
		t.Fatalf("initial Resolve = (%q, %v), want ('', false)", ep, ok)
	}
	// Clock rolls backward by 1 hour: negUntil must not stay pinned for 1h+2m.
	healthy.Store(true)
	now = now.Add(-time.Hour)
	ep, ok := r.Resolve(context.Background(), nil)
	if !ok || ep != DefaultPrometheusTarget().QueryURL {
		t.Fatalf("Resolve after clock rollback = (%q, %v), want re-probe success", ep, ok)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 DetectFn calls across rollback, got %d", calls.Load())
	}
}

func TestH11EndpointResolverLogsPanicAndBoundsTransientClientNegCache(t *testing.T) {
	sink := &captureLogSink{}
	lctx := logf.IntoContext(t.Context(), logr.New(sink))

	r := &EndpointResolver{
		AutoDetect:  true,
		Mode:        ObsBackendAuto,
		NegativeTTL: 5 * time.Minute,
		DetectFn: func(context.Context, *http.Client, ObsBackendMode) (ObsTarget, bool) {
			panic("boom-resolve")
		},
	}
	if ep, ok := r.Resolve(lctx, nil); ok || ep != "" {
		t.Fatalf("expected ('', false) on panicking detect, got (%q, %v)", ep, ok)
	}
	sink.mu.Lock()
	errCount := len(sink.errors)
	sink.mu.Unlock()
	if errCount == 0 {
		t.Fatal("expected recovered panic to be logged via Error log sink")
	}

	now := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)
	bounded := &EndpointResolver{
		AutoDetect:  true,
		Mode:        ObsBackendAuto,
		NegativeTTL: 5 * time.Minute,
		Now:         func() time.Time { return now },
		DetectFn: func(context.Context, *http.Client, ObsBackendMode) (ObsTarget, bool) {
			return ObsTarget{}, false
		},
	}
	for i := 0; i < maxDetectCacheEntries+20; i++ {
		if ep, ok := bounded.Resolve(t.Context(), &http.Client{}); ok || ep != "" {
			t.Fatalf("iteration %d: expected ('', false)", i)
		}
		now = now.Add(time.Second)
	}
	bounded.mu.Lock()
	negLen := len(bounded.negUntil)
	bounded.mu.Unlock()
	if negLen > maxDetectCacheEntries {
		t.Fatalf("negUntil grew to %d > cap %d across transient clients", negLen, maxDetectCacheEntries)
	}
}
