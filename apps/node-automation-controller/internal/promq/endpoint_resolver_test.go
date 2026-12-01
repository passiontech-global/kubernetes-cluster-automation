// endpoint_resolver_test.go — unit tests for EndpointResolver (B6 fix
// and 2m negative-probe cache).
package promq

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
	if calls.Load() != 2 {
		t.Fatalf("expected 2 DetectFn calls (cancelled ctx not cached), got %d", calls.Load())
	}
}
