package kubeutil

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAPIPressureTracker429AndWindowDecay(t *testing.T) {
	now := time.Unix(1700000000, 0)
	tr := NewAPIPressureTracker(APIPressureConfig{
		Window:            30 * time.Second,
		ThrottleThreshold: 3,
		P99Threshold:      2 * time.Second,
		MinLatencySamples: 5,
		Now:               func() time.Time { return now },
	})
	rt := tr.WrapTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		code := http.StatusOK
		if strings.Contains(r.URL.Path, "throttle") {
			code = http.StatusTooManyRequests
		} else if strings.Contains(r.URL.Path, "unavailable") {
			code = http.StatusServiceUnavailable
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}))

	ctx := context.Background()
	reqThrottle, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://apiserver/api/v1/throttle", nil)
	req503, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://apiserver/api/v1/unavailable", nil)

	for i := 0; i < 2; i++ {
		if resp, err := rt.RoundTrip(reqThrottle); err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}
	if tr.UnderPressure(now) {
		t.Fatal("expected UnderPressure=false with 2 throttles (<3)")
	}
	if resp, err := rt.RoundTrip(req503); err == nil && resp != nil {
		_ = resp.Body.Close()
	}
	if !tr.UnderPressure(now) {
		t.Fatal("expected UnderPressure=true on 3rd 429/503 throttle")
	}

	// Sliding window expiry restores healthy signal.
	now = now.Add(31 * time.Second)
	if tr.UnderPressure(now) {
		t.Fatal("expected UnderPressure=false after window expires")
	}
}

func TestAPIPressureTrackerP99ExcludesWatchStreams(t *testing.T) {
	now := time.Unix(1700000000, 0)
	tr := NewAPIPressureTracker(APIPressureConfig{
		Window:            60 * time.Second,
		ThrottleThreshold: 3,
		P99Threshold:      500 * time.Millisecond,
		MinLatencySamples: 3,
		Now:               func() time.Time { return now },
	})
	rt := tr.WrapTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("watch") == "true" {
			now = now.Add(10 * time.Second)
		} else if strings.Contains(r.URL.Path, "slow") {
			now = now.Add(700 * time.Millisecond)
		} else {
			now = now.Add(5 * time.Millisecond)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
	}))

	// Long watch streams must not trigger p99 pressure.
	ctx := context.Background()
	watchReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://apiserver/api/v1/pods?watch=true", nil)
	for i := 0; i < 5; i++ {
		if resp, err := rt.RoundTrip(watchReq); err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}
	if stats := tr.Stats(now); stats.UnderPressure || stats.SampleCount != 0 {
		t.Fatalf("watch stream leaked into unary latency stats: %+v", stats)
	}

	// Slow unary calls trigger p99 pressure once MinLatencySamples is reached.
	slowReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://apiserver/api/v1/slow", nil)
	for i := 0; i < 3; i++ {
		if resp, err := rt.RoundTrip(slowReq); err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}
	stats := tr.Stats(now)
	if !stats.UnderPressure || stats.P99 < 500*time.Millisecond {
		t.Fatalf("expected p99 pressure after slow unary calls, got %+v", stats)
	}
}

func TestRunReflectorStretchesBackoffUnderAPIPressure(t *testing.T) {
	now := time.Unix(1700000000, 0)
	tr := NewAPIPressureTracker(APIPressureConfig{
		Window:            60 * time.Second,
		ThrottleThreshold: 1,
		Now:               func() time.Time { return now },
	})
	rt := tr.WrapTransport(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusTooManyRequests, Body: io.NopCloser(strings.NewReader(""))}, nil
	}))
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://apiserver/api/v1/pods", nil)
	if resp, err := rt.RoundTrip(req); err == nil && resp != nil {
		_ = resp.Body.Close()
	}
	if !tr.UnderPressure(now) {
		t.Fatal("expected UnderPressure=true")
	}

	ctx, cancel := context.WithCancel(context.Background())
	var sleeps []time.Duration
	runReflectorPressureWith(
		ctx,
		newCensusStore[CensusPod](func() time.Time { return now }),
		func(context.Context) (map[string]CensusPod, string, error) {
			return nil, "", errors.New("apiserver busy")
		},
		func(context.Context, string) (watch.Interface, error) { return nil, nil },
		func(runtime.Object) (string, CensusPod, bool) { return "", CensusPod{}, false },
		func(_ context.Context, d time.Duration) bool {
			sleeps = append(sleeps, d)
			cancel()
			return false
		},
		func() time.Time { return now },
		tr,
	)
	if len(sleeps) != 1 || sleeps[0] != 2*censusMinRetryWait {
		t.Fatalf("got stretched sleeps %v, want [%v]", sleeps, 2*censusMinRetryWait)
	}
}

func TestAPIPressureTrackerIgnoresPodEvictionPDB429(t *testing.T) {
	now := time.Unix(1700000000, 0)
	tr := NewAPIPressureTracker(APIPressureConfig{
		Window:            60 * time.Second,
		ThrottleThreshold: 1,
		Now:               func() time.Time { return now },
	})
	rt := tr.WrapTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/eviction") && r.URL.Query().Get("code") == "503" {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}
		return &http.Response{StatusCode: http.StatusTooManyRequests, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}))

	ctx := context.Background()
	evictReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://apiserver/api/v1/namespaces/prod/pods/web-0/eviction", nil)
	for range 5 {
		if resp, err := rt.RoundTrip(evictReq); err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}
	if stats := tr.Stats(now); stats.ThrottleCount != 0 || stats.UnderPressure {
		t.Fatalf("PDB 429 on POST /pods/.../eviction must not count as throttle: %+v", stats)
	}

	// HTTP 503 on eviction MUST still count as apiserver pressure.
	evict503, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://apiserver/api/v1/namespaces/prod/pods/web-0/eviction?code=503", nil)
	if resp, err := rt.RoundTrip(evict503); err == nil && resp != nil {
		_ = resp.Body.Close()
	}
	if stats := tr.Stats(now); stats.ThrottleCount != 1 || !stats.UnderPressure {
		t.Fatalf("503 on eviction must count as throttle: %+v", stats)
	}

	// HTTP 429 on non-eviction pod POST MUST still count as apiserver throttle.
	tr2 := NewAPIPressureTracker(APIPressureConfig{
		Window:            60 * time.Second,
		ThrottleThreshold: 1,
		Now:               func() time.Time { return now },
	})
	rt2 := tr2.WrapTransport(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusTooManyRequests, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}))
	podReq, _ := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://apiserver/api/v1/namespaces/prod/pods", nil)
	if resp, err := rt2.RoundTrip(podReq); err == nil && resp != nil {
		_ = resp.Body.Close()
	}
	if stats := tr2.Stats(now); stats.ThrottleCount != 1 || !stats.UnderPressure {
		t.Fatalf("429 on POST /pods must count as throttle: %+v", stats)
	}
}
