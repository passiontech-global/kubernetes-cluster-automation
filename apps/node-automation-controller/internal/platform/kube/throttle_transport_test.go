package kube

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAPIPressureTracker429AndTwoCalmWindowsHysteresis(t *testing.T) {
	t.Parallel()

	cur := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	tracker := NewAPIPressureTracker(APIPressureConfig{
		Enabled:          true,
		Window:           time.Minute,
		P99Threshold:     2 * time.Second,
		CalmWindowsClear: 2,
		Now:              func() time.Time { return cur },
	})

	status := http.StatusOK
	rt := tracker.WrapTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: status,
			Body:       io.NopCloser(strings.NewReader("ok")),
			Header:     make(http.Header),
		}, nil
	}))

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://apiserver.local/api/v1/nodes", nil)
	if resp, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	} else if resp != nil {
		_ = resp.Body.Close()
	}
	if under, _ := tracker.UnderPressure(cur); under {
		t.Fatal("healthy 200 responses must not trigger pressure")
	}

	// Single 429 trips pressure immediately.
	status = http.StatusTooManyRequests
	if resp, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip 429: %v", err)
	} else if resp != nil {
		_ = resp.Body.Close()
	}
	under, snap := tracker.UnderPressure(cur)
	if !under || snap.Reason != "http_429" || snap.Count429 != 1 {
		t.Fatalf("expected http_429 pressure, got (%v, %+v)", under, snap)
	}

	// Window expires with only 200s -> 1st calm window stays under pressure.
	status = http.StatusOK
	cur = cur.Add(65 * time.Second)
	if resp, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip 200: %v", err)
	} else if resp != nil {
		_ = resp.Body.Close()
	}
	under, snap = tracker.UnderPressure(cur)
	if !under || snap.CalmWindows != 1 {
		t.Fatalf("1st calm window must stay under pressure (CalmWindows=1), got (%v, %+v)", under, snap)
	}

	// Polling 20s later (< Window) must not double-count the same calm window.
	cur = cur.Add(20 * time.Second)
	under, snap = tracker.UnderPressure(cur)
	if !under || snap.CalmWindows != 1 {
		t.Fatalf("sub-window poll must not advance CalmWindows, got (%v, %+v)", under, snap)
	}

	// 2nd calm window (>= Window after 1st calm window) clears pressure!
	cur = cur.Add(45 * time.Second)
	under, snap = tracker.UnderPressure(cur)
	if under || snap.CalmWindows != 0 {
		t.Fatalf("2nd calm window must clear pressure, got (%v, %+v)", under, snap)
	}
}

func TestAPIPressureTrackerP99LatencyAndWatchExclusion(t *testing.T) {
	t.Parallel()

	cur := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	tracker := NewAPIPressureTracker(APIPressureConfig{
		Enabled:      true,
		Window:       time.Minute,
		P99Threshold: 2 * time.Second,
		Now:          func() time.Time { return cur },
	})

	// Long-lived watch calls (>10s) must NOT trigger latency p99 pressure.
	watchReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://apiserver.local/api/v1/pods?watch=true", nil)
	var step time.Duration
	rt := tracker.WrapTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		cur = cur.Add(step)
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("")),
			Header:     make(http.Header),
		}, nil
	}))

	step = 10 * time.Second
	if resp, err := rt.RoundTrip(watchReq); err != nil {
		t.Fatalf("watch RoundTrip: %v", err)
	} else if resp != nil {
		_ = resp.Body.Close()
	}
	if under, snap := tracker.UnderPressure(cur); under {
		t.Fatalf("watch stream duration must be excluded from p99, got %+v", snap)
	}

	// Slow /log and /proxy/ subresources must NOT trigger latency_p99 pressure.
	for _, rawURL := range []string{
		"https://apiserver.local/api/v1/namespaces/apps/pods/p1/log",
		"https://apiserver.local/api/v1/nodes/w1:10250/proxy/healthz",
	} {
		subReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
		step = 5 * time.Second
		if resp, err := rt.RoundTrip(subReq); err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}
	if under, snap := tracker.UnderPressure(cur); under {
		t.Fatalf("slow /log and /proxy/ calls must be excluded from p99, got %+v", snap)
	}

	// Fewer than 20 normal samples must NOT false-trip latency_p99 on 1 outlier.
	normalReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://apiserver.local/api/v1/pods", nil)
	step = 2500 * time.Millisecond
	if resp, err := rt.RoundTrip(normalReq); err == nil && resp != nil {
		_ = resp.Body.Close()
	}
	if under, snap := tracker.UnderPressure(cur); under {
		t.Fatalf("single slow sample below min floor must not trip latency_p99, got %+v", snap)
	}

	// Normal non-watch calls (>=20 samples) with p99 > 2s trip latency_p99.
	step = 20 * time.Millisecond
	for range 20 {
		if resp, err := rt.RoundTrip(normalReq); err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}

	under, snap := tracker.UnderPressure(cur)
	if !under || snap.Reason != "latency_p99" || snap.P99Latency <= 2*time.Second {
		t.Fatalf("expected latency_p99 pressure, got (%v, %+v)", under, snap)
	}
}

func TestAPIPressureTracker503ThresholdAndDisabled(t *testing.T) {
	t.Parallel()

	cur := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	tracker := NewAPIPressureTracker(DefaultAPIPressureConfig())

	// Single 503 (e.g. transient aggregated API blip) does not false-trip.
	tracker.RecordResponse(http.StatusServiceUnavailable, 50*time.Millisecond, false, cur)
	if under, _ := tracker.UnderPressure(cur); under {
		t.Fatal("single 503 must not false-trip APIPressureTracker")
	}

	// Sustained 503s (>=3 and >=10% rate) DO trip.
	tracker.RecordResponse(http.StatusServiceUnavailable, 50*time.Millisecond, false, cur.Add(time.Second))
	tracker.RecordResponse(http.StatusServiceUnavailable, 50*time.Millisecond, false, cur.Add(2*time.Second))
	under, snap := tracker.UnderPressure(cur.Add(2 * time.Second))
	if !under || snap.Reason != "http_503" || snap.Count503 != 3 {
		t.Fatalf("expected http_503 pressure, got (%v, %+v)", under, snap)
	}

	// Disabled tracker never wraps or trips.
	disabled := NewAPIPressureTracker(APIPressureConfig{Enabled: false})
	base := rtFunc(func(*http.Request) (*http.Response, error) { return nil, nil })
	if disabled.WrapTransport(base) == nil {
		t.Fatal("expected WrapTransport to return non-nil transport when disabled")
	}
	disabled.RecordResponse(http.StatusTooManyRequests, 5*time.Second, false, cur)
	if under, _ := disabled.UnderPressure(cur); under {
		t.Fatal("disabled tracker must never report pressure")
	}
}

func TestAPIPressureTrackerIgnoresPDBEviction429(t *testing.T) {
	t.Parallel()

	cur := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	tracker := NewAPIPressureTracker(APIPressureConfig{
		Enabled:          true,
		Window:           time.Minute,
		P99Threshold:     2 * time.Second,
		CalmWindowsClear: 2,
		Now:              func() time.Time { return cur },
	})

	rt := tracker.WrapTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Body:       io.NopCloser(strings.NewReader("Cannot evict pod as it would violate the pod's disruption budget.")),
			Header:     make(http.Header),
		}, nil
	}))

	// PDB refusal on POST .../pods/<name>/eviction must NOT trip APIPressureTracker.
	evictReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost,
		"https://apiserver.local/api/v1/namespaces/apps/pods/web-0/eviction", nil)
	if resp, err := rt.RoundTrip(evictReq); err != nil {
		t.Fatalf("evict RoundTrip: %v", err)
	} else if resp != nil {
		_ = resp.Body.Close()
	}
	if under, snap := tracker.UnderPressure(cur); under || snap.Count429 != 0 {
		t.Fatalf("PDB eviction 429 must not trip pressure, got (%v, %+v)", under, snap)
	}

	// Normal GET/LIST/PATCH 429s must STILL trip APIPressureTracker.
	for _, tc := range []struct {
		method string
		url    string
	}{
		{http.MethodGet, "https://apiserver.local/api/v1/pods"},
		{http.MethodPatch, "https://apiserver.local/api/v1/nodes/w1"},
		{http.MethodPost, "https://apiserver.local/api/v1/namespaces/apps/pods"},
	} {
		tr := NewAPIPressureTracker(APIPressureConfig{
			Enabled: true,
			Window:  time.Minute,
			Now:     func() time.Time { return cur },
		})
		wrapped := tr.WrapTransport(rtFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusTooManyRequests,
				Body:       io.NopCloser(strings.NewReader("Too Many Requests")),
				Header:     make(http.Header),
			}, nil
		}))
		req, _ := http.NewRequestWithContext(t.Context(), tc.method, tc.url, nil)
		if resp, err := wrapped.RoundTrip(req); err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.url, err)
		} else if resp != nil {
			_ = resp.Body.Close()
		}
		if under, snap := tr.UnderPressure(cur); !under || snap.Reason != "http_429" {
			t.Fatalf("%s %s 429 must trip http_429 pressure, got (%v, %+v)", tc.method, tc.url, under, snap)
		}
	}
}
