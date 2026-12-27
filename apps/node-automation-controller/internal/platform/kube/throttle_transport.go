// throttle_transport.go — P02 adaptive operator API self-throttling:
// lightweight sliding-window APIPressureTracker wrapping http.RoundTripper
// (via rest.Config.WrapTransport) to track HTTP 429/503 counts and non-watch
// p99 latency with zero extra API calls.
package kube

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultAPIPressureWindow is the sliding window evaluated by APIPressureTracker.
	DefaultAPIPressureWindow = time.Minute
	// DefaultAPIPressureP99Threshold is the p99 request latency threshold.
	DefaultAPIPressureP99Threshold = 2 * time.Second
	// DefaultAPIPressureCalmWindows is the consecutive calm-window count required to clear.
	DefaultAPIPressureCalmWindows = 2

	defaultAPIPressureMin503Count = 3
	defaultAPIPressureMin503Rate  = 0.10
	defaultAPIPressureMinP99Count = 20
	maxAPIPressureSamples         = 4096
)

// APIPressureConfig configures APIPressureTracker.
type APIPressureConfig struct {
	Enabled          bool
	Window           time.Duration
	P99Threshold     time.Duration
	Min503Count      int
	Min503Rate       float64
	CalmWindowsClear int
	Now              func() time.Time
}

// DefaultAPIPressureConfig returns the default-on configuration for APIPressureTracker.
func DefaultAPIPressureConfig() APIPressureConfig {
	return APIPressureConfig{
		Enabled:          true,
		Window:           DefaultAPIPressureWindow,
		P99Threshold:     DefaultAPIPressureP99Threshold,
		Min503Count:      defaultAPIPressureMin503Count,
		Min503Rate:       defaultAPIPressureMin503Rate,
		CalmWindowsClear: DefaultAPIPressureCalmWindows,
	}
}

func normalizeAPIPressureConfig(cfg APIPressureConfig) APIPressureConfig {
	if cfg.Window <= 0 {
		cfg.Window = DefaultAPIPressureWindow
	}
	if cfg.P99Threshold <= 0 {
		cfg.P99Threshold = DefaultAPIPressureP99Threshold
	}
	if cfg.Min503Count <= 0 {
		cfg.Min503Count = defaultAPIPressureMin503Count
	}
	if cfg.Min503Rate <= 0 || cfg.Min503Rate > 1 {
		cfg.Min503Rate = defaultAPIPressureMin503Rate
	}
	if cfg.CalmWindowsClear <= 0 {
		cfg.CalmWindowsClear = DefaultAPIPressureCalmWindows
	}
	return cfg
}

// PressureSnapshot summarizes the current API pressure state and window metrics.
type PressureSnapshot struct {
	UnderPressure bool
	Reason        string
	TotalRequests int
	Count429      int
	Count503      int
	Rate429       float64
	Rate503       float64
	P99Latency    time.Duration
	CalmWindows   int
}

type pressureSample struct {
	ts      time.Time
	status  int
	dur     time.Duration
	isWatch bool
}

// APIPressureTracker observes apiserver RoundTrip responses over a sliding
// window and signals when the operator should shed low-priority checks.
type APIPressureTracker struct {
	cfg        APIPressureConfig
	mu         sync.Mutex
	samples    []pressureSample
	tripped    bool
	tripReason string
	calmCount  int
	lastCalmAt time.Time
}

// NewAPIPressureTracker constructs an APIPressureTracker from cfg.
func NewAPIPressureTracker(cfg APIPressureConfig) *APIPressureTracker {
	return &APIPressureTracker{
		cfg:     normalizeAPIPressureConfig(cfg),
		samples: make([]pressureSample, 0, 128),
	}
}

func (t *APIPressureTracker) nowTime() time.Time {
	if t != nil && t.cfg.Now != nil {
		return t.cfg.Now()
	}
	return time.Now()
}

// Enabled reports whether adaptive API pressure tracking is active.
func (t *APIPressureTracker) Enabled() bool {
	return t != nil && t.cfg.Enabled
}

// WrapTransport wraps rt to observe HTTP 429/503 responses and request latency.
func (t *APIPressureTracker) WrapTransport(rt http.RoundTripper) http.RoundTripper {
	if t == nil || !t.cfg.Enabled {
		return rt
	}
	if rt == nil {
		rt = http.DefaultTransport
	}
	return &pressureRoundTripper{tracker: t, next: rt}
}

type pressureRoundTripper struct {
	tracker *APIPressureTracker
	next    http.RoundTripper
}

func (p *pressureRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	start := p.tracker.nowTime()
	resp, err := p.next.RoundTrip(req)
	end := p.tracker.nowTime()
	dur := max(0, end.Sub(start))
	excludeLatency := isWatchRequest(req) || isSlowSubresourceRequest(req)

	if resp != nil {
		// Kubernetes returns HTTP 429 TooManyRequests for normal
		// PodDisruptionBudget refusals on POST .../pods/<name>/eviction;
		// do not mistake PDB deferrals for apiserver APF/rate-limit pressure.
		if resp.StatusCode == http.StatusTooManyRequests && isPodEvictionRequest(req) {
			return resp, err
		}
		p.tracker.RecordResponse(resp.StatusCode, dur, excludeLatency, end)
	} else if err != nil && !excludeLatency && !errors.Is(err, context.Canceled) {
		p.tracker.RecordResponse(0, dur, false, end)
	}
	return resp, err
}

func isSlowSubresourceRequest(req *http.Request) bool {
	if req == nil || req.URL == nil {
		return false
	}
	path := strings.TrimSuffix(req.URL.Path, "/")
	// Pod log fetches and kubelet/service proxy requests traverse kubelet/worker
	// networks (e.g. Nebula) and are not apiserver control-plane latency signals.
	return (strings.HasSuffix(path, "/log") && strings.Contains(path, "/pods/")) ||
		strings.Contains(path, "/proxy/") ||
		strings.HasSuffix(path, "/proxy")
}

func isPodEvictionRequest(req *http.Request) bool {
	if req == nil || req.URL == nil || req.Method != http.MethodPost {
		return false
	}
	path := strings.TrimSuffix(req.URL.Path, "/")
	return strings.HasSuffix(path, "/eviction") && strings.Contains(path, "/pods/")
}

func isWatchRequest(req *http.Request) bool {
	if req == nil || req.URL == nil {
		return false
	}
	q := req.URL.Query()
	v := strings.ToLower(strings.TrimSpace(q.Get("watch")))
	return v == "true" || v == "1"
}

// RecordResponse records a single HTTP response observation at at.
func (t *APIPressureTracker) RecordResponse(statusCode int, dur time.Duration, isWatch bool, at time.Time) {
	if t == nil || !t.cfg.Enabled {
		return
	}
	if at.IsZero() {
		at = t.nowTime()
	}
	if dur < 0 {
		dur = 0
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	t.pruneLocked(at)
	if len(t.samples) >= maxAPIPressureSamples {
		drop := len(t.samples) - maxAPIPressureSamples + 1
		copy(t.samples, t.samples[drop:])
		t.samples = t.samples[:len(t.samples)-drop]
	}
	t.samples = append(t.samples, pressureSample{
		ts:      at,
		status:  statusCode,
		dur:     dur,
		isWatch: isWatch,
	})

	// Any 429 immediately arms pressure so brief bursts between sweeps are never missed.
	if statusCode == http.StatusTooManyRequests {
		t.tripped = true
		t.tripReason = "http_429"
		t.calmCount = 0
		t.lastCalmAt = time.Time{}
	}
}

func (t *APIPressureTracker) pruneLocked(now time.Time) {
	cut := now.Add(-t.cfg.Window)
	n := 0
	for _, s := range t.samples {
		if !s.ts.Before(cut) {
			t.samples[n] = s
			n++
		}
	}
	clear(t.samples[n:])
	t.samples = t.samples[:n]
}

// UnderPressure evaluates whether the apiserver is currently experiencing
// throttling or latency pressure, requiring CalmWindowsClear consecutive calm
// windows before clearing an active trip.
func (t *APIPressureTracker) UnderPressure(now time.Time) (bool, PressureSnapshot) {
	if t == nil || !t.cfg.Enabled {
		return false, PressureSnapshot{}
	}
	if now.IsZero() {
		now = t.nowTime()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	t.pruneLocked(now)

	total := len(t.samples)
	c429 := 0
	c503 := 0
	durs := make([]time.Duration, 0, total)
	for _, s := range t.samples {
		switch s.status {
		case http.StatusTooManyRequests:
			c429++
		case http.StatusServiceUnavailable:
			c503++
		}
		if !s.isWatch {
			durs = append(durs, s.dur)
		}
	}

	var p99 time.Duration
	if len(durs) > 0 {
		slices.Sort(durs)
		idx := (len(durs)*99+99)/100 - 1
		idx = min(max(idx, 0), len(durs)-1)
		p99 = durs[idx]
	}

	var rate429, rate503 float64
	if total > 0 {
		rate429 = float64(c429) / float64(total)
		rate503 = float64(c503) / float64(total)
	}

	pressureNow := false
	reason := ""
	switch {
	case c429 > 0:
		pressureNow = true
		reason = "http_429"
	case len(durs) >= defaultAPIPressureMinP99Count && p99 > t.cfg.P99Threshold:
		pressureNow = true
		reason = "latency_p99"
	case c503 >= t.cfg.Min503Count && rate503 >= t.cfg.Min503Rate:
		pressureNow = true
		reason = "http_503"
	}

	if pressureNow {
		t.tripped = true
		t.tripReason = reason
		t.calmCount = 0
		t.lastCalmAt = time.Time{}
	} else if t.tripped {
		if t.calmCount == 0 {
			t.calmCount = 1
			t.lastCalmAt = now
		} else if now.Sub(t.lastCalmAt) >= t.cfg.Window {
			t.calmCount++
			t.lastCalmAt = now
		}
		if t.calmCount >= t.cfg.CalmWindowsClear {
			t.tripped = false
			t.tripReason = ""
			t.calmCount = 0
			t.lastCalmAt = time.Time{}
		}
	}

	return t.tripped, PressureSnapshot{
		UnderPressure: t.tripped,
		Reason:        t.tripReason,
		TotalRequests: total,
		Count429:      c429,
		Count503:      c503,
		Rate429:       rate429,
		Rate503:       rate503,
		P99Latency:    p99,
		CalmWindows:   t.calmCount,
	}
}

var defaultAPIPressure atomic.Pointer[APIPressureTracker]

// SetDefaultAPIPressureTracker installs the process-wide APIPressureTracker.
func SetDefaultAPIPressureTracker(t *APIPressureTracker) {
	defaultAPIPressure.Store(t)
}

// DefaultAPIPressureTracker returns the process-wide APIPressureTracker, or nil.
func DefaultAPIPressureTracker() *APIPressureTracker {
	return defaultAPIPressure.Load()
}
