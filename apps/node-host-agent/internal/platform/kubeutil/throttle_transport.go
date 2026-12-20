package kubeutil

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultPressureWindow            = 60 * time.Second
	defaultPressureThrottleThreshold = 3
	defaultPressureP99Threshold      = 2 * time.Second
	defaultPressureMinLatencySamples = 5
	pressureMaxSamples               = 256
)

// APIPressureConfig tunes sliding-window Kubernetes apiserver pressure detection.
type APIPressureConfig struct {
	Window            time.Duration
	ThrottleThreshold int
	P99Threshold      time.Duration
	MinLatencySamples int
	Now               func() time.Time
}

// APIPressureStats snapshots the current sliding-window pressure metrics.
type APIPressureStats struct {
	ThrottleCount int
	SampleCount   int
	P99           time.Duration
	UnderPressure bool
}

type pressureSample struct {
	at       time.Time
	latency  time.Duration
	throttle bool
}

// APIPressureTracker observes Kubernetes client-go HTTP responses via
// rest.Config.WrapTransport without issuing any extra API requests.
// Long-lived watch streams (?watch=true / ?watch=1) count toward 429/503
// throttle events but are excluded from unary latency p99 so open watches do
// not masquerade as stalled API calls.
type APIPressureTracker struct {
	window            time.Duration
	throttleThreshold int
	p99Threshold      time.Duration
	minLatencySamples int
	now               func() time.Time

	mu      sync.Mutex
	samples []pressureSample
}

// NewDefaultAPIPressureTracker constructs a tracker with production defaults
// (60s window, >=3 HTTP 429/503 responses OR unary p99 >= 2s over >=5 calls).
func NewDefaultAPIPressureTracker() *APIPressureTracker {
	return NewAPIPressureTracker(APIPressureConfig{})
}

// NewAPIPressureTracker constructs an APIPressureTracker with custom bounds.
func NewAPIPressureTracker(cfg APIPressureConfig) *APIPressureTracker {
	if cfg.Window <= 0 {
		cfg.Window = defaultPressureWindow
	}
	if cfg.ThrottleThreshold <= 0 {
		cfg.ThrottleThreshold = defaultPressureThrottleThreshold
	}
	if cfg.P99Threshold <= 0 {
		cfg.P99Threshold = defaultPressureP99Threshold
	}
	if cfg.MinLatencySamples <= 0 {
		cfg.MinLatencySamples = defaultPressureMinLatencySamples
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &APIPressureTracker{
		window:            cfg.Window,
		throttleThreshold: cfg.ThrottleThreshold,
		p99Threshold:      cfg.P99Threshold,
		minLatencySamples: cfg.MinLatencySamples,
		now:               cfg.Now,
		samples:           make([]pressureSample, 0, 32),
	}
}

// WrapTransport implements rest.Config.WrapTransport.
func (t *APIPressureTracker) WrapTransport(rt http.RoundTripper) http.RoundTripper {
	if t == nil {
		return rt
	}
	if rt == nil {
		rt = http.DefaultTransport
	}
	return &pressureRoundTripper{
		tracker: t,
		next:    rt,
	}
}

type pressureRoundTripper struct {
	tracker *APIPressureTracker
	next    http.RoundTripper
}

func (p *pressureRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	start := p.tracker.now()
	resp, err := p.next.RoundTrip(req)
	end := p.tracker.now()
	elapsed := end.Sub(start)
	if elapsed < 0 {
		elapsed = 0
	}

	throttled := resp != nil && ((resp.StatusCode == http.StatusTooManyRequests && !isPodEvictionRequest(req)) ||
		resp.StatusCode == http.StatusServiceUnavailable)
	isWatch := isWatchRequest(req)
	if throttled || !isWatch {
		p.tracker.record(end, elapsed, throttled, !isWatch)
	}
	return resp, err
}

// isPodEvictionRequest reports whether req is a Kubernetes Pod eviction
// subresource POST (.../pods/<name>/eviction). The apiserver returns HTTP 429
// Too Many Requests for normal PodDisruptionBudget deferrals, which are not
// apiserver APF throttling.
func isPodEvictionRequest(req *http.Request) bool {
	if req == nil || req.URL == nil || req.Method != http.MethodPost {
		return false
	}
	p := strings.TrimRight(req.URL.Path, "/")
	return strings.Contains(p, "/pods/") && strings.HasSuffix(p, "/eviction")
}

func isWatchRequest(req *http.Request) bool {
	if req == nil || req.URL == nil {
		return false
	}
	w := strings.ToLower(req.URL.Query().Get("watch"))
	return w == "true" || w == "1"
}

func (t *APIPressureTracker) record(at time.Time, latency time.Duration, throttled, recordLatency bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(at)
	if !recordLatency {
		latency = -1
	}
	t.samples = append(t.samples, pressureSample{
		at:       at,
		latency:  latency,
		throttle: throttled,
	})
	if len(t.samples) > pressureMaxSamples {
		copy(t.samples, t.samples[len(t.samples)-pressureMaxSamples:])
		t.samples = t.samples[:pressureMaxSamples]
	}
}

func (t *APIPressureTracker) pruneLocked(now time.Time) {
	cutoff := now.Add(-t.window)
	keep := 0
	for _, s := range t.samples {
		if !s.at.Before(cutoff) {
			t.samples[keep] = s
			keep++
		}
	}
	t.samples = t.samples[:keep]
}

// UnderPressure reports whether recent 429/503 throttles or unary p99 latency
// indicate Kubernetes apiserver stress at now. Nil-safe (returns false).
func (t *APIPressureTracker) UnderPressure(now time.Time) bool {
	if t == nil {
		return false
	}
	return t.Stats(now).UnderPressure
}

// Stats returns a point-in-time snapshot of the sliding window at now.
func (t *APIPressureTracker) Stats(now time.Time) APIPressureStats {
	if t == nil {
		return APIPressureStats{}
	}
	if now.IsZero() {
		now = t.now()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)

	var (
		throttles int
		latencies = make([]time.Duration, 0, len(t.samples))
	)
	for _, s := range t.samples {
		if s.throttle {
			throttles++
		}
		if s.latency >= 0 {
			latencies = append(latencies, s.latency)
		}
	}
	p99 := percentile99(latencies)
	under := throttles >= t.throttleThreshold ||
		(len(latencies) >= t.minLatencySamples && p99 >= t.p99Threshold)
	return APIPressureStats{
		ThrottleCount: throttles,
		SampleCount:   len(latencies),
		P99:           p99,
		UnderPressure: under,
	}
}

func percentile99(vals []time.Duration) time.Duration {
	if len(vals) == 0 {
		return 0
	}
	slices.Sort(vals)
	idx := (99*len(vals) + 99) / 100
	idx--
	if idx < 0 {
		idx = 0
	}
	if idx >= len(vals) {
		idx = len(vals) - 1
	}
	return vals[idx]
}
