// Package bridge implements a read-only closed-loop webhook bridge:
// Alertmanager / Flux -> HolmesGPT /api/chat -> Telegram HTML (with rate-limit
// cooldowns, bounded dedup, credential redaction, bounded queue, and Prometheus
// /metrics).
package bridge

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	defaultShutdownDrainBudget     = 3 * time.Second
	defaultSelfHealFastPathTimeout = 10 * time.Second
	defaultTelegramDeliveryGrace   = 5 * time.Second
	defaultFastPathMaxConcurrency  = 8
	defaultFastPathQueueSize       = 32
)

// Job is one queued HolmesGPT investigation.
type Job struct {
	Source          string
	Title           string
	Prompt          string
	Severity        string
	FallbackSummary string
	DedupKeys       []string
	ReservedAt      time.Time
}

// RateLimitError carries an optional Retry-After duration.
type RateLimitError struct {
	Msg        string
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string { return e.Msg }

// Bridge owns the webhook queue, dedup cache, rate limits, and Prometheus metrics.
type Bridge struct {
	cfg      Config
	client   *http.Client
	tgClient *http.Client
	now      func() time.Time

	mu               sync.Mutex
	webhooksReceived map[[2]string]int64
	investigations   map[[2]string]int64
	dedup            dedupCache
	rateLimitedUntil time.Time
	lastHolmesCallAt time.Time
	tgMu             sync.Mutex
	lastTelegramSent time.Time

	queue               chan Job
	workerAlive         atomic.Bool
	fastPathMu          sync.Mutex
	fastPathQueue       []SelfHealPayload
	fastPathWorkers     int
	fastPathWG          sync.WaitGroup
	shutdownDrainBudget time.Duration
}

func sameOriginClient(base *http.Client, rawBaseURL string, timeout time.Duration, sharedTransport http.RoundTripper) *http.Client {
	parsedBase, err := url.Parse(strings.TrimSpace(rawBaseURL))
	if err != nil {
		parsedBase = nil
	}
	if base == nil {
		return &http.Client{
			Timeout:       timeout,
			Transport:     sharedTransport,
			CheckRedirect: httpx.SameOriginRedirectPolicy(parsedBase),
		}
	}
	c := *base
	if c.CheckRedirect == nil {
		c.CheckRedirect = httpx.SameOriginRedirectPolicy(parsedBase)
	}
	return &c
}

// New constructs a Bridge with its queue and HTTP client.
func New(cfg Config, client *http.Client) *Bridge {
	if cfg.QueueMaxSize <= 0 {
		cfg.QueueMaxSize = 100
	}
	if cfg.HolmesTimeout <= 0 {
		cfg.HolmesTimeout = 90 * time.Second
	}
	if cfg.TelegramAPIBase == "" {
		cfg.TelegramAPIBase = "https://api.telegram.org"
	}
	if cfg.TelegramMaxRetryAfter <= 0 {
		cfg.TelegramMaxRetryAfter = 30 * time.Second
	}
	if cfg.IgnoredAlertnames == nil {
		cfg.IgnoredAlertnames = map[string]bool{"Watchdog": true, "InfoInhibitor": true}
	}
	var sharedTransport http.RoundTripper
	if client == nil {
		sharedTransport = httpx.PooledTransport(8, nil)
	}
	timeout := cfg.HolmesTimeout + 10*time.Second
	holmesClient := sameOriginClient(client, cfg.HolmesURL, timeout, sharedTransport)
	tgClient := sameOriginClient(client, cfg.TelegramAPIBase, timeout, sharedTransport)
	b := &Bridge{
		cfg:                 cfg,
		client:              holmesClient,
		tgClient:            tgClient,
		now:                 time.Now,
		webhooksReceived:    map[[2]string]int64{},
		investigations:      map[[2]string]int64{},
		queue:               make(chan Job, cfg.QueueMaxSize),
		shutdownDrainBudget: defaultShutdownDrainBudget,
	}
	b.dedup.configure(cfg.DedupTTL, defaultMaxDedupEntries)
	return b
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func parseRetryAfterHeader(hdr http.Header, now time.Time) time.Duration {
	if hdr == nil {
		return 0
	}
	raw := strings.TrimSpace(hdr.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if f, err := strconv.ParseFloat(raw, 64); err == nil && f >= 0 {
		return time.Duration(f * float64(time.Second))
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

func strVal(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func strOr(v any, def string) string {
	s := strVal(v)
	if s == "" {
		return def
	}
	return s
}

func (b *Bridge) closeIdleConnections() {
	if b.client != nil {
		b.client.CloseIdleConnections()
	}
	if b.tgClient != nil && b.tgClient != b.client {
		b.tgClient.CloseIdleConnections()
	}
}

func truncateRunes(s string, maxChars int) string {
	r := []rune(s)
	if len(r) <= maxChars {
		return s
	}
	return string(r[:maxChars])
}
