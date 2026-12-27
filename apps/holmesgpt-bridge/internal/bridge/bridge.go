// Package bridge implements a read-only closed-loop webhook bridge:
// Alertmanager / Flux -> HolmesGPT /api/chat -> Telegram HTML (with rate-limit
// cooldowns, bounded dedup, credential redaction, bounded queue, and Prometheus
// /metrics).
package bridge

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

const (
	defaultShutdownDrainBudget             = 10 * time.Second
	defaultSelfHealFastPathTimeout         = 10 * time.Second
	defaultFastPathDrainBudget             = defaultSelfHealFastPathTimeout
	defaultTelegramDeliveryGrace           = 5 * time.Second
	defaultTelegramSendDeadline            = 45 * time.Second
	defaultFastPathMaxConcurrency          = 8
	defaultFastPathQueueSize               = 32
	minViableHolmesDrainBudget             = 5 * time.Second
	defaultOfflineRunbookTimeout           = 500 * time.Millisecond
	defaultOfflineRunbookConcurrency       = 2
	offlineRunbookMaxChars                 = 1200
	holmesBypassAfter                      = 2 * time.Minute
	holmesRecoveryProbeInterval            = 10 * time.Minute
	clusterStateTimeout                    = 1500 * time.Millisecond
	clusterStateMaxBytes             int64 = 4 << 10
)

// fastPathItem pairs a critical self-heal escalation with its dedup
// reservation so queue-full drops roll back immediately and Telegram
// failures shorten TTL to telegramFailureCooldown.
type fastPathItem struct {
	payload    SelfHealPayload
	dedupKey   string
	reservedAt time.Time
}

// Job is one queued HolmesGPT investigation.
type Job struct {
	Source          string
	Title           string
	Prompt          string
	Severity        string
	FallbackSummary string
	AlertNames      []string
	StormDigest     string
	StormTrigger    string
	Priority        int
	DedupKeys       []string
	DedupEntries    []dedupEntry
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
	cfg                   Config
	client                *http.Client
	tgClient              *http.Client
	stateClient           *http.Client
	runbookLookupFn       func(runbookPath, alertName string) (string, error)
	runbookSem            chan struct{}
	offlineRunbookTimeout time.Duration
	preAuth               *preAuthLimiter
	now                   timex.Clock

	mu                   sync.Mutex
	webhooksReceived     map[[2]string]int64
	investigations       map[[2]string]int64
	invDurBuckets        [len(investigationDurationBuckets)]int64
	invDurSum            float64
	invDurCount          int64
	dedup                dedupCache
	fastPathDedup        dedupCache
	rateLimitedUntil     time.Time
	holmesDownSince      time.Time
	tgFailureStreakSince time.Time
	lastHolmesCallAt     time.Time
	tgMu                 sync.Mutex
	lastTelegramSent     time.Time

	queue                *priorityQueue
	droppedTotal         [2]atomic.Int64
	workerAlive          atomic.Bool
	watchdogLastReceived atomic.Int64
	fastPathMu           sync.Mutex
	fastPathQueue        []fastPathItem
	fastPathWorkers      int
	fastPathWG           sync.WaitGroup
	fastPathDroppedTotal atomic.Int64
	shutdownDrainBudget  time.Duration
	fastPathDrainBudget  time.Duration

	stormMu             sync.Mutex
	stormFlushMu        sync.Mutex
	stormWindowTimes    []time.Time
	stormBuffer         []stormAlert
	stormActive         bool
	stormStartedAt      time.Time
	stormDeadline       time.Time
	stormTimer          stormTimerHandle
	stormGen            uint64
	stormSeq            uint64
	stormAfterFunc      func(time.Duration, func()) stormTimerHandle
	stormCoalescedTotal atomic.Int64
}

func parseBaseURL(raw string) *url.URL {
	u, err := httpx.ParseHTTPBaseURL(raw)
	if err != nil {
		return nil
	}
	return u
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
	if cfg.StormWindow <= 0 {
		cfg.StormWindow = 120 * time.Second
	}
	if cfg.StormThreshold <= 0 {
		cfg.StormThreshold = 8
	}
	if cfg.StormMaxBuffer <= 0 {
		cfg.StormMaxBuffer = 50
	}
	if cfg.StormFlushWindow <= 0 {
		cfg.StormFlushWindow = 180 * time.Second
	}
	timeout := cfg.HolmesTimeout + 10*time.Second
	baseClient := client
	if baseClient == nil {
		baseClient = &http.Client{
			Timeout:   timeout,
			Transport: httpx.PooledTransport(8, nil),
		}
	}
	holmesClient := httpx.EnsureSameOriginClient(baseClient, parseBaseURL(cfg.HolmesURL), timeout, 8)
	tgClient := httpx.EnsureSameOriginClient(baseClient, parseBaseURL(cfg.TelegramAPIBase), timeout, 8)
	var stateClient *http.Client
	if stateBase := parseBaseURL(cfg.ClusterStateURL); stateBase != nil {
		stateClient = httpx.EnsureSameOriginClient(baseClient, stateBase, clusterStateTimeout, 2)
	}
	trustedCIDRs, err := httpx.ParseTrustedProxyCIDRs(cfg.TrustedProxyCIDRs)
	if err != nil {
		logx.For("holmesgpt-bridge").Warn("invalid TRUSTED_PROXY_CIDRS; ignoring forwarded headers and trusting RemoteAddr only", "error", err)
		trustedCIDRs = nil
	}
	b := &Bridge{
		cfg:                   cfg,
		client:                holmesClient,
		tgClient:              tgClient,
		stateClient:           stateClient,
		runbookSem:            make(chan struct{}, defaultOfflineRunbookConcurrency),
		offlineRunbookTimeout: defaultOfflineRunbookTimeout,
		preAuth:               newPreAuthLimiterWithResolver(defaultMaxPreAuthRequests, defaultMaxPreAuthPerIP, defaultMaxPreAuthBytes, defaultMaxPreAuthBytesIP, defaultPreAuthReadDeadline, httpx.NewClientIPResolver(trustedCIDRs)),
		now:                   timex.SystemClock,
		webhooksReceived:      map[[2]string]int64{},
		investigations:        map[[2]string]int64{},
		queue:                 newPriorityQueue(cfg.QueueMaxSize),
		shutdownDrainBudget:   defaultShutdownDrainBudget,
		fastPathDrainBudget:   defaultFastPathDrainBudget,
	}
	b.dedup.configure(cfg.DedupTTL, defaultMaxDedupEntries)
	b.fastPathDedup.configure(cfg.DedupTTL, defaultMaxDedupEntries)
	return b
}

func leadingBacktickFence(trimmed string) int {
	n := 0
	for n < len(trimmed) && trimmed[n] == '`' {
		n++
	}
	if n < 3 {
		return 0
	}
	return n
}

func parseRetryAfterHeader(hdr http.Header, now time.Time) time.Duration {
	if hdr == nil {
		return 0
	}
	raw := strings.TrimSpace(hdr.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if d, err := envx.ParseFloatSeconds(raw); err == nil {
		return d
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
	if b.stateClient != nil && b.stateClient != b.client && b.stateClient != b.tgClient {
		b.stateClient.CloseIdleConnections()
	}
}

func truncateRunes(s string, maxChars int) string {
	r := []rune(s)
	if len(r) <= maxChars {
		return s
	}
	return string(r[:maxChars])
}
