// Package escalate implements the S4 standalone/controller host
// /webhook/selfheal diagnostic escalation client matching holmesgpt-bridge's
// SelfHealPayload schema.
//
// When WebhookURL is empty, New returns an inert disabled client with zero
// background goroutines and zero network I/O. When configured, ReportLatch
// performs per-latch cooldown deduplication, secret redaction, and bounded
// non-blocking enqueue onto a single background worker with drop accounting.
package escalate

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

const (
	defaultTimeout   = 5 * time.Second
	defaultCooldown  = 30 * time.Minute
	defaultQueueSize = 16

	// DefaultCaptureTimeout bounds best-effort pre-heal forensic capture so
	// capture stalls never block an authorized emergency heal.
	DefaultCaptureTimeout = 2 * time.Second

	maxFieldLen    = 256
	maxEvidenceLen = 1024
)

// SelfHealPayload matches apps/holmesgpt-bridge SelfHealPayload JSON schema.
type SelfHealPayload struct {
	SourceModule      string                `json:"source_module"`
	Severity          string                `json:"severity"`
	GuardrailReason   string                `json:"guardrail_reason"`
	TargetKind        string                `json:"target_kind"`
	TargetNamespace   string                `json:"target_namespace"`
	TargetName        string                `json:"target_name"`
	EvidenceSummary   string                `json:"evidence_summary"`
	ManualRunbookHint string                `json:"manual_runbook_hint"`
	Forensics         *httpx.ForensicBundle `json:"forensics,omitzero"`
}

// Config configures the diagnostic escalation client.
type Config struct {
	WebhookURL  string
	BearerToken string
	NodeName    string
	TargetKind  string
	Timeout     time.Duration
	Cooldown    time.Duration
	QueueSize   int
	Clock       *timex.Cell
}

// Client asynchronously sends redacted diagnostic escalations to /webhook/selfheal.
type Client struct {
	enabled   bool
	targetURL string
	token     string
	nodeName  string
	tgtKind   string
	timeout   time.Duration
	cooldown  time.Duration
	clock     *timex.Cell
	http      *http.Client

	mu          sync.Mutex
	closed      bool
	cooldowns   ledger.CooldownSet
	queue       chan SelfHealPayload
	drainCtx    context.Context
	drainCancel context.CancelFunc
	wg          sync.WaitGroup

	queued  atomic.Int64
	sent    atomic.Int64
	dropped atomic.Int64
	deduped atomic.Int64
	errors  atomic.Int64
}

func logger() *slog.Logger { return logx.For("escalate") }

// New constructs an escalation Client. If cfg.WebhookURL is empty (or invalid),
// it returns a disabled Client that spawns zero goroutines and performs no I/O.
func New(cfg Config) *Client {
	clock := cfg.Clock
	if clock == nil {
		clock = timex.NewCell(nil)
	}
	rawURL := strings.TrimSpace(cfg.WebhookURL)
	if rawURL == "" {
		return &Client{clock: clock}
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		logger().Warn("escalate: invalid webhook URL — escalation disabled", "url", redactURLString(rawURL))
		return &Client{clock: clock}
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	cooldown := cfg.Cooldown
	if cooldown <= 0 {
		cooldown = defaultCooldown
	}
	qSize := cfg.QueueSize
	if qSize <= 0 {
		qSize = defaultQueueSize
	}
	nodeName := strings.TrimSpace(cfg.NodeName)
	if nodeName == "" {
		nodeName = "unknown"
	}
	tgtKind := strings.TrimSpace(cfg.TargetKind)
	if tgtKind == "" {
		tgtKind = "Node"
	}

	drainCtx, drainCancel := context.WithCancel(context.Background())
	c := &Client{
		enabled:     true,
		targetURL:   parsed.String(),
		token:       strings.TrimSpace(cfg.BearerToken),
		nodeName:    nodeName,
		tgtKind:     tgtKind,
		timeout:     timeout,
		cooldown:    cooldown,
		clock:       clock,
		http:        httpx.NewSameOriginClient(parsed, timeout, 2),
		queue:       make(chan SelfHealPayload, qSize),
		drainCtx:    drainCtx,
		drainCancel: drainCancel,
	}
	c.wg.Add(1)
	go c.worker()
	return c
}

// Enabled reports whether escalation dispatch is active.
func (c *Client) Enabled() bool {
	return c != nil && c.enabled
}

// Queued returns the count of payloads enqueued.
func (c *Client) Queued() int64 { return c.queued.Load() }

// Sent returns the count of payloads acknowledged with a 2xx HTTP response.
func (c *Client) Sent() int64 { return c.sent.Load() }

// Dropped returns the count of payloads dropped because the bounded queue was full.
func (c *Client) Dropped() int64 { return c.dropped.Load() }

// Deduped returns the count of payloads suppressed by per-latch cooldown deduplication.
func (c *Client) Deduped() int64 { return c.deduped.Load() }

// Errors returns the count of failed HTTP deliveries (non-2xx or transport error).
func (c *Client) Errors() int64 { return c.errors.Load() }

// ReportLatch builds and non-blockingly enqueues a redacted escalation event
// if enabled and outside the per-latch cooldown window.
func (c *Client) ReportLatch(sourceModule, guardrailReason, targetName, evidenceSummary, runbookHint string) bool {
	return c.ReportLatchWithForensics(sourceModule, guardrailReason, targetName, evidenceSummary, runbookHint, nil)
}

// ReportLatchWithForensics builds and non-blockingly enqueues a redacted
// escalation event with an optional bounded ForensicBundle (clamped <= 16 KiB
// and secret-scrubbed) if enabled and outside the per-latch cooldown window.
func (c *Client) ReportLatchWithForensics(sourceModule, guardrailReason, targetName, evidenceSummary, runbookHint string, forensics *httpx.ForensicBundle) bool {
	if !c.Enabled() {
		return false
	}
	if targetName == "" {
		targetName = c.nodeName
	}
	dedupKey := sourceModule + "|" + guardrailReason + "|" + targetName
	now := c.clock.Now()

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	if c.cooldowns.CooledDown(dedupKey, c.cooldown, now) {
		c.deduped.Add(1)
		return false
	}

	payload := SelfHealPayload{
		SourceModule:      boundText(Redact(sourceModule), maxFieldLen),
		Severity:          "critical",
		GuardrailReason:   boundText(Redact(guardrailReason), maxFieldLen),
		TargetKind:        boundText(Redact(c.tgtKind), maxFieldLen),
		TargetNamespace:   "",
		TargetName:        boundText(Redact(targetName), maxFieldLen),
		EvidenceSummary:   boundText(Redact(evidenceSummary), maxEvidenceLen),
		ManualRunbookHint: boundText(Redact(runbookHint), maxEvidenceLen),
		Forensics:         sanitizeForensicBundle(forensics),
	}

	select {
	case c.queue <- payload:
		c.cooldowns.Stamp(dedupKey, now)
		c.queued.Add(1)
		return true
	default:
		c.dropped.Add(1)
		return false
	}
}

// CaptureForensics executes fn under a hard DefaultCaptureTimeout (2s) context
// to assemble a bounded ForensicBundle. Capture errors or panics are swallowed
// (best-effort) so forensic capture never blocks an emergency heal. Returns nil
// when no snippets were collected.
func CaptureForensics(ctx context.Context, kind, target, node string, now time.Time, fn func(context.Context, *httpx.ForensicBundle)) *httpx.ForensicBundle {
	if fn == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(ctx, DefaultCaptureTimeout)
	defer cancel()

	bundle := httpx.NewForensicBundle(kind, target, node, now)
	func() {
		defer func() {
			if r := recover(); r != nil {
				logger().Warn("escalate: forensic capture panicked — ignoring", "kind", kind, "panic", r)
			}
		}()
		fn(cctx, bundle)
	}()
	if len(bundle.Snippets) == 0 {
		return nil
	}
	bundle.Redact(RedactMultiline)
	bundle.Clamp()
	return bundle
}

// Close closes the queue and waits up to one delivery timeout for the worker
// goroutine to flush queued events, then cancels remaining deliveries cleanly.
func (c *Client) Close() {
	if c == nil || !c.enabled {
		return
	}
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.queue)
	}
	c.mu.Unlock()

	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()

	grace := c.timeout
	if grace <= 0 || grace > defaultTimeout {
		grace = defaultTimeout
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-done:
		if c.drainCancel != nil {
			c.drainCancel()
		}
	case <-timer.C:
		if c.drainCancel != nil {
			c.drainCancel()
		}
		<-done
	}
}

func (c *Client) worker() {
	defer c.wg.Done()
	for payload := range c.queue {
		if c.drainCtx.Err() != nil {
			return
		}
		c.deliver(payload)
	}
}

func (c *Client) deliver(payload SelfHealPayload) {
	body, err := json.Marshal(payload)
	if err != nil {
		c.errors.Add(1)
		return
	}
	ctx, cancel := context.WithTimeout(c.drainCtx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.targetURL, bytes.NewReader(body))
	if err != nil {
		c.errors.Add(1)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.errors.Add(1)
		logger().Warn("escalate: webhook request failed",
			"reason", payload.GuardrailReason, "error", httpx.StripURLError(err))
		return
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.errors.Add(1)
		logger().Warn("escalate: webhook returned non-2xx",
			"reason", payload.GuardrailReason, "status", resp.StatusCode)
		return
	}
	c.sent.Add(1)
}

var (
	rePEMBlock  = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|\z)`)
	reBearerHdr = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`)
	reURLCreds  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@:]+:[^\s/@]+)@`)
	reKVSecret  = regexp.MustCompile(`(?i)\b([A-Za-z0-9_.-]*(?:token|password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?key[_-]?data|authorization)[A-Za-z0-9_.-]*)(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}\]]+)`)
	reURLQuery  = regexp.MustCompile(`(?i)([?&](?:token|secret|key|sig|signature|access_token)=)[^&\s]+`)
)

// Redact scrubs common credential patterns (PEM blocks, Bearer/Basic auth,
// URL userinfo, token/password/secret key-value pairs, query secrets) and
// collapses whitespace/control characters to single-line spaces.
func Redact(s string) string {
	return redactSecrets(s, false)
}

// RedactMultiline scrubs the same credential patterns as Redact while
// preserving newlines and tabs so multi-line forensic snippets remain readable.
func RedactMultiline(s string) string {
	return redactSecrets(s, true)
}

func redactSecrets(s string, keepNewlines bool) string {
	if s == "" {
		return ""
	}
	s = rePEMBlock.ReplaceAllString(s, "[REDACTED-KEY]")
	s = reBearerHdr.ReplaceAllString(s, "$1 [REDACTED]")
	s = reURLCreds.ReplaceAllString(s, "$1[REDACTED]@")
	s = reKVSecret.ReplaceAllString(s, "$1$2[REDACTED]")
	s = reURLQuery.ReplaceAllString(s, "$1[REDACTED]")
	if keepNewlines {
		s = strings.ReplaceAll(s, "\r\n", "\n")
	}
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			if keepNewlines {
				return r
			}
			return ' '
		}
		if r == '\r' {
			if keepNewlines {
				return '\n'
			}
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

func sanitizeForensicBundle(fb *httpx.ForensicBundle) *httpx.ForensicBundle {
	if fb == nil {
		return nil
	}
	cl := fb.Clone()
	cl.Kind = Redact(cl.Kind)
	cl.Target = Redact(cl.Target)
	cl.Node = Redact(cl.Node)
	cl.Redact(RedactMultiline)
	cl.Clamp()
	if len(cl.Snippets) == 0 && cl.Kind == "" && cl.Target == "" && cl.Node == "" {
		return nil
	}
	return cl
}

func redactURLString(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func boundText(s string, maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return logx.TruncateUTF8(s, maxLen)
	}
	return logx.TruncateUTF8(s, maxLen-3) + "..."
}
