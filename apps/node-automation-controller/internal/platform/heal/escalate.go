// escalate.go — strictly non-blocking, fail-open escalation client for
// posting safety guardrail trips to holmesgpt-bridge POST /webhook/selfheal.
//
// Design invariants:
//   - Never consumes heal.Budget and never fails/blocks the calling sweep.
//   - Empty WebhookURL disables escalation as a clean no-op.
//   - Bounded channel (default 32): drops overflow immediately and increments
//     the drop hook (node_automation_escalation_dropped_total{reason="queue_full"}).
//   - 30m per-(source_module, target_kind, target_namespace, target_name,
//     guardrail_reason) cooldown dedupe suppresses repeated trips in flight.
//   - HTTP POST runs in a single background worker with a 3s request timeout and
//     httpx.SameOriginRedirectPolicy so Bearer credentials cannot leak across
//     origins on redirect.
package heal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// DefaultEscalationQueueSize bounds queued escalation events before dropping.
	DefaultEscalationQueueSize = 32
	// DefaultEscalationHTTPTimeout bounds each HTTP POST to holmesgpt-bridge.
	DefaultEscalationHTTPTimeout = 3 * time.Second
	// DefaultEscalationCooldown deduplicates repeated guardrail trips per target/reason.
	DefaultEscalationCooldown = 30 * time.Minute

	// EscalationDropReasonCooldown indicates the event was suppressed by the 30m cooldown.
	EscalationDropReasonCooldown = "cooldown"
	// EscalationDropReasonQueueFull indicates the bounded 32-slot queue was full.
	EscalationDropReasonQueueFull = "queue_full"
	// EscalationDropReasonSendError indicates the webhook POST failed before receiving a status.
	EscalationDropReasonSendError = "send_error"
	// EscalationDropReasonHTTPStatus indicates the webhook returned a non-2xx HTTP status.
	EscalationDropReasonHTTPStatus = "http_status"

	maxEscalationDedupeEntries  = 1024
	maxEscalationEvidenceBytes  = 1024
	maxEscalationDrainBodyBytes = 4096
)

// EscalationEvent matches holmesgpt-bridge's POST /webhook/selfheal JSON contract.
type EscalationEvent struct {
	SourceModule      string `json:"source_module"`
	Severity          string `json:"severity"`
	GuardrailReason   string `json:"guardrail_reason"`
	TargetKind        string `json:"target_kind"`
	TargetNamespace   string `json:"target_namespace"`
	TargetName        string `json:"target_name"`
	EvidenceSummary   string `json:"evidence_summary"`
	ManualRunbookHint string `json:"manual_runbook_hint"`
}

// EscalationConfig configures a Policy's non-blocking webhook escalation client.
type EscalationConfig struct {
	WebhookURL  string
	AuthToken   string
	Cooldown    time.Duration
	HTTPTimeout time.Duration
	QueueSize   int
	Now         func() time.Time
	HTTPClient  *http.Client
}

type escalationDedupeKey struct {
	sourceModule    string
	targetKind      string
	targetNamespace string
	targetName      string
	guardrailReason string
}

type escalationClient struct {
	policy     *Policy
	webhookURL string
	authToken  string
	cooldown   time.Duration
	timeout    time.Duration
	now        func() time.Time
	client     *http.Client

	workerCtx    context.Context
	workerCancel context.CancelFunc
	done         chan struct{}

	mu       sync.Mutex
	closed   bool
	ch       chan EscalationEvent
	lastSent map[escalationDedupeKey]time.Time
}

// ConfigureEscalation configures the process-default Policy's escalation client.
func ConfigureEscalation(cfg EscalationConfig) error {
	return DefaultPolicy().ConfigureEscalation(cfg)
}

// SetEscalationDroppedHook registers the process-default hook invoked whenever
// an escalation event is dropped (cooldown, queue_full, send_error, http_status).
func SetEscalationDroppedHook(fn func(reason string)) {
	DefaultPolicy().SetEscalationDroppedHook(fn)
}

// ShutdownEscalation gracefully drains queued escalation events on the
// process-default Policy up to ctx's deadline.
func ShutdownEscalation(ctx context.Context) {
	DefaultPolicy().ShutdownEscalation(ctx)
}

// Escalate enqueues ev asynchronously on the ctx-carried Policy (falling back
// to DefaultPolicy). Strictly non-blocking and fail-open.
func Escalate(ctx context.Context, ev EscalationEvent) {
	ResolvePolicy(ctx, nil).Escalate(ctx, ev)
}

// SetEscalationDroppedHook installs fn on p for drop accounting without
// importing internal/metrics into platform/heal.
func (p *Policy) SetEscalationDroppedHook(fn func(reason string)) {
	if fn == nil {
		p.escalationDropHook.Store(nil)
		return
	}
	p.escalationDropHook.Store(&fn)
}

func (p *Policy) recordEscalationDropped(reason string) {
	if fn := p.escalationDropHook.Load(); fn != nil && *fn != nil {
		(*fn)(reason)
	}
}

// ConfigureEscalation replaces p's webhook escalation sender. Empty WebhookURL
// disables escalation cleanly as a no-op; invalid URLs leave escalation
// disabled and return an error so startup logs can warn while failing open.
func (p *Policy) ConfigureEscalation(cfg EscalationConfig) error {
	rawURL := strings.TrimSpace(cfg.WebhookURL)
	if rawURL == "" {
		p.escalationMu.Lock()
		old := p.escalation.Swap(nil)
		p.escalationMu.Unlock()
		if old != nil {
			old.abort()
		}
		return nil
	}

	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		p.escalationMu.Lock()
		old := p.escalation.Swap(nil)
		p.escalationMu.Unlock()
		if old != nil {
			old.abort()
		}
		return errors.New("invalid HOLMES_ESCALATION_WEBHOOK_URL")
	}

	queueSize := cfg.QueueSize
	if queueSize <= 0 {
		queueSize = DefaultEscalationQueueSize
	}
	timeout := cfg.HTTPTimeout
	if timeout <= 0 {
		timeout = DefaultEscalationHTTPTimeout
	}
	cooldown := cfg.Cooldown
	if cooldown <= 0 {
		cooldown = DefaultEscalationCooldown
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	client := cfg.HTTPClient
	if client == nil {
		client = httpx.NewSameOriginClient(parsed, timeout, 2)
	} else {
		cloned := *client
		if cloned.Timeout <= 0 {
			cloned.Timeout = timeout
		}
		cloned.CheckRedirect = httpx.SameOriginRedirectPolicy(parsed)
		client = &cloned
	}

	workerCtx, workerCancel := context.WithCancel(context.Background())
	next := &escalationClient{
		policy:       p,
		webhookURL:   parsed.String(),
		authToken:    strings.TrimSpace(cfg.AuthToken),
		cooldown:     cooldown,
		timeout:      timeout,
		now:          nowFn,
		client:       client,
		workerCtx:    workerCtx,
		workerCancel: workerCancel,
		done:         make(chan struct{}),
		ch:           make(chan EscalationEvent, queueSize),
		lastSent:     make(map[escalationDedupeKey]time.Time),
	}

	p.escalationMu.Lock()
	old := p.escalation.Swap(next)
	go next.run()
	p.escalationMu.Unlock()

	if old != nil {
		old.abort()
	}
	return nil
}

// ShutdownEscalation closes the queue and waits up to ctx for queued events to
// finish sending.
func (p *Policy) ShutdownEscalation(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	p.escalationMu.Lock()
	cur := p.escalation.Swap(nil)
	p.escalationMu.Unlock()
	if cur != nil {
		cur.closeDrain(ctx)
	}
}

// Escalate submits ev without blocking the caller. Unconfigured Policies return
// immediately with zero allocations on the hot path.
func (p *Policy) Escalate(ctx context.Context, ev EscalationEvent) {
	if p == nil {
		return
	}
	c := p.escalation.Load()
	if c == nil {
		return
	}
	ev = sanitizeEscalationEvent(ctx, ev)
	c.enqueue(ev)
}

func sanitizeEscalationEvent(ctx context.Context, ev EscalationEvent) EscalationEvent {
	if ev.SourceModule == "" {
		ev.SourceModule = ModuleFromContext(ctx)
	}
	if len(ev.EvidenceSummary) > maxEscalationEvidenceBytes {
		ev.EvidenceSummary = ev.EvidenceSummary[:maxEscalationEvidenceBytes]
	}
	return ev
}

func (c *escalationClient) enqueue(ev EscalationEvent) {
	key := escalationDedupeKey{
		sourceModule:    ev.SourceModule,
		targetKind:      ev.TargetKind,
		targetNamespace: ev.TargetNamespace,
		targetName:      ev.TargetName,
		guardrailReason: ev.GuardrailReason,
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	now := c.now()
	if prev, ok := c.lastSent[key]; ok && c.cooldown > 0 && now.Sub(prev) < c.cooldown {
		c.mu.Unlock()
		c.policy.recordEscalationDropped(EscalationDropReasonCooldown)
		return
	}
	select {
	case c.ch <- ev:
		if len(c.lastSent) >= maxEscalationDedupeEntries {
			for k, ts := range c.lastSent {
				if c.cooldown <= 0 || now.Sub(ts) >= c.cooldown {
					delete(c.lastSent, k)
				}
			}
		}
		c.lastSent[key] = now
		c.mu.Unlock()
	default:
		c.mu.Unlock()
		c.policy.recordEscalationDropped(EscalationDropReasonQueueFull)
	}
}

func (c *escalationClient) run() {
	defer close(c.done)
	for ev := range c.ch {
		c.post(ev)
	}
}

func (c *escalationClient) post(ev EscalationEvent) {
	body, err := json.Marshal(ev)
	if err != nil {
		c.policy.recordEscalationDropped(EscalationDropReasonSendError)
		logf.Log.WithName("escalation").Error(err, "marshal escalation payload failed",
			"sourceModule", ev.SourceModule, "reason", ev.GuardrailReason)
		return
	}

	reqCtx, cancel := context.WithTimeout(c.workerCtx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.webhookURL, bytes.NewReader(body))
	if err != nil {
		c.policy.recordEscalationDropped(EscalationDropReasonSendError)
		logf.Log.WithName("escalation").Error(httpx.StripURLError(err), "build escalation request failed",
			"sourceModule", ev.SourceModule, "reason", ev.GuardrailReason)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if c.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.authToken)
	}

	resp, err := c.client.Do(req) //nolint:bodyclose // drained and closed via httpx.DrainAndClose below
	if err != nil {
		c.policy.recordEscalationDropped(EscalationDropReasonSendError)
		logf.Log.WithName("escalation").Info("WARN: escalation webhook delivery failed (fail-open)",
			"sourceModule", ev.SourceModule, "reason", ev.GuardrailReason,
			"error", httpx.StripURLError(err).Error())
		return
	}
	defer httpx.DrainAndClose(resp.Body, maxEscalationDrainBodyBytes)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.policy.recordEscalationDropped(EscalationDropReasonHTTPStatus)
		logf.Log.WithName("escalation").Info("WARN: escalation webhook returned non-2xx status (fail-open)",
			"sourceModule", ev.SourceModule, "reason", ev.GuardrailReason,
			"status", resp.StatusCode)
	}
}

func (c *escalationClient) closeChannel() {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.ch)
	}
	c.mu.Unlock()
}

func (c *escalationClient) closeDrain(ctx context.Context) {
	c.closeChannel()
	select {
	case <-c.done:
	case <-ctx.Done():
		c.workerCancel()
		<-c.done
	}
}

func (c *escalationClient) abort() {
	c.closeChannel()
	c.workerCancel()
	<-c.done
}
