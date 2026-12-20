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
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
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

	maxEscalationDedupeEntries    = 1024
	maxEscalationEvidenceBytes    = 1024
	maxEscalationDrainBodyBytes   = 4096
	maxEscalationNodeLookupBudget = time.Second
)

// EscalationNodeReader fetches a live Node for L3 diagnostic digest enrichment
// when a node-scoped escalation event did not pass EscalationEvent.Node directly.
type EscalationNodeReader func(ctx context.Context, name string) (*corev1.Node, error)

// EscalationEvent matches holmesgpt-bridge's POST /webhook/selfheal JSON contract.
// Node is an optional in-memory hint used to enrich EvidenceSummary with active
// condition messages before transmission; it is never serialized on the wire.
type EscalationEvent struct {
	SourceModule      string                `json:"source_module"`
	Severity          string                `json:"severity"`
	GuardrailReason   string                `json:"guardrail_reason"`
	TargetKind        string                `json:"target_kind"`
	TargetNamespace   string                `json:"target_namespace"`
	TargetName        string                `json:"target_name"`
	EvidenceSummary   string                `json:"evidence_summary"`
	ManualRunbookHint string                `json:"manual_runbook_hint"`
	Forensics         *httpx.ForensicBundle `json:"forensics,omitempty"`
	Node              *corev1.Node          `json:"-"`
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
	NodeReader  EscalationNodeReader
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
	nodeReader EscalationNodeReader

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

// SetEscalationNodeReader registers the process-default node lookup callback
// used to enrich node-scoped escalation evidence digests when Node is omitted.
func SetEscalationNodeReader(fn EscalationNodeReader) {
	DefaultPolicy().SetEscalationNodeReader(fn)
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

// SetEscalationNodeReader installs fn on p for best-effort node condition
// enrichment inside the background escalation worker.
func (p *Policy) SetEscalationNodeReader(fn EscalationNodeReader) {
	if fn == nil {
		p.escalationNodeReader.Store(nil)
		return
	}
	p.escalationNodeReader.Store(&fn)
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
		nodeReader:   cfg.NodeReader,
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

// EscalationEnabled reports whether p has a configured webhook escalation
// client so callers can skip best-effort forensic capture when escalation is off.
func (p *Policy) EscalationEnabled() bool {
	return p != nil && p.escalation.Load() != nil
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
	ev.EvidenceSummary = enrichEvidenceWithNode(ev.EvidenceSummary, ev.Node)
	ev.ManualRunbookHint = RedactSensitiveText(ev.ManualRunbookHint)
	if ev.Forensics != nil {
		ev.Forensics = sanitizeForensicBundle(ev.Forensics)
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
			// If still at cap after expiry sweep (e.g., pod churn storm where
			// all entries remain within cooldown), evict oldest entries down
			// to half capacity so len(c.lastSent) stays strictly bounded and
			// subsequent enqueues do not spin O(N²) under c.mu.Lock().
			if len(c.lastSent) >= maxEscalationDedupeEntries {
				evictOldestEscalationEntries(c.lastSent, maxEscalationDedupeEntries/2)
			}
		}
		c.lastSent[key] = now
		c.mu.Unlock()
	default:
		c.mu.Unlock()
		c.policy.recordEscalationDropped(EscalationDropReasonQueueFull)
	}
}

func evictOldestEscalationEntries(m map[escalationDedupeKey]time.Time, targetLen int) {
	if targetLen < 0 {
		targetLen = 0
	}
	if len(m) <= targetLen {
		return
	}
	type entry struct {
		key escalationDedupeKey
		at  time.Time
	}
	entries := make([]entry, 0, len(m))
	for k, ts := range m {
		entries = append(entries, entry{key: k, at: ts})
	}
	slices.SortFunc(entries, func(a, b entry) int {
		return a.at.Compare(b.at)
	})
	evict := len(entries) - targetLen
	for i := range evict {
		delete(m, entries[i].key)
	}
}

func (c *escalationClient) run() {
	defer close(c.done)
	for ev := range c.ch {
		c.post(ev)
	}
}

func (c *escalationClient) resolveNodeReader() EscalationNodeReader {
	if c.nodeReader != nil {
		return c.nodeReader
	}
	if c.policy != nil {
		if fn := c.policy.escalationNodeReader.Load(); fn != nil && *fn != nil {
			return *fn
		}
	}
	return nil
}

func (c *escalationClient) enrichFromNodeReader(ev EscalationEvent) EscalationEvent {
	if ev.Node != nil || !strings.EqualFold(ev.TargetKind, "Node") || ev.TargetName == "" {
		return ev
	}
	reader := c.resolveNodeReader()
	if reader == nil {
		return ev
	}
	lookupCtx, cancel := context.WithTimeout(c.workerCtx, maxEscalationNodeLookupBudget)
	defer cancel()
	node, err := reader(lookupCtx, ev.TargetName)
	if err != nil || node == nil {
		return ev
	}
	ev.EvidenceSummary = enrichEvidenceWithNode(ev.EvidenceSummary, node)
	return ev
}

func (c *escalationClient) post(ev EscalationEvent) {
	ev = c.enrichFromNodeReader(ev)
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

var (
	privKeyRE        = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	authHdrRE        = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}`)
	urlUserPassRE    = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)([^:\s/@]*):([^@\s/]+)@`)
	urlTokenUserRE   = regexp.MustCompile(`(?i)(https?://)[A-Za-z0-9._-]{16,}@`)
	webhookURLRE     = regexp.MustCompile(`(?i)https?://(?:hooks\.slack\.com/services|discord(?:app)?\.com/api/webhooks)/[^\s"',;}{]+`)
	tgBotURLRE       = regexp.MustCompile(`/bot\d+:[A-Za-z0-9_-]+`)
	tgBotTokenRE     = regexp.MustCompile(`\b(?:bot)?\d{8,12}:[A-Za-z0-9_-]{35,}`)
	jwtRE            = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	awsKeyRE         = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	ghTokenRE        = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,})\b`)
	urlQuerySecretRE = regexp.MustCompile(`(?i)([?&](?:token|access_token|id_token|refresh_token|secret|password|passwd|api_?key|key|sig|signature|auth|credential|x-amz-signature|x-amz-credential|x-amz-security-token)=)[^&\s"',;}{]+`)
	kvWebhookURLRE   = regexp.MustCompile(`(?i)\b(webhook[_-]?url)\b(\s*[:=]\s*)"?https?://[^\s"',;}{]+"?`)
	kvDoubleRE       = regexp.MustCompile(`(?i)\b(password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key|bot[_-]?token|client[_-]?secret|auth[_-]?token|private[_-]?key|credential)\b(["']?\s*[:=]\s*)"(?:\\.|[^"\\\r\n]){4,}"`)
	kvSingleRE       = regexp.MustCompile(`(?i)\b(password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key|bot[_-]?token|client[_-]?secret|auth[_-]?token|private[_-]?key|credential)\b(["']?\s*[:=]\s*)'(?:\\.|[^'\\\r\n]){4,}'`)
	kvBareRE         = regexp.MustCompile(`(?i)\b(password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key|bot[_-]?token|client[_-]?secret|auth[_-]?token|private[_-]?key|credential)\b(\s*[:=]\s*)[^\s'",;}{]{4,}`)
)

// RedactSensitiveText scrubs credentials, bearer/JWT/cloud tokens, private keys,
// webhook URLs, and authenticated/tokenized URLs from diagnostic text.
func RedactSensitiveText(text string) string {
	s := privKeyRE.ReplaceAllString(text, "[REDACTED_PRIVATE_KEY]")
	s = authHdrRE.ReplaceAllString(s, "$1 [REDACTED]")
	s = urlUserPassRE.ReplaceAllString(s, "$1$2:[REDACTED]@")
	s = urlTokenUserRE.ReplaceAllString(s, "$1[REDACTED]@")
	s = webhookURLRE.ReplaceAllString(s, "[REDACTED_WEBHOOK_URL]")
	s = tgBotURLRE.ReplaceAllString(s, "/bot[REDACTED]")
	s = urlQuerySecretRE.ReplaceAllString(s, "$1[REDACTED]")
	s = kvWebhookURLRE.ReplaceAllString(s, "$1$2[REDACTED_URL]")
	s = jwtRE.ReplaceAllString(s, "[REDACTED_JWT]")
	s = awsKeyRE.ReplaceAllString(s, "[REDACTED_AWS_KEY]")
	s = ghTokenRE.ReplaceAllString(s, "[REDACTED_TOKEN]")
	s = kvDoubleRE.ReplaceAllString(s, `$1$2"[REDACTED]"`)
	s = kvSingleRE.ReplaceAllString(s, `$1$2'[REDACTED]'`)
	s = kvBareRE.ReplaceAllString(s, `$1$2[REDACTED]`)
	s = tgBotTokenRE.ReplaceAllString(s, "[REDACTED_TELEGRAM_TOKEN]")
	return s
}

var faultConditionSet = buildFaultConditionSet()

func buildFaultConditionSet() map[string]struct{} {
	set := make(map[string]struct{}, len(nodecond.HeartbeatSweptNames)+len(nodecond.StormGateNames)+len(nodecond.PartitionNames)+12)
	for _, list := range [][]string{
		nodecond.HeartbeatSweptNames,
		nodecond.StormGateNames,
		nodecond.PartitionNames,
		{
			nodecond.KernelDeadlock,
			nodecond.ClusterNetworkProblems,
			nodecond.HostNetworkProblem,
			nodecond.ClusterNetworkProblem,
			nodecond.CondLocalRemediation,
			nodecond.SpotTerminationPending,
			string(corev1.NodeMemoryPressure),
			string(corev1.NodeDiskPressure),
			string(corev1.NodePIDPressure),
			string(corev1.NodeNetworkUnavailable),
		},
	} {
		for _, name := range list {
			set[name] = struct{}{}
		}
	}
	delete(set, string(corev1.NodeReady))
	return set
}

// FormatNodeConditionDigest extracts active fault and kubelet pressure
// condition messages from node (skipping healthy False and Ready=True noise),
// redacts sensitive values, prioritizes active True faults ahead of degraded
// Ready states, and truncates safely on UTF-8 rune boundaries to <= maxBytes.
func FormatNodeConditionDigest(node *corev1.Node, maxBytes int) string {
	if node == nil || maxBytes <= 0 || len(node.Status.Conditions) == 0 {
		return ""
	}
	type rankedCond struct {
		priority int
		text     string
	}
	var items []rankedCond
	for _, c := range node.Status.Conditions {
		condType := string(c.Type)
		var prio int
		switch {
		case c.Type == corev1.NodeReady:
			if c.Status == corev1.ConditionTrue {
				continue
			}
			prio = 2
		case c.Status == corev1.ConditionTrue:
			if _, ok := faultConditionSet[condType]; !ok {
				continue
			}
			prio = 1
		case c.Status == corev1.ConditionUnknown:
			if _, ok := faultConditionSet[condType]; !ok {
				continue
			}
			prio = 3
		default:
			continue
		}

		msg := c.Message
		if msg == "" {
			msg = c.Reason
		}
		msg = strings.Join(strings.Fields(RedactSensitiveText(msg)), " ")
		var entry string
		if msg != "" {
			entry = fmt.Sprintf("%s=%s(%s)", condType, c.Status, msg)
		} else {
			entry = fmt.Sprintf("%s=%s", condType, c.Status)
		}
		items = append(items, rankedCond{priority: prio, text: entry})
	}
	if len(items) == 0 {
		return ""
	}
	slices.SortStableFunc(items, func(a, b rankedCond) int {
		return a.priority - b.priority
	})
	entries := make([]string, len(items))
	for i, it := range items {
		entries[i] = it.text
	}
	return truncateUTF8("node_conditions: "+strings.Join(entries, "; "), maxBytes)
}

func enrichEvidenceWithNode(summary string, node *corev1.Node) string {
	summary = RedactSensitiveText(summary)
	digest := FormatNodeConditionDigest(node, maxEscalationEvidenceBytes)
	if digest == "" {
		return truncateUTF8(summary, maxEscalationEvidenceBytes)
	}
	if summary == "" {
		return digest
	}
	const sep = " | "
	if len(summary)+len(sep)+len(digest) <= maxEscalationEvidenceBytes {
		return summary + sep + digest
	}
	summaryBudget := maxEscalationEvidenceBytes - len(sep) - len(digest)
	minSummaryBudget := maxEscalationEvidenceBytes / 3
	if summaryBudget < minSummaryBudget {
		summaryBudget = minSummaryBudget
	}
	summary = truncateUTF8(summary, summaryBudget)
	digestBudget := maxEscalationEvidenceBytes - len(sep) - len(summary)
	if digestBudget <= 0 {
		return truncateUTF8(summary, maxEscalationEvidenceBytes)
	}
	return summary + sep + truncateUTF8(digest, digestBudget)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	const ellipsis = "..."
	if maxBytes <= len(ellipsis) {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		for cut > 0 && !utf8.ValidString(s[:cut]) {
			cut--
		}
		return s[:cut]
	}
	limit := maxBytes - len(ellipsis)
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	for limit > 0 && !utf8.ValidString(s[:limit]) {
		limit--
	}
	return s[:limit] + ellipsis
}
