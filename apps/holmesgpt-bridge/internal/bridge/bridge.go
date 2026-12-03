// bridge.go — read-only closed-loop webhook bridge: Alertmanager / Flux
// -> HolmesGPT /api/chat -> Telegram HTML (with rate-limit cooldowns, dedup,
// credential redaction, bounded queue, and Prometheus /metrics).
package bridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	defaultMaxBodyBytes     = 2 * 1024 * 1024
	maxRateLimitCooldownSec = 3600.0
	telegramMaxUTF16        = 4096
	titleMaxUTF16           = 200
	clusterMaxUTF16         = 64
)

var severityRank = map[string]int{
	"info":     0,
	"warning":  1,
	"error":    2,
	"critical": 3,
}

// Config holds all bridge runtime configuration.
type Config struct {
	Host                     string
	Port                     int
	ClusterName              string
	TelegramChatID           string
	TelegramThreadID         string
	TelegramBotToken         string
	TelegramAPIBase          string
	HolmesURL                string
	HolmesTimeout            time.Duration
	DedupTTL                 time.Duration
	QueueMaxSize             int
	MinInvestigationInterval time.Duration
	RateLimitCooldown        time.Duration
	TelegramMinInterval      time.Duration
	TelegramMaxRetryAfter    time.Duration
	IgnoredAlertnames        map[string]bool
	MinSeverity              string
}

// ConfigFromEnv populates Config from standard holmes-alert-bridge env vars.
func ConfigFromEnv() Config {
	host := envx.String("HOST", "0.0.0.0")
	port := envx.Int("PORT", 8080)
	cluster := strings.TrimSpace(envx.String("CLUSTER_NAME", "nonprod"))
	if cluster == "" {
		cluster = "nonprod"
	}
	chatID := strings.TrimSpace(envx.String("TELEGRAM_CHAT_ID", "-1002344134363"))
	threadID := strings.TrimSpace(envx.String("TELEGRAM_THREAD_ID", "109"))
	botToken := strings.TrimSpace(envx.String("TELEGRAM_BOT_TOKEN", ""))
	tgBase := strings.TrimRight(envx.String("TELEGRAM_API_BASE", "https://api.telegram.org"), "/")
	holmesURL := strings.TrimSpace(envx.String("HOLMES_URL", "http://holmesgpt-holmes.holmesgpt.svc.cluster.local/api/chat"))

	holmesTimeoutSec := max(5, envx.Int("HOLMES_TIMEOUT_SEC", 90))
	dedupTTLSec := max(0, envx.Int("DEDUP_TTL_SEC", 1800))
	queueSize := max(1, envx.Int("QUEUE_MAXSIZE", 100))

	parseFloatSec := func(raw string, def float64, floor float64) time.Duration {
		raw = strings.TrimSpace(raw)
		val := def
		if raw != "" {
			if f, err := strconv.ParseFloat(raw, 64); err == nil {
				val = f
			}
		}
		if val < floor {
			val = floor
		}
		return time.Duration(val * float64(time.Second))
	}

	ignored := map[string]bool{
		"Watchdog":      true,
		"InfoInhibitor": true,
	}
	for _, extra := range envx.List("IGNORED_ALERTNAMES") {
		ignored[extra] = true
	}

	return Config{
		Host:                     host,
		Port:                     port,
		ClusterName:              cluster,
		TelegramChatID:           chatID,
		TelegramThreadID:         threadID,
		TelegramBotToken:         botToken,
		TelegramAPIBase:          tgBase,
		HolmesURL:                holmesURL,
		HolmesTimeout:            time.Duration(holmesTimeoutSec) * time.Second,
		DedupTTL:                 time.Duration(dedupTTLSec) * time.Second,
		QueueMaxSize:             queueSize,
		MinInvestigationInterval: parseFloatSec(envx.String("MIN_INVESTIGATION_INTERVAL_SEC", ""), 0, 0),
		RateLimitCooldown:        parseFloatSec(envx.String("RATE_LIMIT_COOLDOWN_SEC", ""), 120, 0),
		TelegramMinInterval:      parseFloatSec(envx.String("TELEGRAM_MIN_INTERVAL_SEC", ""), 0, 0),
		TelegramMaxRetryAfter:    parseFloatSec(envx.String("TELEGRAM_MAX_RETRY_AFTER_SEC", ""), 30, 1),
		IgnoredAlertnames:        ignored,
		MinSeverity:              strings.ToLower(strings.TrimSpace(envx.String("MIN_SEVERITY", ""))),
	}
}

// Job is one queued HolmesGPT investigation.
type Job struct {
	Source string
	Title  string
	Prompt string
}

// RateLimitError carries an optional Retry-After duration.
type RateLimitError struct {
	Msg        string
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string { return e.Msg }

// Bridge owns the webhook queue, dedup cache, rate limits, and Prometheus metrics.
type Bridge struct {
	cfg    Config
	client *http.Client
	now    func() time.Time

	mu               sync.Mutex
	webhooksReceived map[[2]string]int64
	investigations   map[[2]string]int64
	dedup            map[string]time.Time
	rateLimitedUntil time.Time
	lastHolmesCallAt time.Time
	tgMu             sync.Mutex
	lastTelegramSent time.Time

	queue       chan Job
	workerAlive atomic.Bool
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
	if client == nil {
		client = &http.Client{
			Timeout:   cfg.HolmesTimeout + 10*time.Second,
			Transport: httpx.PooledTransport(8, nil),
		}
	}
	return &Bridge{
		cfg:              cfg,
		client:           client,
		now:              time.Now,
		webhooksReceived: map[[2]string]int64{},
		investigations:   map[[2]string]int64{},
		dedup:            map[string]time.Time{},
		queue:            make(chan Job, cfg.QueueMaxSize),
	}
}

func (b *Bridge) incWebhook(source, outcome string) {
	b.mu.Lock()
	b.webhooksReceived[[2]string{source, outcome}]++
	b.mu.Unlock()
}

func (b *Bridge) incInvestigation(source, status string) {
	b.mu.Lock()
	b.investigations[[2]string{source, status}]++
	b.mu.Unlock()
}

func (b *Bridge) pruneDedupLocked(now time.Time) {
	for k, exp := range b.dedup {
		if !exp.After(now) {
			delete(b.dedup, k)
		}
	}
}

func (b *Bridge) isSeen(key string) bool {
	if b.cfg.DedupTTL <= 0 {
		return false
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneDedupLocked(now)
	exp, ok := b.dedup[key]
	return ok && exp.After(now)
}

func (b *Bridge) markSeen(keys []string) {
	if b.cfg.DedupTTL <= 0 || len(keys) == 0 {
		return
	}
	now := b.now()
	expAt := now.Add(b.cfg.DedupTTL)
	b.mu.Lock()
	b.pruneDedupLocked(now)
	for _, k := range keys {
		b.dedup[k] = expAt
	}
	b.mu.Unlock()
}

func (b *Bridge) rateLimitRemaining() time.Duration {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rateLimitedUntil.After(now) {
		return b.rateLimitedUntil.Sub(now)
	}
	return 0
}

func (b *Bridge) openRateLimitCooldown(retryAfter time.Duration) time.Duration {
	now := b.now()
	cooldown := b.cfg.RateLimitCooldown
	if retryAfter > 0 {
		maxCap := time.Duration(maxRateLimitCooldownSec * float64(time.Second))
		ra := min(retryAfter, maxCap)
		if ra > cooldown {
			cooldown = ra
		}
	}
	if cooldown > 0 {
		until := now.Add(cooldown)
		b.mu.Lock()
		if until.After(b.rateLimitedUntil) {
			b.rateLimitedUntil = until
		}
		b.mu.Unlock()
	}
	return cooldown
}

// RenderPrometheus renders the Prometheus exposition metrics text.
func (b *Bridge) RenderPrometheus() string {
	now := b.now()
	b.mu.Lock()
	wh := make(map[[2]string]int64, len(b.webhooksReceived))
	for k, v := range b.webhooksReceived {
		wh[k] = v
	}
	inv := make(map[[2]string]int64, len(b.investigations))
	for k, v := range b.investigations {
		inv[k] = v
	}
	b.pruneDedupLocked(now)
	dedupSize := len(b.dedup)
	var cooldownRem float64
	if b.rateLimitedUntil.After(now) {
		cooldownRem = b.rateLimitedUntil.Sub(now).Seconds()
	}
	b.mu.Unlock()

	lines := []string{
		"# HELP holmes_bridge_up 1 if holmes-alert-bridge HTTP server is running.",
		"# TYPE holmes_bridge_up gauge",
		"holmes_bridge_up 1",
		"# HELP holmes_bridge_queue_depth Current number of queued webhook investigations.",
		"# TYPE holmes_bridge_queue_depth gauge",
		fmt.Sprintf("holmes_bridge_queue_depth %d", len(b.queue)),
		"# HELP holmes_bridge_dedup_cache_size Number of active deduplication keys.",
		"# TYPE holmes_bridge_dedup_cache_size gauge",
		fmt.Sprintf("holmes_bridge_dedup_cache_size %d", dedupSize),
		"# HELP holmes_bridge_webhooks_received_total Total webhooks received by source and outcome.",
		"# TYPE holmes_bridge_webhooks_received_total counter",
	}

	whKeys := make([][2]string, 0, len(wh))
	for k := range wh {
		whKeys = append(whKeys, k)
	}
	sort.Slice(whKeys, func(i, j int) bool {
		if whKeys[i][0] != whKeys[j][0] {
			return whKeys[i][0] < whKeys[j][0]
		}
		return whKeys[i][1] < whKeys[j][1]
	})
	for _, k := range whKeys {
		lines = append(lines, fmt.Sprintf(`holmes_bridge_webhooks_received_total{source="%s",outcome="%s"} %d`, k[0], k[1], wh[k]))
	}

	lines = append(lines,
		"# HELP holmes_bridge_investigations_total Total HolmesGPT investigations by source and status.",
		"# TYPE holmes_bridge_investigations_total counter",
	)
	invKeys := make([][2]string, 0, len(inv))
	for k := range inv {
		invKeys = append(invKeys, k)
	}
	sort.Slice(invKeys, func(i, j int) bool {
		if invKeys[i][0] != invKeys[j][0] {
			return invKeys[i][0] < invKeys[j][0]
		}
		return invKeys[i][1] < invKeys[j][1]
	})
	for _, k := range invKeys {
		lines = append(lines, fmt.Sprintf(`holmes_bridge_investigations_total{source="%s",status="%s"} %d`, k[0], k[1], inv[k]))
	}

	lines = append(lines,
		"# HELP holmes_bridge_rate_limit_cooldown_remaining_seconds Remaining HolmesGPT 429 cooldown seconds.",
		"# TYPE holmes_bridge_rate_limit_cooldown_remaining_seconds gauge",
		fmt.Sprintf("holmes_bridge_rate_limit_cooldown_remaining_seconds %.3f", cooldownRem),
	)
	return strings.Join(lines, "\n") + "\n"
}

// FilterAlertmanagerPayload keeps firing non-ignored alerts meeting MIN_SEVERITY.
func FilterAlertmanagerPayload(payload map[string]any, ignored map[string]bool, minSeverity string) []map[string]any {
	rawAlerts, ok := payload["alerts"].([]any)
	if !ok {
		return nil
	}
	topStatus, _ := payload["status"].(string)
	if topStatus == "" {
		topStatus = "firing"
	}
	var kept []map[string]any
	for _, item := range rawAlerts {
		alert, ok := item.(map[string]any)
		if !ok {
			continue
		}
		status, _ := alert["status"].(string)
		if status == "" {
			status = topStatus
		}
		if strings.EqualFold(status, "resolved") {
			continue
		}
		labels, _ := alert["labels"].(map[string]any)
		alertname := strings.TrimSpace(strVal(labels["alertname"]))
		severity := strings.ToLower(strings.TrimSpace(strVal(labels["severity"])))
		if alertname == "" || ignored[alertname] || severity == "info" {
			continue
		}
		if minRank, hasMin := severityRank[minSeverity]; hasMin {
			if severityRank[severity] < minRank {
				continue
			}
		}
		kept = append(kept, alert)
	}
	return kept
}

// FilterFluxPayload drops severity=info or empty Flux Notification events.
func FilterFluxPayload(payload map[string]any) bool {
	if payload == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(strVal(payload["severity"])), "info") {
		return false
	}
	involved, _ := payload["involvedObject"].(map[string]any)
	kind := strings.TrimSpace(strVal(involved["kind"]))
	name := strings.TrimSpace(strVal(involved["name"]))
	msg := strings.TrimSpace(strVal(payload["message"]))
	return kind != "" || name != "" || msg != ""
}

// AlertmanagerDedupKey returns fingerprint or canonical sorted-labels hash key.
func AlertmanagerDedupKey(alert map[string]any) string {
	if fp := strings.TrimSpace(strVal(alert["fingerprint"])); fp != "" {
		return "am:fp:" + fp
	}
	labels, _ := alert["labels"].(map[string]any)
	strMap := make(map[string]string, len(labels))
	for k, v := range labels {
		strMap[k] = strVal(v)
	}
	canon, _ := json.Marshal(strMap) // Go encoding/json sorts map keys deterministically
	sum := sha256.Sum256(canon)
	return fmt.Sprintf("am:labels:%s:%s", strVal(labels["alertname"]), hex.EncodeToString(sum[:])[:16])
}

// FluxDedupKey returns flux:<kind>:<ns>:<name>:<reason>.
func FluxDedupKey(ev map[string]any) string {
	involved, _ := ev["involvedObject"].(map[string]any)
	return fmt.Sprintf("flux:%s:%s:%s:%s",
		strVal(involved["kind"]),
		strVal(involved["namespace"]),
		strVal(involved["name"]),
		strVal(ev["reason"]),
	)
}

var (
	privKeyRE  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	authHdrRE  = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	dsnPassRE  = regexp.MustCompile(`(?i)(postgres(?:ql)?|mysql|redis|amqp|mongodb(?:\+srv)?)://([^:\s/@]+):([^@\s/]+)@`)
	jwtRE      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	awsKeyRE   = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	kvDoubleRE = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?key|secret[_-]?key|bot[_-]?token|client[_-]?secret|auth[_-]?token)\b(\s*[:=]\s*)"[^"\s,;}{]{4,}"`)
	kvSingleRE = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?key|secret[_-]?key|bot[_-]?token|client[_-]?secret|auth[_-]?token)\b(\s*[:=]\s*)'[^'\s,;}{]{4,}'`)
	kvBareRE   = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?key|secret[_-]?key|bot[_-]?token|client[_-]?secret|auth[_-]?token)\b(\s*[:=]\s*)[^\s'",;}{]{4,}`)
)

// RedactSensitiveText scrubs credentials, tokens, private keys, and DSN passwords.
func RedactSensitiveText(text string) string {
	s := privKeyRE.ReplaceAllString(text, "[REDACTED_PRIVATE_KEY]")
	s = authHdrRE.ReplaceAllString(s, "$1 [REDACTED]")
	s = dsnPassRE.ReplaceAllString(s, "$1://$2:[REDACTED]@")
	s = jwtRE.ReplaceAllString(s, "[REDACTED_JWT]")
	s = awsKeyRE.ReplaceAllString(s, "[REDACTED_AWS_KEY]")
	s = kvDoubleRE.ReplaceAllString(s, `$1$2"[REDACTED]"`)
	s = kvSingleRE.ReplaceAllString(s, `$1$2'[REDACTED]'`)
	s = kvBareRE.ReplaceAllString(s, `$1$2[REDACTED]`)
	return s
}

var responseFormatInstructions = []string{
	"",
	"Format your response concisely (< 2500 chars, NO Markdown tables) with these 4 exact sections:",
	"1. Root Cause Analysis (RCA) (include 6-layer taxonomy classification)",
	"2. Suspected Commit / Live Drift",
	"3. Matched Runbook Section",
	"4. Suggested Manual Rollback Commands (use fenced code blocks; e.g., flux suspend, helm rollback, kubectl rollout undo, git revert)",
}

// BuildAlertmanagerPrompt builds the read-only investigation prompt for Alertmanager alerts.
func BuildAlertmanagerPrompt(alerts []map[string]any, cluster string) string {
	lines := []string{
		"Cluster: " + cluster,
		"Source: Alertmanager Firing Alert(s)",
		"",
		"Investigate the firing alert(s) below using strictly READ-ONLY tools:",
		"1) Lookup the alert(s) in `passiontech/runbook` (`lookup_alert_runbook` / `search_runbook`).",
		"2) Query `passiontech/drift_sentinel` (`/drift` and `/diff-twin`) for live 3-way GitOps drift and recent commits.",
		"3) Inspect relevant Kubernetes events, pod status/logs (`kubernetes/core`, `kubernetes/logs`) and Prometheus metrics (`prometheus/metrics`).",
		"4) NEVER execute or propose autonomous mutations. Provide human-in-the-loop manual rollback commands only.",
		"",
		"Alerts:",
	}
	for i, a := range alerts[:min(5, len(alerts))] {
		labels, _ := a["labels"].(map[string]any)
		ann, _ := a["annotations"].(map[string]any)
		lines = append(lines, fmt.Sprintf(
			"- [%d] alertname=%s severity=%s namespace=%s pod=%s node=%s summary=%s description=%s",
			i+1,
			strOr(labels["alertname"], "?"),
			strOr(labels["severity"], "?"),
			strOr(labels["namespace"], "-"),
			strOr(labels["pod"], "-"),
			strOr(labels["node"], "-"),
			strVal(ann["summary"]),
			strVal(ann["description"]),
		))
	}
	lines = append(lines, responseFormatInstructions...)
	return strings.Join(lines, "\n")
}

// BuildFluxPrompt builds the read-only investigation prompt for Flux events.
func BuildFluxPrompt(ev map[string]any, cluster string) string {
	involved, _ := ev["involvedObject"].(map[string]any)
	meta, _ := ev["metadata"].(map[string]any)
	rev := strings.TrimSpace(strVal(meta["revision"]))
	if rev == "" {
		rev = strings.TrimSpace(strVal(ev["revision"]))
	}
	if rev == "" {
		rev = "unknown"
	}
	lines := []string{
		"Cluster: " + cluster,
		"Source: Flux Notification Controller Event",
		fmt.Sprintf("Resource: %s/%s/%s", strOr(involved["kind"], "?"), strOr(involved["namespace"], "-"), strOr(involved["name"], "?")),
		"Severity: " + strOr(ev["severity"], "error"),
		"Reason: " + strOr(ev["reason"], "?"),
		"Revision: " + rev,
		"Message: " + strings.TrimSpace(strVal(ev["message"])),
		"",
		"Investigate this Flux reconciliation failure using strictly READ-ONLY tools:",
		"1) Search `passiontech/runbook` (`search_runbook` / `lookup_alert_runbook`).",
		"2) Query `passiontech/drift_sentinel` (`/drift` and `/diff-twin`) for live 3-way GitOps drift and recent commit blast-radius.",
		"3) Inspect Kustomization/HelmRelease events, controller logs, and affected workloads (`kubernetes/core`, `kubernetes/logs`).",
		"4) NEVER execute or propose autonomous mutations. Provide human-in-the-loop manual rollback commands only.",
	}
	lines = append(lines, responseFormatInstructions...)
	return strings.Join(lines, "\n")
}

var rateLimitBodyRE = regexp.MustCompile(`(?i)(?:(?:http|status|code|error)[\s:=]+429\b|\b429\s+too\s+many|ratelimiterror|rate[\s_-]*limit(?:ed|ing)?|too\s+many\s+requests)`)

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

func (b *Bridge) callHolmes(ctx context.Context, prompt string) (string, error) {
	payload, _ := json.Marshal(map[string]string{"ask": prompt})
	reqCtx, cancel := context.WithTimeout(ctx, b.cfg.HolmesTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, b.cfg.HolmesURL, bytes.NewReader(payload))
	if err != nil {
		return "", httpx.StripURLError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		return "", httpx.StripURLError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _, err := httpx.ReadBounded(resp.Body, 4<<20)
	if err != nil {
		return "", err
	}
	text := string(raw)
	if resp.StatusCode >= 400 {
		ra := parseRetryAfterHeader(resp.Header, b.now())
		detail := fmt.Sprintf("HTTP %d: %s", resp.StatusCode, truncateRunes(text, 200))
		if resp.StatusCode == http.StatusTooManyRequests || rateLimitBodyRE.MatchString(text) {
			return "", &RateLimitError{Msg: detail, RetryAfter: ra}
		}
		return "", errors.New(detail)
	}
	var parsed struct {
		Analysis string `json:"analysis"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", err
	}
	analysis := strings.TrimSpace(parsed.Analysis)
	if analysis == "" {
		return "", errors.New("holmes response missing non-empty 'analysis'")
	}
	return analysis, nil
}

// UTF16Len returns the number of UTF-16 code units (Telegram Bot API length limit).
func UTF16Len(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

func truncatePrefixUTF16(text string, maxUnits int, suffix string) string {
	if maxUnits <= 0 {
		return ""
	}
	if UTF16Len(text) <= maxUnits {
		return text
	}
	sufUnits := UTF16Len(suffix)
	if sufUnits >= maxUnits {
		return ""
	}
	target := maxUnits - sufUnits
	runes := []rune(text)
	lo, hi := 0, len(runes)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if UTF16Len(string(runes[:mid])) <= target {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return string(runes[:lo]) + suffix
}

var (
	headingMDRE = regexp.MustCompile(`^\s{0,3}#{1,6}\s+(.+?)\s*$`)
	sectionMDRE = regexp.MustCompile(`^\s*(?:(?:#{1,6}\s*|\*\*)?(\d+)\.\s*(.+?)(?:\*\*)?:?\s*|\*\*(\d+\.\s*.+?)\*\*:?\s*)$`)
	bulletMDRE  = regexp.MustCompile(`^\s*[-*]\s+(.*)$`)
	quoteMDRE   = regexp.MustCompile(`^\s*>\s?(.*)$`)
	hrMDRE      = regexp.MustCompile(`^\s*(?:[-*_]\s*){3,}$`)
	tableSepRE  = regexp.MustCompile(`^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$`)
)

func sectionIcon(heading string) string {
	low := strings.ToLower(heading)
	for _, pair := range [][2]string{
		{"root cause", "🔍"},
		{"suspected commit", "🧬"},
		{"live drift", "🧬"},
		{"runbook", "📖"},
		{"rollback", "🛠"},
		{"manual check", "🛠"},
	} {
		if strings.Contains(low, pair[0]) {
			return pair[1]
		}
	}
	return "▸"
}

func isWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func inlineMDToHTML(line string, allowBold bool) string {
	var out strings.Builder
	for i := 0; i < len(line); {
		switch line[i] {
		case '`':
			if end := strings.IndexByte(line[i+1:], '`'); end >= 0 {
				code := line[i+1 : i+1+end]
				out.WriteString("<code>")
				out.WriteString(html.EscapeString(code))
				out.WriteString("</code>")
				i += end + 2
				continue
			}
		case '[':
			if closeBr := strings.IndexByte(line[i+1:], ']'); closeBr >= 0 {
				afterBr := i + 1 + closeBr + 1
				if afterBr < len(line) && line[afterBr] == '(' {
					if closePar := strings.IndexByte(line[afterBr+1:], ')'); closePar >= 0 {
						linkURL := line[afterBr+1 : afterBr+1+closePar]
						if (strings.HasPrefix(linkURL, "http://") || strings.HasPrefix(linkURL, "https://")) && !strings.ContainsAny(linkURL, " \t\n") {
							linkText := line[i+1 : i+1+closeBr]
							out.WriteString(`<a href="` + html.EscapeString(linkURL) + `">` + html.EscapeString(linkText) + `</a>`)
							i = afterBr + 1 + closePar + 1
							continue
						}
					}
				}
			}
		case '*':
			if i+1 < len(line) && line[i+1] == '*' {
				if end := strings.Index(line[i+2:], "**"); end >= 0 {
					inner := html.EscapeString(line[i+2 : i+2+end])
					if allowBold {
						out.WriteString("<b>" + inner + "</b>")
					} else {
						out.WriteString(inner)
					}
					i += end + 4
					continue
				}
			} else if i == 0 || !isWordChar(line[i-1]) {
				if end := strings.IndexByte(line[i+1:], '*'); end > 0 {
					after := i + 1 + end + 1
					if after >= len(line) || !isWordChar(line[after]) {
						inner := html.EscapeString(line[i+1 : i+1+end])
						out.WriteString("<i>" + inner + "</i>")
						i = after
						continue
					}
				}
			}
		}
		// Copy one rune
		out.WriteString(html.EscapeString(line[i : i+1]))
		i++
	}
	return out.String()
}

func markdownProseToHTML(block string) string {
	var out []string
	var quoteBuf []string
	flushQuote := func() {
		if len(quoteBuf) > 0 {
			out = append(out, "<blockquote>"+strings.Join(quoteBuf, "\n")+"</blockquote>")
			quoteBuf = nil
		}
	}

	for _, line := range strings.Split(block, "\n") {
		if q := quoteMDRE.FindStringSubmatch(line); q != nil {
			quoteBuf = append(quoteBuf, inlineMDToHTML(q[1], true))
			continue
		}
		flushQuote()
		if tableSepRE.MatchString(line) {
			continue
		}
		if sec := sectionMDRE.FindStringSubmatch(line); sec != nil {
			titleTxt := sec[3]
			if sec[1] != "" && sec[2] != "" {
				titleTxt = sec[1] + ". " + sec[2]
			}
			if len(out) > 0 && out[len(out)-1] != "" {
				out = append(out, "")
			}
			out = append(out, sectionIcon(titleTxt)+" <b>"+inlineMDToHTML(titleTxt, false)+"</b>")
			continue
		}
		if h := headingMDRE.FindStringSubmatch(line); h != nil {
			if len(out) > 0 && out[len(out)-1] != "" {
				out = append(out, "")
			}
			out = append(out, sectionIcon(h[1])+" <b>"+inlineMDToHTML(h[1], false)+"</b>")
			continue
		}
		if b := bulletMDRE.FindStringSubmatch(line); b != nil {
			out = append(out, "• "+inlineMDToHTML(b[1], true))
			continue
		}
		if hrMDRE.MatchString(line) {
			out = append(out, "───────────────")
			continue
		}
		stripped := strings.TrimSpace(line)
		if strings.HasPrefix(stripped, "|") && strings.HasSuffix(stripped, "|") && strings.Count(stripped, "|") >= 2 {
			rawCells := strings.Split(strings.Trim(stripped, "|"), "|")
			var cells []string
			for _, c := range rawCells {
				if ct := strings.TrimSpace(c); ct != "" {
					cells = append(cells, inlineMDToHTML(ct, true))
				}
			}
			if len(cells) > 0 {
				out = append(out, "• "+strings.Join(cells, " · "))
				continue
			}
		}
		out = append(out, inlineMDToHTML(line, true))
	}
	flushQuote()
	return strings.Join(out, "\n")
}

// MarkdownToTelegramHTML converts HolmesGPT Markdown analysis into Telegram HTML.
func MarkdownToTelegramHTML(text string) string {
	lines := strings.Split(text, "\n")
	var out []string
	var proseBuf, codeBuf []string
	inCode := false

	flushProse := func() {
		if len(proseBuf) > 0 {
			out = append(out, markdownProseToHTML(strings.Join(proseBuf, "\n")))
			proseBuf = nil
		}
	}

	for _, line := range lines {
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), "```") {
			if inCode {
				out = append(out, "<pre><code>"+html.EscapeString(strings.Join(codeBuf, "\n"))+"</code></pre>")
				codeBuf = nil
				inCode = false
			} else {
				flushProse()
				inCode = true
			}
			continue
		}
		if inCode {
			codeBuf = append(codeBuf, line)
		} else {
			proseBuf = append(proseBuf, line)
		}
	}
	if inCode {
		out = append(out, "<pre><code>"+html.EscapeString(strings.Join(codeBuf, "\n"))+"</code></pre>")
	} else {
		flushProse()
	}
	return strings.Join(out, "\n")
}

// FormatTelegramHTML formats header + Markdown->HTML body bounded to 4096 UTF-16 code units.
func FormatTelegramHTML(title, cluster, body string, fallback bool) string {
	icon := "🤖"
	if fallback {
		icon = "⚠️"
	}
	c := strings.TrimSpace(cluster)
	if c == "" {
		c = "unknown"
	}
	safeCluster := truncatePrefixUTF16(c, clusterMaxUTF16, "...")
	safeTitle := truncatePrefixUTF16(strings.TrimSpace(title), titleMaxUTF16, "...")
	mkHeader := func(t string) string {
		return fmt.Sprintf("%s <b>HolmesGPT SRE</b> · <b>[%s]</b>\n📌 <b>%s</b>",
			icon, html.EscapeString(safeCluster), html.EscapeString(t))
	}

	header := mkHeader(safeTitle)
	rawBody := strings.TrimSpace(body)
	rendered := MarkdownToTelegramHTML(rawBody)
	full := header + "\n\n" + rendered
	if UTF16Len(full) <= telegramMaxUTF16 {
		return full
	}

	prefix := header + "\n\n"
	const suffix = "\n…"
	if UTF16Len(prefix)+UTF16Len(suffix) >= telegramMaxUTF16 {
		safeTitle = truncatePrefixUTF16(safeTitle, 40, "...")
		prefix = mkHeader(safeTitle) + "\n\n"
		if UTF16Len(prefix)+UTF16Len(suffix) >= telegramMaxUTF16 {
			return truncatePrefixUTF16(icon+" HolmesGPT SRE — alert", telegramMaxUTF16, "")
		}
	}

	runes := []rune(rawBody)
	lo, hi := 0, len(runes)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		cand := prefix + MarkdownToTelegramHTML(string(runes[:mid])) + suffix
		if UTF16Len(cand) <= telegramMaxUTF16 {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return prefix + MarkdownToTelegramHTML(string(runes[:lo])) + suffix
}

// FormatTelegramPlain formats plain-text fallback bounded to 4096 UTF-16 code units.
func FormatTelegramPlain(title, cluster, body string, fallback bool) string {
	icon := "🤖"
	if fallback {
		icon = "⚠️"
	}
	c := strings.TrimSpace(cluster)
	if c == "" {
		c = "unknown"
	}
	safeCluster := truncatePrefixUTF16(c, clusterMaxUTF16, "...")
	safeTitle := truncatePrefixUTF16(strings.TrimSpace(title), titleMaxUTF16, "...")
	header := fmt.Sprintf("%s HolmesGPT SRE · [%s]\n📌 %s\n\n", icon, safeCluster, safeTitle)
	rawBody := strings.TrimSpace(body)
	if UTF16Len(header+rawBody) <= telegramMaxUTF16 {
		return header + rawBody
	}
	budget := telegramMaxUTF16 - UTF16Len(header)
	return header + truncatePrefixUTF16(rawBody, budget, "...")
}

func (b *Bridge) paceTelegram() {
	if b.cfg.TelegramMinInterval <= 0 {
		return
	}
	b.tgMu.Lock()
	defer b.tgMu.Unlock()
	now := b.now()
	if !b.lastTelegramSent.IsZero() {
		if wait := b.cfg.TelegramMinInterval - now.Sub(b.lastTelegramSent); wait > 0 {
			time.Sleep(wait)
		}
	}
	b.lastTelegramSent = b.now()
}

func (b *Bridge) extractTelegramRetryAfter(hdr http.Header, body []byte) time.Duration {
	var ra time.Duration
	var parsed struct {
		Parameters struct {
			RetryAfter *float64 `json:"retry_after"`
		} `json:"parameters"`
	}
	if json.Unmarshal(body, &parsed) == nil && parsed.Parameters.RetryAfter != nil && *parsed.Parameters.RetryAfter >= 0 {
		ra = time.Duration(*parsed.Parameters.RetryAfter * float64(time.Second))
	}
	if ra <= 0 {
		ra = parseRetryAfterHeader(hdr, b.now())
	}
	if ra <= 0 {
		ra = 5 * time.Second
	}
	return min(ra, b.cfg.TelegramMaxRetryAfter)
}

func (b *Bridge) sendTelegramMessage(ctx context.Context, text, parseMode string) error {
	if b.cfg.TelegramBotToken == "" {
		return errors.New("TELEGRAM_BOT_TOKEN is empty")
	}
	payload := map[string]any{
		"chat_id":                  b.cfg.TelegramChatID,
		"text":                     text,
		"disable_web_page_preview": true,
	}
	if parseMode != "" {
		payload["parse_mode"] = parseMode
	}
	if b.cfg.TelegramThreadID != "" {
		if tid, err := strconv.ParseInt(b.cfg.TelegramThreadID, 10, 64); err == nil {
			payload["message_thread_id"] = tid
		} else {
			payload["message_thread_id"] = b.cfg.TelegramThreadID
		}
	}
	raw, _ := json.Marshal(payload)
	url := b.cfg.TelegramAPIBase + "/bot" + b.cfg.TelegramBotToken + "/sendMessage"

	for attempt := range 2 {
		b.paceTelegram()
		reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(raw))
		if err != nil {
			cancel()
			return httpx.StripURLError(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := b.client.Do(req)
		if err != nil {
			cancel()
			return httpx.StripURLError(err)
		}
		body, _, _ := httpx.ReadBounded(resp.Body, 4096)
		_ = resp.Body.Close()
		cancel()

		if resp.StatusCode == http.StatusTooManyRequests {
			ra := b.extractTelegramRetryAfter(resp.Header, body)
			if attempt == 0 {
				select {
				case <-time.After(ra):
					continue
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return &RateLimitError{Msg: "telegram HTTP 429: " + truncateRunes(string(body), 200), RetryAfter: ra}
		}
		if resp.StatusCode >= 400 {
			return fmt.Errorf("telegram HTTP %d: %s", resp.StatusCode, truncateRunes(string(body), 200))
		}
		return nil
	}
	return nil
}

// ProcessJob investigates a queued webhook job via HolmesGPT and sends Telegram RCA.
func (b *Bridge) ProcessJob(ctx context.Context, job Job) {
	if rem := b.rateLimitRemaining(); rem > 0 {
		b.incInvestigation(job.Source, "rate_limited")
		return
	}

	if b.cfg.MinInvestigationInterval > 0 {
		b.mu.Lock()
		lastCall := b.lastHolmesCallAt
		b.mu.Unlock()
		if !lastCall.IsZero() {
			if wait := b.cfg.MinInvestigationInterval - b.now().Sub(lastCall); wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
					return
				}
			}
		}
		if rem := b.rateLimitRemaining(); rem > 0 {
			b.incInvestigation(job.Source, "rate_limited")
			return
		}
	}

	analysis, err := b.callHolmes(ctx, RedactSensitiveText(job.Prompt))
	b.mu.Lock()
	b.lastHolmesCallAt = b.now()
	b.mu.Unlock()

	if err != nil {
		var rlErr *RateLimitError
		if errors.As(err, &rlErr) {
			_ = b.openRateLimitCooldown(rlErr.RetryAfter)
			b.incInvestigation(job.Source, "rate_limited")
			return
		}
		b.incInvestigation(job.Source, "error")
		fallbackBody := fmt.Sprintf(
			"> HolmesGPT triage unavailable (`%v`)\n> Direct alert was preserved.\n\n### Quick Manual Checks\n```\nflux get ks,hr -A\nkubectl get events -A --sort-by=.lastTimestamp | tail -n 30\n```",
			err,
		)
		if terr := b.sendTelegramMessage(ctx, FormatTelegramHTML(job.Title, b.cfg.ClusterName, fallbackBody, true), "HTML"); terr != nil {
			var tgRL *RateLimitError
			if !errors.As(terr, &tgRL) {
				_ = b.sendTelegramMessage(ctx, FormatTelegramPlain(job.Title, b.cfg.ClusterName, fallbackBody, true), "")
			}
		}
		return
	}

	htmlMsg := FormatTelegramHTML(job.Title, b.cfg.ClusterName, analysis, false)
	if terr := b.sendTelegramMessage(ctx, htmlMsg, "HTML"); terr != nil {
		var tgRL *RateLimitError
		if errors.As(terr, &tgRL) {
			b.incInvestigation(job.Source, "telegram_error")
			return
		}
		plainMsg := FormatTelegramPlain(job.Title, b.cfg.ClusterName, analysis, false)
		if perr := b.sendTelegramMessage(ctx, plainMsg, ""); perr != nil {
			b.incInvestigation(job.Source, "telegram_error")
			return
		}
	}
	b.incInvestigation(job.Source, "ok")
}

// ServeMux returns the HTTP handler for /healthz, /readyz, /metrics,
// /webhook/alertmanager, and /webhook/flux.
func (b *Bridge) ServeMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if b.workerAlive.Load() && b.cfg.HolmesURL != "" && b.cfg.TelegramBotToken != "" {
			_, _ = w.Write([]byte("ready\n"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(b.RenderPrometheus()))
	})
	mux.HandleFunc("POST /webhook/alertmanager", func(w http.ResponseWriter, r *http.Request) {
		b.handleWebhook(w, r, "alertmanager")
	})
	mux.HandleFunc("POST /webhook/flux", func(w http.ResponseWriter, r *http.Request) {
		b.handleWebhook(w, r, "flux")
	})
	return mux
}

func writeJSONStatus(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func (b *Bridge) handleWebhook(w http.ResponseWriter, r *http.Request, source string) {
	r.Body = http.MaxBytesReader(w, r.Body, defaultMaxBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		b.incWebhook(source, "invalid")
		writeJSONStatus(w, http.StatusBadRequest, `{"error":"invalid request body"}`+"\n")
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		b.incWebhook(source, "invalid")
		writeJSONStatus(w, http.StatusBadRequest, `{"error":"JSON body must be an object"}`+"\n")
		return
	}

	var job Job
	var freshKeys []string
	if source == "alertmanager" {
		kept := FilterAlertmanagerPayload(payload, b.cfg.IgnoredAlertnames, b.cfg.MinSeverity)
		if len(kept) == 0 {
			b.incWebhook(source, "filtered")
			writeJSONStatus(w, http.StatusAccepted, `{"status":"filtered"}`+"\n")
			return
		}
		var fresh []map[string]any
		seenBatch := map[string]bool{}
		nameSet := map[string]bool{}
		for _, a := range kept {
			k := AlertmanagerDedupKey(a)
			if seenBatch[k] || b.isSeen(k) {
				continue
			}
			seenBatch[k] = true
			fresh = append(fresh, a)
			freshKeys = append(freshKeys, k)
			labels, _ := a["labels"].(map[string]any)
			nameSet[strOr(labels["alertname"], "?")] = true
		}
		if len(fresh) == 0 {
			b.incWebhook(source, "deduplicated")
			writeJSONStatus(w, http.StatusAccepted, `{"status":"deduplicated"}`+"\n")
			return
		}
		names := make([]string, 0, len(nameSet))
		for n := range nameSet {
			names = append(names, n)
		}
		sort.Strings(names)
		job = Job{
			Source: "alertmanager",
			Title:  "Alert: " + strings.Join(names, ", "),
			Prompt: BuildAlertmanagerPrompt(fresh, b.cfg.ClusterName),
		}
	} else {
		if !FilterFluxPayload(payload) {
			b.incWebhook(source, "filtered")
			writeJSONStatus(w, http.StatusAccepted, `{"status":"filtered"}`+"\n")
			return
		}
		k := FluxDedupKey(payload)
		if b.isSeen(k) {
			b.incWebhook(source, "deduplicated")
			writeJSONStatus(w, http.StatusAccepted, `{"status":"deduplicated"}`+"\n")
			return
		}
		freshKeys = []string{k}
		involved, _ := payload["involvedObject"].(map[string]any)
		job = Job{
			Source: "flux",
			Title:  fmt.Sprintf("Flux %s/%s/%s", strOr(involved["kind"], "?"), strOr(involved["namespace"], "-"), strOr(involved["name"], "?")),
			Prompt: BuildFluxPrompt(payload, b.cfg.ClusterName),
		}
	}

	select {
	case b.queue <- job:
		b.markSeen(freshKeys)
		b.incWebhook(source, "queued")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"queued"}`+"\n")
	default:
		b.incWebhook(source, "dropped_queue_full")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"dropped_queue_full"}`+"\n")
	}
}

// StartWorker runs the background investigation worker until ctx is cancelled.
func (b *Bridge) StartWorker(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	b.workerAlive.Store(true)
	go func() {
		defer func() {
			b.workerAlive.Store(false)
			close(done)
		}()
		for {
			select {
			case <-ctx.Done():
				return
			case job := <-b.queue:
				b.ProcessJob(ctx, job)
			}
		}
	}()
	return done
}

// Run starts the worker and HTTP server until ctx is cancelled.
func Run(ctx context.Context, cfg Config) error {
	b := New(cfg, nil)
	workerDone := b.StartWorker(ctx)

	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	srv, err := httpx.New(addr, b.ServeMux(), httpx.Opts{})
	if err != nil {
		return fmt.Errorf("holmesgpt-bridge listen %s: %w", addr, err)
	}
	serveCh := srv.Serve()

	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), httpx.DefaultShutdownBudget)
		defer cancel()
		_ = srv.Shutdown(sctx)
		<-workerDone
		return nil
	case err := <-serveCh:
		return err
	}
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

func truncateRunes(s string, maxChars int) string {
	r := []rune(s)
	if len(r) <= maxChars {
		return s
	}
	return string(r[:maxChars])
}
