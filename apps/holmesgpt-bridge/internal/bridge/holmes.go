// holmes.go — HolmesGPT /api/chat client, 429 cooldown circuit breaker, and
// queued investigation worker processing.
package bridge

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/holmesgpt-bridge/internal/runbook"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

const (
	maxRateLimitCooldownSec = 3600.0
	telegramFailureCooldown = 60 * time.Second
)

func (b *Bridge) activeRateLimit() (time.Duration, time.Time) {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rateLimitedUntil.After(now) {
		return b.rateLimitedUntil.Sub(now), b.rateLimitedUntil
	}
	return 0, time.Time{}
}

func (b *Bridge) openRateLimitCooldown(retryAfter time.Duration) (time.Duration, time.Time) {
	now := b.now()
	cooldown := b.cfg.RateLimitCooldown
	if retryAfter > 0 {
		maxCap := time.Duration(maxRateLimitCooldownSec * float64(time.Second))
		ra := min(retryAfter, maxCap)
		if ra > cooldown {
			cooldown = ra
		}
	}
	var until time.Time
	if cooldown > 0 {
		until = now.Add(cooldown)
		b.mu.Lock()
		if until.After(b.rateLimitedUntil) {
			b.rateLimitedUntil = until
		}
		until = b.rateLimitedUntil
		b.mu.Unlock()
	} else {
		b.mu.Lock()
		if b.rateLimitedUntil.After(now) {
			until = b.rateLimitedUntil
		}
		b.mu.Unlock()
	}
	return cooldown, until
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
	resp, err := b.client.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		return "", httpx.StripURLError(err)
	}
	defer httpx.DrainAndClose(resp.Body, 64<<10)
	raw, truncated, err := httpx.ReadBounded(resp.Body, 4<<20)
	if err != nil {
		return "", err
	}
	text := string(raw)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		ra := parseRetryAfterHeader(resp.Header, b.now())
		detail := fmt.Sprintf("HTTP %d: %s", resp.StatusCode, truncateRunes(RedactSensitiveText(text), 200))
		if resp.StatusCode == http.StatusTooManyRequests || httpx.IsRateLimitMessage(text) {
			return "", &RateLimitError{Msg: detail, RetryAfter: ra}
		}
		return "", errors.New(detail)
	}
	if truncated {
		return "", fmt.Errorf("holmes response exceeds max size (%d bytes)", 4<<20)
	}
	var parsed struct {
		Analysis string `json:"analysis"`
	}
	if err := json.Unmarshal(raw, &parsed, json.MatchCaseInsensitiveNames(true)); err != nil {
		return "", err
	}
	analysis := strings.TrimSpace(parsed.Analysis)
	if analysis == "" {
		return "", errors.New("holmes response missing non-empty 'analysis'")
	}
	return analysis, nil
}

func (b *Bridge) telegramDeliveryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	grace := b.shutdownDrainBudget
	if grace <= 0 {
		grace = defaultTelegramDeliveryGrace
	}
	if ctx.Err() == nil {
		return withShutdownGrace(ctx, grace)
	}
	return context.WithTimeout(context.WithoutCancel(ctx), grace)
}

func (b *Bridge) shortenJobDedupForTelegramFailure(job Job) {
	if b.cfg.DedupTTL <= 0 {
		return
	}
	cooldown := min(telegramFailureCooldown, b.cfg.DedupTTL)
	b.shortenJobDedup(job, b.now().Add(cooldown))
}

func (b *Bridge) handleTelegramFailure(ctx context.Context, job Job, logMsg string, err error) {
	if ctx.Err() != nil {
		b.rollbackJobDedup(job)
	} else {
		b.shortenJobDedupForTelegramFailure(job)
	}
	b.incInvestigation(job.Source, "telegram_error")
	logx.For("holmesgpt-bridge").Warn(logMsg,
		"source", job.Source,
		"title", job.Title,
		"error", RedactSensitiveText(err.Error()),
	)
}

func jobAlertNames(job Job) []string {
	var names []string
	add := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" || s == "?" {
			return
		}
		for _, existing := range names {
			if existing == s {
				return
			}
		}
		names = append(names, s)
	}
	for _, n := range job.AlertNames {
		add(n)
	}
	if len(names) > 0 {
		return names
	}
	if rest, ok := strings.CutPrefix(strings.TrimSpace(job.Title), "Alert:"); ok {
		for _, part := range strings.Split(rest, ",") {
			add(part)
		}
	}
	if len(names) == 0 && job.FallbackSummary != "" {
		if _, after, ok := strings.Cut(job.FallbackSummary, "alertname="); ok {
			fields := strings.Fields(after)
			if len(fields) > 0 {
				add(fields[0])
			}
		}
	}
	return names
}

func isRunbookMiss(out string) bool {
	trimmed := strings.TrimSpace(out)
	return trimmed == "" ||
		strings.HasPrefix(trimmed, "No runbook entry found") ||
		strings.HasPrefix(trimmed, "Error:")
}

// lookupOfflineRunbook performs a best-effort bounded offline runbook lookup
// (<=500ms budget, bounded concurrency semaphore, single cached parse across
// candidate alert names, <=1200 chars redacted) for Telegram fallback messages
// when HolmesGPT is unavailable. Errors, misses, or timeouts return "".
func (b *Bridge) lookupOfflineRunbook(ctx context.Context, job Job) string {
	rbPath := strings.TrimSpace(b.cfg.RunbookPath)
	if rbPath == "" {
		return ""
	}
	candidates := jobAlertNames(job)
	if len(candidates) == 0 {
		return ""
	}
	if len(candidates) > 3 {
		candidates = candidates[:3]
	}

	budget := b.offlineRunbookTimeout
	if budget <= 0 {
		budget = defaultOfflineRunbookTimeout
	}
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return ""
		}
		if half := rem / 2; half < budget {
			budget = half
		}
		if budget <= 0 {
			return ""
		}
	}

	if b.runbookSem != nil {
		select {
		case b.runbookSem <- struct{}{}:
		default:
			logx.For("holmesgpt-bridge").Warn("offline runbook lookup concurrency cap reached; skipping lookup",
				"source", job.Source,
				"title", job.Title,
			)
			return ""
		}
	}

	lookupFn := b.runbookLookupFn
	lookupCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	resCh := make(chan string, 1)
	go func() {
		if b.runbookSem != nil {
			defer func() { <-b.runbookSem }()
		}
		if lookupFn == nil {
			out, err := runbook.LookupAlertNames(rbPath, candidates)
			if err != nil || isRunbookMiss(out) {
				resCh <- ""
				return
			}
			resCh <- out
			return
		}
		for _, name := range candidates {
			if lookupCtx.Err() != nil {
				resCh <- ""
				return
			}
			out, err := lookupFn(rbPath, name)
			if err != nil || isRunbookMiss(out) {
				continue
			}
			resCh <- out
			return
		}
		resCh <- ""
	}()

	select {
	case out := <-resCh:
		if isRunbookMiss(out) {
			return ""
		}
		redacted := strings.TrimSpace(RedactSensitiveText(out))
		if redacted == "" {
			return ""
		}
		runes := []rune(redacted)
		if len(runes) > offlineRunbookMaxChars {
			return strings.TrimSpace(string(runes[:offlineRunbookMaxChars-3])) + "..."
		}
		return redacted
	case <-lookupCtx.Done():
		return ""
	}
}

// fetchClusterStateContext performs an optional best-effort bounded GET against
// CLUSTER_STATE_URL (<=1.5s timeout, <=4 KiB body, same-origin redirects only)
// to enrich HolmesGPT prompts with active maintenance/partition status.
func (b *Bridge) fetchClusterStateContext(ctx context.Context) string {
	rawURL := strings.TrimSpace(b.cfg.ClusterStateURL)
	if rawURL == "" || b.stateClient == nil {
		return ""
	}
	parsed, err := httpx.ParseHTTPBaseURL(rawURL)
	if err != nil {
		return ""
	}
	reqCtx, cancel := context.WithTimeout(ctx, clusterStateTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "application/json, text/plain")
	resp, err := b.stateClient.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		logx.For("holmesgpt-bridge").Debug("cluster state context fetch failed; skipping",
			"error", RedactSensitiveText(httpx.StripURLError(err).Error()),
		)
		return ""
	}
	defer httpx.DrainAndClose(resp.Body, 64<<10)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		logx.For("holmesgpt-bridge").Debug("cluster state context returned non-2xx; skipping",
			"status", resp.StatusCode,
		)
		return ""
	}
	raw, err := httpx.ReadAllBounded(resp.Body, clusterStateMaxBytes)
	if err != nil {
		logx.For("holmesgpt-bridge").Debug("cluster state context body unreadable or oversized; skipping",
			"error", RedactSensitiveText(err.Error()),
		)
		return ""
	}
	return sanitizeClusterStateContext(string(raw))
}

func (b *Bridge) recordHolmesFailure(now time.Time) {
	b.mu.Lock()
	if b.holmesDownSince.IsZero() {
		b.holmesDownSince = now
	}
	b.mu.Unlock()
}

func (b *Bridge) recordHolmesSuccess() {
	b.mu.Lock()
	b.holmesDownSince = time.Time{}
	b.mu.Unlock()
}

func (b *Bridge) shouldBypassHolmesForOutage(job Job, now time.Time) (bool, time.Duration) {
	if effectiveJobPriority(job) < priorityHigh {
		return false, 0
	}
	b.mu.Lock()
	downSince := b.holmesDownSince
	lastCall := b.lastHolmesCallAt
	b.mu.Unlock()
	if downSince.IsZero() {
		return false, 0
	}
	downFor := now.Sub(downSince)
	if downFor <= holmesBypassAfter {
		return false, 0
	}
	// Periodically allow a probe if no HolmesGPT call has been attempted in a long window.
	if !lastCall.IsZero() && now.Sub(lastCall) >= holmesRecoveryProbeInterval {
		return false, 0
	}
	return true, downFor
}

func (b *Bridge) handleHolmesRateLimited(ctx context.Context, job Job, cooldownUntil time.Time, reason string) {
	b.incInvestigation(job.Source, "rate_limited")
	b.shortenJobDedup(job, cooldownUntil)
	if isCriticalOrErrorSeverity(job.Severity) || job.StormDigest != "" || effectiveJobPriority(job) >= priorityHigh {
		tgCtx, tgCancel := b.telegramDeliveryContext(ctx)
		defer tgCancel()
		offlineRB := b.lookupOfflineRunbook(tgCtx, job)
		fallbackBody := buildFallbackBody(reason, job.FallbackSummary, offlineRB)
		if serr := b.sendTelegramWithFallback(tgCtx, job.Title, fallbackBody, true); serr != nil {
			b.incInvestigation(job.Source, "telegram_error")
			logx.For("holmesgpt-bridge").Warn("telegram fallback delivery failed during rate-limit cooldown",
				"source", job.Source,
				"title", job.Title,
				"error", RedactSensitiveText(serr.Error()),
			)
		}
	}
}

func (b *Bridge) shouldBypassHolmesForShutdown(ctx context.Context, job Job) bool {
	if job.StormDigest == "" {
		return false
	}
	if job.StormTrigger == "shutdown" {
		return true
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < minViableHolmesDrainBudget {
		return true
	}
	return false
}

// ProcessJob investigates a queued webhook job via HolmesGPT and sends Telegram RCA.
func (b *Bridge) ProcessJob(ctx context.Context, job Job) {
	log := logx.For("holmesgpt-bridge")

	if b.shouldBypassHolmesForShutdown(ctx, job) {
		reason := "shutdown before HolmesGPT investigation; delivering storm digest directly"
		if job.StormTrigger != "shutdown" {
			reason = "insufficient shutdown drain budget for HolmesGPT; delivering storm digest directly"
		}
		tgCtx, tgCancel := b.telegramDeliveryContext(ctx)
		defer tgCancel()
		offlineRB := b.lookupOfflineRunbook(tgCtx, job)
		fallbackBody := buildFallbackBody(reason, job.FallbackSummary, offlineRB)
		if serr := b.sendTelegramWithFallback(tgCtx, job.Title, fallbackBody, true); serr != nil {
			b.handleTelegramFailure(ctx, job, "telegram shutdown storm-digest delivery failed", serr)
			return
		}
		b.incInvestigation(job.Source, "shutdown_fallback")
		log.Info("delivered storm digest directly to telegram during shutdown",
			"source", job.Source,
			"title", job.Title,
			"trigger", job.StormTrigger,
		)
		return
	}

	if rem, until := b.activeRateLimit(); rem > 0 {
		b.handleHolmesRateLimited(ctx, job, until, fmt.Sprintf("rate limit cooldown active (%s remaining)", rem.Round(time.Second)))
		return
	}

	if bypass, downFor := b.shouldBypassHolmesForOutage(job, b.now()); bypass {
		reason := fmt.Sprintf("HolmesGPT unavailable >2m (%s); bypassing LLM enrichment for high-priority escalation", downFor.Round(time.Second))
		tgCtx, tgCancel := b.telegramDeliveryContext(ctx)
		defer tgCancel()
		offlineRB := b.lookupOfflineRunbook(tgCtx, job)
		fallbackBody := buildFallbackBody(reason, job.FallbackSummary, offlineRB)
		if serr := b.sendTelegramWithFallback(tgCtx, job.Title, fallbackBody, true); serr != nil {
			b.handleTelegramFailure(ctx, job, "telegram outage-bypass delivery failed", serr)
			return
		}
		b.incInvestigation(job.Source, "llm_bypass")
		log.Warn("bypassed HolmesGPT for high-priority job during sustained outage",
			"source", job.Source,
			"title", job.Title,
			"down_for", downFor.Round(time.Second).String(),
		)
		return
	}

	if b.cfg.MinInvestigationInterval > 0 && effectiveJobPriority(job) < priorityHigh {
		b.mu.Lock()
		lastCall := b.lastHolmesCallAt
		b.mu.Unlock()
		if !lastCall.IsZero() {
			if wait := b.cfg.MinInvestigationInterval - b.now().Sub(lastCall); wait > 0 {
				if err := timex.SleepContext(ctx, wait); err != nil {
					b.rollbackJobDedup(job)
					return
				}
			}
		}
		if rem, until := b.activeRateLimit(); rem > 0 {
			b.handleHolmesRateLimited(ctx, job, until, fmt.Sprintf("rate limit cooldown active (%s remaining)", rem.Round(time.Second)))
			return
		}
	}

	prompt := RedactSensitiveText(job.Prompt)
	if stateCtx := b.fetchClusterStateContext(ctx); stateCtx != "" {
		prompt = AppendClusterStateContext(prompt, stateCtx)
	}

	invStart := b.now()
	analysis, err := b.callHolmes(ctx, prompt)
	invEnd := b.now()
	b.observeInvestigationDuration(invEnd.Sub(invStart))
	b.mu.Lock()
	b.lastHolmesCallAt = invEnd
	b.mu.Unlock()

	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			b.rollbackJobDedup(job)
			log.Info("holmesgpt investigation aborted by shutdown",
				"source", job.Source,
				"title", job.Title,
			)
			return
		}
		var rlErr *RateLimitError
		if errors.As(err, &rlErr) {
			// Single 429s are governed by rateLimitedUntil so a transient rate limit
			// does not trigger ~8m extra LLM outage bypass after cooldown expires.
			cooldown, until := b.openRateLimitCooldown(rlErr.RetryAfter)
			log.Warn("holmesgpt rate limited; cooldown active",
				"source", job.Source,
				"cooldown", cooldown.String(),
				"detail", RedactSensitiveText(rlErr.Error()),
			)
			b.handleHolmesRateLimited(ctx, job, until, rlErr.Error())
			return
		}
		b.recordHolmesFailure(invEnd)
		b.incInvestigation(job.Source, "error")
		log.Warn("holmesgpt investigation failed",
			"source", job.Source,
			"title", job.Title,
			"error", RedactSensitiveText(err.Error()),
		)
		tgCtx, tgCancel := b.telegramDeliveryContext(ctx)
		defer tgCancel()
		offlineRB := b.lookupOfflineRunbook(tgCtx, job)
		fallbackBody := buildFallbackBody(err.Error(), job.FallbackSummary, offlineRB)
		if serr := b.sendTelegramWithFallback(tgCtx, job.Title, fallbackBody, true); serr != nil {
			b.handleTelegramFailure(ctx, job, "telegram error-fallback delivery failed", serr)
		}
		return
	}

	b.recordHolmesSuccess()
	redactedAnalysis := RedactSensitiveText(analysis)
	tgBody := redactedAnalysis
	if job.StormDigest != "" {
		tgBody = job.StormDigest + "\n\n" + redactedAnalysis
	}
	tgCtx, tgCancel := b.telegramDeliveryContext(ctx)
	defer tgCancel()
	if serr := b.sendTelegramWithFallback(tgCtx, job.Title, tgBody, false); serr != nil {
		b.handleTelegramFailure(ctx, job, "telegram delivery failed", serr)
		return
	}
	b.incInvestigation(job.Source, "ok")
}
