// server.go — HTTP muxes, webhook authentication/handling, worker loop, and
// graceful httpx server lifecycle.
package bridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
)

const defaultMaxBodyBytes = 2 * 1024 * 1024

// ServeMux returns the HTTP handler for /healthz, /readyz, /webhook/alertmanager,
// /webhook/flux, /webhook/selfheal, and (when METRICS_PORT is empty) /metrics.
func (b *Bridge) ServeMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if b.workerAlive.Load() && isValidHTTPURL(b.cfg.HolmesURL) &&
			(b.cfg.TelegramAPIBase == "" || isValidHTTPURL(b.cfg.TelegramAPIBase)) &&
			b.webhookAuthReady() &&
			b.cfg.TelegramBotToken != "" && strings.TrimSpace(b.cfg.TelegramChatID) != "" {
			_, _ = w.Write([]byte("ready\n"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
	})
	if strings.TrimSpace(b.cfg.MetricsPort) == "" {
		mux.HandleFunc("GET /metrics", b.handleMetrics)
	}
	mux.HandleFunc("POST /webhook/alertmanager", func(w http.ResponseWriter, r *http.Request) {
		b.handleWebhook(w, r, "alertmanager")
	})
	mux.HandleFunc("POST /webhook/flux", func(w http.ResponseWriter, r *http.Request) {
		b.handleWebhook(w, r, "flux")
	})
	mux.HandleFunc("POST /webhook/selfheal", func(w http.ResponseWriter, r *http.Request) {
		b.handleWebhook(w, r, "selfheal")
	})
	return mux
}

// MetricsMux returns the HTTP handler serving only /metrics for dedicated METRICS_PORT listeners.
func (b *Bridge) MetricsMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", b.handleMetrics)
	return mux
}

func writeJSONStatus(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func (b *Bridge) webhookAuthReady() bool {
	return b.cfg.AllowUnauthenticatedWebhooks || strings.TrimSpace(b.cfg.WebhookAuthToken) != ""
}

func (b *Bridge) authTokenForSource(source string) string {
	if source == "selfheal" {
		if tok := strings.TrimSpace(b.cfg.SelfHealWebhookAuthToken); tok != "" {
			return tok
		}
	}
	return strings.TrimSpace(b.cfg.WebhookAuthToken)
}

func isBearerAuthorizedFor(r *http.Request, expected string) bool {
	if expected == "" {
		return false
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) < 7 || !strings.EqualFold(auth[:7], "Bearer ") {
		return false
	}
	tok := strings.TrimSpace(auth[7:])
	if tok == "" {
		return false
	}
	gotSum := sha256.Sum256([]byte(tok))
	expSum := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(gotSum[:], expSum[:]) == 1
}

func (b *Bridge) rejectUnauthorized(w http.ResponseWriter, source string) {
	b.incWebhook(source, "unauthorized")
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeJSONStatus(w, http.StatusUnauthorized, `{"error":"unauthorized"}`+"\n")
}

func (b *Bridge) handleWebhook(w http.ResponseWriter, r *http.Request, source string) {
	authSecret := b.authTokenForSource(source)
	if authSecret == "" && !b.cfg.AllowUnauthenticatedWebhooks {
		b.rejectUnauthorized(w, source)
		return
	}
	authEnabled := authSecret != ""
	bearerOK := false
	sigHeader := ""
	hasSig := false
	if authEnabled {
		bearerOK = isBearerAuthorizedFor(r, authSecret)
		if !bearerOK {
			sigHeader = r.Header.Get("X-Webhook-Signature-256")
			hasSig = httpx.HasHMACSHA256HeaderFormat(sigHeader)
			if !hasSig {
				b.rejectUnauthorized(w, source)
				return
			}
		}
	}

	if r.ContentLength > defaultMaxBodyBytes {
		w.Header().Set("Connection", "close")
		b.incWebhook(source, "too_large")
		writeJSONStatus(w, http.StatusRequestEntityTooLarge, `{"error":"request body too large"}`+"\n")
		return
	}

	var (
		preAuthRelease  func()
		preAuthIP       string
		preAuthReserved int64
		incrementalCap  bool
	)
	if authEnabled && !bearerOK && b.preAuth != nil {
		var reason string
		var ok bool
		preAuthRelease, preAuthIP, reason, ok = b.preAuth.acquire(w, r)
		if !ok {
			b.incWebhook(source, reason)
			w.Header().Set("Retry-After", "1")
			writeJSONStatus(w, http.StatusServiceUnavailable, `{"error":"too many concurrent pre-auth requests"}`+"\n")
			return
		}
		defer preAuthRelease()

		if r.ContentLength >= 0 {
			reserve := r.ContentLength
			if reason := b.preAuth.tryReserveBytes(preAuthIP, reserve); reason != "" {
				b.incWebhook(source, reason)
				w.Header().Set("Retry-After", "1")
				writeJSONStatus(w, http.StatusServiceUnavailable, `{"error":"pre-auth buffer budget exhausted"}`+"\n")
				return
			}
			preAuthReserved = reserve
		} else {
			// Chunked requests reserve incrementally via cappedBodyWriter so
			// small webhooks do not hold full defaultMaxBodyBytes slots.
			incrementalCap = true
		}
		defer func() {
			if preAuthReserved > 0 {
				b.preAuth.releaseBytes(preAuthIP, preAuthReserved)
			}
		}()
	}

	r.Body = http.MaxBytesReader(w, r.Body, defaultMaxBodyBytes)
	var (
		raw []byte
		err error
	)
	if incrementalCap {
		cw := cappedBodyWriter{
			max: defaultMaxBodyBytes,
			reserve: func(delta int64) string {
				if reason := b.preAuth.tryReserveBytes(preAuthIP, delta); reason != "" {
					return reason
				}
				preAuthReserved += delta
				return ""
			},
		}
		_, err = io.Copy(&cw, r.Body)
		raw = cw.buf
	} else {
		raw, err = io.ReadAll(r.Body)
	}
	if err != nil {
		var budgetErr *preAuthBudgetError
		if errors.As(err, &budgetErr) {
			b.incWebhook(source, budgetErr.reason)
			w.Header().Set("Retry-After", "1")
			writeJSONStatus(w, http.StatusServiceUnavailable, `{"error":"pre-auth buffer budget exhausted"}`+"\n")
			return
		}
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			w.Header().Set("Connection", "close")
			b.incWebhook(source, "too_large")
			writeJSONStatus(w, http.StatusRequestEntityTooLarge, `{"error":"request body too large"}`+"\n")
			return
		}
		b.incWebhook(source, "invalid")
		writeJSONStatus(w, http.StatusBadRequest, `{"error":"invalid request body"}`+"\n")
		return
	}
	if authEnabled && !bearerOK {
		if !hasSig || !httpx.VerifyHMACSHA256Header([]byte(authSecret), raw, sigHeader) {
			b.rejectUnauthorized(w, source)
			return
		}
	}
	if preAuthReserved > 0 && b.preAuth != nil {
		b.preAuth.releaseBytes(preAuthIP, preAuthReserved)
		preAuthReserved = 0
	}
	if preAuthRelease != nil {
		preAuthRelease()
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		b.incWebhook(source, "invalid")
		writeJSONStatus(w, http.StatusBadRequest, `{"error":"invalid request body"}`+"\n")
		return
	}
	if trimmed[0] != '{' {
		b.incWebhook(source, "invalid")
		writeJSONStatus(w, http.StatusBadRequest, `{"error":"JSON body must be an object"}`+"\n")
		return
	}

	var (
		job           Job
		amFresh       []map[string]any
		amOmitted     int
		stormAlerts   []stormAlert
		reservedKeys  []string
		reservedAt    time.Time
		immediateCrit *SelfHealPayload
		ok            bool
	)
	switch source {
	case "alertmanager":
		amFresh, amOmitted, stormAlerts, reservedKeys, reservedAt, ok = b.prepareAlertmanagerJob(w, trimmed)
	case "flux":
		job, stormAlerts, reservedKeys, reservedAt, ok = b.prepareFluxJob(w, trimmed)
	case "selfheal":
		job, stormAlerts, reservedKeys, reservedAt, immediateCrit, ok = b.prepareSelfHealJob(w, trimmed)
	default:
		b.incWebhook(source, "invalid")
		writeJSONStatus(w, http.StatusNotFound, `{"error":"unknown webhook source"}`+"\n")
		return
	}
	if !ok {
		return
	}

	buffered, flushed := b.recordStormOrPass(stormAlerts)
	for _, batch := range flushed {
		b.enqueueStormBatch(batch.alerts, batch.trigger, false)
	}
	if buffered {
		if immediateCrit != nil {
			b.maybeSendSelfHealCriticalAlertAsync(*immediateCrit)
		}
		b.incWebhook(source, "storm_buffered")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"storm_buffered"}`+"\n")
		return
	}

	if source == "alertmanager" {
		if len(amFresh) > maxAlertmanagerBatchAlerts {
			b.rollbackDedup(reservedKeys[maxAlertmanagerBatchAlerts:], reservedAt)
			amOmitted += len(amFresh) - maxAlertmanagerBatchAlerts
			amFresh = amFresh[:maxAlertmanagerBatchAlerts]
			reservedKeys = reservedKeys[:maxAlertmanagerBatchAlerts]
		}
		job = b.buildAlertmanagerNormalJob(amFresh, amOmitted, reservedKeys, reservedAt)
	}

	if b.enqueueJob(job) {
		if immediateCrit != nil {
			b.maybeSendSelfHealCriticalAlertAsync(*immediateCrit)
		}
		b.incWebhook(source, "queued")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"queued"}`+"\n")
	} else {
		if immediateCrit != nil {
			b.maybeSendSelfHealCriticalAlertAsync(*immediateCrit)
		}
		b.rollbackDedup(reservedKeys, reservedAt)
		b.incWebhook(source, "dropped_queue_full")
		if b.cfg.QueueFullHTTP503 {
			w.Header().Set("Retry-After", "5")
			writeJSONStatus(w, http.StatusServiceUnavailable, `{"status":"dropped_queue_full"}`+"\n")
			return
		}
		writeJSONStatus(w, http.StatusAccepted, `{"status":"dropped_queue_full"}`+"\n")
	}
}

func (b *Bridge) decodeWebhookMap(w http.ResponseWriter, source string, raw []byte) (map[string]any, bool) {
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		b.incWebhook(source, "invalid")
		writeJSONStatus(w, http.StatusBadRequest, `{"error":"JSON body must be an object"}`+"\n")
		return nil, false
	}
	return payload, true
}

func (b *Bridge) buildAlertmanagerNormalJob(fresh []map[string]any, omitted int, reservedKeys []string, reservedAt time.Time) Job {
	nameSet := map[string]bool{}
	for _, a := range fresh {
		labels, _ := a["labels"].(map[string]any)
		nameSet[strOr(labels["alertname"], "?")] = true
	}
	names := make([]string, 0, len(nameSet))
	for n := range nameSet {
		names = append(names, n)
	}
	sort.Strings(names)
	prio := priorityNormal
	if isHighPriorityAlertmanager(fresh) {
		prio = priorityHigh
	}
	return Job{
		Source:          "alertmanager",
		Title:           RedactSensitiveText("Alert: " + strings.Join(names, ", ")),
		Prompt:          buildAlertmanagerPromptWithOmitted(fresh, b.cfg.ClusterName, omitted),
		Severity:        highestAlertSeverity(fresh),
		FallbackSummary: buildAlertmanagerFallbackSummaryWithOmitted(fresh, omitted),
		AlertNames:      names,
		Priority:        prio,
		DedupKeys:       reservedKeys,
		ReservedAt:      reservedAt,
	}
}

func (b *Bridge) prepareAlertmanagerJob(w http.ResponseWriter, raw []byte) ([]map[string]any, int, []stormAlert, []string, time.Time, bool) {
	payload, ok := b.decodeWebhookMap(w, "alertmanager", raw)
	if !ok {
		return nil, 0, nil, nil, time.Time{}, false
	}
	if hasFiringWatchdogAlert(payload) {
		b.watchdogLastReceived.Store(b.now().Unix())
	}
	kept := sortAlertsBySeverityDesc(FilterAlertmanagerPayload(payload, b.cfg.IgnoredAlertnames, b.cfg.MinSeverity))
	if len(kept) == 0 {
		b.incWebhook("alertmanager", "filtered")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"filtered"}`+"\n")
		return nil, 0, nil, nil, time.Time{}, false
	}
	now := b.now()
	keys := make([]string, len(kept))
	for i, a := range kept {
		keys[i] = AlertmanagerDedupKey(a)
	}
	freshCount := b.dedup.countFreshDistinct(keys, now)
	if freshCount == 0 {
		b.incWebhook("alertmanager", "deduplicated")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"deduplicated"}`+"\n")
		return nil, 0, nil, nil, time.Time{}, false
	}
	limit := maxAlertmanagerBatchAlerts
	if b.wouldEnterOrInStorm(freshCount, now) {
		limit = 0
	}
	fresh, omitted, reservedKeys, reservedAt := b.reserveAlertmanagerAlerts(kept, limit)
	if len(fresh) == 0 {
		b.incWebhook("alertmanager", "deduplicated")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"deduplicated"}`+"\n")
		return nil, 0, nil, nil, time.Time{}, false
	}
	stormAlerts := stormAlertsFromAlertmanager(fresh, reservedKeys, reservedAt, now)
	return fresh, omitted, stormAlerts, reservedKeys, reservedAt, true
}

func (b *Bridge) prepareFluxJob(w http.ResponseWriter, raw []byte) (Job, []stormAlert, []string, time.Time, bool) {
	payload, ok := b.decodeWebhookMap(w, "flux", raw)
	if !ok {
		return Job{}, nil, nil, time.Time{}, false
	}
	if !FilterFluxPayload(payload, b.cfg.MinSeverity) {
		b.incWebhook("flux", "filtered")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"filtered"}`+"\n")
		return Job{}, nil, nil, time.Time{}, false
	}
	k := FluxDedupKey(payload)
	reserved, reservedAt := b.reserveDedupKey(k)
	if !reserved {
		b.incWebhook("flux", "deduplicated")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"deduplicated"}`+"\n")
		return Job{}, nil, nil, time.Time{}, false
	}
	reservedKeys := []string{k}
	involved, _ := payload["involvedObject"].(map[string]any)
	prio := priorityNormal
	if isHighPriorityFlux(payload) {
		prio = priorityHigh
	}
	sa := stormAlertFromFlux(payload, k, reservedAt, b.now())
	var fluxAlertNames []string
	if reason := strings.TrimSpace(strVal(payload["reason"])); reason != "" {
		fluxAlertNames = []string{reason}
	}
	return Job{
		Source:          "flux",
		Title:           RedactSensitiveText(fmt.Sprintf("Flux %s/%s/%s", strOr(involved["kind"], "?"), strOr(involved["namespace"], "-"), strOr(involved["name"], "?"))),
		Prompt:          BuildFluxPrompt(payload, b.cfg.ClusterName),
		Severity:        strings.ToLower(strings.TrimSpace(strOr(payload["severity"], "error"))),
		FallbackSummary: BuildFluxFallbackSummary(payload),
		AlertNames:      fluxAlertNames,
		Priority:        prio,
		DedupKeys:       reservedKeys,
		ReservedAt:      reservedAt,
	}, []stormAlert{sa}, reservedKeys, reservedAt, true
}

func (b *Bridge) prepareSelfHealJob(w http.ResponseWriter, raw []byte) (Job, []stormAlert, []string, time.Time, *SelfHealPayload, bool) {
	var sh SelfHealPayload
	if err := json.Unmarshal(raw, &sh, json.MatchCaseInsensitiveNames(true)); err != nil {
		b.incWebhook("selfheal", "invalid")
		writeJSONStatus(w, http.StatusBadRequest, `{"error":"invalid selfheal JSON payload"}`+"\n")
		return Job{}, nil, nil, time.Time{}, nil, false
	}
	if err := validateSelfHealPayload(sh); err != nil {
		b.incWebhook("selfheal", "invalid")
		errBody, _ := json.Marshal(map[string]string{"error": err.Error()})
		writeJSONStatus(w, http.StatusBadRequest, string(errBody)+"\n")
		return Job{}, nil, nil, time.Time{}, nil, false
	}
	// Clamp and redact optional forensic snippets immediately upon ingest so
	// unredacted secrets are never retained in queued jobs or fast-path alerts.
	if sh.Forensics != nil {
		sh.Forensics = sanitizeSelfHealForensics(sh.Forensics)
	}
	if !FilterSelfHealPayload(sh, b.cfg.MinSeverity) {
		b.incWebhook("selfheal", "filtered")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"filtered"}`+"\n")
		return Job{}, nil, nil, time.Time{}, nil, false
	}
	k := SelfHealDedupKey(sh)
	reserved, reservedAt := b.reserveDedupKey(k)
	if !reserved {
		b.incWebhook("selfheal", "deduplicated")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"deduplicated"}`+"\n")
		return Job{}, nil, nil, time.Time{}, nil, false
	}
	reservedKeys := []string{k}
	var immediateCrit *SelfHealPayload
	if strings.EqualFold(strings.TrimSpace(sh.Severity), "critical") {
		cp := sh
		immediateCrit = &cp
	}
	prio := priorityNormal
	if isHighPrioritySelfHeal(sh) {
		prio = priorityHigh
	}
	sa := stormAlertFromSelfHeal(sh, k, reservedAt, b.now())
	var shAlertNames []string
	if gr := strings.TrimSpace(sh.GuardrailReason); gr != "" {
		shAlertNames = append(shAlertNames, gr)
	}
	if sm := strings.TrimSpace(sh.SourceModule); sm != "" && sm != strings.TrimSpace(sh.GuardrailReason) {
		shAlertNames = append(shAlertNames, sm)
	}
	return Job{
		Source:          "selfheal",
		Title:           BuildSelfHealTitle(sh),
		Prompt:          BuildSelfHealPrompt(sh, b.cfg.ClusterName),
		Severity:        normalizedSelfHealSeverity(sh.Severity),
		FallbackSummary: BuildSelfHealFallbackSummary(sh),
		AlertNames:      shAlertNames,
		Priority:        prio,
		DedupKeys:       reservedKeys,
		ReservedAt:      reservedAt,
	}, []stormAlert{sa}, reservedKeys, reservedAt, immediateCrit, true
}

func (b *Bridge) maybeSendSelfHealCriticalAlertAsync(p SelfHealPayload) {
	key := ""
	var reservedAt time.Time
	if b.cfg.DedupTTL > 0 {
		key = SelfHealDedupKey(p)
		ok, ts := b.fastPathDedup.reserveOne(key, b.now())
		if !ok {
			return
		}
		reservedAt = ts
	}
	b.sendSelfHealCriticalAlertItem(fastPathItem{
		payload:    p,
		dedupKey:   key,
		reservedAt: reservedAt,
	})
}

func (b *Bridge) sendSelfHealCriticalAlertAsync(p SelfHealPayload) {
	b.sendSelfHealCriticalAlertItem(fastPathItem{payload: p})
}

func (b *Bridge) sendSelfHealCriticalAlertItem(item fastPathItem) {
	b.fastPathMu.Lock()
	if len(b.fastPathQueue) >= defaultFastPathQueueSize {
		b.fastPathMu.Unlock()
		b.fastPathDroppedTotal.Add(1)
		if b.cfg.DedupTTL > 0 && item.dedupKey != "" && !item.reservedAt.IsZero() {
			b.fastPathDedup.rollback([]string{item.dedupKey}, item.reservedAt)
		}
		logx.For("holmesgpt-bridge").Warn("selfheal fast-path queue full; skipping immediate telegram alert",
			"source", "selfheal",
			"title", BuildSelfHealTitle(item.payload),
		)
		return
	}
	b.fastPathWG.Add(1)
	b.fastPathQueue = append(b.fastPathQueue, item)
	if b.fastPathWorkers < defaultFastPathMaxConcurrency {
		b.fastPathWorkers++
		go b.runFastPathWorker()
	}
	b.fastPathMu.Unlock()
}

func (b *Bridge) runFastPathWorker() {
	defer func() {
		b.fastPathMu.Lock()
		b.fastPathWorkers--
		if len(b.fastPathQueue) > 0 && b.fastPathWorkers < defaultFastPathMaxConcurrency {
			b.fastPathWorkers++
			go b.runFastPathWorker()
		}
		b.fastPathMu.Unlock()
	}()
	for {
		b.fastPathMu.Lock()
		if len(b.fastPathQueue) == 0 {
			b.fastPathQueue = nil
			b.fastPathMu.Unlock()
			return
		}
		item := b.fastPathQueue[0]
		copy(b.fastPathQueue, b.fastPathQueue[1:])
		b.fastPathQueue[len(b.fastPathQueue)-1] = fastPathItem{}
		b.fastPathQueue = b.fastPathQueue[:len(b.fastPathQueue)-1]
		b.fastPathMu.Unlock()

		func() {
			defer b.fastPathWG.Done()
			b.deliverFastPath(item)
		}()
	}
}

func (b *Bridge) deliverFastPath(item fastPathItem) {
	title := BuildSelfHealTitle(item.payload)
	body := BuildSelfHealFastPathBody(item.payload)
	timeout := b.fastPathDrainBudget
	if timeout <= 0 {
		timeout = defaultSelfHealFastPathTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := b.sendTelegramWithFallback(ctx, title, body, true); err != nil {
		if b.cfg.DedupTTL > 0 && item.dedupKey != "" && !item.reservedAt.IsZero() {
			cooldown := min(telegramFailureCooldown, b.cfg.DedupTTL)
			now := b.now()
			b.fastPathDedup.shorten([]string{item.dedupKey}, item.reservedAt, now.Add(cooldown), now)
		}
		b.incInvestigation("selfheal", "telegram_error")
		logx.For("holmesgpt-bridge").Warn("selfheal fast-path telegram delivery failed",
			"source", "selfheal",
			"title", title,
			"error", RedactSensitiveText(err.Error()),
		)
	}
}

func (b *Bridge) waitFastPath(budget time.Duration) {
	b.fastPathMu.Lock()
	idle := b.fastPathWorkers == 0 && len(b.fastPathQueue) == 0
	b.fastPathMu.Unlock()
	if idle {
		return
	}
	if budget <= 0 {
		budget = defaultFastPathDrainBudget
	}
	done := make(chan struct{})
	go func() {
		b.fastPathWG.Wait()
		close(done)
	}()
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		b.fastPathMu.Lock()
		remQueued := len(b.fastPathQueue)
		remWorkers := b.fastPathWorkers
		b.fastPathMu.Unlock()
		logx.For("holmesgpt-bridge").Warn("fast-path drain budget expired before all alerts finished",
			"remaining_queued", remQueued,
			"active_workers", remWorkers,
			"budget", budget.String(),
		)
	}
}

func (b *Bridge) logAndCountDroppedOnDrain(budget time.Duration) {
	remHigh, remNormal, remStorm := b.queue.LaneDepths()
	if remHigh == 0 && remNormal == 0 {
		return
	}
	if remHigh > 0 {
		b.droppedTotal[priorityHigh].Add(int64(remHigh))
	}
	if remNormal > 0 {
		b.droppedTotal[priorityNormal].Add(int64(remNormal))
	}
	logx.For("holmesgpt-bridge").Warn("shutdown drain budget expired; dropping remaining queued jobs",
		"dropped_high", remHigh,
		"dropped_normal", remNormal,
		"dropped_storm_digests", remStorm,
		"budget", budget.String(),
	)
}

func (b *Bridge) drainQueue(parentCtx context.Context, first *Job) {
	if first == nil && b.queueDepth() == 0 {
		return
	}
	budget := b.shutdownDrainBudget
	if budget <= 0 {
		budget = defaultShutdownDrainBudget
	}
	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), budget)
	defer cancel()
	if first != nil {
		b.ProcessJob(drainCtx, *first)
	}
	for {
		if drainCtx.Err() != nil {
			b.logAndCountDroppedOnDrain(budget)
			return
		}
		job, ok := b.tryDequeueJob()
		if !ok {
			return
		}
		b.ProcessJob(drainCtx, job)
	}
}

func (b *Bridge) shutdownDrain(ctx context.Context, first *Job) {
	b.flushStormOnShutdown()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		b.waitFastPath(b.fastPathDrainBudget)
	}()
	b.drainQueue(ctx, first)
	wg.Wait()
}

// withShutdownGrace returns a child context that stays active until budget
// elapses after parent is cancelled (or until the returned cancel func runs).
func withShutdownGrace(parent context.Context, budget time.Duration) (context.Context, context.CancelFunc) {
	if budget <= 0 {
		budget = defaultShutdownDrainBudget
	}
	jobCtx, cancel := context.WithCancel(context.WithoutCancel(parent))
	var timerMu sync.Mutex
	var timer *time.Timer
	var stopped bool
	stopParentWatch := context.AfterFunc(parent, func() {
		timerMu.Lock()
		defer timerMu.Unlock()
		if !stopped {
			timer = time.AfterFunc(budget, cancel)
		}
	})
	return jobCtx, func() {
		stopParentWatch()
		timerMu.Lock()
		stopped = true
		if timer != nil {
			timer.Stop()
		}
		timerMu.Unlock()
		cancel()
	}
}

// StartWorker runs the background investigation worker until ctx is cancelled,
// flushing any active storm buffer and draining remaining queued items briefly on shutdown.
func (b *Bridge) StartWorker(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	b.workerAlive.Store(true)
	go func() {
		defer func() {
			b.workerAlive.Store(false)
			close(done)
		}()
		for {
			if ctx.Err() != nil {
				b.shutdownDrain(ctx, nil)
				return
			}
			if job, ok := b.tryDequeueJob(); ok {
				if ctx.Err() != nil {
					b.shutdownDrain(ctx, &job)
					return
				}
				jobCtx, jobCancel := withShutdownGrace(ctx, b.shutdownDrainBudget)
				b.ProcessJob(jobCtx, job)
				jobCancel()
				continue
			}
			select {
			case <-ctx.Done():
				b.shutdownDrain(ctx, nil)
				return
			case <-b.queue.Notify():
			}
		}
	}()
	return done
}

// Run starts the worker and HTTP server(s) until ctx is cancelled.
func Run(ctx context.Context, cfg Config) error {
	return runWithHandlerWrapper(ctx, cfg, nil)
}

func isValidHTTPURL(raw string) bool {
	_, err := httpx.ParseHTTPBaseURL(raw)
	return err == nil
}

func runWithHandlerWrapper(ctx context.Context, cfg Config, wrapWebhook func(http.Handler) http.Handler) error {
	log := logx.For("holmesgpt-bridge")
	if strings.TrimSpace(cfg.HolmesURL) != "" && !isValidHTTPURL(cfg.HolmesURL) {
		return errors.New("holmesgpt-bridge invalid HOLMES_URL: http/https scheme and host required")
	}
	if strings.TrimSpace(cfg.TelegramAPIBase) != "" && !isValidHTTPURL(cfg.TelegramAPIBase) {
		return errors.New("holmesgpt-bridge invalid TELEGRAM_API_BASE: http/https scheme and host required")
	}
	if strings.TrimSpace(cfg.ClusterStateURL) != "" && !isValidHTTPURL(cfg.ClusterStateURL) {
		return errors.New("holmesgpt-bridge invalid CLUSTER_STATE_URL: http/https scheme and host required")
	}
	if _, err := httpx.ParseTrustedProxyCIDRs(cfg.TrustedProxyCIDRs); err != nil {
		return fmt.Errorf("holmesgpt-bridge invalid TRUSTED_PROXY_CIDRS: %w", err)
	}
	if strings.TrimSpace(cfg.WebhookAuthToken) == "" && !cfg.AllowUnauthenticatedWebhooks {
		if strings.TrimSpace(cfg.SelfHealWebhookAuthToken) == "" {
			log.Warn("WEBHOOK_AUTH_TOKEN is unset and ALLOW_UNAUTHENTICATED_WEBHOOKS is not true; /readyz will remain unready and /webhook/* requests will return 401 Unauthorized")
		} else {
			log.Warn("WEBHOOK_AUTH_TOKEN is unset and ALLOW_UNAUTHENTICATED_WEBHOOKS is not true; /readyz will remain unready and /webhook/alertmanager and /webhook/flux requests will return 401 Unauthorized")
		}
	}
	if strings.TrimSpace(cfg.TelegramChatID) == "" {
		log.Warn("TELEGRAM_CHAT_ID is unset; /readyz will remain unready and Telegram notifications will fail until configured")
	}
	if tid := strings.TrimSpace(cfg.TelegramThreadID); tid != "" {
		if _, err := strconv.ParseInt(tid, 10, 64); err != nil {
			log.Warn("TELEGRAM_THREAD_ID is not numeric; message_thread_id will be omitted from Telegram requests", "telegram_thread_id", RedactSensitiveText(tid))
		}
	}

	b := New(cfg, nil)
	serverOpts := httpx.WebhookOpts()

	var webhookHandler http.Handler = b.ServeMux()
	if wrapWebhook != nil {
		webhookHandler = wrapWebhook(webhookHandler)
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	srv, err := httpx.New(addr, webhookHandler, serverOpts)
	if err != nil {
		log.Error("webhook listener bind failed", "addr", addr, "error", err)
		return fmt.Errorf("holmesgpt-bridge listen %s: %w", addr, err)
	}

	var metricsSrv *httpx.Server
	if mp := strings.TrimSpace(cfg.MetricsPort); mp != "" {
		p, err := strconv.Atoi(mp)
		if err != nil || p < 0 || p > 65535 {
			_ = srv.Close()
			log.Error("invalid METRICS_PORT", "metrics_port", mp)
			return fmt.Errorf("holmesgpt-bridge invalid METRICS_PORT %q", mp)
		}
		mHost := cfg.Host
		if mh := strings.TrimSpace(cfg.MetricsHost); mh != "" {
			mHost = mh
		}
		mAddr := net.JoinHostPort(mHost, mp)
		metricsSrv, err = httpx.New(mAddr, b.MetricsMux(), serverOpts)
		if err != nil {
			_ = srv.Close()
			log.Error("metrics listener bind failed", "addr", mAddr, "error", err)
			return fmt.Errorf("holmesgpt-bridge metrics listen %s: %w", mAddr, err)
		}
	}

	// Derive workerCtx from Background so shutdownAll() finishes draining
	// in-flight HTTP handlers before the worker cancels, drains b.queue,
	// and waits for fast-path Telegram goroutines.
	workerCtx, workerCancel := context.WithCancel(context.Background())
	workerDone := b.StartWorker(workerCtx)
	defer func() {
		workerCancel()
		<-workerDone
		b.closeIdleConnections()
	}()

	serveCh := srv.Serve()
	log.Info("webhook server started", "addr", srv.Addr(), "cluster", cfg.ClusterName)
	var metricsCh <-chan error
	if metricsSrv != nil {
		metricsCh = metricsSrv.Serve()
		log.Info("metrics server started", "addr", metricsSrv.Addr())
	}

	shutdownAll := func() {
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			sctx, cancel := context.WithTimeout(context.Background(), httpx.DefaultShutdownBudget)
			defer cancel()
			if err := srv.Shutdown(sctx); err != nil {
				log.Warn("webhook server shutdown error", "error", err)
			}
		}()
		if metricsSrv != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				mctx, cancel := context.WithTimeout(context.Background(), httpx.DefaultShutdownBudget)
				defer cancel()
				if err := metricsSrv.Shutdown(mctx); err != nil {
					log.Warn("metrics server shutdown error", "error", err)
				}
			}()
		}
		wg.Wait()
	}

	select {
	case <-ctx.Done():
		log.Info("shutting down bridge servers")
		shutdownAll()
		return nil
	case err := <-serveCh:
		if err != nil {
			log.Error("webhook server exited with error", "error", err)
		}
		shutdownAll()
		return err
	case err := <-metricsCh:
		if err != nil {
			log.Error("metrics server exited with error", "error", err)
		}
		shutdownAll()
		return err
	}
}
