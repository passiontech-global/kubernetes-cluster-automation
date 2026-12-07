// server.go — HTTP muxes, webhook authentication/handling, worker loop, and
// graceful httpx server lifecycle.
package bridge

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
			b.cfg.TelegramBotToken != "" {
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

func (b *Bridge) authTokenForSource(source string) string {
	if source == "selfheal" {
		if tok := strings.TrimSpace(b.cfg.SelfHealWebhookAuthToken); tok != "" {
			return tok
		}
	}
	return b.cfg.WebhookAuthToken
}

func isBearerAuthorizedFor(r *http.Request, expected string) bool {
	if expected == "" {
		return true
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

func parseWebhookSignatureHeader(hdr string) ([sha256.Size]byte, bool) {
	var sig [sha256.Size]byte
	rawHex, ok := strings.CutPrefix(strings.TrimSpace(hdr), "sha256=")
	if !ok || len(rawHex) != sha256.Size*2 {
		return sig, false
	}
	n, err := hex.Decode(sig[:], []byte(rawHex))
	return sig, err == nil && n == sha256.Size
}

func verifyWebhookHMAC(secret string, body []byte, expectedSig [sha256.Size]byte) bool {
	if secret == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	var digest [sha256.Size]byte
	mac.Sum(digest[:0])
	return hmac.Equal(expectedSig[:], digest[:])
}

func (b *Bridge) rejectUnauthorized(w http.ResponseWriter, source string) {
	b.incWebhook(source, "unauthorized")
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeJSONStatus(w, http.StatusUnauthorized, `{"error":"unauthorized"}`+"\n")
}

func (b *Bridge) handleWebhook(w http.ResponseWriter, r *http.Request, source string) {
	authSecret := b.authTokenForSource(source)
	authEnabled := authSecret != ""
	bearerOK := false
	var expectedSig [sha256.Size]byte
	hasSig := false
	if authEnabled {
		bearerOK = isBearerAuthorizedFor(r, authSecret)
		if !bearerOK {
			expectedSig, hasSig = parseWebhookSignatureHeader(r.Header.Get("X-Webhook-Signature-256"))
			if !hasSig {
				b.rejectUnauthorized(w, source)
				return
			}
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, defaultMaxBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			b.incWebhook(source, "too_large")
			writeJSONStatus(w, http.StatusRequestEntityTooLarge, `{"error":"request body too large"}`+"\n")
			return
		}
		b.incWebhook(source, "invalid")
		writeJSONStatus(w, http.StatusBadRequest, `{"error":"invalid request body"}`+"\n")
		return
	}
	if authEnabled && !bearerOK {
		if !hasSig || !verifyWebhookHMAC(authSecret, raw, expectedSig) {
			b.rejectUnauthorized(w, source)
			return
		}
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
		reservedKeys  []string
		reservedAt    time.Time
		immediateCrit *SelfHealPayload
		ok            bool
	)
	switch source {
	case "alertmanager":
		job, reservedKeys, reservedAt, ok = b.prepareAlertmanagerJob(w, trimmed)
	case "flux":
		job, reservedKeys, reservedAt, ok = b.prepareFluxJob(w, trimmed)
	case "selfheal":
		job, reservedKeys, reservedAt, immediateCrit, ok = b.prepareSelfHealJob(w, trimmed)
	default:
		b.incWebhook(source, "invalid")
		writeJSONStatus(w, http.StatusNotFound, `{"error":"unknown webhook source"}`+"\n")
		return
	}
	if !ok {
		return
	}

	select {
	case b.queue <- job:
		if immediateCrit != nil {
			b.sendSelfHealCriticalAlertAsync(*immediateCrit)
		}
		b.incWebhook(source, "queued")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"queued"}`+"\n")
	default:
		if immediateCrit != nil {
			b.sendSelfHealCriticalAlertAsync(*immediateCrit)
		}
		b.rollbackDedup(reservedKeys, reservedAt)
		b.incWebhook(source, "dropped_queue_full")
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

func (b *Bridge) prepareAlertmanagerJob(w http.ResponseWriter, raw []byte) (Job, []string, time.Time, bool) {
	payload, ok := b.decodeWebhookMap(w, "alertmanager", raw)
	if !ok {
		return Job{}, nil, time.Time{}, false
	}
	kept := sortAlertsBySeverityDesc(FilterAlertmanagerPayload(payload, b.cfg.IgnoredAlertnames, b.cfg.MinSeverity))
	if len(kept) == 0 {
		b.incWebhook("alertmanager", "filtered")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"filtered"}`+"\n")
		return Job{}, nil, time.Time{}, false
	}
	fresh, omitted, reservedKeys, reservedAt := b.reserveAlertmanagerAlerts(kept, maxAlertmanagerBatchAlerts)
	if len(fresh) == 0 {
		b.incWebhook("alertmanager", "deduplicated")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"deduplicated"}`+"\n")
		return Job{}, nil, time.Time{}, false
	}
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
	return Job{
		Source:          "alertmanager",
		Title:           RedactSensitiveText("Alert: " + strings.Join(names, ", ")),
		Prompt:          buildAlertmanagerPromptWithOmitted(fresh, b.cfg.ClusterName, omitted),
		Severity:        highestAlertSeverity(fresh),
		FallbackSummary: buildAlertmanagerFallbackSummaryWithOmitted(fresh, omitted),
		DedupKeys:       reservedKeys,
		ReservedAt:      reservedAt,
	}, reservedKeys, reservedAt, true
}

func (b *Bridge) prepareFluxJob(w http.ResponseWriter, raw []byte) (Job, []string, time.Time, bool) {
	payload, ok := b.decodeWebhookMap(w, "flux", raw)
	if !ok {
		return Job{}, nil, time.Time{}, false
	}
	if !FilterFluxPayload(payload, b.cfg.MinSeverity) {
		b.incWebhook("flux", "filtered")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"filtered"}`+"\n")
		return Job{}, nil, time.Time{}, false
	}
	k := FluxDedupKey(payload)
	reserved, reservedAt := b.reserveDedupKey(k)
	if !reserved {
		b.incWebhook("flux", "deduplicated")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"deduplicated"}`+"\n")
		return Job{}, nil, time.Time{}, false
	}
	reservedKeys := []string{k}
	involved, _ := payload["involvedObject"].(map[string]any)
	return Job{
		Source:          "flux",
		Title:           RedactSensitiveText(fmt.Sprintf("Flux %s/%s/%s", strOr(involved["kind"], "?"), strOr(involved["namespace"], "-"), strOr(involved["name"], "?"))),
		Prompt:          BuildFluxPrompt(payload, b.cfg.ClusterName),
		Severity:        strings.ToLower(strings.TrimSpace(strOr(payload["severity"], "error"))),
		FallbackSummary: BuildFluxFallbackSummary(payload),
		DedupKeys:       reservedKeys,
		ReservedAt:      reservedAt,
	}, reservedKeys, reservedAt, true
}

func (b *Bridge) prepareSelfHealJob(w http.ResponseWriter, raw []byte) (Job, []string, time.Time, *SelfHealPayload, bool) {
	var sh SelfHealPayload
	if err := json.Unmarshal(raw, &sh); err != nil {
		b.incWebhook("selfheal", "invalid")
		writeJSONStatus(w, http.StatusBadRequest, `{"error":"invalid selfheal JSON payload"}`+"\n")
		return Job{}, nil, time.Time{}, nil, false
	}
	if err := validateSelfHealPayload(sh); err != nil {
		b.incWebhook("selfheal", "invalid")
		writeJSONStatus(w, http.StatusBadRequest, fmt.Sprintf(`{"error":%q}`+"\n", err.Error()))
		return Job{}, nil, time.Time{}, nil, false
	}
	if !FilterSelfHealPayload(sh, b.cfg.MinSeverity) {
		b.incWebhook("selfheal", "filtered")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"filtered"}`+"\n")
		return Job{}, nil, time.Time{}, nil, false
	}
	k := SelfHealDedupKey(sh)
	reserved, reservedAt := b.reserveDedupKey(k)
	if !reserved {
		b.incWebhook("selfheal", "deduplicated")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"deduplicated"}`+"\n")
		return Job{}, nil, time.Time{}, nil, false
	}
	reservedKeys := []string{k}
	var immediateCrit *SelfHealPayload
	if strings.EqualFold(strings.TrimSpace(sh.Severity), "critical") {
		cp := sh
		immediateCrit = &cp
	}
	return Job{
		Source:          "selfheal",
		Title:           BuildSelfHealTitle(sh),
		Prompt:          BuildSelfHealPrompt(sh, b.cfg.ClusterName),
		Severity:        normalizedSelfHealSeverity(sh.Severity),
		FallbackSummary: BuildSelfHealFallbackSummary(sh),
		DedupKeys:       reservedKeys,
		ReservedAt:      reservedAt,
	}, reservedKeys, reservedAt, immediateCrit, true
}

func (b *Bridge) sendSelfHealCriticalAlertAsync(p SelfHealPayload) {
	b.fastPathMu.Lock()
	if len(b.fastPathQueue) >= defaultFastPathQueueSize {
		b.fastPathMu.Unlock()
		logx.For("holmesgpt-bridge").Warn("selfheal fast-path queue full; skipping immediate telegram alert",
			"source", "selfheal",
			"title", BuildSelfHealTitle(p),
		)
		return
	}
	b.fastPathWG.Add(1)
	b.fastPathQueue = append(b.fastPathQueue, p)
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
		p := b.fastPathQueue[0]
		copy(b.fastPathQueue, b.fastPathQueue[1:])
		b.fastPathQueue[len(b.fastPathQueue)-1] = SelfHealPayload{}
		b.fastPathQueue = b.fastPathQueue[:len(b.fastPathQueue)-1]
		b.fastPathMu.Unlock()

		func() {
			defer b.fastPathWG.Done()
			b.deliverFastPath(p)
		}()
	}
}

func (b *Bridge) deliverFastPath(p SelfHealPayload) {
	title := BuildSelfHealTitle(p)
	body := BuildSelfHealFastPathBody(p)
	ctx, cancel := context.WithTimeout(context.Background(), defaultSelfHealFastPathTimeout)
	defer cancel()
	if err := b.sendTelegramWithFallback(ctx, title, body, true); err != nil {
		b.incInvestigation("selfheal", "telegram_error")
		logx.For("holmesgpt-bridge").Warn("selfheal fast-path telegram delivery failed",
			"source", "selfheal",
			"title", title,
			"error", RedactSensitiveText(err.Error()),
		)
	}
}

func (b *Bridge) waitFastPath(budget time.Duration) {
	if budget <= 0 {
		budget = defaultShutdownDrainBudget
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
	}
}

func (b *Bridge) drainQueue(parentCtx context.Context, first *Job) {
	if first == nil && len(b.queue) == 0 {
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
			return
		}
		select {
		case <-drainCtx.Done():
			return
		case job := <-b.queue:
			b.ProcessJob(drainCtx, job)
		default:
			return
		}
	}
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
// draining remaining queued items briefly on shutdown.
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
				b.drainQueue(ctx, nil)
				b.waitFastPath(b.shutdownDrainBudget)
				return
			}
			select {
			case <-ctx.Done():
				b.drainQueue(ctx, nil)
				b.waitFastPath(b.shutdownDrainBudget)
				return
			case job := <-b.queue:
				if ctx.Err() != nil {
					b.drainQueue(ctx, &job)
					b.waitFastPath(b.shutdownDrainBudget)
					return
				}
				jobCtx, jobCancel := withShutdownGrace(ctx, b.shutdownDrainBudget)
				b.ProcessJob(jobCtx, job)
				jobCancel()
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
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) && u.Host != ""
}

func runWithHandlerWrapper(ctx context.Context, cfg Config, wrapWebhook func(http.Handler) http.Handler) error {
	log := logx.For("holmesgpt-bridge")
	if strings.TrimSpace(cfg.HolmesURL) != "" && !isValidHTTPURL(cfg.HolmesURL) {
		return errors.New("holmesgpt-bridge invalid HOLMES_URL: http/https scheme and host required")
	}
	if strings.TrimSpace(cfg.TelegramAPIBase) != "" && !isValidHTTPURL(cfg.TelegramAPIBase) {
		return errors.New("holmesgpt-bridge invalid TELEGRAM_API_BASE: http/https scheme and host required")
	}
	if strings.TrimSpace(cfg.WebhookAuthToken) == "" {
		if strings.TrimSpace(cfg.SelfHealWebhookAuthToken) == "" {
			log.Warn("WEBHOOK_AUTH_TOKEN is unset; /webhook/* endpoints are unauthenticated")
		} else {
			log.Warn("WEBHOOK_AUTH_TOKEN is unset; /webhook/alertmanager and /webhook/flux are unauthenticated")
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
		mAddr := net.JoinHostPort(cfg.Host, mp)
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
