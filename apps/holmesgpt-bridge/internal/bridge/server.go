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
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
)

const defaultMaxBodyBytes = 2 * 1024 * 1024

// ServeMux returns the HTTP handler for /healthz, /readyz, /webhook/alertmanager,
// /webhook/flux, and (when METRICS_PORT is empty) /metrics.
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
	if strings.TrimSpace(b.cfg.MetricsPort) == "" {
		mux.HandleFunc("GET /metrics", b.handleMetrics)
	}
	mux.HandleFunc("POST /webhook/alertmanager", func(w http.ResponseWriter, r *http.Request) {
		b.handleWebhook(w, r, "alertmanager")
	})
	mux.HandleFunc("POST /webhook/flux", func(w http.ResponseWriter, r *http.Request) {
		b.handleWebhook(w, r, "flux")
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

func (b *Bridge) isBearerAuthorized(r *http.Request) bool {
	expected := b.cfg.WebhookAuthToken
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
	authEnabled := b.cfg.WebhookAuthToken != ""
	bearerOK := false
	var expectedSig [sha256.Size]byte
	hasSig := false
	if authEnabled {
		bearerOK = b.isBearerAuthorized(r)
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
		if !hasSig || !verifyWebhookHMAC(b.cfg.WebhookAuthToken, raw, expectedSig) {
			b.rejectUnauthorized(w, source)
			return
		}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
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
	var reservedKeys []string
	var reservedAt time.Time
	if source == "alertmanager" {
		kept := FilterAlertmanagerPayload(payload, b.cfg.IgnoredAlertnames, b.cfg.MinSeverity)
		if len(kept) == 0 {
			b.incWebhook(source, "filtered")
			writeJSONStatus(w, http.StatusAccepted, `{"status":"filtered"}`+"\n")
			return
		}
		var fresh []map[string]any
		fresh, reservedKeys, reservedAt = b.reserveAlertmanagerAlerts(kept)
		if len(fresh) == 0 {
			b.incWebhook(source, "deduplicated")
			writeJSONStatus(w, http.StatusAccepted, `{"status":"deduplicated"}`+"\n")
			return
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
		job = Job{
			Source:          "alertmanager",
			Title:           "Alert: " + strings.Join(names, ", "),
			Prompt:          BuildAlertmanagerPrompt(fresh, b.cfg.ClusterName),
			Severity:        highestAlertSeverity(fresh),
			FallbackSummary: BuildAlertmanagerFallbackSummary(fresh),
			DedupKeys:       reservedKeys,
		}
	} else {
		if !FilterFluxPayload(payload) {
			b.incWebhook(source, "filtered")
			writeJSONStatus(w, http.StatusAccepted, `{"status":"filtered"}`+"\n")
			return
		}
		k := FluxDedupKey(payload)
		var reserved bool
		reserved, reservedAt = b.reserveFluxKey(k)
		if !reserved {
			b.incWebhook(source, "deduplicated")
			writeJSONStatus(w, http.StatusAccepted, `{"status":"deduplicated"}`+"\n")
			return
		}
		reservedKeys = []string{k}
		involved, _ := payload["involvedObject"].(map[string]any)
		job = Job{
			Source:          "flux",
			Title:           fmt.Sprintf("Flux %s/%s/%s", strOr(involved["kind"], "?"), strOr(involved["namespace"], "-"), strOr(involved["name"], "?")),
			Prompt:          BuildFluxPrompt(payload, b.cfg.ClusterName),
			Severity:        strings.ToLower(strings.TrimSpace(strOr(payload["severity"], "error"))),
			FallbackSummary: BuildFluxFallbackSummary(payload),
			DedupKeys:       reservedKeys,
		}
	}

	select {
	case b.queue <- job:
		b.incWebhook(source, "queued")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"queued"}`+"\n")
	default:
		b.rollbackDedup(reservedKeys, reservedAt)
		b.incWebhook(source, "dropped_queue_full")
		writeJSONStatus(w, http.StatusAccepted, `{"status":"dropped_queue_full"}`+"\n")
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
				return
			}
			select {
			case <-ctx.Done():
				b.drainQueue(ctx, nil)
				return
			case job := <-b.queue:
				if ctx.Err() != nil {
					b.drainQueue(ctx, &job)
					return
				}
				b.ProcessJob(ctx, job)
			}
		}
	}()
	return done
}

// Run starts the worker and HTTP server(s) until ctx is cancelled.
func Run(ctx context.Context, cfg Config) error {
	log := logx.For("holmesgpt-bridge")
	if strings.TrimSpace(cfg.WebhookAuthToken) == "" {
		log.Warn("WEBHOOK_AUTH_TOKEN is unset; /webhook/* endpoints are unauthenticated")
	}

	b := New(cfg, nil)
	serverOpts := httpx.WebhookOpts()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	srv, err := httpx.New(addr, b.ServeMux(), serverOpts)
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

	workerCtx, workerCancel := context.WithCancel(ctx)
	workerDone := b.StartWorker(workerCtx)
	defer func() {
		workerCancel()
		<-workerDone
	}()

	serveCh := srv.Serve()
	log.Info("webhook server started", "addr", srv.Addr(), "cluster", cfg.ClusterName)
	var metricsCh <-chan error
	if metricsSrv != nil {
		metricsCh = metricsSrv.Serve()
		log.Info("metrics server started", "addr", metricsSrv.Addr())
	}

	shutdownAll := func() {
		sctx, cancel := context.WithTimeout(context.Background(), httpx.DefaultShutdownBudget)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			log.Warn("webhook server shutdown error", "error", err)
		}
		if metricsSrv != nil {
			if err := metricsSrv.Shutdown(sctx); err != nil {
				log.Warn("metrics server shutdown error", "error", err)
			}
		}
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
