package bridge

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func TestFilterAlertmanagerPayload(t *testing.T) {
	payload := map[string]any{
		"alerts": []any{
			map[string]any{"status": "resolved", "labels": map[string]any{"alertname": "HighCPU", "severity": "critical"}},
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "Watchdog", "severity": "none"}},
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "DiskInfo", "severity": "info"}},
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "PodCrashLooping", "severity": "warning"}},
		},
	}
	kept := FilterAlertmanagerPayload(payload, map[string]bool{"Watchdog": true}, "warning")
	if len(kept) != 1 {
		t.Fatalf("expected 1 kept alert, got %d: %+v", len(kept), kept)
	}
	labels, _ := kept[0]["labels"].(map[string]any)
	if labels["alertname"] != "PodCrashLooping" {
		t.Fatalf("unexpected kept alert: %+v", labels)
	}
}

func TestFilterFluxPayloadAndDedupKeys(t *testing.T) {
	infoEv := map[string]any{"severity": "info", "reason": "ReconciliationSucceeded"}
	if FilterFluxPayload(infoEv, "") {
		t.Fatal("expected info Flux event to be filtered")
	}

	errEv := map[string]any{
		"severity": "error",
		"reason":   "ReconciliationFailed",
		"involvedObject": map[string]any{
			"kind":      "HelmRelease",
			"namespace": "monitoring",
			"name":      "vmstack",
		},
	}
	if !FilterFluxPayload(errEv, "") {
		t.Fatal("expected error Flux event to pass")
	}
	if k := FluxDedupKey(errEv); k != "flux:HelmRelease:monitoring:vmstack:ReconciliationFailed" {
		t.Fatalf("unexpected FluxDedupKey: %q", k)
	}

	amAlert := map[string]any{
		"fingerprint": "abc123",
		"labels":      map[string]any{"alertname": "NodeDown", "namespace": "kube-system", "pod": "n1"},
	}
	if k := AlertmanagerDedupKey(amAlert); k != "am:fp:abc123" {
		t.Fatalf("unexpected AlertmanagerDedupKey: %q", k)
	}
}

func TestRedactSensitiveText(t *testing.T) {
	in := "Authorization: Bearer secret-tok-123\nbotToken: 123456:ABCDEF_ghijk\npostgresql://user:pass@db:5432/kine"
	out := RedactSensitiveText(in)
	if strings.Contains(out, "secret-tok-123") || strings.Contains(out, "123456:ABCDEF_ghijk") || strings.Contains(out, "user:pass@") {
		t.Fatalf("sensitive material leaked in %q", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in %q", out)
	}
}

func TestFormatTelegramHTMLUTF16BoundAndMarkdown(t *testing.T) {
	body := "### Root Cause\n**Pod** failed with `<error>`\n- run `kubectl get pods`\n```\nline1 < & >\n```"
	htmlMsg := FormatTelegramHTML("HighMemory", "production", body, false)
	if !strings.Contains(htmlMsg, "<b>Root Cause</b>") ||
		!strings.Contains(htmlMsg, "<b>Pod</b>") ||
		!strings.Contains(htmlMsg, "&lt;error&gt;") ||
		!strings.Contains(htmlMsg, "<pre><code>line1 &lt; &amp; &gt;</code></pre>") {
		t.Fatalf("unexpected formatted Telegram HTML:\n%s", htmlMsg)
	}

	huge := strings.Repeat("🔥 very long alert details & stacktrace ", 400)
	bounded := FormatTelegramHTML("HugeAlert", "production", huge, false)
	if UTF16Len(bounded) > 4096 {
		t.Fatalf("UTF16Len(bounded)=%d exceeds 4096", UTF16Len(bounded))
	}
}

func TestWebhookEndpointsQueueDedupAndMetrics(t *testing.T) {
	cfg := Config{
		Host:                         "127.0.0.1",
		Port:                         8080,
		ClusterName:                  "nonprod",
		HolmesURL:                    "http://holmes.local/api/chat",
		TelegramChatID:               "-1001",
		TelegramBotToken:             "tok",
		AllowUnauthenticatedWebhooks: true,
		HolmesTimeout:                10 * time.Second,
		DedupTTL:                     10 * time.Minute,
		QueueMaxSize:                 1,
		TelegramMaxRetryAfter:        2 * time.Second,
		IgnoredAlertnames:            map[string]bool{"Watchdog": true},
	}
	b := New(cfg, &http.Client{Timeout: 5 * time.Second})
	mux := b.ServeMux()

	// Not ready before worker starts.
	reqReady := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil)
	recReady := httptest.NewRecorder()
	mux.ServeHTTP(recReady, reqReady)
	if recReady.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when worker not started, got %d", recReady.Code)
	}
	b.workerAlive.Store(true)
	recReady = httptest.NewRecorder()
	mux.ServeHTTP(recReady, reqReady)
	if recReady.Code != http.StatusOK {
		t.Fatalf("expected 200 /readyz when ready, got %d", recReady.Code)
	}

	// Valid alertmanager webhook -> queued.
	alertBody := `{"alerts":[{"status":"firing","fingerprint":"fp1","labels":{"alertname":"KubePodCrashLooping","severity":"critical","namespace":"default"}}]}`
	req1 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(alertBody))
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusAccepted || !strings.Contains(rec1.Body.String(), `"queued"`) {
		t.Fatalf("expected queued 202, got %d %s", rec1.Code, rec1.Body.String())
	}

	// Duplicate -> deduplicated.
	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(alertBody))
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusAccepted || !strings.Contains(rec2.Body.String(), `"deduplicated"`) {
		t.Fatalf("expected deduplicated 202, got %d %s", rec2.Code, rec2.Body.String())
	}

	// Metrics reflects counts.
	reqM := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
	recM := httptest.NewRecorder()
	mux.ServeHTTP(recM, reqM)
	metrics := recM.Body.String()
	if !strings.Contains(metrics, "holmes_bridge_up 1") ||
		!strings.Contains(metrics, `holmes_bridge_webhooks_received_total{source="alertmanager",outcome="queued"} 1`) ||
		!strings.Contains(metrics, `holmes_bridge_webhooks_received_total{source="alertmanager",outcome="deduplicated"} 1`) {
		t.Fatalf("unexpected metrics:\n%s", metrics)
	}
}

func TestProcessJobHolmes429AndTelegramPlainFallback(t *testing.T) {
	var holmesMode atomic.Int32 // 0 => 429, 1 => 200 ok
	var tgCalls atomic.Int32
	var tgModes []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			if !strings.Contains(string(body), "[REDACTED]") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if holmesMode.Load() == 0 {
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte("rate limit"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"### Summary\nHealthy"}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			var p map[string]any
			_ = json.Unmarshal(body, &p)
			pm, _ := p["parse_mode"].(string)
			tgModes = append(tgModes, pm)
			n := tgCalls.Add(1)
			if n == 1 {
				// Reject HTML parse mode -> trigger plain text fallback.
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("Bad Request: can't parse entities"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	now := time.Unix(1700000000, 0)
	cfg := Config{
		ClusterName:           "nonprod",
		TelegramChatID:        "-1001",
		TelegramThreadID:      "42",
		TelegramBotToken:      "secret-bot-token",
		TelegramAPIBase:       srv.URL,
		HolmesURL:             srv.URL + "/api/chat",
		HolmesTimeout:         5 * time.Second,
		QueueMaxSize:          8,
		RateLimitCooldown:     120 * time.Second,
		TelegramMaxRetryAfter: 5 * time.Second,
	}
	b := New(cfg, srv.Client())
	b.now = timex.Clock(func() time.Time { return now })

	// 1. Holmes returns 429 -> cooldown opens, next call skips Holmes.
	b.ProcessJob(t.Context(), Job{Source: "alertmanager", Title: "Alert A", Prompt: "Authorization: Bearer abcdef123456"})
	b.ProcessJob(t.Context(), Job{Source: "alertmanager", Title: "Alert B", Prompt: "Authorization: Bearer abcdef123456"})

	// Advance past cooldown and succeed; Telegram HTML fails -> plain fallback succeeds.
	holmesMode.Store(1)
	now = now.Add(180 * time.Second)
	b.ProcessJob(t.Context(), Job{Source: "flux", Title: "Flux HR", Prompt: "Authorization: Bearer xyz987654321"})

	if len(tgModes) != 2 || tgModes[0] != "HTML" || tgModes[1] != "" {
		t.Fatalf("expected HTML then plain fallback sendMessage calls, got %v", tgModes)
	}
	metrics := b.RenderPrometheus()
	if !strings.Contains(metrics, `holmes_bridge_investigations_total{source="alertmanager",status="rate_limited"} 2`) ||
		!strings.Contains(metrics, `holmes_bridge_investigations_total{source="flux",status="ok"} 1`) {
		t.Fatalf("unexpected investigation metrics:\n%s", metrics)
	}
	_ = bytes.Buffer{}
}

func TestConfigFromEnvDefaults(t *testing.T) {
	t.Setenv("CLUSTER_NAME", "production")
	t.Setenv("TELEGRAM_BOT_TOKEN", "bot-tok")
	t.Setenv("IGNORED_ALERTNAMES", "CustomNoise,Other")
	t.Setenv("MIN_SEVERITY", "warning")
	cfg := ConfigFromEnv()
	if cfg.ClusterName != "production" || cfg.TelegramBotToken != "bot-tok" || cfg.MinSeverity != "warning" {
		t.Fatalf("unexpected ConfigFromEnv: %+v", cfg)
	}
	if !cfg.IgnoredAlertnames["CustomNoise"] || !cfg.IgnoredAlertnames["Watchdog"] {
		t.Fatalf("expected merged IgnoredAlertnames: %+v", cfg.IgnoredAlertnames)
	}
}

func TestConfigFromEnvAuthAndMetricsPort(t *testing.T) {
	t.Setenv("METRICS_PORT", "9091")
	t.Setenv("WEBHOOK_AUTH_TOKEN", "super-secret-token")
	cfg := ConfigFromEnv()
	if cfg.MetricsPort != "9091" || cfg.WebhookAuthToken != "super-secret-token" {
		t.Fatalf("unexpected ConfigFromEnv auth/metrics: %+v", cfg)
	}
}

func TestBUG12RedactionInAnalysisAndFallbackAndPlainErrorMetric(t *testing.T) {
	var tgMessages []string
	var tgFailAll atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			if strings.Contains(string(body), "trigger-error") {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("upstream fail Authorization: Bearer leak-from-err-123456 password=errsecret"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"### RCA\nToken Authorization: Bearer leak-from-analysis-999 and postgresql://dbuser:dbpass@pg:5432/app"}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			if tgFailAll.Load() {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("telegram rejected"))
				return
			}
			var p map[string]any
			_ = json.Unmarshal(body, &p)
			txt, _ := p["text"].(string)
			// Reject HTML on first delivery of error fallback to exercise plain fallback too.
			if pm, _ := p["parse_mode"].(string); pm == "HTML" && strings.Contains(txt, "triage unavailable") {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("can't parse entities"))
				return
			}
			tgMessages = append(tgMessages, txt)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := Config{
		ClusterName:           "nonprod",
		TelegramChatID:        "-1001",
		TelegramBotToken:      "secret-bot-token",
		TelegramAPIBase:       srv.URL,
		HolmesURL:             srv.URL + "/api/chat",
		HolmesTimeout:         5 * time.Second,
		QueueMaxSize:          8,
		TelegramMaxRetryAfter: 2 * time.Second,
	}
	b := New(cfg, srv.Client())

	// 1. Successful Holmes response must redact secrets in analysis before Telegram HTML.
	b.ProcessJob(t.Context(), Job{Source: "alertmanager", Title: "A1", Prompt: "ok"})
	// 2. Holmes 500 error must redact err body and include redacted alert summary/labels;
	// HTML fails -> plain fallback succeeds (must NOT count telegram_error).
	b.ProcessJob(t.Context(), Job{
		Source:          "alertmanager",
		Title:           "A2",
		Prompt:          "trigger-error",
		Severity:        "critical",
		FallbackSummary: "- [1] alertname=DBDown severity=critical dsn=postgresql://app:topsecret@db:5432/kine summary=auth_token=toksecret123",
	})
	// 3. Holmes 500 error where BOTH HTML and plain Telegram fail -> must count telegram_error.
	tgFailAll.Store(true)
	b.ProcessJob(t.Context(), Job{
		Source:          "flux",
		Title:           "F1",
		Prompt:          "trigger-error",
		Severity:        "error",
		FallbackSummary: "- Resource: HelmRelease/default/app",
	})

	if len(tgMessages) != 2 {
		t.Fatalf("expected 2 delivered Telegram messages, got %d: %v", len(tgMessages), tgMessages)
	}
	for i, msg := range tgMessages {
		for _, secret := range []string{"leak-from-analysis-999", "dbpass@", "leak-from-err-123456", "errsecret", "topsecret@", "toksecret123"} {
			if strings.Contains(msg, secret) {
				t.Fatalf("secret %q leaked in Telegram message %d:\n%s", secret, i, msg)
			}
		}
	}
	if !strings.Contains(tgMessages[1], "Direct alert was preserved.") || !strings.Contains(tgMessages[1], "alertname=DBDown") {
		t.Fatalf("expected preserved alert labels/summary in fallback:\n%s", tgMessages[1])
	}
	metrics := b.RenderPrometheus()
	if !strings.Contains(metrics, `holmes_bridge_investigations_total{source="alertmanager",status="ok"} 1`) ||
		!strings.Contains(metrics, `holmes_bridge_investigations_total{source="alertmanager",status="error"} 1`) ||
		!strings.Contains(metrics, `holmes_bridge_investigations_total{source="flux",status="error"} 1`) ||
		!strings.Contains(metrics, `holmes_bridge_investigations_total{source="flux",status="telegram_error"} 1`) {
		t.Fatalf("unexpected metrics:\n%s", metrics)
	}
	if strings.Contains(metrics, `source="alertmanager",status="telegram_error"`) {
		t.Fatalf("alertmanager plain fallback succeeded, unexpected telegram_error:\n%s", metrics)
	}
}

func signWebhookBody(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestWebhookAuthBearerAndHMACAndMetricsPortSplit(t *testing.T) {
	const secret = "webhook-shared-secret"
	cfg := Config{
		Host:              "127.0.0.1",
		Port:              8080,
		MetricsPort:       "9090",
		WebhookAuthToken:  secret,
		ClusterName:       "nonprod",
		HolmesURL:         "http://holmes.local/api/chat",
		TelegramBotToken:  "tok",
		DedupTTL:          5 * time.Minute,
		QueueMaxSize:      4,
		IgnoredAlertnames: map[string]bool{"Watchdog": true},
	}
	b := New(cfg, &http.Client{Timeout: 5 * time.Second})
	mux := b.ServeMux()
	metricsMux := b.MetricsMux()

	// When METRICS_PORT is non-empty, /metrics is removed from ServeMux and served on MetricsMux.
	recMainMetrics := httptest.NewRecorder()
	mux.ServeHTTP(recMainMetrics, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if recMainMetrics.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for /metrics on webhook mux when METRICS_PORT set, got %d", recMainMetrics.Code)
	}
	recSplitMetrics := httptest.NewRecorder()
	metricsMux.ServeHTTP(recSplitMetrics, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if recSplitMetrics.Code != http.StatusOK || !strings.Contains(recSplitMetrics.Body.String(), "holmes_bridge_up 1") {
		t.Fatalf("expected 200 on MetricsMux /metrics, got %d %q", recSplitMetrics.Code, recSplitMetrics.Body.String())
	}

	// /healthz remains unauthenticated.
	recHealth := httptest.NewRecorder()
	mux.ServeHTTP(recHealth, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil))
	if recHealth.Code != http.StatusOK {
		t.Fatalf("expected 200 /healthz, got %d", recHealth.Code)
	}

	body := []byte(`{"alerts":[{"status":"firing","fingerprint":"fp-auth-1","labels":{"alertname":"PodCrash","severity":"critical"}}]}`)
	// 1. Missing auth -> 401.
	recNoAuth := httptest.NewRecorder()
	mux.ServeHTTP(recNoAuth, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", bytes.NewReader(body)))
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", recNoAuth.Code)
	}
	// 2. Wrong Bearer -> 401.
	reqBadBearer := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", bytes.NewReader(body))
	reqBadBearer.Header.Set("Authorization", "Bearer wrong-token")
	recBadBearer := httptest.NewRecorder()
	mux.ServeHTTP(recBadBearer, reqBadBearer)
	if recBadBearer.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with bad bearer, got %d", recBadBearer.Code)
	}
	// 3. Wrong HMAC -> 401.
	reqBadHMAC := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", bytes.NewReader(body))
	reqBadHMAC.Header.Set("X-Webhook-Signature-256", signWebhookBody("other-secret", body))
	recBadHMAC := httptest.NewRecorder()
	mux.ServeHTTP(recBadHMAC, reqBadHMAC)
	if recBadHMAC.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with bad HMAC, got %d", recBadHMAC.Code)
	}
	// 4. Valid Bearer -> 202 queued.
	reqGoodBearer := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", bytes.NewReader(body))
	reqGoodBearer.Header.Set("Authorization", "Bearer "+secret)
	recGoodBearer := httptest.NewRecorder()
	mux.ServeHTTP(recGoodBearer, reqGoodBearer)
	if recGoodBearer.Code != http.StatusAccepted || !strings.Contains(recGoodBearer.Body.String(), `"queued"`) {
		t.Fatalf("expected 202 queued with valid bearer, got %d %s", recGoodBearer.Code, recGoodBearer.Body.String())
	}
	// 5. Valid HMAC on Flux -> 202 queued.
	fluxBody := []byte(`{"severity":"error","reason":"Failed","involvedObject":{"kind":"Kustomization","namespace":"flux-system","name":"infra"}}`)
	reqGoodHMAC := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/flux", bytes.NewReader(fluxBody))
	reqGoodHMAC.Header.Set("X-Webhook-Signature-256", signWebhookBody(secret, fluxBody))
	recGoodHMAC := httptest.NewRecorder()
	mux.ServeHTTP(recGoodHMAC, reqGoodHMAC)
	if recGoodHMAC.Code != http.StatusAccepted || !strings.Contains(recGoodHMAC.Body.String(), `"queued"`) {
		t.Fatalf("expected 202 queued with valid HMAC, got %d %s", recGoodHMAC.Code, recGoodHMAC.Body.String())
	}
}

func TestSameOriginRedirectProtectsTelegramToken(t *testing.T) {
	var evilHit atomic.Bool
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		evilHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilSrv.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer tgSrv.Close()

	const botSecret = "999888:SUPERSECRETBOTTOKEN"
	b := New(Config{
		ClusterName:           "nonprod",
		TelegramChatID:        "-1001",
		TelegramBotToken:      botSecret,
		TelegramAPIBase:       tgSrv.URL,
		HolmesURL:             "http://holmes.local/api/chat",
		HolmesTimeout:         5 * time.Second,
		TelegramMaxRetryAfter: 2 * time.Second,
	}, nil)

	err := b.sendTelegramMessage(t.Context(), "hello", "HTML")
	if err == nil {
		t.Fatal("expected cross-origin redirect to fail")
	}
	if evilHit.Load() {
		t.Fatal("cross-origin redirect target must never be contacted")
	}
	if strings.Contains(err.Error(), botSecret) {
		t.Fatalf("error leaked Telegram bot token: %v", err)
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPPort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestRunStartupWarningAndSeparateMetricsPort(t *testing.T) {
	oldLog := slog.Default()
	var logBuf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, nil)))
	defer slog.SetDefault(oldLog)

	port := freeTCPPort(t)
	mPort := freeTCPPort(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- Run(ctx, Config{
			Host:        "127.0.0.1",
			Port:        port,
			MetricsPort: fmt.Sprintf("%d", mPort),
			HolmesURL:   "http://holmes.local/api/chat",
		})
	}()

	// Wait for metrics listener to come up.
	client := &http.Client{Timeout: time.Second}
	var gotMetrics bool
	for range 40 {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/metrics", mPort), nil)
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				gotMetrics = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !gotMetrics {
		t.Fatal("expected dedicated metrics listener to respond 200 on METRICS_PORT")
	}
	// Verify /metrics is 404 on webhook port.
	reqW, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/metrics", port), nil)
	respW, err := client.Do(reqW)
	if err != nil {
		t.Fatalf("request webhook port: %v", err)
	}
	_ = respW.Body.Close()
	if respW.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on webhook /metrics when METRICS_PORT is set, got %d", respW.StatusCode)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Run returned error on clean shutdown: %v", err)
	}
	if !strings.Contains(logBuf.String(), "WEBHOOK_AUTH_TOKEN is unset") ||
		!strings.Contains(logBuf.String(), "webhook server started") ||
		!strings.Contains(logBuf.String(), "metrics server started") ||
		!strings.Contains(logBuf.String(), "shutting down bridge servers") {
		t.Fatalf("expected structured startup/shutdown logs when WEBHOOK_AUTH_TOKEN is unset, got logs:\n%s", logBuf.String())
	}
}

func TestBUG17AtomicDedupRaceQueueRollbackAndCap(t *testing.T) {
	cfg := Config{
		ClusterName:                  "nonprod",
		HolmesURL:                    "http://holmes.local/api/chat",
		TelegramBotToken:             "tok",
		AllowUnauthenticatedWebhooks: true,
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 2,
		IgnoredAlertnames:            map[string]bool{},
	}
	b := New(cfg, &http.Client{Timeout: time.Second})
	b.dedup.setMaxEntries(3)
	mux := b.ServeMux()

	// 1. Concurrent HA Alertmanager burst: exactly 1 queued, remaining deduplicated.
	const workers = 16
	var queued, deduped atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	body := `{"alerts":[{"status":"firing","fingerprint":"ha-race-fp","labels":{"alertname":"NodeDown","severity":"critical"}}]}`
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(body))
			mux.ServeHTTP(rec, req)
			switch {
			case strings.Contains(rec.Body.String(), `"queued"`):
				queued.Add(1)
			case strings.Contains(rec.Body.String(), `"deduplicated"`):
				deduped.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if queued.Load() != 1 || deduped.Load() != workers-1 {
		t.Fatalf("HA dedup race: queued=%d deduped=%d, want 1 and %d", queued.Load(), deduped.Load(), workers-1)
	}

	// 2. Fill remaining queue slot with fp2, then fp3 hits queue-full and rolls back dedup.
	for _, fp := range []string{"fp2", "fp3"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
			strings.NewReader(fmt.Sprintf(`{"alerts":[{"status":"firing","fingerprint":%q,"labels":{"alertname":"A","severity":"warning"}}]}`, fp)))
		mux.ServeHTTP(rec, req)
		if fp == "fp2" && !strings.Contains(rec.Body.String(), `"queued"`) {
			t.Fatalf("expected fp2 queued, got %s", rec.Body.String())
		}
		if fp == "fp3" && !strings.Contains(rec.Body.String(), `"dropped_queue_full"`) {
			t.Fatalf("expected fp3 dropped_queue_full, got %s", rec.Body.String())
		}
	}
	// Drain queue; fp3 must NOT be poisoned in dedup after rollback.
	for b.queueDepth() > 0 {
		_, _ = b.tryDequeueJob()
	}
	recRetry := httptest.NewRecorder()
	reqRetry := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
		strings.NewReader(`{"alerts":[{"status":"firing","fingerprint":"fp3","labels":{"alertname":"A","severity":"warning"}}]}`))
	mux.ServeHTTP(recRetry, reqRetry)
	if !strings.Contains(recRetry.Body.String(), `"queued"`) {
		t.Fatalf("expected rolled-back fp3 to queue on retry, got %s", recRetry.Body.String())
	}

	// 3. Bounded dedup cap (maxDedupEntries = 3): inserting fp4, fp5 caps map size at 3.
	for _, fp := range []string{"fp4", "fp5"} {
		for b.queueDepth() > 0 {
			_, _ = b.tryDequeueJob()
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
			strings.NewReader(fmt.Sprintf(`{"alerts":[{"status":"firing","fingerprint":%q,"labels":{"alertname":"A","severity":"warning"}}]}`, fp)))
		mux.ServeHTTP(rec, req)
	}
	dedupLen := b.dedup.len()
	if dedupLen > 3 {
		t.Fatalf("dedup cache exceeded bounded cap 3: got %d", dedupLen)
	}
}

func TestBUG17RateLimitShortensDedupToCooldownAndSendsCriticalFallback(t *testing.T) {
	var tgSent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("429 too many requests"))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			var p map[string]any
			_ = json.Unmarshal(body, &p)
			txt, _ := p["text"].(string)
			tgSent = append(tgSent, txt)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	now := time.Unix(1700000000, 0)
	b := New(Config{
		ClusterName:                  "prod",
		TelegramChatID:               "-1001",
		TelegramBotToken:             "bot-tok",
		TelegramAPIBase:              srv.URL,
		HolmesURL:                    srv.URL + "/api/chat",
		AllowUnauthenticatedWebhooks: true,
		HolmesTimeout:                5 * time.Second,
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 8,
		RateLimitCooldown:            120 * time.Second,
		TelegramMaxRetryAfter:        2 * time.Second,
		IgnoredAlertnames:            map[string]bool{},
	}, srv.Client())
	b.now = timex.Clock(func() time.Time { return now })
	mux := b.ServeMux()

	critPayload := `{"alerts":[{"status":"firing","fingerprint":"crit-429","labels":{"alertname":"EtcdDown","severity":"critical","namespace":"kube-system"},"annotations":{"summary":"password=supersecret"}}]}`
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(critPayload)))
	if !strings.Contains(rec1.Body.String(), `"queued"`) {
		t.Fatalf("expected queued, got %s", rec1.Body.String())
	}
	job1, _ := b.tryDequeueJob()
	b.ProcessJob(t.Context(), job1)

	// Critical alert must have sent redacted raw-alert fallback to Telegram on 429!
	if len(tgSent) != 1 || !strings.Contains(tgSent[0], "Direct alert was preserved.") || !strings.Contains(tgSent[0], "alertname=EtcdDown") {
		t.Fatalf("expected immediate critical Telegram fallback, got %v", tgSent)
	}
	if strings.Contains(tgSent[0], "supersecret") {
		t.Fatalf("secret leaked in critical 429 fallback:\n%s", tgSent[0])
	}

	// Active cooldown also sends fallback for error-severity alerts and shortens dedup to cooldownUntil.
	errPayload := `{"alerts":[{"status":"firing","fingerprint":"err-429","labels":{"alertname":"DiskFull","severity":"error"}}]}`
	recErr := httptest.NewRecorder()
	mux.ServeHTTP(recErr, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(errPayload)))
	jobErr, _ := b.tryDequeueJob()
	b.ProcessJob(t.Context(), jobErr)
	if len(tgSent) != 2 || !strings.Contains(tgSent[1], "alertname=DiskFull") {
		t.Fatalf("expected error-severity Telegram fallback during active cooldown, got %v", tgSent)
	}

	// Warning alert during active cooldown does NOT send Telegram fallback.
	warnPayload := `{"alerts":[{"status":"firing","fingerprint":"warn-429","labels":{"alertname":"PodWarn","severity":"warning"}}]}`
	recWarn := httptest.NewRecorder()
	mux.ServeHTTP(recWarn, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(warnPayload)))
	jobWarn, _ := b.tryDequeueJob()
	b.ProcessJob(t.Context(), jobWarn)
	if len(tgSent) != 2 {
		t.Fatalf("warning alert must not send Telegram fallback during cooldown, got %d msgs", len(tgSent))
	}

	// Within cooldown (now+60s), crit-429 is still deduped.
	now = now.Add(60 * time.Second)
	recDuring := httptest.NewRecorder()
	mux.ServeHTTP(recDuring, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(critPayload)))
	if !strings.Contains(recDuring.Body.String(), `"deduplicated"`) {
		t.Fatalf("expected deduplicated during cooldown, got %s", recDuring.Body.String())
	}

	// Past cooldown (now+65s => total 125s < 30m DedupTTL), crit-429 must NOT be poisoned for 30m!
	now = now.Add(65 * time.Second)
	recAfter := httptest.NewRecorder()
	mux.ServeHTTP(recAfter, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(critPayload)))
	if !strings.Contains(recAfter.Body.String(), `"queued"`) {
		t.Fatalf("expected crit-429 to re-queue after cooldown expiry (not poisoned for 30m), got %s", recAfter.Body.String())
	}

	metrics := b.RenderPrometheus()
	if !strings.Contains(metrics, `holmes_bridge_investigations_total{source="alertmanager",status="rate_limited"} 3`) {
		t.Fatalf("expected rate_limited=3, got:\n%s", metrics)
	}
}

func TestBUG18RunCleanupOnBindFailureAndWorkerDrain(t *testing.T) {
	// 1. MetricsPort bind collision must close webhook server and return without hanging.
	occupiedLn, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen occupied: %v", err)
	}
	defer func() { _ = occupiedLn.Close() }()
	occupiedPort := occupiedLn.Addr().(*net.TCPAddr).Port

	freePort := freeTCPPort(t)
	err = Run(t.Context(), Config{
		Host:             "127.0.0.1",
		Port:             freePort,
		MetricsPort:      fmt.Sprintf("%d", occupiedPort),
		WebhookAuthToken: "tok",
		HolmesURL:        "http://holmes.local/api/chat",
	})
	if err == nil {
		t.Fatal("expected Run to fail when METRICS_PORT is already in use")
	}

	// Verify webhook port was closed cleanly on error (can bind again).
	recheckLn, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", freePort))
	if err != nil {
		t.Fatalf("webhook listener leaked after MetricsPort bind failure: %v", err)
	}
	_ = recheckLn.Close()

	// 1b. Primary Port bind failure also returns promptly without leaking worker.
	if err := Run(t.Context(), Config{
		Host:             "127.0.0.1",
		Port:             occupiedPort,
		WebhookAuthToken: "tok",
		HolmesURL:        "http://holmes.local/api/chat",
	}); err == nil {
		t.Fatal("expected Run to fail when PORT is already in use")
	}

	// 2. Worker drains queued items briefly on graceful shutdown.
	var processed atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			processed.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"ok"}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	b := New(Config{
		ClusterName:           "prod",
		TelegramChatID:        "-1001",
		TelegramBotToken:      "tok",
		TelegramAPIBase:       srv.URL,
		HolmesURL:             srv.URL + "/api/chat",
		HolmesTimeout:         5 * time.Second,
		QueueMaxSize:          4,
		TelegramMaxRetryAfter: time.Second,
	}, srv.Client())

	b.enqueueJob(Job{Source: "alertmanager", Title: "Q1", Prompt: "p1"})
	b.enqueueJob(Job{Source: "alertmanager", Title: "Q2", Prompt: "p2"})

	wCtx, wCancel := context.WithCancel(t.Context())
	wCancel() // cancel before StartWorker sees items -> must drain both queued jobs!
	done := b.StartWorker(wCtx)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("StartWorker drain did not finish in time")
	}
	if processed.Load() != 2 {
		t.Fatalf("expected 2 drained jobs on shutdown, got %d", processed.Load())
	}
}

func TestBUG18PaceTelegramLockFreeWaitAndContextCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := New(Config{
			TelegramMinInterval: 5 * time.Second,
		}, nil)
		// Seed lastTelegramSent so next two callers both must wait (at +5s and +10s).
		b.tgMu.Lock()
		b.lastTelegramSent = time.Now()
		b.tgMu.Unlock()

		ctx1, cancel1 := context.WithCancel(t.Context())
		defer cancel1()
		done1 := make(chan error, 1)
		go func() {
			done1 <- b.paceTelegram(ctx1)
		}()

		// Wait until goroutine 1 reserves slot 1 and blocks in sleepWithContext.
		synctest.Wait()

		// Goroutine 2 must still be able to reserve slot 2 without waiting for b.tgMu,
		// and cancel immediately when ctx2 is cancelled!
		ctx2, cancel2 := context.WithCancel(t.Context())
		done2 := make(chan error, 1)
		start := time.Now()
		go func() {
			done2 <- b.paceTelegram(ctx2)
		}()
		synctest.Wait()
		cancel2()

		select {
		case err := <-done2:
			if err == nil {
				t.Fatal("expected context error from cancelled paceTelegram")
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("paceTelegram blocked too long on mutex or sleep: %v", elapsed)
			}
		case <-time.After(time.Second):
			t.Fatal("paceTelegram blocked holding tgMu instead of cancelling promptly")
		}
		cancel1()
		<-done1
	})
}

func TestBUG24FilterAlertmanagerMinSeverityInfo(t *testing.T) {
	payload := map[string]any{
		"alerts": []any{
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "InfoNotice", "severity": "info"}},
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "WarnNotice", "severity": "warning"}},
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "ErrNotice", "severity": "error"}},
		},
	}

	// Default (minSeverity == "") still drops info.
	defKept := FilterAlertmanagerPayload(payload, nil, "")
	if len(defKept) != 2 {
		t.Fatalf("expected 2 alerts with default minSeverity=\"\", got %d", len(defKept))
	}

	// MIN_SEVERITY=info keeps info, warning, error.
	infoKept := FilterAlertmanagerPayload(payload, nil, "info")
	if len(infoKept) != 3 {
		t.Fatalf("expected all 3 alerts with MIN_SEVERITY=info, got %d: %+v", len(infoKept), infoKept)
	}

	// MIN_SEVERITY=error keeps only error.
	errKept := FilterAlertmanagerPayload(payload, nil, "error")
	if len(errKept) != 1 {
		t.Fatalf("expected 1 alert with MIN_SEVERITY=error, got %d", len(errKept))
	}
}

func TestHandleWebhookOversizedBodyReturns413(t *testing.T) {
	b := New(Config{
		ClusterName:      "prod",
		HolmesURL:        "http://holmes.local/api/chat",
		TelegramBotToken: "tok",
		WebhookAuthToken: "secret",
		QueueMaxSize:     4,
	}, nil)
	mux := b.ServeMux()

	oversized := bytes.Repeat([]byte("a"), defaultMaxBodyBytes+128)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", bytes.NewReader(oversized))
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large for oversized body, got %d %s", rec.Code, rec.Body.String())
	}

	// Fail-closed default: unset WEBHOOK_AUTH_TOKEN rejects even oversized bodies with 401.
	bFailClosed := New(Config{
		ClusterName:      "prod",
		HolmesURL:        "http://holmes.local/api/chat",
		TelegramBotToken: "tok",
		QueueMaxSize:     4,
	}, nil)
	recClosed := httptest.NewRecorder()
	bFailClosed.ServeMux().ServeHTTP(recClosed, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/flux", bytes.NewReader(oversized)))
	if recClosed.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized when WEBHOOK_AUTH_TOKEN unset on oversized body, got %d %s", recClosed.Code, recClosed.Body.String())
	}

	// Explicit ALLOW_UNAUTHENTICATED_WEBHOOKS=true path returns 413 on oversized body.
	bUnauth := New(Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		TelegramBotToken:             "tok",
		AllowUnauthenticatedWebhooks: true,
		QueueMaxSize:                 4,
	}, nil)
	recUnauth := httptest.NewRecorder()
	bUnauth.ServeMux().ServeHTTP(recUnauth, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/flux", bytes.NewReader(oversized)))
	if recUnauth.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large for unauthenticated oversized body, got %d %s", recUnauth.Code, recUnauth.Body.String())
	}
}

func TestFormatTelegramHTMLSinglePassLongBlocksAndUTF16(t *testing.T) {
	// 1. Multi-block markdown exceeding 4096 UTF-16 units keeps leading blocks,
	// truncates the overflowing <pre><code> block cleanly with valid closing tags,
	// and drops trailing blocks entirely.
	var sb strings.Builder
	sb.WriteString("1. Root Cause Analysis (RCA)\n")
	sb.WriteString("Pod **api-server** failed with `OOMKilled` & `<err>`.\n\n")
	sb.WriteString("2. Suspected Commit / Live Drift\n")
	sb.WriteString("> Drift detected on [commit abc](https://example.com/commit/abc?x=1&y=2)\n\n")
	sb.WriteString("3. Matched Runbook Section\n")
	sb.WriteString("- Section 3.1 Memory Guard\n\n")
	sb.WriteString("4. Suggested Manual Rollback Commands\n")
	sb.WriteString("```\n")
	for i := range 180 {
		fmt.Fprintf(&sb, "kubectl -n prod logs pod-%03d --previous # 🔥 & <check>\n", i)
	}
	sb.WriteString("```\n\n")
	sb.WriteString("### Trailing Dropped Section\nShould never appear in truncated output\n")

	out := FormatTelegramHTML("NodePressure", "production", sb.String(), false)
	if u := UTF16Len(out); u > telegramMaxUTF16 {
		t.Fatalf("FormatTelegramHTML exceeded 4096 UTF-16 units: got %d", u)
	}
	if !strings.Contains(out, "<b>1. Root Cause Analysis (RCA)</b>") ||
		!strings.Contains(out, "<b>4. Suggested Manual Rollback Commands</b>") {
		t.Fatalf("expected leading sections to be preserved:\n%s", out)
	}
	if strings.Contains(out, "Trailing Dropped Section") {
		t.Fatalf("expected trailing block after overflowing code block to be dropped:\n%s", out)
	}
	if strings.Count(out, "<pre><code>") != 1 || strings.Count(out, "</code></pre>") != 1 {
		t.Fatalf("expected cleanly closed <pre><code>...</code></pre> block:\n%s", out)
	}
	if !strings.HasSuffix(out, "\n…") {
		t.Fatalf("expected truncation ellipsis suffix, got tail %q", out[max(0, len(out)-20):])
	}

	// 2. Surrogate-pair heavy input + inline links & entities must never split
	// UTF-16 surrogate pairs, HTML tags, or HTML entities.
	emojiLine := strings.Repeat("🔥 **alert** & `cmd` [runbook](https://example.com/a?b=1&c=2) ", 250)
	outEmoji := FormatTelegramHTML("🔥 EmojiTitle 🔥", "prod-eu", emojiLine, true)
	if u := UTF16Len(outEmoji); u > telegramMaxUTF16 {
		t.Fatalf("surrogate-heavy FormatTelegramHTML exceeded 4096 UTF-16 units: got %d", u)
	}
	if strings.Count(outEmoji, "<a ") != strings.Count(outEmoji, "</a>") ||
		strings.Count(outEmoji, "<b>") != strings.Count(outEmoji, "</b>") ||
		strings.Count(outEmoji, "<code>") != strings.Count(outEmoji, "</code>") {
		t.Fatalf("mismatched HTML tags in truncated output:\n%s", outEmoji)
	}
	// Verify no broken trailing entity fragment before "\n…".
	trimmed := strings.TrimSuffix(outEmoji, "\n…")
	if lastAmp := strings.LastIndexByte(trimmed, '&'); lastAmp >= 0 {
		tail := trimmed[lastAmp:]
		if !strings.Contains(tail, ";") {
			t.Fatalf("truncated output broke an HTML entity: tail=%q", tail)
		}
	}

	// 3. Blockquote-heavy body overflowing mid-blockquote closes </blockquote> cleanly.
	var quoteBody strings.Builder
	for i := range 200 {
		fmt.Fprintf(&quoteBody, "> diagnostic line %03d with <tag> & details\n", i)
	}
	outQuote := FormatTelegramHTML("QuoteOverflow", "prod", quoteBody.String(), false)
	if u := UTF16Len(outQuote); u > telegramMaxUTF16 {
		t.Fatalf("quote FormatTelegramHTML exceeded 4096 UTF-16 units: got %d", u)
	}
	if strings.Count(outQuote, "<blockquote>") != 1 || strings.Count(outQuote, "</blockquote>") != 1 {
		t.Fatalf("expected balanced <blockquote>...</blockquote>:\n%s", outQuote)
	}

	// 4. Short body matches MarkdownToTelegramHTML output verbatim.
	shortMD := "1. Root Cause Analysis (RCA)\nAll good\n```\necho ok\n```"
	shortOut := FormatTelegramHTML("Short", "prod", shortMD, false)
	if !strings.Contains(shortOut, MarkdownToTelegramHTML(shortMD)) {
		t.Fatalf("short FormatTelegramHTML diverged from MarkdownToTelegramHTML:\n%s", shortOut)
	}
}

func TestDedupCacheTimedSeenSetEdgeCases(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var cache dedupCache
	cache.configure(30*time.Minute, 2)

	// 1. Batch deduplication inside a single Alertmanager payload.
	freshIdx, keys, ts := cache.reserveMany([]string{"k1", "k1", "k2"}, now)
	if len(freshIdx) != 2 || len(keys) != 2 || keys[0] != "k1" || keys[1] != "k2" {
		t.Fatalf("unexpected reserveMany result: idx=%v keys=%v", freshIdx, keys)
	}

	// 2. Shorten k1 to 60s, then force capacity eviction of k1 by inserting k3 & k4.
	cache.shorten([]string{"k1"}, ts, now.Add(60*time.Second), now)
	_, _, _ = cache.reserveMany([]string{"k3", "k4"}, now.Add(5*time.Second))
	if cache.len() > 2 {
		t.Fatalf("expected bounded len <= 2, got %d", cache.len())
	}

	// 3. Stale rollback or shorten timestamp must NOT evict or shorten newer reservation.
	ok, tsNew := cache.reserveOne("k4", now.Add(35*time.Minute))
	if !ok {
		t.Fatal("expected k4 to be fresh after DedupTTL elapsed")
	}
	cache.shorten([]string{"k4"}, ts, now.Add(35*time.Minute+5*time.Second), now.Add(35*time.Minute))
	if okShortDup, _ := cache.reserveOne("k4", now.Add(35*time.Minute+10*time.Second)); okShortDup {
		t.Fatal("stale shorten timestamp shortened newer reservation for k4")
	}
	cache.rollback([]string{"k4"}, ts) // old ts != tsNew
	if okDup, _ := cache.reserveOne("k4", now.Add(35*time.Minute+time.Second)); okDup {
		t.Fatal("stale rollback deleted newer reservation for k4")
	}
	// Matching rollback removes k4 cleanly.
	cache.rollback([]string{"k4"}, tsNew)
	if okRetry, _ := cache.reserveOne("k4", now.Add(35*time.Minute+time.Second)); !okRetry {
		t.Fatal("matching rollback should allow immediate retry of k4")
	}

	// 4. Non-rate-limit HTTP 500 error body containing "14290" or "429ms" must not trigger RateLimitError.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("query id 14290 failed after 429ms"))
	}))
	defer srv.Close()

	b := New(Config{
		HolmesURL:     srv.URL,
		HolmesTimeout: 5 * time.Second,
	}, srv.Client())
	_, err := b.callHolmes(t.Context(), "test")
	if err == nil {
		t.Fatal("expected error on HTTP 500")
	}
	var rlErr *RateLimitError
	if errors.As(err, &rlErr) {
		t.Fatalf("non-429 substring triggered RateLimitError: %v", err)
	}
}

func TestSelfHealPayloadValidationFilterDedupAnd413(t *testing.T) {
	cfg := Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		AllowUnauthenticatedWebhooks: true,
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 1,
		MinSeverity:                  "warning",
	}
	b := New(cfg, &http.Client{Timeout: time.Second})
	mux := b.ServeMux()

	// 1. Invalid JSON / non-object / missing required fields -> 400.
	badBodies := []struct {
		name string
		body string
	}{
		{"empty", ""},
		{"array", "[]"},
		{"malformed", "{bad"},
		{"missing_all", `{}`},
		{"missing_source_module", `{"guardrail_reason":"unfenced_stateful","target_name":"node-1"}`},
		{"missing_guardrail_reason", `{"source_module":"dead-node-sweeper","target_name":"node-1"}`},
		{"missing_target_name", `{"source_module":"dead-node-sweeper","guardrail_reason":"unfenced_stateful"}`},
		{"whitespace_target_name", `{"source_module":"dead-node-sweeper","guardrail_reason":"unfenced_stateful","target_name":"   "}`},
	}
	for _, tc := range badBodies {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", strings.NewReader(tc.body))
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d %s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 2. MIN_SEVERITY=warning filters info severity -> 202 {"status":"filtered"}.
	infoBody := `{"source_module":"pvc-auto-expand","severity":"info","guardrail_reason":"cooldown","target_kind":"PVC","target_namespace":"data","target_name":"pg-data"}`
	recInfo := httptest.NewRecorder()
	mux.ServeHTTP(recInfo, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", strings.NewReader(infoBody)))
	if recInfo.Code != http.StatusAccepted || !strings.Contains(recInfo.Body.String(), `"filtered"`) {
		t.Fatalf("expected 202 filtered for info under MIN_SEVERITY=warning, got %d %s", recInfo.Code, recInfo.Body.String())
	}

	// 3. Dedup key format.
	p := SelfHealPayload{
		SourceModule:    "dead-node-sweeper",
		Severity:        "critical",
		GuardrailReason: "unfenced_stateful",
		TargetKind:      "Node",
		TargetNamespace: "",
		TargetName:      "worker-03",
	}
	if got, want := SelfHealDedupKey(p), "selfheal:dead-node-sweeper:Node::worker-03:unfenced_stateful"; got != want {
		t.Fatalf("SelfHealDedupKey = %q, want %q", got, want)
	}

	// 4. First valid non-critical request queues; second duplicates; third hits queue-full and rolls back dedup.
	valid1 := `{"source_module":"node-hang-precordon","severity":"error","guardrail_reason":"fleet_cap_exceeded","target_kind":"Node","target_namespace":"","target_name":"worker-01"}`
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", strings.NewReader(valid1)))
	if rec1.Code != http.StatusAccepted || !strings.Contains(rec1.Body.String(), `"queued"`) {
		t.Fatalf("expected 202 queued, got %d %s", rec1.Code, rec1.Body.String())
	}

	recDup := httptest.NewRecorder()
	mux.ServeHTTP(recDup, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", strings.NewReader(valid1)))
	if recDup.Code != http.StatusAccepted || !strings.Contains(recDup.Body.String(), `"deduplicated"`) {
		t.Fatalf("expected 202 deduplicated, got %d %s", recDup.Code, recDup.Body.String())
	}

	valid2 := `{"source_module":"celpolicy","severity":"critical","guardrail_reason":"breaker_failed","target_kind":"ValidatingAdmissionPolicy","target_namespace":"","target_name":"deny-privileged"}`
	recFull := httptest.NewRecorder()
	mux.ServeHTTP(recFull, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", strings.NewReader(valid2)))
	if recFull.Code != http.StatusAccepted || !strings.Contains(recFull.Body.String(), `"dropped_queue_full"`) {
		t.Fatalf("expected 202 dropped_queue_full, got %d %s", recFull.Code, recFull.Body.String())
	}

	// Drain queue and confirm valid2 dedup reservation was rolled back.
	_, _ = b.tryDequeueJob()
	recRetry := httptest.NewRecorder()
	mux.ServeHTTP(recRetry, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", strings.NewReader(valid2)))
	if recRetry.Code != http.StatusAccepted || !strings.Contains(recRetry.Body.String(), `"queued"`) {
		t.Fatalf("expected rolled-back valid2 to queue on retry, got %d %s", recRetry.Code, recRetry.Body.String())
	}
	b.fastPathWG.Wait()

	// 5. HTTP 413 oversize body.
	oversized := bytes.Repeat([]byte("a"), defaultMaxBodyBytes+128)
	rec413 := httptest.NewRecorder()
	mux.ServeHTTP(rec413, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", bytes.NewReader(oversized)))
	if rec413.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized /webhook/selfheal body, got %d %s", rec413.Code, rec413.Body.String())
	}

	metrics := b.RenderPrometheus()
	if !strings.Contains(metrics, `holmes_bridge_webhooks_received_total{source="selfheal",outcome="queued"} 2`) ||
		!strings.Contains(metrics, `holmes_bridge_webhooks_received_total{source="selfheal",outcome="deduplicated"} 1`) ||
		!strings.Contains(metrics, `holmes_bridge_webhooks_received_total{source="selfheal",outcome="dropped_queue_full"} 1`) ||
		!strings.Contains(metrics, `holmes_bridge_webhooks_received_total{source="selfheal",outcome="filtered"} 1`) ||
		!strings.Contains(metrics, `holmes_bridge_webhooks_received_total{source="selfheal",outcome="too_large"} 1`) {
		t.Fatalf("unexpected selfheal metrics:\n%s", metrics)
	}
}

func TestSelfHealAuthOverrideAndFallback(t *testing.T) {
	t.Setenv("WEBHOOK_AUTH_TOKEN", "general-secret")
	t.Setenv("SELFHEAL_WEBHOOK_AUTH_TOKEN", "selfheal-secret")
	envCfg := ConfigFromEnv()
	if envCfg.WebhookAuthToken != "general-secret" || envCfg.SelfHealWebhookAuthToken != "selfheal-secret" {
		t.Fatalf("unexpected ConfigFromEnv auth tokens: %+v", envCfg)
	}

	validBody := []byte(`{"source_module":"etcd-cluster-health-guard","severity":"error","guardrail_reason":"corrupt_alarm","target_kind":"Node","target_name":"cp-1"}`)

	// 1. Dedicated SELFHEAL_WEBHOOK_AUTH_TOKEN overrides WEBHOOK_AUTH_TOKEN for /webhook/selfheal.
	bOverride := New(Config{
		ClusterName:              "prod",
		WebhookAuthToken:         "general-secret",
		SelfHealWebhookAuthToken: "selfheal-secret",
		HolmesURL:                "http://holmes.local/api/chat",
		QueueMaxSize:             4,
	}, nil)
	muxOverride := bOverride.ServeMux()

	// General token must be rejected on /webhook/selfheal when override is set.
	reqWrongBearer := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", bytes.NewReader(validBody))
	reqWrongBearer.Header.Set("Authorization", "Bearer general-secret")
	recWrongBearer := httptest.NewRecorder()
	muxOverride.ServeHTTP(recWrongBearer, reqWrongBearer)
	if recWrongBearer.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when using general token against overridden /webhook/selfheal, got %d", recWrongBearer.Code)
	}

	// Selfheal Bearer token succeeds.
	reqGoodBearer := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", bytes.NewReader(validBody))
	reqGoodBearer.Header.Set("Authorization", "Bearer selfheal-secret")
	recGoodBearer := httptest.NewRecorder()
	muxOverride.ServeHTTP(recGoodBearer, reqGoodBearer)
	if recGoodBearer.Code != http.StatusAccepted || !strings.Contains(recGoodBearer.Body.String(), `"queued"`) {
		t.Fatalf("expected 202 queued with selfheal Bearer, got %d %s", recGoodBearer.Code, recGoodBearer.Body.String())
	}

	// Selfheal HMAC succeeds.
	reqGoodHMAC := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", bytes.NewReader(validBody))
	reqGoodHMAC.Header.Set("X-Webhook-Signature-256", signWebhookBody("selfheal-secret", validBody))
	recGoodHMAC := httptest.NewRecorder()
	muxOverride.ServeHTTP(recGoodHMAC, reqGoodHMAC)
	if recGoodHMAC.Code != http.StatusAccepted || !strings.Contains(recGoodHMAC.Body.String(), `"queued"`) {
		t.Fatalf("expected 202 queued with selfheal HMAC, got %d %s", recGoodHMAC.Code, recGoodHMAC.Body.String())
	}

	// Oversize body with valid auth returns 413.
	oversized := bytes.Repeat([]byte("x"), defaultMaxBodyBytes+64)
	req413 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", bytes.NewReader(oversized))
	req413.Header.Set("Authorization", "Bearer selfheal-secret")
	rec413 := httptest.NewRecorder()
	muxOverride.ServeHTTP(rec413, req413)
	if rec413.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for authenticated oversized selfheal body, got %d", rec413.Code)
	}

	// 2. When SELFHEAL_WEBHOOK_AUTH_TOKEN is empty, /webhook/selfheal falls back to WEBHOOK_AUTH_TOKEN.
	bFallback := New(Config{
		ClusterName:      "prod",
		WebhookAuthToken: "general-secret",
		HolmesURL:        "http://holmes.local/api/chat",
		QueueMaxSize:     4,
	}, nil)
	muxFallback := bFallback.ServeMux()

	recMissing := httptest.NewRecorder()
	muxFallback.ServeHTTP(recMissing, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", bytes.NewReader(validBody)))
	if recMissing.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth on fallback /webhook/selfheal, got %d", recMissing.Code)
	}

	reqFallbackHMAC := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", bytes.NewReader(validBody))
	reqFallbackHMAC.Header.Set("X-Webhook-Signature-256", signWebhookBody("general-secret", validBody))
	recFallbackHMAC := httptest.NewRecorder()
	muxFallback.ServeHTTP(recFallbackHMAC, reqFallbackHMAC)
	if recFallbackHMAC.Code != http.StatusAccepted || !strings.Contains(recFallbackHMAC.Body.String(), `"queued"`) {
		t.Fatalf("expected 202 queued with fallback WEBHOOK_AUTH_TOKEN HMAC, got %d %s", recFallbackHMAC.Code, recFallbackHMAC.Body.String())
	}
}

func TestSelfHealCriticalHybridDeliveryAndRedaction(t *testing.T) {
	holmesStarted := make(chan string, 2)
	releaseHolmes := make(chan struct{})
	tgCh := make(chan string, 4)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			var p map[string]string
			_ = json.Unmarshal(body, &p)
			holmesStarted <- p["ask"]
			<-releaseHolmes
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"1. Root Cause Analysis (RCA)\nEtcd alarm CORRUPT confirmed.\n4. Suggested Manual Rollback Commands\n` + "```" + `\netcdctl alarm list\n` + "```" + `"}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			var p map[string]any
			_ = json.Unmarshal(body, &p)
			txt, _ := p["text"].(string)
			tgCh <- txt
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	b := New(Config{
		ClusterName:                  "prod-eu",
		TelegramChatID:               "-1001",
		TelegramBotToken:             "secret-bot-tok",
		TelegramAPIBase:              srv.URL,
		HolmesURL:                    srv.URL + "/api/chat",
		AllowUnauthenticatedWebhooks: true,
		HolmesTimeout:                5 * time.Second,
		DedupTTL:                     10 * time.Minute,
		QueueMaxSize:                 4,
		TelegramMaxRetryAfter:        time.Second,
	}, srv.Client())
	mux := b.ServeMux()

	wCtx, wCancel := context.WithCancel(t.Context())
	workerDone := b.StartWorker(wCtx)
	defer func() {
		wCancel()
		<-workerDone
	}()

	payload := SelfHealPayload{
		SourceModule:      "etcd-cluster-health-guard",
		Severity:          "CRITICAL",
		GuardrailReason:   "etcd_corrupt_alarm",
		TargetKind:        "Node",
		TargetNamespace:   "",
		TargetName:        "cp-node-01",
		EvidenceSummary:   "member=cp-node-01 Authorization: Bearer topsecret-bearer-999 dsn=postgresql://admin:dbpass99@etcd:5432/kine",
		ManualRunbookHint: "runbook#etcd-corrupt auth_token=hintsecret123",
	}
	raw, _ := json.Marshal(payload)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", bytes.NewReader(raw)))
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"queued"`) {
		t.Fatalf("expected 202 queued, got %d %s", rec.Code, rec.Body.String())
	}

	// Wait for HolmesGPT to be called (and stay blocked on releaseHolmes), proving
	// fast-path Telegram arrives with ZERO LLM wait.
	var prompt string
	select {
	case prompt = <-holmesStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("expected background HolmesGPT job to start")
	}

	var fastMsg string
	select {
	case fastMsg = <-tgCh:
	case <-time.After(3 * time.Second):
		t.Fatal("expected immediate fast-path Telegram alert while HolmesGPT is still blocked")
	}

	for _, secret := range []string{"topsecret-bearer-999", "dbpass99@", "hintsecret123"} {
		if strings.Contains(fastMsg, secret) {
			t.Fatalf("secret %q leaked in fast-path Telegram alert:\n%s", secret, fastMsg)
		}
		if strings.Contains(prompt, secret) {
			t.Fatalf("secret %q leaked in BuildSelfHealPrompt:\n%s", secret, prompt)
		}
	}
	if !strings.Contains(fastMsg, "etcd-cluster-health-guard") ||
		!strings.Contains(fastMsg, "etcd_corrupt_alarm") ||
		!strings.Contains(fastMsg, "Node/cp-node-01") ||
		!strings.Contains(fastMsg, "HolmesGPT RCA queued") ||
		!strings.Contains(fastMsg, "runbook#etcd-corrupt") {
		t.Fatalf("fast-path Telegram alert missing expected guardrail/runbook fields:\n%s", fastMsg)
	}
	if !strings.Contains(prompt, "strictly READ-ONLY tools") ||
		!strings.Contains(prompt, "NEVER execute or propose autonomous mutations") ||
		!strings.Contains(prompt, "runbook#etcd-corrupt") {
		t.Fatalf("BuildSelfHealPrompt missing read-only or runbook guidance:\n%s", prompt)
	}

	// Release HolmesGPT -> second Telegram message delivers the RCA.
	close(releaseHolmes)
	var rcaMsg string
	select {
	case rcaMsg = <-tgCh:
	case <-time.After(3 * time.Second):
		t.Fatal("expected HolmesGPT RCA Telegram message after Holmes completed")
	}
	if !strings.Contains(rcaMsg, "Etcd alarm CORRUPT confirmed") {
		t.Fatalf("unexpected RCA Telegram message:\n%s", rcaMsg)
	}
}

func TestSelfHealNonCriticalHolmesFirstDelivery(t *testing.T) {
	holmesStarted := make(chan struct{}, 1)
	releaseHolmes := make(chan struct{})
	tgCh := make(chan string, 2)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			holmesStarted <- struct{}{}
			<-releaseHolmes
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"1. Root Cause Analysis (RCA)\nPVC fill pause triggered cleanly."}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			var p map[string]any
			_ = json.Unmarshal(body, &p)
			txt, _ := p["text"].(string)
			tgCh <- txt
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	b := New(Config{
		ClusterName:                  "prod",
		TelegramChatID:               "-1001",
		TelegramBotToken:             "tok",
		TelegramAPIBase:              srv.URL,
		HolmesURL:                    srv.URL + "/api/chat",
		AllowUnauthenticatedWebhooks: true,
		HolmesTimeout:                5 * time.Second,
		DedupTTL:                     10 * time.Minute,
		QueueMaxSize:                 4,
		TelegramMaxRetryAfter:        time.Second,
	}, srv.Client())
	mux := b.ServeMux()

	wCtx, wCancel := context.WithCancel(t.Context())
	workerDone := b.StartWorker(wCtx)
	defer func() {
		wCancel()
		<-workerDone
	}()

	body := `{"source_module":"pvc-auto-expand","severity":"warning","guardrail_reason":"runaway_fill_pause","target_kind":"PersistentVolumeClaim","target_namespace":"logs","target_name":"loki-chunks","evidence_summary":"fill rate 2GiB/min","manual_runbook_hint":"check loki ingester"}`
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", strings.NewReader(body)))
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"queued"`) {
		t.Fatalf("expected 202 queued, got %d %s", rec.Code, rec.Body.String())
	}

	select {
	case <-holmesStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("expected HolmesGPT worker to start for non-critical selfheal")
	}

	// While HolmesGPT is blocked, non-critical selfheal MUST NOT send fast-path Telegram.
	select {
	case unexpected := <-tgCh:
		t.Fatalf("non-critical selfheal must go through HolmesGPT first, got premature Telegram:\n%s", unexpected)
	case <-time.After(80 * time.Millisecond):
	}

	close(releaseHolmes)
	select {
	case msg := <-tgCh:
		if !strings.Contains(msg, "PVC fill pause triggered cleanly") {
			t.Fatalf("unexpected Holmes RCA Telegram message:\n%s", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("expected Telegram RCA after HolmesGPT finished")
	}
}

func TestREV1HGB01RunDrainsInFlightWebhookBeforeStoppingWorker(t *testing.T) {
	var holmesCalled atomic.Int32
	var tgRCACalled atomic.Int32
	var tgFastFinished atomic.Bool

	tgFastStarted := make(chan struct{})
	var tgFastStartedOnce sync.Once
	releaseTGFast := make(chan struct{})
	var releaseTGFastOnce sync.Once
	closeTGFast := func() { releaseTGFastOnce.Do(func() { close(releaseTGFast) }) }

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			holmesCalled.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"root cause confirmed"}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			var p map[string]any
			_ = json.Unmarshal(body, &p)
			txt, _ := p["text"].(string)
			if strings.Contains(txt, "HolmesGPT RCA queued") {
				tgFastStartedOnce.Do(func() { close(tgFastStarted) })
				<-releaseTGFast
				tgFastFinished.Store(true)
			} else {
				tgRCACalled.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()
	defer closeTGFast()

	port := freeTCPPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	webhookEntered := make(chan struct{})
	var webhookEnteredOnce sync.Once
	releaseWebhook := make(chan struct{})
	var releaseWebhookOnce sync.Once
	closeWebhook := func() { releaseWebhookOnce.Do(func() { close(releaseWebhook) }) }
	defer closeWebhook()

	wrapWebhook := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/webhook/selfheal" {
				webhookEnteredOnce.Do(func() { close(webhookEntered) })
				<-releaseWebhook
			}
			next.ServeHTTP(w, r)
		})
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- runWithHandlerWrapper(ctx, Config{
			Host:                  "127.0.0.1",
			Port:                  port,
			WebhookAuthToken:      "drain-test-token",
			ClusterName:           "prod",
			HolmesURL:             backend.URL + "/api/chat",
			HolmesTimeout:         5 * time.Second,
			TelegramAPIBase:       backend.URL,
			TelegramBotToken:      "tok",
			TelegramChatID:        "-1001",
			TelegramMaxRetryAfter: time.Second,
			QueueMaxSize:          8,
			DedupTTL:              5 * time.Minute,
		}, wrapWebhook)
	}()

	client := &http.Client{Timeout: 5 * time.Second}
	ready := false
	for range 40 {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("http://%s/readyz", addr), nil)
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		t.Fatal("expected bridge /readyz to become ready")
	}

	type postResult struct {
		status int
		body   string
		err    error
	}
	postCh := make(chan postResult, 1)
	go func() {
		payload := `{"source_module":"etcd-cluster-health-guard","severity":"critical","guardrail_reason":"etcd_corrupt_alarm","target_kind":"Node","target_name":"cp-node-01","evidence_summary":"alarm=CORRUPT"}`
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, fmt.Sprintf("http://%s/webhook/selfheal", addr), strings.NewReader(payload))
		if err != nil {
			postCh <- postResult{err: err}
			return
		}
		req.Header.Set("Authorization", "Bearer drain-test-token")
		resp, err := client.Do(req)
		if err != nil {
			postCh <- postResult{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		b, readErr := io.ReadAll(resp.Body)
		postCh <- postResult{status: resp.StatusCode, body: string(b), err: readErr}
	}()

	select {
	case <-webhookEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for webhook handler to become in-flight")
	}

	// Cancel Run's ctx while the webhook request is still in-flight, and wait
	// until srv.Shutdown has closed the listener before releasing the handler.
	cancel()
	listenerClosed := false
	dialer := &net.Dialer{Timeout: 50 * time.Millisecond}
	for range 80 {
		conn, err := dialer.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			listenerClosed = true
			break
		}
		_ = conn.Close()
		time.Sleep(10 * time.Millisecond)
	}
	if !listenerClosed {
		t.Fatal("expected srv.Shutdown to close webhook listener after ctx cancellation")
	}

	closeWebhook()

	var postRes postResult
	select {
	case postRes = <-postCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight webhook response")
	}
	if postRes.err != nil {
		t.Fatalf("in-flight webhook failed: %v", postRes.err)
	}
	if postRes.status != http.StatusAccepted || !strings.Contains(postRes.body, `"queued"`) {
		t.Fatalf("expected 202 queued for in-flight webhook, got %d %q", postRes.status, postRes.body)
	}

	select {
	case <-tgFastStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("expected selfheal fast-path Telegram goroutine to start")
	}

	// Run must wait for the fast-path Telegram goroutine before returning.
	select {
	case err := <-errCh:
		t.Fatalf("Run returned before fast-path Telegram goroutine completed: %v", err)
	case <-time.After(25 * time.Millisecond):
	}

	closeTGFast()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run returned error on shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Run to finish shutdown")
	}

	if !tgFastFinished.Load() {
		t.Fatal("expected fast-path Telegram goroutine to finish before Run returned")
	}
	if holmesCalled.Load() != 1 {
		t.Fatalf("expected queued job from in-flight webhook to be processed once, got %d", holmesCalled.Load())
	}
	if tgRCACalled.Load() != 1 {
		t.Fatalf("expected Holmes RCA Telegram delivery once, got %d", tgRCACalled.Load())
	}
}

func TestPaceTelegramCancelledContextNoSlotPoisoning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := New(Config{
			TelegramMinInterval: 2 * time.Second,
		}, nil)
		seed := time.Now()
		b.tgMu.Lock()
		b.lastTelegramSent = seed
		b.tgMu.Unlock()

		// Cancel 5 concurrent callers while waiting; none may advance lastTelegramSent.
		for range 5 {
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				done <- b.paceTelegram(ctx)
			}()
			synctest.Wait()
			cancel()
			if err := <-done; err == nil {
				t.Fatal("expected cancelled paceTelegram to return error")
			}
		}

		b.tgMu.Lock()
		got := b.lastTelegramSent
		b.tgMu.Unlock()
		if !got.Equal(seed) {
			t.Fatalf("cancelled paceTelegram poisoned lastTelegramSent: got %v, want %v", got, seed)
		}
	})
}

func TestBoundedSelfHealFastPathConcurrency(t *testing.T) {
	var inFlight, maxSeen, delivered atomic.Int32
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/sendMessage") {
			cur := inFlight.Add(1)
			for {
				prev := maxSeen.Load()
				if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
					break
				}
			}
			<-gate
			inFlight.Add(-1)
			delivered.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	b := New(Config{
		ClusterName:           "prod",
		TelegramChatID:        "-1001",
		TelegramBotToken:      "tok",
		TelegramAPIBase:       srv.URL,
		HolmesURL:             srv.URL + "/api/chat",
		QueueMaxSize:          100,
		TelegramMaxRetryAfter: time.Second,
	}, srv.Client())

	// Phase 1: saturate all 8 workers on <-gate so none are draining fastPathQueue.
	for i := range defaultFastPathMaxConcurrency {
		b.sendSelfHealCriticalAlertAsync(SelfHealPayload{
			SourceModule:    "test-mod",
			Severity:        "critical",
			GuardrailReason: "reason",
			TargetName:      fmt.Sprintf("inflight-%d", i),
		})
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && inFlight.Load() < defaultFastPathMaxConcurrency {
		time.Sleep(5 * time.Millisecond)
	}
	if inFlight.Load() != defaultFastPathMaxConcurrency {
		close(gate)
		t.Fatalf("expected %d workers saturated on gate, got %d", defaultFastPathMaxConcurrency, inFlight.Load())
	}

	// Phase 2: concurrently enqueue defaultFastPathQueueSize+10 items while workers are blocked;
	// exactly defaultFastPathQueueSize (32) queue and 10 drop cleanly without stranding or hanging.
	const burst = defaultFastPathQueueSize + 10
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range burst {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			b.sendSelfHealCriticalAlertAsync(SelfHealPayload{
				SourceModule:    "test-mod",
				Severity:        "critical",
				GuardrailReason: "reason",
				TargetName:      fmt.Sprintf("node-%d", idx),
			})
		}(i)
	}
	close(start)
	wg.Wait()

	if maxSeen.Load() > defaultFastPathMaxConcurrency {
		close(gate)
		t.Fatalf("fast-path concurrency exceeded cap %d: maxSeen=%d", defaultFastPathMaxConcurrency, maxSeen.Load())
	}
	close(gate)

	done := make(chan struct{})
	go func() {
		b.fastPathWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("fastPathWG.Wait hung (stranded item or lost wakeup)")
	}
	const wantDelivered = defaultFastPathMaxConcurrency + defaultFastPathQueueSize
	if got := delivered.Load(); got != wantDelivered {
		t.Fatalf("expected %d delivered fast-path alerts, got %d", wantDelivered, got)
	}

	// Verify another wave still spawns workers after queue drained cleanly.
	b.sendSelfHealCriticalAlertAsync(SelfHealPayload{
		SourceModule:    "test-mod",
		Severity:        "critical",
		GuardrailReason: "reason",
		TargetName:      "node-after-drain",
	})
	b.fastPathWG.Wait()
	if got := delivered.Load(); got != wantDelivered+1 {
		t.Fatalf("expected %d delivered after second wave, got %d", wantDelivered+1, got)
	}
}

func TestMinSeverityUnknownFailOpenAndFluxFiltering(t *testing.T) {
	oldLog := slog.Default()
	var logBuf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, nil)))
	defer slog.SetDefault(oldLog)

	// 1. Alertmanager unknown/custom severities ("page", "sev1", "high", "") fail open + warn (redacting secrets in item/severity).
	amPayload := map[string]any{
		"alerts": []any{
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "A1 password=leaksecret123", "severity": "page"}},
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "A2", "severity": "sev1"}},
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "A3", "severity": "high"}},
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "A4", "severity": ""}},
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "A5", "severity": "info"}},
		},
	}
	kept := FilterAlertmanagerPayload(amPayload, nil, "warning")
	if len(kept) != 4 {
		t.Fatalf("expected 4 unknown/custom alerts to fail open under MIN_SEVERITY=warning (dropping only info), got %d: %+v", len(kept), kept)
	}
	if !strings.Contains(logBuf.String(), "failing open") {
		t.Fatalf("expected warning log for unknown severity fail-open, got: %q", logBuf.String())
	}
	if strings.Contains(logBuf.String(), "leaksecret123") {
		t.Fatalf("secret leaked in Alertmanager unknown-severity warning log: %q", logBuf.String())
	}

	// 2. Flux applies MIN_SEVERITY consistently and fails open on unknown severities (redacting secrets in name/severity).
	fluxInfo := map[string]any{"severity": "info", "involvedObject": map[string]any{"kind": "Kustomization", "name": "k1"}}
	fluxWarn := map[string]any{"severity": "warning", "involvedObject": map[string]any{"kind": "Kustomization", "name": "k2"}}
	fluxErr := map[string]any{"severity": "error", "involvedObject": map[string]any{"kind": "Kustomization", "name": "k3"}}
	fluxPage := map[string]any{"severity": "page", "involvedObject": map[string]any{"kind": "Kustomization", "name": "k4-123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789"}}

	if !FilterFluxPayload(fluxInfo, "info") {
		t.Fatal("expected info Flux event to pass with MIN_SEVERITY=info")
	}
	if FilterFluxPayload(fluxInfo, "warning") {
		t.Fatal("expected info Flux event to be dropped with MIN_SEVERITY=warning")
	}
	if FilterFluxPayload(fluxWarn, "error") {
		t.Fatal("expected warning Flux event to be dropped with MIN_SEVERITY=error")
	}
	if FilterFluxPayload(fluxErr, "critical") {
		t.Fatal("expected error Flux event to be dropped with MIN_SEVERITY=critical")
	}
	if !FilterFluxPayload(fluxPage, "critical") {
		t.Fatal("expected unknown Flux severity 'page' to fail open with MIN_SEVERITY=critical")
	}
	if strings.Contains(logBuf.String(), "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789") {
		t.Fatalf("secret leaked in Flux unknown-severity warning log: %q", logBuf.String())
	}

	// 3. SelfHeal unknown severity fails open under MIN_SEVERITY=critical.
	if !FilterSelfHealPayload(SelfHealPayload{SourceModule: "m", Severity: "high", GuardrailReason: "r", TargetName: "t"}, "critical") {
		t.Fatal("expected unknown SelfHeal severity 'high' to fail open under MIN_SEVERITY=critical")
	}
}

func TestRedactSensitiveTextExpandedAndJobTitles(t *testing.T) {
	in := strings.Join([]string{
		"tg=123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789",
		"tg_dash=123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345678-",
		"tg_bare=bot987654321:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345678-",
		"url=https://api.telegram.org/bot999888777:SECRET_TOKEN_123456/sendMessage",
		`password="my secret, pass; {123}"`,
		`secret: 'single quoted, with; {spaces}'`,
		`{"api_key": "json tok, with; {spaces}"}`,
		"http://huser:hpass@proxy.local:8080/x",
		"https://suser:spass@git.example.com/repo.git",
		"rediss://ruser:rpass@cache.local:6379/0",
		"rediss://:emptypass@cache.local:6379/0",
		"amqps://auser:apass@mq.local:5671/vh",
		"nats://nuser:npass@nats.local:4222",
	}, "\n")
	out := RedactSensitiveText(in)
	for _, secret := range []string{
		"123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789",
		"123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345678-",
		"bot987654321:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345678-",
		"999888777:SECRET_TOKEN_123456",
		"my secret, pass; {123}",
		"single quoted, with; {spaces}",
		"json tok, with; {spaces}",
		"hpass",
		"spass",
		"rpass",
		"emptypass",
		"apass",
		"npass",
	} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked in redacted output:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "[REDACTED_TELEGRAM_TOKEN]") || !strings.Contains(out, "/bot[REDACTED]/sendMessage") {
		t.Fatalf("expected Telegram token redaction markers in:\n%s", out)
	}

	// Alertmanager & Flux Job.Title must be redacted at enqueue time.
	b := New(Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		AllowUnauthenticatedWebhooks: true,
		QueueMaxSize:                 4,
	}, nil)
	mux := b.ServeMux()

	amBody := `{"alerts":[{"status":"firing","fingerprint":"t1","labels":{"alertname":"BadAlert password=topsecret123","severity":"critical"}}]}`
	recAM := httptest.NewRecorder()
	mux.ServeHTTP(recAM, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(amBody)))
	if recAM.Code != http.StatusAccepted {
		t.Fatalf("unexpected AM status: %d", recAM.Code)
	}
	jobAM, _ := b.tryDequeueJob()
	if strings.Contains(jobAM.Title, "topsecret123") {
		t.Fatalf("secret leaked in Alertmanager Job.Title: %q", jobAM.Title)
	}

	fluxBody := `{"severity":"error","reason":"Failed","involvedObject":{"kind":"HelmRelease","namespace":"ns","name":"hr-123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789"}}`
	recFlux := httptest.NewRecorder()
	mux.ServeHTTP(recFlux, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/flux", strings.NewReader(fluxBody)))
	if recFlux.Code != http.StatusAccepted {
		t.Fatalf("unexpected Flux status: %d", recFlux.Code)
	}
	jobFlux, _ := b.tryDequeueJob()
	if strings.Contains(jobFlux.Title, "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456789") {
		t.Fatalf("secret leaked in Flux Job.Title: %q", jobFlux.Title)
	}
}

func TestHolmesAndTelegramRejectNon2xxAndTelegramOKFalse(t *testing.T) {
	t.Run("callHolmes_rejects_3xx", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusMultipleChoices) // 300
			_, _ = w.Write([]byte(`{"analysis":"should not pass"}`))
		}))
		defer srv.Close()

		b := New(Config{HolmesURL: srv.URL, HolmesTimeout: 2 * time.Second}, srv.Client())
		if _, err := b.callHolmes(t.Context(), "ask"); err == nil || !strings.Contains(err.Error(), "HTTP 300") {
			t.Fatalf("expected HTTP 300 error from callHolmes, got: %v", err)
		}
	})

	t.Run("sendTelegramMessage_rejects_3xx_and_ok_false", func(t *testing.T) {
		var mode atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			switch mode.Load() {
			case 0:
				w.WriteHeader(http.StatusMultipleChoices)
				_, _ = w.Write([]byte(`{"ok":true}`))
			case 1:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"ok":false,"description":"chat not found"}`))
			default:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html>not json</html>`))
			}
		}))
		defer srv.Close()

		b := New(Config{
			TelegramBotToken:      "tok",
			TelegramChatID:        "-1001",
			TelegramAPIBase:       srv.URL,
			TelegramMaxRetryAfter: time.Second,
		}, srv.Client())

		if err := b.sendTelegramMessage(t.Context(), "hi", ""); err == nil || !strings.Contains(err.Error(), "HTTP 300") {
			t.Fatalf("expected HTTP 300 error, got: %v", err)
		}
		mode.Store(1)
		if err := b.sendTelegramMessage(t.Context(), "hi", ""); err == nil || !strings.Contains(err.Error(), "ok=false") {
			t.Fatalf("expected ok=false error, got: %v", err)
		}
		mode.Store(2)
		if err := b.sendTelegramMessage(t.Context(), "hi", ""); err == nil || !strings.Contains(err.Error(), "invalid JSON") {
			t.Fatalf("expected invalid JSON error, got: %v", err)
		}
	})
}

func TestProcessJobShutdownCancelDeliversFallbackAndRollsBackSleepCancel(t *testing.T) {
	var tgDelivered atomic.Int32
	holmesEntered := make(chan struct{})
	releaseHolmes := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			close(holmesEntered)
			select {
			case <-r.Context().Done():
			case <-releaseHolmes:
			}
			http.Error(w, "cancelled", http.StatusRequestTimeout)
		case strings.Contains(r.URL.Path, "/sendMessage"):
			tgDelivered.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()
	defer close(releaseHolmes)

	b := New(Config{
		ClusterName:              "prod",
		TelegramChatID:           "-1001",
		TelegramBotToken:         "tok",
		TelegramAPIBase:          srv.URL,
		HolmesURL:                srv.URL + "/api/chat",
		HolmesTimeout:            5 * time.Second,
		DedupTTL:                 10 * time.Minute,
		QueueMaxSize:             4,
		TelegramMaxRetryAfter:    time.Second,
		MinInvestigationInterval: 5 * time.Second,
	}, srv.Client())
	b.shutdownDrainBudget = 2 * time.Second

	// 1. Cancel ctx while callHolmes is in-flight -> HB-3: skip bogus Telegram error alert,
	// roll back dedup, and avoid incrementing status="error".
	ok1, reservedAt1 := b.reserveDedupKey("am:fp:inflight-cancel")
	if !ok1 {
		t.Fatal("expected initial dedup reservation to succeed")
	}
	ctx1, cancel1 := context.WithCancel(t.Context())
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		b.ProcessJob(ctx1, Job{
			Source:          "alertmanager",
			Title:           "Alert: NodeDown",
			Prompt:          "check",
			Severity:        "critical",
			FallbackSummary: "alertname=NodeDown",
			DedupKeys:       []string{"am:fp:inflight-cancel"},
			ReservedAt:      reservedAt1,
		})
	}()
	<-holmesEntered
	cancel1()
	<-done1
	if tgDelivered.Load() != 0 {
		t.Fatalf("expected zero bogus Telegram fallback on shutdown cancellation during callHolmes, got %d", tgDelivered.Load())
	}
	if reReserved, _ := b.reserveDedupKey("am:fp:inflight-cancel"); !reReserved {
		t.Fatal("expected dedup reservation to be rolled back on shutdown cancellation during callHolmes")
	}
	if strings.Contains(b.RenderPrometheus(), `holmes_bridge_investigations_total{source="alertmanager",status="error"}`) {
		t.Fatalf("expected no error investigation metric on shutdown cancel:\n%s", b.RenderPrometheus())
	}

	// 2. Cancel ctx during MinInvestigationInterval sleep -> dedup reservation is rolled back.
	ok, reservedAt := b.reserveDedupKey("am:fp:sleep-cancel")
	if !ok {
		t.Fatal("expected initial dedup reservation to succeed")
	}
	ctx2, cancel2 := context.WithCancel(t.Context())
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		b.ProcessJob(ctx2, Job{
			Source:     "alertmanager",
			Title:      "Alert: SleepCancel",
			Prompt:     "check",
			Severity:   "warning",
			DedupKeys:  []string{"am:fp:sleep-cancel"},
			ReservedAt: reservedAt,
		})
	}()
	time.Sleep(25 * time.Millisecond)
	cancel2()
	<-done2

	if reReserved, _ := b.reserveDedupKey("am:fp:sleep-cancel"); !reReserved {
		t.Fatal("expected dedup reservation to be rolled back when MinInvestigationInterval sleep was cancelled")
	}

	// 3. Cancel ctx MID-TELEGRAM-DELIVERY after callHolmes succeeds -> grace window completes delivery.
	tgEntered := make(chan struct{})
	releaseTG := make(chan struct{})
	var tgRCADelivered atomic.Int32
	srvMid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"RCA ready"}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			close(tgEntered)
			select {
			case <-releaseTG:
			case <-r.Context().Done():
				http.Error(w, "aborted", http.StatusRequestTimeout)
				return
			}
			tgRCADelivered.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srvMid.Close()

	bMid := New(Config{
		ClusterName:           "prod",
		TelegramChatID:        "-1001",
		TelegramBotToken:      "tok",
		TelegramAPIBase:       srvMid.URL,
		HolmesURL:             srvMid.URL + "/api/chat",
		HolmesTimeout:         5 * time.Second,
		TelegramMaxRetryAfter: time.Second,
	}, srvMid.Client())
	bMid.shutdownDrainBudget = 2 * time.Second

	ctx3, cancel3 := context.WithCancel(t.Context())
	done3 := make(chan struct{})
	go func() {
		defer close(done3)
		bMid.ProcessJob(ctx3, Job{
			Source:   "alertmanager",
			Title:    "Alert: MidCancel",
			Prompt:   "check",
			Severity: "critical",
		})
	}()
	<-tgEntered
	cancel3()
	time.Sleep(25 * time.Millisecond)
	close(releaseTG)
	<-done3
	if tgRCADelivered.Load() != 1 {
		t.Fatalf("expected mid-delivery cancel to complete Telegram RCA under grace timeout, got %d", tgRCADelivered.Load())
	}
}

func TestConfigFromEnvFloatSecondsRejectsNonFiniteAndOverflow(t *testing.T) {
	for _, bad := range []string{"NaN", "+Inf", "-Inf", "-5", "1e20", "not-a-num"} {
		t.Setenv("MIN_INVESTIGATION_INTERVAL_SEC", bad)
		t.Setenv("RATE_LIMIT_COOLDOWN_SEC", bad)
		t.Setenv("TELEGRAM_MIN_INTERVAL_SEC", bad)
		t.Setenv("TELEGRAM_MAX_RETRY_AFTER_SEC", bad)
		cfg := ConfigFromEnv()
		if cfg.MinInvestigationInterval != 0 ||
			cfg.RateLimitCooldown != 120*time.Second ||
			cfg.TelegramMinInterval != 0 ||
			cfg.TelegramMaxRetryAfter != 30*time.Second {
			t.Fatalf("bad=%q produced unexpected durations: %+v", bad, cfg)
		}
	}

	t.Setenv("MIN_INVESTIGATION_INTERVAL_SEC", "1.5")
	t.Setenv("RATE_LIMIT_COOLDOWN_SEC", "45.5")
	t.Setenv("TELEGRAM_MIN_INTERVAL_SEC", "0.25")
	t.Setenv("TELEGRAM_MAX_RETRY_AFTER_SEC", "0.1")
	cfg := ConfigFromEnv()
	if cfg.MinInvestigationInterval != 1500*time.Millisecond ||
		cfg.RateLimitCooldown != 45500*time.Millisecond ||
		cfg.TelegramMinInterval != 250*time.Millisecond ||
		cfg.TelegramMaxRetryAfter != time.Second {
		t.Fatalf("valid float seconds produced unexpected durations: %+v", cfg)
	}

	now := time.Unix(1_700_000_000, 0)
	for _, bad := range []string{"NaN", "+Inf", "-1", "1e20"} {
		h := http.Header{"Retry-After": []string{bad}}
		if got := parseRetryAfterHeader(h, now); got != 0 {
			t.Fatalf("parseRetryAfterHeader(%q) = %v, want 0", bad, got)
		}
	}
	if got := parseRetryAfterHeader(http.Header{"Retry-After": []string{"2.5"}}, now); got != 2500*time.Millisecond {
		t.Fatalf("parseRetryAfterHeader(2.5) = %v, want 2.5s", got)
	}
}

func TestRegressionHB1HB2HB4HB7(t *testing.T) {
	// HB-1: critical selfheal payload on queue-full still sends immediate fast-path Telegram alert.
	var fastPathCalls atomic.Int32
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/sendMessage") {
			fastPathCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer tgSrv.Close()

	b1 := New(Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		AllowUnauthenticatedWebhooks: true,
		TelegramAPIBase:              tgSrv.URL,
		TelegramBotToken:             "tok",
		TelegramChatID:               "-1001",
		TelegramMaxRetryAfter:        time.Second,
		QueueMaxSize:                 1,
		DedupTTL:                     5 * time.Minute,
	}, tgSrv.Client())
	b1.enqueueJob(Job{Source: "alertmanager", Title: "filler"})
	mux1 := b1.ServeMux()

	critBody := `{"source_module":"quorum","severity":"critical","guardrail_reason":"deadlock","target_kind":"Node","target_name":"w1"}`
	rec1 := httptest.NewRecorder()
	mux1.ServeHTTP(rec1, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", strings.NewReader(critBody)))
	if rec1.Code != http.StatusAccepted || !strings.Contains(rec1.Body.String(), `"dropped_queue_full"`) {
		t.Fatalf("HB-1 unexpected response: %d %s", rec1.Code, rec1.Body.String())
	}
	b1.fastPathWG.Wait()
	if fastPathCalls.Load() != 1 {
		t.Fatalf("HB-1 fastPathCalls = %d, want 1 even on queue-full", fastPathCalls.Load())
	}

	// HB-2: Alertmanager batch >5 alerts sorts by severity desc, caps to 5, leaves #6..N unreserved in dedup,
	// and notes omitted alerts in prompt + fallback summary.
	b2 := New(Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		AllowUnauthenticatedWebhooks: true,
		TelegramBotToken:             "tok",
		QueueMaxSize:                 8,
		DedupTTL:                     30 * time.Minute,
	}, nil)
	mux2 := b2.ServeMux()
	batchBody := `{"alerts":[
		{"status":"firing","fingerprint":"w1","labels":{"alertname":"Warn1","severity":"warning"}},
		{"status":"firing","fingerprint":"w2","labels":{"alertname":"Warn2","severity":"warning"}},
		{"status":"firing","fingerprint":"w3","labels":{"alertname":"Warn3","severity":"warning"}},
		{"status":"firing","fingerprint":"e1","labels":{"alertname":"Err1","severity":"error"}},
		{"status":"firing","fingerprint":"c1","labels":{"alertname":"Crit1","severity":"critical"}},
		{"status":"firing","fingerprint":"w4","labels":{"alertname":"Warn4","severity":"warning"}},
		{"status":"firing","fingerprint":"w5","labels":{"alertname":"Warn5","severity":"warning"}}
	]}`
	rec2 := httptest.NewRecorder()
	mux2.ServeHTTP(rec2, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(batchBody)))
	if rec2.Code != http.StatusAccepted || !strings.Contains(rec2.Body.String(), `"queued"`) {
		t.Fatalf("HB-2 batch response: %d %s", rec2.Code, rec2.Body.String())
	}
	job2, _ := b2.tryDequeueJob()
	if len(job2.DedupKeys) != 5 {
		t.Fatalf("HB-2 reserved %d dedup keys, want 5", len(job2.DedupKeys))
	}
	if !strings.Contains(job2.Prompt, "Crit1") || !strings.Contains(job2.Prompt, "Err1") || !strings.Contains(job2.Prompt, "(+2 more alerts omitted)") {
		t.Fatalf("HB-2 prompt missing prioritized alerts or omitted note:\n%s", job2.Prompt)
	}
	if !strings.Contains(job2.FallbackSummary, "(+2 more alerts omitted)") {
		t.Fatalf("HB-2 fallback summary missing omitted note:\n%s", job2.FallbackSummary)
	}
	// Remaining unreserved alert (w5) must still queue when resent individually!
	resendBody := `{"alerts":[{"status":"firing","fingerprint":"w5","labels":{"alertname":"Warn5","severity":"warning"}}]}`
	rec2b := httptest.NewRecorder()
	mux2.ServeHTTP(rec2b, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(resendBody)))
	if !strings.Contains(rec2b.Body.String(), `"queued"`) {
		t.Fatalf("HB-2 omitted alert w5 was blackholed in dedup: %s", rec2b.Body.String())
	}

	// HB-4: sendTelegramWithFallback must NOT retry with plain text on non-parse errors (e.g. 500 or 401);
	// transient 5xx retries keep parse_mode=HTML.
	var tg500Calls atomic.Int32
	var tg500PlainCalls atomic.Int32
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tg500Calls.Add(1)
		var p map[string]any
		_ = json.UnmarshalRead(r.Body, &p)
		if strVal(p["parse_mode"]) != "HTML" {
			tg500PlainCalls.Add(1)
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal error"))
	}))
	defer srv500.Close()
	b4 := New(Config{
		ClusterName:           "prod",
		TelegramChatID:        "-1001",
		TelegramBotToken:      "tok",
		TelegramAPIBase:       srv500.URL,
		TelegramMaxRetryAfter: time.Second,
	}, srv500.Client())
	if err := b4.sendTelegramWithFallback(t.Context(), "T", "B", false); err == nil {
		t.Fatal("HB-4 expected error on 500")
	}
	if tg500PlainCalls.Load() != 0 {
		t.Fatalf("HB-4 500 error triggered %d plain-text calls, want 0", tg500PlainCalls.Load())
	}
	if tg500Calls.Load() != 3 {
		t.Fatalf("HB-4 500 error triggered %d HTML retry calls, want 3", tg500Calls.Load())
	}

	// HB-7: malformed HOLMES_URL / TELEGRAM_API_BASE fail /readyz and Run().
	b7 := New(Config{
		HolmesURL:        "holmesgpt:8080/api/chat",
		TelegramBotToken: "tok",
	}, nil)
	b7.workerAlive.Store(true)
	recReady := httptest.NewRecorder()
	b7.ServeMux().ServeHTTP(recReady, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil))
	if recReady.Code != http.StatusServiceUnavailable {
		t.Fatalf("HB-7 malformed HOLMES_URL /readyz = %d, want 503", recReady.Code)
	}
	if err := Run(t.Context(), Config{HolmesURL: "ftp://bad.local"}); err == nil {
		t.Fatal("HB-7 expected Run to reject non-http HOLMES_URL")
	}
	if err := Run(t.Context(), Config{TelegramAPIBase: "not-a-url"}); err == nil {
		t.Fatal("HB-7 expected Run to reject malformed TELEGRAM_API_BASE")
	}
	if err := Run(t.Context(), Config{HolmesURL: "http://:8080/api/chat"}); err == nil {
		t.Fatal("HB-7 expected Run to reject empty-host HOLMES_URL")
	}
	if err := Run(t.Context(), Config{HolmesURL: "http://holmes.local:0/api/chat"}); err == nil {
		t.Fatal("HB-7 expected Run to reject port-0 HOLMES_URL")
	}
}

func TestSelfHealOmittedForensicsBackwardsCompatible(t *testing.T) {
	p := SelfHealPayload{
		SourceModule:      "dead-node-sweeper",
		Severity:          "critical",
		GuardrailReason:   "unfenced_stateful",
		TargetKind:        "Node",
		TargetName:        "worker-03",
		EvidenceSummary:   "node unreachable",
		ManualRunbookHint: "check IPMI",
	}
	prompt := BuildSelfHealPrompt(p, "prod")
	fastBody := BuildSelfHealFastPathBody(p)
	fallback := BuildSelfHealFallbackSummary(p)
	for _, out := range []string{prompt, fastBody, fallback} {
		if strings.Contains(out, "Forensic") {
			t.Fatalf("expected no forensic section when Forensics is nil, got:\n%s", out)
		}
	}
}

func TestSelfHealForensicEvidenceBusAndRedaction(t *testing.T) {
	holmesPrompts := make(chan string, 2)
	tgMessages := make(chan string, 4)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			var p map[string]string
			_ = json.Unmarshal(body, &p)
			holmesPrompts <- p["ask"]
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"1. Root Cause Analysis (RCA)\nHung NFS task confirmed."}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			var p map[string]any
			_ = json.Unmarshal(body, &p)
			txt, _ := p["text"].(string)
			tgMessages <- txt
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	b := New(Config{
		ClusterName:                  "prod-us",
		TelegramChatID:               "-1001",
		TelegramBotToken:             "tg-bot-secret",
		TelegramAPIBase:              srv.URL,
		HolmesURL:                    srv.URL + "/api/chat",
		AllowUnauthenticatedWebhooks: true,
		HolmesTimeout:                5 * time.Second,
		DedupTTL:                     10 * time.Minute,
		QueueMaxSize:                 4,
		TelegramMaxRetryAfter:        time.Second,
	}, srv.Client())
	mux := b.ServeMux()

	wCtx, wCancel := context.WithCancel(t.Context())
	workerDone := b.StartWorker(wCtx)
	defer func() {
		wCancel()
		<-workerDone
	}()

	now := time.Date(2026, 12, 7, 6, 40, 0, 0, time.UTC)
	bundle := httpx.NewForensicBundle("dstate-hang", "Node/worker-04", "worker-04", now)
	bundle.AddSnippet("a_dmesg", "INFO: task kubelet:412 blocked Authorization: Bearer leaked-bearer-token-999\nRAW_SECOND_LINE_ONLY_FOR_LLM")
	bundle.AddSnippet("b_wchan", "pid=412 wchan=rpc_wait_bit_killable dsn=postgresql://svc:superpass42@db:5432/kine")
	bundle.AddSnippet("c_podlog", "previous container panic backtrace")
	bundle.AddSnippet("d_etcd", "member=cp-1 raft_index=999123")
	bundle.AddSnippet("e_extra_fifth", "FIFTH_KEY_MUST_NOT_APPEAR_IN_4LINE_TELEGRAM_SUMMARY")

	// Also ensure oversized raw JSON payloads get clamped on ingest without panicking.
	payload := SelfHealPayload{
		SourceModule:      "node-hang-precordon",
		Severity:          "critical",
		GuardrailReason:   "kernel_hung_tasks",
		TargetKind:        "Node",
		TargetName:        "worker-04",
		EvidenceSummary:   "5 D-state tasks",
		ManualRunbookHint: "inspect NFS server",
		Forensics:         bundle,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", bytes.NewReader(raw)))
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"queued"`) {
		t.Fatalf("expected 202 queued, got %d %s", rec.Code, rec.Body.String())
	}

	var prompt string
	select {
	case prompt = <-holmesPrompts:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for HolmesGPT prompt")
	}

	// Both the fast-path alert and the RCA alert are sent concurrently to Telegram;
	// under parallel CPU load either may arrive first, so classify by content.
	var fastMsg, rcaMsg string
	for range 2 {
		var msg string
		select {
		case msg = <-tgMessages:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for Telegram alerts")
		}
		switch {
		case strings.Contains(msg, "Critical self-heal guardrail tripped"):
			fastMsg = msg
		case strings.Contains(msg, "Root Cause Analysis (RCA)"):
			rcaMsg = msg
		default:
			t.Fatalf("unexpected Telegram message:\n%s", msg)
		}
	}
	if fastMsg == "" {
		t.Fatal("did not receive fast-path Telegram alert")
	}
	if rcaMsg == "" {
		t.Fatal("did not receive RCA Telegram alert")
	}

	// Secrets must be redacted in BOTH HolmesGPT prompt and fast-path Telegram alert.
	for _, secret := range []string{"leaked-bearer-token-999", "superpass42@"} {
		if strings.Contains(prompt, secret) {
			t.Fatalf("secret %q leaked in HolmesGPT prompt:\n%s", secret, prompt)
		}
		if strings.Contains(fastMsg, secret) {
			t.Fatalf("secret %q leaked in fast-path Telegram message:\n%s", secret, fastMsg)
		}
	}

	// HolmesGPT prompt receives full ForensicBundle (FormatPrompt), including all 5 snippets.
	for _, want := range []string{
		"### Forensic Bundle",
		"#### a_dmesg",
		"RAW_SECOND_LINE_ONLY_FOR_LLM",
		"#### e_extra_fifth",
		"FIFTH_KEY_MUST_NOT_APPEAR_IN_4LINE_TELEGRAM_SUMMARY",
		"[REDACTED]",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("HolmesGPT prompt missing %q:\n%s", want, prompt)
		}
	}

	// Telegram fast-path receives ONLY the compact 4-line summary (no raw 5th key spam).
	if !strings.Contains(fastMsg, "Forensic Summary") ||
		!strings.Contains(fastMsg, "a_dmesg:") ||
		!strings.Contains(fastMsg, "d_etcd:") {
		t.Fatalf("fast-path Telegram message missing Forensic Summary:\n%s", fastMsg)
	}
	if strings.Contains(fastMsg, "FIFTH_KEY_MUST_NOT_APPEAR_IN_4LINE_TELEGRAM_SUMMARY") {
		t.Fatalf("fast-path Telegram message exceeded SummaryLines(4) cap:\n%s", fastMsg)
	}

	// Verify oversized raw JSON forensics payload (>16 KiB) is clamped upon ingest.
	oversizedPayload := map[string]any{
		"source_module":    "node-hang-precordon",
		"severity":         "error",
		"guardrail_reason": "oversized_forensics",
		"target_name":      "worker-05",
		"forensics": map[string]any{
			"kind": "dmesg",
			"snippets": map[string]string{
				"k1": strings.Repeat("x", 10*1024),
				"k2": strings.Repeat("y", 10*1024),
			},
		},
	}
	oversizedRaw, _ := json.Marshal(oversizedPayload)
	recBig := httptest.NewRecorder()
	mux.ServeHTTP(recBig, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", bytes.NewReader(oversizedRaw)))
	if recBig.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for oversized forensics payload, got %d %s", recBig.Code, recBig.Body.String())
	}
	select {
	case bigPrompt := <-holmesPrompts:
		if !strings.Contains(bigPrompt, "- Truncated: true") {
			t.Fatalf("expected oversized incoming forensics to be clamped with Truncated=true:\n%s", bigPrompt)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for oversized forensics HolmesGPT prompt")
	}
	select {
	case <-tgMessages:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for oversized forensics RCA Telegram message")
	}
}

func TestRegressionRevLibsCI_HB1_HB2_HB3(t *testing.T) {
	// BUG-HB-1: RedactSensitiveText redacts truncated PEM blocks without -----END,
	// and sanitizeSelfHealForensics redacts secrets straddling the 16 KiB Clamp cap.
	truncPEM := "prefix\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtokenwithoutend"
	if got := RedactSensitiveText(truncPEM); strings.Contains(got, "MIIEowIBAAKCAQEA") || !strings.Contains(got, "[REDACTED_PRIVATE_KEY]") {
		t.Fatalf("truncated PEM not redacted: %q", got)
	}

	pad := strings.Repeat("a", httpx.ForensicMaxBytes-16)
	straddlePEM := pad + "-----BEGIN EC PRIVATE KEY-----\nSECRETKEYBODY\n-----END EC PRIVATE KEY-----"
	straddleJWT := pad + "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart12345"
	straddleKV := pad + `password="super_secret_straddling_boundary_value"`
	fb := &httpx.ForensicBundle{
		Kind: "dmesg",
		Snippets: map[string]string{
			"a_pem": straddlePEM,
			"b_jwt": straddleJWT,
			"c_kv":  straddleKV,
		},
	}
	sanitized := sanitizeSelfHealForensics(fb)
	for _, leak := range []string{"SECRETKEYBODY", "eyJhbGciOiJIUzI1NiJ9", "super_secret_straddling_boundary_value"} {
		for k, v := range sanitized.Snippets {
			if strings.Contains(v, leak) {
				t.Fatalf("snippet %s leaked secret %q across 16 KiB clamp boundary: %q", k, leak, v[max(0, len(v)-80):])
			}
		}
	}
	totalBytes := 0
	for _, v := range sanitized.Snippets {
		totalBytes += len(v)
	}
	if totalBytes > httpx.ForensicMaxBytes {
		t.Fatalf("sanitized snippets exceed ForensicMaxBytes: %d > %d", totalBytes, httpx.ForensicMaxBytes)
	}

	// BUG-HB-2: Critical self-heal fast-path Telegram alert is deduped independently of
	// queue-full RCA dedup rollback, preventing Telegram alert storms on retries while still
	// allowing RCA queueing once capacity frees up.
	var fastPathCalls atomic.Int32
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/sendMessage") {
			fastPathCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer tgSrv.Close()

	b := New(Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		AllowUnauthenticatedWebhooks: true,
		TelegramAPIBase:              tgSrv.URL,
		TelegramBotToken:             "tok",
		TelegramChatID:               "-1001",
		TelegramMaxRetryAfter:        time.Second,
		QueueMaxSize:                 1,
		DedupTTL:                     5 * time.Minute,
	}, tgSrv.Client())
	b.enqueueJob(Job{Source: "alertmanager", Title: "filler"})
	mux := b.ServeMux()

	critBody := `{"source_module":"quorum","severity":"critical","guardrail_reason":"deadlock","target_kind":"Node","target_name":"w1"}`
	for range 3 {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", strings.NewReader(critBody)))
		if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"dropped_queue_full"`) {
			t.Fatalf("expected dropped_queue_full, got %d %s", rec.Code, rec.Body.String())
		}
	}
	b.fastPathWG.Wait()
	if got := fastPathCalls.Load(); got != 1 {
		t.Fatalf("fastPathCalls across 3 queue-full retries = %d, want 1 (no Telegram storm)", got)
	}
	// Drain filler and verify RCA job can still be queued after rollback.
	_, _ = b.tryDequeueJob()
	recQ := httptest.NewRecorder()
	mux.ServeHTTP(recQ, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", strings.NewReader(critBody)))
	if recQ.Code != http.StatusAccepted || !strings.Contains(recQ.Body.String(), `"queued"`) {
		t.Fatalf("expected retry after queue drain to queue RCA, got %d %s", recQ.Code, recQ.Body.String())
	}
	b.fastPathWG.Wait()
	if got := fastPathCalls.Load(); got != 1 {
		t.Fatalf("fastPathCalls after RCA queue = %d, want 1", got)
	}

	// BUG-HB-3: reserveManyLimit counts expired-but-unpruned entries as omitted when fresh.
	var d dedupCache
	ttl := 5 * time.Minute
	d.configure(ttl, 100)
	t0 := time.Unix(1_700_000_000, 0)
	// Seed key "k6" at t0, then keep AddWithPrune's lastPrune fresh at t0+4m so t0+6m
	// does not trigger periodic pruning yet, while "k6" itself is expired (>5m old).
	d.reserveOne("k6", t0)
	d.reserveOne("anchor", t0.Add(4*time.Minute))
	keys := []string{"k1", "k2", "k3", "k4", "k5", "k6"}
	freshIdx, omitted, _, _ := d.reserveManyLimit(keys, t0.Add(6*time.Minute), 5)
	if len(freshIdx) != 5 || omitted != 1 {
		t.Fatalf("reserveManyLimit with expired unpruned k6 = (fresh=%d, omitted=%d), want (5, 1)", len(freshIdx), omitted)
	}
}

func TestHB1TelegramFailureShortensDedupCooldown(t *testing.T) {
	var holmesFail atomic.Bool
	var tgFail atomic.Bool
	var tgCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			if holmesFail.Load() {
				http.Error(w, "holmes down", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"root cause"}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			tgCalls.Add(1)
			if tgFail.Load() {
				http.Error(w, "telegram unavailable", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	now := time.Unix(1_700_000_000, 0)
	b := New(Config{
		ClusterName:                  "prod",
		TelegramChatID:               "-1001",
		TelegramBotToken:             "tok",
		TelegramAPIBase:              srv.URL,
		HolmesURL:                    srv.URL + "/api/chat",
		AllowUnauthenticatedWebhooks: true,
		HolmesTimeout:                5 * time.Second,
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 8,
		TelegramMaxRetryAfter:        time.Second,
		IgnoredAlertnames:            map[string]bool{},
	}, srv.Client())
	b.now = timex.Clock(func() time.Time { return now })
	mux := b.ServeMux()

	// 1. Primary Telegram failure during normal runtime (ctx.Err() == nil):
	//    shortens dedup TTL to min(60s, 30m) = 60s instead of locking out for 30m.
	tgFail.Store(true)
	p1 := `{"alerts":[{"status":"firing","fingerprint":"hb1-primary","labels":{"alertname":"PodCrash","severity":"warning"}}]}`
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(p1)))
	if !strings.Contains(rec1.Body.String(), `"queued"`) {
		t.Fatalf("expected queued, got %s", rec1.Body.String())
	}
	j1, _ := b.tryDequeueJob()
	b.ProcessJob(t.Context(), j1)

	// Within 60s (now+30s): still deduplicated to protect HolmesGPT quota.
	now = now.Add(30 * time.Second)
	recMid := httptest.NewRecorder()
	mux.ServeHTTP(recMid, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(p1)))
	if !strings.Contains(recMid.Body.String(), `"deduplicated"`) {
		t.Fatalf("expected deduplicated at +30s, got %s", recMid.Body.String())
	}

	// Past 60s (now+61s from failure): dedup expires and alert retries cleanly.
	tgFail.Store(false)
	now = now.Add(31 * time.Second)
	recRetry := httptest.NewRecorder()
	mux.ServeHTTP(recRetry, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(p1)))
	if !strings.Contains(recRetry.Body.String(), `"queued"`) {
		t.Fatalf("expected queued retry after 60s cooldown, got %s", recRetry.Body.String())
	}
	jRetry, _ := b.tryDequeueJob()
	b.ProcessJob(t.Context(), jRetry)

	// 2. Fallback Telegram failure after Holmes error during normal runtime:
	//    also shortens dedup TTL to 60s.
	holmesFail.Store(true)
	tgFail.Store(true)
	p2 := `{"alerts":[{"status":"firing","fingerprint":"hb1-fallback","labels":{"alertname":"NodeDown","severity":"critical"}}]}`
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(p2)))
	if !strings.Contains(rec2.Body.String(), `"queued"`) {
		t.Fatalf("expected queued, got %s", rec2.Body.String())
	}
	j2, _ := b.tryDequeueJob()
	b.ProcessJob(t.Context(), j2)

	now = now.Add(30 * time.Second)
	rec2Mid := httptest.NewRecorder()
	mux.ServeHTTP(rec2Mid, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(p2)))
	if !strings.Contains(rec2Mid.Body.String(), `"deduplicated"`) {
		t.Fatalf("expected fallback failure deduplicated at +30s, got %s", rec2Mid.Body.String())
	}

	now = now.Add(31 * time.Second)
	rec2Retry := httptest.NewRecorder()
	mux.ServeHTTP(rec2Retry, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(p2)))
	if !strings.Contains(rec2Retry.Body.String(), `"queued"`) {
		t.Fatalf("expected fallback retry queued after 60s, got %s", rec2Retry.Body.String())
	}
	_, _ = b.tryDequeueJob()

	// 3. When DedupTTL < 60s (e.g. 20s), min(60s, DedupTTL) keeps the shorter 20s TTL.
	bShort := New(Config{
		ClusterName:           "prod",
		TelegramChatID:        "-1001",
		TelegramBotToken:      "tok",
		TelegramAPIBase:       srv.URL,
		HolmesURL:             srv.URL + "/api/chat",
		HolmesTimeout:         5 * time.Second,
		DedupTTL:              20 * time.Second,
		QueueMaxSize:          4,
		TelegramMaxRetryAfter: time.Second,
	}, srv.Client())
	nowShort := time.Unix(1_700_001_000, 0)
	bShort.now = timex.Clock(func() time.Time { return nowShort })
	holmesFail.Store(false)
	tgFail.Store(true)
	okShort, tsShort := bShort.reserveDedupKey("am:fp:short-ttl")
	if !okShort {
		t.Fatal("expected initial reservation on bShort")
	}
	bShort.ProcessJob(t.Context(), Job{
		Source:     "alertmanager",
		Title:      "Short",
		Prompt:     "check",
		DedupKeys:  []string{"am:fp:short-ttl"},
		ReservedAt: tsShort,
	})
	nowShort = nowShort.Add(21 * time.Second)
	if okAfter, _ := bShort.reserveDedupKey("am:fp:short-ttl"); !okAfter {
		t.Fatal("expected 20s DedupTTL to expire after 21s (not extended to 60s)")
	}
}

func TestHB4TelegramPlainFallbackOnlyOn400ParseError(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		body      string
		timeout   bool
		wantCalls int32
		wantErr   bool
	}{
		{
			name:      "http400_parse_entities_falls_back_to_plain",
			status:    http.StatusBadRequest,
			body:      `{"ok":false,"description":"Bad Request: can't parse entities: Unclosed end tag"}`,
			wantCalls: 2,
			wantErr:   false,
		},
		{
			name:      "http400_non_parse_no_fallback",
			status:    http.StatusBadRequest,
			body:      `{"ok":false,"description":"Bad Request: chat not found"}`,
			wantCalls: 1,
			wantErr:   true,
		},
		{
			name:      "http401_no_fallback",
			status:    http.StatusUnauthorized,
			body:      `{"ok":false,"description":"Unauthorized"}`,
			wantCalls: 1,
			wantErr:   true,
		},
		{
			name:      "http403_no_fallback",
			status:    http.StatusForbidden,
			body:      `{"ok":false,"description":"Forbidden: bot was kicked"}`,
			wantCalls: 1,
			wantErr:   true,
		},
		{
			name:      "http502_retries_html_no_plain_fallback",
			status:    http.StatusBadGateway,
			body:      "bad gateway",
			wantCalls: 2,
			wantErr:   false,
		},
		{
			name:      "timeout_no_fallback",
			timeout:   true,
			wantCalls: 1,
			wantErr:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if tc.timeout {
					select {
					case <-r.Context().Done():
					case <-release:
					}
					return
				}
				if n == 1 {
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true}`))
			}))
			defer srv.Close()
			defer close(release)

			b := New(Config{
				ClusterName:           "prod",
				TelegramChatID:        "-1001",
				TelegramBotToken:      "tok",
				TelegramAPIBase:       srv.URL,
				TelegramMaxRetryAfter: time.Second,
			}, srv.Client())

			ctx := t.Context()
			if tc.timeout {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 30*time.Millisecond)
				defer cancel()
			}
			err := b.sendTelegramWithFallback(ctx, "Alert", "Body", false)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if calls.Load() != tc.wantCalls {
				t.Fatalf("calls = %d, want %d", calls.Load(), tc.wantCalls)
			}
		})
	}
}

func TestHB1StaleJobDoesNotShortenNewerReservation(t *testing.T) {
	var holmesMode atomic.Int32 // 0=ok, 1=429
	var tgFail atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			if holmesMode.Load() == 1 {
				w.Header().Set("Retry-After", "90")
				http.Error(w, "rate limited", http.StatusTooManyRequests)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"RCA ready"}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			if tgFail.Load() {
				http.Error(w, `{"ok":false,"description":"upstream error"}`, http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	t0 := time.Unix(1_700_000_000, 0)
	now := t0
	b := New(Config{
		ClusterName:                  "prod",
		TelegramChatID:               "-1001",
		TelegramBotToken:             "tok",
		TelegramAPIBase:              srv.URL,
		HolmesURL:                    srv.URL + "/api/chat",
		AllowUnauthenticatedWebhooks: true,
		HolmesTimeout:                5 * time.Second,
		DedupTTL:                     30 * time.Minute,
		RateLimitCooldown:            90 * time.Second,
		QueueMaxSize:                 8,
		TelegramMaxRetryAfter:        time.Second,
		IgnoredAlertnames:            map[string]bool{},
	}, srv.Client())
	b.now = timex.Clock(func() time.Time { return now })
	mux := b.ServeMux()

	payload := `{"alerts":[{"status":"firing","fingerprint":"hb1-stale","labels":{"alertname":"NodeReady","severity":"critical"}}]}`

	// 1. Job 1 reserves at T0.
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(payload)))
	if !strings.Contains(rec1.Body.String(), `"queued"`) {
		t.Fatalf("expected job1 queued, got %s", rec1.Body.String())
	}
	staleJob, _ := b.tryDequeueJob()

	// 2. Clock advances past DedupTTL (T0 + 31m); Job 2 reserves fresh entry at T1.
	t1 := t0.Add(31 * time.Minute)
	now = t1
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(payload)))
	if !strings.Contains(rec2.Body.String(), `"queued"`) {
		t.Fatalf("expected job2 queued at T1, got %s", rec2.Body.String())
	}
	freshJob, _ := b.tryDequeueJob()

	// 3a. Stale Job 1 finishes with Telegram failure -> MUST NOT shorten Job 2's T1 reservation.
	tgFail.Store(true)
	b.ProcessJob(t.Context(), staleJob)
	now = t1.Add(90 * time.Second) // Past 60s telegramFailureCooldown, well within 30m DedupTTL.
	recCheckTG := httptest.NewRecorder()
	mux.ServeHTTP(recCheckTG, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(payload)))
	if !strings.Contains(recCheckTG.Body.String(), `"deduplicated"`) {
		t.Fatalf("stale job Telegram failure shortened newer T1 reservation: %s", recCheckTG.Body.String())
	}

	// 3b. Stale Job 1 finishes with Holmes 429 rate-limit -> MUST NOT shorten Job 2's T1 reservation.
	tgFail.Store(false)
	holmesMode.Store(1)
	b.ProcessJob(t.Context(), staleJob)
	now = t1.Add(3 * time.Minute) // Past 90s RateLimitCooldown, well within 30m DedupTTL.
	recCheckRL := httptest.NewRecorder()
	mux.ServeHTTP(recCheckRL, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(payload)))
	if !strings.Contains(recCheckRL.Body.String(), `"deduplicated"`) {
		t.Fatalf("stale job 429 cooldown shortened newer T1 reservation: %s", recCheckRL.Body.String())
	}

	// 4. Fresh Job 2 DOES shorten its own matching reservation on Telegram failure (and [HB-3] rolls back on cancel).
	holmesMode.Store(0)
	tgFail.Store(true)
	b.ProcessJob(t.Context(), freshJob)
	now = now.Add(61 * time.Second)
	recFreshRetry := httptest.NewRecorder()
	mux.ServeHTTP(recFreshRetry, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(payload)))
	if !strings.Contains(recFreshRetry.Body.String(), `"queued"`) {
		t.Fatalf("expected fresh job Telegram failure to shorten matching T1 reservation, got %s", recFreshRetry.Body.String())
	}
	retryJob, _ := b.tryDequeueJob()

	// [HB-3] shutdown cancellation rolls back matching reservation.
	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	b.handleTelegramFailure(cancelCtx, retryJob, "shutdown", context.Canceled)
	recAfterCancel := httptest.NewRecorder()
	mux.ServeHTTP(recAfterCancel, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(payload)))
	if !strings.Contains(recAfterCancel.Body.String(), `"queued"`) {
		t.Fatalf("expected HB-3 shutdown rollback to allow immediate re-queue, got %s", recAfterCancel.Body.String())
	}

	// 5. DedupTTL == 0 (dedup disabled) safely no-ops on Telegram failure and 429 rate limit.
	bZero := New(Config{
		ClusterName:                  "prod",
		TelegramChatID:               "-1001",
		TelegramBotToken:             "tok",
		TelegramAPIBase:              srv.URL,
		HolmesURL:                    srv.URL + "/api/chat",
		AllowUnauthenticatedWebhooks: true,
		HolmesTimeout:                5 * time.Second,
		DedupTTL:                     0,
		RateLimitCooldown:            90 * time.Second,
		QueueMaxSize:                 4,
		TelegramMaxRetryAfter:        time.Second,
		IgnoredAlertnames:            map[string]bool{},
	}, srv.Client())
	bZero.now = timex.Clock(func() time.Time { return now })
	muxZero := bZero.ServeMux()
	recZero1 := httptest.NewRecorder()
	muxZero.ServeHTTP(recZero1, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(payload)))
	if !strings.Contains(recZero1.Body.String(), `"queued"`) {
		t.Fatalf("expected DedupTTL=0 webhook queued, got %s", recZero1.Body.String())
	}
	zeroJob, _ := bZero.tryDequeueJob()
	bZero.ProcessJob(t.Context(), zeroJob) // Telegram failure with DedupTTL=0
	holmesMode.Store(1)
	bZero.ProcessJob(t.Context(), zeroJob) // 429 rate limit with DedupTTL=0
	if bZero.dedup.len() != 0 {
		t.Fatalf("expected DedupTTL=0 cache len 0, got %d", bZero.dedup.len())
	}
}

func TestHB6ManualRunbookHintFenceEscaping(t *testing.T) {
	p := SelfHealPayload{
		SourceModule:      "etcd-guard",
		Severity:          "critical",
		GuardrailReason:   "quorum_loss",
		TargetKind:        "Node",
		TargetName:        "cp-1",
		ManualRunbookHint: "step 1\n```\n<b>injected</b>\n**bold**\n```",
	}
	body := BuildSelfHealFastPathBody(p)
	if !strings.Contains(body, "\n````\n") {
		t.Fatalf("expected 4-backtick outer fence around hint containing ```, got:\n%s", body)
	}
	rendered := FormatTelegramHTML("SelfHeal etcd-guard", "prod", body, false)
	if strings.Contains(rendered, "<b>injected</b>") || strings.Contains(rendered, "<b>bold</b>") {
		t.Fatalf("embedded code fence broke out of <pre><code> block:\n%s", rendered)
	}
	if !strings.Contains(rendered, "<pre><code>step 1\n```\n&lt;b&gt;injected&lt;/b&gt;\n**bold**\n```</code></pre>") {
		t.Fatalf("expected escaped hint inside single <pre><code> block, got:\n%s", rendered)
	}
}
