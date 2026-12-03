package bridge

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
	if FilterFluxPayload(infoEv) {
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
	if !FilterFluxPayload(errEv) {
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
		Host:                  "127.0.0.1",
		Port:                  8080,
		ClusterName:           "nonprod",
		HolmesURL:             "http://holmes.local/api/chat",
		TelegramBotToken:      "tok",
		HolmesTimeout:         10 * time.Second,
		DedupTTL:              10 * time.Minute,
		QueueMaxSize:          1,
		TelegramMaxRetryAfter: 2 * time.Second,
		IgnoredAlertnames:     map[string]bool{"Watchdog": true},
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
	b.now = func() time.Time { return now }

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
