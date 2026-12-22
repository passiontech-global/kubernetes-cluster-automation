package bridge

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWave2M5MetricsHostSeparateListener(t *testing.T) {
	t.Setenv("METRICS_HOST", "127.0.0.1")
	t.Setenv("METRICS_PORT", "9911")
	cfg := ConfigFromEnv()
	if cfg.MetricsHost != "127.0.0.1" || cfg.MetricsPort != "9911" {
		t.Fatalf("unexpected metrics config: host=%q port=%q", cfg.MetricsHost, cfg.MetricsPort)
	}

	pubPort := freeTCPPort(t)
	metricsPort := freeTCPPort(t)
	ctx, cancel := context.WithCancel(t.Context())
	errCh := make(chan error, 1)
	go func() {
		errCh <- Run(ctx, Config{
			Host:                         "127.0.0.1",
			Port:                         pubPort,
			MetricsHost:                  "127.0.0.1",
			MetricsPort:                  fmt.Sprintf("%d", metricsPort),
			AllowUnauthenticatedWebhooks: true,
			HolmesURL:                    "http://holmes.local/api/chat",
			TelegramChatID:               "-1001",
			TelegramThreadID:             "",
		})
	}()

	client := &http.Client{Timeout: time.Second}
	var gotMetrics bool
	for range 40 {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/metrics", metricsPort), nil)
		resp, err := client.Do(req)
		if err == nil {
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && strings.Contains(string(raw), "holmes_bridge_up 1") {
				gotMetrics = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !gotMetrics {
		cancel()
		<-errCh
		t.Fatal("failed to scrape dedicated METRICS_HOST:METRICS_PORT /metrics")
	}

	reqPub, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/metrics", pubPort), nil)
	respPub, err := client.Do(reqPub)
	if err != nil {
		cancel()
		<-errCh
		t.Fatalf("public /metrics request error: %v", err)
	}
	_ = respPub.Body.Close()
	if respPub.StatusCode != http.StatusNotFound {
		cancel()
		<-errCh
		t.Fatalf("expected 404 on public /metrics when METRICS_PORT is set, got %d", respPub.StatusCode)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Run error: %v", err)
	}
}

func TestWave2M6TelegramRetryOn5xxAnd429(t *testing.T) {
	t.Run("retries_transient_5xx_then_succeeds", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n := attempts.Add(1)
			if n < 3 {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte("bad gateway"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		b := New(Config{
			ClusterName:           "prod",
			TelegramChatID:        "-1001",
			TelegramBotToken:      "tok",
			TelegramAPIBase:       srv.URL,
			TelegramMaxRetryAfter: time.Second,
		}, srv.Client())
		if err := b.sendTelegramMessage(t.Context(), "hi", ""); err != nil {
			t.Fatalf("expected retry success on 502, got %v", err)
		}
		if attempts.Load() != 3 {
			t.Fatalf("expected 3 attempts, got %d", attempts.Load())
		}
	})

	t.Run("retries_429_twice_with_retry_after", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n := attempts.Add(1)
			if n < 3 {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"ok":false,"parameters":{"retry_after":0.01}}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		b := New(Config{
			ClusterName:           "prod",
			TelegramChatID:        "-1001",
			TelegramBotToken:      "tok",
			TelegramAPIBase:       srv.URL,
			TelegramMaxRetryAfter: time.Second,
		}, srv.Client())
		if err := b.sendTelegramMessage(t.Context(), "hi", ""); err != nil {
			t.Fatalf("expected retry success on 429, got %v", err)
		}
		if attempts.Load() != 3 {
			t.Fatalf("expected 3 attempts, got %d", attempts.Load())
		}
	})

	t.Run("does_not_retry_non_transient_400", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"description":"chat not found"}`))
		}))
		defer srv.Close()

		b := New(Config{
			ClusterName:      "prod",
			TelegramChatID:   "-1001",
			TelegramBotToken: "tok",
			TelegramAPIBase:  srv.URL,
		}, srv.Client())
		if err := b.sendTelegramMessage(t.Context(), "hi", ""); err == nil {
			t.Fatal("expected error for 400")
		}
		if attempts.Load() != 1 {
			t.Fatalf("expected no retry on 400, got %d attempts", attempts.Load())
		}
	})

	t.Run("retries_eof_transport_error", func(t *testing.T) {
		var attempts atomic.Int32
		b := New(Config{
			ClusterName:           "prod",
			TelegramChatID:        "-1001",
			TelegramBotToken:      "tok",
			TelegramAPIBase:       "http://127.0.0.1:1",
			TelegramMaxRetryAfter: time.Second,
		}, &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				if attempts.Add(1) == 1 {
					return nil, io.ErrUnexpectedEOF
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
				}, nil
			}),
		})
		if err := b.sendTelegramMessage(t.Context(), "hi", ""); err != nil {
			t.Fatalf("expected retry success on ErrUnexpectedEOF, got %v", err)
		}
		if attempts.Load() != 2 {
			t.Fatalf("expected 2 attempts, got %d", attempts.Load())
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWave2M7HighPriorityBypassesMinInvestigationInterval(t *testing.T) {
	var holmesCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/chat") {
			holmesCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"ok"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	b := New(Config{
		ClusterName:              "prod",
		TelegramChatID:           "-1001",
		TelegramBotToken:         "tok",
		TelegramAPIBase:          srv.URL,
		HolmesURL:                srv.URL + "/api/chat",
		MinInvestigationInterval: 30 * time.Second,
	}, srv.Client())
	b.lastHolmesCallAt = b.now()

	start := time.Now()
	b.ProcessJob(t.Context(), Job{
		Source:   "alertmanager",
		Title:    "P0 Outage",
		Prompt:   "investigate",
		Severity: "critical",
		Priority: priorityHigh,
	})
	elapsed := time.Since(start)
	if holmesCalls.Load() != 1 {
		t.Fatalf("expected high-priority job to call Holmes immediately, got %d", holmesCalls.Load())
	}
	if elapsed > 2*time.Second {
		t.Fatalf("high-priority job waited %v despite bypass", elapsed)
	}
}

func TestWave2M8RedactSensitiveTextNewFormats(t *testing.T) {
	secrets := []string{
		"mytokvalue99999",
		"xapikey-secret-val",
		"Token custom-auth-scheme-999",
		"session=abc123; csrf=xyz789",
		"ghp_1234567890abcdefghij1234567890",
		"github_pat_1234567890_abcdefghijklmnop",
		"xoxb-1234567890-abcdefghijklm",
		"xoxp-1234567890-nopqrstuvwxyz",
		"sk-ant-api03-1234567890abcdefghijkl",
		"sk-proj-1234567890abcdefghijklmnop",
	}
	input := strings.Join([]string{
		"token=" + secrets[0],
		"x-api-key: " + secrets[1],
		"Authorization: " + secrets[2],
		"Cookie: " + secrets[3],
		"gh=" + secrets[4],
		"ghf=" + secrets[5],
		"slackb=" + secrets[6],
		"slackp=" + secrets[7],
		"anthropic=" + secrets[8],
		"openai=" + secrets[9],
	}, "\n")
	out := RedactSensitiveText(input)
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Fatalf("secret %q leaked in output:\n%s", s, out)
		}
	}
	for _, marker := range []string{"[REDACTED_GITHUB_TOKEN]", "[REDACTED_SLACK_TOKEN]", "[REDACTED_API_KEY]", "[REDACTED]"} {
		if !strings.Contains(out, marker) {
			t.Fatalf("expected marker %q in output:\n%s", marker, out)
		}
	}
}

func TestWave2M12AdditiveMetricsAndL13JSONError(t *testing.T) {
	b := New(Config{
		ClusterName:      "prod",
		WebhookAuthToken: "test-token",
		TelegramChatID:   "-1001",
		TelegramBotToken: "tok",
		HolmesURL:        "http://holmes.local/api/chat",
		DedupTTL:         time.Minute,
	}, nil)

	// Record one fast-path drop and one investigation duration.
	b.fastPathMu.Lock()
	b.fastPathWorkers = defaultFastPathMaxConcurrency
	b.fastPathQueue = make([]fastPathItem, defaultFastPathQueueSize)
	b.fastPathMu.Unlock()
	b.sendSelfHealCriticalAlertAsync(SelfHealPayload{SourceModule: "m", Severity: "critical", GuardrailReason: "r", TargetName: "t"})
	b.fastPathMu.Lock()
	b.fastPathQueue = nil
	b.fastPathWorkers = 0
	b.fastPathMu.Unlock()

	b.fastPathDedup.reserveOne("fp-key-1", b.now())
	b.observeInvestigationDuration(3500 * time.Millisecond)

	metrics := b.RenderPrometheus()
	for _, want := range []string{
		"holmes_bridge_fast_path_queue_depth 0",
		"holmes_bridge_fast_path_dropped_total 1",
		"holmes_bridge_fast_path_dedup_cache_size 1",
		`holmes_bridge_investigation_duration_seconds_bucket{le="2.5"} 0`,
		`holmes_bridge_investigation_duration_seconds_bucket{le="5"} 1`,
		`holmes_bridge_investigation_duration_seconds_bucket{le="+Inf"} 1`,
		"holmes_bridge_investigation_duration_seconds_count 1",
		// Existing metrics preserved.
		"holmes_bridge_up 1",
		"holmes_bridge_queue_depth 0",
		"holmes_bridge_dedup_cache_size 0",
		"holmes_bridge_rate_limit_cooldown_remaining_seconds",
		"holmes_bridge_storm_coalesced_total 0",
		"holmes_bridge_deprecated_defaults_active",
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("metrics missing %q:\n%s", want, metrics)
		}
	}

	// L13: selfheal validation error returns valid JSON via json.Marshal.
	mux := b.ServeMux()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", bytes.NewBufferString(`{"source_module":"m"}`))
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
	var errPayload map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &errPayload); err != nil || errPayload["error"] == "" {
		t.Fatalf("expected valid JSON error response, got %q (err=%v)", rec.Body.String(), err)
	}
}

func TestWave2JitteredDurationBounds(t *testing.T) {
	base := 100 * time.Millisecond
	for range 32 {
		d := jitteredDuration(base)
		if d < base || d >= base+base/4 {
			t.Fatalf("jitteredDuration(%v) = %v out of range [%v, %v)", base, d, base, base+base/4)
		}
	}
	if jitteredDuration(0) != 0 {
		t.Fatal("expected 0 for non-positive base")
	}
	if !isTransientTelegramNetErr(&net.DNSError{IsTimeout: true}) {
		t.Fatal("expected timeout net.Error to be transient")
	}
}
