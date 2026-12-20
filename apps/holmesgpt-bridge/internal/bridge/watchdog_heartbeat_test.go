// watchdog_heartbeat_test.go — W20-3 tests for the out-of-band Watchdog
// heartbeat timestamp gauge on /webhook/alertmanager.
package bridge

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatchdogHeartbeatTimestampGauge(t *testing.T) {
	var holmesCalls atomic.Int32
	var tgCalls atomic.Int32
	holmesSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		holmesCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"analysis":"ok"}`))
	}))
	defer holmesSrv.Close()
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tgCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	now := time.Unix(1766250000, 0).UTC()
	b := New(Config{
		ClusterName:      "test-cluster",
		HolmesURL:        holmesSrv.URL,
		TelegramAPIBase:  tgSrv.URL,
		TelegramBotToken: "123456:test-token",
		TelegramChatID:   "999",
		WebhookAuthToken: "secret-watchdog-token",
		MinSeverity:      "warning",
	}, nil)
	b.now = func() time.Time { return now }
	mux := b.ServeMux()

	getMetrics := func() string {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("/metrics status=%d want 200", rec.Code)
		}
		return rec.Body.String()
	}

	postAM := func(body, token string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. Initial value is 0 and exposed on /metrics.
	if m := getMetrics(); !strings.Contains(m, "holmesgpt_bridge_watchdog_last_received_timestamp_seconds 0\n") {
		t.Fatalf("expected initial watchdog gauge 0 in /metrics:\n%s", m)
	}

	// 2. Unauthenticated firing Watchdog is rejected (401) and does NOT stamp the gauge.
	rec := postAM(`{"status":"firing","alerts":[{"status":"firing","labels":{"alertname":"Watchdog","severity":"none"}}]}`, "wrong-token")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated Watchdog status=%d want 401", rec.Code)
	}
	if m := getMetrics(); !strings.Contains(m, "holmesgpt_bridge_watchdog_last_received_timestamp_seconds 0\n") {
		t.Fatalf("unauthenticated Watchdog falsely stamped gauge:\n%s", m)
	}

	// 3. Resolved Watchdog (alert-level and top-level) does NOT stamp the gauge.
	for _, body := range []string{
		`{"status":"firing","alerts":[{"status":"resolved","labels":{"alertname":"Watchdog","severity":"none"}}]}`,
		`{"status":"resolved","alerts":[{"labels":{"alertname":"Watchdog","severity":"none"}}]}`,
	} {
		rec = postAM(body, "secret-watchdog-token")
		if rec.Code != http.StatusAccepted {
			t.Fatalf("resolved Watchdog status=%d want 202", rec.Code)
		}
		if m := getMetrics(); !strings.Contains(m, "holmesgpt_bridge_watchdog_last_received_timestamp_seconds 0\n") {
			t.Fatalf("resolved Watchdog falsely stamped gauge:\n%s", m)
		}
	}

	// 4. Non-Watchdog firing alert does NOT stamp the gauge.
	rec = postAM(`{"status":"firing","alerts":[{"status":"firing","labels":{"alertname":"KubePodCrashLooping","severity":"warning"}}]}`, "secret-watchdog-token")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("non-Watchdog alert status=%d want 202", rec.Code)
	}
	if m := getMetrics(); !strings.Contains(m, "holmesgpt_bridge_watchdog_last_received_timestamp_seconds 0\n") {
		t.Fatalf("non-Watchdog alert falsely stamped gauge:\n%s", m)
	}
	// Drain queued non-Watchdog job before testing Watchdog-only behavior.
	if _, ok := b.tryDequeueJob(); !ok {
		t.Fatal("expected non-Watchdog alert to be queued")
	}

	// 5. Authenticated firing Watchdog stamps the gauge, stays filtered, and never queues/calls HolmesGPT or Telegram.
	rec = postAM(`{"status":"firing","alerts":[{"status":"firing","labels":{"alertname":"Watchdog","severity":"none"}}]}`, "secret-watchdog-token")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("firing Watchdog status=%d want 202", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"filtered"`) {
		t.Fatalf("firing Watchdog body=%q want filtered", rec.Body.String())
	}
	if b.queueDepth() != 0 {
		t.Fatalf("firing Watchdog queued a job: depth=%d", b.queueDepth())
	}
	if holmesCalls.Load() != 0 || tgCalls.Load() != 0 {
		t.Fatalf("firing Watchdog triggered downstream calls: holmes=%d tg=%d", holmesCalls.Load(), tgCalls.Load())
	}
	wantLine := fmt.Sprintf("holmesgpt_bridge_watchdog_last_received_timestamp_seconds %d\n", now.Unix())
	if m := getMetrics(); !strings.Contains(m, wantLine) {
		t.Fatalf("expected %q in /metrics:\n%s", wantLine, m)
	}

	// 6. Advancing clock and receiving another firing Watchdog (with inherited top-level firing status) updates the timestamp.
	now = now.Add(90 * time.Second)
	rec = postAM(`{"alerts":[{"labels":{"alertname":"Watchdog","severity":"none"}}]}`, "secret-watchdog-token")
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"filtered"`) {
		t.Fatalf("second Watchdog status=%d body=%q", rec.Code, rec.Body.String())
	}
	wantLine2 := fmt.Sprintf("holmesgpt_bridge_watchdog_last_received_timestamp_seconds %d\n", now.Unix())
	if m := getMetrics(); !strings.Contains(m, wantLine2) {
		t.Fatalf("expected updated %q in /metrics:\n%s", wantLine2, m)
	}

	// 7. Subsequent resolved Watchdog does NOT overwrite the last received timestamp.
	now = now.Add(60 * time.Second)
	rec = postAM(`{"status":"resolved","alerts":[{"status":"resolved","labels":{"alertname":"Watchdog","severity":"none"}}]}`, "secret-watchdog-token")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("subsequent resolved Watchdog status=%d want 202", rec.Code)
	}
	if m := getMetrics(); !strings.Contains(m, wantLine2) {
		t.Fatalf("resolved Watchdog overwrote timestamp; expected %q in /metrics:\n%s", wantLine2, m)
	}

	// 8. Mixed payload (firing Watchdog + firing real alert) stamps gauge AND queues only the real alert.
	now = now.Add(30 * time.Second)
	rec = postAM(`{"status":"firing","alerts":[
		{"status":"firing","labels":{"alertname":"Watchdog","severity":"none"}},
		{"status":"firing","labels":{"alertname":"HighMemoryUsage","severity":"critical"}}
	]}`, "secret-watchdog-token")
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"queued"`) {
		t.Fatalf("mixed payload status=%d body=%q", rec.Code, rec.Body.String())
	}
	wantLine3 := fmt.Sprintf("holmesgpt_bridge_watchdog_last_received_timestamp_seconds %d\n", now.Unix())
	if m := getMetrics(); !strings.Contains(m, wantLine3) {
		t.Fatalf("mixed payload did not update watchdog gauge; expected %q in /metrics:\n%s", wantLine3, m)
	}
	job, ok := b.tryDequeueJob()
	if !ok {
		t.Fatal("expected real alert from mixed payload to be queued")
	}
	if len(job.AlertNames) != 1 || job.AlertNames[0] != "HighMemoryUsage" {
		t.Fatalf("mixed payload queued AlertNames=%v want [HighMemoryUsage]", job.AlertNames)
	}
	if holmesCalls.Load() != 0 || tgCalls.Load() != 0 {
		t.Fatalf("unexpected downstream calls: holmes=%d tg=%d", holmesCalls.Load(), tgCalls.Load())
	}
}
