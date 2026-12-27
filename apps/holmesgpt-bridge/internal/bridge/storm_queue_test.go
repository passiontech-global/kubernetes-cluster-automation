package bridge

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

type fakeStormTimer struct {
	stopped atomic.Bool
	fn      func()
}

func (f *fakeStormTimer) Stop() bool {
	return !f.stopped.Swap(true)
}

func (f *fakeStormTimer) fire() {
	if !f.stopped.Load() && f.fn != nil {
		f.fn()
	}
}

func makeAlertmanagerBody(fp, alertname, severity, ns, pod, node, summary string) string {
	payload := map[string]any{
		"status": "firing",
		"alerts": []any{
			map[string]any{
				"status":      "firing",
				"fingerprint": fp,
				"labels": map[string]any{
					"alertname": alertname,
					"severity":  severity,
					"namespace": ns,
					"pod":       pod,
					"node":      node,
				},
				"annotations": map[string]any{
					"summary": summary,
				},
			},
		},
	}
	b, _ := json.Marshal(payload)
	return string(b)
}

func TestConfigFromEnvStormDefaultsAndOverrides(t *testing.T) {
	cfgDefault := ConfigFromEnv()
	if cfgDefault.StormWindow != 120*time.Second ||
		cfgDefault.StormThreshold != 8 ||
		cfgDefault.StormMaxBuffer != 50 ||
		cfgDefault.StormFlushWindow != 180*time.Second {
		t.Fatalf("unexpected storm defaults: %+v", cfgDefault)
	}

	t.Setenv("STORM_WINDOW_SEC", "90")
	t.Setenv("STORM_THRESHOLD", "12")
	t.Setenv("STORM_MAX_BUFFER", "25")
	t.Setenv("STORM_FLUSH_WINDOW_SEC", "60")
	cfg := ConfigFromEnv()
	if cfg.StormWindow != 90*time.Second ||
		cfg.StormThreshold != 12 ||
		cfg.StormMaxBuffer != 25 ||
		cfg.StormFlushWindow != 60*time.Second {
		t.Fatalf("unexpected storm overrides: %+v", cfg)
	}
}

func TestStormModeBelowThresholdAndSlidingWindowExpiry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	b := New(Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		AllowUnauthenticatedWebhooks: true,
		TelegramBotToken:             "tok",
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 100,
		StormWindow:                  120 * time.Second,
		StormThreshold:               8,
		StormMaxBuffer:               50,
		StormFlushWindow:             3 * time.Minute,
	}, nil)
	b.now = timex.Clock(nowFn)
	mux := b.ServeMux()

	// 7 non-deduped alerts + repeated duplicates must NOT activate storm mode.
	for i := range 7 {
		body := makeAlertmanagerBody(fmt.Sprintf("fp-below-%d", i), "PodCrashLooping", "warning", "apps", fmt.Sprintf("web-%d", i), "w1", "crash")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(body)))
		if !strings.Contains(rec.Body.String(), `"queued"`) {
			t.Fatalf("alert %d expected queued, got %s", i, rec.Body.String())
		}
		// Send duplicate of alert 0; must be deduplicated and NOT count toward storm threshold.
		recDup := httptest.NewRecorder()
		dupBody := makeAlertmanagerBody("fp-below-0", "PodCrashLooping", "warning", "apps", "web-0", "w1", "crash")
		mux.ServeHTTP(recDup, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(dupBody)))
		if !strings.Contains(recDup.Body.String(), `"deduplicated"`) {
			t.Fatalf("expected deduplicated, got %s", recDup.Body.String())
		}
	}
	if b.queueDepth() != 7 {
		t.Fatalf("expected 7 normal queued jobs, got %d", b.queueDepth())
	}

	// Advance past the 120s sliding window: previous 7 expire, so 8th alert queues normally.
	advance(121 * time.Second)
	rec8 := httptest.NewRecorder()
	mux.ServeHTTP(rec8, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
		strings.NewReader(makeAlertmanagerBody("fp-after-window", "PodCrashLooping", "warning", "apps", "web-8", "w1", "crash"))))
	if !strings.Contains(rec8.Body.String(), `"queued"`) {
		t.Fatalf("expected alert after sliding window expiry to queue normally, got %s", rec8.Body.String())
	}
	if got := b.stormCoalescedTotal.Load(); got != 0 {
		t.Fatalf("expected 0 coalesced storms below threshold, got %d", got)
	}
}

func TestStormModeLayerRankingPromptDigestAnd50CapFlush(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	var holmesPrompts []string
	var tgMessages []string
	var srvMu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		srvMu.Lock()
		defer srvMu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			var p map[string]string
			_ = json.Unmarshal(body, &p)
			holmesPrompts = append(holmesPrompts, p["ask"])
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"1. Root Cause Analysis (RCA)\nLayer 1 etcd failure cascaded.\n2. Suspected Commit / Live Drift\nNone\n3. Matched Runbook Section\netcd\n4. Suggested Manual Rollback Commands\n` + "```" + `\nkubectl get pods -A\n` + "```" + `"}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			var p map[string]any
			_ = json.Unmarshal(body, &p)
			txt, _ := p["text"].(string)
			tgMessages = append(tgMessages, txt)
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
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 100,
		TelegramMaxRetryAfter:        time.Second,
		StormWindow:                  120 * time.Second,
		StormThreshold:               8,
		StormMaxBuffer:               50,
		StormFlushWindow:             3 * time.Minute,
	}, srv.Client())
	b.now = timex.Clock(nowFn)
	mux := b.ServeMux()

	// Send 7 normal workload alerts (pre-storm).
	for i := range 7 {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
			strings.NewReader(makeAlertmanagerBody(fmt.Sprintf("pre-%d", i), "AppLatencyHigh", "warning", "apps", fmt.Sprintf("api-%d", i), "worker-1", "p99 high"))))
		if !strings.Contains(rec.Body.String(), `"queued"`) {
			t.Fatalf("pre-storm alert %d expected queued, got %s", i, rec.Body.String())
		}
	}
	// Drain the 7 pre-storm jobs so we inspect the storm job cleanly.
	for range 7 {
		_, _ = b.tryDequeueJob()
	}

	// Send 50 storm alerts in reverse-priority order (L4 first, then L3, L2, L1 last).
	// Alert #8 activates storm mode; alert #57 (50th buffered) triggers immediate 50-cap flush.
	sendAM := func(fp, name, sev, ns, pod, node, sum string) string {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
			strings.NewReader(makeAlertmanagerBody(fp, name, sev, ns, pod, node, sum))))
		return rec.Body.String()
	}

	// 38 L4 workload alerts (note node="worker-1" must NOT falsely classify L4 pod alert as L3!).
	for i := range 38 {
		resp := sendAM(fmt.Sprintf("l4-%d", i), "PodCrashLooping", "warning", "apps", fmt.Sprintf("svc-%02d", i), "worker-1", "password=secretval crash")
		if !strings.Contains(resp, `"storm_buffered"`) {
			t.Fatalf("L4 alert %d expected storm_buffered, got %s", i, resp)
		}
	}
	// 5 L3 node/host alerts.
	for i, name := range []string{"KubeletDown", "DiskPressure", "ContainerdOOM", "KernelHang", "NHCFenceError"} {
		resp := sendAM(fmt.Sprintf("l3-%d", i), name, "error", "kube-system", "", fmt.Sprintf("node-%d", i), "host issue")
		if !strings.Contains(resp, `"storm_buffered"`) {
			t.Fatalf("L3 alert %d expected storm_buffered, got %s", i, resp)
		}
	}
	// 4 L2 CNI/Mesh/DNS alerts.
	for i, name := range []string{"CiliumAgentDown", "NebulaMeshDrop", "CoreDNSLatency", "BGPSessionLost"} {
		resp := sendAM(fmt.Sprintf("l2-%d", i), name, "error", "kube-system", "", "w2", "network issue")
		if !strings.Contains(resp, `"storm_buffered"`) {
			t.Fatalf("L2 alert %d expected storm_buffered, got %s", i, resp)
		}
	}
	// 2 L1 control-plane Alertmanager alerts (47+2 = 49 buffered so far).
	for i, name := range []string{"KineDBSlow", "EtcdMembersDown"} {
		resp := sendAM(fmt.Sprintf("l1-%d", i), name, "critical", "kube-system", "", "cp-1", "control plane")
		if !strings.Contains(resp, `"storm_buffered"`) {
			t.Fatalf("L1 alert %d expected storm_buffered, got %s", i, resp)
		}
	}
	if b.queueDepth() != 0 {
		t.Fatalf("expected 0 flushed jobs at 49 buffered alerts, got %d", b.queueDepth())
	}

	// 50th buffered alert: selfheal circuit-breaker trip (Layer 1) triggers immediate 50-cap flush!
	shBody := `{"source_module":"admission-webhook-guard","severity":"error","guardrail_reason":"circuit_breaker_tripped","target_kind":"ValidatingWebhookConfiguration","target_name":"kyverno","evidence_summary":"webhook loop"}`
	rec50 := httptest.NewRecorder()
	mux.ServeHTTP(rec50, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", strings.NewReader(shBody)))
	if !strings.Contains(rec50.Body.String(), `"storm_buffered"`) {
		t.Fatalf("50th alert expected storm_buffered, got %s", rec50.Body.String())
	}

	if b.queueDepth() != 1 {
		t.Fatalf("expected 1 coalesced storm job queued on 50-alert cap, got %d", b.queueDepth())
	}
	metrics := b.RenderPrometheus()
	if !strings.Contains(metrics, "holmes_bridge_storm_coalesced_total 1") {
		t.Fatalf("expected holmes_bridge_storm_coalesced_total 1 in metrics:\n%s", metrics)
	}

	stormJob, ok := b.tryDequeueJob()
	if !ok {
		t.Fatal("expected storm job in queue")
	}
	if stormJob.Priority != priorityHigh {
		t.Fatalf("expected storm job containing L1/critical alerts to have priorityHigh, got %d", stormJob.Priority)
	}

	// Verify deterministic layer ranking in the HolmesGPT prompt: L1 < L2 < L3 < L4.
	p := stormJob.Prompt
	if strings.Contains(p, "secretval") {
		t.Fatalf("secret leaked in storm prompt:\n%s", p)
	}
	idxL1 := strings.Index(p, "### Layer 1:")
	idxL2 := strings.Index(p, "### Layer 2:")
	idxL3 := strings.Index(p, "### Layer 3:")
	idxL4 := strings.Index(p, "### Layer 4:")
	if !(idxL1 > 0 && idxL1 < idxL2 && idxL2 < idxL3 && idxL3 < idxL4) {
		t.Fatalf("unexpected layer section ordering in prompt: L1=%d L2=%d L3=%d L4=%d\n%s", idxL1, idxL2, idxL3, idxL4, p)
	}
	if !strings.Contains(p, "L1 Control-Plane=3, L2 CNI/Mesh/DNS=4, L3 Node/Host=5, L4 Workload/Other=38") {
		t.Fatalf("unexpected layer counts in prompt:\n%s", p)
	}
	// Within L1, critical EtcdMembersDown must precede error alerts; selfheal breaker must be in L1!
	l1Section := p[idxL1:idxL2]
	if !strings.Contains(l1Section, "SelfHeal/admission-webhook-guard/circuit_breaker_tripped") || !strings.Contains(l1Section, "EtcdMembersDown") {
		t.Fatalf("expected EtcdMembersDown and SelfHeal breaker in Layer 1:\n%s", l1Section)
	}

	// Execute ProcessJob and verify 1 HolmesGPT call + 1 concise Telegram storm digest <= 4096 UTF-16.
	b.ProcessJob(t.Context(), stormJob)
	srvMu.Lock()
	defer srvMu.Unlock()
	if len(holmesPrompts) != 1 {
		t.Fatalf("expected 1 synthesized HolmesGPT call, got %d", len(holmesPrompts))
	}
	if len(tgMessages) != 1 {
		t.Fatalf("expected 1 Telegram storm digest message, got %d", len(tgMessages))
	}
	if UTF16Len(tgMessages[0]) > telegramMaxUTF16 {
		t.Fatalf("Telegram storm digest exceeded 4096 UTF-16 units: %d", UTF16Len(tgMessages[0]))
	}
	if !strings.Contains(tgMessages[0], "Storm Digest") || !strings.Contains(tgMessages[0], "Coalesced") || !strings.Contains(tgMessages[0], "EtcdMembersDown") {
		t.Fatalf("unexpected Telegram storm digest content:\n%s", tgMessages[0])
	}
}

func TestStormMode3MinTimerFlushAndDeterministicClock(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var clockMu sync.Mutex
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var timerMu sync.Mutex
	var capturedTimer *fakeStormTimer

	b := New(Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		AllowUnauthenticatedWebhooks: true,
		TelegramBotToken:             "tok",
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 100,
		StormWindow:                  120 * time.Second,
		StormThreshold:               8,
		StormMaxBuffer:               50,
		StormFlushWindow:             3 * time.Minute,
	}, nil)
	b.now = timex.Clock(nowFn)
	b.stormAfterFunc = func(_ time.Duration, fn func()) stormTimerHandle {
		timerMu.Lock()
		defer timerMu.Unlock()
		capturedTimer = &fakeStormTimer{fn: fn}
		return capturedTimer
	}
	mux := b.ServeMux()

	// Send 10 alerts (7 queued normally + 3 buffered in storm mode).
	for i := range 10 {
		rec := httptest.NewRecorder()
		body := makeAlertmanagerBody(fmt.Sprintf("tm-%d", i), "CoreDNSError", "error", "kube-system", fmt.Sprintf("coredns-%d", i), "w1", "dns error")
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(body)))
	}
	for range 7 {
		_, _ = b.tryDequeueJob()
	}
	if b.queueDepth() != 0 {
		t.Fatalf("expected 0 jobs queued before 3m timer expires, got %d", b.queueDepth())
	}

	// Advance clock by 3m and fire the scheduled 3m timer callback.
	advance(3 * time.Minute)
	timerMu.Lock()
	tm := capturedTimer
	timerMu.Unlock()
	if tm == nil {
		t.Fatal("expected storm 3m timer to be scheduled")
	}
	tm.fire()

	if b.queueDepth() != 1 {
		t.Fatalf("expected 1 storm job queued after 3m timer flush, got %d", b.queueDepth())
	}
	job, ok := b.tryDequeueJob()
	if !ok || job.Source != "storm" || !strings.Contains(job.Prompt, "trigger=window_expired") {
		t.Fatalf("unexpected timer-flushed storm job: ok=%v job=%+v", ok, job)
	}
	if !strings.Contains(b.RenderPrometheus(), "holmes_bridge_storm_coalesced_total 1") {
		t.Fatalf("expected holmes_bridge_storm_coalesced_total 1")
	}
	// Firing stale timer again must be a no-op.
	tm.fire()
	if b.queueDepth() != 0 {
		t.Fatalf("expected stale timer fire to be a no-op, got %d jobs", b.queueDepth())
	}
}

func TestStormModeGracefulShutdownFlush(t *testing.T) {
	var holmesCalls atomic.Int32
	var tgCalls atomic.Int32
	var gotTG string
	var srvMu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		srvMu.Lock()
		defer srvMu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			holmesCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"1. Root Cause Analysis (RCA)\nShutdown flush RCA"}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			tgCalls.Add(1)
			var p map[string]any
			_ = json.Unmarshal(body, &p)
			gotTG, _ = p["text"].(string)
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
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 100,
		TelegramMaxRetryAfter:        time.Second,
		StormWindow:                  120 * time.Second,
		StormThreshold:               8,
		StormMaxBuffer:               50,
		StormFlushWindow:             3 * time.Minute,
	}, srv.Client())
	mux := b.ServeMux()

	// Send 10 alerts so 7 queue normally and 3 sit in storm buffer.
	for i := range 10 {
		rec := httptest.NewRecorder()
		body := makeAlertmanagerBody(fmt.Sprintf("sd-%d", i), "ApiserverHighLatency", "critical", "kube-system", fmt.Sprintf("api-%d", i), "cp-1", "slow")
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(body)))
	}
	for range 7 {
		_, _ = b.tryDequeueJob()
	}

	wCtx, wCancel := context.WithCancel(t.Context())
	wCancel() // Trigger graceful shutdown flush immediately in StartWorker.
	done := b.StartWorker(wCtx)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("StartWorker shutdown drain timed out")
	}

	// Wave 1 H3: shutdown-flushed storm batches bypass HolmesGPT and deliver
	// StormDigest directly to Telegram so alerts are not dropped on SIGTERM.
	if holmesCalls.Load() != 0 || tgCalls.Load() != 1 {
		t.Fatalf("expected 0 Holmes + 1 direct Telegram call on shutdown storm flush, got holmes=%d tg=%d", holmesCalls.Load(), tgCalls.Load())
	}
	srvMu.Lock()
	defer srvMu.Unlock()
	if !strings.Contains(gotTG, "trigger=shutdown") || !strings.Contains(gotTG, "Storm Digest") {
		t.Fatalf("expected shutdown storm digest in Telegram payload, got tg=%q", gotTG)
	}
	metrics := b.RenderPrometheus()
	if !strings.Contains(metrics, "holmes_bridge_storm_coalesced_total 1") ||
		!strings.Contains(metrics, `holmes_bridge_investigations_total{source="storm",status="shutdown_fallback"} 1`) {
		t.Fatalf("expected storm counter and shutdown_fallback metric on shutdown flush:\n%s", metrics)
	}
}

func TestTwoTierPriorityQueuePreemptionBackpressureAndDrain(t *testing.T) {
	var orderMu sync.Mutex
	var processedOrder []string
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var firstOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			var p map[string]string
			_ = json.Unmarshal(body, &p)
			firstOnce.Do(func() {
				close(firstStarted)
				<-releaseFirst
			})
			orderMu.Lock()
			processedOrder = append(processedOrder, p["ask"])
			orderMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"1. Root Cause Analysis (RCA)\nok"}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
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
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 6,
		TelegramMaxRetryAfter:        time.Second,
		StormWindow:                  120 * time.Second,
		StormThreshold:               50, // keep storm disabled for pure queue preemption test
		StormMaxBuffer:               50,
		StormFlushWindow:             3 * time.Minute,
	}, srv.Client())
	mux := b.ServeMux()

	wCtx, wCancel := context.WithCancel(t.Context())
	done := b.StartWorker(wCtx)

	// 1. Send an initial normal job that blocks the worker on releaseFirst.
	b.enqueueJob(Job{Source: "alertmanager", Title: "blocker", Prompt: "blocker-0", Severity: "warning"})
	select {
	case <-firstStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not start initial blocker job")
	}

	// 2. While worker is busy, enqueue 2 normal workload jobs, then 3 high-priority jobs
	//    (critical workload, P0 label, control-plane warning, selfheal breaker trip),
	//    and verify QueueMaxSize=6 backpressure on the 7th item!
	postAM := func(fp, alertname, sev, extraLabelKey, extraLabelVal string) string {
		labels := map[string]any{
			"alertname": alertname,
			"severity":  sev,
			"namespace": "apps",
		}
		if extraLabelKey != "" {
			labels[extraLabelKey] = extraLabelVal
		}
		raw, _ := json.Marshal(map[string]any{
			"status": "firing",
			"alerts": []any{map[string]any{"status": "firing", "fingerprint": fp, "labels": labels}},
		})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(string(raw))))
		return rec.Body.String()
	}

	if got := postAM("norm-1", "WorkloadSlow", "warning", "", ""); !strings.Contains(got, `"queued"`) {
		t.Fatalf("norm-1: %s", got)
	}
	if got := postAM("norm-2", "WorkloadErr", "error", "", ""); !strings.Contains(got, `"queued"`) {
		t.Fatalf("norm-2: %s", got)
	}
	if got := postAM("hi-cp", "EtcdLeaderChanged", "warning", "", ""); !strings.Contains(got, `"queued"`) {
		t.Fatalf("hi-cp: %s", got)
	}
	if got := postAM("hi-p0", "IngressDrop", "warning", "priority", "p0"); !strings.Contains(got, `"queued"`) {
		t.Fatalf("hi-p0: %s", got)
	}
	shBreaker := `{"source_module":"webhookguard","severity":"error","guardrail_reason":"circuit_breaker_tripped","target_kind":"Webhook","target_name":"gatekeeper"}`
	recSH := httptest.NewRecorder()
	mux.ServeHTTP(recSH, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", strings.NewReader(shBreaker)))
	if !strings.Contains(recSH.Body.String(), `"queued"`) {
		t.Fatalf("selfheal breaker: %s", recSH.Body.String())
	}
	if got := postAM("hi-crit", "PodCrashLooping", "critical", "", ""); !strings.Contains(got, `"queued"`) {
		t.Fatalf("hi-crit: %s", got)
	}

	// Queue depth is now 6/6 -> 7th item must non-blockingly return dropped_queue_full!
	if got := postAM("overflow-7", "OverflowAlert", "critical", "", ""); !strings.Contains(got, `"dropped_queue_full"`) {
		t.Fatalf("expected dropped_queue_full at QueueMaxSize=6, got %s", got)
	}

	// Release worker and cancel ctx to drain all remaining jobs in priority order.
	close(releaseFirst)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		orderMu.Lock()
		n := len(processedOrder)
		orderMu.Unlock()
		if n >= 7 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	wCancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not exit cleanly")
	}

	orderMu.Lock()
	defer orderMu.Unlock()
	if len(processedOrder) != 7 {
		t.Fatalf("expected 7 processed jobs, got %d: %v", len(processedOrder), processedOrder)
	}
	// processedOrder[0] is "blocker-0"; [1..4] must be the 4 high-priority jobs (FIFO within high tier),
	// preempting norm-1 and norm-2 which must be at [5..6]!
	wantSubstrings := []string{
		"blocker-0",
		"EtcdLeaderChanged",
		"IngressDrop",
		"circuit_breaker_tripped",
		"PodCrashLooping",
		"WorkloadSlow",
		"WorkloadErr",
	}
	for i, want := range wantSubstrings {
		if !strings.Contains(processedOrder[i], want) {
			t.Fatalf("dispatch[%d] = %q, want substring %q (full order: %v)", i, processedOrder[i], want, processedOrder)
		}
	}
}

func TestStormJobTelegramFailureShortensAllDedupEntriesAndRollsBackOnShutdown(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var clockMu sync.Mutex
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var tgFail atomic.Bool
	tgFail.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chat"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"analysis":"1. Root Cause Analysis (RCA)\nok"}`))
		case strings.Contains(r.URL.Path, "/sendMessage"):
			if tgFail.Load() {
				http.Error(w, "telegram down", http.StatusInternalServerError)
				return
			}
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
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 20,
		TelegramMaxRetryAfter:        time.Second,
		StormWindow:                  120 * time.Second,
		StormThreshold:               2,
		StormMaxBuffer:               2,
		StormFlushWindow:             3 * time.Minute,
	}, srv.Client())
	b.now = timex.Clock(nowFn)
	mux := b.ServeMux()

	// Alert 1 arrives at T0 (queued normally).
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
		strings.NewReader(makeAlertmanagerBody("st-1", "PodCrash", "warning", "apps", "p1", "w1", "s1"))))
	_, _ = b.tryDequeueJob()

	// Alert 2 arrives at T0+5s (enters storm), Alert 3 arrives at T0+15s (triggers 2-alert cap flush).
	advance(5 * time.Second)
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
		strings.NewReader(makeAlertmanagerBody("st-2", "EtcdDown", "critical", "kube-system", "e1", "cp1", "s2"))))
	advance(10 * time.Second)
	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
		strings.NewReader(makeAlertmanagerBody("st-3", "CoreDNSDown", "error", "kube-system", "d1", "w1", "s3"))))

	stormJob, ok := b.tryDequeueJob()
	if !ok {
		t.Fatal("expected flushed storm job")
	}

	// Telegram failure shortens BOTH st-2 and st-3 (despite different ReservedAt timestamps) to 60s.
	b.ProcessJob(t.Context(), stormJob)
	advance(30 * time.Second)
	recMid := httptest.NewRecorder()
	mux.ServeHTTP(recMid, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
		strings.NewReader(makeAlertmanagerBody("st-2", "EtcdDown", "critical", "kube-system", "e1", "cp1", "s2"))))
	if !strings.Contains(recMid.Body.String(), `"deduplicated"`) {
		t.Fatalf("expected st-2 still deduplicated within 60s cooldown, got %s", recMid.Body.String())
	}

	advance(35 * time.Second) // Past 60s Telegram cooldown, well within 30m DedupTTL.
	recRetry := httptest.NewRecorder()
	mux.ServeHTTP(recRetry, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
		strings.NewReader(makeAlertmanagerBody("st-2", "EtcdDown", "critical", "kube-system", "e1", "cp1", "s2"))))
	if strings.Contains(recRetry.Body.String(), `"deduplicated"`) {
		t.Fatalf("expected st-2 cooldown expired after 60s, got %s", recRetry.Body.String())
	}
	// Shutdown rollback on stormJob must also clear st-3 immediately.
	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	b.handleTelegramFailure(cancelCtx, stormJob, "shutdown", context.Canceled)
	recAfterCancel := httptest.NewRecorder()
	mux.ServeHTTP(recAfterCancel, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
		strings.NewReader(makeAlertmanagerBody("st-3", "CoreDNSDown", "error", "kube-system", "d1", "w1", "s3"))))
	if strings.Contains(recAfterCancel.Body.String(), `"deduplicated"`) {
		t.Fatalf("expected HB-3 shutdown rollback to clear st-3, got %s", recAfterCancel.Body.String())
	}
}

func TestStormExpiryHB2BatchNoDedupBlackhole(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var clockMu sync.Mutex
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	b := New(Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		AllowUnauthenticatedWebhooks: true,
		TelegramBotToken:             "tok",
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 100,
		StormWindow:                  120 * time.Second,
		StormThreshold:               8,
		StormMaxBuffer:               50,
		StormFlushWindow:             3 * time.Minute,
	}, nil)
	b.now = timex.Clock(nowFn)
	b.stormAfterFunc = func(_ time.Duration, fn func()) stormTimerHandle {
		return &fakeStormTimer{fn: fn}
	}
	mux := b.ServeMux()

	// Activate storm mode with 8 alerts at T0 (7 queued normally + 1 buffered in storm).
	for i := range 8 {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
			strings.NewReader(makeAlertmanagerBody(fmt.Sprintf("exp-%d", i), "PodWarn", "warning", "apps", fmt.Sprintf("p-%d", i), "w1", "warn"))))
	}
	for range 7 {
		_, _ = b.tryDequeueJob()
	}

	// Advance clock right to stormDeadline (T0 + 3m, past the 120s sliding window)
	// WITHOUT firing the timer callback yet, so b.stormActive is still true.
	advance(3 * time.Minute)

	// Send a 7-alert Alertmanager batch (HB-2 size): expired storm must flush,
	// and the 7-alert batch must queue normally with only 5 dedup keys reserved.
	batch7 := `{"status":"firing","alerts":[
		{"status":"firing","fingerprint":"b1","labels":{"alertname":"Warn1","severity":"warning"}},
		{"status":"firing","fingerprint":"b2","labels":{"alertname":"Warn2","severity":"warning"}},
		{"status":"firing","fingerprint":"b3","labels":{"alertname":"Warn3","severity":"warning"}},
		{"status":"firing","fingerprint":"b4","labels":{"alertname":"Warn4","severity":"warning"}},
		{"status":"firing","fingerprint":"b5","labels":{"alertname":"Warn5","severity":"warning"}},
		{"status":"firing","fingerprint":"b6","labels":{"alertname":"Warn6","severity":"warning"}},
		{"status":"firing","fingerprint":"b7","labels":{"alertname":"Warn7","severity":"warning"}}
	]}`
	recBatch := httptest.NewRecorder()
	mux.ServeHTTP(recBatch, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(batch7)))
	if !strings.Contains(recBatch.Body.String(), `"queued"`) {
		t.Fatalf("expected 7-alert batch at storm expiry to queue normally, got %s", recBatch.Body.String())
	}

	if got := b.stormCoalescedTotal.Load(); got != 1 {
		t.Fatalf("expected expired storm to flush (count=1), got %d", got)
	}
	if b.queueDepth() != 2 {
		t.Fatalf("expected 2 jobs in queue (1 flushed storm + 1 normal HB-2), got %d", b.queueDepth())
	}
	// Pop storm job first (normal alerts? No, both normal priority if warning, FIFO: storm flushed first!).
	j1, _ := b.tryDequeueJob()
	j2, _ := b.tryDequeueJob()
	if j1.Source != "storm" || j2.Source != "alertmanager" {
		t.Fatalf("unexpected jobs order: j1=%s j2=%s", j1.Source, j2.Source)
	}
	if len(j2.DedupKeys) != 5 {
		t.Fatalf("HB-2 batch after storm expiry reserved %d keys, want 5", len(j2.DedupKeys))
	}
	if !strings.Contains(j2.Prompt, "(+2 more alerts omitted)") || !strings.Contains(j2.FallbackSummary, "(+2 more alerts omitted)") {
		t.Fatalf("HB-2 batch missing omitted note:\n%s", j2.Prompt)
	}

	// Omitted alerts b6 and b7 must NOT be blackholed in dedup.
	for _, fp := range []string{"b6", "b7"} {
		recOmitted := httptest.NewRecorder()
		mux.ServeHTTP(recOmitted, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
			strings.NewReader(makeAlertmanagerBody(fp, "WarnOmitted", "warning", "apps", "p", "w1", "omitted"))))
		if !strings.Contains(recOmitted.Body.String(), `"queued"`) {
			t.Fatalf("omitted alert %s was blackholed in dedup: %s", fp, recOmitted.Body.String())
		}
	}

	// Verify TOCTOU safety if limit=0 reserved >5 keys but recordStormOrPass took normal path.
	advance(121 * time.Second)
	for b.queueDepth() > 0 {
		_, _ = b.tryDequeueJob()
	}
	amRaw := []byte(`{"status":"firing","alerts":[
		{"status":"firing","fingerprint":"t1","labels":{"alertname":"T1","severity":"warning"}},
		{"status":"firing","fingerprint":"t2","labels":{"alertname":"T2","severity":"warning"}},
		{"status":"firing","fingerprint":"t3","labels":{"alertname":"T3","severity":"warning"}},
		{"status":"firing","fingerprint":"t4","labels":{"alertname":"T4","severity":"warning"}},
		{"status":"firing","fingerprint":"t5","labels":{"alertname":"T5","severity":"warning"}},
		{"status":"firing","fingerprint":"t6","labels":{"alertname":"T6","severity":"warning"}}
	]}`)
	var amPayload map[string]any
	_ = json.Unmarshal(amRaw, &amPayload)
	kept := sortAlertsBySeverityDesc(FilterAlertmanagerPayload(amPayload, nil, ""))
	fresh, omitted, resKeys, resAt := b.reserveAlertmanagerAlerts(kept, 0)
	if len(fresh) != 6 {
		t.Fatalf("expected 6 fresh alerts, got %d", len(fresh))
	}
	if len(fresh) > maxAlertmanagerBatchAlerts {
		b.rollbackDedup(resKeys[maxAlertmanagerBatchAlerts:], resAt)
		omitted += len(fresh) - maxAlertmanagerBatchAlerts
		fresh = fresh[:maxAlertmanagerBatchAlerts]
		resKeys = resKeys[:maxAlertmanagerBatchAlerts]
	}
	trimmedJob := b.buildAlertmanagerNormalJob(fresh, omitted, resKeys, resAt)
	if len(trimmedJob.DedupKeys) != 5 || !strings.Contains(trimmedJob.Prompt, "(+1 more alerts omitted)") {
		t.Fatalf("TOCTOU trim failed: keys=%d prompt=%s", len(trimmedJob.DedupKeys), trimmedJob.Prompt)
	}
	recT6 := httptest.NewRecorder()
	mux.ServeHTTP(recT6, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
		strings.NewReader(makeAlertmanagerBody("t6", "T6", "warning", "apps", "p", "w1", "t6"))))
	if !strings.Contains(recT6.Body.String(), `"queued"`) {
		t.Fatalf("expected rolled-back t6 to queue cleanly, got %s", recT6.Body.String())
	}
}

func TestAlertmanagerP0SeverityRankingAndFiltering(t *testing.T) {
	b := New(Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		AllowUnauthenticatedWebhooks: true,
		TelegramBotToken:             "tok",
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 20,
		MinSeverity:                  "critical",
		StormWindow:                  120 * time.Second,
		StormThreshold:               50,
		StormMaxBuffer:               50,
		StormFlushWindow:             3 * time.Minute,
	}, nil)
	mux := b.ServeMux()

	// FilterAlertmanagerPayload with MIN_SEVERITY=critical must keep p0 (rank 4 >= 3) and drop warning.
	payload := map[string]any{
		"alerts": []any{
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "WarnOnly", "severity": "warning"}},
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "P0Outage", "severity": "p0"}},
		},
	}
	keptMin := FilterAlertmanagerPayload(payload, nil, "critical")
	if len(keptMin) != 1 || keptMin[0]["labels"].(map[string]any)["alertname"] != "P0Outage" {
		t.Fatalf("expected P0Outage to pass MIN_SEVERITY=critical, got %+v", keptMin)
	}

	// In a 7-alert normal batch with 6 warnings first and 1 severity=p0 last,
	// sortAlertsBySeverityDesc must promote P0Outage to #1 (never omitted!) and set Severity="p0".
	bUnfiltered := New(Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		AllowUnauthenticatedWebhooks: true,
		TelegramBotToken:             "tok",
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 20,
		StormWindow:                  120 * time.Second,
		StormThreshold:               50,
		StormMaxBuffer:               50,
		StormFlushWindow:             3 * time.Minute,
	}, nil)
	muxUnfiltered := bUnfiltered.ServeMux()
	_ = mux

	batch := `{"status":"firing","alerts":[
		{"status":"firing","fingerprint":"pw1","labels":{"alertname":"Warn1","severity":"warning"}},
		{"status":"firing","fingerprint":"pw2","labels":{"alertname":"Warn2","severity":"warning"}},
		{"status":"firing","fingerprint":"pw3","labels":{"alertname":"Warn3","severity":"warning"}},
		{"status":"firing","fingerprint":"pw4","labels":{"alertname":"Warn4","severity":"warning"}},
		{"status":"firing","fingerprint":"pw5","labels":{"alertname":"Warn5","severity":"warning"}},
		{"status":"firing","fingerprint":"pw6","labels":{"alertname":"Warn6","severity":"warning"}},
		{"status":"firing","fingerprint":"p0","labels":{"alertname":"P0Outage","severity":"p0"}}
	]}`
	rec := httptest.NewRecorder()
	muxUnfiltered.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(batch)))
	if !strings.Contains(rec.Body.String(), `"queued"`) {
		t.Fatalf("expected batch queued, got %s", rec.Body.String())
	}
	job, ok := bUnfiltered.tryDequeueJob()
	if !ok {
		t.Fatal("expected queued job")
	}
	if job.Severity != "p0" {
		t.Fatalf("job.Severity = %q, want p0", job.Severity)
	}
	if job.Priority != priorityHigh {
		t.Fatalf("job.Priority = %d, want priorityHigh", job.Priority)
	}
	if !strings.Contains(job.Prompt, "P0Outage") || !strings.Contains(job.Prompt, "(+2 more alerts omitted)") {
		t.Fatalf("expected P0Outage kept in prompt with omitted count:\n%s", job.Prompt)
	}
}

func TestStormModeSelfHealNonCriticalKeepsHighPriority(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	b := New(Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		AllowUnauthenticatedWebhooks: true,
		TelegramBotToken:             "tok",
		DedupTTL:                     30 * time.Minute,
		QueueMaxSize:                 20,
		StormWindow:                  120 * time.Second,
		StormThreshold:               1,
		StormMaxBuffer:               50,
		StormFlushWindow:             3 * time.Minute,
	}, nil)
	b.now = timex.Clock(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})
	mux := b.ServeMux()

	// Trigger storm mode with one L4 alert.
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager",
		strings.NewReader(makeAlertmanagerBody("sh-storm-1", "PodCrashLooping", "warning", "apps", "web-0", "w1", "crash"))))
	if !strings.Contains(rec1.Body.String(), `"storm_buffered"`) {
		t.Fatalf("expected alertmanager storm_buffered, got %s", rec1.Body.String())
	}

	// Send a non-critical, non-L1, non-breaker /webhook/selfheal escalation during storm mode.
	shPayload := SelfHealPayload{
		SourceModule:    "node-hang",
		GuardrailReason: "fleet_cap",
		Severity:        "error",
		TargetKind:      "Node",
		TargetName:      "worker-7",
		EvidenceSummary: "fleet cap reached",
	}
	shBody, err := json.Marshal(shPayload)
	if err != nil {
		t.Fatalf("marshal selfheal: %v", err)
	}
	sa := stormAlertFromSelfHeal(shPayload, "selfheal-k", now, now)
	if !sa.HighPriority {
		t.Fatalf("stormAlertFromSelfHeal(non-critical selfheal).HighPriority = false, want true")
	}
	if sa.Layer == layerControlPlane {
		t.Fatalf("expected non-L1 layer for regression test, got %d", sa.Layer)
	}

	recSH := httptest.NewRecorder()
	mux.ServeHTTP(recSH, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal",
		strings.NewReader(string(shBody))))
	if !strings.Contains(recSH.Body.String(), `"storm_buffered"`) {
		t.Fatalf("expected selfheal storm_buffered, got %s", recSH.Body.String())
	}

	mu.Lock()
	now = now.Add(4 * time.Minute)
	mu.Unlock()
	if !b.FlushStormIfExpired() {
		t.Fatal("expected FlushStormIfExpired to flush buffered storm alerts")
	}
	job, ok := b.tryDequeueJob()
	if !ok {
		t.Fatal("expected flushed storm job")
	}
	if job.Source != "storm" {
		t.Fatalf("job.Source = %q, want storm", job.Source)
	}
	if job.Priority != priorityHigh {
		t.Fatalf("job.Priority = %d, want priorityHigh (%d)", job.Priority, priorityHigh)
	}
	if got := effectiveJobPriority(job); got != priorityHigh {
		t.Fatalf("effectiveJobPriority(job) = %d, want priorityHigh (%d)", got, priorityHigh)
	}
}
