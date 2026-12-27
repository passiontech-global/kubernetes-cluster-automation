package bridge

import (
	"bytes"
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

func TestRedactSensitiveTextCompoundKeys(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{"access_token_bare", "access_token=tok_access_123456", "tok_access_123456"},
		{"refresh_token_double", `refresh_token="tok_refresh_123456"`, "tok_refresh_123456"},
		{"id_token_single", `id_token='tok_id_123456'`, "tok_id_123456"},
		{"session_token_colon", "session_token: sess_secret_9999", "sess_secret_9999"},
		{"webhook_token_json", `{"webhook_token":"wh_secret_abcdef"}`, "wh_secret_abcdef"},
		{"db_password_bare", "db_password=super_db_pass", "super_db_pass"},
		{"postgres_password_env", "POSTGRES_PASSWORD=pg_secret_value", "pg_secret_value"},
		{"aws_secret_access_key_env", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
		{"telegram_bot_token_env", "TELEGRAM_BOT_TOKEN=fake_bot_tok_xyz123", "fake_bot_tok_xyz123"},
		{"api_pass_bare", "api_pass=my_virt_pass_123", "my_virt_pass_123"},
		{"multi_on_one_line_a", "access_token=first_secret_11 refresh_token=second_secret_22", "first_secret_11"},
		{"multi_on_one_line_b", "access_token=first_secret_11 refresh_token=second_secret_22", "second_secret_22"},
		{"client_secret_nested", `my_app_client_secret="nested_secret_42"`, "nested_secret_42"},
		{"private_key_env", "PRIVATE_KEY=priv_key_material_99", "priv_key_material_99"},
		{"private_key_bare", "private_key=priv_key_bare_88", "priv_key_bare_88"},
		{"db_pass_bare", "db_pass=db_secret_pw_77", "db_secret_pw_77"},
		{"signing_key_json", `{"jwt_signing_key":"sig_secret_val_66"}`, "sig_secret_val_66"},
		{"json_authorization_opaque", `{"authorization": "opaque-auth-secret-55"}`, "opaque-auth-secret-55"},
		{"json_authorization_bearer", `{"authorization": "Bearer bearer_secret_val_44"}`, "bearer_secret_val_44"},
		{"json_authorization_escaped_quote", `{"authorization": "pre\"secret_tail_9999"}`, "secret_tail_9999"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactSensitiveText(tc.input)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("RedactSensitiveText(%q) leaked %q -> %q", tc.input, tc.secret, got)
			}
			if !strings.Contains(got, "[REDACTED") {
				t.Fatalf("RedactSensitiveText(%q) missing [REDACTED] -> %q", tc.input, got)
			}
			// Idempotency check.
			if again := RedactSensitiveText(got); again != got {
				t.Fatalf("RedactSensitiveText not idempotent:\nfirst:  %q\nsecond: %q", got, again)
			}
		})
	}

	// Non-secret keys must remain intact.
	nonSecrets := []string{
		"token_count=1234",
		"tokens=4096",
		"password_policy=strict",
		"secret_name=my-secret",
		"max_token=4096",
		"input_token=1000",
		"output_token=2048",
		`"max_token": "4096"`,
		`{"authorization": "system:serviceaccount:kube-system:coredns"}`,
	}
	for _, s := range nonSecrets {
		if got := RedactSensitiveText(s); got != s {
			t.Fatalf("over-redacted non-secret %q -> %q", s, got)
		}
	}
}

type failingBodyReader struct {
	called atomic.Bool
}

func (f *failingBodyReader) Read(_ []byte) (int, error) {
	f.called.Store(true)
	return 0, io.ErrUnexpectedEOF
}

func TestPreAuthFastReject413AndConcurrencyCap(t *testing.T) {
	t.Parallel()

	b := New(Config{
		ClusterName:      "prod",
		WebhookAuthToken: "super-secret",
		HolmesURL:        "http://holmes.local/api/chat",
		TelegramBotToken: "tok",
		TelegramChatID:   "123",
	}, nil)
	mux := b.ServeMux()

	// 1. ContentLength > defaultMaxBodyBytes fast-rejects with 413 + Connection: close without reading body.
	fbr := &failingBodyReader{}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", fbr)
	req.ContentLength = defaultMaxBodyBytes + 1
	req.Header.Set("X-Webhook-Signature-256", "sha256="+strings.Repeat("0", 64))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
	if !strings.EqualFold(rec.Header().Get("Connection"), "close") {
		t.Fatalf("Connection header = %q, want close", rec.Header().Get("Connection"))
	}
	if fbr.called.Load() {
		t.Fatal("body reader was called despite ContentLength exceeding limit")
	}

	// 2. Per-IP concurrency cap rejects excess unauthenticated HMAC requests with 503.
	b.preAuth = newPreAuthLimiter(4, 1, 16<<20, 8<<20, 5*time.Second)
	releaseFirst, ip, reason, ok := b.preAuth.acquire(httptest.NewRecorder(), func() *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", nil)
		r.RemoteAddr = "10.0.0.5:12345"
		return r
	}())
	if !ok || reason != "" || ip != "10.0.0.5" {
		t.Fatalf("initial acquire failed: ok=%v ip=%q reason=%q", ok, ip, reason)
	}
	defer releaseFirst()

	reqCap := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(`{"alerts":[]}`))
	reqCap.RemoteAddr = "10.0.0.5:54321"
	reqCap.Header.Set("X-Webhook-Signature-256", "sha256="+strings.Repeat("0", 64))
	recCap := httptest.NewRecorder()
	mux.ServeHTTP(recCap, reqCap)
	if recCap.Code != http.StatusServiceUnavailable {
		t.Fatalf("per-IP cap status = %d, want 503 (body=%s)", recCap.Code, recCap.Body.String())
	}
	if recCap.Header().Get("Retry-After") != "1" {
		t.Fatalf("Retry-After = %q, want 1", recCap.Header().Get("Retry-After"))
	}

	// 3. Per-IP byte budget rejects oversized pre-auth reservation with 503.
	b.preAuth = newPreAuthLimiter(4, 4, 16<<20, 1024, 5*time.Second)
	reqBytes := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", bytes.NewReader(bytes.Repeat([]byte("a"), 2048)))
	reqBytes.RemoteAddr = "10.0.0.9:1234"
	reqBytes.Header.Set("X-Webhook-Signature-256", "sha256="+strings.Repeat("0", 64))
	recBytes := httptest.NewRecorder()
	mux.ServeHTTP(recBytes, reqBytes)
	if recBytes.Code != http.StatusServiceUnavailable {
		t.Fatalf("byte budget status = %d, want 503 (body=%s)", recBytes.Code, recBytes.Body.String())
	}
}

func TestOfflineRunbookLookupConcurrencyBounded(t *testing.T) {
	t.Parallel()

	started := make(chan struct{}, 10)
	unblock := make(chan struct{})
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32

	b := New(Config{
		RunbookPath: "/fake/runbook.md",
	}, nil)
	b.offlineRunbookTimeout = 40 * time.Millisecond
	b.runbookLookupFn = func(_, _ string) (string, error) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		started <- struct{}{}
		<-unblock
		inFlight.Add(-1)
		return "should not return before unblock", nil
	}

	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_ = b.lookupOfflineRunbook(t.Context(), Job{
				Source:     "alertmanager",
				Title:      fmt.Sprintf("Alert: Stalled%d", idx),
				AlertNames: []string{fmt.Sprintf("Stalled%d", idx)},
			})
		}(i)
	}
	wg.Wait()

	if got := maxInFlight.Load(); got > defaultOfflineRunbookConcurrency {
		t.Fatalf("maxInFlight = %d, exceeded semaphore cap %d", got, defaultOfflineRunbookConcurrency)
	}
	close(unblock)
	// Drain semaphore cleanly so no test goroutine remains blocked.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && inFlight.Load() > 0 {
		time.Sleep(5 * time.Millisecond)
	}
}

func TestFilterAlertmanagerRequiresFiringStatus(t *testing.T) {
	t.Parallel()

	payload := map[string]any{
		"status": "firing",
		"alerts": []any{
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "RealFiring", "severity": "warning"}},
			map[string]any{"status": "suppressed", "labels": map[string]any{"alertname": "SuppressedAlert", "severity": "critical"}},
			map[string]any{"status": "resolved", "labels": map[string]any{"alertname": "ResolvedAlert", "severity": "critical"}},
			map[string]any{"status": "", "labels": map[string]any{"alertname": "InheritsTopFiring", "severity": "error"}},
		},
	}
	kept := FilterAlertmanagerPayload(payload, nil, "")
	if len(kept) != 2 {
		t.Fatalf("kept %d alerts, want 2: %+v", len(kept), kept)
	}

	// If top-level status is "suppressed", alerts with empty status must also be skipped.
	suppressedTop := map[string]any{
		"status": "suppressed",
		"alerts": []any{
			map[string]any{"status": "", "labels": map[string]any{"alertname": "ShouldDrop", "severity": "critical"}},
			map[string]any{"status": "firing", "labels": map[string]any{"alertname": "ExplicitFiring", "severity": "warning"}},
		},
	}
	kept2 := FilterAlertmanagerPayload(suppressedTop, nil, "")
	if len(kept2) != 1 || strVal(kept2[0]["labels"].(map[string]any)["alertname"]) != "ExplicitFiring" {
		t.Fatalf("unexpected kept alerts for suppressed top status: %+v", kept2)
	}
}

func TestClassifyLayerTokenBoundaries(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		id   layerIdentity
		want int
	}{
		{"nodejs_api_is_l4", layerIdentity{alertName: "HighLatency", namespace: "apps", pod: "nodejs-api-1", component: "nodejs-api"}, layerWorkload},
		{"bloom_service_is_l4", layerIdentity{alertName: "HighLatency", namespace: "apps", pod: "bloom-service-0", component: "bloom-service"}, layerWorkload},
		{"cdnserver_is_l4", layerIdentity{alertName: "ErrorRate", namespace: "apps", pod: "cdnserver-1", component: "cdnserver"}, layerWorkload},
		{"offence_api_is_l4", layerIdentity{alertName: "CrashLoop", namespace: "apps", pod: "offence-api-0", component: "offence-api"}, layerWorkload},
		{"etcd_backup_viewer_in_apps_is_l4", layerIdentity{alertName: "PodCrashLooping", namespace: "apps", pod: "etcd-backup-viewer-7d8f"}, layerWorkload},
		{"kube_apiserver_down_is_l1", layerIdentity{alertName: "KubeAPIServerDown", namespace: "monitoring"}, layerControlPlane},
		{"etcd_in_kube_system_is_l1", layerIdentity{alertName: "PodCrashLooping", namespace: "kube-system", pod: "etcd-cp-1"}, layerControlPlane},
		{"kube_controller_manager_is_l1", layerIdentity{alertName: "Down", component: "kube-controller-manager"}, layerControlPlane},
		{"coredns_latency_is_l2", layerIdentity{alertName: "CoreDNSLatency", namespace: "kube-system"}, layerCNIMeshDNS},
		{"cilium_agent_is_l2", layerIdentity{alertName: "CiliumAgentDown"}, layerCNIMeshDNS},
		{"nhc_fence_error_is_l3", layerIdentity{alertName: "NHCFenceError"}, layerNodeHost},
		{"node_oom_is_l3", layerIdentity{alertName: "NodeOOMKilled"}, layerNodeHost},
		{"selfheal_breaker_is_l1", layerIdentity{source: "selfheal", guardrailReason: "circuit_breaker_tripped"}, layerControlPlane},
		{"empty_ns_target_down_etcd_is_l1", layerIdentity{alertName: "TargetDown", job: "etcd"}, layerControlPlane},
		{"empty_ns_target_down_apiserver_is_l1", layerIdentity{alertName: "TargetDown", job: "kube-apiserver"}, layerControlPlane},
		{"empty_ns_target_down_coredns_is_l2", layerIdentity{alertName: "TargetDown", job: "coredns"}, layerCNIMeshDNS},
		{"empty_ns_target_down_node_exporter_is_l3", layerIdentity{alertName: "TargetDown", job: "node-exporter"}, layerNodeHost},
		{"empty_ns_target_name_etcd_is_l1", layerIdentity{alertName: "TargetDown", targetName: "etcd"}, layerControlPlane},
		{"app_ns_job_etcd_backup_is_l4", layerIdentity{alertName: "TargetDown", namespace: "apps", job: "etcd-backup"}, layerWorkload},
		{"app_ns_job_node_exporter_helper_is_l4", layerIdentity{alertName: "TargetDown", namespace: "apps", job: "node-exporter-helper"}, layerWorkload},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyLayer(tc.id); got != tc.want {
				t.Fatalf("classifyLayer(%+v) = L%d, want L%d", tc.id, got, tc.want)
			}
		})
	}
}

func TestBuildSelfHealFastPathBodySanitizesInlineBackticks(t *testing.T) {
	t.Parallel()

	body := BuildSelfHealFastPathBody(SelfHealPayload{
		SourceModule:    "mod`injected",
		Severity:        "critical",
		GuardrailReason: "reason`bad",
		TargetKind:      "Pod",
		TargetNamespace: "ns`1",
		TargetName:      "pod`name",
	})
	htmlOut := MarkdownToTelegramHTML(body)
	if strings.Count(htmlOut, "<code>") != strings.Count(htmlOut, "</code>") {
		t.Fatalf("unbalanced <code> tags in rendered HTML:\n%s", htmlOut)
	}
	if strings.Contains(body, "`mod`") || strings.Contains(body, "`reason`") {
		t.Fatalf("embedded backticks were not sanitized:\n%s", body)
	}
}

func TestPriorityLaneIsolationReservesHighCapacity(t *testing.T) {
	t.Parallel()

	b := New(Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		AllowUnauthenticatedWebhooks: true,
		TelegramBotToken:             "tok",
		TelegramChatID:               "123",
		QueueMaxSize:                 8, // 25% = 2 reserved for high, 6 max for normal.
		DedupTTL:                     5 * time.Minute,
		StormThreshold:               100,
	}, nil)
	mux := b.ServeMux()

	// Push 6 normal workload alerts -> all 6 queued.
	for i := range 6 {
		body := makeAlertmanagerBody(fmt.Sprintf("n-%d", i), "WorkloadSlow", "warning", "apps", fmt.Sprintf("web-%d", i), "w1", "slow")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(body)))
		if !strings.Contains(rec.Body.String(), `"queued"`) {
			t.Fatalf("normal %d expected queued, got %s", i, rec.Body.String())
		}
	}

	// 7th normal alert must be shed even though 2 high slots remain free!
	body7 := makeAlertmanagerBody("n-6", "WorkloadSlow", "warning", "apps", "web-6", "w1", "slow")
	rec7 := httptest.NewRecorder()
	mux.ServeHTTP(rec7, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(body7)))
	if rec7.Code != http.StatusAccepted || !strings.Contains(rec7.Body.String(), `"dropped_queue_full"`) {
		t.Fatalf("expected 202 dropped_queue_full for 7th normal alert, got %d %s", rec7.Code, rec7.Body.String())
	}

	// High-priority /webhook/selfheal (even severity=error) and critical alert still fit in reserved slots.
	shBody := `{"source_module":"node-hang","severity":"error","guardrail_reason":"fleet_cap","target_kind":"Node","target_name":"w1"}`
	recSH := httptest.NewRecorder()
	mux.ServeHTTP(recSH, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/selfheal", strings.NewReader(shBody)))
	if !strings.Contains(recSH.Body.String(), `"queued"`) {
		t.Fatalf("expected selfheal queued in reserved high lane, got %s", recSH.Body.String())
	}

	critBody := makeAlertmanagerBody("hi-crit", "PodCrashLooping", "critical", "apps", "api-0", "w1", "crash")
	recCrit := httptest.NewRecorder()
	mux.ServeHTTP(recCrit, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(critBody)))
	if !strings.Contains(recCrit.Body.String(), `"queued"`) {
		t.Fatalf("expected critical alert queued in reserved high lane, got %s", recCrit.Body.String())
	}

	// First two dequeued jobs must be the high-priority ones.
	j1, ok := b.tryDequeueJob()
	if !ok || j1.Source != "selfheal" {
		t.Fatalf("first dequeued = %+v (ok=%v), want selfheal", j1, ok)
	}
	j2, ok := b.tryDequeueJob()
	if !ok || j2.Severity != "critical" {
		t.Fatalf("second dequeued = %+v (ok=%v), want critical", j2, ok)
	}

	metrics := b.RenderPrometheus()
	if !strings.Contains(metrics, `holmesgpt_bridge_dropped_total{priority="normal"} 1`) ||
		!strings.Contains(metrics, `holmesgpt_bridge_dropped_total{priority="high"} 0`) {
		t.Fatalf("unexpected dropped_total metrics:\n%s", metrics)
	}
}

func TestQueueFullOptInHTTP503(t *testing.T) {
	t.Setenv("QUEUE_FULL_HTTP_503", "true")
	cfg := ConfigFromEnv()
	if !cfg.QueueFullHTTP503 {
		t.Fatal("expected QUEUE_FULL_HTTP_503=true to enable QueueFullHTTP503")
	}

	b := New(Config{
		ClusterName:                  "prod",
		HolmesURL:                    "http://holmes.local/api/chat",
		AllowUnauthenticatedWebhooks: true,
		TelegramBotToken:             "tok",
		TelegramChatID:               "123",
		QueueMaxSize:                 1,
		QueueFullHTTP503:             true,
	}, nil)
	b.enqueueJob(Job{Source: "alertmanager", Title: "filler"})
	mux := b.ServeMux()

	rec := httptest.NewRecorder()
	body := makeAlertmanagerBody("fp-503", "WorkloadSlow", "warning", "apps", "web-0", "w1", "slow")
	mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(body)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if rec.Header().Get("Retry-After") != "5" {
		t.Fatalf("Retry-After = %q, want 5", rec.Header().Get("Retry-After"))
	}
	if !strings.Contains(rec.Body.String(), `"dropped_queue_full"`) {
		t.Fatalf("body = %s, want dropped_queue_full", rec.Body.String())
	}
}

func TestHolmesOutageBypassAfter2mOnHighEventAndMetrics(t *testing.T) {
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

	var holmesCalls atomic.Int32
	var holmesFail atomic.Bool
	holmesFail.Store(true)
	holmesSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		holmesCalls.Add(1)
		if holmesFail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"down"}`))
			return
		}
		_, _ = w.Write([]byte(`{"analysis":"ok analysis"}`))
	}))
	defer holmesSrv.Close()

	var tgCalls atomic.Int32
	var tgFail atomic.Bool
	var tgMu sync.Mutex
	var tgTexts []string
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tgCalls.Add(1)
		var p map[string]any
		_ = json.UnmarshalRead(r.Body, &p)
		if tgFail.Load() {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"description":"bad request"}`))
			return
		}
		tgMu.Lock()
		if s, ok := p["text"].(string); ok {
			tgTexts = append(tgTexts, s)
		}
		tgMu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	b := New(Config{
		ClusterName:           "prod",
		HolmesURL:             holmesSrv.URL,
		HolmesTimeout:         5 * time.Second,
		TelegramAPIBase:       tgSrv.URL,
		TelegramBotToken:      "tok",
		TelegramChatID:        "123",
		TelegramMaxRetryAfter: time.Second,
	}, nil)
	b.now = timex.Clock(nowFn)

	// 1. Initial failure starts holmesDownSince timer.
	b.ProcessJob(t.Context(), Job{
		Source:          "selfheal",
		Title:           "SelfHeal test: pod/a",
		Prompt:          "investigate",
		Severity:        "critical",
		FallbackSummary: "raw guardrail password=secret_pw_1234",
		Priority:        priorityHigh,
	})
	if holmesCalls.Load() != 1 {
		t.Fatalf("expected 1 initial holmes call, got %d", holmesCalls.Load())
	}

	// 2. Advance > 2m: high-priority job MUST bypass HolmesGPT and deliver directly to Telegram.
	advance(2*time.Minute + 5*time.Second)
	b.ProcessJob(t.Context(), Job{
		Source:          "selfheal",
		Title:           "SelfHeal P0: pod/b",
		Prompt:          "investigate",
		Severity:        "critical",
		FallbackSummary: "raw guardrail token=secret_tok_5678",
		Priority:        priorityHigh,
	})
	if holmesCalls.Load() != 1 {
		t.Fatalf("expected high job to bypass HolmesGPT after >2m outage, calls=%d", holmesCalls.Load())
	}
	tgMu.Lock()
	if len(tgTexts) != 2 {
		tgMu.Unlock()
		t.Fatalf("expected 2 Telegram deliveries, got %d", len(tgTexts))
	}
	if strings.Contains(tgTexts[1], "secret_tok_5678") {
		tgMu.Unlock()
		t.Fatalf("unredacted secret in bypass message: %s", tgTexts[1])
	}
	tgMu.Unlock()

	// 3. Normal-priority job still calls HolmesGPT; when HolmesGPT recovers, holmesDownSince clears.
	holmesFail.Store(false)
	b.ProcessJob(t.Context(), Job{
		Source:   "alertmanager",
		Title:    "Normal alert",
		Prompt:   "investigate",
		Severity: "warning",
		Priority: priorityNormal,
	})
	if holmesCalls.Load() != 2 {
		t.Fatalf("expected normal job to probe HolmesGPT, calls=%d", holmesCalls.Load())
	}
	b.ProcessJob(t.Context(), Job{
		Source:   "selfheal",
		Title:    "SelfHeal recovered",
		Prompt:   "investigate",
		Severity: "critical",
		Priority: priorityHigh,
	})
	if holmesCalls.Load() != 3 {
		t.Fatalf("expected high job to resume HolmesGPT after recovery, calls=%d", holmesCalls.Load())
	}

	// 4. Telegram delivery failure streak metric advances on failure and resets on success.
	tgFail.Store(true)
	if err := b.sendTelegramWithFallback(t.Context(), "T", "B", false); err == nil {
		t.Fatal("expected telegram failure")
	}
	advance(42 * time.Second)
	mFail := b.RenderPrometheus()
	if !strings.Contains(mFail, "holmesgpt_bridge_delivery_failure_streak_seconds 42.000") {
		t.Fatalf("expected 42.000s delivery failure streak metric, got:\n%s", mFail)
	}
	tgFail.Store(false)
	if err := b.sendTelegramWithFallback(t.Context(), "T", "B", false); err != nil {
		t.Fatalf("expected telegram recovery, got %v", err)
	}
	mOK := b.RenderPrometheus()
	if !strings.Contains(mOK, "holmesgpt_bridge_delivery_failure_streak_seconds 0.000") {
		t.Fatalf("expected reset 0.000s delivery failure streak metric, got:\n%s", mOK)
	}

	// 5. Prometheus label escaping handles quotes, backslashes, and newlines.
	b.incWebhook(`src"1`, "out\\2\n3")
	mEsc := b.RenderPrometheus()
	wantEsc := `holmes_bridge_webhooks_received_total{source="src\"1",outcome="out\\2\n3"} 1`
	if !strings.Contains(mEsc, wantEsc) {
		t.Fatalf("expected escaped metric line %q in:\n%s", wantEsc, mEsc)
	}
}

func TestShutdownDrainCountsAndLogsDroppedJobs(t *testing.T) {
	t.Parallel()

	b := New(Config{
		ClusterName:      "prod",
		HolmesURL:        "http://127.0.0.1:1/api/chat",
		TelegramBotToken: "tok",
		TelegramChatID:   "123",
		QueueMaxSize:     8,
	}, nil)
	b.shutdownDrainBudget = 5 * time.Millisecond
	b.enqueueJob(Job{Source: "alertmanager", Title: "Normal 1", Severity: "warning", Priority: priorityNormal})
	b.enqueueJob(Job{Source: "storm", Title: "Storm 1", Severity: "critical", StormDigest: "digest", Priority: priorityHigh})

	expiredCtx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	b.drainQueue(expiredCtx, nil)
	// drainQueue creates a fresh timeout of 5ms from WithoutCancel; let's force expiry directly via logAndCountDroppedOnDrain.
	b.enqueueJob(Job{Source: "alertmanager", Title: "Normal 2", Severity: "warning", Priority: priorityNormal})
	b.logAndCountDroppedOnDrain(5 * time.Millisecond)

	if got := b.droppedTotal[priorityNormal].Load(); got == 0 {
		t.Fatalf("expected dropped normal count > 0, got %d", got)
	}
}

func TestPreAuthChunkedIncrementalReservation(t *testing.T) {
	t.Parallel()

	b := New(Config{
		ClusterName:      "prod",
		WebhookAuthToken: "super-secret",
		HolmesURL:        "http://holmes.local/api/chat",
		TelegramBotToken: "tok",
		TelegramChatID:   "123",
	}, nil)
	b.preAuth = newPreAuthLimiter(8, 8, 4096, 2048, 5*time.Second)
	mux := b.ServeMux()

	// 1. Small chunked request (ContentLength == -1) succeeds even though
	// maxBytesPerIP (2 KiB) is far below defaultMaxBodyBytes (2 MiB).
	small := `{"alerts":[]}`
	reqSmall := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(small))
	reqSmall.ContentLength = -1
	reqSmall.RemoteAddr = "10.0.0.42:1001"
	reqSmall.Header.Set("X-Webhook-Signature-256", "sha256="+strings.Repeat("0", 64))
	recSmall := httptest.NewRecorder()
	mux.ServeHTTP(recSmall, reqSmall)
	if recSmall.Code != http.StatusUnauthorized {
		t.Fatalf("small chunked status = %d, want 401 (body=%s)", recSmall.Code, recSmall.Body.String())
	}
	if got := b.preAuth.bytes.Load(); got != 0 {
		t.Fatalf("expected preAuth bytes released to 0 after small chunked request, got %d", got)
	}

	// 2. Chunked request exceeding per-IP byte budget fails with 503 + Retry-After: 1
	// and releases all reserved bytes.
	big := strings.Repeat("a", 3000)
	reqBig := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook/alertmanager", strings.NewReader(big))
	reqBig.ContentLength = -1
	reqBig.RemoteAddr = "10.0.0.42:1002"
	reqBig.Header.Set("X-Webhook-Signature-256", "sha256="+strings.Repeat("0", 64))
	recBig := httptest.NewRecorder()
	mux.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusServiceUnavailable {
		t.Fatalf("oversized chunked status = %d, want 503 (body=%s)", recBig.Code, recBig.Body.String())
	}
	if recBig.Header().Get("Retry-After") != "1" {
		t.Fatalf("Retry-After = %q, want 1", recBig.Header().Get("Retry-After"))
	}
	if got := b.preAuth.bytes.Load(); got != 0 {
		t.Fatalf("expected preAuth bytes released to 0 after oversized chunked request, got %d", got)
	}
	b.preAuth.ipMu.Lock()
	leftover := len(b.preAuth.bytesByIP)
	b.preAuth.ipMu.Unlock()
	if leftover != 0 {
		t.Fatalf("expected bytesByIP empty after release, got %d entries", leftover)
	}
}

func TestSingle429DoesNotTriggerOutageBypass(t *testing.T) {
	t.Parallel()

	var clockMu sync.Mutex
	cur := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		cur = cur.Add(d)
		clockMu.Unlock()
	}

	var holmesCalls atomic.Int32
	holmesSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if holmesCalls.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"analysis":"recovered after 429"}`))
	}))
	defer holmesSrv.Close()

	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	b := New(Config{
		ClusterName:           "prod",
		HolmesURL:             holmesSrv.URL,
		HolmesTimeout:         5 * time.Second,
		RateLimitCooldown:     120 * time.Second,
		TelegramAPIBase:       tgSrv.URL,
		TelegramBotToken:      "tok",
		TelegramChatID:        "123",
		TelegramMaxRetryAfter: time.Second,
	}, nil)
	b.now = timex.Clock(nowFn)

	b.ProcessJob(t.Context(), Job{
		Source:   "selfheal",
		Title:    "SelfHeal 429: pod/a",
		Prompt:   "investigate",
		Severity: "critical",
		Priority: priorityHigh,
	})
	if holmesCalls.Load() != 1 {
		t.Fatalf("expected 1 initial holmes call, got %d", holmesCalls.Load())
	}
	b.mu.Lock()
	downSince := b.holmesDownSince
	b.mu.Unlock()
	if !downSince.IsZero() {
		t.Fatalf("single 429 must not set holmesDownSince, got %v", downSince)
	}

	// After the 120s rate-limit cooldown expires, the very next high-priority
	// job must call HolmesGPT instead of bypassing LLM enrichment for ~8m.
	advance(125 * time.Second)
	b.ProcessJob(t.Context(), Job{
		Source:   "selfheal",
		Title:    "SelfHeal post-429: pod/b",
		Prompt:   "investigate",
		Severity: "critical",
		Priority: priorityHigh,
	})
	if holmesCalls.Load() != 2 {
		t.Fatalf("expected high-priority job after 429 cooldown to call HolmesGPT, calls=%d", holmesCalls.Load())
	}
}
