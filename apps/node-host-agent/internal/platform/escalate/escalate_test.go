package escalate

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func TestDisabledWhenURLEmptySpawnsZeroGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	c := New(Config{WebhookURL: "", NodeName: "node-a"})
	defer c.Close()

	if c.Enabled() {
		t.Fatal("expected disabled client when URL empty")
	}
	if ok := c.ReportLatch("hostmetrics", "HardwareCorrupted", "node-a", "mce error", ""); ok {
		t.Fatal("disabled client must not enqueue")
	}
	// Allow scheduler a brief settle; worker count must not grow.
	time.Sleep(10 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+1 {
		t.Fatalf("goroutines grew from %d to %d despite empty URL", before, after)
	}
	if c.Queued() != 0 || c.Sent() != 0 || c.Dropped() != 0 {
		t.Fatalf("expected all counters zero: q=%d s=%d d=%d", c.Queued(), c.Sent(), c.Dropped())
	}
}

func TestDeliversRedactedPayloadWithAuthAndDedup(t *testing.T) {
	var mu sync.Mutex
	var gotAuth string
	var got []SelfHealPayload

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p SelfHealPayload
		if err := json.Unmarshal(body, &p); err != nil {
			t.Errorf("unmarshal payload: %v", err)
		}
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		got = append(got, p)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"queued"}`))
	}))
	defer srv.Close()

	clk := timex.NewCell(nil)
	var now atomic.Value
	t0 := time.Unix(1700000000, 0)
	now.Store(t0)
	clk.Set(func() time.Time { return now.Load().(time.Time) })

	c := New(Config{
		WebhookURL:  srv.URL + "/webhook/selfheal",
		BearerToken: "secret-tok",
		NodeName:    "ctrl-01",
		Cooldown:    10 * time.Minute,
		Clock:       clk,
	})
	defer c.Close()

	ok := c.ReportLatch(
		"controllerhygiene",
		"EtcdQuorumDegraded",
		"ctrl-01",
		"etcd err token=supersecret123 Bearer abc.def postgres://user:pass123@db:5432/kine\n-----BEGIN PRIVATE KEY-----\nXYZ\n-----END PRIVATE KEY-----",
		"https://runbook.local/?token=leaked",
	)
	if !ok {
		t.Fatal("expected first escalation to enqueue")
	}
	// Duplicate within cooldown must be suppressed.
	if c.ReportLatch("controllerhygiene", "EtcdQuorumDegraded", "ctrl-01", "again", "") {
		t.Fatal("expected duplicate within cooldown to be suppressed")
	}
	if c.Deduped() != 1 {
		t.Fatalf("deduped=%d want 1", c.Deduped())
	}

	// Past cooldown -> accepted again.
	now.Store(t0.Add(11 * time.Minute))
	if !c.ReportLatch("controllerhygiene", "EtcdQuorumDegraded", "ctrl-01", "still degraded", "") {
		t.Fatal("expected escalation after cooldown to enqueue")
	}
	c.Close()

	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer secret-tok" {
		t.Fatalf("Authorization=%q want Bearer secret-tok", gotAuth)
	}
	if len(got) != 2 {
		t.Fatalf("delivered=%d want 2", len(got))
	}
	ev := got[0].EvidenceSummary
	for _, secret := range []string{"supersecret123", "abc.def", "pass123", "XYZ"} {
		if strings.Contains(ev, secret) {
			t.Fatalf("secret %q leaked in EvidenceSummary: %q", secret, ev)
		}
	}
	if strings.Contains(got[0].ManualRunbookHint, "leaked") {
		t.Fatalf("query token leaked in ManualRunbookHint: %q", got[0].ManualRunbookHint)
	}
	if got[0].SourceModule != "controllerhygiene" || got[0].GuardrailReason != "EtcdQuorumDegraded" || got[0].TargetName != "ctrl-01" || got[0].Severity != "critical" {
		t.Fatalf("unexpected payload metadata: %+v", got[0])
	}
}

func TestNonBlockingOnSlowServerAndDropsWhenQueueFull(t *testing.T) {
	release := make(chan struct{})
	var closeOnce sync.Once
	defer closeOnce.Do(func() { close(release) })

	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := New(Config{
		WebhookURL: srv.URL + "/webhook/selfheal",
		NodeName:   "node-a",
		Timeout:    150 * time.Millisecond,
		Cooldown:   time.Millisecond,
		QueueSize:  2,
	})

	start := time.Now()
	// Enqueue rapidly under blocked worker: must never block caller and must count drops.
	for i := range 20 {
		c.ReportLatch("hostmetrics", "HardwareCorrupted", "target-"+string(rune('a'+i)), "evidence", "")
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("ReportLatch blocked for %s (must be non-blocking)", elapsed)
	}
	if c.Dropped() == 0 {
		t.Fatalf("expected drops when queue full (queueSize=2, sent=20), queued=%d dropped=%d", c.Queued(), c.Dropped())
	}
	closeOnce.Do(func() { close(release) })
	c.Close()
	if c.Errors() == 0 {
		t.Fatal("expected HTTP 500 error counter > 0")
	}
}

func TestCloseBoundsDrainOnBlackholedWebhook(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)

	c := New(Config{
		WebhookURL: srv.URL + "/webhook/selfheal",
		NodeName:   "node-a",
		Timeout:    100 * time.Millisecond,
		Cooldown:   time.Millisecond,
		QueueSize:  16,
	})
	for i := range 10 {
		if !c.ReportLatch("hostmetrics", "HardwareCorrupted", "target-"+string(rune('a'+i)), "evidence", "") {
			t.Fatalf("expected enqueue %d", i)
		}
	}
	start := time.Now()
	c.Close()
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("Close() took %s with blackholed server (must bound drain instead of 10*100ms)", elapsed)
	}
}

func TestBoundTextUTF8Safe(t *testing.T) {
	for _, tc := range []struct {
		in     string
		maxLen int
		want   string
	}{
		{in: "a🚀b", maxLen: 6, want: "a🚀b"},
		{in: "a🚀b", maxLen: 5, want: "a..."},
		{in: "a🚀b", maxLen: 4, want: "a..."},
		{in: "🚀ab", maxLen: 4, want: "..."},
		{in: "🚀ab", maxLen: 3, want: ""},
		{in: "ab🚀", maxLen: 3, want: "ab"},
		{in: "你好世界", maxLen: 7, want: "你..."},
	} {
		got := boundText(tc.in, tc.maxLen)
		if !utf8.ValidString(got) {
			t.Fatalf("boundText(%q, %d) produced invalid UTF-8: %q", tc.in, tc.maxLen, got)
		}
		if len(got) > tc.maxLen {
			t.Fatalf("boundText(%q, %d) exceeded maxLen (%d > %d)", tc.in, tc.maxLen, len(got), tc.maxLen)
		}
		if got != tc.want {
			t.Fatalf("boundText(%q, %d)=%q want %q", tc.in, tc.maxLen, got, tc.want)
		}
	}
}

func TestLoggerResolvesDynamicSlogDefault(t *testing.T) {
	prev := slog.Default()
	defer slog.SetDefault(prev)

	var buf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	logger().Warn("dynamic handler test")

	if !strings.Contains(buf.String(), `"logger":"escalate"`) || !strings.Contains(buf.String(), `"msg":"dynamic handler test"`) {
		t.Fatalf("expected JSON log via swapped slog.Default(), got: %s", buf.String())
	}
}

func TestReportLatchWithForensicsBoundsAndRedacts(t *testing.T) {
	var mu sync.Mutex
	var got []SelfHealPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p SelfHealPayload
		if err := json.Unmarshal(body, &p); err != nil {
			t.Errorf("unmarshal: %v", err)
		}
		mu.Lock()
		got = append(got, p)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	c := New(Config{WebhookURL: srv.URL + "/webhook/selfheal", NodeName: "worker-1"})
	defer c.Close()

	fb := httpx.NewForensicBundle("pre_restart", "worker-1", "worker-1", time.Unix(1700000000, 0))
	fb.AddSnippet("dmesg_tail", "line1\nline2 token=topsecret999\nBearer abc.def.ghi\n")
	fb.AddSnippet("big", strings.Repeat("x", httpx.ForensicMaxBytes+1024))

	if !c.ReportLatchWithForensics("workerhygiene", "K0sworkerRestart", "worker-1", "stall", "check logs", fb) {
		t.Fatal("expected ReportLatchWithForensics to enqueue")
	}
	c.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Forensics == nil {
		t.Fatalf("expected 1 payload with Forensics, got %+v", got)
	}
	out := got[0].Forensics
	total := 0
	for _, v := range out.Snippets {
		total += len(v)
	}
	if total > httpx.ForensicMaxBytes {
		t.Fatalf("forensics exceeded %d bytes: got %d", httpx.ForensicMaxBytes, total)
	}
	dm := out.Snippets["dmesg_tail"]
	if !strings.Contains(dm, "\n") {
		t.Fatalf("expected multiline dmesg_tail to preserve newlines, got %q", dm)
	}
	if strings.Contains(dm, "topsecret999") || strings.Contains(dm, "abc.def.ghi") {
		t.Fatalf("secret leaked in forensic snippet: %q", dm)
	}
}

func TestCaptureForensicsBoundsTimeoutAndRecoversPanic(t *testing.T) {
	ctx := context.Background()
	var deadlineSet bool
	var deadlineRemaining time.Duration
	fb := CaptureForensics(ctx, "test", "node-a", "node-a", time.Unix(1700000000, 0), func(cctx context.Context, b *httpx.ForensicBundle) {
		dl, ok := cctx.Deadline()
		deadlineSet = ok
		if ok {
			deadlineRemaining = time.Until(dl)
		}
		b.AddSnippet("ok", "value")
	})
	if !deadlineSet || deadlineRemaining <= 0 || deadlineRemaining > DefaultCaptureTimeout+100*time.Millisecond {
		t.Fatalf("unexpected capture deadline: set=%v rem=%v", deadlineSet, deadlineRemaining)
	}
	if fb == nil || fb.Snippets["ok"] != "value" {
		t.Fatalf("unexpected bundle: %+v", fb)
	}

	// Panicking capture must recover best-effort without panicking caller.
	fbPanic := CaptureForensics(ctx, "test", "node-a", "node-a", time.Unix(1700000000, 0), func(context.Context, *httpx.ForensicBundle) {
		panic("boom")
	})
	if fbPanic != nil {
		t.Fatalf("expected nil bundle on panic before snippets, got %+v", fbPanic)
	}
}

func TestRedactJSONSecretsAndTruncatedPEM(t *testing.T) {
	jsonIn := `{"token": "eyJhbGciOiJIUzI1NiJ9.secret", "password": "pw123", "api_key": "sk-test-999", "client-key-data": "b64data"}`
	gotJSON := Redact(jsonIn)
	for _, secret := range []string{"eyJhbGciOiJIUzI1NiJ9", "pw123", "sk-test-999", "b64data"} {
		if strings.Contains(gotJSON, secret) {
			t.Fatalf("JSON secret %q leaked: %s", secret, gotJSON)
		}
	}

	pemTruncated := "prefix\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretkeymaterial"
	gotPEM := RedactMultiline(pemTruncated)
	if strings.Contains(gotPEM, "MIIEowIBAAKCAQEAsecretkeymaterial") {
		t.Fatalf("truncated PEM private key leaked: %s", gotPEM)
	}
	if !strings.Contains(gotPEM, "[REDACTED-KEY]") {
		t.Fatalf("expected [REDACTED-KEY] marker, got: %s", gotPEM)
	}

	// CaptureForensics must redact BEFORE clamping so truncated secrets never leak.
	fb := CaptureForensics(context.Background(), "test", "node-a", "node-a", time.Unix(1700000000, 0), func(_ context.Context, b *httpx.ForensicBundle) {
		b.Snippets = map[string]string{
			"pem": "-----BEGIN EC PRIVATE KEY-----\n" + strings.Repeat("A", httpx.ForensicMaxBytes+500),
		}
	})
	if fb == nil {
		t.Fatal("expected non-nil ForensicBundle")
	}
	if strings.Contains(fb.Snippets["pem"], "AAAA") {
		t.Fatalf("CaptureForensics leaked raw PEM bytes before clamping: %q", fb.Snippets["pem"])
	}
}
