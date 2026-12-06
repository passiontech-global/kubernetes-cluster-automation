package escalate

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
