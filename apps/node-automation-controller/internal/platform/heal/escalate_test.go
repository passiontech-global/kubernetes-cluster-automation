package heal

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEscalationDisabledIsNoop(t *testing.T) {
	t.Parallel()
	pol := NewPolicy()
	var dropped atomic.Int32
	pol.SetEscalationDroppedHook(func(string) { dropped.Add(1) })

	if err := pol.ConfigureEscalation(EscalationConfig{WebhookURL: ""}); err != nil {
		t.Fatalf("empty WebhookURL should succeed as no-op, got %v", err)
	}
	pol.Escalate(context.Background(), EscalationEvent{
		SourceModule:    "dead-node-sweeper",
		Severity:        "critical",
		GuardrailReason: "unfenced_stateful",
		TargetKind:      "Node",
		TargetName:      "worker-1",
	})
	pol.ShutdownEscalation(context.Background())

	if got := dropped.Load(); got != 0 {
		t.Fatalf("expected 0 dropped metrics when disabled, got %d", got)
	}
}

func TestEscalationPostsPayloadWithBearerAuth(t *testing.T) {
	t.Parallel()

	var (
		mu      sync.Mutex
		authHdr string
		ctype   string
		got     []EscalationEvent
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var ev EscalationEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			t.Errorf("unmarshal body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		authHdr = r.Header.Get("Authorization")
		ctype = r.Header.Get("Content-Type")
		got = append(got, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	pol := NewPolicy()
	if err := pol.ConfigureEscalation(EscalationConfig{
		WebhookURL: srv.URL + "/webhook/selfheal",
		AuthToken:  "super-secret-token",
	}); err != nil {
		t.Fatalf("configure: %v", err)
	}

	ctx := WithModule(context.Background(), "dead-node-sweeper")
	pol.Escalate(ctx, EscalationEvent{
		Severity:          "critical",
		GuardrailReason:   "unfenced_stateful_blocked",
		TargetKind:        "Node",
		TargetName:        "worker-9",
		EvidenceSummary:   "dead node holds stateful PVCs without SNR CR",
		ManualRunbookHint: "kubectl get snr -A",
	})
	pol.ShutdownEscalation(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("expected 1 webhook delivery, got %d", len(got))
	}
	if authHdr != "Bearer super-secret-token" {
		t.Fatalf("Authorization = %q, want Bearer token", authHdr)
	}
	if ctype != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ctype)
	}
	if got[0].SourceModule != "dead-node-sweeper" || got[0].TargetName != "worker-9" || got[0].Severity != "critical" {
		t.Fatalf("unexpected payload: %+v", got[0])
	}
}

func TestEscalationCooldownDedupeAndReasons(t *testing.T) {
	t.Parallel()

	var delivered atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		delivered.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 6, 1, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	var dropsMu sync.Mutex
	drops := map[string]int{}
	pol := NewPolicy()
	pol.SetEscalationDroppedHook(func(reason string) {
		dropsMu.Lock()
		drops[reason]++
		dropsMu.Unlock()
	})

	if err := pol.ConfigureEscalation(EscalationConfig{
		WebhookURL: srv.URL,
		Cooldown:   30 * time.Minute,
		Now:        clock,
	}); err != nil {
		t.Fatalf("configure: %v", err)
	}

	ev := EscalationEvent{
		SourceModule:    "node-hang-precordon",
		Severity:        "critical",
		GuardrailReason: "fleet_cordon_cap",
		TargetKind:      "Node",
		TargetName:      "worker-3",
	}
	pol.Escalate(context.Background(), ev)
	// Same tuple within 30m -> suppressed as cooldown drop.
	nowMu.Lock()
	now = now.Add(10 * time.Minute)
	nowMu.Unlock()
	pol.Escalate(context.Background(), ev)

	// Different guardrail_reason on same target -> allowed.
	ev2 := ev
	ev2.GuardrailReason = "correlated_suppression"
	pol.Escalate(context.Background(), ev2)

	// Past 30m -> allowed again.
	nowMu.Lock()
	now = now.Add(25 * time.Minute)
	nowMu.Unlock()
	pol.Escalate(context.Background(), ev)

	pol.ShutdownEscalation(context.Background())

	if got := delivered.Load(); got != 3 {
		t.Fatalf("expected 3 deliveries, got %d", got)
	}
	dropsMu.Lock()
	defer dropsMu.Unlock()
	if drops[EscalationDropReasonCooldown] != 1 {
		t.Fatalf("expected 1 cooldown drop, got %v", drops)
	}
}

func TestEscalationQueueFullNonBlocking(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	release := make(chan struct{})
	var closeStarted sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		closeStarted.Do(func() { close(started) })
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var queueDrops atomic.Int32
	pol := NewPolicy()
	pol.SetEscalationDroppedHook(func(reason string) {
		if reason == EscalationDropReasonQueueFull {
			queueDrops.Add(1)
		}
	})
	if err := pol.ConfigureEscalation(EscalationConfig{
		WebhookURL: srv.URL,
		QueueSize:  2,
	}); err != nil {
		t.Fatalf("configure: %v", err)
	}

	// First event gets picked up by the worker and blocks on the server.
	pol.Escalate(context.Background(), EscalationEvent{SourceModule: "m", GuardrailReason: "r0", TargetName: "t0"})
	<-started

	// Fill the 2-slot buffer, then overflow once.
	pol.Escalate(context.Background(), EscalationEvent{SourceModule: "m", GuardrailReason: "r1", TargetName: "t1"})
	pol.Escalate(context.Background(), EscalationEvent{SourceModule: "m", GuardrailReason: "r2", TargetName: "t2"})
	pol.Escalate(context.Background(), EscalationEvent{SourceModule: "m", GuardrailReason: "r3", TargetName: "t3"})

	close(release)
	pol.ShutdownEscalation(context.Background())

	if got := queueDrops.Load(); got != 1 {
		t.Fatalf("expected 1 queue_full drop, got %d", got)
	}
}

func TestEscalationFailOpenOnErrorAndCrossOriginRedirect(t *testing.T) {
	t.Parallel()

	target2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target2.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, target2.URL+"/steal", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer redirector.Close()

	dropsMu := sync.Mutex{}
	drops := map[string]int{}
	pol := NewPolicy()
	pol.SetEscalationDroppedHook(func(reason string) {
		dropsMu.Lock()
		drops[reason]++
		dropsMu.Unlock()
	})

	// 1. Cross-origin redirect blocked by SameOriginRedirectPolicy -> send_error.
	if err := pol.ConfigureEscalation(EscalationConfig{
		WebhookURL: redirector.URL + "/redirect",
		AuthToken:  "secret",
	}); err != nil {
		t.Fatalf("configure redirector: %v", err)
	}
	pol.Escalate(context.Background(), EscalationEvent{SourceModule: "m", GuardrailReason: "redir", TargetName: "n1"})
	pol.ShutdownEscalation(context.Background())

	// 2. HTTP 503 -> http_status drop.
	if err := pol.ConfigureEscalation(EscalationConfig{
		WebhookURL: redirector.URL + "/err",
	}); err != nil {
		t.Fatalf("configure 503: %v", err)
	}
	pol.Escalate(context.Background(), EscalationEvent{SourceModule: "m", GuardrailReason: "err503", TargetName: "n2"})
	pol.ShutdownEscalation(context.Background())

	dropsMu.Lock()
	defer dropsMu.Unlock()
	if drops[EscalationDropReasonSendError] != 1 {
		t.Fatalf("expected 1 send_error drop for cross-origin redirect, got %v", drops)
	}
	if drops[EscalationDropReasonHTTPStatus] != 1 {
		t.Fatalf("expected 1 http_status drop for 503, got %v", drops)
	}
}
