package heal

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
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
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

func TestFormatNodeConditionDigestNilAndHealthy(t *testing.T) {
	t.Parallel()

	if got := FormatNodeConditionDigest(nil, maxEscalationEvidenceBytes); got != "" {
		t.Fatalf("nil node digest = %q, want empty", got)
	}
	empty := &corev1.Node{}
	if got := FormatNodeConditionDigest(empty, maxEscalationEvidenceBytes); got != "" {
		t.Fatalf("empty node digest = %q, want empty", got)
	}
	healthy := &corev1.Node{
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue, Message: "kubelet is posting ready status"},
				{Type: corev1.NodeMemoryPressure, Status: corev1.ConditionFalse, Message: "kubelet has sufficient memory available"},
				{Type: corev1.NodeConditionType(nodecond.KernelDeadlock), Status: corev1.ConditionFalse, Message: "no hung task"},
			},
		},
	}
	if got := FormatNodeConditionDigest(healthy, maxEscalationEvidenceBytes); got != "" {
		t.Fatalf("healthy node digest = %q, want empty", got)
	}
	if got := FormatNodeConditionDigest(healthy, 0); got != "" {
		t.Fatalf("zero maxBytes digest = %q, want empty", got)
	}
}

// TestEscalationDedupeMapBoundedUnderChurnStorm verifies that a churn storm of
// >maxEscalationDedupeEntries unique keys within the cooldown window strictly
// bounds lastSent by evicting the oldest entries instead of growing unboundedly
// or spinning O(N²) under c.mu.Lock().
func TestEscalationDedupeMapBoundedUnderChurnStorm(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	var cur time.Time
	pol := NewPolicy()
	total := maxEscalationDedupeEntries + 250
	c := &escalationClient{
		policy:   pol,
		cooldown: 30 * time.Minute,
		now:      func() time.Time { return cur },
		ch:       make(chan EscalationEvent, total+10),
		lastSent: make(map[escalationDedupeKey]time.Time),
	}

	for i := range total {
		cur = base.Add(time.Duration(i) * time.Millisecond)
		c.enqueue(EscalationEvent{
			SourceModule:    "churn-mod",
			GuardrailReason: "pod_crash",
			TargetKind:      "Pod",
			TargetNamespace: "apps",
			TargetName:      fmt.Sprintf("pod-%04d", i),
		})
		if got := len(c.lastSent); got > maxEscalationDedupeEntries {
			t.Fatalf("iter %d: len(lastSent) = %d exceeded cap %d", i, got, maxEscalationDedupeEntries)
		}
	}

	// Oldest entry (pod-0000) was evicted during storm; newest entry remains protected.
	oldestKey := escalationDedupeKey{
		sourceModule: "churn-mod", targetKind: "Pod",
		targetNamespace: "apps", targetName: "pod-0000", guardrailReason: "pod_crash",
	}
	newestKey := escalationDedupeKey{
		sourceModule: "churn-mod", targetKind: "Pod",
		targetNamespace: "apps", targetName: fmt.Sprintf("pod-%04d", total-1), guardrailReason: "pod_crash",
	}
	if _, ok := c.lastSent[oldestKey]; ok {
		t.Fatal("expected oldest entry pod-0000 to be evicted under churn storm")
	}
	if _, ok := c.lastSent[newestKey]; !ok {
		t.Fatal("expected newest entry to remain in lastSent cooldown map")
	}
}

func TestFormatNodeConditionDigestRedactionAndPrioritization(t *testing.T) {
	t.Parallel()

	node := &corev1.Node{
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{
					Type:    corev1.NodeConditionType(nodecond.DiskPreFail),
					Status:  corev1.ConditionFalse,
					Message: "smartctl ok",
				},
				{
					Type:    corev1.NodeReady,
					Status:  corev1.ConditionUnknown,
					Message: "Kubelet stopped posting node status.",
				},
				{
					Type:    corev1.NodeMemoryPressure,
					Status:  corev1.ConditionTrue,
					Message: "oom kill token=ghp_1234567890abcdef12345678",
				},
				{
					Type:    corev1.NodeConditionType(nodecond.KernelDeadlock),
					Status:  corev1.ConditionTrue,
					Message: "hung task calling https://admin:s3cr3tpass@10.0.0.5:8443/hook?token=abc123&auth=BearerSecret",
				},
				{
					Type:    corev1.NodeConditionType(nodecond.GPURowRemapPending),
					Status:  corev1.ConditionTrue,
					Message: "Bearer supersecrettoken123456 on https://hooks.slack.com/services/T111/B222/secretpath",
				},
			},
		},
	}

	got := FormatNodeConditionDigest(node, maxEscalationEvidenceBytes)
	if got == "" {
		t.Fatal("expected non-empty digest for faulty node")
	}
	if strings.Contains(got, "DiskPreFail") || strings.Contains(got, "smartctl ok") {
		t.Fatalf("healthy False condition leaked into digest: %q", got)
	}
	for _, secret := range []string{
		"ghp_1234567890abcdef12345678",
		"s3cr3tpass",
		"abc123",
		"BearerSecret",
		"supersecrettoken123456",
		"secretpath",
	} {
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q leaked in digest: %q", secret, got)
		}
	}

	memIdx := strings.Index(got, "MemoryPressure=True")
	gpuIdx := strings.Index(got, "GPURowRemapPending=True")
	readyIdx := strings.Index(got, "Ready=Unknown")
	if memIdx < 0 || gpuIdx < 0 || readyIdx < 0 {
		t.Fatalf("missing expected conditions in digest: %q", got)
	}
	if readyIdx < memIdx || readyIdx < gpuIdx {
		t.Fatalf("expected active True faults prioritized before Ready=Unknown: %q", got)
	}
}

func TestFormatNodeConditionDigestUTF8SafeCap(t *testing.T) {
	t.Parallel()

	multiByte := strings.Repeat("🔥故障データ", 200)
	node := &corev1.Node{
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{
					Type:    corev1.NodeReady,
					Status:  corev1.ConditionUnknown,
					Message: "generic heartbeat loss",
				},
				{
					Type:    corev1.NodeConditionType(nodecond.HardwareCorrupted),
					Status:  corev1.ConditionTrue,
					Message: multiByte,
				},
			},
		},
	}

	for _, limit := range []int{1024, 127, 41, 3} {
		got := FormatNodeConditionDigest(node, limit)
		if len(got) > limit {
			t.Fatalf("limit=%d: digest byte len %d > limit", limit, len(got))
		}
		if !utf8.ValidString(got) {
			t.Fatalf("limit=%d: invalid UTF-8 in digest: %q", limit, got)
		}
	}

	full := FormatNodeConditionDigest(node, maxEscalationEvidenceBytes)
	if !strings.HasPrefix(full, "node_conditions: HardwareCorrupted=True(") {
		t.Fatalf("expected active HardwareCorrupted fault first: %q", full)
	}
}

func TestEscalationEnrichesEvidenceFromNodeAndReader(t *testing.T) {
	t.Parallel()

	var (
		mu       sync.Mutex
		received []EscalationEvent
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var ev EscalationEvent
		_ = json.Unmarshal(body, &ev)
		mu.Lock()
		received = append(received, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	node2 := &corev1.Node{
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeDiskPressure, Status: corev1.ConditionTrue, Message: "disk full"},
			},
		},
	}
	node2.Name = "worker-2"

	pol := NewPolicy()
	if err := pol.ConfigureEscalation(EscalationConfig{
		WebhookURL: srv.URL,
		NodeReader: func(_ context.Context, name string) (*corev1.Node, error) {
			if name == "worker-2" {
				return node2, nil
			}
			return nil, nil
		},
	}); err != nil {
		t.Fatalf("configure: %v", err)
	}

	node1 := &corev1.Node{
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeConditionType(nodecond.KernelDeadlock), Status: corev1.ConditionTrue, Message: strings.Repeat("🔥", 400) + " password=secretpw"},
			},
		},
	}
	node1.Name = "worker-1"

	// 1. Caller provides Node directly (plus secrets inside ManualRunbookHint).
	pol.Escalate(context.Background(), EscalationEvent{
		SourceModule:      "dead-node-sweeper",
		Severity:          "critical",
		GuardrailReason:   "power_on",
		TargetKind:        "Node",
		TargetName:        "worker-1",
		EvidenceSummary:   "dead node check url https://bot:topsecret@api.example/cb?token=secret123",
		ManualRunbookHint: "Check https://admin:hintpw@bmc.internal/login?api_key=hinttok123",
		Node:              node1,
	})
	// 2. Caller omits Node, worker enriches via NodeReader.
	pol.Escalate(context.Background(), EscalationEvent{
		SourceModule:    "kubelet-watchdog",
		Severity:        "warning",
		GuardrailReason: "wedge",
		TargetKind:      "Node",
		TargetName:      "worker-2",
		EvidenceSummary: "kubelet stale",
	})
	pol.ShutdownEscalation(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("received %d events, want 2", len(received))
	}
	ev1 := received[0]
	if len(ev1.EvidenceSummary) > maxEscalationEvidenceBytes {
		t.Fatalf("ev1 evidence len %d > %d", len(ev1.EvidenceSummary), maxEscalationEvidenceBytes)
	}
	if !utf8.ValidString(ev1.EvidenceSummary) {
		t.Fatalf("ev1 evidence invalid UTF-8: %q", ev1.EvidenceSummary)
	}
	for _, secret := range []string{"topsecret", "secret123", "secretpw"} {
		if strings.Contains(ev1.EvidenceSummary, secret) {
			t.Fatalf("ev1 leaked %q in %q", secret, ev1.EvidenceSummary)
		}
	}
	if !strings.Contains(ev1.EvidenceSummary, "KernelDeadlock=True") {
		t.Fatalf("ev1 missing node condition digest: %q", ev1.EvidenceSummary)
	}
	if strings.Contains(ev1.ManualRunbookHint, "hintpw") || strings.Contains(ev1.ManualRunbookHint, "hinttok123") {
		t.Fatalf("ev1 leaked secret in ManualRunbookHint: %q", ev1.ManualRunbookHint)
	}

	ev2 := received[1]
	if !strings.Contains(ev2.EvidenceSummary, "DiskPressure=True(disk full)") {
		t.Fatalf("ev2 missing NodeReader condition digest: %q", ev2.EvidenceSummary)
	}
}
