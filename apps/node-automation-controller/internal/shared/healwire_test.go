package shared

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// emitCircuitOpenEvent stamps the RemediationCircuitBreakerOpen
// Warning Event on the target Node — the events.k8s.io/v1 shape
// (Regarding+Action, deprecated corev1 fields unset) kubelet-style
// node events use. The fake clientset serves the create; a create
// failure is best-effort and only logs.
func TestEmitCircuitOpenEvent(t *testing.T) {
	cs := fake.NewSimpleClientset()
	emitCircuitOpenEvent(t.Context(), cs, "coredns-stale-watchdog", "worker-7",
		"3 heals in 30m")

	events, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(events.Items) != 1 {
		t.Fatalf("events created = %d, want 1", len(events.Items))
	}
	ev := events.Items[0]
	if ev.Reason != eventReasonRemediationCircuitBreakerOpen ||
		ev.Type != corev1.EventTypeWarning {
		t.Fatalf("event reason/type = %q/%q", ev.Reason, ev.Type)
	}
	if ev.Regarding.Name != "worker-7" || ev.Regarding.Kind != "Node" {
		t.Fatalf("event regarding = %+v, want Node/worker-7", ev.Regarding)
	}
	if ev.ReportingInstance != "coredns-stale-watchdog" ||
		ev.ReportingController != "node-automation-controller" {
		t.Fatalf("reporting fields = %q/%q",
			ev.ReportingInstance, ev.ReportingController)
	}
	if !strings.Contains(ev.Note, "3 heals in 30m") {
		t.Fatalf("event note missing the reason: %q", ev.Note)
	}
}

// A failed event create is best-effort — logged, never escalated
// (the HealTargetCircuitBrokenTotal counter is the guaranteed
// signal). The reactor forces the create error; the call must not
// panic or surface it.
func TestEmitCircuitOpenEventCreateFailure(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("create", "events",
		func(action ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("events write denied")
		})
	emitCircuitOpenEvent(t.Context(), cs, "module-x", "worker-9", "why")
}

// The target-breaker wiring keeps HealTargetCircuitBrokenTotal's
// cardinality bounded: the open transition records the tuple in the
// ledger and emits the series, and every breaker forget (the healthy
// reset here, the expiry GC in the breaker tests) prunes exactly the
// recorded series. A forget for a target that never opened must not
// conjure one.
func TestWireTargetBreakerLedger(t *testing.T) {
	cs := fake.NewSimpleClientset()
	WireTargetBreaker(cs)
	t.Cleanup(func() {
		ShutdownTargetBreaker(context.Background())
		heal.ConfigureTargetBreaker(0, 0)
	})
	t.Cleanup(func() {
		metrics.HealTargetCircuitBrokenTotal.DeleteLabelValues("kubelet-liveness-reaper", "n1")
	})

	now := time.Unix(1_700_000_000, 0)
	// Trip the circuit: the open transition Inc'd the series once.
	for range heal.TargetBreakerLimit {
		if ok, _ := heal.TryAcquireTarget("kubelet-liveness-reaper", "n1", now); !ok {
			t.Fatal("grant denied inside the cap")
		}
	}
	if ok, reason := heal.TryAcquireTarget("kubelet-liveness-reaper", "n1", now); ok ||
		reason != heal.ReasonTargetNonConvergentCircuitOpen {
		t.Fatalf("4th grant = (%v,%q), want (false,%q)", ok, reason,
			heal.ReasonTargetNonConvergentCircuitOpen)
	}
	if got := promtest.ToFloat64(
		metrics.HealTargetCircuitBrokenTotal.
			WithLabelValues("kubelet-liveness-reaper", "n1")); got != 1 {
		t.Fatalf("open-episode series = %v, want 1", got)
	}

	// The recovery path converges the episode: the forget prunes the
	// series (the DeleteLabelValues call doubles as the exists-probe).
	heal.RecordTargetHealthy("kubelet-liveness-reaper", "n1")
	if metrics.HealTargetCircuitBrokenTotal.
		DeleteLabelValues("kubelet-liveness-reaper", "n1") {
		t.Fatal("healthy reset left the emitted series alive — forget must prune it")
	}
	// A forget with no history AND no open never emitted a series —
	// the prune must not conjure one.
	heal.RecordTargetHealthy("kubelet-liveness-reaper", "never-opened")
	if metrics.HealTargetCircuitBrokenTotal.
		DeleteLabelValues("kubelet-liveness-reaper", "never-opened") {
		t.Fatal("forget without an open emitted a series")
	}

	// A fresh episode re-emits, and the expiry GC prunes it again:
	// past the window the next consult GCs the fully-expired history
	// (and grants — fresh episode), firing the forget hook once.
	for range heal.TargetBreakerLimit + 1 {
		heal.TryAcquireTarget("kubelet-liveness-reaper", "n1", now)
	}
	if got := promtest.ToFloat64(
		metrics.HealTargetCircuitBrokenTotal.
			WithLabelValues("kubelet-liveness-reaper", "n1")); got != 1 {
		t.Fatalf("re-opened episode series = %v, want 1", got)
	}
	_, _ = heal.TryAcquireTarget("kubelet-liveness-reaper", "n1",
		now.Add(heal.TargetBreakerWindow+time.Second))
	if metrics.HealTargetCircuitBrokenTotal.
		DeleteLabelValues("kubelet-liveness-reaper", "n1") {
		t.Fatal("expiry GC left the emitted series alive — forget must prune it")
	}
}

func TestCircuitOpenEventNameSanitization(t *testing.T) {
	now := time.Unix(1_700_000_000, 123456)
	suffix := ".1798718e3b2e3340"
	_ = suffix
	cases := []struct {
		name       string
		target     string
		wantPrefix string
	}{
		{"plain node", "worker-7", "worker-7."},
		{"slash target", "loop-node/worker-7", "loop-node-worker-7."},
		{"dotted target", "ns.ds.node-1", "ns.ds.node-1."},
		{"mixed case underscore double dot", "Foo_Bar/Baz..1/", "foo-bar-baz.1."},
		{"all punctuation", "///...", "target."},
		{"empty", "", "target."},
		{"over 253 chars", strings.Repeat("a", 300), "aaaa"},
		{"boundary cut on dash", strings.Repeat("a", 230) + "---" + strings.Repeat("b", 30), "aaaa"},
		{"boundary cut on dot", strings.Repeat("a", 230) + "..." + strings.Repeat("b", 30), "aaaa"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := circuitOpenEventName(tc.target, now)
			if len(got) > maxCircuitEventNameLen {
				t.Fatalf("len(%q) = %d > %d", got, len(got), maxCircuitEventNameLen)
			}
			if errs := validation.IsDNS1123Subdomain(got); len(errs) != 0 {
				t.Fatalf("circuitOpenEventName(%q) = %q invalid DNS1123 subdomain: %v", tc.target, got, errs)
			}
			if !strings.HasPrefix(got, tc.wantPrefix) {
				t.Fatalf("circuitOpenEventName(%q) = %q, want prefix %q", tc.target, got, tc.wantPrefix)
			}
		})
	}
}

func TestEmitCircuitOpenEventSanitizesTargetInName(t *testing.T) {
	cs := fake.NewSimpleClientset()
	emitCircuitOpenEvent(t.Context(), cs, "coredns-stale-watchdog", "loop-node/worker-7", "3 heals")

	events, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(events.Items) != 1 {
		t.Fatalf("events = (%v, %v), want 1", events, err)
	}
	ev := events.Items[0]
	if errs := validation.IsDNS1123Subdomain(ev.Name); len(errs) != 0 {
		t.Fatalf("ev.Name %q invalid DNS1123 subdomain: %v", ev.Name, errs)
	}
	if ev.Regarding.Name != "loop-node/worker-7" {
		t.Fatalf("ev.Regarding.Name = %q, want raw loop-node/worker-7", ev.Regarding.Name)
	}
}

func TestWirePartitionGuardEmitsMetricAndDedupedWarningEvent(t *testing.T) {
	cs := fake.NewSimpleClientset()
	testhelp.EmulateEventsV1Validation(cs)
	heal.ConfigurePartitionGuard(heal.DefaultPartitionGuardConfig())
	WirePartitionGuard(cs, "node-ops")
	t.Cleanup(func() {
		ShutdownPartitionGuard(context.Background())
		heal.ConfigurePartitionGuard(heal.PartitionGuardConfig{})
		metrics.HealPartitionGuardFrozen.Set(0)
	})

	now := time.Unix(1_700_000_000, 0).UTC()
	workers := []corev1.Node{
		{ObjectMeta: metav1.ObjectMeta{Name: "w0"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "w1"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "w2"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}},
	}
	heal.ObserveClusterNodes(workers, now)

	// Trip >=30% NotReady with >= MinNodes (2/3 workers).
	before := promtest.ToFloat64(metrics.HealPartitionGuardTripsTotal.WithLabelValues("not_ready"))
	workers[0].Status.Conditions[0].Status = corev1.ConditionFalse
	workers[1].Status.Conditions[0].Status = corev1.ConditionFalse
	heal.ObserveClusterNodes(workers, now.Add(time.Minute))

	if got := promtest.ToFloat64(metrics.HealPartitionGuardFrozen); got != 1 {
		t.Fatalf("HealPartitionGuardFrozen = %v, want 1", got)
	}
	if got := promtest.ToFloat64(metrics.HealPartitionGuardTripsTotal.WithLabelValues("not_ready")); got != before+1 {
		t.Fatalf("HealPartitionGuardTripsTotal = %v, want %v", got, before+1)
	}
	flushPartitionGuard(t.Context())
	evs, err := cs.EventsV1().Events("node-ops").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != eventReasonClusterPartitionFreeze {
		t.Fatalf("events = (%+v, %v), want 1 %s", evs, err, eventReasonClusterPartitionFreeze)
	}

	// Recover -> unfreezes; trip again inside cooldown -> counter increments, event is deduped.
	workers[0].Status.Conditions[0].Status = corev1.ConditionTrue
	workers[1].Status.Conditions[0].Status = corev1.ConditionTrue
	heal.ObserveClusterNodes(workers, now.Add(2*time.Minute))
	if got := promtest.ToFloat64(metrics.HealPartitionGuardFrozen); got != 0 {
		t.Fatalf("HealPartitionGuardFrozen after clear = %v, want 0", got)
	}
	workers[0].Status.Conditions[0].Status = corev1.ConditionFalse
	workers[1].Status.Conditions[0].Status = corev1.ConditionFalse
	heal.ObserveClusterNodes(workers, now.Add(3*time.Minute))
	flushPartitionGuard(t.Context())
	evs2, _ := cs.EventsV1().Events("node-ops").List(t.Context(), metav1.ListOptions{})
	if len(evs2.Items) != 1 {
		t.Fatalf("expected deduped Warning Event within 15m cooldown, got %d", len(evs2.Items))
	}

	// Concurrent trip/clear races must never leave HealPartitionGuardFrozen inverted
	// relative to the live DefaultPolicy().PartitionFrozen() state.
	for i := range 20 {
		stepNow := now.Add(time.Duration(4+i) * time.Minute)
		down := append([]corev1.Node(nil), workers...)
		up := make([]corev1.Node, len(workers))
		for j, w := range workers {
			w.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
			up[j] = w
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			heal.ObserveClusterNodes(up, stepNow)
		}()
		heal.ObserveClusterNodes(down, stepNow)
		<-done
		frozen, _ := heal.DefaultPolicy().PartitionFrozen()
		wantGauge := 0.0
		if frozen {
			wantGauge = 1.0
		}
		if got := promtest.ToFloat64(metrics.HealPartitionGuardFrozen); got != wantGauge {
			t.Fatalf("iter %d: HealPartitionGuardFrozen = %v, want %v (PartitionFrozen=%v)", i, got, wantGauge, frozen)
		}
	}
}

func TestWireDryRunSetsEscalationNodeReader(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-wired"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{
					Type:    corev1.NodeConditionType(nodecond.KernelDeadlock),
					Status:  corev1.ConditionTrue,
					Message: "task hung token=ghp_1234567890abcdef12345678",
				},
			},
		},
	}
	cs := fake.NewSimpleClientset(node)

	var (
		mu       sync.Mutex
		received []heal.EscalationEvent
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var ev heal.EscalationEvent
		_ = json.Unmarshal(body, &ev)
		mu.Lock()
		received = append(received, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	t.Cleanup(func() {
		heal.ShutdownEscalation(context.Background())
		_ = heal.ConfigureEscalation(heal.EscalationConfig{})
		WireDryRun(nil)
	})

	WireDryRun(cs)
	if err := heal.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL}); err != nil {
		t.Fatalf("ConfigureEscalation failed: %v", err)
	}
	heal.Escalate(context.Background(), heal.EscalationEvent{
		SourceModule:    "test-mod",
		Severity:        "warning",
		GuardrailReason: "test",
		TargetKind:      "Node",
		TargetName:      "worker-wired",
		EvidenceSummary: "initial summary",
	})
	heal.ShutdownEscalation(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 {
		t.Fatalf("received %d events, want 1", len(received))
	}
	ev := received[0]
	if !strings.Contains(ev.EvidenceSummary, "KernelDeadlock=True") {
		t.Fatalf("expected wired node digest in evidence, got %q", ev.EvidenceSummary)
	}
	if strings.Contains(ev.EvidenceSummary, "ghp_1234567890abcdef12345678") {
		t.Fatalf("expected secret redacted in wired node digest, got %q", ev.EvidenceSummary)
	}
}

func TestWireTargetBreakerAndPartitionGuardAttachForensics(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-trip"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Message: "kubelet down"},
				{Type: corev1.NodeConditionType(nodecond.KernelDeadlock), Status: corev1.ConditionTrue, Message: "hung task token=ghp_1234567890abcdef12345678"},
			},
		},
	}
	w0 := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w0"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}}
	w1 := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w1"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}}
	warnEv := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "default", Name: "w-trip-warn"},
		InvolvedObject: corev1.ObjectReference{Kind: "Node", Name: "w-trip"},
		Type:           corev1.EventTypeWarning,
		Reason:         "KubeletDown",
		Message:        "kubelet stopped posting Bearer supersecrettoken123",
	}
	cs := fake.NewSimpleClientset(node, w0, w1, warnEv)
	testhelp.EmulateEventsV1Validation(cs)

	var (
		mu       sync.Mutex
		received []heal.EscalationEvent
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var ev heal.EscalationEvent
		_ = json.Unmarshal(body, &ev)
		mu.Lock()
		received = append(received, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	t.Cleanup(func() {
		ShutdownTargetBreaker(context.Background())
		ShutdownPartitionGuard(context.Background())
		heal.ShutdownEscalation(context.Background())
		_ = heal.ConfigureEscalation(heal.EscalationConfig{})
		heal.ConfigureTargetBreaker(0, 0)
		heal.ConfigurePartitionGuard(heal.PartitionGuardConfig{})
		metrics.HealTargetCircuitBrokenTotal.DeleteLabelValues("kubelet-liveness-reaper", "w-trip")
		metrics.HealPartitionGuardFrozen.Set(0)
	})

	if err := heal.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL}); err != nil {
		t.Fatalf("ConfigureEscalation: %v", err)
	}
	WireTargetBreaker(cs)
	heal.ConfigurePartitionGuard(heal.DefaultPartitionGuardConfig())
	WirePartitionGuard(cs, "node-ops")

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	for range heal.TargetBreakerLimit + 1 {
		_, _ = heal.TryAcquireTarget("kubelet-liveness-reaper", "w-trip", now)
	}

	heal.ObserveClusterNodes([]corev1.Node{*w0, *w1}, now)
	w0.Status.Conditions[0].Status = corev1.ConditionFalse
	w1.Status.Conditions[0].Status = corev1.ConditionFalse
	heal.ObserveClusterNodes([]corev1.Node{*w0, *w1}, now.Add(time.Minute))

	ShutdownTargetBreaker(context.Background())
	ShutdownPartitionGuard(context.Background())
	heal.ShutdownEscalation(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 forensic escalations (breaker + partition), got %d (%+v)", len(received), received)
	}

	var sawBreaker, sawPartition bool
	for _, ev := range received {
		if ev.Forensics == nil || len(ev.Forensics.Snippets) == 0 {
			t.Fatalf("expected non-empty Forensics bundle on %+v", ev)
		}
		for _, v := range ev.Forensics.Snippets {
			if strings.Contains(v, "ghp_1234567890abcdef12345678") || strings.Contains(v, "supersecrettoken123") {
				t.Fatalf("secret leaked in forensics: %q", v)
			}
		}
		switch ev.GuardrailReason {
		case heal.ReasonTargetNonConvergentCircuitOpen:
			sawBreaker = true
			if !strings.Contains(ev.Forensics.Snippets["breaker_trip"], "w-trip") {
				t.Fatalf("expected breaker_trip snippet for w-trip, got %+v", ev.Forensics.Snippets)
			}
			if !strings.Contains(ev.Forensics.Snippets["warning_events"], "KubeletDown") {
				t.Fatalf("expected warning_events snippet, got %+v", ev.Forensics.Snippets)
			}
		case "not_ready":
			sawPartition = true
			if !strings.Contains(ev.Forensics.Snippets["partition_summary"], "reason=not_ready") {
				t.Fatalf("expected partition_summary snippet, got %+v", ev.Forensics.Snippets)
			}
		}
	}
	if !sawBreaker || !sawPartition {
		t.Fatalf("missing expected escalations: sawBreaker=%v sawPartition=%v", sawBreaker, sawPartition)
	}
}

// TestWirePartitionGuardCPTripExpiryNoDeadlock is a regression test for the
// re-entrant mutex deadlock where WirePartitionGuard acquired hookMu and then
// called DefaultPolicy().PartitionFrozen() -> g.Status() -> recomputeFreezeLocked(g.nowTime()).
// When a CP-trip TTL had already expired on g.nowTime() relative to the caller's
// `now`, Status() re-entered the hook on the same goroutine and deadlocked on hookMu.
func TestWirePartitionGuardCPTripExpiryNoDeadlock(t *testing.T) {
	base := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	guardClock := base.Add(20 * time.Minute) // ahead of trip's expiresAt (base + 5m)

	cfg := heal.DefaultPartitionGuardConfig()
	cfg.Now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return guardClock
	}
	heal.ConfigurePartitionGuard(cfg)
	WirePartitionGuard(fake.NewSimpleClientset(), "node-ops")
	t.Cleanup(func() {
		ShutdownPartitionGuard(context.Background())
		heal.ConfigurePartitionGuard(heal.PartitionGuardConfig{})
		metrics.HealPartitionGuardFrozen.Set(0)
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		// TripControlPlane uses caller's `base` with ttl=5m (expiresAt = base+5m),
		// while guardClock is already base+20m. Previously, hook called
		// DefaultPolicy().PartitionFrozen() -> Status() -> recomputeFreezeLocked(guardClock),
		// expiring the CP trip and recursively re-entering hookMu on the same goroutine.
		heal.TripControlPlane("etcd_quorum_degraded", 5*time.Minute, base)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("deadlock detected: WirePartitionGuard re-entered hookMu on CP-trip TTL expiry")
	}

	// CurrentPartitionFrozen must remain side-effect-free (still true until Status() expires it),
	// and Status() must then expire cleanly and clear the gauge to 0 without deadlocking.
	if frozen, _ := heal.DefaultPolicy().CurrentPartitionFrozen(); !frozen {
		t.Fatal("expected CurrentPartitionFrozen to report true without side-effect expiry")
	}
	if frozen, _ := heal.DefaultPolicy().PartitionFrozen(); frozen {
		t.Fatal("expected PartitionFrozen (Status) to expire stale CP trip cleanly")
	}
	if got := promtest.ToFloat64(metrics.HealPartitionGuardFrozen); got != 0 {
		t.Fatalf("HealPartitionGuardFrozen after expiry = %v, want 0", got)
	}
}

func TestWireTargetBreakerAsyncNonBlockingAndShutdown(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var blockedOnce sync.Once

	cs := fake.NewSimpleClientset()
	cs.PrependReactor("create", "events", func(ktesting.Action) (bool, runtime.Object, error) {
		blockedOnce.Do(func() {
			close(entered)
			<-release
		})
		return false, nil, nil
	})

	baseCtx, baseCancel := context.WithCancel(t.Context())
	defer baseCancel()
	WireTargetBreakerWithContext(baseCtx, cs)
	t.Cleanup(func() {
		ShutdownTargetBreaker(context.Background())
		heal.ConfigureTargetBreaker(0, 0)
		metrics.HealTargetCircuitBrokenTotal.DeleteLabelValues("async-mod", "w-async")
	})

	now := time.Unix(1_700_000_000, 0)
	for range heal.TargetBreakerLimit {
		if ok, _ := heal.TryAcquireTarget("async-mod", "w-async", now); !ok {
			t.Fatal("expected grant inside limit")
		}
	}

	// Tripping the circuit must return immediately even while the async Event
	// create reactor is blocked waiting on `release`.
	tripDone := make(chan struct{})
	go func() {
		defer close(tripDone)
		if ok, reason := heal.TryAcquireTarget("async-mod", "w-async", now); ok ||
			reason != heal.ReasonTargetNonConvergentCircuitOpen {
			t.Errorf("4th grant = (%v,%q), want (false,%q)", ok, reason, heal.ReasonTargetNonConvergentCircuitOpen)
		}
	}()
	select {
	case <-tripDone:
	case <-time.After(2 * time.Second):
		t.Fatal("TryAcquireTarget blocked on synchronous Event/forensics I/O")
	}

	// Worker picked up the job asynchronously.
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("async target breaker worker did not execute Event create")
	}

	// Unblock worker, flush, and verify Warning Event landed and Shutdown joins cleanly.
	close(release)
	flushTargetBreaker(t.Context())
	evs, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != eventReasonRemediationCircuitBreakerOpen {
		t.Fatalf("events = (%+v, %v), want 1 %s", evs, err, eventReasonRemediationCircuitBreakerOpen)
	}
	ShutdownTargetBreaker(t.Context())
}

func TestWirePartitionGuardWithContextCancelsInFlightForensics(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("create", "events", func(ktesting.Action) (bool, runtime.Object, error) {
		t.Error("must not emit Warning Event after baseCtx canceled")
		return true, nil, errors.New("should not emit event after baseCtx canceled")
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	baseCtx, baseCancel := context.WithCancel(t.Context())
	defer baseCancel()

	// Block CapturePartitionForensics's initial node list call until the
	// dispatcher's own child context cancels, proving partitionHookDispatcher
	// derives its ctx from baseCtx rather than context.Background().
	var listBlocked sync.Once
	listEntered := make(chan struct{})
	dispCtxCanceled := make(chan struct{})
	cs.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		listBlocked.Do(func() {
			close(listEntered)
			partitionDispatcherMu.Lock()
			disp := partitionDispatcher
			partitionDispatcherMu.Unlock()
			<-disp.ctx.Done()
			close(dispCtxCanceled)
		})
		return true, nil, context.Canceled
	})

	t.Cleanup(func() {
		ShutdownPartitionGuard(context.Background())
		heal.ShutdownEscalation(context.Background())
		_ = heal.ConfigureEscalation(heal.EscalationConfig{})
		heal.ConfigurePartitionGuard(heal.PartitionGuardConfig{})
		metrics.HealPartitionGuardFrozen.Set(0)
	})

	if err := heal.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL}); err != nil {
		t.Fatalf("ConfigureEscalation: %v", err)
	}
	heal.ConfigurePartitionGuard(heal.DefaultPartitionGuardConfig())
	WirePartitionGuardWithContext(baseCtx, cs, "node-ops")

	now := time.Unix(1_700_000_000, 0).UTC()
	workers := []corev1.Node{
		{ObjectMeta: metav1.ObjectMeta{Name: "w0"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "w1"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}},
	}
	heal.ObserveClusterNodes(workers, now)
	workers[0].Status.Conditions[0].Status = corev1.ConditionFalse
	workers[1].Status.Conditions[0].Status = corev1.ConditionFalse
	heal.ObserveClusterNodes(workers, now.Add(time.Minute))

	select {
	case <-listEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("partition guard forensics did not start asynchronously")
	}

	// Simulate leader lease loss cancelling workCtx: the dispatcher's child
	// context cancels immediately and skips Warning Event emission.
	baseCancel()
	select {
	case <-dispCtxCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("partitionHookDispatcher.ctx did not cancel when baseCtx canceled")
	}

	flushPartitionGuard(t.Context())
	ShutdownPartitionGuard(t.Context())
	evs, err := cs.EventsV1().Events("node-ops").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(evs.Items) != 0 {
		t.Fatalf("expected 0 Warning Events after baseCtx canceled, got %d", len(evs.Items))
	}
}

func TestWireGlobalDisruptionBudgetAsyncEventsAndCoolOffExpiry(t *testing.T) {
	cs := fake.NewSimpleClientset()
	testhelp.EmulateEventsV1Validation(cs)

	t.Cleanup(func() {
		ShutdownGlobalDisruptionBudget(context.Background())
		heal.ConfigureGlobalDisruptionBudget(heal.GlobalDisruptionBudgetConfig{})
		heal.SetGlobalDisruptionBudgetHook(nil)
		heal.SetCrossControllerOscillationHook(nil)
		metrics.GlobalDisruptionBudgetExhausted.Set(0)
	})

	cfg := heal.DefaultGlobalDisruptionBudgetConfig()
	cfg.MaxMutations = 1
	cfg.CoolOff = 150 * time.Millisecond
	heal.ConfigureGlobalDisruptionBudget(cfg)
	WireGlobalDisruptionBudget(t.Context(), cs, "node-ops")

	now := time.Now()
	ctx := heal.WithModule(t.Context(), "test-mod")
	_, _ = heal.DefaultPolicy().CheckGlobalDisruptionBudget(ctx, heal.DisruptionKindWorkload, "test-mod", "ns/p1", now)
	_, _ = heal.DefaultPolicy().CheckGlobalDisruptionBudget(ctx, heal.DisruptionKindWorkload, "test-mod", "ns/p2", now.Add(time.Millisecond))

	if got := promtest.ToFloat64(metrics.GlobalDisruptionBudgetExhausted); got != 1 {
		t.Fatalf("GlobalDisruptionBudgetExhausted = %v, want 1", got)
	}

	flushGlobalDisruptionBudget(t.Context())
	evs, err := cs.EventsV1().Events("node-ops").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != eventReasonGlobalDisruptionBudget {
		t.Fatalf("expected 1 %s Warning Event dispatched asynchronously, got %+v", eventReasonGlobalDisruptionBudget, evs.Items)
	}

	// Wait for automatic cool-off timer to clear GlobalDisruptionBudgetExhausted back to 0 without any further heals.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if promtest.ToFloat64(metrics.GlobalDisruptionBudgetExhausted) == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("GlobalDisruptionBudgetExhausted stayed %v after cool-off expiry, want 0",
		promtest.ToFloat64(metrics.GlobalDisruptionBudgetExhausted))
}

func TestWirePartitionGuardReflectsCrossProcessSafetyFreshnessOnFrozenGauge(t *testing.T) {
	cs := fake.NewSimpleClientset()
	now := time.Date(2026, 12, 27, 17, 0, 0, 0, time.UTC)
	curNow := now

	t.Cleanup(func() {
		heal.DefaultPolicy().DisableCrossProcessSafetyRequirement()
		heal.SetCrossProcessSafetyHook(nil)
		heal.SetPartitionGuardHook(nil)
		heal.ConfigurePartitionGuard(heal.PartitionGuardConfig{Enabled: false})
		ShutdownPartitionGuard(context.Background())
		metrics.HealPartitionGuardFrozen.Set(0)
	})

	heal.ConfigurePartitionGuard(heal.PartitionGuardConfig{
		Enabled: true,
		Now:     func() time.Time { return curNow },
	})
	WirePartitionGuardWithContext(t.Context(), cs, "node-ops")

	// Cold start in -mode=healer -> HealPartitionGuardFrozen must flip to 1.
	heal.DefaultPolicy().RequireCrossProcessSafety(15 * time.Minute)
	if got := promtest.ToFloat64(metrics.HealPartitionGuardFrozen); got != 1 {
		t.Fatalf("HealPartitionGuardFrozen after RequireCrossProcessSafety = %v, want 1", got)
	}

	// Hydrate fresh clean payload -> HealPartitionGuardFrozen must flip to 0.
	auditor := heal.NewPolicy()
	auditor.SetStatefulDrainSafe(true, nil, curNow)
	payload, err := auditor.MarshalSafetyVerdicts(curNow, nil)
	if err != nil {
		t.Fatalf("MarshalSafetyVerdicts: %v", err)
	}
	if err := heal.DefaultPolicy().HydrateSafetyVerdicts(payload, curNow); err != nil {
		t.Fatalf("HydrateSafetyVerdicts: %v", err)
	}
	if got := promtest.ToFloat64(metrics.HealPartitionGuardFrozen); got != 0 {
		t.Fatalf("HealPartitionGuardFrozen after fresh HydrateSafetyVerdicts = %v, want 0", got)
	}

	// Verdict ages past 15m -> PartitionFrozen flips HealPartitionGuardFrozen back to 1.
	curNow = curNow.Add(16 * time.Minute)
	if frozen, reason := heal.DefaultPolicy().PartitionFrozen(); !frozen || reason != heal.ReasonSafetyVerdictsStale {
		t.Fatalf("PartitionFrozen = (%v, %q), want (true, %q)", frozen, reason, heal.ReasonSafetyVerdictsStale)
	}
	if got := promtest.ToFloat64(metrics.HealPartitionGuardFrozen); got != 1 {
		t.Fatalf("HealPartitionGuardFrozen after staleness transition = %v, want 1", got)
	}
}

func TestDeliverOscillationPopulatesRegardingGVKAndUID(t *testing.T) {
	cs := fake.NewSimpleClientset()
	d := newDisruptionHookDispatcher(t.Context(), cs, "node-ops")
	defer d.shutdown(context.Background())

	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "worker-1",
			UID:  "uid-worker-1",
		},
	}
	d.deliverOscillation(heal.CrossControllerOscillationSignal{
		Enforced: true,
		Module:   "node-labeler",
		Key:      "uid:uid-worker-1",
		Name:     node.Name,
		Manager:  "karpenter",
		Obj:      node,
	})

	// Cluster-scoped Regarding (Node) posts to "default" per events.k8s.io/v1 invariants.
	evs, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(evs.Items) != 1 {
		t.Fatalf("expected 1 oscillation Warning Event, got %d", len(evs.Items))
	}
	reg := evs.Items[0].Regarding
	if reg.Kind != "Node" || reg.APIVersion != "v1" || reg.UID != "uid-worker-1" || reg.Name != "worker-1" {
		t.Fatalf("Regarding = %+v, want Kind=Node APIVersion=v1 UID=uid-worker-1 Name=worker-1", reg)
	}
}
