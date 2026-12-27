// fence_breaker_test.go — P15 unit tests for the dead-hardware fence-loop
// breaker in dead-node-sweeper.
package deadnodesweeper

import (
	"context"
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestFenceHistoryParseFormatCap10(t *testing.T) {
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	var entries []time.Time
	for i := range 14 {
		entries = append(entries, base.Add(time.Duration(i)*time.Hour))
	}
	encoded, err := formatFenceHistory(entries)
	if err != nil {
		t.Fatalf("formatFenceHistory: %v", err)
	}
	parsed := parseFenceHistory(encoded)
	if len(parsed) != fenceHistoryMaxEntries {
		t.Fatalf("len(parsed) = %d, want %d", len(parsed), fenceHistoryMaxEntries)
	}
	if !parsed[0].Equal(base.Add(4 * time.Hour)) {
		t.Fatalf("oldest retained = %v, want %v", parsed[0], base.Add(4*time.Hour))
	}

	// CSV input compatibility as well.
	csv := base.Format(time.RFC3339) + "," + base.Add(2*time.Hour).Format(time.RFC3339)
	parsedCSV := parseFenceHistory(csv)
	if len(parsedCSV) != 2 {
		t.Fatalf("CSV parse len = %d, want 2", len(parsedCSV))
	}
}

func unknownNodeAt(name string, at time.Time) *corev1.Node {
	n := testutil.Node(name, corev1.ConditionUnknown, nil)
	n.Status.Conditions[0].LastTransitionTime = metav1.NewTime(at)
	return n
}

func stuckTerminatingPodAt(ns, name, nodeName string, at time.Time) *corev1.Pod {
	ts := metav1.NewTime(at)
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			DeletionTimestamp: &ts,
			Finalizers:        []string{"test/stuck"},
		},
		Spec: corev1.PodSpec{NodeName: nodeName},
	}
}

func TestDeadNodeSweeperFenceBreaker60mCap(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	var (
		mu   sync.Mutex
		evts []heal.EscalationEvent
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
			mu.Lock()
			evts = append(evts, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL}); err != nil {
		t.Fatal(err)
	}

	// 1st fence at T=0 succeeds and records passiontech.dev/fence-history.
	w1 := unknownNodeAt("w1", now.Add(-45*time.Minute))
	cs := fake.NewSimpleClientset(
		w1,
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		stuckTerminatingPodAt("web", "web-0", "w1", now.Add(-20*time.Minute)),
	)
	s := deadNodeSweeperFor(cs, deadNodeDynFake(), func(_ context.Context, node string) (bool, error) {
		return node == "w-canary", nil
	})
	s.queue = "dead-node-sweeper"
	s.now = shared.NewClock(func() time.Time { return now })

	if err := s.run(heal.WithPolicy(t.Context(), pol)); err != nil {
		t.Fatal(err)
	}
	n1 := testutil.GetNode(t, cs, "w1")
	if !kube.HasTaint(n1.Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("expected 1st fence to apply out-of-service taint")
	}
	hist := parseFenceHistory(n1.Annotations[kube.AnnoFenceHistory])
	if len(hist) != 1 || !hist[0].Equal(now) {
		t.Fatalf("expected 1 entry in fence-history, got %v (raw=%q)", hist, n1.Annotations[kube.AnnoFenceHistory])
	}

	// Simulate node recovery (Ready=True -> out-of-service removed, fence-history preserved)
	// followed by dying again 30m later (inside 60m cap!).
	n1.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
	if _, err := cs.CoreV1().Nodes().UpdateStatus(t.Context(), n1, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(15 * time.Minute)
	if err := s.run(heal.WithPolicy(t.Context(), pol)); err != nil {
		t.Fatal(err)
	}
	n1 = testutil.GetNode(t, cs, "w1")
	if kube.HasTaint(n1.Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("expected recovery to remove out-of-service taint")
	}

	// Node goes Unknown again at T+30m -> 2nd fence within 60m must trip breaker!
	now = now.Add(15 * time.Minute)
	n1.Status.Conditions = unknownNodeAt("w1", now.Add(-45*time.Minute)).Status.Conditions
	if _, err := cs.CoreV1().Nodes().UpdateStatus(t.Context(), n1, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	if err := s.run(heal.WithPolicy(t.Context(), pol)); err != nil {
		t.Fatal(err)
	}
	pol.ShutdownEscalation(t.Context())

	n1 = testutil.GetNode(t, cs, "w1")
	if kube.HasTaint(n1.Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("2nd fence inside 60m must NOT apply out-of-service taint")
	}
	if !kube.HasTaint(n1.Spec.Taints, kube.TaintHardwareFailed) {
		t.Fatal("expected passiontech.dev/hardware-failed taint on breaker trip")
	}

	events, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	foundEvent := false
	for _, ev := range events.Items {
		if ev.Reason == "NodeHardwareFailed" {
			foundEvent = true
		}
	}
	if !foundEvent {
		t.Fatal("expected NodeHardwareFailed Warning Event on breaker trip")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(evts) != 1 || evts[0].GuardrailReason != "hardware_fence_loop_breaker" || evts[0].Forensics == nil {
		t.Fatalf("expected critical hardware_fence_loop_breaker escalation with Forensics, got %+v", evts)
	}
}

func TestDeadNodeSweeperFenceBreaker24hCapAndDryRun(t *testing.T) {
	now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)

	t.Run("max 2 per 24h trips breaker on 3rd attempt", func(t *testing.T) {
		// Node already fenced twice in last 24h (both >60m ago, e.g. T-10h and T-3h).
		histJSON, _ := formatFenceHistory([]time.Time{
			now.Add(-10 * time.Hour),
			now.Add(-3 * time.Hour),
		})
		w1 := unknownNodeAt("w1", now.Add(-45*time.Minute))
		w1.Annotations = map[string]string{kube.AnnoFenceHistory: histJSON}

		cs := fake.NewSimpleClientset(
			w1,
			testutil.Node("w-canary", corev1.ConditionTrue, nil),
			stuckTerminatingPodAt("web", "web-0", "w1", now.Add(-20*time.Minute)),
		)
		s := deadNodeSweeperFor(cs, deadNodeDynFake(), func(_ context.Context, node string) (bool, error) {
			return node == "w-canary", nil
		})
		s.queue = "dead-node-sweeper"
		s.now = shared.NewClock(func() time.Time { return now })

		if err := s.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		n1 := testutil.GetNode(t, cs, "w1")
		if kube.HasTaint(n1.Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("3rd fence in 24h must be blocked")
		}
		if !kube.HasTaint(n1.Spec.Taints, kube.TaintHardwareFailed) {
			t.Fatal("expected passiontech.dev/hardware-failed taint on 24h cap exhaustion")
		}
	})

	t.Run("old entries (>24h) do not block fencing", func(t *testing.T) {
		histJSON, _ := formatFenceHistory([]time.Time{
			now.Add(-30 * time.Hour),
			now.Add(-26 * time.Hour),
			now.Add(-90 * time.Minute),
		})
		w1 := unknownNodeAt("w1", now.Add(-45*time.Minute))
		w1.Annotations = map[string]string{kube.AnnoFenceHistory: histJSON}

		cs := fake.NewSimpleClientset(
			w1,
			testutil.Node("w-canary", corev1.ConditionTrue, nil),
			stuckTerminatingPodAt("web", "web-0", "w1", now.Add(-20*time.Minute)),
		)
		s := deadNodeSweeperFor(cs, deadNodeDynFake(), func(_ context.Context, node string) (bool, error) {
			return node == "w-canary", nil
		})
		s.queue = "dead-node-sweeper"
		s.now = shared.NewClock(func() time.Time { return now })

		if err := s.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		n1 := testutil.GetNode(t, cs, "w1")
		if !kube.HasTaint(n1.Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("expected fence allowed when <1 in 60m and <2 in 24h")
		}
		if kube.HasTaint(n1.Spec.Taints, kube.TaintHardwareFailed) {
			t.Fatal("breaker must NOT trip when within limits")
		}
	})

	t.Run("dry-run suppresses hardware-failed taint", func(t *testing.T) {
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(true, nil)
		histJSON, _ := formatFenceHistory([]time.Time{now.Add(-20 * time.Minute)})
		w1 := unknownNodeAt("w1", now.Add(-45*time.Minute))
		w1.Annotations = map[string]string{kube.AnnoFenceHistory: histJSON}

		cs := fake.NewSimpleClientset(
			w1,
			testutil.Node("w-canary", corev1.ConditionTrue, nil),
			stuckTerminatingPodAt("web", "web-0", "w1", now.Add(-20*time.Minute)),
		)
		s := deadNodeSweeperFor(cs, deadNodeDynFake(), func(_ context.Context, node string) (bool, error) {
			return node == "w-canary", nil
		})
		s.now = shared.NewClock(func() time.Time { return now })

		if err := s.run(heal.WithPolicy(t.Context(), pol)); err != nil {
			t.Fatal(err)
		}
		n1 := testutil.GetNode(t, cs, "w1")
		if kube.HasTaint(n1.Spec.Taints, kube.TaintHardwareFailed) {
			t.Fatal("dry-run must suppress hardware-failed taint")
		}
	})
}

func TestFenceBreakerClockSkewDoesNotBypassCaps(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	// Backward clock skew: previous fence timestamp appears 30s in the future (age < 0).
	tripped, _, count60m, count24h := fenceBreakerTripped([]time.Time{now.Add(30 * time.Second)}, now)
	if !tripped || count60m != 1 || count24h != 1 {
		t.Fatalf("future-skewed fence entry bypassed 60m cap: tripped=%v count60m=%d count24h=%d", tripped, count60m, count24h)
	}
	// Two entries (one old 2h ago, one future-skewed 10s ahead) must count toward 24h cap too.
	tripped, _, count60m, count24h = fenceBreakerTripped([]time.Time{now.Add(-2 * time.Hour), now.Add(10 * time.Second)}, now)
	if !tripped || count60m != 1 || count24h != 2 {
		t.Fatalf("future-skewed entry miscounted: tripped=%v count60m=%d count24h=%d", tripped, count60m, count24h)
	}
}
