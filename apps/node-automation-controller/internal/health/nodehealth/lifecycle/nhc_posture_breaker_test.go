package lifecycle

import (
	"context"
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func makeWorkerWithReadyAt(name string, ready bool, transitionAt time.Time) *corev1.Node {
	n := makeWorkerWithReady(name, ready, nil)
	n.Status.Conditions[0].LastTransitionTime = metav1.NewTime(transitionAt)
	return n
}

func makeNHCCR(name string, minHealthy any, selector map[string]any, unhealthyConds []any, pauseRequests []string) *unstructured.Unstructured {
	spec := map[string]any{}
	if minHealthy != nil {
		spec["minHealthy"] = minHealthy
	}
	if selector != nil {
		spec["selector"] = selector
	}
	if unhealthyConds != nil {
		spec["unhealthyConditions"] = unhealthyConds
	}
	if pauseRequests != nil {
		reqs := make([]any, len(pauseRequests))
		for i, r := range pauseRequests {
			reqs[i] = r
		}
		spec["pauseRequests"] = reqs
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "remediation.medik8s.io/v1alpha1",
			"kind":       "NodeHealthCheck",
			"metadata": map[string]any{
				"name": name,
				"uid":  "nhc-uid-" + name,
			},
			"spec": spec,
		},
	}
}

func resetNHCMetrics(t *testing.T) {
	t.Helper()
	fenceReadinessUnhealthyGauge.Reset()
	metrics.NHCUnsafePosture.Reset()
	metrics.NHCCircuitBreakerPaused.Reset()
	metrics.NHCCircuitBreakerTripsTotal.Reset()
	t.Cleanup(func() {
		fenceReadinessUnhealthyGauge.Reset()
		metrics.NHCUnsafePosture.Reset()
		metrics.NHCCircuitBreakerPaused.Reset()
		metrics.NHCCircuitBreakerTripsTotal.Reset()
	})
}

func TestNHCStaticPostureAuditDetectsUnsafeConfigAndPrunesOnFix(t *testing.T) {
	resetNHCMetrics(t)

	// 5 workers in pool A, plus 2 workers in pool B.
	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("w-a1", true, map[string]string{"pool": "a"}),
		makeWorkerWithReady("w-a2", true, map[string]string{"pool": "a"}),
		makeWorkerWithReady("w-a3", true, map[string]string{"pool": "a"}),
		makeWorkerWithReady("w-a4", true, map[string]string{"pool": "a"}),
		makeWorkerWithReady("w-a5", true, map[string]string{"pool": "a"}),
		makeWorkerWithReady("w-b1", true, map[string]string{"pool": "b"}),
		makeWorkerWithReady("w-b2", true, map[string]string{"pool": "b"}),
	)

	// nhc-bad-pct: 50% (<60%), overlaps with nhc-bad-num (both match pool=a), short duration (45s < 2m).
	nhcBadPct := makeNHCCR("nhc-bad-pct", "50%",
		map[string]any{"matchLabels": map[string]any{"pool": "a"}},
		[]any{
			map[string]any{"type": "Ready", "status": "False", "duration": "45s"},
		},
		nil,
	)
	// nhc-bad-num: numeric minHealthy=2 leaving <3 on 5-worker pool=a, overlaps nhc-bad-pct.
	nhcBadNum := makeNHCCR("nhc-bad-num", int64(2),
		map[string]any{"matchLabels": map[string]any{"pool": "a"}},
		[]any{
			map[string]any{"type": "Ready", "status": "Unknown", "duration": "300s"},
		},
		nil,
	)
	// nhc-safe-b: disjoint pool=b (2 workers), minHealthy=2 (100% >=60%), 5m duration -> completely safe.
	nhcSafeB := makeNHCCR("nhc-safe-b", int64(2),
		map[string]any{"matchLabels": map[string]any{"pool": "b"}},
		[]any{
			map[string]any{"type": "Ready", "status": "False", "duration": "5m"},
		},
		nil,
	)

	dyn := probetest.OpDyn(nhcBadPct, nhcBadNum, nhcSafeB)
	base := time.Date(2026, 12, 9, 11, 0, 0, 0, time.UTC)
	d := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(d, base)
	chk := NewFenceReadinessGuardCheck(d)

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatalf("expected FAIL on unsafe NHC static posture, got %+v", res)
	}

	if got := testutil.ToFloat64(metrics.NHCUnsafePosture.WithLabelValues("nhc-bad-pct", nhcReasonMinHealthyTooLow)); got != 1 {
		t.Fatalf("nhc-bad-pct min_healthy_too_low = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.NHCUnsafePosture.WithLabelValues("nhc-bad-pct", nhcReasonOverlappingSelectors)); got != 1 {
		t.Fatalf("nhc-bad-pct overlapping_selectors = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.NHCUnsafePosture.WithLabelValues("nhc-bad-pct", nhcReasonShortUnhealthyDuration)); got != 1 {
		t.Fatalf("nhc-bad-pct short_unhealthy_duration = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.NHCUnsafePosture.WithLabelValues("nhc-bad-num", nhcReasonMinHealthyTooLow)); got != 1 {
		t.Fatalf("nhc-bad-num min_healthy_too_low = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.NHCUnsafePosture.WithLabelValues("nhc-bad-num", nhcReasonOverlappingSelectors)); got != 1 {
		t.Fatalf("nhc-bad-num overlapping_selectors = %v, want 1", got)
	}
	// Verify safe NHC did not emit any unsafe posture series.
	if metrics.NHCUnsafePosture.DeleteLabelValues("nhc-safe-b", nhcReasonMinHealthyTooLow) ||
		metrics.NHCUnsafePosture.DeleteLabelValues("nhc-safe-b", nhcReasonOverlappingSelectors) ||
		metrics.NHCUnsafePosture.DeleteLabelValues("nhc-safe-b", nhcReasonShortUnhealthyDuration) {
		t.Fatal("safe NHC nhc-safe-b unexpectedly emitted unsafe posture gauge")
	}

	evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var postureEvs int
	for _, ev := range evs.Items {
		if ev.Reason == nhcPostureEventReason && ev.Type == corev1.EventTypeWarning {
			postureEvs++
		}
	}
	if postureEvs == 0 {
		t.Fatal("expected NHCUnsafePosture Warning Events")
	}

	// Fix nhc-bad-pct and delete nhc-bad-num, then advance past 30m HeavyCadence -> gauges prune cleanly!
	fixed := makeNHCCR("nhc-bad-pct", "60%",
		map[string]any{"matchLabels": map[string]any{"pool": "a"}},
		[]any{
			map[string]any{"type": "Ready", "status": "False", "duration": "5m"},
		},
		nil,
	)
	if _, err := dyn.Resource(k8smeta.GVRNodeHealthCheck).Update(context.Background(), fixed, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := dyn.Resource(k8smeta.GVRNodeHealthCheck).Delete(context.Background(), "nhc-bad-num", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}

	probetest.FreezeNow(d, base.Add(31*time.Minute))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if !res2.Pass {
		t.Fatalf("expected PASS after NHC posture fixed and HeavyCadence elapsed, got %+v", res2)
	}
	if metrics.NHCUnsafePosture.DeleteLabelValues("nhc-bad-pct", nhcReasonMinHealthyTooLow) ||
		metrics.NHCUnsafePosture.DeleteLabelValues("nhc-bad-pct", nhcReasonOverlappingSelectors) ||
		metrics.NHCUnsafePosture.DeleteLabelValues("nhc-bad-pct", nhcReasonShortUnhealthyDuration) ||
		metrics.NHCUnsafePosture.DeleteLabelValues("nhc-bad-num", nhcReasonMinHealthyTooLow) {
		t.Fatal("expected GaugeLedger to prune resolved NHC posture series")
	}
}

func TestNHCMinHealthyTwoWorkerPoolVsLargerPools(t *testing.T) {
	resetNHCMetrics(t)

	// Disjoint pools:
	// - pool=two-pct  (N=2): minHealthy="50%" -> SAFE (ceil(0.60*2)=2 would disable fencing)
	// - pool=two-num  (N=2): minHealthy=1     -> SAFE (1/2 = 50%)
	// - pool=two-low  (N=2): minHealthy="49%" -> UNSAFE (< 50%)
	// - pool=two-zero (N=2): minHealthy=0     -> UNSAFE (allows fencing all workers)
	// - pool=three-lo (N=3): minHealthy="50%" -> UNSAFE (N>=3 keeps >=60% floor)
	// - pool=three-ok (N=3): minHealthy="60%" -> SAFE
	// - pool=three-n1 (N=3): minHealthy=1     -> UNSAFE (1/3 = 33% < 60%)
	// - pool=empty    (N=0): minHealthy="50%" -> UNSAFE (fail-closed at 60%)
	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("w-2p-1", true, map[string]string{"pool": "two-pct"}),
		makeWorkerWithReady("w-2p-2", true, map[string]string{"pool": "two-pct"}),
		makeWorkerWithReady("w-2n-1", true, map[string]string{"pool": "two-num"}),
		makeWorkerWithReady("w-2n-2", true, map[string]string{"pool": "two-num"}),
		makeWorkerWithReady("w-2l-1", true, map[string]string{"pool": "two-low"}),
		makeWorkerWithReady("w-2l-2", true, map[string]string{"pool": "two-low"}),
		makeWorkerWithReady("w-2z-1", true, map[string]string{"pool": "two-zero"}),
		makeWorkerWithReady("w-2z-2", true, map[string]string{"pool": "two-zero"}),
		makeWorkerWithReady("w-3l-1", true, map[string]string{"pool": "three-lo"}),
		makeWorkerWithReady("w-3l-2", true, map[string]string{"pool": "three-lo"}),
		makeWorkerWithReady("w-3l-3", true, map[string]string{"pool": "three-lo"}),
		makeWorkerWithReady("w-3o-1", true, map[string]string{"pool": "three-ok"}),
		makeWorkerWithReady("w-3o-2", true, map[string]string{"pool": "three-ok"}),
		makeWorkerWithReady("w-3o-3", true, map[string]string{"pool": "three-ok"}),
		makeWorkerWithReady("w-3n-1", true, map[string]string{"pool": "three-n1"}),
		makeWorkerWithReady("w-3n-2", true, map[string]string{"pool": "three-n1"}),
		makeWorkerWithReady("w-3n-3", true, map[string]string{"pool": "three-n1"}),
	)

	cond := []any{map[string]any{"type": "Ready", "status": "False", "duration": "5m"}}
	dyn := probetest.OpDyn(
		makeNHCCR("nhc-two-pct-50", "50%", map[string]any{"matchLabels": map[string]any{"pool": "two-pct"}}, cond, nil),
		makeNHCCR("nhc-two-num-1", int64(1), map[string]any{"matchLabels": map[string]any{"pool": "two-num"}}, cond, nil),
		makeNHCCR("nhc-two-pct-49", "49%", map[string]any{"matchLabels": map[string]any{"pool": "two-low"}}, cond, nil),
		makeNHCCR("nhc-two-num-0", int64(0), map[string]any{"matchLabels": map[string]any{"pool": "two-zero"}}, cond, nil),
		makeNHCCR("nhc-three-pct-50", "50%", map[string]any{"matchLabels": map[string]any{"pool": "three-lo"}}, cond, nil),
		makeNHCCR("nhc-three-pct-60", "60%", map[string]any{"matchLabels": map[string]any{"pool": "three-ok"}}, cond, nil),
		makeNHCCR("nhc-three-num-1", int64(1), map[string]any{"matchLabels": map[string]any{"pool": "three-n1"}}, cond, nil),
		makeNHCCR("nhc-empty-pct-50", "50%", map[string]any{"matchLabels": map[string]any{"pool": "empty"}}, cond, nil),
	)

	d := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(d, time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC))
	chk := NewFenceReadinessGuardCheck(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatalf("expected FAIL due to unsafe NHCs, got PASS")
	}

	for _, safe := range []string{"nhc-two-pct-50", "nhc-two-num-1", "nhc-three-pct-60"} {
		if metrics.NHCUnsafePosture.DeleteLabelValues(safe, nhcReasonMinHealthyTooLow) {
			t.Errorf("%s should be accepted as safe, but emitted min_healthy_too_low", safe)
		}
	}
	for _, unsafe := range []string{"nhc-two-pct-49", "nhc-two-num-0", "nhc-three-pct-50", "nhc-three-num-1", "nhc-empty-pct-50"} {
		if got := testutil.ToFloat64(metrics.NHCUnsafePosture.WithLabelValues(unsafe, nhcReasonMinHealthyTooLow)); got != 1 {
			t.Errorf("%s min_healthy_too_low = %v, want 1", unsafe, got)
		}
	}
}

func TestNHCBreakerOptInDefaultOffAndDynamicTripsAndRecovery(t *testing.T) {
	resetNHCMetrics(t)

	// 1. Default-off: even with 2/4 workers NotReady (50%), NHC pauseRequests untouched.
	t.Run("default disabled does not mutate pauseRequests", func(t *testing.T) {
		t.Setenv(EnvNHCCircuitBreakerEnabled, "false")
		cs := fake.NewSimpleClientset(
			makeWorkerWithReady("w1", false, nil),
			makeWorkerWithReady("w2", false, nil),
			makeWorkerWithReady("w3", true, nil),
			makeWorkerWithReady("w4", true, nil),
		)
		nhc := makeNHCCR("nhc-main", "60%", nil, nil, []string{"human-hold"})
		dyn := probetest.OpDyn(nhc)
		d := probetest.NewDeps(cs, dyn)
		chk := NewFenceReadinessGuardCheck(d)

		res := probetest.Drive(t, context.Background(), d, chk)
		if !res.Pass {
			t.Fatalf("expected PASS, got %+v", res)
		}
		got, err := dyn.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-main", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		reqs, _ := k8smeta.NestedStringSlice(got.Object, "spec", "pauseRequests")
		if !slices.Equal(reqs, []string{"human-hold"}) {
			t.Fatalf("pauseRequests mutated while opt-in disabled: got %v", reqs)
		}
	})

	// 2. Opt-in enabled: trips on >=25% NotReady/Unknown, preserves human pauseRequests,
	//    emits NHCFencingCircuitBreakerTripped + Escalate, bypasses FluxPatchGate,
	//    and cleans up ONLY our tagged entry after <10% unhealthy for 10m.
	t.Run("trip on NotReady >=25%, FluxPatchGate bypass, human pause preserved, 10m clean recovery", func(t *testing.T) {
		resetNHCMetrics(t)
		t.Setenv(EnvNHCCircuitBreakerEnabled, "true")

		var (
			escMu   sync.Mutex
			escEvts []heal.EscalationEvent
		)
		escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ev heal.EscalationEvent
			if json.UnmarshalRead(r.Body, &ev) == nil {
				escMu.Lock()
				escEvts = append(escEvts, ev)
				escMu.Unlock()
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer escSrv.Close()

		base := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
		now := base
		pol := heal.NewPolicy()
		if err := pol.ConfigureEscalation(heal.EscalationConfig{
			WebhookURL: escSrv.URL,
			Now:        func() time.Time { return now },
		}); err != nil {
			t.Fatal(err)
		}
		// Trip FluxPatchGate open so a Flux-gated patch would be denied.
		pol.ConfigureFluxConflictLoop(2, 30*time.Minute)

		cs := fake.NewSimpleClientset(
			makeWorkerWithReadyAt("w1", false, now.Add(-2*time.Minute)), // 2/4 = 50% freshly flipped (<5m) -> trip!
			makeWorkerWithReadyAt("w2", false, now.Add(-1*time.Minute)),
			makeWorkerWithReady("w3", true, nil),
			makeWorkerWithReady("w4", true, nil),
		)
		nhc := makeNHCCR("nhc-main", "60%", nil, nil, []string{"human-maint-ticket-42"})
		nhc.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: "kustomize-controller"}})
		// Exhaust FluxPatchGate on nhc-main to verify emergency bypass.
		_ = pol.FluxPatchGate("NodeHealthCheck", nhc, "nhc/nhc-main", now)
		if pol.FluxPatchGate("NodeHealthCheck", nhc, "nhc/nhc-main", now.Add(time.Second)) {
			t.Fatal("expected FluxPatchGate to be open for test setup")
		}

		dyn := probetest.OpDyn(nhc)
		d := probetest.NewDeps(cs, dyn)
		d.Policy = pol
		probetest.FreezeNow(d, now)
		chk := NewFenceReadinessGuardCheck(d)

		res := probetest.Drive(t, context.Background(), d, chk)
		if !res.Pass {
			t.Fatalf("expected PASS, got %+v", res)
		}
		pol.ShutdownEscalation(context.Background())

		got, err := dyn.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-main", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		reqs, _ := k8smeta.NestedStringSlice(got.Object, "spec", "pauseRequests")
		if len(reqs) != 2 || reqs[0] != "human-maint-ticket-42" || !strings.HasPrefix(reqs[1], nhcBreakerPausePrefix+"until=") {
			t.Fatalf("unexpected pauseRequests after trip: %v", reqs)
		}
		wantUntil := now.Add(15 * time.Minute).UTC().Format(time.RFC3339)
		if reqs[1] != nhcBreakerPausePrefix+"until="+wantUntil {
			t.Fatalf("tagged entry = %q, want %q", reqs[1], nhcBreakerPausePrefix+"until="+wantUntil)
		}

		if gotGauge := testutil.ToFloat64(metrics.NHCCircuitBreakerPaused.WithLabelValues("nhc-main")); gotGauge != 1 {
			t.Fatalf("nhc_circuit_breaker_paused = %v, want 1", gotGauge)
		}
		if gotTrips := testutil.ToFloat64(metrics.NHCCircuitBreakerTripsTotal.WithLabelValues(nhcTripReasonWorkersNotReady)); gotTrips != 1 {
			t.Fatalf("trips_total = %v, want 1", gotTrips)
		}

		evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		foundTripEv := false
		for _, ev := range evs.Items {
			if ev.Reason == nhcBreakerTrippedEventReason && ev.Type == corev1.EventTypeWarning {
				foundTripEv = true
			}
		}
		if !foundTripEv {
			t.Fatal("expected NHCFencingCircuitBreakerTripped Warning Event")
		}
		escMu.Lock()
		if len(escEvts) != 1 || escEvts[0].GuardrailReason != "nhc_global_partition_breaker_workers_not_ready" {
			t.Fatalf("expected escalation event for NHC breaker trip, got %+v", escEvts)
		}
		escMu.Unlock()

		// Recover w1 & w2 -> 0% unhealthy at T+2m (clean window starts, <10m so pause remains).
		for _, wn := range []string{"w1", "w2"} {
			w, _ := cs.CoreV1().Nodes().Get(context.Background(), wn, metav1.GetOptions{})
			w.Status.Conditions[0].Status = corev1.ConditionTrue
			_, _ = cs.CoreV1().Nodes().UpdateStatus(context.Background(), w, metav1.UpdateOptions{})
		}

		now = base.Add(2 * time.Minute)
		probetest.FreezeNow(d, now)
		_ = probetest.Drive(t, context.Background(), d, chk)
		got2, _ := dyn.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-main", metav1.GetOptions{})
		reqs2, _ := k8smeta.NestedStringSlice(got2.Object, "spec", "pauseRequests")
		if len(reqs2) != 2 {
			t.Fatalf("expected breaker pause entry retained before 10m clean window, got %v", reqs2)
		}

		// At T+12m (10m sustained <10% unhealthy, before 15m TTL expiry): removes ONLY our tagged entry!
		now = base.Add(12 * time.Minute)
		probetest.FreezeNow(d, now)
		_ = probetest.Drive(t, context.Background(), d, chk)
		got3, _ := dyn.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-main", metav1.GetOptions{})
		reqs3, _ := k8smeta.NestedStringSlice(got3.Object, "spec", "pauseRequests")
		if !slices.Equal(reqs3, []string{"human-maint-ticket-42"}) {
			t.Fatalf("expected ONLY human pauseRequest preserved after recovery, got %v", reqs3)
		}
		if metrics.NHCCircuitBreakerPaused.DeleteLabelValues("nhc-main") {
			t.Fatal("expected NHCCircuitBreakerPaused pruned after recovery")
		}
	})
}

func TestNHCBreakerNebulaIsolatedAPIServerDegradedTTLExpiryDryRunAndSelfHealOptOut(t *testing.T) {
	t.Run("trips on >=30% NebulaIsolated and self-expires at TTL=15m preserving human entry", func(t *testing.T) {
		resetNHCMetrics(t)
		t.Setenv(EnvNHCCircuitBreakerEnabled, "true")

		base := time.Date(2026, 12, 9, 13, 0, 0, 0, time.UTC)
		// 3/10 workers carrying NebulaIsolated=True (30% >= 30%) -> trip!
		var objs []corev1.Node
		for i := 1; i <= 10; i++ {
			cond := corev1.NodeConditionType("")
			if i <= 3 {
				cond = corev1.NodeConditionType(nodecond.NebulaIsolated)
			}
			n := probetest.ReadyWorkerNode(
				"w-"+string(rune('a'+i-1)),
				cond,
				2*time.Minute,
				false,
			)
			if len(n.Status.Conditions) > 1 {
				n.Status.Conditions[1].LastHeartbeatTime = metav1.NewTime(base)
			}
			objs = append(objs, *n)
		}
		cs := fake.NewSimpleClientset()
		for i := range objs {
			_, _ = cs.CoreV1().Nodes().Create(context.Background(), &objs[i], metav1.CreateOptions{})
		}

		nhc := makeNHCCR("nhc-nebula", "70%", nil, nil, []string{"oncall-pause"})
		dyn := probetest.OpDyn(nhc)
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		chk := NewFenceReadinessGuardCheck(d)

		_ = probetest.Drive(t, context.Background(), d, chk)
		if got := testutil.ToFloat64(metrics.NHCCircuitBreakerTripsTotal.WithLabelValues(nhcTripReasonNebulaIsolated)); got != 1 {
			t.Fatalf("nebula_isolated trips = %v, want 1", got)
		}

		// Clear NebulaIsolated on 2 workers -> 1/10 = 10% (NOT < 10%, so cleanSustained is false!).
		// Advance past TTL (T+16m) -> TTL self-expiry MUST still clean up our expired entry!
		for _, name := range []string{"w-a", "w-b"} {
			n, _ := cs.CoreV1().Nodes().Get(context.Background(), name, metav1.GetOptions{})
			n.Status.Conditions[1].Status = corev1.ConditionFalse
			_, _ = cs.CoreV1().Nodes().UpdateStatus(context.Background(), n, metav1.UpdateOptions{})
		}
		probetest.FreezeNow(d, base.Add(16*time.Minute))
		_ = probetest.Drive(t, context.Background(), d, chk)

		got, _ := dyn.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-nebula", metav1.GetOptions{})
		reqs, _ := k8smeta.NestedStringSlice(got.Object, "spec", "pauseRequests")
		if !slices.Equal(reqs, []string{"oncall-pause"}) {
			t.Fatalf("expected expired tagged entry removed while preserving human entry, got %v", reqs)
		}
	})

	t.Run("trips on >=50% apiserver backends degraded", func(t *testing.T) {
		resetNHCMetrics(t)
		t.Setenv(EnvNHCCircuitBreakerEnabled, "true")

		base := time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC)
		eps := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: metav1.NamespaceDefault,
				Name:      "kubernetes-1",
				Labels:    map[string]string{discoveryv1.LabelServiceName: "kubernetes"},
				Annotations: map[string]string{
					kube.AnnoQuarantinedEndpoints: "10.0.0.2",
				},
			},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints: []discoveryv1.Endpoint{
				{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
				{Addresses: []string{"10.0.0.2"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}},
			},
		}
		cs := fake.NewSimpleClientset(
			makeWorkerWithReady("w1", true, nil),
			makeWorkerWithReady("w2", true, nil),
			eps,
		)
		nhc := makeNHCCR("nhc-api", "70%", nil, nil, nil)
		dyn := probetest.OpDyn(nhc)
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		chk := NewFenceReadinessGuardCheck(d)

		_ = probetest.Drive(t, context.Background(), d, chk)
		if got := testutil.ToFloat64(metrics.NHCCircuitBreakerTripsTotal.WithLabelValues(nhcTripReasonAPIServerDegraded)); got != 1 {
			t.Fatalf("apiserver_degraded trips = %v, want 1", got)
		}
		got, _ := dyn.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-api", metav1.GetOptions{})
		reqs, _ := k8smeta.NestedStringSlice(got.Object, "spec", "pauseRequests")
		if len(reqs) != 1 || !strings.HasPrefix(reqs[0], nhcBreakerPausePrefix+"until=") {
			t.Fatalf("expected NHC paused on apiserver >=50%% degraded, got %v", reqs)
		}
	})

	t.Run("respects dry-run and passiontech.dev/self-heal=disabled", func(t *testing.T) {
		resetNHCMetrics(t)
		t.Setenv(EnvNHCCircuitBreakerEnabled, "true")

		base := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
		cs := fake.NewSimpleClientset(
			makeWorkerWithReadyAt("w1", false, base.Add(-1*time.Minute)),
			makeWorkerWithReadyAt("w2", false, base.Add(-1*time.Minute)),
			makeWorkerWithReady("w3", true, nil),
			makeWorkerWithReady("w4", true, nil),
		)
		nhcOptOut := makeNHCCR("nhc-optout", "70%", nil, nil, nil)
		nhcOptOut.SetAnnotations(map[string]string{kube.AnnoSelfHeal: "disabled"})
		nhcNormal := makeNHCCR("nhc-normal", "70%", nil, nil, nil)

		dyn := probetest.OpDyn(nhcOptOut, nhcNormal)
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)

		// First run under global dry-run -> NEITHER NHC is mutated!
		polDry := heal.NewPolicy()
		polDry.ConfigureDryRun(true, nil)
		d.Policy = polDry
		chk := NewFenceReadinessGuardCheck(d)
		_ = probetest.Drive(t, context.Background(), d, chk)

		gotNormalDry, _ := dyn.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-normal", metav1.GetOptions{})
		if reqs, _ := k8smeta.NestedStringSlice(gotNormalDry.Object, "spec", "pauseRequests"); len(reqs) != 0 {
			t.Fatalf("expected dry-run to suppress nhc-normal patch, got %v", reqs)
		}

		// Second run without global dry-run -> nhc-normal IS paused, nhc-optout stays unmutated!
		d.Policy = heal.NewPolicy()
		_ = probetest.Drive(t, context.Background(), d, chk)

		gotOptOut, _ := dyn.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-optout", metav1.GetOptions{})
		if reqs, _ := k8smeta.NestedStringSlice(gotOptOut.Object, "spec", "pauseRequests"); len(reqs) != 0 {
			t.Fatalf("expected self-heal=disabled to opt out nhc-optout, got %v", reqs)
		}
		gotNormal, _ := dyn.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-normal", metav1.GetOptions{})
		if reqs, _ := k8smeta.NestedStringSlice(gotNormal.Object, "spec", "pauseRequests"); len(reqs) != 1 || !strings.HasPrefix(reqs[0], nhcBreakerPausePrefix) {
			t.Fatalf("expected nhc-normal paused, got %v", reqs)
		}
	})
}

func TestNHCBreakerFloorFlipWindowRenewalConflictFreezeAndFirstSeenPreserve(t *testing.T) {
	t.Run("1/4 dead worker and 2/6 chronically dead >1h do not trip, 2/6 freshly flipped <5m trips", func(t *testing.T) {
		resetNHCMetrics(t)
		t.Setenv(EnvNHCCircuitBreakerEnabled, "true")

		base := time.Date(2026, 12, 9, 16, 0, 0, 0, time.UTC)

		// Case A: 1/4 worker NotReady (<2 floor) -> must NOT trip.
		cs1 := fake.NewSimpleClientset(
			makeWorkerWithReadyAt("w1", false, base.Add(-1*time.Minute)),
			makeWorkerWithReady("w2", true, nil),
			makeWorkerWithReady("w3", true, nil),
			makeWorkerWithReady("w4", true, nil),
		)
		nhc1 := makeNHCCR("nhc-small", "70%", nil, nil, nil)
		dyn1 := probetest.OpDyn(nhc1)
		d1 := probetest.NewDeps(cs1, dyn1)
		probetest.FreezeNow(d1, base)
		chk1 := NewFenceReadinessGuardCheck(d1)
		_ = probetest.Drive(t, context.Background(), d1, chk1)
		got1, _ := dyn1.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-small", metav1.GetOptions{})
		if reqs, _ := k8smeta.NestedStringSlice(got1.Object, "spec", "pauseRequests"); len(reqs) != 0 {
			t.Fatalf("1/4 dead worker must not trip >=2 floor, got %v", reqs)
		}

		// Case B: 2/6 chronically dead (>1h) -> must NOT trip.
		cs2 := fake.NewSimpleClientset(
			makeWorkerWithReadyAt("w1", false, base.Add(-2*time.Hour)),
			makeWorkerWithReadyAt("w2", false, base.Add(-90*time.Minute)),
			makeWorkerWithReady("w3", true, nil),
			makeWorkerWithReady("w4", true, nil),
			makeWorkerWithReady("w5", true, nil),
			makeWorkerWithReady("w6", true, nil),
		)
		nhc2 := makeNHCCR("nhc-chronic", "70%", nil, nil, nil)
		dyn2 := probetest.OpDyn(nhc2)
		d2 := probetest.NewDeps(cs2, dyn2)
		probetest.FreezeNow(d2, base)
		chk2 := NewFenceReadinessGuardCheck(d2)
		_ = probetest.Drive(t, context.Background(), d2, chk2)
		got2, _ := dyn2.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-chronic", metav1.GetOptions{})
		if reqs, _ := k8smeta.NestedStringSlice(got2.Object, "spec", "pauseRequests"); len(reqs) != 0 {
			t.Fatalf("2/6 chronically dead (>1h) workers must not trip 5m flip window, got %v", reqs)
		}

		// Case C: w3 & w4 flip Ready -> NotReady within 5m (2/6 = 33% >= 25% and >=2) -> MUST trip!
		for _, wn := range []string{"w3", "w4"} {
			w, _ := cs2.CoreV1().Nodes().Get(context.Background(), wn, metav1.GetOptions{})
			w.Status.Conditions[0].Status = corev1.ConditionFalse
			w.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(time.Minute))
			_, _ = cs2.CoreV1().Nodes().UpdateStatus(context.Background(), w, metav1.UpdateOptions{})
		}
		probetest.FreezeNow(d2, base.Add(2*time.Minute))
		_ = probetest.Drive(t, context.Background(), d2, chk2)
		got3, _ := dyn2.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-chronic", metav1.GetOptions{})
		if reqs, _ := k8smeta.NestedStringSlice(got3.Object, "spec", "pauseRequests"); len(reqs) != 1 || !strings.HasPrefix(reqs[0], nhcBreakerPausePrefix) {
			t.Fatalf("2/6 freshly flipped (<5m) workers must trip breaker, got %v", reqs)
		}
	})

	t.Run("TTL renewal at T+10m extends until without double-counting trips or Events", func(t *testing.T) {
		resetNHCMetrics(t)
		t.Setenv(EnvNHCCircuitBreakerEnabled, "true")

		base := time.Date(2026, 12, 9, 17, 0, 0, 0, time.UTC)
		// Ongoing >=50% apiserver degraded so breaker stays tripped across T0 -> T+10m.
		eps := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: metav1.NamespaceDefault,
				Name:      "kubernetes-1",
				Labels:    map[string]string{discoveryv1.LabelServiceName: "kubernetes"},
			},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints: []discoveryv1.Endpoint{
				{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
				{Addresses: []string{"10.0.0.2"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}},
			},
		}
		cs := fake.NewSimpleClientset(makeWorkerWithReady("w1", true, nil), eps)
		nhc := makeNHCCR("nhc-renew", "70%", nil, nil, nil)
		dyn := probetest.OpDyn(nhc)
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		chk := NewFenceReadinessGuardCheck(d)

		// T0: initial trip.
		_ = probetest.Drive(t, context.Background(), d, chk)
		if got := testutil.ToFloat64(metrics.NHCCircuitBreakerTripsTotal.WithLabelValues(nhcTripReasonAPIServerDegraded)); got != 1 {
			t.Fatalf("initial trips_total = %v, want 1", got)
		}

		// T+10m (remaining TTL = 5m <= 5m refresh window): extends until= to T+25m without bumping trips_total or Events.
		probetest.FreezeNow(d, base.Add(10*time.Minute))
		_ = probetest.Drive(t, context.Background(), d, chk)

		got, _ := dyn.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-renew", metav1.GetOptions{})
		reqs, _ := k8smeta.NestedStringSlice(got.Object, "spec", "pauseRequests")
		wantRenewUntil := base.Add(25 * time.Minute).UTC().Format(time.RFC3339)
		if !slices.Equal(reqs, []string{nhcBreakerPausePrefix + "until=" + wantRenewUntil}) {
			t.Fatalf("renewed pauseRequests = %v, want [%s]", reqs, nhcBreakerPausePrefix+"until="+wantRenewUntil)
		}
		if gotTrips := testutil.ToFloat64(metrics.NHCCircuitBreakerTripsTotal.WithLabelValues(nhcTripReasonAPIServerDegraded)); gotTrips != 1 {
			t.Fatalf("trips_total after TTL renewal = %v, want 1 (no double-count)", gotTrips)
		}
		evs, _ := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
		tripEvCount := 0
		for _, ev := range evs.Items {
			if ev.Reason == nhcBreakerTrippedEventReason {
				tripEvCount++
			}
		}
		if tripEvCount != 1 {
			t.Fatalf("NHCFencingCircuitBreakerTripped events after renewal = %d, want 1", tripEvCount)
		}
	})

	t.Run("409 conflict CAS retry preserves concurrently added human pauseRequests", func(t *testing.T) {
		resetNHCMetrics(t)
		t.Setenv(EnvNHCCircuitBreakerEnabled, "true")

		base := time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)
		cs := fake.NewSimpleClientset(
			makeWorkerWithReadyAt("w1", false, base.Add(-1*time.Minute)),
			makeWorkerWithReadyAt("w2", false, base.Add(-1*time.Minute)),
			makeWorkerWithReady("w3", true, nil),
			makeWorkerWithReady("w4", true, nil),
		)
		nhc := makeNHCCR("nhc-cas", "70%", nil, nil, []string{"existing-human"})
		nhc.SetResourceVersion("1")
		dyn := probetest.OpDyn(nhc)

		var injected atomic.Bool
		dyn.PrependReactor("update", "nodehealthchecks", func(action ktesting.Action) (bool, runtime.Object, error) {
			if !injected.CompareAndSwap(false, true) {
				return false, nil, nil
			}
			// Simulate a human concurrently appending "concurrent-human" before our CAS update lands.
			cur, _ := dyn.Tracker().Get(k8smeta.GVRNodeHealthCheck, "", "nhc-cas")
			if u, ok := cur.(*unstructured.Unstructured); ok {
				cp := u.DeepCopy()
				_ = unstructured.SetNestedStringSlice(cp.Object, []string{"existing-human", "concurrent-human"}, "spec", "pauseRequests")
				cp.SetResourceVersion("2")
				_ = dyn.Tracker().Update(k8smeta.GVRNodeHealthCheck, cp, "")
			}
			return true, nil, apierrors.NewConflict(schema.GroupResource{Group: k8smeta.GVRNodeHealthCheck.Group, Resource: "nodehealthchecks"}, "nhc-cas", nil)
		})

		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		chk := NewFenceReadinessGuardCheck(d)

		_ = probetest.Drive(t, context.Background(), d, chk)

		got, _ := dyn.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-cas", metav1.GetOptions{})
		reqs, _ := k8smeta.NestedStringSlice(got.Object, "spec", "pauseRequests")
		if len(reqs) != 3 || reqs[0] != "existing-human" || reqs[1] != "concurrent-human" || !strings.HasPrefix(reqs[2], nhcBreakerPausePrefix) {
			t.Fatalf("CAS retry failed to preserve concurrent human pauseRequest: got %v", reqs)
		}
	})

	t.Run("defers NHC pauseRequests mutations during cluster-wide maintenance (ScopeClusterWideOnly)", func(t *testing.T) {
		resetNHCMetrics(t)
		t.Setenv(EnvNHCCircuitBreakerEnabled, "true")

		base := time.Date(2026, 12, 9, 19, 0, 0, 0, time.UTC)
		// Active k0s autopilot Plan sets Scope.ClusterWide=true (same ScopeClusterWideOnly
		// path that Emergency Freeze ConfigMap activates via maintenance.Verdict).
		plan := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "autopilot.k0sproject.io/v1beta2",
			"kind":       "Plan",
			"metadata":   map[string]any{"name": "autopilot"},
			"status":     map[string]any{"state": "ApplyingUpdate"},
		}}
		cs := fake.NewSimpleClientset(
			makeWorkerWithReadyAt("w1", false, base.Add(-1*time.Minute)),
			makeWorkerWithReadyAt("w2", false, base.Add(-1*time.Minute)),
			makeWorkerWithReady("w3", true, nil),
			makeWorkerWithReady("w4", true, nil),
		)
		nhc := makeNHCCR("nhc-frozen", "70%", nil, nil, nil)
		dyn := probetest.OpDyn(nhc, plan)
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		chk := NewFenceReadinessGuardCheck(d)

		_ = probetest.Drive(t, context.Background(), d, chk)
		got, _ := dyn.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-frozen", metav1.GetOptions{})
		if reqs, _ := k8smeta.NestedStringSlice(got.Object, "spec", "pauseRequests"); len(reqs) != 0 {
			t.Fatalf("expected cluster-wide maintenance verdict to defer NHC mutation, got %v", reqs)
		}

		// Clear cluster-wide Plan while keeping w3 node-cordoned (node-scoped only):
		// ScopeClusterWideOnly must allow NHC partition breaker to proceed.
		_ = dyn.Resource(k8smeta.AutopilotPlanGVR).Delete(context.Background(), "autopilot", metav1.DeleteOptions{})
		w3, _ := cs.CoreV1().Nodes().Get(context.Background(), "w3", metav1.GetOptions{})
		w3.Spec.Unschedulable = true
		w3.Spec.Taints = []corev1.Taint{{Key: kube.UnschedulableTaintKey, TimeAdded: &metav1.Time{Time: base}}}
		_, _ = cs.CoreV1().Nodes().Update(context.Background(), w3, metav1.UpdateOptions{})

		probetest.FreezeNow(d, base.Add(2*time.Minute))
		_ = probetest.Drive(t, context.Background(), d, chk)
		got2, _ := dyn.Resource(k8smeta.GVRNodeHealthCheck).Get(context.Background(), "nhc-frozen", metav1.GetOptions{})
		if reqs, _ := k8smeta.NestedStringSlice(got2.Object, "spec", "pauseRequests"); len(reqs) != 1 || !strings.HasPrefix(reqs[0], nhcBreakerPausePrefix) {
			t.Fatalf("expected NHC breaker to proceed when only node-scoped cordon exists, got %v", reqs)
		}
	})

	t.Run("transient FAR 403 preserves FirstSeenLedger across outage so 1h escalation still fires", func(t *testing.T) {
		resetNHCMetrics(t)

		var escCount atomic.Int32
		escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			escCount.Add(1)
			w.WriteHeader(http.StatusAccepted)
		}))
		defer escSrv.Close()

		base := time.Date(2026, 12, 9, 20, 0, 0, 0, time.UTC)
		now := base
		var nowMu sync.Mutex
		pol := heal.NewPolicy()
		if err := pol.ConfigureEscalation(heal.EscalationConfig{
			WebhookURL: escSrv.URL,
			Now: func() time.Time {
				nowMu.Lock()
				defer nowMu.Unlock()
				return now
			},
		}); err != nil {
			t.Fatal(err)
		}

		cs := fake.NewSimpleClientset(makeWorkerWithReady("worker-unmapped", true, nil))
		tmpl := makeFARTemplate("medik8s", "datahub-tmpl", "fence_datahub", "missing-sec", map[string]any{}, map[string]any{}, nil)
		dyn := probetest.OpDyn(tmpl)

		var blockFAR atomic.Bool
		dyn.PrependReactor("list", "fenceagentsremediationtemplates", func(ktesting.Action) (bool, runtime.Object, error) {
			if blockFAR.Load() {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "fence-agents-remediation.medik8s.io", Resource: "fenceagentsremediationtemplates"}, "", nil)
			}
			return false, nil, nil
		})

		d := probetest.NewDeps(cs, dyn)
		d.Policy = pol
		probetest.FreezeNow(d, base)
		chk := newFenceReadinessGuardCheckWithFactory(d, &fenceReadinessGuard{
			newLister: func(string, map[string]string) (fenceprobe.StatusLister, error) {
				return &stubFenceLister{}, nil
			},
		})

		// T0: FirstSeenLedger stamped.
		_ = probetest.Drive(t, context.Background(), d, chk)

		// T+31m: transient 403 on FAR templates must NOT prune FirstSeenLedger!
		blockFAR.Store(true)
		nowMu.Lock()
		now = base.Add(31 * time.Minute)
		nowMu.Unlock()
		probetest.FreezeNow(d, base.Add(31*time.Minute))
		_ = probetest.Drive(t, context.Background(), d, chk)

		// T+62m: FAR recovered -> FirstSeenLedger age is 62m (>=1h), so escalation fires immediately!
		blockFAR.Store(false)
		nowMu.Lock()
		now = base.Add(62 * time.Minute)
		nowMu.Unlock()
		probetest.FreezeNow(d, base.Add(62*time.Minute))
		_ = probetest.Drive(t, context.Background(), d, chk)
		pol.ShutdownEscalation(context.Background())

		if escCount.Load() == 0 {
			t.Fatal("expected escalation after T+62m (FirstSeenLedger must survive transient 403 at T+31m)")
		}
	})
}
