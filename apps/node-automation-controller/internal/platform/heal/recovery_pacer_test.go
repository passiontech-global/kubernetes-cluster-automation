package heal

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func TestRecoveryPacerSmallBatchImmediatePass(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	pacer := NewRecoveryPacer(RecoveryPacerConfig{
		Clock: func() time.Time { return now },
	})

	// 1 node out of 20 workers (5% <= 15%): immediate pass.
	res1 := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         []string{"w-02"},
		WorkerFleet:      20,
		ReadySchedulable: 19,
	})
	if res1.Paced || len(res1.Deferred) != 0 || !slices.Equal(res1.Allowed, []string{"w-02"}) {
		t.Fatalf("1-node recovery unexpected result: %+v", res1)
	}

	// 2 nodes out of 20 workers (10% <= 15%): immediate pass in deterministic order.
	res2 := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         []string{"w-10", "w-02"},
		WorkerFleet:      20,
		ReadySchedulable: 18,
	})
	if res2.Paced || len(res2.Deferred) != 0 || !slices.Equal(res2.Allowed, []string{"w-02", "w-10"}) {
		t.Fatalf("2-node recovery unexpected result: %+v", res2)
	}
}

func TestRecoveryPacerMultiNodeAlphabeticalWavePacing(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	pacer := NewRecoveryPacer(RecoveryPacerConfig{
		Clock: func() time.Time { return now },
	})

	// 20 workers -> waveSize = ceil(20 * 0.10) = 2 nodes per 5m wave.
	// 5 eligible nodes (25% >= 3 nodes) with 15/20 (75%) Ready schedulable.
	eligible := []string{"w-05", "w-01", "w-04", "w-02", "w-03"}

	// Wave 1 at t=0: w-01, w-02 allowed; w-03..w-05 deferred.
	res := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         eligible,
		WorkerFleet:      20,
		ReadySchedulable: 15,
	})
	if !res.Paced || res.EmergencyBypass || res.StormPaused {
		t.Fatalf("expected normal pacing, got %+v", res)
	}
	if !slices.Equal(res.Allowed, []string{"w-01", "w-02"}) {
		t.Fatalf("wave 1 allowed = %v, want [w-01 w-02]", res.Allowed)
	}
	if !slices.Equal(res.Deferred, []string{"w-03", "w-04", "w-05"}) {
		t.Fatalf("wave 1 deferred = %v, want [w-03 w-04 w-05]", res.Deferred)
	}

	// Retry at t=2m (<5m): w-02 failed to patch earlier so still in eligible;
	// w-02 is still allowed as part of wave 1, while w-03..w-05 remain deferred.
	now = now.Add(2 * time.Minute)
	resMid := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         []string{"w-02", "w-03", "w-04", "w-05"},
		WorkerFleet:      20,
		ReadySchedulable: 16,
	})
	if !slices.Equal(resMid.Allowed, []string{"w-02"}) {
		t.Fatalf("mid-wave retry allowed = %v, want [w-02]", resMid.Allowed)
	}
	if !slices.Equal(resMid.Deferred, []string{"w-03", "w-04", "w-05"}) {
		t.Fatalf("mid-wave deferred = %v, want [w-03 w-04 w-05]", resMid.Deferred)
	}

	// At t=4m59s with w-03..w-05 remaining: still inside wave 1 window -> all deferred.
	now = now.Add(2*time.Minute + 59*time.Second)
	resHold := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         []string{"w-03", "w-04", "w-05"},
		WorkerFleet:      20,
		ReadySchedulable: 17,
	})
	if len(resHold.Allowed) != 0 || !slices.Equal(resHold.Deferred, []string{"w-03", "w-04", "w-05"}) {
		t.Fatalf("before 5m wave boundary expected all deferred, got %+v", resHold)
	}

	// Wave 2 at t=5m: w-03, w-04 allowed; w-05 deferred.
	now = now.Add(time.Second)
	res2 := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         []string{"w-05", "w-03", "w-04"},
		WorkerFleet:      20,
		ReadySchedulable: 17,
	})
	if !slices.Equal(res2.Allowed, []string{"w-03", "w-04"}) || !slices.Equal(res2.Deferred, []string{"w-05"}) {
		t.Fatalf("wave 2 got %+v, want allowed=[w-03 w-04] deferred=[w-05]", res2)
	}

	// At t=6m, even though only 1 node (w-05) remains, wave 2 budget is spent so it waits until t=10m.
	now = now.Add(time.Minute)
	res2Hold := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         []string{"w-05"},
		WorkerFleet:      20,
		ReadySchedulable: 19,
	})
	if len(res2Hold.Allowed) != 0 || !slices.Equal(res2Hold.Deferred, []string{"w-05"}) {
		t.Fatalf("tail node inside active wave expected deferred, got %+v", res2Hold)
	}

	// Wave 3 at t=10m: w-05 allowed.
	now = now.Add(4 * time.Minute)
	res3 := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         []string{"w-05"},
		WorkerFleet:      20,
		ReadySchedulable: 19,
	})
	if !slices.Equal(res3.Allowed, []string{"w-05"}) || len(res3.Deferred) != 0 {
		t.Fatalf("wave 3 got %+v, want allowed=[w-05] deferred=[]", res3)
	}
}

func TestRecoveryPacerOverFifteenPercentThreshold(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	pacer := NewRecoveryPacer(RecoveryPacerConfig{
		Clock: func() time.Time { return now },
	})

	// 2 nodes out of 10 workers = 20% > 15% -> paced at ceil(10 * 0.10) = 1 per wave.
	res := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         []string{"w-02", "w-01"},
		WorkerFleet:      10,
		ReadySchedulable: 8,
	})
	if !res.Paced || !slices.Equal(res.Allowed, []string{"w-01"}) || !slices.Equal(res.Deferred, []string{"w-02"}) {
		t.Fatalf("expected >15%% 2/10 batch to pace 1 per wave, got %+v", res)
	}

	// 25 workers -> ceil(25 * 0.10) = 3; 30 workers -> exact ceil(30 * 0.10) = 3 (no float overshoot to 4).
	pacer30 := NewRecoveryPacer(RecoveryPacerConfig{Clock: func() time.Time { return now }})
	res30 := pacer30.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         []string{"n1", "n2", "n3", "n4", "n5"},
		WorkerFleet:      30,
		ReadySchedulable: 25,
	})
	if len(res30.Allowed) != 3 || len(res30.Deferred) != 2 {
		t.Fatalf("30-worker fleet ceil(30*0.10) want 3 allowed, 2 deferred; got %+v", res30)
	}
}

func TestRecoveryPacerStormSignalPause(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	var activeStorms []string
	pacer := NewRecoveryPacer(RecoveryPacerConfig{
		Clock:      func() time.Time { return now },
		StormCheck: func() []string { return activeStorms },
	})

	// Wave 1 succeeds with no storms.
	res1 := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         []string{"w-01", "w-02", "w-03", "w-04"},
		WorkerFleet:      20,
		ReadySchedulable: 16,
	})
	if !slices.Equal(res1.Allowed, []string{"w-01", "w-02"}) {
		t.Fatalf("wave 1 allowed = %v, want [w-01 w-02]", res1.Allowed)
	}

	// At t=5m, each storm signal pauses wave advancement.
	for _, sig := range []string{StormSignalAPIServerRelist, StormSignalImagePull, StormSignalCoreDNSForwardSat} {
		now = now.Add(5 * time.Minute)
		activeStorms = []string{sig}
		resPaused := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
			Eligible:         []string{"w-03", "w-04"},
			WorkerFleet:      20,
			ReadySchedulable: 18,
		})
		if !resPaused.StormPaused || len(resPaused.Allowed) != 0 || !slices.Equal(resPaused.Deferred, []string{"w-03", "w-04"}) {
			t.Fatalf("storm %s did not pause wave: %+v", sig, resPaused)
		}
	}

	// Once storms clear, next sweep advances wave 2 immediately.
	activeStorms = nil
	now = now.Add(5 * time.Minute)
	resResume := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         []string{"w-03", "w-04"},
		WorkerFleet:      20,
		ReadySchedulable: 18,
	})
	if resResume.StormPaused || !slices.Equal(resResume.Allowed, []string{"w-03", "w-04"}) {
		t.Fatalf("expected wave 2 after storm cleared, got %+v", resResume)
	}
}

func TestRecoveryPacerEmergencyCapacityBypass(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	pacer := NewRecoveryPacer(RecoveryPacerConfig{
		Clock:      func() time.Time { return now },
		StormCheck: func() []string { return []string{StormSignalAPIServerRelist} },
	})

	// Exactly 50% (10/20) does NOT bypass (<50% required).
	res50 := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         []string{"w-01", "w-02", "w-03", "w-04"},
		WorkerFleet:      20,
		ReadySchedulable: 10,
	})
	if res50.EmergencyBypass || !res50.StormPaused || len(res50.Allowed) != 0 {
		t.Fatalf("50%% Ready capacity must NOT trigger emergency bypass, got %+v", res50)
	}

	// 9/20 (45% < 50%): immediately bypasses BOTH wave pacing AND storm pause.
	res45 := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
		Eligible:         []string{"w-04", "w-01", "w-03", "w-02"},
		WorkerFleet:      20,
		ReadySchedulable: 9,
	})
	if !res45.EmergencyBypass || res45.Paced || len(res45.Deferred) != 0 {
		t.Fatalf("45%% Ready capacity must trigger emergency bypass, got %+v", res45)
	}
	if !slices.Equal(res45.Allowed, []string{"w-01", "w-02", "w-03", "w-04"}) {
		t.Fatalf("emergency bypass allowed = %v, want all sorted", res45.Allowed)
	}
}

func TestFleetCapacityFromNodesAndActiveStormSignals(t *testing.T) {
	nodes := []corev1.Node{
		{ObjectMeta: metav1.ObjectMeta{Name: "cp-1", Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "virt-1", Labels: map[string]string{"type": "virtual-kubelet"}}},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "w-ok"},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "w-cordoned"},
			Spec:       corev1.NodeSpec{Unschedulable: true},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "w-fenced"},
			Spec:       corev1.NodeSpec{Taints: []corev1.Taint{{Key: kube.TaintNodeOutOfService, Effect: corev1.TaintEffectNoExecute}}},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "w-down"},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}},
		},
	}
	fleet, readySched := FleetCapacityFromNodes(nodes)
	if fleet != 4 || readySched != 1 {
		t.Fatalf("FleetCapacityFromNodes = (%d, %d), want (4, 1)", fleet, readySched)
	}

	g := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_registry_pull_outage",
		Help: "test gauge",
	})
	// Register only if not already present (safe when multiple tests run).
	if err := ctrlmetrics.Registry.Register(g); err == nil {
		t.Cleanup(func() { ctrlmetrics.Registry.Unregister(g) })
		g.Set(1)
		got := ActiveStormSignals()
		if !slices.Contains(got, StormSignalImagePull) {
			t.Fatalf("expected %s in ActiveStormSignals, got %v", StormSignalImagePull, got)
		}
		g.Set(0)
		if gotAfter := ActiveStormSignals(); slices.Contains(gotAfter, StormSignalImagePull) {
			t.Fatalf("expected %s cleared after gauge=0, got %v", StormSignalImagePull, gotAfter)
		}
	}
}

func TestRecoveryPacerConcurrentAccess(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	pacer := NewRecoveryPacer(RecoveryPacerConfig{
		Clock: func() time.Time { return now },
	})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 10 {
				res := pacer.Plan(context.Background(), logr.Discard(), RecoveryPaceInput{
					Eligible:         []string{"w-01", "w-02", "w-03", "w-04"},
					WorkerFleet:      20,
					ReadySchedulable: 16,
				})
				if len(res.Allowed)+len(res.Deferred) != 4 {
					t.Errorf("unexpected partition: %+v", res)
				}
			}
		})
	}
	wg.Wait()
}
