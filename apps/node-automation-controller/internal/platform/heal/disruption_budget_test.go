package heal

import (
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestGlobalDisruptionBudgetObserveOnlyAndEnforceAndTier0Exempt(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	// 1. Default observe-only: records trip & invokes hook, still allows mutation.
	polObs := NewPolicy()
	cfg := DefaultGlobalDisruptionBudgetConfig()
	cfg.MaxMutations = 3
	cfg.Enforce = false
	polObs.ConfigureGlobalDisruptionBudget(cfg)

	var trips int
	var clears int
	polObs.SetGlobalDisruptionBudgetHook(func(sig GlobalDisruptionBudgetSignal) {
		if sig.Exhausted {
			trips++
		} else {
			clears++
		}
	})

	ctx := WithModule(t.Context(), "test-mod")
	for i := range 3 {
		if !polObs.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "test-mod", "ns/p", now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("mutation %d unexpectedly denied in observe-only", i)
		}
	}
	// 4th mutation exceeds cap 3 -> trips hook, still allows because Enforce=false.
	if !polObs.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "test-mod", "ns/p4", now.Add(4*time.Second)) {
		t.Fatal("observe-only must not deny mutation")
	}
	if trips != 1 {
		t.Fatalf("expected 1 trip signal, got %d", trips)
	}
	if exhausted, _ := polObs.GlobalDisruptionBudgetStatus(now.Add(5 * time.Second)); !exhausted {
		t.Fatal("expected budget status exhausted during cool-off")
	}
	// After 15m cool-off -> clears!
	if exhausted, _ := polObs.GlobalDisruptionBudgetStatus(now.Add(16 * time.Minute)); exhausted {
		t.Fatal("expected budget status cleared after cool-off")
	}
	if clears != 1 {
		t.Fatalf("expected 1 clear signal, got %d", clears)
	}

	// 2. Enforce mode: blocks Tier-1/2 on budget exhaustion, exempts Tier-0 emergency!
	polEnf := NewPolicy()
	cfgEnf := DefaultGlobalDisruptionBudgetConfig()
	cfgEnf.MaxMutations = 2
	cfgEnf.Enforce = true
	polEnf.ConfigureGlobalDisruptionBudget(cfgEnf)

	if !polEnf.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "m", "t1", now) {
		t.Fatal("1st mutation must proceed")
	}
	if !polEnf.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "m", "t2", now.Add(time.Second)) {
		t.Fatal("2nd mutation must proceed")
	}
	if polEnf.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "m", "t3", now.Add(2*time.Second)) {
		t.Fatal("3rd Tier-1/2 mutation must be blocked in enforce mode")
	}
	// Tier-0 emergency bypasses the disruption budget even while exhausted.
	if !polEnf.CheckGlobalDisruptionBudget(WithTier0Emergency(ctx), DisruptionKindWorkload, "webhook-breaker", "wh", now.Add(3*time.Second)) {
		t.Fatal("Tier-0 emergency mutation must bypass disruption budget")
	}

	// 3. Cordon budget = max(2, 5% Ready workers): 60 ready workers => 3 cordons allowed.
	polCordon := NewPolicy()
	cfgCordon := DefaultGlobalDisruptionBudgetConfig()
	cfgCordon.Enforce = true
	polCordon.ConfigureGlobalDisruptionBudget(cfgCordon)
	nodes := make([]corev1.Node, 60)
	for i := range nodes {
		nodes[i] = corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w-" + string(rune('a'+i%26)) + string(rune('0'+i/26))},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		}
	}
	polCordon.ObserveClusterNodes(nodes, now)
	for i := range 3 {
		if !polCordon.CheckGlobalDisruptionBudget(ctx, DisruptionKindNodeCordon, "m", "w", now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("cordon %d of 3 (5%% of 60) must be allowed", i+1)
		}
	}
	if polCordon.CheckGlobalDisruptionBudget(ctx, DisruptionKindNodeCordon, "m", "w4", now.Add(4*time.Second)) {
		t.Fatal("4th cordon must be blocked when 5% of 60 Ready workers = 3")
	}
}

func TestCrossControllerManagedFieldsRevertWar(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	pol := NewPolicy()
	cfg := DefaultGlobalDisruptionBudgetConfig()
	cfg.Enforce = true
	pol.ConfigureGlobalDisruptionBudget(cfg)

	var seenMgr string
	pol.SetCrossControllerOscillationHook(func(sig CrossControllerOscillationSignal) {
		seenMgr = sig.Manager
	})

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "api",
			UID:       "uid-api-1",
		},
	}
	pol.RecordDisruptionObjectMutation(dep, "deployment/apps/api", now)

	// External controller (karpenter / kustomize-controller) writes 2m AFTER our mutation.
	revertTime := metav1.NewTime(now.Add(2 * time.Minute))
	dep.ManagedFields = []metav1.ManagedFieldsEntry{
		{Manager: "kustomize-controller", Time: &revertTime},
	}

	if pol.CheckExternalRevertWar(WithModule(t.Context(), "test-mod"), nil, dep, "deployment/apps/api", now.Add(3*time.Minute)) {
		t.Fatal("expected revert war to be blocked in enforce mode")
	}
	if seenMgr != "kustomize-controller" {
		t.Fatalf("oscillation hook manager = %q, want kustomize-controller", seenMgr)
	}
}
