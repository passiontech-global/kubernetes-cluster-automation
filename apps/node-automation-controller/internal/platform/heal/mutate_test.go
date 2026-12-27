// mutate_test.go — unit tests for heal.MutationOpts budget and
// per-target circuit-breaker refund semantics in PatchObject, DeleteObject,
// and CreateObject.
package heal

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
)

func resetMutationTestState(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		ConfigureDryRun(false, nil)
		SetDryRunHook(nil)
		SetDryRunEventCS(nil)
		ConfigureBudget(0, 0)
		ConfigureTargetBreaker(0, 0)
		ConfigureFluxConflictLoop(0, 0)
	})
}

func TestRunMutationRefundsBudgetAndTargetBreaker(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	const mod = "test-mod"
	const targetKey = "apps/web"

	setupGates := func(t *testing.T) {
		t.Helper()
		resetMutationTestState(t)
		ConfigureDryRun(false, nil)
		ConfigureBudget(1, time.Minute)
		ConfigureTargetBreaker(1, time.Hour)
		ConfigureFluxConflictLoop(2, 10*time.Minute)
		if !defaultPolicy.budgetGate(now) {
			t.Fatal("failed to acquire initial budget grant")
		}
		if ok, reason := TryAcquireTarget(mod, targetKey, now); !ok {
			t.Fatalf("failed to acquire initial target grant: %s", reason)
		}
	}

	assertBothRefunded := func(t *testing.T) {
		t.Helper()
		if !defaultPolicy.budgetGate(now) {
			t.Fatal("budget grant was not refunded")
		}
		if ok, reason := TryAcquireTarget(mod, targetKey, now); !ok {
			t.Fatalf("target breaker grant was not refunded: %s", reason)
		}
	}

	assertNeitherRefunded := func(t *testing.T) {
		t.Helper()
		if defaultPolicy.budgetGate(now) {
			t.Fatal("budget grant was unexpectedly refunded")
		}
		if ok, _ := TryAcquireTarget(mod, targetKey, now); ok {
			t.Fatal("target breaker grant was unexpectedly refunded")
		}
	}

	t.Run("per-object dry-run suppression refunds budget and target breaker", func(t *testing.T) {
		setupGates(t)
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace:   "apps",
			Name:        "web",
			UID:         "u1",
			Annotations: map[string]string{kube.AnnoSelfHeal: SelfHealModeAudit},
		}}
		cs := fake.NewSimpleClientset(pod)
		ctx := WithModule(t.Context(), mod)

		called := false
		executed, err := PatchObject(ctx, MutationOpts{
			CS:            cs,
			Obj:           pod,
			Action:        "patch-pod",
			Now:           now,
			BudgetGranted: true,
			TargetModule:  mod,
			TargetKey:     targetKey,
		}, func(context.Context) error {
			called = true
			return nil
		})
		if err != nil || executed || called {
			t.Fatalf("PatchObject = (%v, %v), called=%v, want (false, nil), called=false", executed, err, called)
		}
		assertBothRefunded(t)
	})

	t.Run("FluxPatchGate deferral refunds budget and target breaker", func(t *testing.T) {
		setupGates(t)
		dep := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "web",
				UID:       "u2",
				ManagedFields: []metav1.ManagedFieldsEntry{
					{Manager: "kustomize-controller", Operation: "Update"},
				},
			},
		}
		cs := fake.NewSimpleClientset(dep)
		// Trip the Flux conflict loop gate (limit=1).
		if !FluxPatchGate("pod", dep, targetKey, now.Add(-time.Minute)) {
			t.Fatal("priming FluxPatchGate unexpectedly failed")
		}

		called := false
		executed, err := DeleteObject(t.Context(), MutationOpts{
			CS:            cs,
			Obj:           dep,
			Action:        "delete-pod",
			Now:           now,
			BudgetGranted: true,
			FluxKind:      "pod",
			FluxKey:       targetKey,
			TargetModule:  mod,
			TargetKey:     targetKey,
		}, func(context.Context) error {
			called = true
			return nil
		})
		if err != nil || executed || called {
			t.Fatalf("DeleteObject = (%v, %v), called=%v, want (false, nil), called=false", executed, err, called)
		}
		assertBothRefunded(t)
	})

	gr := schema.GroupResource{Group: "", Resource: "pods"}
	nonExecErrs := []struct {
		name string
		err  error
	}{
		{"403 Forbidden", apierrors.NewForbidden(gr, "web", errors.New("denied"))},
		{"404 NotFound", apierrors.NewNotFound(gr, "web")},
		{"409 Conflict", apierrors.NewConflict(gr, "web", errors.New("rv mismatch"))},
		{"409 AlreadyExists", apierrors.NewAlreadyExists(gr, "web")},
	}
	for _, tc := range nonExecErrs {
		t.Run("non-executed error "+tc.name+" refunds budget and target breaker", func(t *testing.T) {
			setupGates(t)
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web", UID: "u3"}}
			executed, err := CreateObject(t.Context(), MutationOpts{
				CS:            fake.NewSimpleClientset(),
				Obj:           pod,
				Action:        "create-pod",
				Now:           now,
				BudgetGranted: true,
				TargetModule:  mod,
				TargetKey:     targetKey,
			}, func(context.Context) error {
				return tc.err
			})
			if executed || !errors.Is(err, tc.err) {
				t.Fatalf("CreateObject = (%v, %v), want (false, %v)", executed, err, tc.err)
			}
			assertBothRefunded(t)
		})
	}

	t.Run("target breaker refunds even when BudgetGranted is false", func(t *testing.T) {
		setupGates(t)
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web", UID: "u4"}}
		errConflict := apierrors.NewConflict(gr, "web", errors.New("rv"))
		executed, err := PatchObject(t.Context(), MutationOpts{
			CS:            fake.NewSimpleClientset(),
			Obj:           pod,
			Action:        "patch-pod",
			Now:           now,
			BudgetGranted: false,
			TargetModule:  mod,
			TargetKey:     targetKey,
		}, func(context.Context) error {
			return errConflict
		})
		if executed || !errors.Is(err, errConflict) {
			t.Fatalf("PatchObject = (%v, %v), want (false, %v)", executed, err, errConflict)
		}
		if defaultPolicy.budgetGate(now) {
			t.Fatal("budget grant must not be refunded when BudgetGranted=false")
		}
		if ok, reason := TryAcquireTarget(mod, targetKey, now); !ok {
			t.Fatalf("target breaker grant should have been refunded: %s", reason)
		}
	})

	t.Run("transient 500 error keeps budget and target grants spent", func(t *testing.T) {
		setupGates(t)
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web", UID: "u5"}}
		errInternal := apierrors.NewInternalError(errors.New("apiserver down"))
		executed, err := PatchObject(t.Context(), MutationOpts{
			CS:            fake.NewSimpleClientset(),
			Obj:           pod,
			Action:        "patch-pod",
			Now:           now,
			BudgetGranted: true,
			TargetModule:  mod,
			TargetKey:     targetKey,
		}, func(context.Context) error {
			return errInternal
		})
		if executed || !errors.Is(err, errInternal) {
			t.Fatalf("PatchObject = (%v, %v), want (false, %v)", executed, err, errInternal)
		}
		assertNeitherRefunded(t)
	})

	t.Run("executed mutation keeps budget and target grants spent", func(t *testing.T) {
		setupGates(t)
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web", UID: "u6"}}
		executed, err := PatchObject(t.Context(), MutationOpts{
			CS:            fake.NewSimpleClientset(),
			Obj:           pod,
			Action:        "patch-pod",
			Now:           now,
			BudgetGranted: true,
			TargetModule:  mod,
			TargetKey:     targetKey,
		}, func(context.Context) error {
			return nil
		})
		if !executed || err != nil {
			t.Fatalf("PatchObject = (%v, %v), want (true, nil)", executed, err)
		}
		assertNeitherRefunded(t)
	})
}

func TestWorkloadPatchAndStamp(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	mod := "workload-patch-test"
	targetKey := "apps/Deployment/web"

	setupGates := func(t *testing.T) {
		t.Helper()
		resetMutationTestState(t)
		ConfigureDryRun(false, nil)
		ConfigureBudget(1, time.Minute)
		ConfigureTargetBreaker(1, time.Hour)
		ConfigureFluxConflictLoop(2, 10*time.Minute)
	}

	t.Run("patches, records anno locally, stamps RAM and persisted", func(t *testing.T) {
		setupGates(t)
		var heals state.CooldownSet
		dep := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web", UID: "u1"}}
		sctx := kube.WithSweepOverlay(t.Context())
		if !defaultPolicy.budgetGate(now) {
			t.Fatal("budgetGate")
		}
		res := WorkloadPatchAndStamp(sctx, WorkloadPatchOpts{
			CS:              fake.NewSimpleClientset(),
			Obj:             dep,
			Kind:            "Deployment",
			WorkloadKey:     "apps/Deployment/web",
			FluxGateKey:     "flux/web",
			BudgetGranted:   true,
			Now:             now,
			PatchFn:         func(context.Context) error { return nil },
			RecordAnnoPatch: true,
			RecordPayload:   []byte(`{"metadata":{"annotations":{"custom/a":"1"}}}`),
			Heals:           &heals,
			HealKey:         "web",
			StampAnno:       "passiontech.dev/last-heal",
			StampFn:         func(context.Context, []byte) error { return nil },
		})
		if !res.Patched || !res.Attempted || res.Err != nil || res.StampErr != nil {
			t.Fatalf("unexpected res = %+v", res)
		}
		if !heals.CooledDown("web", time.Minute, now) {
			t.Fatal("expected in-RAM cooldown stamped")
		}
		if got := kube.EffectiveAnno(sctx, dep, "custom/a"); got != "1" {
			t.Fatalf("EffectiveAnno(custom/a) = %q, want 1", got)
		}
		if got := kube.EffectiveAnno(sctx, dep, "passiontech.dev/last-heal"); got == "" {
			t.Fatal("expected persisted stamp recorded in sweep overlay")
		}
	})

	t.Run("stamp error still stamps RAM ledger and reports Patched=true", func(t *testing.T) {
		setupGates(t)
		var heals state.CooldownSet
		dep := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web2", UID: "u2"}}
		stampBoom := errors.New("stamp failed")
		res := WorkloadPatchAndStamp(t.Context(), WorkloadPatchOpts{
			CS:        fake.NewSimpleClientset(),
			Obj:       dep,
			Kind:      "Deployment",
			Now:       now,
			PatchFn:   func(context.Context) error { return nil },
			Heals:     &heals,
			HealKey:   "web2",
			StampAnno: "passiontech.dev/last-heal",
			StampFn:   func(context.Context, []byte) error { return stampBoom },
		})
		if !res.Patched || !res.Attempted || res.Err != nil || !errors.Is(res.StampErr, stampBoom) {
			t.Fatalf("unexpected res = %+v", res)
		}
		if !heals.CooledDown("web2", time.Minute, now) {
			t.Fatal("in-RAM cooldown must be stamped even when StampFn fails")
		}
	})

	t.Run("workload key contention skips patch and refunds grants", func(t *testing.T) {
		setupGates(t)
		dep := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web3", UID: "u3"}}
		sctx := kube.WithSweepOverlay(t.Context())
		if !kube.TryReserveWorkloadKey(sctx, "apps/Deployment/web3") {
			t.Fatal("pre-reserve failed")
		}
		if !defaultPolicy.budgetGate(now) {
			t.Fatal("budgetGate")
		}
		if ok, reason := TryAcquireTarget(mod, targetKey, now); !ok {
			t.Fatalf("TryAcquireTarget: %s", reason)
		}
		called := false
		res := WorkloadPatchAndStamp(sctx, WorkloadPatchOpts{
			CS:            fake.NewSimpleClientset(),
			Obj:           dep,
			Kind:          "Deployment",
			WorkloadKey:   "apps/Deployment/web3",
			BudgetGranted: true,
			TargetModule:  mod,
			TargetKey:     targetKey,
			Now:           now,
			PatchFn:       func(context.Context) error { called = true; return nil },
		})
		if called || res.Patched || res.Attempted || res.SkipReason != "workload_key" {
			t.Fatalf("unexpected res = %+v (called=%v)", res, called)
		}
		if !defaultPolicy.budgetGate(now) {
			t.Fatal("expected budget grant refunded")
		}
		if ok, reason := TryAcquireTarget(mod, targetKey, now); !ok {
			t.Fatalf("expected target breaker refunded: %s", reason)
		}
	})

	t.Run("dry-run skips before FluxPatchGate so conflict ledger stays clean", func(t *testing.T) {
		setupGates(t)
		ConfigureDryRun(false, map[string]bool{mod: true})
		var conflicts int
		SetFluxConflictHook(func(FluxConflictSignal) { conflicts++ })
		dep := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "web-dry",
				UID:       "u-dry",
				ManagedFields: []metav1.ManagedFieldsEntry{
					{Manager: "helm-controller", Operation: "Update"},
				},
			},
		}
		ctx := WithModule(t.Context(), mod)
		for i := range 3 {
			res := WorkloadPatchAndStamp(ctx, WorkloadPatchOpts{
				CS:          fake.NewSimpleClientset(dep),
				Obj:         dep,
				Kind:        "Deployment",
				FluxGateKey: "apps/Deployment/web-dry",
				Now:         now.Add(time.Duration(i) * time.Minute),
				PatchFn:     func(context.Context) error { t.Fatal("PatchFn called in dry-run"); return nil },
			})
			if res.SkipReason != "dry_run" || res.Patched || res.Attempted {
				t.Fatalf("iter %d res = %+v, want SkipReason=dry_run", i, res)
			}
		}
		if conflicts != 0 {
			t.Fatalf("FluxConflictHook fired %d times under dry-run, want 0", conflicts)
		}
		// Disabling dry-run must allow the first real patch without poisoned Flux history.
		ConfigureDryRun(false, nil)
		res := WorkloadPatchAndStamp(ctx, WorkloadPatchOpts{
			CS:          fake.NewSimpleClientset(dep),
			Obj:         dep,
			Kind:        "Deployment",
			FluxGateKey: "apps/Deployment/web-dry",
			Now:         now.Add(4 * time.Minute),
			PatchFn:     func(context.Context) error { return nil },
		})
		if !res.Patched || res.Err != nil {
			t.Fatalf("post-dry-run res = %+v, want Patched=true", res)
		}
	})

	t.Run("revert-war skip propagates SkipReason revert_war", func(t *testing.T) {
		pol := NewPolicy()
		pol.ConfigureGlobalDisruptionBudget(GlobalDisruptionBudgetConfig{
			Enabled:         true,
			Enforce:         true,
			MaxMutations:    10,
			Window:          15 * time.Minute,
			CoolOff:         15 * time.Minute,
			RevertWarWindow: 30 * time.Minute,
		})
		t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		extTime := metav1.NewTime(t0.Add(2 * time.Minute))
		dep := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "web-osc",
				UID:       "u-osc",
				ManagedFields: []metav1.ManagedFieldsEntry{
					{Manager: "helm-controller", Operation: "Update", Time: &extTime},
				},
			},
		}
		pol.RecordDisruptionObjectMutation(dep, "apps/Deployment/web-osc", t0)
		ctx := WithPolicy(WithModule(t.Context(), mod), pol)
		called := false
		res := WorkloadPatchAndStamp(ctx, WorkloadPatchOpts{
			CS:          fake.NewSimpleClientset(dep),
			Obj:         dep,
			Kind:        "Deployment",
			FluxGateKey: "apps/Deployment/web-osc",
			Now:         t0.Add(5 * time.Minute),
			Policy:      pol,
			PatchFn:     func(context.Context) error { called = true; return nil },
		})
		if called || res.Patched || res.Attempted || res.Err != nil || res.SkipReason != "revert_war" {
			t.Fatalf("revert-war res = %+v (called=%v), want SkipReason=revert_war", res, called)
		}
	})
}

func TestDryRunDoesNotConsumeOrOverRefundBudget(t *testing.T) {
	pol := NewPolicy()
	pol.ConfigureBudget(1, 10*time.Minute)
	pol.ConfigureGlobalDisruptionBudget(GlobalDisruptionBudgetConfig{
		Enabled:      true,
		Enforce:      true,
		MaxMutations: 1,
		Window:       15 * time.Minute,
		CoolOff:      15 * time.Minute,
	})
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	liveCtx := WithPolicy(WithModule(t.Context(), "live-mod"), pol)
	dryCtx := WithPolicy(WithModule(t.Context(), "dry-mod"), pol)
	pol.ConfigureDryRun(false, map[string]bool{"dry-mod": true})

	// 1. Live module consumes the single fleet + disruption budget slot at now.
	cs := fake.NewSimpleClientset()
	dyn := testhelp.NewDynamicClient()
	proceed, unverifiable := Allowed(liveCtx, logr.Discard(), GateOpts{
		Key:    "live/target",
		CS:     cs,
		Dyn:    dyn,
		Now:    now,
		Policy: pol,
	})
	if !proceed || unverifiable {
		t.Fatalf("live Allowed = (%v,%v), want (true,false)", proceed, unverifiable)
	}

	// 2. Dry-run module calls Allowed at the same timestamp: must proceed without
	// consuming fleet budget (already at 1/1) or failing on exhaustion.
	proceed, unverifiable = Allowed(dryCtx, logr.Discard(), GateOpts{
		Key:    "dry/target",
		CS:     cs,
		Dyn:    dyn,
		Now:    now,
		Policy: pol,
	})
	if !proceed || unverifiable {
		t.Fatalf("dry-run Allowed = (%v,%v), want (true,false)", proceed, unverifiable)
	}

	// 3. Dry-run PatchObject is suppressed and must NOT refund the live module's
	// fleet or disruption budget slot at the same timestamp.
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "p1", UID: "u1"}}
	executed, err := PatchObject(dryCtx, MutationOpts{
		CS:            fake.NewSimpleClientset(pod),
		Obj:           pod,
		Action:        "patch-pod",
		Now:           now,
		BudgetGranted: true,
		Policy:        pol,
	}, func(context.Context) error {
		t.Fatal("PatchFn must not run in dry-run")
		return nil
	})
	if executed || err != nil {
		t.Fatalf("dry-run PatchObject = (%v,%v), want (false,nil)", executed, err)
	}

	// 4. A second live module call at now must still see the fleet budget exhausted.
	proceed, _ = Allowed(liveCtx, logr.Discard(), GateOpts{
		Key:    "live/target2",
		CS:     cs,
		Dyn:    dyn,
		Now:    now,
		Policy: pol,
	})
	if proceed {
		t.Fatal("expected fleet budget to remain exhausted after dry-run suppression")
	}
}

func TestTaintActionDisruptionBucketAndFallbackRefund(t *testing.T) {
	pol := NewPolicy()
	pol.ConfigureBudget(10, 10*time.Minute)
	pol.ConfigureGlobalDisruptionBudget(GlobalDisruptionBudgetConfig{
		Enabled:        true,
		Enforce:        true,
		MaxMutations:   1,
		Window:         15 * time.Minute,
		CoolOff:        15 * time.Minute,
		CordonPct:      5,
		MinCordonFloor: 2,
	})
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	ctx := WithPolicy(WithModule(t.Context(), "taint-mod"), pol)

	// Case A: Allowed with taint Action charges cordonHits (not workloadHits),
	// and a 403 on PatchObject refunds cordonHits cleanly.
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w-1", UID: "uid-w1"}}
	cs := fake.NewSimpleClientset(node)
	dyn := testhelp.NewDynamicClient()
	proceed, _ := Allowed(ctx, logr.Discard(), GateOpts{
		Action: "taint-dark-node",
		Key:    "taint/w-1",
		CS:     cs,
		Dyn:    dyn,
		Now:    now,
		Policy: pol,
	})
	if !proceed {
		t.Fatal("expected taint Allowed to proceed")
	}
	// Workload bucket (max 1) must still be untouched.
	if allow, _ := pol.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "other", "w/1", now.Add(time.Second)); !allow {
		t.Fatal("expected workload bucket to remain untouched by taint Action")
	}
	// Refund via 403 on PatchObject clears the cordon hit.
	_, err := PatchObject(ctx, MutationOpts{
		CS:            cs,
		Obj:           node,
		Action:        "taint-dark-node",
		Now:           now,
		BudgetGranted: true,
		Policy:        pol,
	}, func(context.Context) error {
		return apierrors.NewForbidden(corev1.Resource("nodes"), "w-1", errors.New("rbac"))
	})
	if !apierrors.IsForbidden(err) {
		t.Fatalf("expected 403, got %v", err)
	}

	// Case B: Defensive fallback — even if a caller mis-tagged Allowed (empty Action ->
	// workloadHits) and passed a taint Action to PatchObject, refundMutationGrants
	// falls back to refundGlobalDisruptionAny so workloadHits does not leak.
	pol2 := NewPolicy()
	pol2.ConfigureBudget(10, 10*time.Minute)
	pol2.ConfigureGlobalDisruptionBudget(GlobalDisruptionBudgetConfig{
		Enabled:      true,
		Enforce:      true,
		MaxMutations: 1,
		Window:       15 * time.Minute,
		CoolOff:      15 * time.Minute,
	})
	ctx2 := WithPolicy(WithModule(t.Context(), "mismatch-mod"), pol2)
	proceed, _ = Allowed(ctx2, logr.Discard(), GateOpts{
		Key:    "mismatch/w-1",
		CS:     cs,
		Dyn:    dyn,
		Now:    now,
		Policy: pol2,
	})
	if !proceed {
		t.Fatal("expected Allowed to proceed")
	}
	_, _ = PatchObject(ctx2, MutationOpts{
		CS:            fake.NewSimpleClientset(node),
		Obj:           node,
		Action:        "taint-mismatch",
		Now:           now,
		BudgetGranted: true,
		Policy:        pol2,
	}, func(context.Context) error {
		return apierrors.NewForbidden(corev1.Resource("nodes"), "w-1", errors.New("rbac"))
	})
	// Workload bucket (max 1) must have been refunded via fallback, so another
	// workload hit succeeds without tripping the budget.
	if allow, _ := pol2.CheckGlobalDisruptionBudget(ctx2, DisruptionKindWorkload, "other", "w/2", now.Add(time.Second)); !allow {
		t.Fatal("expected fallback refund to clear leaked workload hit")
	}
}
