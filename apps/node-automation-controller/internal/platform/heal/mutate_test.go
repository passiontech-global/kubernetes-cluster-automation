// mutate_test.go — unit tests for heal.MutationOpts budget and
// per-target circuit-breaker refund semantics in PatchObject, DeleteObject,
// and CreateObject.
package heal

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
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
		if !budgetGate(now) {
			t.Fatal("failed to acquire initial budget grant")
		}
		if ok, reason := TryAcquireTarget(mod, targetKey, now); !ok {
			t.Fatalf("failed to acquire initial target grant: %s", reason)
		}
	}

	assertBothRefunded := func(t *testing.T) {
		t.Helper()
		if !budgetGate(now) {
			t.Fatal("budget grant was not refunded")
		}
		if ok, reason := TryAcquireTarget(mod, targetKey, now); !ok {
			t.Fatalf("target breaker grant was not refunded: %s", reason)
		}
	}

	assertNeitherRefunded := func(t *testing.T) {
		t.Helper()
		if budgetGate(now) {
			t.Fatal("budget grant was unexpectedly refunded")
		}
		if ok, _ := TryAcquireTarget(mod, targetKey, now); ok {
			t.Fatal("target breaker grant was unexpectedly refunded")
		}
	}

	t.Run("dry-run suppression refunds budget and target breaker", func(t *testing.T) {
		setupGates(t)
		ConfigureDryRun(false, map[string]bool{mod: true})
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web", UID: "u1"}}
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
		if budgetGate(now) {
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
