package heal

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestPolicyIsolationParallel(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	t.Run("isolated budget and dryrun", func(t *testing.T) {
		t.Parallel()
		pol := NewPolicy()
		pol.ConfigureBudget(1, time.Hour)
		var exhausted atomic.Int32
		pol.SetBudgetExhaustedHook(func() { exhausted.Add(1) })
		pol.ConfigureDryRun(false, map[string]bool{"iso-mod": true})

		cs := fake.NewSimpleClientset()
		dyn := planAwareDyn()
		// First grant succeeds.
		ok, unver := Allowed(t.Context(), logr.Discard(), GateOpts{
			CS:     cs,
			Dyn:    dyn,
			Key:    "k1",
			Now:    now,
			Policy: pol,
		})
		if !ok || unver {
			t.Fatalf("first Allowed = (%v, %v), want (true, false)", ok, unver)
		}
		// Second grant hits isolated budget; SkipBudget bypasses it.
		ok, unver = Allowed(t.Context(), logr.Discard(), GateOpts{
			CS:     cs,
			Dyn:    dyn,
			Key:    "k2",
			Now:    now,
			Policy: pol,
		})
		if ok || unver || exhausted.Load() != 1 {
			t.Fatalf("second Allowed = (%v, %v, exhausted=%d), want (false, false, 1)", ok, unver, exhausted.Load())
		}
		ok, unver = Allowed(t.Context(), logr.Discard(), GateOpts{
			SkipBudget: true,
			CS:         cs,
			Dyn:        dyn,
			Key:        "k3",
			Now:        now,
			Policy:     pol,
		})
		if !ok || unver {
			t.Fatalf("SkipBudget Allowed = (%v, %v), want (true, false)", ok, unver)
		}

		// Dry-run is isolated to pol; DefaultPolicy is untouched.
		ctx := WithModule(WithPolicy(t.Context(), pol), "iso-mod")
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "p1"}}
		executed, err := PatchObject(ctx, MutationOpts{
			CS:     cs,
			Obj:    pod,
			Action: "patch-pod",
			Now:    now,
			Policy: pol,
		}, func(pctx context.Context) error {
			t.Fatal("dry-run must suppress patchFn")
			return nil
		})
		if executed || err != nil {
			t.Fatalf("dry-run PatchObject = (%v, %v), want (false, nil)", executed, err)
		}
	})

	t.Run("isolated target breaker and flux conflict", func(t *testing.T) {
		t.Parallel()
		pol := NewPolicy()
		pol.ConfigureTargetBreaker(1, time.Hour)
		pol.ConfigureFluxConflictLoop(2, time.Hour)

		if ok, _ := pol.TryAcquireTarget("m", "t1", now); !ok {
			t.Fatal("first TryAcquireTarget should succeed")
		}
		if ok, reason := pol.TryAcquireTarget("m", "t1", now); ok || reason != ReasonTargetNonConvergentCircuitOpen {
			t.Fatalf("second TryAcquireTarget = (%v, %q), want open circuit", ok, reason)
		}
		pol.RefundTarget("m", "t1", now)
		if ok, _ := pol.TryAcquireTarget("m", "t1", now); !ok {
			t.Fatal("TryAcquireTarget after RefundTarget should succeed")
		}

		obj := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default",
				Name:      "cm1",
				ManagedFields: []metav1.ManagedFieldsEntry{{
					Manager: "kustomize-controller",
				}},
			},
		}
		if !pol.FluxPatchGate("cm", obj, "cm/default/cm1", now) {
			t.Fatal("first FluxPatchGate should pass")
		}
		if pol.FluxPatchGate("cm", obj, "cm/default/cm1", now) {
			t.Fatal("second FluxPatchGate at max=2 should deny")
		}
	})
}
