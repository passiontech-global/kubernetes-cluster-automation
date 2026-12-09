// allowed_persisted_test.go — AllowedVPersisted's gate folding: the
// persisted stamp defers before the mutex is ever read (a nil dyn
// client would make the mutex unverifiable, so (false,false) proves
// the early exit), the nil-object fold collapses to plain AllowedV
// verdicts, and the clear path reaches the mutex and proceeds.
package heal

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
)

func allowedPersistedObj() *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Name: "target", Annotations: map[string]string{
			"passiontech.dev/last-heal": time.Now().
				Add(-time.Minute).UTC().Format(time.RFC3339),
		}},
		Data: map[string]string{"k": "v"},
	}
}

// A fresh persisted stamp defers the heal WITHOUT evaluating the
// maintenance mutex — dyn stays nil on purpose: reaching AllowedV's
// mutex would return unverifiable=true, so (false,false) is only
// reachable through the early exit.
func TestAllowedVPersistedStampDefersBeforeMutex(t *testing.T) {
	now := time.Now()
	obj := allowedPersistedObj()
	var ledger state.CooldownSet

	proceed, unverifiable := Allowed(t.Context(), logr.Discard(), GateOpts{Obj: obj, AnnoKey: "passiontech.dev/last-heal", Verdict: nil, CS: fake.NewSimpleClientset(), Dyn: nil, Heals: &ledger, Key: "k", Cooldown: time.Hour, Now: now})
	if proceed || unverifiable {
		t.Fatalf("AllowedVPersisted = (%v,%v), want (false,false)",
			proceed, unverifiable)
	}
}

// The in-RAM half still defers on its own (the wider-of-two contract
// carries through): warm ledger, expired annotation.
func TestAllowedVPersistedLedgerHalfDefers(t *testing.T) {
	now := time.Now()
	obj := allowedPersistedObj()
	obj.Annotations["passiontech.dev/last-heal"] =
		now.Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	var ledger state.CooldownSet
	ledger.Stamp("k", now.Add(-time.Minute))

	proceed, unverifiable := Allowed(t.Context(), logr.Discard(), GateOpts{Obj: obj, AnnoKey: "passiontech.dev/last-heal", Verdict: nil, CS: fake.NewSimpleClientset(), Dyn: nil, Heals: &ledger, Key: "k", Cooldown: time.Hour, Now: now})
	if proceed || unverifiable {
		t.Fatalf("AllowedVPersisted = (%v,%v), want (false,false)",
			proceed, unverifiable)
	}
}

// A nil obj collapses to plain AllowedV: the ledger-only cooldown
// defers exactly like AllowedV's cooled path, and with a clear
// ledger the mutex evaluates — here nil dyn makes it unverifiable,
// AllowedV's documented fail-closed verdict.
func TestAllowedVPersistedNilObjFoldsToAllowedV(t *testing.T) {
	now := time.Now()
	cs := fake.NewSimpleClientset()

	var cooled state.CooldownSet
	cooled.Stamp("k", now.Add(-time.Minute))
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Obj: nil, AnnoKey: "passiontech.dev/last-heal", Verdict: nil, CS: cs, Dyn: nil, Heals: &cooled, Key: "k", Cooldown: time.Hour, Now: now}); proceed || unver {
		t.Fatalf("cooled ledger via nil obj = (%v,%v), want (false,false)",
			proceed, unver)
	}
	// An empty annoKey is the same fold — nothing to read off the
	// object — even with the object present.
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Obj: allowedPersistedObj(), AnnoKey: "", Verdict: nil, CS: cs, Dyn: nil, Heals: &cooled, Key: "k", Cooldown: time.Hour, Now: now}); proceed || unver {
		t.Fatalf("empty annoKey = (%v,%v), want (false,false)",
			proceed, unver)
	}
	// Clear ledger: the gate falls through to the mutex, whose nil
	// dyn evaluation is unverifiable — the AllowedV verdict pair.
	var fresh state.CooldownSet
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Obj: nil, AnnoKey: "passiontech.dev/last-heal", Verdict: nil, CS: cs, Dyn: nil, Heals: &fresh, Key: "k", Cooldown: time.Hour, Now: now}); proceed || !unver {
		t.Fatalf("clear ledger via nil obj = (%v,%v), want (false,true)",
			proceed, unver)
	}
}

// All gates clear (fresh stamp long expired, no maintenance signals
// in the fakes) — the heal proceeds and the verdict memoizes like
// AllowedV's.
func TestAllowedVPersistedClearGateProceeds(t *testing.T) {
	now := time.Now()
	obj := allowedPersistedObj()
	obj.Annotations["passiontech.dev/last-heal"] =
		now.Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	var ledger state.CooldownSet

	proceed, unverifiable := Allowed(t.Context(), logr.Discard(), GateOpts{Obj: obj, AnnoKey: "passiontech.dev/last-heal", Verdict: &maintenance.Verdict{}, CS: fake.NewSimpleClientset(), Dyn: testhelp.NewDynamicClient(), Heals: &ledger, Key: "k", Cooldown: time.Hour, Now: now})
	if !proceed || unverifiable {
		t.Fatalf("AllowedVPersisted = (%v,%v), want (true,false)",
			proceed, unverifiable)
	}
}

func TestAllowedOnNodePersistedAndUpgradeOnlyPersisted(t *testing.T) {
	now := time.Now()
	obj := allowedPersistedObj()
	obj.Annotations["passiontech.dev/last-heal"] =
		now.Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	var ledger state.CooldownSet

	// Inside persisted cooldown -> blocked without calling maintenance check.
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeNode, NodeName: "node-1", Obj: obj, AnnoKey: "passiontech.dev/last-heal", Verdict: &maintenance.Verdict{}, CS: fake.NewSimpleClientset(), Dyn: nil, Heals: &ledger, Key: "k", Cooldown: time.Hour, Now: now}); proceed || unver {
		t.Fatalf("AllowedOnNodePersisted inside cooldown = (%v,%v), want (false,false)", proceed, unver)
	}
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeClusterWideOnly, SkipBudget: true, Obj: obj, AnnoKey: "passiontech.dev/last-heal", Verdict: &maintenance.Verdict{}, CS: fake.NewSimpleClientset(), Dyn: nil, Heals: &ledger, Key: "k", Cooldown: time.Hour, Now: now}); proceed || unver {
		t.Fatalf("AllowedUpgradeOnlyPersisted inside cooldown = (%v,%v), want (false,false)", proceed, unver)
	}

	// Expired persisted stamp -> falls through to AllowedOnNode / AllowedUpgradeOnly.
	obj.Annotations["passiontech.dev/last-heal"] =
		now.Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeNode, NodeName: "node-1", Obj: obj, AnnoKey: "passiontech.dev/last-heal", Verdict: &maintenance.Verdict{}, CS: fake.NewSimpleClientset(), Dyn: testhelp.NewDynamicClient(), Heals: &ledger, Key: "k", Cooldown: time.Hour, Now: now}); !proceed || unver {
		t.Fatalf("AllowedOnNodePersisted expired = (%v,%v), want (true,false)", proceed, unver)
	}
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeClusterWideOnly, SkipBudget: true, Obj: obj, AnnoKey: "passiontech.dev/last-heal", Verdict: &maintenance.Verdict{}, CS: fake.NewSimpleClientset(), Dyn: testhelp.NewDynamicClient(), Heals: &ledger, Key: "k", Cooldown: time.Hour, Now: now}); !proceed || unver {
		t.Fatalf("AllowedUpgradeOnlyPersisted expired = (%v,%v), want (true,false)", proceed, unver)
	}
}

// When obj == nil or annoKey == "", AllowedOnNodePersisted and
// AllowedUpgradeOnlyPersisted must still enforce the in-RAM heals
// cooldown before consulting the maintenance mutex.
func TestAllowedOnNodeAndUpgradeOnlyPersistedNilObjEnforcesHeals(t *testing.T) {
	now := time.Now()
	cs := fake.NewSimpleClientset()
	obj := allowedPersistedObj()
	obj.Annotations["passiontech.dev/last-heal"] =
		now.Add(-2 * time.Hour).UTC().Format(time.RFC3339)

	var warm state.CooldownSet
	warm.Stamp("k", now.Add(-time.Minute))

	// Warm heals + obj == nil -> (false, false) even with dyn == nil.
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeNode, NodeName: "node-1", Obj: nil, AnnoKey: "passiontech.dev/last-heal", Verdict: nil, CS: cs, Dyn: nil, Heals: &warm, Key: "k", Cooldown: time.Hour, Now: now}); proceed || unver {
		t.Fatalf("AllowedOnNodePersisted(nil obj, warm) = (%v,%v), want (false,false)", proceed, unver)
	}
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeClusterWideOnly, SkipBudget: true, Obj: nil, AnnoKey: "passiontech.dev/last-heal", Verdict: nil, CS: cs, Dyn: nil, Heals: &warm, Key: "k", Cooldown: time.Hour, Now: now}); proceed || unver {
		t.Fatalf("AllowedUpgradeOnlyPersisted(nil obj, warm) = (%v,%v), want (false,false)", proceed, unver)
	}

	// Warm heals + empty annoKey with non-nil obj -> (false, false).
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeNode, NodeName: "node-1", Obj: obj, AnnoKey: "", Verdict: nil, CS: cs, Dyn: nil, Heals: &warm, Key: "k", Cooldown: time.Hour, Now: now}); proceed || unver {
		t.Fatalf("AllowedOnNodePersisted(empty annoKey, warm) = (%v,%v), want (false,false)", proceed, unver)
	}
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeClusterWideOnly, SkipBudget: true, Obj: obj, AnnoKey: "", Verdict: nil, CS: cs, Dyn: nil, Heals: &warm, Key: "k", Cooldown: time.Hour, Now: now}); proceed || unver {
		t.Fatalf("AllowedUpgradeOnlyPersisted(empty annoKey, warm) = (%v,%v), want (false,false)", proceed, unver)
	}

	// Warm heals + expired annotation -> (false, false).
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeNode, NodeName: "node-1", Obj: obj, AnnoKey: "passiontech.dev/last-heal", Verdict: nil, CS: cs, Dyn: nil, Heals: &warm, Key: "k", Cooldown: time.Hour, Now: now}); proceed || unver {
		t.Fatalf("AllowedOnNodePersisted(warm + expired anno) = (%v,%v), want (false,false)", proceed, unver)
	}
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeClusterWideOnly, SkipBudget: true, Obj: obj, AnnoKey: "passiontech.dev/last-heal", Verdict: nil, CS: cs, Dyn: nil, Heals: &warm, Key: "k", Cooldown: time.Hour, Now: now}); proceed || unver {
		t.Fatalf("AllowedUpgradeOnlyPersisted(warm + expired anno) = (%v,%v), want (false,false)", proceed, unver)
	}

	// Clear heals + obj == nil -> reaches mutex: dyn==nil -> (false,true),
	// clear dyn -> (true,false).
	var clear state.CooldownSet
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeNode, NodeName: "node-1", Obj: nil, AnnoKey: "passiontech.dev/last-heal", Verdict: nil, CS: cs, Dyn: nil, Heals: &clear, Key: "k", Cooldown: time.Hour, Now: now}); proceed || !unver {
		t.Fatalf("AllowedOnNodePersisted(nil obj, clear, nil dyn) = (%v,%v), want (false,true)", proceed, unver)
	}
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeClusterWideOnly, SkipBudget: true, Obj: nil, AnnoKey: "passiontech.dev/last-heal", Verdict: nil, CS: cs, Dyn: nil, Heals: &clear, Key: "k", Cooldown: time.Hour, Now: now}); proceed || !unver {
		t.Fatalf("AllowedUpgradeOnlyPersisted(nil obj, clear, nil dyn) = (%v,%v), want (false,true)", proceed, unver)
	}

	dyn := testhelp.NewDynamicClient()
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeNode, NodeName: "node-1", Obj: nil, AnnoKey: "passiontech.dev/last-heal", Verdict: nil, CS: cs, Dyn: dyn, Heals: &clear, Key: "k", Cooldown: time.Hour, Now: now}); !proceed || unver {
		t.Fatalf("AllowedOnNodePersisted(nil obj, clear, ok dyn) = (%v,%v), want (true,false)", proceed, unver)
	}
	if proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{Scope: ScopeClusterWideOnly, SkipBudget: true, Obj: nil, AnnoKey: "passiontech.dev/last-heal", Verdict: nil, CS: cs, Dyn: dyn, Heals: &clear, Key: "k", Cooldown: time.Hour, Now: now}); !proceed || unver {
		t.Fatalf("AllowedUpgradeOnlyPersisted(nil obj, clear, ok dyn) = (%v,%v), want (true,false)", proceed, unver)
	}
}

func TestAllowedSelfHealOptOutWithoutAnnoKey(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

	for _, mode := range []string{SelfHealModeDisabled, SelfHealModeAudit} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			pol := NewPolicy()
			pol.ConfigureBudget(1, time.Hour)
			var signals []DryRunSignal
			pol.SetDryRunHook(func(sig DryRunSignal) { signals = append(signals, sig) })

			obj := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:   "apps",
					Name:        "optout-cm",
					UID:         "uid-optout",
					Annotations: map[string]string{kube.AnnoSelfHeal: mode},
				},
			}
			cs := fake.NewSimpleClientset(obj)
			ctx := WithModule(WithPolicy(t.Context(), pol), "test-mod")

			// Dyn is nil on purpose: Allowed must short-circuit on ObjectSelfHealMode
			// BEFORE touching the maintenance verdict even when AnnoKey == "".
			proceed, unver := Allowed(ctx, logr.Discard(), GateOpts{
				Scope:    ScopeClusterWideOnly,
				Obj:      obj,
				AnnoKey:  "",
				Heals:    &state.CooldownSet{},
				Key:      "k",
				Cooldown: time.Hour,
				CS:       cs,
				Dyn:      nil,
				Now:      now,
				Policy:   pol,
			})
			if proceed || unver {
				t.Fatalf("Allowed(self-heal=%s, AnnoKey=%q) = (%v,%v), want (false,false)", mode, "", proceed, unver)
			}
			if len(signals) != 1 || signals[0].Reason != mode {
				t.Fatalf("dry-run hook signals = %+v, want 1 signal with reason=%q", signals, mode)
			}
			evs, err := cs.EventsV1().Events("apps").List(ctx, metav1.ListOptions{})
			if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != EventReasonDryRun {
				t.Fatalf("expected 1 %s event, got %+v err=%v", EventReasonDryRun, evs.Items, err)
			}
			// Budget grant must remain unspent.
			if !pol.budgetGate(now) {
				t.Fatal("budget grant was consumed despite ObjectSelfHealMode suppression")
			}
		})
	}
}

func TestAllowedPodOptOutAndTypedNilObjectSafety(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 8, 11, 0, 0, 0, time.UTC)

	t.Run("Allowed honors opts.Pod self-heal opt-out when opts.Obj is nil", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []string{SelfHealModeDisabled, SelfHealModeAudit} {
			pol := NewPolicy()
			pol.ConfigureBudget(1, time.Hour)
			var signals []DryRunSignal
			pol.SetDryRunHook(func(sig DryRunSignal) { signals = append(signals, sig) })

			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:   "apps",
					Name:        "optout-pod",
					UID:         "uid-pod-optout",
					Annotations: map[string]string{kube.AnnoSelfHeal: mode},
				},
			}
			cs := fake.NewSimpleClientset(pod)
			ctx := WithModule(WithPolicy(t.Context(), pol), "pod-mod")

			// Dyn is nil on purpose: Allowed must short-circuit on opts.Pod BEFORE maintenance or budget.
			proceed, unver := Allowed(ctx, logr.Discard(), GateOpts{
				Scope:    ScopeNode,
				NodeName: "w1",
				Pod:      pod,
				Action:   "delete-pod",
				Key:      "k-pod",
				Cooldown: time.Hour,
				CS:       cs,
				Dyn:      nil,
				Now:      now,
				Policy:   pol,
			})
			if proceed || unver {
				t.Fatalf("Allowed(pod self-heal=%s) = (%v,%v), want (false,false)", mode, proceed, unver)
			}
			if len(signals) != 1 || signals[0].Reason != mode || signals[0].Action != "delete-pod" {
				t.Fatalf("signals = %+v, want 1 signal with reason=%q action=delete-pod", signals, mode)
			}
			if !pol.budgetGate(now) {
				t.Fatalf("budget grant was consumed despite opts.Pod self-heal=%s", mode)
			}
		}
	})

	t.Run("typed-nil metav1.Object never panics across heal helpers", func(t *testing.T) {
		t.Parallel()
		var typedNilCM *corev1.ConfigMap
		var typedNilPod *corev1.Pod

		if got := ObjectSelfHealMode(t.Context(), typedNilCM); got != "" {
			t.Fatalf("ObjectSelfHealMode(typed-nil) = %q, want empty", got)
		}
		if got := FluxManagerOf(typedNilCM); got != "" {
			t.Fatalf("FluxManagerOf(typed-nil) = %q, want empty", got)
		}
		pol := NewPolicy()
		pol.ConfigureFluxConflictLoop(2, time.Hour)
		if !pol.FluxPatchGate("ConfigMap", typedNilCM, "cm/nil", now) {
			t.Fatal("FluxPatchGate(typed-nil) = false, want true")
		}
		pol.ConfigureDryRun(true, nil)
		if !pol.CheckDryRunAt(WithModule(t.Context(), "nil-mod"), nil, typedNilCM, "patch", now) {
			t.Fatal("CheckDryRunAt(typed-nil) with dry-run=true returned false")
		}
		pol.ConfigureDryRun(false, nil)
		dyn := testhelp.NewDynamicClient()
		proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{
			Obj:      typedNilCM,
			Pod:      typedNilPod,
			AnnoKey:  kube.AnnoLastDeploymentUnstick,
			Key:      "k-nil",
			Cooldown: time.Hour,
			CS:       fake.NewSimpleClientset(),
			Dyn:      dyn,
			Now:      now,
			Policy:   pol,
		})
		if !proceed || unver {
			t.Fatalf("Allowed(typed-nil) = (%v,%v), want (true,false)", proceed, unver)
		}
	})
}
