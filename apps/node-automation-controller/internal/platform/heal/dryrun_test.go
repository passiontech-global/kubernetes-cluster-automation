package heal

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
)

func resetDryRunTestState(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		ConfigureDryRun(false, nil)
		SetDryRunHook(nil)
		SetDryRunEventCS(nil)
		ConfigureBudget(0, 0)
	})
}

func TestDryRunSuppressesPodMutationsAndEmitsEvent(t *testing.T) {
	resetDryRunTestState(t)
	ConfigureBudget(2, time.Minute)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	var signals []DryRunSignal
	SetDryRunHook(func(sig DryRunSignal) {
		signals = append(signals, sig)
	})

	t.Run("NODE_AUTOMATION_DRY_RUN_MODULES suppresses DeletePod without deleting", func(t *testing.T) {
		signals = nil
		ConfigureDryRun(false, map[string]bool{"test-mod": true})
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-1", UID: "uid-1"},
		}
		cs := fake.NewSimpleClientset(pod)
		var heals state.CooldownSet
		ctx := WithModule(t.Context(), "test-mod")

		deleted, err := DeletePod(ctx, cs, &heals, "k1", pod, now)
		if err != nil || deleted {
			t.Fatalf("DeletePod = (%v, %v), want (false, nil)", deleted, err)
		}
		if _, err := cs.CoreV1().Pods("apps").Get(ctx, "web-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("pod should not be deleted in dry-run: %v", err)
		}
		if heals.CooledDown("k1", time.Hour, now) {
			t.Fatal("cooldown ledger must not be stamped on suppressed dry-run delete")
		}
		if len(signals) != 1 || signals[0].Module != "test-mod" || signals[0].Action != "delete-pod" || signals[0].Reason != "dry-run" {
			t.Fatalf("signals = %+v, want module=test-mod action=delete-pod reason=dry-run", signals)
		}
		evs, err := cs.EventsV1().Events("apps").List(ctx, metav1.ListOptions{})
		if err != nil || len(evs.Items) != 1 {
			t.Fatalf("events = %d (err=%v), want 1", len(evs.Items), err)
		}
		if evs.Items[0].Reason != EventReasonDryRun || evs.Items[0].Regarding.Name != "web-1" {
			t.Fatalf("unexpected event: %+v", evs.Items[0])
		}
	})

	t.Run("wildcard * dry-run suppresses ForceDeletePod", func(t *testing.T) {
		signals = nil
		ConfigureDryRun(true, nil)
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "stuck-1", UID: "uid-2"},
		}
		cs := fake.NewSimpleClientset(pod)
		deleted, err := ForceDeletePod(t.Context(), cs, nil, "", pod, now)
		if err != nil || deleted {
			t.Fatalf("ForceDeletePod = (%v, %v), want (false, nil)", deleted, err)
		}
		if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), "stuck-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("pod should still exist: %v", err)
		}
		if len(signals) != 1 || signals[0].Action != "force-delete-pod" || signals[0].Reason != "dry-run" {
			t.Fatalf("signals = %+v", signals)
		}
	})

	t.Run("self-heal=audit annotation suppresses EvictPodV without spending budget", func(t *testing.T) {
		signals = nil
		ConfigureDryRun(false, nil)
		ConfigureBudget(1, time.Minute)
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps", Name: "web-audit", UID: "uid-3",
				Annotations: map[string]string{kube.AnnoSelfHeal: "audit"},
			},
		}
		cs := fake.NewSimpleClientset(pod)
		dyn := testhelp.NewDynamicClient()
		ctx := WithModule(t.Context(), "evict-mod")

		proceed, unver, evicted, refused, err := EvictPodV(ctx, logr.Discard(), nil, cs, dyn, nil, "k", time.Minute, pod, now)
		if proceed || unver || evicted || refused || err != nil {
			t.Fatalf("EvictPodV = (%v,%v,%v,%v,%v), want (false,false,false,false,nil)", proceed, unver, evicted, refused, err)
		}
		if _, err := cs.CoreV1().Pods("apps").Get(ctx, "web-audit", metav1.GetOptions{}); err != nil {
			t.Fatalf("audited pod should still exist: %v", err)
		}
		if len(signals) != 1 || signals[0].Reason != "audit" || signals[0].Action != "evict-pod" {
			t.Fatalf("signals = %+v", signals)
		}
		// Budget grant must remain unspent so a non-dry-run target can still proceed.
		if !defaultPolicy.budgetGate(now) {
			t.Fatal("budget grant was consumed despite self-heal=audit suppression in Allowed")
		}
		// Direct EvictPod also suppresses with refused=true.
		signals = nil
		evicted, refused, err = EvictPod(ctx, cs, nil, "k", pod, now)
		if evicted || !refused || err != nil {
			t.Fatalf("EvictPod = (%v,%v,%v), want (false,true,nil)", evicted, refused, err)
		}
		if len(signals) != 1 || signals[0].Reason != "audit" || signals[0].Action != "evict-pod" {
			t.Fatalf("EvictPod signals = %+v", signals)
		}
	})

	t.Run("self-heal=disabled suppresses StampPersisted and AllowedVPersisted", func(t *testing.T) {
		signals = nil
		ConfigureDryRun(false, nil)
		cs := fake.NewSimpleClientset()
		dyn := testhelp.NewDynamicClient()
		SetDryRunEventCS(cs)
		dep := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps", Name: "disabled-obj", UID: "uid-4",
				Annotations: map[string]string{kube.AnnoSelfHeal: "disabled"},
			},
		}
		var patched atomic.Bool
		ctx := WithModule(t.Context(), "stamp-mod")
		if err := StampPersisted(ctx, dep, func(context.Context, []byte) error {
			patched.Store(true)
			return nil
		}, kube.AnnoLastDeploymentUnstick, nil, "", now); err != nil {
			t.Fatalf("StampPersisted: %v", err)
		}
		if patched.Load() {
			t.Fatal("patch closure must not execute when self-heal=disabled")
		}
		if len(signals) != 1 || signals[0].Reason != "disabled" || signals[0].Action != "stamp-annotation" {
			t.Fatalf("signals = %+v", signals)
		}

		signals = nil
		proceed, unver := Allowed(ctx, logr.Discard(), GateOpts{Obj: dep, AnnoKey: kube.AnnoLastDeploymentUnstick, Verdict: nil, CS: cs, Dyn: dyn, Key: "k", Cooldown: time.Hour, Now: now})
		if proceed || unver {
			t.Fatalf("AllowedVPersisted = (%v,%v), want (false,false)", proceed, unver)
		}
		if len(signals) != 1 || signals[0].Reason != "disabled" {
			t.Fatalf("signals = %+v", signals)
		}
	})

	t.Run("WithForceDryRun suppresses regardless of child check name", func(t *testing.T) {
		signals = nil
		ConfigureDryRun(false, nil)
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "child-pod", UID: "uid-5"}}
		cs := fake.NewSimpleClientset(pod)
		ctx := WithModule(WithForceDryRun(t.Context()), "localpv-stranded-pods")
		deleted, err := DeletePod(ctx, cs, nil, "", pod, now)
		if err != nil || deleted {
			t.Fatalf("DeletePod = (%v,%v), want (false,nil)", deleted, err)
		}
		if len(signals) != 1 || signals[0].Module != "localpv-stranded-pods" || signals[0].Reason != "dry-run" {
			t.Fatalf("signals = %+v", signals)
		}
	})

	t.Run("cfg.all suppresses WithModule(ctx, empty)", func(t *testing.T) {
		signals = nil
		ConfigureDryRun(true, nil)
		defer ConfigureDryRun(false, nil)
		ctx := WithModule(t.Context(), "")
		if !IsDryRunContext(ctx) {
			t.Fatal("IsDryRunContext with cfg.all=true and empty module must return true")
		}
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "p", UID: "u-all"}}
		cs := fake.NewSimpleClientset(pod)
		if !CheckDryRunAt(ctx, cs, pod, "delete-pod", now) {
			t.Fatal("CheckDryRunAt must suppress under cfg.all=true even when ctx module is empty")
		}
		if len(signals) != 1 || signals[0].Module != "unknown" || signals[0].Reason != "dry-run" {
			t.Fatalf("signals = %+v", signals)
		}
	})

	t.Run("emitDryRunEvent covers typed kinds and rate-limits duplicate events", func(t *testing.T) {
		signals = nil
		ConfigureDryRun(true, nil)
		defer ConfigureDryRun(false, nil)
		cs := fake.NewSimpleClientset()
		ctx := WithModule(t.Context(), "test-mod")

		typedObjs := []struct {
			obj  metav1.Object
			ns   string
			kind string
		}{
			{&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "d1", UID: "u-d"}}, "apps", "Deployment"},
			{&policyv1.PodDisruptionBudget{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pdb1", UID: "u-p"}}, "apps", "PodDisruptionBudget"},
			{&admissionv1.ValidatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: "vwc1", UID: "u-v"}}, "default", "ValidatingWebhookConfiguration"},
			{&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "obs", Name: "svc1", UID: "u-s"}}, "obs", "Service"},
		}
		for _, tc := range typedObjs {
			if !CheckDryRunAt(ctx, cs, tc.obj, "patch", now) {
				t.Fatalf("expected dry-run suppression for %s", tc.kind)
			}
			evs, err := cs.EventsV1().Events(tc.ns).List(t.Context(), metav1.ListOptions{})
			if err != nil {
				t.Fatalf("list events %s: %v", tc.ns, err)
			}
			found := false
			for _, ev := range evs.Items {
				if ev.Regarding.Name == tc.obj.GetName() && ev.Regarding.Kind == tc.kind {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected Event with Regarding.Kind=%q for %s, got %+v", tc.kind, tc.obj.GetName(), evs.Items)
			}
		}

		// Repeat within 15m -> hook fires again, Event count stays at 1 for obs/svc1.
		before := len(signals)
		svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "obs", Name: "svc1", UID: "u-s"}}
		CheckDryRunAt(ctx, cs, svc, "patch", now.Add(5*time.Minute))
		if len(signals) != before+1 {
			t.Fatalf("expected dryRunHook to still fire on rate-limited event repeat")
		}
		evs, _ := cs.EventsV1().Events("obs").List(t.Context(), metav1.ListOptions{})
		if len(evs.Items) != 1 {
			t.Fatalf("obs events count = %d, want 1 (rate-limited within 15m)", len(evs.Items))
		}

		// Advance past 15m cooldown -> emits second Event.
		CheckDryRunAt(ctx, cs, svc, "patch", now.Add(16*time.Minute))
		evsAfter, _ := cs.EventsV1().Events("obs").List(t.Context(), metav1.ListOptions{})
		if len(evsAfter.Items) != 2 {
			t.Fatalf("obs events count = %d, want 2 after 15m cooldown", len(evsAfter.Items))
		}
	})

	t.Run("PatchObject DeleteObject CreateObject enforce dry-run and refund budget", func(t *testing.T) {
		signals = nil
		ConfigureDryRun(false, nil)
		ConfigureBudget(1, time.Minute)
		defer ConfigureBudget(0, 0)

		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps", Name: "api", UID: "u-api",
				Annotations: map[string]string{kube.AnnoSelfHeal: "disabled"},
			},
		}
		cs := fake.NewSimpleClientset()
		ctx := WithModule(t.Context(), "mutate-mod")

		if !defaultPolicy.budgetGate(now) {
			t.Fatal("expected initial budget grant")
		}
		var ran atomic.Bool
		executed, err := PatchObject(ctx, MutationOpts{
			CS: cs, Obj: dep, Action: "patch-dep", Now: now, BudgetGranted: true,
		}, func(context.Context) error {
			ran.Store(true)
			return nil
		})
		if err != nil || executed || ran.Load() {
			t.Fatalf("PatchObject suppressed = (%v,%v,ran=%v), want (false,nil,false)", executed, err, ran.Load())
		}
		// Budget must have been refunded on suppression, and refunded again on 403 Forbidden.
		if !defaultPolicy.budgetGate(now) {
			t.Fatal("budget grant not refunded after dry-run suppression")
		}
		depActive := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api2", UID: "u-api2"}}
		executed, err = DeleteObject(ctx, MutationOpts{
			CS: cs, Obj: depActive, Action: "delete-dep", Now: now, BudgetGranted: true,
		}, func(context.Context) error {
			return apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "deployments"}, "api2", context.Canceled)
		})
		if err == nil || executed {
			t.Fatalf("DeleteObject on 403 = (%v,%v), want (false,err)", executed, err)
		}
		if !defaultPolicy.budgetGate(now) {
			t.Fatal("budget grant not refunded after 403 Forbidden")
		}

		executed, err = CreateObject(ctx, MutationOpts{
			CS: cs, Obj: depActive, Action: "create-dep", Now: now, BudgetGranted: true,
		}, func(context.Context) error {
			return nil
		})
		if err != nil || !executed {
			t.Fatalf("CreateObject active = (%v,%v), want (true,nil)", executed, err)
		}
		if defaultPolicy.budgetGate(now) {
			t.Fatal("budget grant should remain spent after successful mutation")
		}
	})
}
