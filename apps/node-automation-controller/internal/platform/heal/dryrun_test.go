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

	t.Run("self-heal=audit annotation suppresses EvictPodV and refunds budget", func(t *testing.T) {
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
		if !proceed || unver || evicted || !refused || err != nil {
			t.Fatalf("EvictPodV = (%v,%v,%v,%v,%v), want (true,false,false,true,nil)", proceed, unver, evicted, refused, err)
		}
		if _, err := cs.CoreV1().Pods("apps").Get(ctx, "web-audit", metav1.GetOptions{}); err != nil {
			t.Fatalf("audited pod should still exist: %v", err)
		}
		if len(signals) != 1 || signals[0].Reason != "audit" || signals[0].Action != "evict-pod" {
			t.Fatalf("signals = %+v", signals)
		}
		// Budget grant must have been refunded so a non-dry-run target can still proceed.
		if !budgetGate(now) {
			t.Fatal("budget grant was not refunded after dry-run eviction suppression")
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
		proceed, unver := AllowedVPersisted(ctx, logr.Discard(), nil, cs, dyn, nil, dep, kube.AnnoLastDeploymentUnstick, "k", time.Hour, now)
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
}
