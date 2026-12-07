// kyverno_updaterequest_guard_test.go — coverage for kyverno-updaterequest-guard:
// CRD-aware v2/v1beta1 fallback, IsCRDAbsent clean pass & ledger reconcile,
// 403 Forbidden CarryLedger, Pending/Failed >15m detection + deduped Warning
// Event, and opt-in heal (Failed/Completed >2h GC cap 50/sweep + 1
// kyverno-background-controller bounce at >=30m under HealAllowed, 1h
// cooldown, and TargetBreaker).
package security

import (
	"fmt"
	"maps"
	"sync/atomic"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func kyvernoFakeDyn(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[gvrKyvernoURV2] = "UpdateRequestList"
	kinds[gvrKyvernoURV1Beta1] = "UpdateRequestList"
	return testutil.NewFakeDyn(kinds, objs...)
}

func makeKyvernoUR(apiVersion, ns, name, stateVal string, created time.Time) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": apiVersion,
		"kind":       "UpdateRequest",
		"metadata": map[string]any{
			"namespace":         ns,
			"name":              name,
			"uid":               "uid-" + name,
			"creationTimestamp": created.UTC().Format(time.RFC3339),
		},
		"status": map[string]any{
			"state": stateVal,
		},
	}}
}

func makeKyvernoBGPod(ns, name string, created time.Time) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("uid-" + name),
			CreationTimestamp: metav1.NewTime(created),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "kyverno-background-controller-rs",
				UID:        "uid-kyverno-bg-rs",
				Controller: func() *bool { b := true; return &b }(),
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func TestKyvernoUpdateRequestCRDAbsent403AndFallback(t *testing.T) {
	kyvernoURStuckGauge.Reset()
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

	t.Run("RequireDyn surfaces missing dynamic client", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		d := probetest.NewDeps(cs, nil)
		chk := NewKyvernoUpdateRequestGuard(d)
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass || res.Infra == nil {
			t.Fatalf("expected Infra error when Dyn=nil: %+v", res)
		}
	})

	t.Run("CRD absent returns clean Pass and prunes gauge", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		dyn := kyvernoFakeDyn(makeKyvernoUR("kyverno.io/v2", "kyverno", "ur-1", "Pending", base.Add(-20*time.Minute)))
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		chk := NewKyvernoUpdateRequestGuard(d)

		// First sweep: flags ur-1.
		if res := probetest.Drive(t, t.Context(), d, chk); res.Pass {
			t.Fatal("expected FAIL on stuck UR")
		}
		if got := promtestutil.ToFloat64(kyvernoURStuckGauge.WithLabelValues("kyverno", "Pending")); got != 1 {
			t.Fatalf("gauge = %v, want 1", got)
		}

		// Simulate CRD removal -> 404 NotFound on both GVRs -> clean Pass & gauge pruned.
		dyn.PrependReactor("list", "updaterequests", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "kyverno.io", Resource: "updaterequests"}, "")
		})
		res := probetest.Drive(t, t.Context(), d, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("CRD absent must pass cleanly: %+v", res)
		}
		if got := promtestutil.ToFloat64(kyvernoURStuckGauge.WithLabelValues("kyverno", "Pending")); got != 0 {
			t.Fatalf("gauge after CRD absent = %v, want 0", got)
		}
	})

	t.Run("403 Forbidden carries held ledger and passes when empty", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		dyn := kyvernoFakeDyn()
		dyn.PrependReactor("list", "updaterequests", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "kyverno.io", Resource: "updaterequests"}, "", fmt.Errorf("rbac"))
		})
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		chk := NewKyvernoUpdateRequestGuard(d)
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("403 with empty ledger must pass cleanly: %+v", res)
		}

		// Seed held tuple then hit 403 -> CarryLedger keeps FAIL.
		var return403 atomic.Bool
		dyn2 := kyvernoFakeDyn(makeKyvernoUR("kyverno.io/v2", "kyverno", "ur-1", "Failed", base.Add(-20*time.Minute)))
		dyn2.PrependReactor("list", "updaterequests", func(ktesting.Action) (bool, runtime.Object, error) {
			if return403.Load() {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "kyverno.io", Resource: "updaterequests"}, "", fmt.Errorf("forbidden"))
			}
			return false, nil, nil
		})
		d2 := probetest.NewDeps(cs, dyn2)
		probetest.FreezeNow(d2, base)
		chk2 := NewKyvernoUpdateRequestGuard(d2)
		if res := probetest.Drive(t, t.Context(), d2, chk2); res.Pass {
			t.Fatal("expected FAIL")
		}
		return403.Store(true)
		if res := probetest.Drive(t, t.Context(), d2, chk2); res.Pass {
			t.Fatal("403 with held ledger must carry FAIL")
		}
	})

	t.Run("falls back to kyverno.io/v1beta1 when v2 returns NotFound", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		ur := makeKyvernoUR("kyverno.io/v1beta1", "kyverno", "ur-v1b1", "Pending", base.Add(-20*time.Minute))
		dyn := kyvernoFakeDyn(ur)
		dyn.PrependReactor("list", "updaterequests", func(action ktesting.Action) (bool, runtime.Object, error) {
			if action.GetResource().Version == "v2" {
				return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "kyverno.io", Resource: "updaterequests"}, "")
			}
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		chk := NewKyvernoUpdateRequestGuard(d)
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatal("expected FAIL via v1beta1 fallback")
		}
		if got := promtestutil.ToFloat64(kyvernoURStuckGauge.WithLabelValues("kyverno", "Pending")); got != 1 {
			t.Fatalf("v1beta1 gauge = %v, want 1", got)
		}
	})
}

func TestKyvernoUpdateRequestObserveAndHeal(t *testing.T) {
	kyvernoURStuckGauge.Reset()
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

	t.Run("observe-only flags stuck >15m, dedupes event, and never deletes/bounces", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KYVERNO_UR_HEAL_ENABLED", "false")
		bgPod := makeKyvernoBGPod("kyverno", "kyverno-background-controller-abc-1", base.Add(-2*time.Hour))
		cs := fake.NewSimpleClientset(bgPod)
		dyn := kyvernoFakeDyn(
			makeKyvernoUR("kyverno.io/v2", "kyverno", "ur-pending-old", "Pending", base.Add(-40*time.Minute)),
			makeKyvernoUR("kyverno.io/v2", "kyverno", "ur-pending-fresh", "Pending", base.Add(-5*time.Minute)),
			makeKyvernoUR("kyverno.io/v2", "kyverno", "ur-failed-old", "Failed", base.Add(-3*time.Hour)),
			makeKyvernoUR("kyverno.io/v2", "kyverno", "ur-completed-old", "Completed", base.Add(-3*time.Hour)),
		)
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		chk := NewKyvernoUpdateRequestGuard(d)

		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatal("expected FAIL")
		}
		if got := promtestutil.ToFloat64(kyvernoURStuckGauge.WithLabelValues("kyverno", "Pending")); got != 1 {
			t.Fatalf("Pending gauge = %v, want 1 (fresh Pending excluded)", got)
		}
		if got := promtestutil.ToFloat64(kyvernoURStuckGauge.WithLabelValues("kyverno", "Failed")); got != 1 {
			t.Fatalf("Failed gauge = %v, want 1", got)
		}

		// Second sweep within 1h -> event stays deduped, pod & URs untouched.
		probetest.FreezeNow(d, base.Add(10*time.Minute))
		probetest.Drive(t, t.Context(), d, chk)
		evs, _ := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
		if len(evs.Items) != 1 || evs.Items[0].Reason != kyvernoUREventReason {
			t.Fatalf("expected 1 deduped event, got %+v", evs.Items)
		}
		if _, err := cs.CoreV1().Pods("kyverno").Get(t.Context(), bgPod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("observe-only bounced pod: %v", err)
		}
		if !probetest.DynExists(t.Context(), t, dyn, gvrKyvernoURV2, "kyverno", "ur-completed-old") {
			t.Fatal("observe-only deleted Completed UR")
		}
	})

	t.Run("heal enabled by default GCs Failed/Completed >2h (cap 50) and bounces bg-controller under mutex/cooldown/breaker", func(t *testing.T) {
		heal.ConfigureBudget(10, time.Hour)
		heal.ConfigureTargetBreaker(2, 3*time.Hour)
		t.Cleanup(func() {
			heal.ConfigureBudget(0, 0)
			heal.ConfigureTargetBreaker(0, 0)
		})

		var dynObjs []runtime.Object
		// 55 Failed/Completed URs > 2h -> cap 50/sweep leaves 5.
		for i := 0; i < 55; i++ {
			st := "Completed"
			if i%2 == 0 {
				st = "Failed"
			}
			dynObjs = append(dynObjs, makeKyvernoUR("kyverno.io/v2", "kyverno",
				fmt.Sprintf("ur-stale-%02d", i), st, base.Add(-3*time.Hour-time.Duration(i)*time.Minute)))
		}
		// Keep: Failed <2h, Pending >=30m.
		dynObjs = append(dynObjs,
			makeKyvernoUR("kyverno.io/v2", "kyverno", "ur-failed-recent", "Failed", base.Add(-30*time.Minute)),
			makeKyvernoUR("kyverno.io/v2", "kyverno", "ur-pending-stalled", "Pending", base.Add(-35*time.Minute)),
		)

		pod1 := makeKyvernoBGPod("kyverno", "kyverno-background-controller-rs-1", base.Add(-4*time.Hour))
		pod2 := makeKyvernoBGPod("kyverno", "kyverno-background-controller-rs-2", base.Add(-3*time.Hour))
		pod3 := makeKyvernoBGPod("kyverno", "kyverno-background-controller-rs-3", base.Add(-2*time.Hour))
		cs := fake.NewSimpleClientset(pod1, pod2, pod3)
		dyn := kyvernoFakeDyn(dynObjs...)

		gcDeletes := 0
		dyn.PrependReactor("delete", "updaterequests", func(ktesting.Action) (bool, runtime.Object, error) {
			gcDeletes++
			return false, nil, nil
		})

		// First check maintenance hold blocks pod bounce.
		plan := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "autopilot.k0sproject.io/v1beta2",
			"kind":       "Plan",
			"metadata":   map[string]any{"name": "autopilot"},
			"status":     map[string]any{"state": "Executing"},
		}}
		dynMaint := kyvernoFakeDyn(append(dynObjs, plan)...)
		dMaint := probetest.NewDeps(cs, dynMaint)
		probetest.FreezeNow(dMaint, base)
		chkMaint := NewKyvernoUpdateRequestGuard(dMaint)
		probetest.Drive(t, t.Context(), dMaint, chkMaint)
		if _, err := cs.CoreV1().Pods("kyverno").Get(t.Context(), pod1.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("maintenance hold bounced pod1: %v", err)
		}

		// Clear maintenance -> GC deletes 50 URs, bounces oldest pod1.
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base.Add(time.Minute))
		chk := NewKyvernoUpdateRequestGuard(d)
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatal("expected FAIL")
		}
		if gcDeletes != kyvernoURGCMaxPerSweep {
			t.Fatalf("gcDeletes = %d, want cap %d", gcDeletes, kyvernoURGCMaxPerSweep)
		}
		if !probetest.DynExists(t.Context(), t, dyn, gvrKyvernoURV2, "kyverno", "ur-failed-recent") {
			t.Fatal("Failed UR <2h was wrongly GC'd")
		}
		if !probetest.DynExists(t.Context(), t, dyn, gvrKyvernoURV2, "kyverno", "ur-pending-stalled") {
			t.Fatal("Pending UR was wrongly GC'd")
		}
		if _, err := cs.CoreV1().Pods("kyverno").Get(t.Context(), pod1.Name, metav1.GetOptions{}); err == nil {
			t.Fatal("expected pod1 to be bounced")
		}

		// Inside 1h cooldown -> pod2 NOT bounced.
		probetest.FreezeNow(d, base.Add(30*time.Minute))
		probetest.Drive(t, t.Context(), d, chk)
		if _, err := cs.CoreV1().Pods("kyverno").Get(t.Context(), pod2.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("cooldown violated, pod2 bounced: %v", err)
		}

		// After 1h cooldown -> pod2 bounced (2nd TargetBreaker grant).
		probetest.FreezeNow(d, base.Add(65*time.Minute))
		probetest.Drive(t, t.Context(), d, chk)
		if _, err := cs.CoreV1().Pods("kyverno").Get(t.Context(), pod2.Name, metav1.GetOptions{}); err == nil {
			t.Fatal("expected pod2 to be bounced after cooldown")
		}

		// After another 1h -> TargetBreaker (limit=2 in 3h) opens and protects pod3!
		probetest.FreezeNow(d, base.Add(130*time.Minute))
		probetest.Drive(t, t.Context(), d, chk)
		if _, err := cs.CoreV1().Pods("kyverno").Get(t.Context(), pod3.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("TargetBreaker failed to protect pod3: %v", err)
		}
	})

	t.Run("healthy cluster GC of stale Completed URs preserves Pass=true", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KYVERNO_UR_HEAL_ENABLED", "true")
		cs := fake.NewSimpleClientset()
		dyn := kyvernoFakeDyn(
			makeKyvernoUR("kyverno.io/v2", "kyverno", "ur-done-1", "Completed", base.Add(-3*time.Hour)),
			makeKyvernoUR("kyverno.io/v2", "kyverno", "ur-done-2", "Completed", base.Add(-4*time.Hour)),
		)
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		chk := NewKyvernoUpdateRequestGuard(d)

		res := probetest.Drive(t, t.Context(), d, chk)
		if !res.Pass || res.Why != "" {
			t.Fatalf("Completed UR GC on healthy cluster must Pass cleanly, got %+v", res)
		}
		if probetest.DynExists(t.Context(), t, dyn, gvrKyvernoURV2, "kyverno", "ur-done-1") ||
			probetest.DynExists(t.Context(), t, dyn, gvrKyvernoURV2, "kyverno", "ur-done-2") {
			t.Fatal("expected stale Completed URs to be GC'd")
		}
	})

	t.Run("RecordTargetHealthy tracks custom namespace of bounced bg-controller pod", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KYVERNO_UR_HEAL_ENABLED", "true")
		heal.ConfigureBudget(10, time.Hour)
		heal.ConfigureTargetBreaker(1, 3*time.Hour)
		t.Cleanup(func() {
			heal.ConfigureBudget(0, 0)
			heal.ConfigureTargetBreaker(0, 0)
		})

		customNS := "kyverno-system"
		pod1 := makeKyvernoBGPod(customNS, "kyverno-background-controller-1", base.Add(-4*time.Hour))
		pod2 := makeKyvernoBGPod(customNS, "kyverno-background-controller-2", base.Add(-3*time.Hour))
		cs := fake.NewSimpleClientset(pod1, pod2)
		dynStuck := kyvernoFakeDyn(
			makeKyvernoUR("kyverno.io/v2", customNS, "ur-pending-stalled", "Pending", base.Add(-45*time.Minute)),
		)
		var emptyURs atomic.Bool
		dynStuck.PrependReactor("list", "updaterequests", func(ktesting.Action) (bool, runtime.Object, error) {
			if emptyURs.Load() {
				return true, &unstructured.UnstructuredList{}, nil
			}
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, dynStuck)
		probetest.FreezeNow(d, base)
		chk := NewKyvernoUpdateRequestGuard(d)

		// Sweep 1: bounces pod1 in customNS and consumes the 1 TargetBreaker grant.
		_ = probetest.Drive(t, t.Context(), d, chk)
		if _, err := cs.CoreV1().Pods(customNS).Get(t.Context(), pod1.Name, metav1.GetOptions{}); err == nil {
			t.Fatal("expected pod1 in custom namespace to be bounced")
		}

		// Sweep 2: backlog clears (0 Pending >=30m) -> RecordTargetHealthy must clear customNS target.
		emptyURs.Store(true)
		probetest.FreezeNow(d, base.Add(65*time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("expected Pass after backlog cleared, got %+v", res)
		}

		// Sweep 3: new stall -> pod2 must be bounceable (TargetBreaker was reset for customNS).
		emptyURs.Store(false)
		probetest.FreezeNow(d, base.Add(130*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		if _, err := cs.CoreV1().Pods(customNS).Get(t.Context(), pod2.Name, metav1.GetOptions{}); err == nil {
			t.Fatal("expected pod2 in custom namespace to be bounced after RecordTargetHealthy reset")
		}
	})

	t.Run("standalone pod is never bounced and dry-run does not poison bouncedTargets", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KYVERNO_UR_HEAL_ENABLED", "true")
		heal.ConfigureBudget(10, time.Hour)
		heal.ConfigureTargetBreaker(1, 3*time.Hour)
		t.Cleanup(func() {
			heal.ConfigureBudget(0, 0)
			heal.ConfigureTargetBreaker(0, 0)
		})

		standalone := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "kyverno",
				Name:              "kyverno-background-controller-naked",
				UID:               "uid-naked",
				CreationTimestamp: metav1.NewTime(base.Add(-4 * time.Hour)),
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		cs := fake.NewSimpleClientset(standalone)
		dyn := kyvernoFakeDyn(makeKyvernoUR("kyverno.io/v2", "kyverno", "ur-pending", "Pending", base.Add(-45*time.Minute)))
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		chk := NewKyvernoUpdateRequestGuard(d)
		_ = probetest.Drive(t, t.Context(), d, chk)
		if _, err := cs.CoreV1().Pods("kyverno").Get(t.Context(), standalone.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("unowned standalone pod must never be bounced (L8): %v", err)
		}

		// Controlled pod under dry-run must NOT record bouncedTargets:
		// after dry-run + opening TargetBreaker on custom-kyverno, a healthy sweep must
		// NOT reset custom-kyverno's circuit, so a subsequent live stall keeps owned safe.
		owned := makeKyvernoBGPod("custom-kyverno", "kyverno-background-controller-owned", base.Add(-4*time.Hour))
		cs2 := fake.NewSimpleClientset(owned)
		var emptyURs2 atomic.Bool
		dyn2 := kyvernoFakeDyn(makeKyvernoUR("kyverno.io/v2", "custom-kyverno", "ur-pending", "Pending", base.Add(-45*time.Minute)))
		dyn2.PrependReactor("list", "updaterequests", func(ktesting.Action) (bool, runtime.Object, error) {
			if emptyURs2.Load() {
				return true, &unstructured.UnstructuredList{}, nil
			}
			return false, nil, nil
		})
		d2 := probetest.NewDeps(cs2, dyn2)
		probetest.FreezeNow(d2, base)
		chk2 := NewKyvernoUpdateRequestGuard(d2)
		sctxDR := heal.WithForceDryRun(probetest.SweepCtx(t.Context(), d2))
		_ = chk2.Run(sctxDR)
		probetest.VerifySweep(sctxDR)

		if allowed, _ := d2.TryAcquireTarget(t.Context(), CheckNameKyvernoUpdateRequestGuard, "custom-kyverno/"+kyvernoBGPodPrefix, base); !allowed {
			t.Fatal("expected initial TargetBreaker acquire to succeed")
		}
		emptyURs2.Store(true)
		probetest.FreezeNow(d2, base.Add(time.Minute))
		if res := probetest.Drive(t, t.Context(), d2, chk2); !res.Pass {
			t.Fatalf("expected Pass on empty UR sweep, got %+v", res)
		}
		emptyURs2.Store(false)
		probetest.FreezeNow(d2, base.Add(2*time.Minute))
		_ = probetest.Drive(t, t.Context(), d2, chk2)
		if _, err := cs2.CoreV1().Pods("custom-kyverno").Get(t.Context(), owned.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("dry-run poisoned bouncedTargets and reset custom-kyverno TargetBreaker: %v", err)
		}
	})
}
