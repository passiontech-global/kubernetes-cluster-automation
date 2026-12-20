package resources

import (
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	actest "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeAutopilotPlan(name, state string, createdAt time.Time) *unstructured.Unstructured {
	meta := map[string]any{
		"name": name,
		"uid":  "plan-" + name,
	}
	if !createdAt.IsZero() {
		meta["creationTimestamp"] = createdAt.UTC().Format(time.RFC3339)
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "autopilot.k0sproject.io/v1beta2",
			"kind":       "Plan",
			"metadata":   meta,
			"status": map[string]any{
				"state": state,
			},
		},
	}
}

func autopilotTestDyn(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := maps.Clone(actest.DynListKinds())
	kinds[k8smeta.AutopilotPlanGVR] = "PlanList"
	return actest.NewFakeDyn(kinds, objs...)
}

func TestK8sUpgradeGangGuardAutopilotPlanStuck(t *testing.T) {
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	t.Run("failed state sustained >=15m and in-progress stuck >2h emit gauge and event without deleting plan", func(t *testing.T) {
		metrics.AutopilotPlanStuck.Reset()
		t.Cleanup(metrics.AutopilotPlanStuck.Reset)

		planFailed := makeAutopilotPlan("autopilot-failed", "ApplyFailed", base.Add(-30*time.Minute))
		planApplyingStuck := makeAutopilotPlan("autopilot-applying", "Applying", base.Add(-30*24*time.Hour))
		planApplyingStuck.Object["spec"] = map[string]any{
			"timestamp": base.Add(-2*time.Hour - 5*time.Minute).UTC().Format(time.RFC3339),
		}
		planApplyingFresh := makeAutopilotPlan("autopilot-fresh", "Schedulable", base.Add(-30*time.Minute))
		planApplyingFresh.Object["spec"] = map[string]any{
			"timestamp": base.Add(-30 * time.Minute).UTC().Format(time.RFC3339),
		}
		planCompleted := makeAutopilotPlan("autopilot-done", "Completed", base.Add(-10*time.Hour))

		cs := fake.NewSimpleClientset()
		dyn := autopilotTestDyn(planFailed, planApplyingStuck, planApplyingFresh, planCompleted)
		p := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(p, base)
		chk := NewK8sUpgradeGangGuardCheck(p)

		// Sweep 1 (t=0): ApplyFailed seeds FirstSeen (not yet 15m); Applying >2h fires immediately.
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if res1.Pass {
			t.Fatal("sweep 1 expected FAIL for Applying >2h")
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot-applying", "Applying")); got != 1 {
			t.Fatalf("sweep 1 autopilot-applying gauge = %v, want 1", got)
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot-failed", "ApplyFailed")); got != 0 {
			t.Fatalf("sweep 1 autopilot-failed gauge = %v, want 0 before 15m", got)
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot-fresh", "Schedulable")); got != 0 {
			t.Fatalf("sweep 1 autopilot-fresh gauge = %v, want 0", got)
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot-done", "Completed")); got != 0 {
			t.Fatalf("sweep 1 autopilot-done gauge = %v, want 0", got)
		}

		// Sweep 2 (t+16m): ApplyFailed sustained >=15m now fires too.
		probetest.FreezeNow(p, base.Add(16*time.Minute))
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if res2.Pass {
			t.Fatal("sweep 2 expected FAIL")
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot-failed", "ApplyFailed")); got != 1 {
			t.Fatalf("sweep 2 autopilot-failed gauge = %v, want 1", got)
		}

		// Verify AutopilotPlanStuck Warning events emitted in default (cluster-scoped Plan Regarding).
		evs, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list events: %v", err)
		}
		var apEvts int
		for _, ev := range evs.Items {
			if ev.Reason == autopilotEventReason {
				apEvts++
			}
		}
		if apEvts < 2 {
			t.Fatalf("expected >=2 %s Warning events, got %d", autopilotEventReason, apEvts)
		}

		// Strictly observe-only: zero delete/patch/update actions on Autopilot Plans.
		for _, act := range dyn.Actions() {
			if act.GetVerb() == "delete" || act.GetVerb() == "patch" || act.GetVerb() == "update" {
				t.Fatalf("observe-only guard mutated dynamic resource: %+v", act)
			}
		}

		// Sweep 3: Both plans complete -> gauges pruned and PASS.
		planFailedDone := makeAutopilotPlan("autopilot-failed", "Completed", base.Add(-30*time.Minute))
		planApplyingDone := makeAutopilotPlan("autopilot-applying", "Completed", base.Add(-3*time.Hour))
		_, _ = dyn.Resource(k8smeta.AutopilotPlanGVR).Update(t.Context(), planFailedDone, metav1.UpdateOptions{})
		_, _ = dyn.Resource(k8smeta.AutopilotPlanGVR).Update(t.Context(), planApplyingDone, metav1.UpdateOptions{})

		probetest.FreezeNow(p, base.Add(25*time.Minute))
		res3 := probetest.Drive(t, t.Context(), p, chk)
		if !res3.Pass {
			t.Fatalf("sweep 3 expected PASS after plans completed, got %+v", res3)
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot-failed", "ApplyFailed")); got != 0 {
			t.Fatalf("expected autopilot-failed pruned (0), got %v", got)
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot-applying", "Applying")); got != 0 {
			t.Fatalf("expected autopilot-applying pruned (0), got %v", got)
		}
	})

	t.Run("403 Forbidden degrades gracefully and preserves FirstSeen timer", func(t *testing.T) {
		metrics.AutopilotPlanStuck.Reset()
		t.Cleanup(metrics.AutopilotPlanStuck.Reset)

		plan := makeAutopilotPlan("autopilot-missing", "MissingSignalNode", base)
		cs := fake.NewSimpleClientset()
		dyn := autopilotTestDyn(plan)
		var deny bool
		dyn.PrependReactor("list", "plans", func(ktesting.Action) (bool, runtime.Object, error) {
			if deny {
				return true, nil, apierrors.NewForbidden(k8smeta.AutopilotPlanGVR.GroupResource(), "", errors.New("forbidden"))
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(p, base)
		chk := NewK8sUpgradeGangGuardCheck(p)

		// Sweep 1 (t=0): seed FirstSeen.
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("sweep 1 expected PASS while seeding FirstSeen, got %+v", res)
		}

		// Sweep 2 (t+10m): 403 -> must pass without Infra error and preserve FirstSeen.
		deny = true
		probetest.FreezeNow(p, base.Add(10*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("sweep 2 expected graceful PASS on 403, got %+v", res)
		}

		// Sweep 3 (t+16m): 403 cleared -> preserved FirstSeen fires immediately!
		deny = false
		probetest.FreezeNow(p, base.Add(16*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("sweep 3 expected FAIL immediately from preserved FirstSeen timer")
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot-missing", "MissingSignalNode")); got != 1 {
			t.Fatalf("autopilot-missing gauge = %v, want 1", got)
		}
	})

	t.Run("reused 30-day-old singleton Plan/autopilot transitioning to Applying does not false-positive on creationTimestamp", func(t *testing.T) {
		metrics.AutopilotPlanStuck.Reset()
		t.Cleanup(metrics.AutopilotPlanStuck.Reset)

		// Case 1: spec.timestamp="now" and no status.commands[].timestamp -> must fall back
		// to FirstSeenLedger instead of 30-day-old metadata.creationTimestamp.
		singleton := makeAutopilotPlan("autopilot", "Applying", base.Add(-30*24*time.Hour))
		singleton.Object["spec"] = map[string]any{
			"timestamp": "now",
		}

		// Case 2: 30-day-old Plan with recent status.commands[].timestamp (RFC3339Nano)
		// progressing 10m ago -> must NOT fire even though spec.timestamp was 3h ago.
		progressed := makeAutopilotPlan("autopilot-cmd-progress", "Applying", base.Add(-30*24*time.Hour))
		progressed.Object["spec"] = map[string]any{
			"timestamp": base.Add(-3 * time.Hour).UTC().Format(time.RFC3339),
		}
		progressed.Object["status"] = map[string]any{
			"state": "Applying",
			"commands": []any{
				map[string]any{
					"id":        int64(1),
					"timestamp": base.Add(-2*time.Hour - 30*time.Minute).UTC().Format(time.RFC3339Nano),
				},
				map[string]any{
					"id":        int64(2),
					"timestamp": base.Add(-10 * time.Minute).UTC().Format(time.RFC3339Nano),
				},
			},
		}

		cs := fake.NewSimpleClientset()
		dyn := autopilotTestDyn(singleton, progressed)
		p := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(p, base)
		chk := NewK8sUpgradeGangGuardCheck(p)

		// Sweep 1 (t=0): second 1 of upgrade -> MUST PASS (no false positive from 30d creationTimestamp).
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("sweep 1 expected PASS on fresh upgrade with 30d-old Plan/autopilot, got %+v", res)
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot", "Applying")); got != 0 {
			t.Fatalf("sweep 1 autopilot gauge = %v, want 0", got)
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot-cmd-progress", "Applying")); got != 0 {
			t.Fatalf("sweep 1 autopilot-cmd-progress gauge = %v, want 0", got)
		}

		// Sweep 2 (t+1h45m): singleton is at 1h45m (<2h) and progressed command is at 1h55m (<2h) -> PASS.
		probetest.FreezeNow(p, base.Add(time.Hour+45*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("sweep 2 expected PASS before either plan exceeds 2h, got %+v", res)
		}

		// Sweep 3 (t+1h55m): progressed command is now 2h05m (>2h) so it fires,
		// while singleton is still 1h55m (<2h) in FirstSeenLedger so it must NOT fire yet.
		probetest.FreezeNow(p, base.Add(time.Hour+55*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("sweep 3 expected FAIL once autopilot-cmd-progress exceeds 2h")
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot", "Applying")); got != 0 {
			t.Fatalf("sweep 3 singleton autopilot gauge = %v, want 0 before 2h FirstSeen elapsed", got)
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot-cmd-progress", "Applying")); got != 1 {
			t.Fatalf("sweep 3 autopilot-cmd-progress gauge = %v, want 1", got)
		}

		// Sweep 4 (t+2h01m): >2h in FirstSeenLedger -> singleton fires too.
		probetest.FreezeNow(p, base.Add(2*time.Hour+time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("sweep 4 expected FAIL once singleton Applying exceeds 2h")
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot", "Applying")); got != 1 {
			t.Fatalf("sweep 4 autopilot gauge = %v, want 1", got)
		}
		if got := testutil.ToFloat64(metrics.AutopilotPlanStuck.WithLabelValues("autopilot-cmd-progress", "Applying")); got != 1 {
			t.Fatalf("sweep 4 autopilot-cmd-progress gauge = %v, want 1", got)
		}
	})
}
