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
		planApplyingStuck := makeAutopilotPlan("autopilot-applying", "Applying", base.Add(-2*time.Hour-5*time.Minute))
		planApplyingFresh := makeAutopilotPlan("autopilot-fresh", "Schedulable", base.Add(-30*time.Minute))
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
}
