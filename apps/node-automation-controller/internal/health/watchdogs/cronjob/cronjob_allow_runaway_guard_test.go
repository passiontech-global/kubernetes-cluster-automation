// cronjob_allow_runaway_guard_test.go — coverage for cronjob-allow-runaway-guard:
// AllowConcurrent & empty ConcurrencyPolicy detection without activeDeadlineSeconds,
// 30m persistence window, suspended/Forbid/deadline/count exclusions, deduped
// Warning Event, and opt-in UID-delete of oldest excess Jobs keeping 2 newest
// under maintenance mutex, cooldown, ownership check, and per-sweep cap.
package cronjob

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus/testutil"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func makeAllowCJ(ns, name string, policy batchv1.ConcurrencyPolicy, suspend bool, deadline *int64, annos map[string]string, activeNames ...string) *batchv1.CronJob {
	refs := make([]corev1.ObjectReference, 0, len(activeNames))
	for _, n := range activeNames {
		refs = append(refs, corev1.ObjectReference{
			APIVersion: "batch/v1",
			Kind:       "Job",
			Name:       n,
			UID:        types.UID("uid-" + n),
		})
	}
	return &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   ns,
			Name:        name,
			UID:         types.UID("cj-uid-" + ns + "-" + name),
			Annotations: annos,
		},
		Spec: batchv1.CronJobSpec{
			Schedule:          "* * * * *",
			ConcurrencyPolicy: policy,
			Suspend:           ptr.To(suspend),
			JobTemplate: batchv1.JobTemplateSpec{
				Spec: batchv1.JobSpec{
					ActiveDeadlineSeconds: deadline,
				},
			},
		},
		Status: batchv1.CronJobStatus{Active: refs},
	}
}

func makeAllowJob(ns, name string, start time.Time, owner *batchv1.CronJob) *batchv1.Job {
	st := metav1.NewTime(start)
	j := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("uid-" + name),
			CreationTimestamp: st,
		},
		Status: batchv1.JobStatus{StartTime: &st},
	}
	if owner != nil {
		j.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "batch/v1",
			Kind:       "CronJob",
			Name:       owner.Name,
			UID:        owner.UID,
			Controller: ptr.To(true),
		}}
	}
	return j
}

func TestCronJobAllowRunawayDetectAndObserve(t *testing.T) {
	cjAllowRunawayGauge.Reset()
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

	// Empty policy defaults to AllowConcurrent in k8s.
	cjEmpty := makeAllowCJ("apps", "default-allow", "", false, nil, nil,
		"j1", "j2", "j3", "j4", "j5")
	// Exclusions:
	cjSusp := makeAllowCJ("apps", "suspended", batchv1.AllowConcurrent, true, nil, nil,
		"s1", "s2", "s3", "s4", "s5")
	cjForbid := makeAllowCJ("apps", "forbid", batchv1.ForbidConcurrent, false, nil, nil,
		"f1", "f2", "f3", "f4", "f5")
	cjDeadline := makeAllowCJ("apps", "bounded", batchv1.AllowConcurrent, false, ptr.To(int64(300)), nil,
		"b1", "b2", "b3", "b4", "b5")
	cjSmall := makeAllowCJ("apps", "small", batchv1.AllowConcurrent, false, nil, nil,
		"m1", "m2", "m3", "m4")

	cs := fake.NewSimpleClientset(cjEmpty, cjSusp, cjForbid, cjDeadline, cjSmall)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := NewCronJobAllowRunawayGuard(d)

	// Sweep 1: arm window -> Pass.
	res1 := probetest.Drive(t, t.Context(), d, chk)
	if !res1.Pass {
		t.Fatalf("first sweep inside 30m window must pass: %+v", res1)
	}

	// Sweep 2 at +20m: still < 30m -> Pass.
	probetest.FreezeNow(d, base.Add(20*time.Minute))
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
		t.Fatalf("sweep at 20m must pass: %+v", res)
	}

	// Sweep 3 at +31m: flags FAIL + gauge=1 + 1 Warning Event.
	probetest.FreezeNow(d, base.Add(31*time.Minute))
	res3 := probetest.Drive(t, t.Context(), d, chk)
	if res3.Pass {
		t.Fatal("expected FAIL at >= 30m")
	}
	if got := testutil.ToFloat64(cjAllowRunawayGauge.WithLabelValues("apps", "default-allow")); got != 1 {
		t.Fatalf("gauge = %v, want 1", got)
	}
	for _, excluded := range []string{"suspended", "forbid", "bounded", "small"} {
		if got := testutil.ToFloat64(cjAllowRunawayGauge.WithLabelValues("apps", excluded)); got != 0 {
			t.Fatalf("excluded cronjob %s got gauge=%v", excluded, got)
		}
	}

	// Sweep 4 at +40m: Warning Event remains deduped (1 event total).
	probetest.FreezeNow(d, base.Add(40*time.Minute))
	probetest.Drive(t, t.Context(), d, chk)
	evs, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if len(evs.Items) != 1 || evs.Items[0].Reason != cjAllowEventReason {
		t.Fatalf("expected 1 deduped Warning Event, got %+v", evs.Items)
	}
}

func TestCronJobAllowRunawayOptInHealKeepsNewestTwo(t *testing.T) {
	cjAllowRunawayGauge.Reset()
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

	t.Run("env gate deletes oldest excess jobs keeping 2 newest", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_CRONJOB_ALLOW_KILL_RUNAWAY", "true")
		cj := makeAllowCJ("apps", "runaway", batchv1.AllowConcurrent, false, nil, nil,
			"j-1", "j-2", "j-3", "j-4", "j-5", "j-foreign")
		objs := []runtime.Object{
			cj,
			makeAllowJob("apps", "j-1", base.Add(-5*time.Hour), cj),
			makeAllowJob("apps", "j-2", base.Add(-4*time.Hour), cj),
			makeAllowJob("apps", "j-3", base.Add(-3*time.Hour), cj),
			makeAllowJob("apps", "j-4", base.Add(-2*time.Hour), cj),
			makeAllowJob("apps", "j-5", base.Add(-1*time.Hour), cj),
			// Unowned job with same name in status.active must NEVER be deleted.
			makeAllowJob("apps", "j-foreign", base.Add(-6*time.Hour), nil),
		}
		cs := fake.NewSimpleClientset(objs...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		chk := NewCronJobAllowRunawayGuard(d)

		probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, base.Add(31*time.Minute))
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatal("expected FAIL")
		}

		// Oldest 3 owned jobs (j-1, j-2, j-3) deleted; newest 2 (j-4, j-5) + foreign kept.
		for _, gone := range []string{"j-1", "j-2", "j-3"} {
			if _, err := cs.BatchV1().Jobs("apps").Get(t.Context(), gone, metav1.GetOptions{}); err == nil {
				t.Fatalf("expected old excess job %s to be deleted", gone)
			}
		}
		for _, kept := range []string{"j-4", "j-5", "j-foreign"} {
			if _, err := cs.BatchV1().Jobs("apps").Get(t.Context(), kept, metav1.GetOptions{}); err != nil {
				t.Fatalf("expected job %s to be kept: %v", kept, err)
			}
		}
	})

	t.Run("annotation opt-in respects maintenance hold and per-sweep cap", func(t *testing.T) {
		heal.ConfigureBudget(10, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		var objs []runtime.Object
		cj := makeAllowCJ("apps", "capped", batchv1.AllowConcurrent, false, nil,
			map[string]string{annoCronJobAllowKillRunaway: "true"})
		for i := 0; i < 15; i++ {
			n := fmt.Sprintf("job-%02d", i)
			cj.Status.Active = append(cj.Status.Active, corev1.ObjectReference{
				APIVersion: "batch/v1", Kind: "Job", Name: n, UID: types.UID("uid-" + n),
			})
			objs = append(objs, makeAllowJob("apps", n, base.Add(-time.Duration(20-i)*time.Hour), cj))
		}
		objs = append([]runtime.Object{cj}, objs...)
		cs := fake.NewSimpleClientset(objs...)

		deleted := 0
		cs.PrependReactor("delete", "jobs", func(ktesting.Action) (bool, runtime.Object, error) {
			deleted++
			return false, nil, nil
		})

		plan := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "autopilot.k0sproject.io/v1beta2",
			"kind":       "Plan",
			"metadata":   map[string]any{"name": "autopilot"},
			"status":     map[string]any{"state": "Executing"},
		}}
		dMaint := probetest.NewDeps(cs, probetest.OpDyn(plan))
		probetest.FreezeNow(dMaint, base)
		chk := NewCronJobAllowRunawayGuard(dMaint)

		probetest.Drive(t, t.Context(), dMaint, chk)
		probetest.FreezeNow(dMaint, base.Add(31*time.Minute))
		probetest.Drive(t, t.Context(), dMaint, chk)
		if deleted != 0 {
			t.Fatalf("maintenance hold allowed %d job deletes", deleted)
		}

		// Clear maintenance -> capped at 10 deletes per sweep.
		d := probetest.NewDeps(cs, probetest.OpDyn())
		dMaint.Dyn = d.Dyn
		probetest.FreezeNow(dMaint, base.Add(32*time.Minute))
		probetest.Drive(t, t.Context(), dMaint, chk)
		if deleted != cjAllowMaxDeletesPerSweep {
			t.Fatalf("deleted = %d, want cap %d", deleted, cjAllowMaxDeletesPerSweep)
		}
	})

	t.Run("AllJobs error reports Infra without double metrics.IncError", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_CRONJOB_ALLOW_KILL_RUNAWAY", "true")
		cj := makeAllowCJ("apps", "runaway-jobs-err", batchv1.AllowConcurrent, false, nil, nil,
			"j1", "j2", "j3", "j4", "j5")
		cs := fake.NewSimpleClientset(cj)
		cs.PrependReactor("list", "jobs", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("jobs list boom")
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Name = "test-cronjob-allow-no-double-incerror"
		probetest.FreezeNow(d, base)
		chk := NewCronJobAllowRunawayGuard(d)

		_ = probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, base.Add(31*time.Minute))
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass || res.Infra == nil {
			t.Fatalf("expected Infra error when AllJobs fails, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_reconcile_errors_total", map[string]string{
			"controller": d.Name,
		}); m != nil && m.GetCounter().GetValue() != 0 {
			t.Fatalf("AllJobs InfraErr must not double-count metrics.IncError, got %v", m.GetCounter().GetValue())
		}
	})

	t.Run("M16 caps CronJobAllowRunaway events per sweep", func(t *testing.T) {
		cjAllowRunawayGauge.Reset()
		var objs []runtime.Object
		for i := range 25 {
			objs = append(objs, makeAllowCJ("apps", fmt.Sprintf("cj-cap-%02d", i),
				batchv1.AllowConcurrent, false, nil, nil, "j1", "j2", "j3", "j4", "j5"))
		}
		cs := fake.NewSimpleClientset(objs...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		chk := NewCronJobAllowRunawayGuard(d)
		_ = probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, base.Add(31*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		evs, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		if len(evs.Items) != cjAllowMaxEventsPerSweep {
			t.Fatalf("M16: expected %d CronJobAllowRunaway events, got %d", cjAllowMaxEventsPerSweep, len(evs.Items))
		}
	})

	t.Run("parent CronJob self-heal opt-out and dry-run block child Job deletion", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			anno   string
			dryRun bool
		}{
			{name: "self-heal=disabled", anno: heal.SelfHealModeDisabled},
			{name: "self-heal=audit", anno: heal.SelfHealModeAudit},
			{name: "module dry-run", dryRun: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cjAllowRunawayGauge.Reset()
				t.Setenv("NODE_AUTOMATION_CRONJOB_ALLOW_KILL_RUNAWAY", "true")
				annos := map[string]string{annoCronJobAllowKillRunaway: "true"}
				if tc.anno != "" {
					annos[kube.AnnoSelfHeal] = tc.anno
				}
				cj := makeAllowCJ("apps", "runaway-optout", batchv1.AllowConcurrent, false, nil, annos,
					"j-1", "j-2", "j-3", "j-4", "j-5")
				objs := []runtime.Object{
					cj,
					makeAllowJob("apps", "j-1", base.Add(-5*time.Hour), cj),
					makeAllowJob("apps", "j-2", base.Add(-4*time.Hour), cj),
					makeAllowJob("apps", "j-3", base.Add(-3*time.Hour), cj),
					makeAllowJob("apps", "j-4", base.Add(-2*time.Hour), cj),
					makeAllowJob("apps", "j-5", base.Add(-1*time.Hour), cj),
				}
				cs := fake.NewSimpleClientset(objs...)
				d := probetest.NewDeps(cs, probetest.OpDyn())
				pol := heal.NewPolicy()
				pol.ConfigureBudget(1, time.Hour)
				if tc.dryRun {
					pol.ConfigureDryRun(false, map[string]bool{CheckNameCronJobAllowRunawayGuard: true})
				}
				d.Policy = pol
				probetest.FreezeNow(d, base)
				chk := NewCronJobAllowRunawayGuard(d)

				probetest.Drive(t, t.Context(), d, chk)
				probetest.FreezeNow(d, base.Add(31*time.Minute))
				res := probetest.Drive(t, t.Context(), d, chk)
				if res.Pass {
					t.Fatalf("expected FAIL finding despite %s", tc.name)
				}
				for _, name := range []string{"j-1", "j-2", "j-3", "j-4", "j-5"} {
					if _, err := cs.BatchV1().Jobs("apps").Get(t.Context(), name, metav1.GetOptions{}); err != nil {
						t.Fatalf("excess job %s was deleted despite %s: %v", name, tc.name, err)
					}
				}
				if proceed, _ := d.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "verify-budget", Now: base.Add(31 * time.Minute)}); !proceed {
					t.Fatalf("budget grant was consumed despite %s", tc.name)
				}
			})
		}
	})
}
