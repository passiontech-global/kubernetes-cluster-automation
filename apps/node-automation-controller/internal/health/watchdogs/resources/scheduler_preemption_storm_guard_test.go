// scheduler_preemption_storm_guard_test.go — coverage for
// scheduler-preemption-storm-guard (13A.3): no-events pass,
// preemption_ping_pong detection, failed_preemption_loop detection,
// opt-in Job suspend + TTL auto-resume, Deployment/system-ns never paused,
// and dry-run suppression.
package resources

import (
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func schedPreemptOwnedPod(ns, name, kind, ownerName string, ownerUID types.UID, phase corev1.PodPhase, schedFalseSince *time.Time) *corev1.Pod {
	var owners []metav1.OwnerReference
	if kind != "" {
		owners = []metav1.OwnerReference{{
			Kind:       kind,
			Name:       ownerName,
			UID:        ownerUID,
			Controller: ptr.To(true),
		}}
	}
	var conds []corev1.PodCondition
	if schedFalseSince != nil {
		conds = append(conds, corev1.PodCondition{
			Type:               corev1.PodScheduled,
			Status:             corev1.ConditionFalse,
			LastTransitionTime: metav1.NewTime(*schedFalseSince),
		})
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       ns,
			Name:            name,
			UID:             types.UID("uid-" + name),
			OwnerReferences: owners,
		},
		Status: corev1.PodStatus{
			Phase:      phase,
			Conditions: conds,
		},
	}
}

func schedPreemptEvent(ns, evName, victimName, preemptorRef string, ts time.Time, count int32) *corev1.Event {
	return &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      evName,
		},
		Reason:         "Preempted",
		Message:        "Preempted by pod " + preemptorRef + " on node worker-1",
		FirstTimestamp: metav1.NewTime(ts),
		LastTimestamp:  metav1.NewTime(ts),
		Count:          count,
		InvolvedObject: corev1.ObjectReference{
			Kind:      "Pod",
			Namespace: ns,
			Name:      victimName,
		},
	}
}

func schedPreemptGaugeVal(t *testing.T, ns, workload, reason string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_scheduler_preemption_storm_guard",
		map[string]string{"namespace": ns, "workload": workload, "reason": reason})
}

func TestSchedulerPreemptionStormGuardNoEventsPass(t *testing.T) {
	t.Cleanup(func() { schedPreemptStormGauge.Reset() })

	cs := fake.NewSimpleClientset(
		schedPreemptOwnedPod("apps", "web-1", "ReplicaSet", "web-rs", "rs-1", corev1.PodRunning, nil),
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewSchedulerPreemptionStormGuardCheck(p).(*schedPreemptGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected Pass=true with no Preempted events, got %+v", res)
	}
	for _, a := range cs.Actions() {
		resName := a.GetResource().Resource
		if resName != "events" && resName != "pods" && resName != "jobs" && resName != "cronjobs" {
			t.Fatalf("expected only events+pods+jobs+cronjobs lists (TTL auto-resume sweep), got %v", a)
		}
	}
}

func TestSchedulerPreemptionStormGuardDetection(t *testing.T) {
	base := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)

	t.Run("preemption_ping_pong detects >=3 preemptions in 15m window", func(t *testing.T) {
		t.Cleanup(func() { schedPreemptStormGauge.Reset() })

		vPod := schedPreemptOwnedPod("apps", "victim-0", "StatefulSet", "victim-sts", "sts-1", corev1.PodRunning, nil)
		pPod := schedPreemptOwnedPod("apps", "preemptor-pod-1", "Job", "burst-job", "job-1", corev1.PodPending, nil)

		ev1 := schedPreemptEvent("apps", "ev-1", "victim-0", "apps/preemptor-pod-1", base.Add(-12*time.Minute), 1)
		ev2 := schedPreemptEvent("apps", "ev-2", "victim-0", "apps/preemptor-pod-1", base.Add(-8*time.Minute), 1)
		ev3 := schedPreemptEvent("apps", "ev-3", "victim-0", "apps/preemptor-pod-1", base.Add(-2*time.Minute), 1)
		// Stale event outside 15m window for another pair should be ignored.
		evOld := schedPreemptEvent("apps", "ev-old", "victim-0", "apps/other-pod", base.Add(-20*time.Minute), 5)

		cs := fake.NewSimpleClientset(vPod, pPod, ev1, ev2, ev3, evOld)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPSchedPreemptGuardCheck := NewSchedulerPreemptionStormGuardCheck(p).(*schedPreemptGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPSchedPreemptGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected Fail on preemption_ping_pong")
		}
		if v, ok := schedPreemptGaugeVal(t, "apps", "burst-job", schedPreemptReasonPingPong); !ok || v != 1 {
			t.Fatalf("expected preemption_ping_pong gauge=1, got (%v, %v)", v, ok)
		}
		evs, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		if len(evs.Items) != 1 || evs.Items[0].Reason != schedPreemptEventReason {
			t.Fatalf("expected 1 %s Warning event, got %+v", schedPreemptEventReason, evs.Items)
		}
	})

	t.Run("failed_preemption_loop detects Pending >=10m after >=2 preemptions", func(t *testing.T) {
		t.Cleanup(func() { schedPreemptStormGauge.Reset() })

		unschedSince := base.Add(-12 * time.Minute)
		vPod := schedPreemptOwnedPod("apps", "victim-0", "ReplicaSet", "victim-rs", "rs-v", corev1.PodRunning, nil)
		pPod := schedPreemptOwnedPod("apps", "stuck-preemptor-0", "Job", "stuck-job", "job-s", corev1.PodPending, &unschedSince)

		ev1 := schedPreemptEvent("apps", "ev-1", "victim-0", "apps/stuck-preemptor-0", base.Add(-11*time.Minute), 2)

		cs := fake.NewSimpleClientset(vPod, pPod, ev1)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPSchedPreemptGuardCheck := NewSchedulerPreemptionStormGuardCheck(p).(*schedPreemptGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPSchedPreemptGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected Fail on failed_preemption_loop")
		}
		if v, ok := schedPreemptGaugeVal(t, "apps", "stuck-job", schedPreemptReasonFailedLoop); !ok || v != 1 {
			t.Fatalf("expected failed_preemption_loop gauge=1, got (%v, %v)", v, ok)
		}
		if _, ok := schedPreemptGaugeVal(t, "apps", "stuck-job", schedPreemptReasonPingPong); ok {
			t.Fatal("2 preemptions must not trigger preemption_ping_pong (requires >=3)")
		}
	})
}

func TestSchedulerPreemptionStormGuardOptInHealAndSafeties(t *testing.T) {
	base := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)

	t.Run("opt-in suspends Job with TTL annotation and auto-resumes on expiry", func(t *testing.T) {
		t.Cleanup(func() { schedPreemptStormGauge.Reset() })
		t.Setenv("NODE_AUTOMATION_PREEMPTION_STORM_HEAL_ENABLED", "true")

		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "batch",
				Name:      "hungry-job",
				UID:       "job-uid-1",
			},
			Spec: batchv1.JobSpec{
				Template: corev1.PodTemplateSpec{},
			},
		}
		vPod := schedPreemptOwnedPod("batch", "v-0", "ReplicaSet", "v-rs", "rs-1", corev1.PodRunning, nil)
		pPod := schedPreemptOwnedPod("batch", "hungry-job-abc", "Job", "hungry-job", "job-uid-1", corev1.PodPending, nil)
		ev := schedPreemptEvent("batch", "ev-burst", "v-0", "batch/hungry-job-abc", base.Add(-2*time.Minute), 3)

		cs := fake.NewSimpleClientset(job, vPod, pPod, ev)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPSchedPreemptGuardCheck := NewSchedulerPreemptionStormGuardCheck(p).(*schedPreemptGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPSchedPreemptGuardCheck
		// Dry-run must NOT suspend Job.
		_ = probetest.Drive(t, heal.WithForceDryRun(t.Context()), p, chk)
		gotJob, _ := cs.BatchV1().Jobs("batch").Get(t.Context(), "hungry-job", metav1.GetOptions{})
		if gotJob.Spec.Suspend != nil && *gotJob.Spec.Suspend {
			t.Fatal("dry-run must NOT suspend Job")
		}

		// Live run suspends Job + stamps pause-until TTL.
		_ = probetest.Drive(t, t.Context(), p, chk)
		gotJob, _ = cs.BatchV1().Jobs("batch").Get(t.Context(), "hungry-job", metav1.GetOptions{})
		if gotJob.Spec.Suspend == nil || !*gotJob.Spec.Suspend {
			t.Fatal("expected opt-in heal to set Job spec.suspend=true")
		}
		wantUntil := base.Add(schedPreemptPauseTTL).UTC().Format(time.RFC3339)
		if gotJob.Annotations[schedPreemptAnnoPauseUntil] != wantUntil {
			t.Fatalf("pause-until anno = %q, want %q", gotJob.Annotations[schedPreemptAnnoPauseUntil], wantUntil)
		}

		// Advance past TTL (+16m, events also expired) -> auto-resumes Job and clears TTL annotation.
		probetest.FreezeNow(p, base.Add(16*time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("expected Pass after storm events aged out, got %+v", res)
		}
		gotJob, _ = cs.BatchV1().Jobs("batch").Get(t.Context(), "hungry-job", metav1.GetOptions{})
		if gotJob.Spec.Suspend == nil || *gotJob.Spec.Suspend {
			t.Fatal("expected Job spec.suspend=false after TTL auto-resume")
		}
		if _, ok := gotJob.Annotations[schedPreemptAnnoPauseUntil]; ok {
			t.Fatalf("expected %s annotation cleared on auto-resume", schedPreemptAnnoPauseUntil)
		}
	})

	t.Run("Deployment, StatefulSet, and system namespaces are NEVER paused", func(t *testing.T) {
		t.Cleanup(func() { schedPreemptStormGauge.Reset() })
		t.Setenv("NODE_AUTOMATION_PREEMPTION_STORM_HEAL_ENABLED", "true")

		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-dep", UID: "dep-1"},
		}
		sysJob := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "sys-job", UID: "sys-job-1"},
		}
		vPod := schedPreemptOwnedPod("apps", "v-0", "ReplicaSet", "v-rs", "rs-v", corev1.PodRunning, nil)
		depPod := schedPreemptOwnedPod("apps", "web-dep-rs-1", "ReplicaSet", "web-dep-rs", "rs-dep", corev1.PodPending, nil)
		sysPod := schedPreemptOwnedPod("kube-system", "sys-job-0", "Job", "sys-job", "sys-job-1", corev1.PodPending, nil)

		evDep := schedPreemptEvent("apps", "ev-dep", "v-0", "apps/web-dep-rs-1", base.Add(-2*time.Minute), 4)
		evSys := schedPreemptEvent("kube-system", "ev-sys", "v-0", "kube-system/sys-job-0", base.Add(-2*time.Minute), 4)

		cs := fake.NewSimpleClientset(dep, sysJob, vPod, depPod, sysPod, evDep, evSys)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPSchedPreemptGuardCheck := NewSchedulerPreemptionStormGuardCheck(p).(*schedPreemptGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPSchedPreemptGuardCheck
		_ = probetest.Drive(t, t.Context(), p, chk)

		gotSysJob, _ := cs.BatchV1().Jobs("kube-system").Get(t.Context(), "sys-job", metav1.GetOptions{})
		if gotSysJob.Spec.Suspend != nil && *gotSysJob.Spec.Suspend {
			t.Fatal("system namespace Job must NEVER be paused")
		}
		for _, a := range cs.Actions() {
			if a.GetVerb() == "patch" && a.GetResource().Resource == "deployments" {
				t.Fatalf("Deployment must NEVER be patched/paused, got %v", a)
			}
			if a.GetVerb() == "patch" && a.GetResource().Resource == "statefulsets" {
				t.Fatalf("StatefulSet must NEVER be patched/paused, got %v", a)
			}
		}
	})

	t.Run("detect-only by default and self-heal disabled annotation suppress Job pause", func(t *testing.T) {
		t.Cleanup(func() { schedPreemptStormGauge.Reset() })

		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   "batch",
				Name:        "optout-job",
				UID:         "job-optout",
				Annotations: map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled},
			},
		}
		vPod := schedPreemptOwnedPod("batch", "v-0", "ReplicaSet", "v-rs", "rs-1", corev1.PodRunning, nil)
		pPod := schedPreemptOwnedPod("batch", "optout-job-0", "Job", "optout-job", "job-optout", corev1.PodPending, nil)
		ev := schedPreemptEvent("batch", "ev-1", "v-0", "batch/optout-job-0", base.Add(-2*time.Minute), 3)

		// Default env (false) -> no patch.
		cs := fake.NewSimpleClientset(job, vPod, pPod, ev)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPSchedPreemptGuardCheck := NewSchedulerPreemptionStormGuardCheck(p).(*schedPreemptGuardCheck)
		probetest.FreezeNow(p, base)
		_ = probetest.Drive(t, t.Context(), p, chkPSchedPreemptGuardCheck)
		got, _ := cs.BatchV1().Jobs("batch").Get(t.Context(), "optout-job", metav1.GetOptions{})
		if got.Spec.Suspend != nil && *got.Spec.Suspend {
			t.Fatal("default detect-only mode must NOT pause Job")
		}

		// Opt-in true but self-heal=disabled -> no patch.
		t.Setenv("NODE_AUTOMATION_PREEMPTION_STORM_HEAL_ENABLED", "true")
		p2 := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p2, base)
		_ = probetest.Drive(t, t.Context(), p2, NewSchedulerPreemptionStormGuardCheck(p2).(*schedPreemptGuardCheck))
		got, _ = cs.BatchV1().Jobs("batch").Get(t.Context(), "optout-job", metav1.GetOptions{})
		if got.Spec.Suspend != nil && *got.Spec.Suspend {
			t.Fatal("self-heal=disabled annotation must suppress Job pause")
		}
	})
}

func TestSchedulerPreemptionStormGuardWindowGatingSeriesAndRSNormalization(t *testing.T) {
	base := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)

	t.Run("old FirstTimestamp clamps ev.Count to 1", func(t *testing.T) {
		t.Cleanup(func() { schedPreemptStormGauge.Reset() })

		vPod := schedPreemptOwnedPod("apps", "victim-0", "StatefulSet", "victim-sts", "sts-1", corev1.PodRunning, nil)
		pPod := schedPreemptOwnedPod("apps", "burst-job-0", "Job", "burst-job", "job-1", corev1.PodPending, nil)
		// Event started 24h ago with cumulative Count=10 and repeated once 1m ago -> only 1 inside window.
		ev := schedPreemptEvent("apps", "ev-cumulative", "victim-0", "apps/burst-job-0", base.Add(-1*time.Minute), 10)
		ev.FirstTimestamp = metav1.NewTime(base.Add(-24 * time.Hour))

		cs := fake.NewSimpleClientset(vPod, pPod, ev)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewSchedulerPreemptionStormGuardCheck(p).(*schedPreemptGuardCheck)
		probetest.FreezeNow(p, base)
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("cumulative event from 24h ago should only count 1 in window (<3), got %+v", res)
		}
	})

	t.Run("Series events gate Series.Count on EventTime window", func(t *testing.T) {
		t.Cleanup(func() { schedPreemptStormGauge.Reset() })

		vPod := schedPreemptOwnedPod("apps", "victim-0", "StatefulSet", "victim-sts", "sts-1", corev1.PodRunning, nil)
		pPodOld := schedPreemptOwnedPod("apps", "old-job-0", "Job", "old-job", "job-old", corev1.PodPending, nil)
		pPodNew := schedPreemptOwnedPod("apps", "new-job-0", "Job", "new-job", "job-new", corev1.PodPending, nil)

		evOldSeries := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-series-old"},
			Reason:         "Preempted",
			Message:        "Preempted by pod apps/old-job-0 on node worker-1",
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "victim-0"},
			EventTime:      metav1.NewMicroTime(base.Add(-24 * time.Hour)),
			Series:         &corev1.EventSeries{Count: 10, LastObservedTime: metav1.NewMicroTime(base.Add(-time.Minute))},
		}
		evNewSeries := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-series-new"},
			Reason:         "Preempted",
			Message:        "Preempted by pod apps/new-job-0 on node worker-1",
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "victim-0"},
			EventTime:      metav1.NewMicroTime(base.Add(-5 * time.Minute)),
			Series:         &corev1.EventSeries{Count: 3, LastObservedTime: metav1.NewMicroTime(base.Add(-time.Minute))},
		}

		cs := fake.NewSimpleClientset(vPod, pPodOld, pPodNew, evOldSeries, evNewSeries)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewSchedulerPreemptionStormGuardCheck(p).(*schedPreemptGuardCheck)
		probetest.FreezeNow(p, base)
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected Fail for recent Series burst")
		}
		if _, ok := schedPreemptGaugeVal(t, "apps", "old-job", schedPreemptReasonPingPong); ok {
			t.Fatal("old EventTime Series must only count 1 and not trigger ping_pong")
		}
		if v, ok := schedPreemptGaugeVal(t, "apps", "new-job", schedPreemptReasonPingPong); !ok || v != 1 {
			t.Fatalf("recent EventTime Series must trigger ping_pong, got (%v, %v)", v, ok)
		}
	})

	t.Run("ReplicaSet owner normalizes to Deployment name in metric label", func(t *testing.T) {
		t.Cleanup(func() { schedPreemptStormGauge.Reset() })

		vPod := schedPreemptOwnedPod("apps", "victim-0", "StatefulSet", "victim-sts", "sts-1", corev1.PodRunning, nil)
		pPod := schedPreemptOwnedPod("apps", "api-gw-7f9b8c-xyz", "ReplicaSet", "api-gw-7f9b8c", "rs-1", corev1.PodPending, nil)
		ev := schedPreemptEvent("apps", "ev-rs", "victim-0", "apps/api-gw-7f9b8c-xyz", base.Add(-2*time.Minute), 3)

		cs := fake.NewSimpleClientset(vPod, pPod, ev)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewSchedulerPreemptionStormGuardCheck(p).(*schedPreemptGuardCheck)
		probetest.FreezeNow(p, base)
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected Fail on ReplicaSet-owned preemptor storm")
		}
		if v, ok := schedPreemptGaugeVal(t, "apps", "api-gw", schedPreemptReasonPingPong); !ok || v != 1 {
			t.Fatalf("expected normalized Deployment label workload=api-gw, got (%v, %v)", v, ok)
		}
		if _, ok := schedPreemptGaugeVal(t, "apps", "api-gw-7f9b8c", schedPreemptReasonPingPong); ok {
			t.Fatal("raw ReplicaSet name with pod-template-hash must not appear in metric label")
		}
	})
}

func TestSchedulerPreemptionStormGuardM14TTLResumeWhenDisabledAndCrossCheckHold(t *testing.T) {
	t.Cleanup(func() { schedPreemptStormGauge.Reset() })
	base := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)

	// Job 1: paused solely by scheduler-preemption-storm-guard, expired TTL, heal disabled -> MUST still auto-resume!
	jobOwned := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "batch",
			Name:      "expired-job",
			UID:       "job-exp-1",
			Annotations: map[string]string{
				schedPreemptAnnoPauseUntil: base.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
			},
		},
		Spec: batchv1.JobSpec{Suspend: ptr.To(true)},
	}
	// Job 2: storm TTL expired, BUT scheduler-watchdog's preemption-suspended-until is still active -> MUST stay suspended!
	jobHeldByOther := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "batch",
			Name:      "shared-job",
			UID:       "job-shared-1",
			Annotations: map[string]string{
				schedPreemptAnnoPauseUntil:                   base.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
				"passiontech.dev/preemption-suspended-until": base.Add(15 * time.Minute).UTC().Format(time.RFC3339),
			},
		},
		Spec: batchv1.JobSpec{Suspend: ptr.To(true)},
	}

	cs := fake.NewSimpleClientset(jobOwned, jobHeldByOther)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewSchedulerPreemptionStormGuardCheck(p).(*schedPreemptGuardCheck)
	if chk.healEnabled {
		t.Fatal("expected healEnabled=false by default")
	}
	probetest.FreezeNow(p, base)
	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("unexpected result: %+v", res)
	}

	gotOwned, _ := cs.BatchV1().Jobs("batch").Get(t.Context(), "expired-job", metav1.GetOptions{})
	if gotOwned.Spec.Suspend == nil || *gotOwned.Spec.Suspend {
		t.Fatal("expected expired Job to auto-resume even with healEnabled=false (M14)")
	}
	gotHeld, _ := cs.BatchV1().Jobs("batch").Get(t.Context(), "shared-job", metav1.GetOptions{})
	if gotHeld.Spec.Suspend == nil || !*gotHeld.Spec.Suspend {
		t.Fatal("expected Job to remain suspended while sibling preemption-suspended-until TTL is active (M14)")
	}

	// M10: resumeBatchObject must respect dry-run via c.HealAllowed before unsuspending.
	jobDry := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "batch",
			Name:      "dry-resume-job",
			UID:       "job-dry-1",
			Annotations: map[string]string{
				schedPreemptAnnoPauseUntil: base.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
			},
		},
		Spec: batchv1.JobSpec{Suspend: ptr.To(true)},
	}
	csDry := fake.NewSimpleClientset(jobDry)
	pDry := probetest.NewDeps(csDry, probetest.OpDyn())
	probetest.FreezeNow(pDry, base)
	chkDry := NewSchedulerPreemptionStormGuardCheck(pDry).(*schedPreemptGuardCheck)
	sctxDry := heal.WithForceDryRun(probetest.SweepCtx(t.Context(), pDry))
	_ = chkDry.Run(sctxDry)
	probetest.VerifySweep(sctxDry)
	gotDry, _ := csDry.BatchV1().Jobs("batch").Get(t.Context(), "dry-resume-job", metav1.GetOptions{})
	if gotDry.Spec.Suspend == nil || !*gotDry.Spec.Suspend {
		t.Fatal("M10: resumeBatchObject must not unsuspend Job under dry-run")
	}
}
