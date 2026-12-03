// scheduler_watchdog_test.go — coverage for the
// scheduler-watchdog check (cp-freeze-heal + preemption-cascade-signal).
package apiserver

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// cp-freeze-heal — a pod Pending >5m with no PodScheduled condition while
// Ready workers exist fails the check and raises the frozen gauge;
// a healthy shape passes and clears it.
func TestCheckSchedulerFrozen(t *testing.T) {
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false),
		probetest.PendingUnscheduledPod("apps", "stuck-1", 10*time.Minute, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewSchedulerWatchdogCheck(p)); res.Pass {
		t.Fatal("frozen scheduler shape passed")
	}
	m := probetest.FindMetric(t, "node_automation_scheduler_frozen", map[string]string{})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("scheduler_frozen=%v, want 1", m)
	}
}

func TestCheckSchedulerFrozenHealthy(t *testing.T) {
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false),
		probetest.PendingUnscheduledPod("apps", "verdict", 10*time.Minute, true))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewSchedulerWatchdogCheck(p)); !res.Pass {
		t.Fatalf("PodScheduled=False verdict pod misread as frozen: %+v", res)
	}
}

// ---------------------------------------------------------------------------
// preemption-cascade-signal — PriorityClass preemption cascade
// ---------------------------------------------------------------------------

// preemptedEvent builds a recent reason=Preempted event — the
// scheduler's domino-eviction signal. The timestamp rides
// LastTimestamp (the recurring-event clock kube.EventTime prefers).
func preemptedEvent(ns, name string, age time.Duration) *corev1.Event {
	return &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			CreationTimestamp: metav1.NewTime(time.Now().Add(-age)),
		},
		Reason:        "Preempted",
		LastTimestamp: metav1.NewTime(time.Now().Add(-age)),
	}
}

// More than schedulerPreemptionMax Preempted events inside the
// window is a domino cascade — FAIL + storm gauge, even on an
// otherwise healthy cluster.
func TestCheckSchedulerPreemptionStorm(t *testing.T) {
	objs := []runtime.Object{probetest.ReadyWorkerNode("w1", "", 0, false)}
	for i := 0; i < schedulerPreemptionMax+1; i++ {
		objs = append(objs,
			preemptedEvent("apps", fmt.Sprintf("ev-%d", i), time.Minute))
	}
	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewSchedulerWatchdogCheck(p))
	if res.Pass {
		t.Fatalf("preemption storm must fail: %+v", res)
	}
	m := probetest.FindMetric(t, "node_automation_scheduler_preemption_storm",
		map[string]string{})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("preemption_storm=%v, want 1", m)
	}
}

// The storm verdict must never read "0 pods pending >=5m..." — with
// nothing stuck pending the all-clear wording carries the storm
// finding alone (the count phrase would misread an all-clear as a
// stuck scheduler).
func TestCheckSchedulerStormZeroPendingVerdict(t *testing.T) {
	objs := []runtime.Object{probetest.ReadyWorkerNode("w1", "", 0, false)}
	for i := range schedulerPreemptionMax + 1 {
		objs = append(objs,
			preemptedEvent("apps", fmt.Sprintf("ev-%d", i), time.Minute))
	}
	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewSchedulerWatchdogCheck(p))
	if res.Pass {
		t.Fatalf("preemption storm must fail: %+v", res)
	}
	if strings.Contains(res.Why, "0 pods pending") {
		t.Fatalf("verdict must not read a 0-pending count: %q", res.Why)
	}
	if !strings.Contains(res.Why, "preemption storm") {
		t.Fatalf("verdict must still carry the storm finding: %q", res.Why)
	}
}

// At-or-under the ceiling, stale events, and non-Preempted noise all
// stay quiet — ordinary placement churn must never read as a storm.
func TestCheckSchedulerPreemptionChurnQuiet(t *testing.T) {
	objs := []runtime.Object{probetest.ReadyWorkerNode("w1", "", 0, false)}
	for i := 0; i < schedulerPreemptionMax; i++ {
		objs = append(objs,
			preemptedEvent("apps", fmt.Sprintf("fresh-%d", i), time.Minute))
	}
	for i := 0; i < 5; i++ {
		// Outside the 5m window — a stale cascade tail is not a
		// live storm.
		objs = append(objs,
			preemptedEvent("apps", fmt.Sprintf("stale-%d", i), 30*time.Minute))
		// Same age, wrong reason — Scheduled chatter never counts.
		e := preemptedEvent("apps", fmt.Sprintf("sched-%d", i), time.Minute)
		e.Reason = "Scheduled"
		objs = append(objs, e)
	}
	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewSchedulerWatchdogCheck(p))
	if !res.Pass {
		t.Fatalf("under-ceiling churn must pass: %+v", res)
	}
	m := probetest.FindMetric(t, "node_automation_scheduler_preemption_storm",
		map[string]string{})
	if m == nil || m.GetGauge().GetValue() != 0 {
		t.Fatalf("preemption_storm=%v, want 0", m)
	}
}

// An events-list failure is a tolerated sub-failure — the check
// reports Infra but the frozen signal still judges on its own
// evidence (and an inconclusive storm is never a clean pass).
func TestCheckSchedulerPreemptionListError(t *testing.T) {
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false))
	cs.PrependReactor("list", "events",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewSchedulerWatchdogCheck(p))
	if res.Infra == nil {
		t.Fatalf("events list failure must surface as Infra: %+v", res)
	}
}

// A Pending pod parked behind SchedulingGates is NOT freeze evidence:
// the scheduler is forbidden from touching it by design — a gated pod
// must never raise the frozen gauge on an otherwise healthy cluster.
func TestCheckSchedulerFrozenIgnoresSchedulingGates(t *testing.T) {
	gated := probetest.PendingUnscheduledPod("apps", "gated-1", 10*time.Minute, false)
	gated.Spec.SchedulingGates = []corev1.PodSchedulingGate{{Name: "example.com/hold"}}
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false),
		gated)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewSchedulerWatchdogCheck(p)); !res.Pass {
		t.Fatalf("scheduling-gated pod misread as frozen scheduler: %+v", res)
	}
	m := probetest.FindMetric(t, "node_automation_scheduler_frozen", map[string]string{})
	if m != nil && m.GetGauge().GetValue() != 0 {
		t.Fatalf("scheduler_frozen=%v, want 0 for a gated pod", m.GetGauge().GetValue())
	}
}

func TestCheckSchedulerPreservesPreemptionStormWhenNodesListFails(t *testing.T) {
	objs := []runtime.Object{}
	for i := range schedulerPreemptionMax + 1 {
		objs = append(objs, preemptedEvent("apps", fmt.Sprintf("ev-%d", i), time.Minute))
	}
	cs := fake.NewSimpleClientset(objs...)
	cs.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("nodes list failed")
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewSchedulerWatchdogCheck(p))
	if res.Infra == nil {
		t.Fatal("expected Infra error when nodes list fails")
	}
	if res.Pass || !strings.Contains(res.Why, "preemption storm") {
		t.Fatalf("expected preemption storm finding preserved despite nodes list error, got %+v", res)
	}
}

// ---------------------------------------------------------------------------
// W10-4 — PriorityClass Preemption Loop Breaker
// ---------------------------------------------------------------------------

func preemptionPendingPod(ns, name string, owner metav1.OwnerReference, prio int32, nominatedNode string, base time.Time) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("uid-" + ns + "-" + name),
			CreationTimestamp: metav1.NewTime(base.Add(-2 * time.Minute)),
			OwnerReferences:   []metav1.OwnerReference{owner},
		},
		Spec: corev1.PodSpec{
			Priority:          ptr.To(prio),
			PriorityClassName: "high-priority",
		},
		Status: corev1.PodStatus{
			Phase:             corev1.PodPending,
			NominatedNodeName: nominatedNode,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodScheduled,
				Status: corev1.ConditionFalse,
				Reason: corev1.PodReasonUnschedulable,
			}},
		},
	}
}

func preemptedVictimEvent(ns, evName, victimName, preemptorNS, preemptorPod, node string, at time.Time) *corev1.Event {
	msg := fmt.Sprintf("Preempted by %s/%s", preemptorNS, preemptorPod)
	if node != "" {
		msg += " on node " + node
	}
	return &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              evName,
			CreationTimestamp: metav1.NewTime(at),
		},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: ns, Name: victimName},
		Reason:         "Preempted",
		Message:        msg,
		LastTimestamp:  metav1.NewTime(at),
	}
}

func TestPreemptionLoopDetectionAndOwnerNormalization(t *testing.T) {
	testutil.CleanupMetric(t, preemptionLoopActiveGauge, "apps", "burst-api", "Deployment")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "burst-api", UID: "dep-uid"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(4))},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "burst-api-7f9b8c",
			UID:       "rs-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "Deployment", Name: "burst-api", UID: "dep-uid", Controller: ptr.To(true),
			}},
		},
	}
	pendingPod := preemptionPendingPod("apps", "burst-api-7f9b8c-abcde",
		metav1.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "burst-api-7f9b8c", UID: "rs-uid", Controller: ptr.To(true)},
		1000, "w1", base)

	// Also ensure a SchedulingGated pod is ignored even if nominated/pending.
	gatedPod := preemptionPendingPod("apps", "gated-high-0",
		metav1.OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: "gated-job", Controller: ptr.To(true)},
		1000, "", base)
	gatedPod.Spec.SchedulingGates = []corev1.PodSchedulingGate{{Name: "hold.example.com/gate"}}

	objs := []runtime.Object{
		probetest.ReadyWorkerNode("w1", "", 0, false),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}},
		dep, rs, pendingPod, gatedPod,
	}
	for i := range 5 {
		objs = append(objs, preemptedVictimEvent("default", fmt.Sprintf("v-ev-%d", i),
			fmt.Sprintf("victim-%d", i), "apps", pendingPod.Name, "w1", base.Add(-time.Duration(i+1)*time.Minute)))
	}
	// Stale event outside 10m window for gated pod.
	for i := range 5 {
		ev := preemptedVictimEvent("default", fmt.Sprintf("g-ev-%d", i),
			fmt.Sprintf("gvictim-%d", i), "apps", gatedPod.Name, "", base.Add(-2*time.Minute))
		objs = append(objs, ev)
	}

	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewSchedulerWatchdogCheck(p).(*schedulerWatchdogCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || !strings.Contains(res.Why, "preemption loop: Deployment apps/burst-api") {
		t.Fatalf("expected preemption loop finding for Deployment apps/burst-api, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_preemption_loop_active",
		map[string]string{"namespace": "apps", "workload": "burst-api", "kind": "Deployment"}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected node_automation_preemption_loop_active=1 for Deployment apps/burst-api, got %v", m)
	}
	if mGated := probetest.FindMetric(t, "node_automation_preemption_loop_active",
		map[string]string{"namespace": "apps", "workload": "gated-job", "kind": "Job"}); mGated != nil {
		t.Fatalf("scheduling-gated pod must never raise preemption loop gauge, got %v", mGated)
	}

	// Breaker is opt-in (default false): Deployment replicas must remain 4.
	gotDep, err := cs.AppsV1().Deployments("apps").Get(t.Context(), "burst-api", metav1.GetOptions{})
	if err != nil || *gotDep.Spec.Replicas != 4 {
		t.Fatalf("expected replicas=4 with breaker disabled, got %d (err=%v)", *gotDep.Spec.Replicas, err)
	}

	events, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(events.Items) == 0 || events.Items[0].Reason != schedulerPreemptionEventReason {
		t.Fatalf("expected PreemptionLoopDetected Warning Event, got %+v (err=%v)", events, err)
	}

	// Advance +12m (events now outside 10m window): gauge should clear and check pass.
	probetest.FreezeNow(p, base.Add(12*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass {
		t.Fatalf("expected Pass after preemption window expired, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_preemption_loop_active",
		map[string]string{"namespace": "apps", "workload": "burst-api", "kind": "Deployment"}); m != nil {
		t.Fatalf("expected cleared preemption loop metric after recovery, got %v", m)
	}
}

func TestPreemptionBreakerSuspendsJobAndAutoRestores(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_PREEMPTION_BREAKER_ENABLED", "true")
	testutil.CleanupMetric(t, preemptionLoopActiveGauge, "apps", "heavy-ml", "Job")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "heavy-ml", UID: "job-uid"},
		Spec:       batchv1.JobSpec{Parallelism: ptr.To(int32(1))},
	}
	pod := preemptionPendingPod("apps", "heavy-ml-abc",
		metav1.OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: "heavy-ml", UID: "job-uid", Controller: ptr.To(true)},
		5000, "w1", base)

	objs := []runtime.Object{
		probetest.ReadyWorkerNode("w1", "", 0, false),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}},
		job, pod,
	}
	for i := range 5 {
		// Attribute via NominatedNodeName ("on node w1").
		objs = append(objs, &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "default", Name: fmt.Sprintf("ev-node-%d", i), CreationTimestamp: metav1.NewTime(base.Add(-time.Minute))},
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "default", Name: fmt.Sprintf("victim-%d", i)},
			Reason:         "Preempted",
			Message:        "Preempted by a pod on node w1",
			LastTimestamp:  metav1.NewTime(base.Add(-time.Minute)),
		})
	}

	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewSchedulerWatchdogCheck(p).(*schedulerWatchdogCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected FAIL on Job preemption loop")
	}

	gotJob, err := cs.BatchV1().Jobs("apps").Get(t.Context(), "heavy-ml", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get job: %v", err)
	}
	if gotJob.Spec.Suspend == nil || !*gotJob.Spec.Suspend {
		t.Fatalf("expected Job spec.suspend=true, got %v", gotJob.Spec.Suspend)
	}
	if gotJob.Annotations[annoPreemptionSuspendedUntil] == "" {
		t.Fatalf("expected %s annotation stamped on Job", annoPreemptionSuspendedUntil)
	}

	// Advance +31m (TTL expired, no active Preempted events): Job should auto-restore.
	probetest.FreezeNow(p, base.Add(31*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass {
		t.Fatalf("expected Pass after preemption loop subsided, got %+v", res2)
	}
	restoredJob, err := cs.BatchV1().Jobs("apps").Get(t.Context(), "heavy-ml", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get restored job: %v", err)
	}
	if restoredJob.Spec.Suspend == nil || *restoredJob.Spec.Suspend {
		t.Fatalf("expected Job auto-restored to suspend=false after 30m TTL, got %v", restoredJob.Spec.Suspend)
	}
	if restoredJob.Annotations[annoPreemptionSuspendedUntil] != "" {
		t.Fatalf("expected TTL annotation cleared on restore, got %q", restoredJob.Annotations[annoPreemptionSuspendedUntil])
	}

	// M14: scheduler-watchdog must NOT unsuspend a Job while scheduler-preemption-storm-guard's TTL pause is still active.
	heldJob := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "held-by-storm-guard",
			UID:       "job-held-storm",
			Annotations: map[string]string{
				annoPreemptionSuspendedUntil:             base.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
				"passiontech.dev/preemption-pause-until": base.Add(40 * time.Minute).UTC().Format(time.RFC3339),
			},
		},
		Spec: batchv1.JobSpec{Suspend: ptr.To(true)},
	}
	csHeld := fake.NewSimpleClientset(heldJob)
	pHeld := probetest.NewDeps(csHeld, probetest.OpDyn())
	chkHeld := NewSchedulerWatchdogCheck(pHeld)
	probetest.FreezeNow(pHeld, base.Add(31*time.Minute))
	_ = probetest.Drive(t, t.Context(), pHeld, chkHeld)
	gotHeld, _ := csHeld.BatchV1().Jobs("apps").Get(t.Context(), "held-by-storm-guard", metav1.GetOptions{})
	if gotHeld.Spec.Suspend == nil || !*gotHeld.Spec.Suspend {
		t.Fatal("expected Job to remain suspended while sibling preemption-pause-until TTL is active (M14)")
	}
}

func TestPreemptionBreakerTrimsDeploymentSurplusAndAutoRestores(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_PREEMPTION_BREAKER_ENABLED", "true")
	testutil.CleanupMetric(t, preemptionLoopActiveGauge, "apps", "gpu-worker", "Deployment")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "gpu-worker", UID: "dep-uid"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(5))},
		Status:     appsv1.DeploymentStatus{ReadyReplicas: 2},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "gpu-worker-rs1", UID: "rs-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "Deployment", Name: "gpu-worker", UID: "dep-uid", Controller: ptr.To(true),
			}},
		},
	}
	rsRef := metav1.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "gpu-worker-rs1", UID: "rs-uid", Controller: ptr.To(true)}
	// 2 Running pods + 1 Running-unready pod => floor=3 so Running pods are NEVER touched!
	run1 := probetest.PodWithPhase("apps", "gpu-worker-rs1-r1", corev1.PodRunning, true, time.Hour)
	run1.OwnerReferences = []metav1.OwnerReference{rsRef}
	run2 := probetest.PodWithPhase("apps", "gpu-worker-rs1-r2", corev1.PodRunning, true, time.Hour)
	run2.OwnerReferences = []metav1.OwnerReference{rsRef}
	run3 := probetest.PodWithPhase("apps", "gpu-worker-rs1-r3", corev1.PodRunning, false, 10*time.Minute)
	run3.OwnerReferences = []metav1.OwnerReference{rsRef}
	pendingPod := preemptionPendingPod("apps", "gpu-worker-rs1-p1", rsRef, 2000, "w1", base)

	objs := []runtime.Object{
		probetest.ReadyWorkerNode("w1", "", 0, false),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}},
		dep, rs, run1, run2, run3, pendingPod,
	}
	for i := range 5 {
		objs = append(objs, preemptedVictimEvent("apps", fmt.Sprintf("dv-%d", i),
			fmt.Sprintf("victim-%d", i), "apps", pendingPod.Name, "w1", base.Add(-time.Minute)))
	}

	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewSchedulerWatchdogCheck(p).(*schedulerWatchdogCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected FAIL on Deployment preemption loop")
	}

	gotDep, err := cs.AppsV1().Deployments("apps").Get(t.Context(), "gpu-worker", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get dep: %v", err)
	}
	if *gotDep.Spec.Replicas != 3 {
		t.Fatalf("expected trimmed replicas=3 (preserving all 3 Running pods), got %d", *gotDep.Spec.Replicas)
	}
	if gotDep.Annotations[annoPreemptionOrigReplicas] != "5" {
		t.Fatalf("expected orig-replicas=5, got %q", gotDep.Annotations[annoPreemptionOrigReplicas])
	}
	if gotDep.Annotations[annoPreemptionTrimmedReplicas] != "3" {
		t.Fatalf("expected trimmed-replicas=3, got %q", gotDep.Annotations[annoPreemptionTrimmedReplicas])
	}
	if gotDep.Annotations[annoPreemptionSuspendedUntil] == "" {
		t.Fatalf("expected %s annotation set", annoPreemptionSuspendedUntil)
	}

	// Advance +31m with no active loop -> restores spec.replicas=5 and clears annotations.
	probetest.FreezeNow(p, base.Add(31*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass {
		t.Fatalf("expected Pass after preemption loop ended, got %+v", res2)
	}
	restoredDep, err := cs.AppsV1().Deployments("apps").Get(t.Context(), "gpu-worker", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get restored dep: %v", err)
	}
	if *restoredDep.Spec.Replicas != 5 {
		t.Fatalf("expected Deployment auto-restored to 5 replicas, got %d", *restoredDep.Spec.Replicas)
	}
	if restoredDep.Annotations[annoPreemptionOrigReplicas] != "" ||
		restoredDep.Annotations[annoPreemptionTrimmedReplicas] != "" ||
		restoredDep.Annotations[annoPreemptionSuspendedUntil] != "" {
		t.Fatalf("expected preemption annotations cleared on restore, got %+v", restoredDep.Annotations)
	}
}

func TestPreemptionBreakerSystemAndStatefulSetAlertOnlyAndDryRun(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_PREEMPTION_BREAKER_ENABLED", "true")
	testutil.CleanupMetric(t, preemptionLoopActiveGauge, "apps", "db-sts", "StatefulSet")
	testutil.CleanupMetric(t, preemptionLoopActiveGauge, "kube-system", "coredns-burst", "Deployment")
	testutil.CleanupMetric(t, preemptionLoopActiveGauge, "tier-sys", "sys-job", "Job")
	testutil.CleanupMetric(t, preemptionLoopActiveGauge, "apps", "dryrun-job", "Job")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "db-sts", UID: "sts-uid"},
		Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To(int32(3))},
	}
	stsPod := preemptionPendingPod("apps", "db-sts-0",
		metav1.OwnerReference{APIVersion: "apps/v1", Kind: "StatefulSet", Name: "db-sts", UID: "sts-uid", Controller: ptr.To(true)},
		1000, "", base)

	sysDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "coredns-burst", UID: "sdep-uid"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(5))},
	}
	sysPod := preemptionPendingPod("kube-system", "coredns-burst-p1",
		metav1.OwnerReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "coredns-burst", UID: "sdep-uid", Controller: ptr.To(true)},
		1000, "", base)

	tierJob := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: "tier-sys", Name: "sys-job", UID: "tjob-uid"},
	}
	tierPod := preemptionPendingPod("tier-sys", "sys-job-p1",
		metav1.OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: "sys-job", UID: "tjob-uid", Controller: ptr.To(true)},
		1000, "", base)

	dryJob := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "apps",
			Name:        "dryrun-job",
			UID:         "djob-uid",
			Annotations: map[string]string{"passiontech.dev/self-heal": "audit"},
		},
	}
	dryPod := preemptionPendingPod("apps", "dryrun-job-p1",
		metav1.OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: "dryrun-job", UID: "djob-uid", Controller: ptr.To(true)},
		1000, "", base)

	objs := []runtime.Object{
		probetest.ReadyWorkerNode("w1", "", 0, false),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "tier-sys", Labels: map[string]string{labelPlatformTier: platformTierSystem}}},
		sts, stsPod, sysDep, sysPod, tierJob, tierPod, dryJob, dryPod,
	}
	for i := range 5 {
		objs = append(objs,
			preemptedVictimEvent("apps", fmt.Sprintf("sts-ev-%d", i), fmt.Sprintf("sv-%d", i), "apps", stsPod.Name, "", base.Add(-time.Minute)),
			preemptedVictimEvent("apps", fmt.Sprintf("sdep-ev-%d", i), fmt.Sprintf("dv-%d", i), "kube-system", sysPod.Name, "", base.Add(-time.Minute)),
			preemptedVictimEvent("apps", fmt.Sprintf("tjob-ev-%d", i), fmt.Sprintf("tv-%d", i), "tier-sys", tierPod.Name, "", base.Add(-time.Minute)),
			preemptedVictimEvent("apps", fmt.Sprintf("djob-ev-%d", i), fmt.Sprintf("jv-%d", i), "apps", dryPod.Name, "", base.Add(-time.Minute)),
		)
	}

	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewSchedulerWatchdogCheck(p).(*schedulerWatchdogCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected FAIL on preemption loops")
	}

	if got, _ := cs.AppsV1().StatefulSets("apps").Get(t.Context(), "db-sts", metav1.GetOptions{}); *got.Spec.Replicas != 3 {
		t.Fatalf("StatefulSet must stay untouched, got replicas=%d", *got.Spec.Replicas)
	}
	if got, _ := cs.AppsV1().Deployments("kube-system").Get(t.Context(), "coredns-burst", metav1.GetOptions{}); *got.Spec.Replicas != 5 {
		t.Fatalf("kube-system Deployment must stay untouched, got replicas=%d", *got.Spec.Replicas)
	}
	if got, _ := cs.BatchV1().Jobs("tier-sys").Get(t.Context(), "sys-job", metav1.GetOptions{}); got.Spec.Suspend != nil && *got.Spec.Suspend {
		t.Fatalf("platform.passiontech.dev/tier=system Job must stay untouched")
	}
	if got, _ := cs.BatchV1().Jobs("apps").Get(t.Context(), "dryrun-job", metav1.GetOptions{}); got.Spec.Suspend != nil && *got.Spec.Suspend {
		t.Fatalf("self-heal=audit Job must NOT be suspended (dry-run)")
	}
	_ = heal.ConfigureDryRun
}

func TestPreemptionBreakerScaleZeroAbortAndOrphanCleanup(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_PREEMPTION_BREAKER_ENABLED", "true")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// 1. Deployment trimmed from 5->3, then operator/HPA scaled to 0 during TTL;
	//    Flux labels present must NOT block bookkeeping annotation cleanup,
	//    and spec.replicas must stay 0 (never resurrected to 5).
	scaledZeroDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "scaled-zero",
			UID:       "sz-uid",
			Labels: map[string]string{
				"kustomize.toolkit.fluxcd.io/name": "apps",
			},
			Annotations: map[string]string{
				annoPreemptionOrigReplicas:    "5",
				annoPreemptionTrimmedReplicas: "3",
				annoPreemptionSuspendedUntil:  base.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
			},
		},
		Spec: appsv1.DeploymentSpec{Replicas: ptr.To(int32(0))},
	}

	// 2. Deployment with orphaned preemption-suspended-until (missing orig-replicas)
	//    must have its orphaned annotation cleared rather than staying stuck forever.
	orphanDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "orphan-ttl",
			UID:       "or-uid",
			Labels: map[string]string{
				"kustomize.toolkit.fluxcd.io/name": "apps",
			},
			Annotations: map[string]string{
				annoPreemptionSuspendedUntil: base.Add(10 * time.Minute).UTC().Format(time.RFC3339),
			},
		},
		Spec: appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}

	// 3. Manually resumed Job with Flux labels must still clear its bookkeeping annotation.
	resumedJob := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "resumed-job",
			UID:       "rj-uid",
			Labels: map[string]string{
				"kustomize.toolkit.fluxcd.io/name": "apps",
			},
			Annotations: map[string]string{
				annoPreemptionSuspendedUntil: base.Add(10 * time.Minute).UTC().Format(time.RFC3339),
			},
		},
		Spec: batchv1.JobSpec{Suspend: ptr.To(false)},
	}

	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}},
		scaledZeroDep,
		orphanDep,
		resumedJob,
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewSchedulerWatchdogCheck(p).(*schedulerWatchdogCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass when no preemption events active, got %+v", res)
	}

	gotSZ, err := cs.AppsV1().Deployments("apps").Get(t.Context(), "scaled-zero", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get scaled-zero dep: %v", err)
	}
	if *gotSZ.Spec.Replicas != 0 {
		t.Fatalf("scaled-to-zero Deployment must NOT be resurrected, got replicas=%d", *gotSZ.Spec.Replicas)
	}
	if gotSZ.Annotations[annoPreemptionOrigReplicas] != "" ||
		gotSZ.Annotations[annoPreemptionTrimmedReplicas] != "" ||
		gotSZ.Annotations[annoPreemptionSuspendedUntil] != "" {
		t.Fatalf("expected bookkeeping annotations cleared on scaled-zero dep, got %+v", gotSZ.Annotations)
	}

	gotOrphan, err := cs.AppsV1().Deployments("apps").Get(t.Context(), "orphan-ttl", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get orphan-ttl dep: %v", err)
	}
	if gotOrphan.Annotations[annoPreemptionSuspendedUntil] != "" {
		t.Fatalf("expected orphaned TTL annotation cleared, got %+v", gotOrphan.Annotations)
	}

	gotJob, err := cs.BatchV1().Jobs("apps").Get(t.Context(), "resumed-job", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get resumed-job: %v", err)
	}
	if gotJob.Annotations[annoPreemptionSuspendedUntil] != "" {
		t.Fatalf("expected resumed-job bookkeeping annotation cleared even with Flux label, got %+v", gotJob.Annotations)
	}
}

func TestSchedulerPreemptionRestoresBypassPartitionGuard(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_PREEMPTION_BREAKER_ENABLED", "true")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	pol := apiserverFrozenPartitionPolicy(base)
	if frozen, _ := pol.PartitionFrozen(); !frozen {
		t.Fatal("expected PartitionGuard frozen")
	}

	expiredJob := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "paused-job",
			UID:       "pj-uid",
			Annotations: map[string]string{
				annoPreemptionSuspendedUntil: base.Add(-time.Minute).UTC().Format(time.RFC3339),
			},
		},
		Spec: batchv1.JobSpec{Suspend: ptr.To(true)},
	}
	trimmedDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "trimmed-dep",
			UID:       "td-uid",
			Annotations: map[string]string{
				annoPreemptionOrigReplicas:    "5",
				annoPreemptionTrimmedReplicas: "2",
				annoPreemptionSuspendedUntil:  base.Add(-time.Minute).UTC().Format(time.RFC3339),
			},
		},
		Spec: appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}

	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}},
		expiredJob,
		trimmedDep,
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Policy = pol
	probetest.FreezeNow(p, base)
	chk := NewSchedulerWatchdogCheck(p).(*schedulerWatchdogCheck)

	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("expected Pass on preemption restore sweep, got %+v", res)
	}

	gotJob, err := cs.BatchV1().Jobs("apps").Get(t.Context(), "paused-job", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gotJob.Spec.Suspend == nil || *gotJob.Spec.Suspend {
		t.Fatalf("expected paused Job unsuspended despite frozen PartitionGuard, got %v", gotJob.Spec.Suspend)
	}
	if gotJob.Annotations[annoPreemptionSuspendedUntil] != "" {
		t.Fatalf("expected Job TTL annotation cleared, got %+v", gotJob.Annotations)
	}

	gotDep, err := cs.AppsV1().Deployments("apps").Get(t.Context(), "trimmed-dep", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gotDep.Spec.Replicas == nil || *gotDep.Spec.Replicas != 5 {
		t.Fatalf("expected trimmed Deployment replicas restored to 5 despite frozen PartitionGuard, got %v", gotDep.Spec.Replicas)
	}
	if gotDep.Annotations[annoPreemptionOrigReplicas] != "" ||
		gotDep.Annotations[annoPreemptionTrimmedReplicas] != "" ||
		gotDep.Annotations[annoPreemptionSuspendedUntil] != "" {
		t.Fatalf("expected Deployment preemption annotations cleared, got %+v", gotDep.Annotations)
	}
}
