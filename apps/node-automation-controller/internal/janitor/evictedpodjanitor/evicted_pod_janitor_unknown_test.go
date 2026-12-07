// evicted_pod_janitor_unknown_test.go — coverage for reaping
// controller-owned ContainerStatusUnknown / PodUnknown pods on Ready
// nodes after unknownPodMinAge.
package evictedpodjanitor

import (
	"fmt"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func epjNode(name string, ready bool) *corev1.Node {
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: status}},
		},
	}
}

func epjUnknownPod(ns, name, node string, owned bool, phase corev1.PodPhase, containerReason string) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("uid-" + name),
		},
		Spec: corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{
			Phase: phase,
		},
	}
	if owned {
		ctrl := true
		p.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "apps/v1",
			Kind:       "ReplicaSet",
			Name:       "rs-1",
			UID:        "uid-rs-1",
			Controller: &ctrl,
		}}
	}
	if containerReason != "" {
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{
			Name: "app",
			State: corev1.ContainerState{
				Terminated: &corev1.ContainerStateTerminated{Reason: containerReason},
			},
		}}
	}
	return p
}

func TestEvictedPodJanitorReapsStrandedUnknownPodAfterMinAge(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset(
		epjNode("w1", true),
		epjNode("w-down", false),
		epjUnknownPod("ns-a", "owned-unknown", "w1", true, corev1.PodFailed, "ContainerStatusUnknown"),
		epjUnknownPod("ns-a", "phase-unknown", "w1", true, corev1.PodUnknown, ""),
		epjUnknownPod("ns-a", "standalone-unknown", "w1", false, corev1.PodFailed, "ContainerStatusUnknown"),
		epjUnknownPod("ns-a", "notready-node-unknown", "w-down", true, corev1.PodFailed, "ContainerStatusUnknown"),
	)
	j := &evictedPodJanitor{
		cs:    cs,
		queue: "evicted-pod-janitor",
		now:   func() time.Time { return now },
	}

	// First sweep: records first-seen timestamp — nothing deleted yet.
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"owned-unknown", "phase-unknown", "standalone-unknown", "notready-node-unknown"} {
		if !testutil.PodExistsStrict(t, cs, "ns-a", name) {
			t.Fatalf("pod %s deleted before unknownPodMinAge", name)
		}
	}

	// Advance clock past 15m -> only controller-owned pods on Ready node are reaped.
	now = now.Add(unknownPodMinAge + time.Minute)
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"owned-unknown", "phase-unknown"} {
		if testutil.PodExistsStrict(t, cs, "ns-a", name) {
			t.Fatalf("stranded controller-owned pod %s was not deleted", name)
		}
	}
	for _, name := range []string{"standalone-unknown", "notready-node-unknown"} {
		if !testutil.PodExistsStrict(t, cs, "ns-a", name) {
			t.Fatalf("pod %s must be kept untouched", name)
		}
	}
}

func TestEvictedPodJanitorUnknownRespectsRunningContainerAndCap(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	objs := []runtime.Object{epjNode("w1", true)}
	for i := 0; i < unknownPodCap+2; i++ {
		objs = append(objs, epjUnknownPod("ns-a", fmt.Sprintf("u-%02d", i), "w1", true, corev1.PodFailed, "ContainerStatusUnknown"))
	}
	mixed := epjUnknownPod("ns-a", "mixed-running", "w1", true, corev1.PodFailed, "ContainerStatusUnknown")
	mixed.Status.ContainerStatuses = append(mixed.Status.ContainerStatuses, corev1.ContainerStatus{
		Name:  "sidecar",
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
	})
	objs = append(objs, mixed)

	cs := fake.NewSimpleClientset(objs...)
	j := &evictedPodJanitor{
		cs:    cs,
		queue: "evicted-pod-janitor",
		now:   func() time.Time { return now },
	}
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(unknownPodMinAge + time.Minute)
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExistsStrict(t, cs, "ns-a", "mixed-running") {
		t.Fatal("pod with a Running container must not be deleted")
	}
	remaining, err := cs.CoreV1().Pods("ns-a").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// 12 eligible - 10 capped = 2 + 1 mixed-running = 3 survivors.
	if len(remaining.Items) != 3 {
		t.Fatalf("survivors = %d, want 3 (2 capped + 1 mixed-running)", len(remaining.Items))
	}
}

func TestEvictedPodJanitorUnknownHeldDuringMaintenance(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	cordonNode := epjNode("w1", true)
	cordonNode.Spec.Unschedulable = true // active operator cordon triggers maintenance mutex
	cs := fake.NewSimpleClientset(
		cordonNode,
		epjUnknownPod("ns-a", "owned-unknown", "w1", true, corev1.PodFailed, "ContainerStatusUnknown"),
	)
	j := &evictedPodJanitor{
		cs:      cs,
		dyn:     testutil.NewDynamicClient(),
		verdict: &maintenance.Verdict{},
		queue:   "evicted-pod-janitor",
		now:     func() time.Time { return now },
	}
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(unknownPodMinAge + time.Minute)
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExistsStrict(t, cs, "ns-a", "owned-unknown") {
		t.Fatal("maintenance mutex must hold unknown-pod deletes")
	}
}

func TestEvictedPodJanitorHardeningM25M26R14(t *testing.T) {
	t.Run("live confirm rejects PodUnknown that recovered to PodRunning (M25)", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		stale := epjUnknownPod("ns-a", "recovered", "w1", true, corev1.PodUnknown, "")
		live := stale.DeepCopy()
		live.Status.Phase = corev1.PodRunning
		live.Status.ContainerStatuses = []corev1.ContainerStatus{{
			Name:  "app",
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
		}}
		cs := fake.NewSimpleClientset(epjNode("w1", true), live)
		// Watch-cache list (RV="0") still returns PodUnknown snapshot.
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, &corev1.PodList{Items: []corev1.Pod{*stale}}, nil
		})
		j := &evictedPodJanitor{
			cs:    cs,
			queue: "evicted-pod-janitor",
			now:   func() time.Time { return now },
		}
		j.unknownSeen.Observe("ns-a/recovered/uid-recovered", now.Add(-unknownPodMinAge-time.Minute))
		if err := j.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExistsStrict(t, cs, "ns-a", "recovered") {
			t.Fatal("recovered Running pod was falsely deleted without live confirm")
		}
	})

	t.Run("unknown pod delete obeys heal fleet budget and single combined Pod LIST (M26/R14)", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		evicted := epjPod("ns-a", "evicted-1", corev1.PodFailed, "Evicted", 2*time.Hour)
		evicted.CreationTimestamp = metav1.NewTime(now.Add(-2 * time.Hour))
		evicted.UID = types.UID("uid-ev-1")
		u1 := epjUnknownPod("ns-a", "u-1", "w1", true, corev1.PodUnknown, "")
		u2 := epjUnknownPod("ns-a", "u-2", "w1", true, corev1.PodUnknown, "")
		cs := fake.NewSimpleClientset(epjNode("w1", true), evicted, u1, u2)
		var podListCount int
		var gotFS string
		cs.PrependReactor("list", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			podListCount++
			gotFS = a.(ktesting.ListAction).GetListRestrictions().Fields.String()
			return false, nil, nil
		})

		pol := heal.NewPolicy()
		pol.ConfigureBudget(1, time.Hour)
		ctx := heal.WithPolicy(t.Context(), pol)

		j := &evictedPodJanitor{
			cs:      cs,
			dyn:     testutil.NewDynamicClient(),
			verdict: &maintenance.Verdict{},
			queue:   "evicted-pod-janitor",
			now:     func() time.Time { return now },
		}
		j.unknownSeen.Observe("ns-a/u-1/uid-u-1", now.Add(-unknownPodMinAge-time.Minute))
		j.unknownSeen.Observe("ns-a/u-2/uid-u-2", now.Add(-unknownPodMinAge-time.Minute))
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if podListCount != 1 {
			t.Fatalf("pod list count = %d, want 1 combined list (R14)", podListCount)
		}
		if want := "status.phase!=Pending,status.phase!=Running,status.phase!=Succeeded"; gotFS != want {
			t.Fatalf("combined field selector = %q, want %q", gotFS, want)
		}
		if testutil.PodExistsStrict(t, cs, "ns-a", "evicted-1") {
			t.Fatal("evicted-1 should have been reaped")
		}
		// Budget=1 allows at most 1 unknown-pod delete; u-2 must stay deferred.
		if !testutil.PodExistsStrict(t, cs, "ns-a", "u-2") {
			t.Fatal("second unknown pod u-2 bypassed fleet heal budget=1")
		}
	})

	t.Run("M17_evictionTime_uses_PodReady_False_transition_when_no_terminated_container", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		created := now.Add(-48 * time.Hour)
		evictedAt := now.Add(-15 * time.Minute)
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "evicted-fresh", CreationTimestamp: metav1.NewTime(created)},
			Status: corev1.PodStatus{
				Phase: corev1.PodFailed, Reason: "Evicted",
				Conditions: []corev1.PodCondition{{
					Type: corev1.PodReady, Status: corev1.ConditionFalse,
					LastTransitionTime: metav1.NewTime(evictedAt),
				}},
			},
		}
		if got := evictionTime(pod); !got.Equal(evictedAt) {
			t.Fatalf("M17: evictionTime = %v, want %v (PodReady=False transition)", got, evictedAt)
		}
	})
}

func TestEvictedPodJanitorDoesNotDoubleCountMaintenanceVerdictError(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	queue := "evicted-pod-janitor-maint-err-test"
	metrics.PredeclareQueue(queue)
	before := testutil.ReconcileErrorCount(t, queue)

	cs := fake.NewSimpleClientset(
		epjNode("w1", true),
		epjUnknownPod("ns-a", "owned-unknown", "w1", true, corev1.PodFailed, "ContainerStatusUnknown"),
	)
	dyn := testutil.NewDynamicClient()
	dyn.PrependReactor("list", "*", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, fmt.Errorf("maintenance crd read failed")
	})
	j := &evictedPodJanitor{
		cs:      cs,
		dyn:     dyn,
		verdict: &maintenance.Verdict{},
		queue:   queue,
		now:     func() time.Time { return now },
	}
	j.unknownSeen.Observe("ns-a/owned-unknown/uid-owned-unknown", now.Add(-unknownPodMinAge-time.Minute))
	err := j.run(t.Context())
	if err == nil {
		t.Fatal("expected maintenance verdict error from run()")
	}
	after := testutil.ReconcileErrorCount(t, queue)
	if after != before {
		t.Fatalf("run() must not call metrics.IncError when returning error (shared.Periodic counts once): before=%v after=%v", before, after)
	}
}
