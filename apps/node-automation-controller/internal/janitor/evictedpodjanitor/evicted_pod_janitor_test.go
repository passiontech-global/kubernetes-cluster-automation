package evictedpodjanitor

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// ---------------------------------------------------------------------------
// Builders (epj-prefixed)
// ---------------------------------------------------------------------------

// epjPod builds a Pod in the given phase/reason, `age` old.
func epjPod(ns, name string, phase corev1.PodPhase, reason string, age time.Duration) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			CreationTimestamp: metav1.NewTime(time.Now().Add(-age)),
		},
		Spec:   corev1.PodSpec{NodeName: "w1"},
		Status: corev1.PodStatus{Phase: phase, Reason: reason},
	}
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// Every reason in the terminal set is reaped; a Failed pod whose
// reason is not in the set is kept for debugging.
func TestEvictedPodJanitorReasonSet(t *testing.T) {
	objs := []runtime.Object{}
	for i, reason := range []string{
		"Evicted", "NodeAffinity", "NodeLost", "Preempted", "Shutdown",
		"UnexpectedAdmissionError", "OutOfcpu", "OutOfmemory",
		"OutOfephemeral-storage",
	} {
		objs = append(objs,
			epjPod("a", fmt.Sprintf("doomed-%d", i), corev1.PodFailed, reason, 2*time.Hour))
	}
	objs = append(objs,
		epjPod("a", "other-reason", corev1.PodFailed, "ContainerStatusUnknown", 72*time.Hour),
		epjPod("a", "no-reason", corev1.PodFailed, "", 72*time.Hour))
	cs := fake.NewSimpleClientset(objs...)
	j := &evictedPodJanitor{cs: cs}
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 9; i++ {
		if testutil.PodExistsStrict(t, cs, "a", fmt.Sprintf("doomed-%d", i)) {
			t.Fatalf("doomed-%d not deleted", i)
		}
	}
	for _, name := range []string{"other-reason", "no-reason"} {
		if !testutil.PodExistsStrict(t, cs, "a", name) {
			t.Fatalf("pod %s wrongly deleted", name)
		}
	}
}

// The cap bounds churn at evictedPodCap deletions per run: with 12
// eligible pods exactly 10 are deleted and 2 survive for the next run.
func TestEvictedPodJanitorCapTen(t *testing.T) {
	objs := make([]runtime.Object, 0, evictedPodCap+2)
	for i := 0; i < evictedPodCap+2; i++ {
		objs = append(objs,
			epjPod("a", fmt.Sprintf("evicted-%02d", i), corev1.PodFailed, "Evicted", 2*time.Hour))
	}
	cs := fake.NewSimpleClientset(objs...)
	j := &evictedPodJanitor{cs: cs}
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	remaining, err := cs.CoreV1().Pods("a").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining.Items) != 2 {
		t.Fatalf("expected exactly 2 survivors after cap=%d, got %d",
			evictedPodCap, len(remaining.Items))
	}
}

// Pods already terminating belong to the API's grace period — the
// janitor must not touch them (and they must not burn the cap).
func TestEvictedPodJanitorSkipsTerminating(t *testing.T) {
	terminating := epjPod("a", "terminating", corev1.PodFailed, "Evicted", 2*time.Hour)
	now := metav1.NewTime(time.Now())
	terminating.DeletionTimestamp = &now
	cs := fake.NewSimpleClientset(terminating)
	j := &evictedPodJanitor{cs: cs}
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExistsStrict(t, cs, "a", "terminating") {
		t.Fatal("terminating pod was deleted")
	}
}

// Non-Failed phases are never touched, and a Failed pod younger than
// 1h stays so a fresh eviction remains inspectable.
func TestEvictedPodJanitorKeepsNonFailedAndYoung(t *testing.T) {
	cs := fake.NewSimpleClientset(
		epjPod("a", "running", corev1.PodRunning, "Evicted", 72*time.Hour),
		epjPod("a", "succeeded", corev1.PodSucceeded, "Evicted", 72*time.Hour),
		epjPod("a", "pending", corev1.PodPending, "", 72*time.Hour),
		epjPod("a", "young-evicted", corev1.PodFailed, "Evicted", 30*time.Minute))
	j := &evictedPodJanitor{cs: cs}
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"running", "succeeded", "pending", "young-evicted"} {
		if !testutil.PodExistsStrict(t, cs, "a", name) {
			t.Fatalf("pod %s wrongly deleted", name)
		}
	}
}

// The sweep lists cluster-wide (NamespaceAll): old evicted pods in
// different namespaces are all deleted in one run.
func TestEvictedPodJanitorMultipleNamespaces(t *testing.T) {
	cs := fake.NewSimpleClientset(
		epjPod("ns-a", "old-evicted-a", corev1.PodFailed, "Evicted", 2*time.Hour),
		epjPod("ns-b", "old-evicted-b", corev1.PodFailed, "NodeLost", 48*time.Hour))
	j := &evictedPodJanitor{cs: cs}
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, p := range [][2]string{{"ns-a", "old-evicted-a"}, {"ns-b", "old-evicted-b"}} {
		if testutil.PodExistsStrict(t, cs, p[0], p[1]) {
			t.Fatalf("old evicted pod %s/%s not deleted", p[0], p[1])
		}
	}
}

// Pod age is measured from the latest terminated container
// finishedAt, not object creation: a weeks-old pod evicted 30m ago
// stays inspectable, while one evicted 2h ago is reaped.
func TestEvictedPodJanitorUsesFinishedAt(t *testing.T) {
	fresh := epjPod("a", "old-pod-fresh-eviction", corev1.PodFailed, "Evicted", 72*time.Hour)
	fresh.Status.ContainerStatuses = []corev1.ContainerStatus{{
		Name: "app",
		State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
			FinishedAt: metav1.NewTime(time.Now().Add(-30 * time.Minute)),
		}},
	}}
	old := epjPod("a", "old-pod-old-eviction", corev1.PodFailed, "Evicted", 72*time.Hour)
	old.Status.ContainerStatuses = []corev1.ContainerStatus{{
		Name: "app",
		State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
			FinishedAt: metav1.NewTime(time.Now().Add(-2 * time.Hour)),
		}},
	}}
	cs := fake.NewSimpleClientset(fresh, old)
	j := &evictedPodJanitor{cs: cs}
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExistsStrict(t, cs, "a", "old-pod-fresh-eviction") {
		t.Fatal("freshly evicted pod deleted — finishedAt ignored")
	}
	if testutil.PodExistsStrict(t, cs, "a", "old-pod-old-eviction") {
		t.Fatal("old eviction not reaped")
	}
}

// The delete carries a UID precondition — the listed object is what
// the sweep vetted; a same-named pod recreated between list and
// delete must not inherit it.
func TestEvictedPodJanitorDeleteUIDPrecondition(t *testing.T) {
	pod := epjPod("a", "old-evicted", corev1.PodFailed, "Evicted", 2*time.Hour)
	pod.UID = "uid-old-evicted"
	cs := fake.NewSimpleClientset(pod)
	var gotUID *types.UID
	cs.PrependReactor("delete", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			opts := a.(ktesting.DeleteAction).GetDeleteOptions()
			if opts.Preconditions != nil {
				gotUID = opts.Preconditions.UID
			}
			return false, nil, nil // fall through to the tracker
		})
	j := &evictedPodJanitor{cs: cs}
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if gotUID == nil || *gotUID != pod.UID {
		t.Fatalf("delete missing the UID precondition: %v", gotUID)
	}
	if testutil.PodExistsStrict(t, cs, "a", "old-evicted") {
		t.Fatal("old evicted pod not deleted")
	}
}

// The pods list carries a server-side status.phase=Failed field
// selector — only Failed pods can hold an eviction reason, so
// Running/Pending pods must never be fetched. The fake tracker
// ignores field selectors, which is also why the in-code phase
// check stays and this test can still delete.
func TestEvictedPodJanitorFieldSelector(t *testing.T) {
	cs := fake.NewSimpleClientset(
		epjPod("a", "old-evicted", corev1.PodFailed, "Evicted", 2*time.Hour))
	var gotFields string
	cs.PrependReactor("list", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			gotFields = a.(ktesting.ListAction).
				GetListRestrictions().Fields.String()
			return false, nil, nil // fall through to the tracker
		})
	j := &evictedPodJanitor{cs: cs}
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if want := "status.phase=" + string(corev1.PodFailed); gotFields != want {
		t.Fatalf("list field selector = %q, want %q", gotFields, want)
	}
	if testutil.PodExistsStrict(t, cs, "a", "old-evicted") {
		t.Fatal("old evicted pod not deleted")
	}
}

// A pods list failure is a real error — the periodic wrapper meters it.
func TestEvictedPodJanitorListError(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	j := &evictedPodJanitor{cs: cs}
	if err := j.run(t.Context()); err == nil {
		t.Fatal("expected error when the pods list fails")
	}
}

// A failed delete is tolerated (logged + metered) but still counts
// against the per-run cap — exactly evictedPodCap attempts happen even
// when every delete errors.
func TestEvictedPodJanitorDeleteErrorTolerated(t *testing.T) {
	objs := make([]runtime.Object, 0, evictedPodCap+2)
	for i := 0; i < evictedPodCap+2; i++ {
		objs = append(objs,
			epjPod("a", fmt.Sprintf("evicted-%02d", i), corev1.PodFailed, "Evicted", 2*time.Hour))
	}
	cs := fake.NewSimpleClientset(objs...)
	var attempts int32
	cs.PrependReactor("delete", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			atomic.AddInt32(&attempts, 1)
			return true, nil, errors.New("delete rejected")
		})
	j := &evictedPodJanitor{cs: cs}
	if err := j.run(t.Context()); err != nil {
		t.Fatalf("pod delete failures must not error the run: %v", err)
	}
	if got := atomic.LoadInt32(&attempts); got != int32(evictedPodCap) {
		t.Fatalf("expected exactly cap=%d delete attempts, got %d", evictedPodCap, got)
	}
}

// A delete answered NotFound raced an external cleanup — logged as a
// skip, NOT metered as an error (alert noise stays off the races).
func TestEvictedPodJanitorDeleteNotFoundNotMetered(t *testing.T) {
	cs := fake.NewSimpleClientset(
		epjPod("a", "old-evicted", corev1.PodFailed, "Evicted", 2*time.Hour))
	cs.PrependReactor("delete", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewNotFound(
				corev1.Resource("pods"), "old-evicted")
		})
	j := &evictedPodJanitor{cs: cs, queue: "evicted-pod-janitor"}
	before := testutil.QueueErrorCount(t, "evicted-pod-janitor")
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := testutil.QueueErrorCount(t, "evicted-pod-janitor") - before; got != 0 {
		t.Fatalf("NotFound race metered as an error: delta = %v, want 0", got)
	}
	if !testutil.PodExistsStrict(t, cs, "a", "old-evicted") {
		t.Fatal("pod vanished despite the rejected delete")
	}
}

// A Conflict answer is the UID precondition firing on a recreated
// same-named pod — equally a race, equally not an error.
func TestEvictedPodJanitorDeleteConflictNotMetered(t *testing.T) {
	cs := fake.NewSimpleClientset(
		epjPod("a", "old-evicted", corev1.PodFailed, "Evicted", 2*time.Hour))
	cs.PrependReactor("delete", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewConflict(
				corev1.Resource("pods"), "old-evicted", errors.New("uid mismatch"))
		})
	j := &evictedPodJanitor{cs: cs, queue: "evicted-pod-janitor"}
	before := testutil.QueueErrorCount(t, "evicted-pod-janitor")
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := testutil.QueueErrorCount(t, "evicted-pod-janitor") - before; got != 0 {
		t.Fatalf("Conflict race metered as an error: delta = %v, want 0", got)
	}
}

type epjRecordingCS struct {
	kubernetes.Interface
	listOpts []metav1.ListOptions
}

type epjRecordingCoreV1 struct {
	typedcorev1.CoreV1Interface
	parent *epjRecordingCS
}

type epjRecordingPods struct {
	typedcorev1.PodInterface
	parent *epjRecordingCS
}

func (c *epjRecordingCS) CoreV1() typedcorev1.CoreV1Interface {
	return &epjRecordingCoreV1{CoreV1Interface: c.Interface.CoreV1(), parent: c}
}

func (c *epjRecordingCoreV1) Pods(ns string) typedcorev1.PodInterface {
	return &epjRecordingPods{PodInterface: c.CoreV1Interface.Pods(ns), parent: c.parent}
}

func (p *epjRecordingPods) List(ctx context.Context, opts metav1.ListOptions) (*corev1.PodList, error) {
	p.parent.listOpts = append(p.parent.listOpts, opts)
	return p.PodInterface.List(ctx, opts)
}

// The cluster-wide pod census serves from the apiserver watch cache
// (ResourceVersion="0"); kube.pageOpts clears Limit on the wire so the
// apiserver accepts RV="0" without rejecting pagination.
func TestEvictedPodJanitorResourceVersionZero(t *testing.T) {
	fakeCS := fake.NewSimpleClientset(
		epjPod("a", "old-evicted", corev1.PodFailed, "Evicted", 2*time.Hour))
	rec := &epjRecordingCS{Interface: fakeCS}
	j := &evictedPodJanitor{cs: rec}
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(rec.listOpts) != 1 {
		t.Fatalf("pod list calls = %d, want 1", len(rec.listOpts))
	}
	opts := rec.listOpts[0]
	if opts.ResourceVersion != "0" || opts.Limit != 0 {
		t.Fatalf("list options = (RV=%q, Limit=%d), want (\"0\", 0)",
			opts.ResourceVersion, opts.Limit)
	}
	if want := "status.phase=" + string(corev1.PodFailed); opts.FieldSelector != want {
		t.Fatalf("field selector = %q, want %q", opts.FieldSelector, want)
	}
	if testutil.PodExistsStrict(t, fakeCS, "a", "old-evicted") {
		t.Fatal("old evicted pod not deleted")
	}
}

func TestEvictedPodJanitorSharedCensusColdVsWarm(t *testing.T) {
	evicted1 := epjPod("a", "old-evicted-1", corev1.PodFailed, "Evicted", 2*time.Hour)
	evicted1.UID = "uid-evicted-1"
	evicted2 := epjPod("a", "old-evicted-2", corev1.PodFailed, "Evicted", 2*time.Hour)
	evicted2.UID = "uid-evicted-2"
	fakeCS := fake.NewSimpleClientset(evicted1, evicted2)
	rec := &epjRecordingCS{Interface: fakeCS}

	census := kube.NewSharedCensus(time.Minute)
	j := &evictedPodJanitor{cs: rec, census: census}

	// Cold census: must honor FieldSelector=status.phase=Failed and NOT warm census.
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(rec.listOpts) != 1 {
		t.Fatalf("cold census pod list calls = %d, want 1", len(rec.listOpts))
	}
	if want := "status.phase=" + string(corev1.PodFailed); rec.listOpts[0].FieldSelector != want {
		t.Fatalf("cold census field selector = %q, want %q", rec.listOpts[0].FieldSelector, want)
	}
	if _, warm := census.WarmPods(); warm {
		t.Fatal("cold filtered janitor run must not warm unfiltered SharedCensus")
	}

	// Warm census: create a fresh evicted pod, warm census, delete one via janitor ->
	// janitor reuses warm census (0 new LISTs) and tombstones the deleted UID in O(1).
	evicted3 := epjPod("a", "old-evicted-3", corev1.PodFailed, "Evicted", 2*time.Hour)
	evicted3.UID = "uid-evicted-3"
	if _, err := fakeCS.CoreV1().Pods("a").Create(t.Context(), evicted3, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := census.Pods(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	beforeWarmCalls := len(rec.listOpts)
	if err := j.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(rec.listOpts) != beforeWarmCalls {
		t.Fatalf("warm census janitor run issued %d extra pod LISTs, want 0", len(rec.listOpts)-beforeWarmCalls)
	}
	warmPods, warm := census.WarmPods()
	if !warm {
		t.Fatal("expected SharedCensus to remain warm after UID tombstone delete")
	}
	if len(warmPods) != 0 {
		t.Fatalf("expected tombstoned pod hidden from WarmPods, got %d pods", len(warmPods))
	}
}
