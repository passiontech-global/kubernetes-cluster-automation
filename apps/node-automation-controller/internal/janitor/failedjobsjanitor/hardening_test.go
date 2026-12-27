// hardening_test.go — focused unit tests for P2 #13 in failedjobsjanitor:
// deterministic Less on capped failed/succeeded Job sweeps, bounded per-sweep
// cap on stuck-terminating finalizer strips, and clean 403 handling.
package failedjobsjanitor

import (
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestP2DeterministicCappedFailedJobSweep(t *testing.T) {
	now := time.Now()
	var forward, reversed []runtime.Object
	for i := range failedJobCap + 2 {
		forward = append(forward, fjjJobWithConditions("apps", fmt.Sprintf("job-%02d", i), batchv1.JobCondition{
			Type:               batchv1.JobFailed,
			Status:             corev1.ConditionTrue,
			LastTransitionTime: metav1.NewTime(now.Add(-time.Duration(30+i) * time.Hour)),
		}))
	}
	for i := len(forward) - 1; i >= 0; i-- {
		reversed = append(reversed, forward[i].DeepCopyObject())
	}

	run := func(objs []runtime.Object) []string {
		cs := fake.NewSimpleClientset(objs...)
		j := &failedJobsJanitor{cs: cs, queue: "fjj-det", now: func() time.Time { return now }, succeededJobGCDisabled: true}
		if err := j.sweepFailedJobs(t.Context()); err != nil {
			t.Fatalf("sweepFailedJobs: %v", err)
		}
		rem, err := cs.BatchV1().Jobs("apps").List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for i := range rem.Items {
			names = append(names, rem.Items[i].Name)
		}
		slices.Sort(names)
		return names
	}

	gotFwd := run(forward)
	gotRev := run(reversed)
	want := []string{"job-00", "job-01"}
	if !slices.Equal(gotFwd, want) || !slices.Equal(gotRev, want) {
		t.Fatalf("survivors fwd=%v rev=%v, want %v", gotFwd, gotRev, want)
	}
}

func TestP2StuckTerminatingUnstickCapAnd403Skip(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	delTS := metav1.NewTime(now.Add(-3 * time.Hour))

	// 1. 25 stuck unreferenced PVCs -> capped at stuckFinalizerUnstickCap (20) writes per sweep.
	var objs []runtime.Object
	for i := range stuckFinalizerUnstickCap + 5 {
		objs = append(objs, &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "apps",
				Name:              fmt.Sprintf("pvc-%02d", i),
				ResourceVersion:   "1",
				DeletionTimestamp: &delTS,
				Finalizers:        []string{pvcProtectionFinalizer},
			},
		})
	}
	cs := fake.NewSimpleClientset(objs...)
	var patches atomic.Int32
	cs.PrependReactor("patch", "persistentvolumeclaims", func(ktesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})
	j := &failedJobsJanitor{cs: cs, queue: "fjj-unstick-cap", now: func() time.Time { return now }}
	if err := j.auditStuckTerminating(t.Context(), nil); err != nil {
		t.Fatalf("auditStuckTerminating: %v", err)
	}
	if got := patches.Load(); got != stuckFinalizerUnstickCap {
		t.Fatalf("pvc finalizer patch count = %d, want cap %d", got, stuckFinalizerUnstickCap)
	}

	// 2. 403 Forbidden on PVC finalizer patch skips cleanly without IncError.
	pvc403 := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "apps",
			Name:              "pvc-403",
			ResourceVersion:   "1",
			DeletionTimestamp: &delTS,
			Finalizers:        []string{pvcProtectionFinalizer},
		},
	}
	cs403 := fake.NewSimpleClientset(pvc403)
	cs403.PrependReactor("patch", "persistentvolumeclaims", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "persistentvolumeclaims"}, "pvc-403", errors.New("rbac"))
	})
	const q403 = "fjj-unstick-403"
	j403 := &failedJobsJanitor{cs: cs403, queue: q403, now: func() time.Time { return now }}
	before := testutil.QueueErrorCount(t, q403)
	if err := j403.auditStuckTerminating(t.Context(), nil); err != nil {
		t.Fatalf("auditStuckTerminating 403: %v", err)
	}
	if delta := testutil.QueueErrorCount(t, q403) - before; delta != 0 {
		t.Fatalf("403 PVC finalizer patch incremented IncError by %v, want 0", delta)
	}
}
