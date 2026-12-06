// dryrun_test.go — regression coverage for dry-run, self-heal enforcement,
// and N+1 memoization in failedjobsjanitor.
package failedjobsjanitor

import (
	"sync/atomic"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestFailedJobsJanitorDryRunAndSelfHealDisabled(t *testing.T) {
	t.Run("NODE_AUTOMATION_DRY_RUN_MODULES suppresses failed/succeeded job and workspace PVC deletes", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{"failed-jobs-janitor": true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		oldFailed := failedJob("ci", "old-failed", 30*time.Hour)
		oldSucc := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ci", Name: "old-succ", UID: "j-succ"},
			Status: batchv1.JobStatus{
				CompletionTime: &metav1.Time{Time: now.Add(-8 * 24 * time.Hour)},
				Conditions:     []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionTrue}},
			},
		}
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "ws-pvc", UID: "pvc-1",
				CreationTimestamp: metav1.NewTime(now.Add(-12 * time.Hour)),
				OwnerReferences:   []metav1.OwnerReference{fjjPVCOwner("batch/v1", "Job", "gone-job")},
			},
		}

		cs := fake.NewSimpleClientset(oldFailed, oldSucc, pvc)
		dyn := testutil.NewDynamicClient()
		var deletes atomic.Int32
		cs.PrependReactor("delete", "*", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		dyn.PrependReactor("delete", "*", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})

		beforeSucc := promtestutil.ToFloat64(metrics.SucceededJobsCollectedTotal)
		j := &failedJobsJanitor{
			cs: cs, dyn: dyn, queue: "failed-jobs-janitor",
			now: shared.NewClock(func() time.Time { return now }),
		}
		dctx := heal.WithModule(ctx, "failed-jobs-janitor")
		if err := j.sweepFailedJobs(dctx); err != nil {
			t.Fatalf("sweepFailedJobs: %v", err)
		}
		if err := j.sweepOrphanWorkspacePVCs(dctx, nil); err != nil {
			t.Fatalf("sweepOrphanWorkspacePVCs: %v", err)
		}
		if deletes.Load() != 0 {
			t.Fatalf("expected 0 deletes under dry-run, got %d", deletes.Load())
		}
		if got := promtestutil.ToFloat64(metrics.SucceededJobsCollectedTotal); got != beforeSucc {
			t.Fatalf("SucceededJobsCollectedTotal inflated under dry-run: %v -> %v", beforeSucc, got)
		}
	})

	t.Run("passiontech.dev/self-heal disabled respected on Job and PVC", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		oldFailed := failedJob("ci", "job-disabled", 30*time.Hour)
		oldFailed.Annotations = map[string]string{kube.AnnoSelfHeal: "disabled"}
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "pvc-disabled", UID: "pvc-dis",
				CreationTimestamp: metav1.NewTime(now.Add(-12 * time.Hour)),
				OwnerReferences:   []metav1.OwnerReference{fjjPVCOwner("batch/v1", "Job", "gone-job")},
				Annotations:       map[string]string{kube.AnnoSelfHeal: "disabled"},
			},
		}

		cs := fake.NewSimpleClientset(oldFailed, pvc)
		j := &failedJobsJanitor{
			cs: cs, dyn: testutil.NewDynamicClient(), queue: "failed-jobs-janitor",
			now: shared.NewClock(func() time.Time { return now }),
		}
		if err := j.sweepFailedJobs(ctx); err != nil {
			t.Fatalf("sweepFailedJobs: %v", err)
		}
		if err := j.sweepOrphanWorkspacePVCs(ctx, nil); err != nil {
			t.Fatalf("sweepOrphanWorkspacePVCs: %v", err)
		}
		if !fjjJobExists(t, cs, "ci", "job-disabled") {
			t.Fatal("job-disabled deleted despite self-heal=disabled")
		}
		if _, err := cs.CoreV1().PersistentVolumeClaims("ci").Get(ctx, "pvc-disabled", metav1.GetOptions{}); err != nil {
			t.Fatalf("pvc-disabled deleted despite self-heal=disabled: %v", err)
		}
	})
}

func TestWorkspacePVCMemoizesJobRefsDonePerPhase(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var pvcs []runtime.Object
	for i := range 4 {
		pvcs = append(pvcs, &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "ws-" + string(rune('a'+i)), UID: types.UID("uid-" + string(rune('a'+i))),
				CreationTimestamp: metav1.NewTime(now.Add(-12 * time.Hour)),
				OwnerReferences:   []metav1.OwnerReference{fjjPVCOwner("batch/v1", "Job", "shared-job")},
			},
		})
	}
	cs := fake.NewSimpleClientset(pvcs...)
	var jobGets atomic.Int32
	cs.PrependReactor("get", "jobs", func(ktesting.Action) (bool, runtime.Object, error) {
		jobGets.Add(1)
		return false, nil, nil
	})
	j := &failedJobsJanitor{
		cs: cs, dyn: testutil.NewDynamicClient(), queue: "failed-jobs-janitor",
		now: shared.NewClock(func() time.Time { return now }),
	}
	if err := j.sweepOrphanWorkspacePVCs(ctx, nil); err != nil {
		t.Fatalf("sweepOrphanWorkspacePVCs: %v", err)
	}
	// 1 Get in collect phase + 1 fresh Get in confirm phase = 2 (instead of 2*4 = 8).
	if got := jobGets.Load(); got != 2 {
		t.Fatalf("Job Get count across 4 PVCs = %d, want 2 (1 collect + 1 confirm)", got)
	}
}
