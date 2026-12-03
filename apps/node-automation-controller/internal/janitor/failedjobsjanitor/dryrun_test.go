// dryrun_test.go — regression coverage for dry-run, self-heal enforcement,
// and N+1 memoization in failedjobsjanitor.
package failedjobsjanitor

import (
	"context"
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
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestFailedJobsJanitorDryRunAndSelfHealDisabled(t *testing.T) {
	t.Run("NODE_AUTOMATION_DRY_RUN_MODULES suppresses failed/succeeded job, run, and workspace PVC deletes", func(t *testing.T) {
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
				Labels:            map[string]string{"tekton.dev/pipelineRun": "gone-pr"},
			},
		}
		donePR := testutil.Unstructured(k8smeta.GVRTektonPipelineRun.GroupVersion().WithKind("PipelineRun"), "ci", "old-pr", map[string]any{
			"status": map[string]any{
				"completionTime": now.Add(-48 * time.Hour).UTC().Format(time.RFC3339),
				"conditions":     []any{map[string]any{"type": "Succeeded", "status": "True"}},
			},
		})
		donePR.SetUID("pr-uid-1")

		cs := fake.NewSimpleClientset(oldFailed, oldSucc, pvc)
		dyn := testutil.NewDynamicClient(donePR)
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
		if err := j.sweepCompletedRuns(dctx); err != nil {
			t.Fatalf("sweepCompletedRuns: %v", err)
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

	t.Run("passiontech.dev/self-heal disabled respected on Job, Run, and PVC", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		oldFailed := failedJob("ci", "job-disabled", 30*time.Hour)
		oldFailed.Annotations = map[string]string{kube.AnnoSelfHeal: "disabled"}
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "pvc-disabled", UID: "pvc-dis",
				CreationTimestamp: metav1.NewTime(now.Add(-12 * time.Hour)),
				Labels:            map[string]string{"tekton.dev/pipelineRun": "gone-pr"},
				Annotations:       map[string]string{kube.AnnoSelfHeal: "disabled"},
			},
		}
		donePR := testutil.Unstructured(k8smeta.GVRTektonPipelineRun.GroupVersion().WithKind("PipelineRun"), "ci", "pr-disabled", map[string]any{
			"status": map[string]any{
				"completionTime": now.Add(-48 * time.Hour).UTC().Format(time.RFC3339),
				"conditions":     []any{map[string]any{"type": "Succeeded", "status": "True"}},
			},
		})
		donePR.SetAnnotations(map[string]string{kube.AnnoSelfHeal: "disabled"})

		cs := fake.NewSimpleClientset(oldFailed, pvc)
		dyn := testutil.NewDynamicClient(donePR)
		j := &failedJobsJanitor{
			cs: cs, dyn: dyn, queue: "failed-jobs-janitor",
			now: shared.NewClock(func() time.Time { return now }),
		}
		if err := j.sweepFailedJobs(ctx); err != nil {
			t.Fatalf("sweepFailedJobs: %v", err)
		}
		if err := j.sweepCompletedRuns(ctx); err != nil {
			t.Fatalf("sweepCompletedRuns: %v", err)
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
		if _, err := dyn.Resource(k8smeta.GVRTektonPipelineRun).Namespace("ci").Get(ctx, "pr-disabled", metav1.GetOptions{}); err != nil {
			t.Fatalf("pr-disabled deleted despite self-heal=disabled: %v", err)
		}
	})
}

func TestWorkspacePVCMemoizesRunRefsDonePerPhase(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var pvcs []runtime.Object
	for i := range 4 {
		pvcs = append(pvcs, &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "ws-" + string(rune('a'+i)), UID: types.UID("uid-" + string(rune('a'+i))),
				CreationTimestamp: metav1.NewTime(now.Add(-12 * time.Hour)),
				Labels:            map[string]string{"tekton.dev/pipelineRun": "shared-pr"},
			},
		})
	}
	cs := fake.NewSimpleClientset(pvcs...)
	dyn := testutil.NewDynamicClient()
	var prGets atomic.Int32
	dyn.PrependReactor("get", "pipelineruns", func(ktesting.Action) (bool, runtime.Object, error) {
		prGets.Add(1)
		return false, nil, nil
	})
	j := &failedJobsJanitor{
		cs: cs, dyn: dyn, queue: "failed-jobs-janitor",
		now: shared.NewClock(func() time.Time { return now }),
	}
	if err := j.sweepOrphanWorkspacePVCs(ctx, nil); err != nil {
		t.Fatalf("sweepOrphanWorkspacePVCs: %v", err)
	}
	// 1 Get in collect phase + 1 fresh Get in confirm phase = 2 (instead of 2*4 = 8).
	if got := prGets.Load(); got != 2 {
		t.Fatalf("PipelineRun Get count across 4 PVCs = %d, want 2 (1 collect + 1 confirm)", got)
	}
}

type fakeCachedNodeReader struct {
	nodes []corev1.Node
	calls int
}

func (r *fakeCachedNodeReader) List(_ context.Context, list client.ObjectList, _ ...client.ListOption) error {
	r.calls++
	nl := list.(*corev1.NodeList)
	nl.Items = append([]corev1.Node(nil), r.nodes...)
	return nil
}

func TestOrphanedRunHealUsesCachedNodesAndMemoizesLivePodList(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	cur := now
	tr1 := activeRun(k8smeta.GVRTektonTaskRun, "TaskRun", "ci", "tr-1", now.Add(-40*time.Minute))
	tr2 := activeRun(k8smeta.GVRTektonTaskRun, "TaskRun", "ci", "tr-2", now.Add(-40*time.Minute))
	cs := fake.NewSimpleClientset()
	var directNodeLists, podLists atomic.Int32
	cs.PrependReactor("list", "nodes", func(a ktesting.Action) (bool, runtime.Object, error) {
		if la, ok := a.(ktesting.ListAction); ok && la.GetListRestrictions().Fields.Empty() {
			directNodeLists.Add(1)
		}
		return false, nil, nil
	})
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podLists.Add(1)
		return false, nil, nil
	})
	nr := &fakeCachedNodeReader{nodes: []corev1.Node{{ObjectMeta: metav1.ObjectMeta{Name: "w1"}}}}
	dyn := testutil.NewDynamicClient(tr1, tr2)
	j := &failedJobsJanitor{
		cs: cs, dyn: dyn, nodeReader: nr, queue: "failed-jobs-janitor",
		now: shared.NewClock(func() time.Time { return cur }),
	}

	if err := j.healOrphanedRuns(ctx); err != nil {
		t.Fatalf("seed sweep: %v", err)
	}
	if directNodeLists.Load() != 0 || nr.calls != 1 {
		t.Fatalf("seed sweep directNodeLists=%d cachedCalls=%d, want (0, 1)", directNodeLists.Load(), nr.calls)
	}
	podLists.Store(0)
	cur = now.Add(20 * time.Minute)
	if err := j.healOrphanedRuns(ctx); err != nil {
		t.Fatalf("heal sweep: %v", err)
	}
	if nr.calls != 2 {
		t.Fatalf("cachedCalls=%d, want 2", nr.calls)
	}
	// 1 collect pod list + 1 memoized live confirm pod list for namespace "ci" across 2 candidates.
	if got := podLists.Load(); got != 2 {
		t.Fatalf("podLists in second sweep across 2 candidates in ci = %d, want 2", got)
	}
}
