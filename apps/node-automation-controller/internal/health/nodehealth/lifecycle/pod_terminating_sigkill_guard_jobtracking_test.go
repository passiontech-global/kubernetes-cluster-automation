package lifecycle

import (
	json "encoding/json/v2"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestPodTerminatingSigkillGuard_JobTrackingAndIndexedJob(t *testing.T) {
	t.Cleanup(func() {
		podTerminatingStuckGauge.Reset()
		podNonOOMSigkillGauge.Reset()
		jobTrackingWedgeGauge.Reset()
		heal.ConfigureDryRun(false, nil)
		heal.ConfigureBudget(0, 0)
	})
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	t.Run("strips orphaned job-tracking finalizer with resourceVersion after 2 confirmed sweeps", func(t *testing.T) {
		jobTrackingWedgeGauge.Reset()
		heal.ConfigureDryRun(false, nil)
		heal.ConfigureBudget(10, time.Minute)

		delAt := metav1.NewTime(base.Add(-15 * time.Minute))
		orphanPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "batch-ns",
				Name:              "deleted-job-pod-xyz",
				UID:               "uid-jt-pod",
				ResourceVersion:   "42",
				DeletionTimestamp: &delAt,
				Finalizers:        []string{jobTrackingFinalizer, "custom.io/other"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "batch/v1", Kind: "Job", Name: "gone-job", UID: "uid-gone-job", Controller: ptr.To(true),
				}},
			},
		}
		cs := fake.NewSimpleClientset(orphanPod)
		var patchRV string
		cs.PrependReactor("patch", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			pa := act.(ktesting.PatchAction)
			var doc map[string]any
			if err := json.Unmarshal(pa.GetPatch(), &doc); err == nil {
				if md, ok := doc["metadata"].(map[string]any); ok {
					patchRV, _ = md["resourceVersion"].(string)
				}
			}
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPodTerminatingSigkillGuardCheck := NewPodTerminatingSigkillGuard(p).(*podTerminatingSigkillGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPPodTerminatingSigkillGuardCheck
		// Sweep 1: detected & emitted, streak=1 -> finalizer preserved.
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if res1.Pass {
			t.Fatalf("expected FAIL on orphaned job-tracking finalizer, got %+v", res1)
		}
		if g := probetest.FindMetric(t, "node_automation_job_tracking_wedge",
			map[string]string{"namespace": "batch-ns", "kind": "Pod", "name": "deleted-job-pod-xyz", "reason": jobTrackingReasonOrphan}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected job_tracking_orphan metric=1, got %v", g)
		}
		got1, _ := cs.CoreV1().Pods("batch-ns").Get(t.Context(), orphanPod.Name, metav1.GetOptions{})
		if len(got1.Finalizers) != 2 {
			t.Fatalf("expected 2 finalizers after sweep 1, got %v", got1.Finalizers)
		}

		// Sweep 2: 2nd sweep + live Job NotFound -> stripped with resourceVersion="42", other finalizer kept!
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if patchRV != "42" {
			t.Fatalf("expected patch metadata.resourceVersion=\"42\", got %q", patchRV)
		}
		got2, _ := cs.CoreV1().Pods("batch-ns").Get(t.Context(), orphanPod.Name, metav1.GetOptions{})
		if len(got2.Finalizers) != 1 || got2.Finalizers[0] != "custom.io/other" {
			t.Fatalf("expected only custom.io/other finalizer remaining, got %v", got2.Finalizers)
		}
	})

	t.Run("detects stalled IndexedJob partial completion >=30m (detect-only)", func(t *testing.T) {
		jobTrackingWedgeGauge.Reset()
		mode := batchv1.IndexedCompletion
		startAt := metav1.NewTime(base.Add(-45 * time.Minute))
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml-train",
				Name:              "indexed-shard-job",
				UID:               "uid-idx-job",
				CreationTimestamp: startAt,
			},
			Spec: batchv1.JobSpec{
				CompletionMode: &mode,
				Completions:    ptr.To(int32(4)),
			},
			Status: batchv1.JobStatus{
				StartTime: &startAt,
				Succeeded: 3,
				Active:    1,
			},
		}
		stuckPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml-train",
				Name:              "indexed-shard-job-3-abc",
				CreationTimestamp: startAt,
				Annotations:       map[string]string{jobTrackingCompletionIndex: "3"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "batch/v1", Kind: "Job", Name: job.Name, UID: job.UID, Controller: ptr.To(true),
				}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodPending,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:  "worker",
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}},
				}},
			},
		}

		cs := fake.NewSimpleClientset(job, stuckPod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPodTerminatingSigkillGuardCheck := NewPodTerminatingSigkillGuard(p).(*podTerminatingSigkillGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPPodTerminatingSigkillGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatalf("expected FAIL on stalled IndexedJob, got %+v", res)
		}
		if g := probetest.FindMetric(t, "node_automation_job_tracking_wedge",
			map[string]string{"namespace": "ml-train", "kind": "Job", "name": "indexed-shard-job", "reason": jobTrackingReasonIndexed}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected indexed_job_stalled metric=1, got %v", g)
		}
	})

	t.Run("M16 healthy long-running IndexedJob with historical Failed>0 passes without stuck pod", func(t *testing.T) {
		jobTrackingWedgeGauge.Reset()
		mode := batchv1.IndexedCompletion
		startAt := metav1.NewTime(base.Add(-45 * time.Minute))
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml-train",
				Name:              "healthy-indexed-job",
				UID:               "uid-healthy-idx",
				CreationTimestamp: startAt,
			},
			Spec: batchv1.JobSpec{
				CompletionMode: &mode,
				Completions:    ptr.To(int32(4)),
			},
			Status: batchv1.JobStatus{
				StartTime: &startAt,
				Succeeded: 3,
				Active:    1,
				Failed:    2,
			},
		}
		cs := fake.NewSimpleClientset(job)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)
		chk := NewPodTerminatingSigkillGuard(p).(*podTerminatingSigkillGuardCheck)

		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("M16: healthy IndexedJob with historical Failed>0 and no stuck pod must pass, got %+v", res)
		}
	})
}
