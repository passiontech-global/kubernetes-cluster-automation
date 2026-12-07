package failedjobsjanitor

import (
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

func TestAuditStuckTerminatingBatchesFreshPodClaimRequeryPerNamespace(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	oldDel := metav1.NewTime(now.Add(-3 * time.Hour))

	makeStuckPVC := func(name string) *corev1.PersistentVolumeClaim {
		return &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "apps",
				Name:              name,
				DeletionTimestamp: &oldDel,
				Finalizers:        []string{pvcProtectionFinalizer},
				ResourceVersion:   "1",
			},
		}
	}

	cs := fake.NewSimpleClientset(makeStuckPVC("pvc-1"), makeStuckPVC("pvc-2"), makeStuckPVC("pvc-3"))
	var appPodLists atomic.Int32
	cs.PrependReactor("list", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.GetNamespace() == "apps" {
			appPodLists.Add(1)
		}
		return false, nil, nil
	})

	j := &failedJobsJanitor{
		cs:           cs,
		dyn:          fjjDynFake(),
		now:          func() time.Time { return now },
		queue:        "failed-jobs-janitor",
		stuckEmitted: state.GaugeLedger[stuckTerminatingKey]{},
	}

	if err := j.auditStuckTerminating(t.Context(), nil); err != nil {
		t.Fatalf("auditStuckTerminating: %v", err)
	}
	// 1 census scan + 1 batched fresh quorum re-query + 1 dead-node pod probe = 3 lists total
	// (previously 1 census + 3 separate fresh re-queries + 1 dead-node probe = 5).
	if got := appPodLists.Load(); got != 3 {
		t.Fatalf("expected 3 batched Pod lists in apps for 3 stuck PVCs, got %d", got)
	}
	for _, name := range []string{"pvc-1", "pvc-2", "pvc-3"} {
		got, err := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get %s: %v", name, err)
		}
		if len(got.Finalizers) != 0 {
			t.Fatalf("expected pvc-protection finalizer stripped on %s, got %v", name, got.Finalizers)
		}
	}
}

func TestDestructiveLiveConfirmGatesBypassWarmSharedCensus(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	oldDel := metav1.NewTime(now.Add(-3 * time.Hour))

	t.Run("workspace PVC Confirm blocks deletion when newly created pod misses warm census", func(t *testing.T) {
		pvc := fjjWorkspacePVC("cicd", "pvc-orphan-live", 8*time.Hour,
			[]metav1.OwnerReference{fjjPVCOwner("batch/v1", "Job", "job-gone")}, nil)
		cs := fake.NewSimpleClientset(pvc)

		census := kube.NewSharedCensus(time.Minute)
		census.Now = func() time.Time { return now }
		if _, err := census.Pods(t.Context(), cs); err != nil {
			t.Fatalf("warm census: %v", err)
		}
		if err := cs.Tracker().Add(fjjPodClaiming("cicd", "late-runner", "pvc-orphan-live", corev1.PodRunning)); err != nil {
			t.Fatalf("add late pod: %v", err)
		}

		j := &failedJobsJanitor{
			cs: cs, dyn: fjjDynFake(), census: census, now: func() time.Time { return now },
			queue: "failed-jobs-janitor", stuckEmitted: state.GaugeLedger[stuckTerminatingKey]{},
		}
		if err := j.sweepOrphanWorkspacePVCs(t.Context(), nil); err != nil {
			t.Fatalf("sweepOrphanWorkspacePVCs: %v", err)
		}
		if !fjjPVCExists(t, cs, "cicd", "pvc-orphan-live") {
			t.Fatal("orphan PVC deleted despite live pod missing from warm SharedCensus")
		}
	})

	for _, batch := range []bool{false, true} {
		name := "unstick PVC finalizer strip blocks when newly created pod misses warm census (batch=false)"
		if batch {
			name = "unstick PVC finalizer strip blocks when newly created pod misses warm census (batch=true)"
		}
		t.Run(name, func(t *testing.T) {
			pvc := &corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "apps", Name: "pvc-stuck-live",
					DeletionTimestamp: &oldDel, Finalizers: []string{pvcProtectionFinalizer}, ResourceVersion: "1",
				},
			}
			cs := fake.NewSimpleClientset(pvc)

			census := kube.NewSharedCensus(time.Minute)
			census.Now = func() time.Time { return now }
			if _, err := census.Pods(t.Context(), cs); err != nil {
				t.Fatalf("warm census: %v", err)
			}
			if err := cs.Tracker().Add(fjjPodClaiming("apps", "late-mount", "pvc-stuck-live", corev1.PodPending)); err != nil {
				t.Fatalf("add late pod: %v", err)
			}

			j := &failedJobsJanitor{
				cs: cs, dyn: fjjDynFake(), census: census, now: func() time.Time { return now },
				queue: "failed-jobs-janitor", stuckEmitted: state.GaugeLedger[stuckTerminatingKey]{},
			}
			localCensus := &pvcCensus{batchUnstickFresh: batch}
			metaPVC := &metav1.PartialObjectMetadata{ObjectMeta: pvc.ObjectMeta}
			if stripped := j.unstickPVCProtectionWithCensus(t.Context(), metaPVC, localCensus); stripped {
				t.Fatal("pvc-protection finalizer stripped despite live pod missing from warm SharedCensus")
			}
			got, err := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "pvc-stuck-live", metav1.GetOptions{})
			if err != nil {
				t.Fatalf("get pvc: %v", err)
			}
			if len(got.Finalizers) != 1 || got.Finalizers[0] != pvcProtectionFinalizer {
				t.Fatalf("expected pvc-protection preserved, got %v", got.Finalizers)
			}
		})
	}

	t.Run("terminal pod reap blocks when newly created live pod misses warm census", func(t *testing.T) {
		readyNode := stReadyNode("n-ready", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue})
		pvc := stTerminatingPVC("apps", "pvc-term-live", "", now.Add(-20*time.Minute))
		termPod := stFinishedTerminalPod("apps", "term-pod", "n-ready", corev1.PodSucceeded, now.Add(-30*time.Minute), "pvc-term-live")
		cs := fake.NewSimpleClientset(readyNode, pvc, termPod)

		census := kube.NewSharedCensus(time.Minute)
		census.Now = func() time.Time { return now }
		if _, err := census.Pods(t.Context(), cs); err != nil {
			t.Fatalf("warm census: %v", err)
		}
		if err := cs.Tracker().Add(fjjPodClaiming("apps", "late-live-pod", "pvc-term-live", corev1.PodRunning)); err != nil {
			t.Fatalf("add late pod: %v", err)
		}

		j := &failedJobsJanitor{
			cs: cs, dyn: fjjDynFake(), census: census, now: func() time.Time { return now },
			queue: "failed-jobs-janitor", stuckEmitted: state.GaugeLedger[stuckTerminatingKey]{},
		}
		metaPVC := &metav1.PartialObjectMetadata{ObjectMeta: pvc.ObjectMeta}
		if reaped := j.reapBlockingTerminalPVCPodsWithCensus(t.Context(), metaPVC, &pvcCensus{}, now, 10); reaped != 0 {
			t.Fatalf("reaped = %d, want 0 when live pod created after warm census", reaped)
		}
		if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), "term-pod", metav1.GetOptions{}); err != nil {
			t.Fatalf("terminal pod must survive when live pod missing from warm SharedCensus: %v", err)
		}
	})

	t.Run("H2_workspacePVCRefs_fails_closed_on_mixed_or_non_batch_owner", func(t *testing.T) {
		pvcMixed := &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "cicd",
				Name:      "shared-claim",
				OwnerReferences: []metav1.OwnerReference{
					{APIVersion: "batch/v1", Kind: "Job", Name: "job-done"},
					{APIVersion: "apps/v1", Kind: "StatefulSet", Name: "db"},
				},
			},
		}
		if refs := workspacePVCRefs(pvcMixed); len(refs) != 0 {
			t.Fatalf("H2: mixed Job+StatefulSet ownerRefs yielded %+v, want nil", refs)
		}
		pvcCustomJob := &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "cicd",
				Name:      "custom-job-claim",
				OwnerReferences: []metav1.OwnerReference{
					{APIVersion: "custom.io/v1", Kind: "Job", Name: "custom-job"},
				},
			},
		}
		if refs := workspacePVCRefs(pvcCustomJob); len(refs) != 0 {
			t.Fatalf("H2: non-batch Job ownerRef yielded %+v, want nil", refs)
		}
	})

	t.Run("H3_pvcMountThreatenable_bypasses_warm_census_for_failed_pod_on_dead_node", func(t *testing.T) {
		deadNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "dead-node"}}
		pvc := stPVC("apps", "pvc-dead-failed", "")
		cs := fake.NewSimpleClientset(deadNode, pvc)
		census := kube.NewSharedCensus(time.Minute)
		census.Now = func() time.Time { return now }
		if _, err := census.Pods(t.Context(), cs); err != nil {
			t.Fatalf("warm census: %v", err)
		}
		failedPod := fjjPodClaiming("apps", "late-failed", "pvc-dead-failed", corev1.PodFailed)
		failedPod.Spec.NodeName = "dead-node"
		if err := cs.Tracker().Add(failedPod); err != nil {
			t.Fatalf("add failed pod: %v", err)
		}
		j := &failedJobsJanitor{cs: cs, census: census, queue: "failed-jobs-janitor"}
		if !j.pvcMountThreatenableWithCensus(t.Context(), unstickPVCMeta(pvc), &pvcCensus{}) {
			t.Fatal("H3: pvcMountThreatenableWithCensus missed Failed pod on dead node via stale WarmPods")
		}
	})
}
