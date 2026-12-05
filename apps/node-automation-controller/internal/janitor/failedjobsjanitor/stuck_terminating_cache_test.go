package failedjobsjanitor

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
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

func TestHealOrphanedRunsMemoizesLiveNodeLookups(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	now := t0
	startRFC := t0.Add(-30 * time.Minute).Format(time.RFC3339)

	makeTaskRun := func(name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "tekton.dev/v1",
				"kind":       "TaskRun",
				"metadata": map[string]any{
					"namespace":       "ci",
					"name":            name,
					"uid":             "uid-" + name,
					"resourceVersion": "1",
				},
				"status": map[string]any{
					"startTime": startRFC,
					"conditions": []any{
						map[string]any{"type": "Succeeded", "status": "Unknown"},
					},
				},
			},
		}
	}
	makeOrphanPod := func(trName, podName string) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ci",
				Name:              podName,
				UID:               types.UID("pod-" + podName),
				CreationTimestamp: metav1.NewTime(t0.Add(-30 * time.Minute)),
				Labels:            map[string]string{"tekton.dev/taskRun": trName},
			},
			Spec:   corev1.PodSpec{NodeName: "ghost-node"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
	}

	healthyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "healthy-node"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
		},
	}
	cs := fake.NewSimpleClientset(healthyNode, makeOrphanPod("tr-1", "tr-1-pod"), makeOrphanPod("tr-2", "tr-2-pod"))
	var ghostNodeGets atomic.Int32
	cs.PrependReactor("get", "nodes", func(a ktesting.Action) (bool, runtime.Object, error) {
		if ga, ok := a.(ktesting.GetAction); ok && ga.GetName() == "ghost-node" {
			ghostNodeGets.Add(1)
		}
		return false, nil, nil
	})
	testutil.CleanupMetric(t, metrics.OrphanedRunsCancelledTotal, "taskrun", "ci")

	dyn := fjjDynFake(makeTaskRun("tr-1"), makeTaskRun("tr-2"))
	j := &failedJobsJanitor{
		cs:           cs,
		dyn:          dyn,
		now:          func() time.Time { return now },
		queue:        "failed-jobs-janitor",
		stuckEmitted: state.GaugeLedger[stuckTerminatingKey]{},
	}

	if err := j.healOrphanedRuns(t.Context()); err != nil {
		t.Fatalf("seed sweep: %v", err)
	}
	// Advance past orphanedRunMinAge so both TaskRuns enter live confirmation on sweep 2.
	now = t0.Add(25 * time.Minute)
	if err := j.healOrphanedRuns(t.Context()); err != nil {
		t.Fatalf("heal sweep: %v", err)
	}
	if got := ghostNodeGets.Load(); got != 1 {
		t.Fatalf("expected 1 memoized live Nodes().Get(ghost-node) across 2 TaskRuns, got %d", got)
	}
	for _, name := range []string{"tr-1", "tr-2"} {
		live, err := dyn.Resource(k8smeta.GVRTektonTaskRun).Namespace("ci").Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get %s: %v", name, err)
		}
		status, _ := k8smeta.NestedString(live.Object, "spec", "status")
		if status != "Cancelled" {
			t.Fatalf("expected %s spec.status=Cancelled, got %q (%v)", name, status, fmt.Sprintf("%+v", live.Object))
		}
	}
}
