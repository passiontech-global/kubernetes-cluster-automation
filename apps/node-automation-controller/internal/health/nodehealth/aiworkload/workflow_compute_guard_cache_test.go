package aiworkload

import (
	"maps"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestWorkflowComputeGuardOrphanConfirmationCachesNamespacePodsAndOwners(t *testing.T) {
	sparkApp := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": k8smeta.GVRSparkApplication.GroupVersion().String(),
			"kind":       "SparkApplication",
			"metadata": map[string]any{
				"name":      "etl",
				"namespace": "batch",
			},
			"status": map[string]any{
				"sparkApplicationId": "spark-app-1",
				// Empty/non-terminal state forces Pod-list confirmation of dead driver.
				"applicationState": map[string]any{"state": "RUNNING"},
			},
		},
	}
	driverPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "etl-driver",
			Namespace: "batch",
			Labels: map[string]string{
				"sparkoperator.k8s.io/app-name": "etl",
				"spark-role":                    "driver",
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodFailed},
	}
	exec1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "etl-exec-1", Namespace: "batch", UID: types.UID("uid-e1")},
	}
	exec2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "etl-exec-2", Namespace: "batch", UID: types.UID("uid-e2")},
	}
	exec3 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "etl-exec-3", Namespace: "batch", UID: types.UID("uid-e3")},
	}

	cs := fake.NewSimpleClientset(driverPod, exec1, exec2, exec3)
	var podLists atomic.Int32
	var podGets atomic.Int32
	var deleteUIDs []types.UID
	cs.PrependReactor("list", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		if la, ok := a.(ktesting.ListAction); ok {
			if la.GetListRestrictions().Labels.Empty() && a.GetNamespace() == "batch" {
				podLists.Add(1)
			}
		}
		return false, nil, nil
	})
	cs.PrependReactor("get", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podGets.Add(1)
		return false, nil, nil
	})
	cs.PrependReactor("delete", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		if da, ok := a.(ktesting.DeleteAction); ok {
			if opts := da.GetDeleteOptions(); opts.Preconditions != nil && opts.Preconditions.UID != nil {
				deleteUIDs = append(deleteUIDs, *opts.Preconditions.UID)
			}
		}
		return false, nil, nil
	})

	kinds := maps.Clone(testutil.DynListKinds())
	kinds[k8smeta.GVRSparkApplication] = "SparkApplicationList"
	dyn := testutil.NewFakeDyn(kinds, sparkApp)
	var sparkGets atomic.Int32
	dyn.PrependReactor("get", "sparkapplications", func(ktesting.Action) (bool, runtime.Object, error) {
		sparkGets.Add(1)
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, dyn)
	chk := NewWorkflowComputeGuardCheck(p).(*wfCompGuardCheck)
	cands := []wfCompOrphanPodCand{
		{pod: exec1, ownerGVR: k8smeta.GVRSparkApplication, ownerNS: "batch", ownerName: "etl", driverPodN: "etl-driver"},
		{pod: exec2, ownerGVR: k8smeta.GVRSparkApplication, ownerNS: "batch", ownerName: "etl", driverPodN: "etl-driver"},
		{pod: exec3, ownerGVR: k8smeta.GVRSparkApplication, ownerNS: "batch", ownerName: "etl", driverPodN: "etl-driver"},
	}

	chk.deleteOrphanExecutorPods(t.Context(), logr.Discard(), time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC), cands)

	if podLists.Load() != 1 {
		t.Fatalf("expected 1 cached Pod list for batch namespace, got %d", podLists.Load())
	}
	if podGets.Load() != 0 {
		t.Fatalf("expected 0 redundant Pod gets during orphan confirmation, got %d", podGets.Load())
	}
	if sparkGets.Load() != 1 {
		t.Fatalf("expected 1 cached SparkApplication get across 3 candidates, got %d", sparkGets.Load())
	}
	if len(deleteUIDs) != 3 {
		t.Fatalf("expected 3 UID-preconditioned Pod deletes, got %v", deleteUIDs)
	}
}
