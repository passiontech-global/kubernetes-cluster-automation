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
