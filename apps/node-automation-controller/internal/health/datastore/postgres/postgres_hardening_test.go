package postgres

import (
	"errors"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestCNPGStandbyReseedStampsCooldownWhenSubsequentPVCDeleteFails(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	cr := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "postgresql.cnpg.io/v1",
		"kind":       "Cluster",
		"metadata":   map[string]any{"namespace": "db", "name": "pg-main", "uid": "cr-1"},
		"status": map[string]any{
			"instances":      int64(2),
			"readyInstances": int64(1),
			"currentPrimary": "pg-main-1",
			"targetPrimary":  "pg-main-1",
		},
	}}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "db",
			Name:              "pg-main-2",
			UID:               types.UID("pod-2"),
			CreationTimestamp: metav1.NewTime(now.Add(-45 * time.Minute)),
			Labels:            map[string]string{"cnpg.io/cluster": "pg-main"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodPending},
	}
	pvc1 := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "pg-main-2", UID: "pvc-1"},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvc2 := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "pg-main-2-wal", UID: "pvc-2"},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}

	cs := fake.NewSimpleClientset(pod, pvc1, pvc2)
	cs.PrependReactor("delete", "persistentvolumeclaims", func(a ktesting.Action) (bool, runtime.Object, error) {
		if da, ok := a.(ktesting.DeleteAction); ok && da.GetName() == "pg-main-2-wal" {
			return true, nil, errors.New("transient apiserver timeout on 2nd PVC")
		}
		return false, nil, nil
	})
	dyn := testutil.NewDynamicClient(cr)
	var stamped atomic.Bool
	dyn.PrependReactor("patch", "clusters", func(ktesting.Action) (bool, runtime.Object, error) {
		stamped.Store(true)
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, dyn)
	d.Policy = heal.NewPolicy()
	probetest.FreezeNow(d, now)
	chk := &postgresWALArchiveGuardCheck{Deps: d, cnpgStandbyReseedEnabled: true}

	chk.executeCNPGStandbyReseed(t.Context(), logr.Discard(), &cnpgReseedCandidate{
		cr:       cr,
		pod:      pod,
		pvcs:     []*corev1.PersistentVolumeClaim{pvc1, pvc2},
		deadNode: "dead-node",
		reason:   "missing_node",
	}, now)

	if stamped.Load() {
		t.Fatal("must NOT stamp AnnoLastCNPGReseed on Cluster CR when 2nd PVC delete failed")
	}
	if !d.Heals.CooledDown(probefw.SelfHealKey(CheckNamePostgresWALArchiveGuard, "cnpg-reseed/db/pg-main"), cnpgStandbyReseedCooldown, now) {
		t.Fatal("expected in-RAM cooldown stamped after partial pod/PVC deletion")
	}
	gotCR, err := dyn.Resource(k8smeta.GVRCNPGCluster).Namespace("db").Get(t.Context(), "pg-main", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gotCR.GetAnnotations()[kube.AnnoLastCNPGReseed] != "" {
		t.Fatalf("expected %s annotation absent on partial PVC failure, got %v", kube.AnnoLastCNPGReseed, gotCR.GetAnnotations())
	}
}
