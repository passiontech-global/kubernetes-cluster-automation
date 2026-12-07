// p1_regressions_test.go — regression tests for pvc-auto-expand deleted/absent PVC history pruning.
package pvc

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
)

func TestPVCAutoExpandPrunesAbsentAndPausedHistory(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	livePVC := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "live-pvc"},
	}
	cs := fake.NewSimpleClientset(livePVC)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := &pvcAutoExpandCheck{Deps: p, expandHistory: map[string]*pvcExpandRecord{}}

	chk.expandHistory["apps/live-pvc"] = &pvcExpandRecord{windowStart: now, count: 3, paused: true}
	chk.expandHistory["apps/deleted-pvc"] = &pvcExpandRecord{windowStart: now, count: 3, paused: true}

	chk.pruneExpandHistory(t.Context(), now.Add(time.Minute), nil, nil)

	if _, ok := chk.expandHistory["apps/live-pvc"]; !ok {
		t.Fatal("expected live paused PVC history to be retained")
	}
	if _, ok := chk.expandHistory["apps/deleted-pvc"]; ok {
		t.Fatal("expected deleted paused PVC history to be pruned")
	}
}
