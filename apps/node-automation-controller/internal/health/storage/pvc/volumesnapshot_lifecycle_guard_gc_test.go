package pvc

import (
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func vsExists(t *testing.T, dyn dynamic.Interface, ns, name string) bool {
	t.Helper()
	_, err := dyn.Resource(k8smeta.GVRVolumeSnapshot).Namespace(ns).Get(t.Context(), name, metav1.GetOptions{})
	return err == nil
}

func TestVolumeSnapshotFailedGCDefaultOffAndOptInSafety(t *testing.T) {
	now := time.Date(2026, 12, 2, 13, 0, 0, 0, time.UTC)
	old25h := now.Add(-25 * time.Hour)
	young10h := now.Add(-10 * time.Hour)

	vsFailedOld := makeVSObj("apps", "failed-old", &old25h, nil, nil, false, map[string]any{"message": "snapshot error"})
	vsFailedYoung := makeVSObj("apps", "failed-young", &young10h, nil, nil, false, map[string]any{"message": "snapshot error"})
	vsReadyOld := makeVSObj("apps", "ready-old", &old25h, nil, nil, true, nil)
	vsReadyWithErr := makeVSObj("apps", "ready-err", &old25h, nil, nil, true, map[string]any{"message": "stale err"})
	vsUploading := makeVSObj("apps", "uploading-old", &old25h, nil, nil, false, nil)

	t.Run("strictly opt-in default false never deletes", func(t *testing.T) {
		dyn := testutil.NewDynamicClient(vsFailedOld.DeepCopy())
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, dyn)
		p.Policy = heal.NewPolicy()
		probetest.FreezeNow(p, now)
		chk := NewVolumeSnapshotLifecycleGuardCheck(p)

		_ = probetest.Drive(t, t.Context(), p, chk)
		if !vsExists(t, dyn, "apps", "failed-old") {
			t.Fatal("default-off failed snapshot GC must NOT delete snapshots")
		}
	})

	t.Run("opt-in deletes only >24h readyToUse=false errored snapshots and obeys dry-run/maint", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_FAILED_SNAPSHOT_GC_ENABLED", "true")

		// Dry-run suppresses delete.
		dynDry := testutil.NewDynamicClient(vsFailedOld.DeepCopy())
		pDry := probetest.NewDeps(fake.NewSimpleClientset(), dynDry)
		pDry.Policy = heal.NewPolicy()
		pDry.Policy.ConfigureDryRun(true, nil)
		probetest.FreezeNow(pDry, now)
		_ = probetest.Drive(t, t.Context(), pDry, NewVolumeSnapshotLifecycleGuardCheck(pDry))
		if !vsExists(t, dynDry, "apps", "failed-old") {
			t.Fatal("dry-run must NOT delete failed VolumeSnapshot")
		}

		// Maintenance hold suppresses delete.
		cordoned := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w1"},
			Spec: corev1.NodeSpec{
				Unschedulable: true,
				Taints: []corev1.Taint{{
					Key:       kube.UnschedulableTaintKey,
					Effect:    corev1.TaintEffectNoSchedule,
					TimeAdded: new(metav1.NewTime(now.Add(-5 * time.Minute))),
				}},
			},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		}
		dynLive := testutil.NewDynamicClient(
			vsFailedOld.DeepCopy(), vsFailedYoung.DeepCopy(),
			vsReadyOld.DeepCopy(), vsReadyWithErr.DeepCopy(), vsUploading.DeepCopy(),
		)
		csLive := fake.NewSimpleClientset(cordoned)
		pLive := probetest.NewDeps(csLive, dynLive)
		pLive.Policy = heal.NewPolicy()
		probetest.FreezeNow(pLive, now)
		chk := NewVolumeSnapshotLifecycleGuardCheck(pLive)

		_ = probetest.Drive(t, t.Context(), pLive, chk)
		if !vsExists(t, dynLive, "apps", "failed-old") {
			t.Fatal("maintenance hold must block failed snapshot GC")
		}

		// Clear hold -> only failed-old is reaped; readyToUse=true, <24h, and no-error snapshots untouched.
		cordoned.Spec.Unschedulable = false
		cordoned.Spec.Taints = nil
		if _, err := csLive.CoreV1().Nodes().Update(t.Context(), cordoned, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		probetest.FreezeNow(pLive, now.Add(time.Minute))
		before := ptestutil.ToFloat64(volumeSnapshotFailedCollectedTotal)
		_ = probetest.Drive(t, t.Context(), pLive, chk)

		if vsExists(t, dynLive, "apps", "failed-old") {
			t.Fatal("expected failed-old (>24h, readyToUse=false, errored) to be deleted")
		}
		for _, keep := range []string{"failed-young", "ready-old", "ready-err", "uploading-old"} {
			if !vsExists(t, dynLive, "apps", keep) {
				t.Fatalf("snapshot %q must NEVER be deleted", keep)
			}
		}
		if got := ptestutil.ToFloat64(volumeSnapshotFailedCollectedTotal) - before; got != 1 {
			t.Fatalf("expected 1 failed snapshot collected, got %v", got)
		}
		_ = unstructured.Unstructured{}
	})
}
