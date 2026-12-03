package apiserver

import (
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestCSISidecarWatchdogPresenceGatedNoOp(t *testing.T) {
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	// Stale CSI Lease (>2m old) + non-CSI Lease -> clean no-op with zero PVC/VA reads.
	staleCSI := shLease("kube-system", "external-provisioner-leader-ebs-csi-aws-com", "ebs-ctrl-0_111", 5*time.Minute, base)
	otherLease := shLease("kube-system", "some-other-lease", "other-0_222", 2*time.Second, base)

	cs := fake.NewSimpleClientset(staleCSI, otherLease)
	cs.PrependReactor("list", "persistentvolumeclaims", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, fmt.Errorf("pvcs must not be listed when no fresh CSI lease exists")
	})
	cs.PrependReactor("list", "volumeattachments", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, fmt.Errorf("volumeattachments must not be listed when no fresh CSI lease exists")
	})

	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := NewOperatorWorkqueueCheck(d)
	res := probetest.Drive(t, t.Context(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when no fresh CSI leases exist, got %+v", res)
	}
}

func TestCSISidecarWatchdogAttacherStallEvictsAndCooldowns(t *testing.T) {
	leaseName := "external-attacher-leader-ebs-csi-aws-com"
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, leaseName, csiReasonAttacherStalled)
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	lease := shLease("kube-system", leaseName, "ebs-csi-controller-0_abc", 10*time.Second, base)
	leaderPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "kube-system",
			Name:            "ebs-csi-controller-0",
			UID:             types.UID("csi-pod-1"),
			OwnerReferences: shCtlrOwned("ebs-csi-controller"),
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	vaStalled := &storagev1.VolumeAttachment{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "va-stuck",
			UID:               types.UID("va-stuck-uid"),
			ResourceVersion:   "10",
			CreationTimestamp: metav1.NewTime(base.Add(-12 * time.Minute)),
		},
		Spec: storagev1.VolumeAttachmentSpec{
			Attacher: "ebs.csi.aws.com",
			NodeName: "w1",
			Source:   storagev1.VolumeAttachmentSource{PersistentVolumeName: ptr.To("pv-1")},
		},
		Status: storagev1.VolumeAttachmentStatus{Attached: false},
	}

	cs := fake.NewSimpleClientset(lease, leaderPod, vaStalled)
	evictCount := 0
	cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			evictCount++
			return true, act.(ktesting.CreateAction).GetObject(), nil
		}
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewOperatorWorkqueueCheck(d).(*operatorWorkqueueCheck)

	// Sweep 1 at base: records zero-progress start, does not trigger before >=15m.
	probetest.FreezeNow(d, base)
	res1 := probetest.Drive(t, t.Context(), d, chk)
	if !res1.Pass {
		t.Fatalf("sweep 1 must not fire before 15m zero-progress window, got %+v", res1)
	}

	// Sweep 2 at +16m (renew Lease fresh): sustained >=15m with zero progress -> metric, event, EvictPodV, Lease stamp.
	t2 := base.Add(16 * time.Minute)
	lease.Spec.RenewTime = &metav1.MicroTime{Time: t2.Add(-10 * time.Second)}
	_, _ = cs.CoordinationV1().Leases("kube-system").Update(t.Context(), lease, metav1.UpdateOptions{})
	probetest.FreezeNow(d, t2)
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if res2.Pass || !strings.Contains(res2.Why, leaseName+"/"+csiReasonAttacherStalled) {
		t.Fatalf("sweep 2 expected CSI attacher stall failure, got %+v", res2)
	}
	if v, _ := shOpFrozenGauge(t, leaseName, csiReasonAttacherStalled); v != 1 {
		t.Fatalf("expected frozen gauge=1, got %v", v)
	}
	if evictCount != 1 {
		t.Fatalf("expected 1 EvictPodV eviction, got %d", evictCount)
	}
	gotLease, _ := cs.CoordinationV1().Leases("kube-system").Get(t.Context(), leaseName, metav1.GetOptions{})
	if gotLease.Annotations[operatorHealAnno] == "" {
		t.Fatalf("expected persisted 1h heal cooldown annotation on Lease")
	}
	evs, _ := cs.EventsV1().Events("kube-system").List(t.Context(), metav1.ListOptions{})
	if len(evs.Items) != 1 || evs.Items[0].Reason != csiEventReason {
		t.Fatalf("expected CSIControllerWorkqueueStalled Warning Event, got %+v", evs.Items)
	}

	// Sweep 3 at +25m on a fresh check instance (simulating restart): persisted Lease cooldown blocks second eviction!
	t3 := t2.Add(9 * time.Minute)
	gotLease.Spec.RenewTime = &metav1.MicroTime{Time: t3.Add(-10 * time.Second)}
	_, _ = cs.CoordinationV1().Leases("kube-system").Update(t.Context(), gotLease, metav1.UpdateOptions{})
	chkRestarted := NewOperatorWorkqueueCheck(d).(*operatorWorkqueueCheck)
	chkRestarted.csiZeroProg = map[string]csiZeroProgTrack{
		"kube-system/" + leaseName + "/va/va-stuck": {sig: "10|attached=false", since: base},
	}
	probetest.FreezeNow(d, t3)
	res3 := probetest.Drive(t, t.Context(), d, chkRestarted)
	if res3.Pass {
		t.Fatal("expected still failing on stalled VA")
	}
	if evictCount != 1 {
		t.Fatalf("persisted 1h Lease cooldown must suppress second eviction, got count=%d", evictCount)
	}
}

func TestCSISidecarWatchdogProvisionerResizerSnapshotterAndProgressReset(t *testing.T) {
	provLease := "external-provisioner-leader-csi-driver-io"
	reszLease := "external-resizer-leader-csi-driver-io"
	snapLease := "external-snapshotter-leader-csi-driver-io"
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, provLease, csiReasonProvPVCPending)
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, reszLease, csiReasonResizerStalled)
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, snapLease, csiReasonSnapshotStalled)

	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	scImmediate := &storagev1.StorageClass{
		ObjectMeta:        metav1.ObjectMeta{Name: "fast-sc"},
		Provisioner:       "csi.driver.io",
		VolumeBindingMode: ptr.To(storagev1.VolumeBindingImmediate),
	}
	scWFFC := &storagev1.StorageClass{
		ObjectMeta:        metav1.ObjectMeta{Name: "wffc-sc"},
		Provisioner:       "csi.driver.io",
		VolumeBindingMode: ptr.To(storagev1.VolumeBindingWaitForFirstConsumer),
	}

	pvcPendingImmediate := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "pvc-imm", ResourceVersion: "1", CreationTimestamp: metav1.NewTime(base.Add(-12 * time.Minute))},
		Spec:       corev1.PersistentVolumeClaimSpec{StorageClassName: ptr.To("fast-sc")},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
	}
	pvcPendingWFFC := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "pvc-wffc", ResourceVersion: "1", CreationTimestamp: metav1.NewTime(base.Add(-20 * time.Minute))},
		Spec:       corev1.PersistentVolumeClaimSpec{StorageClassName: ptr.To("wffc-sc")},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
	}
	pvcResize := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "pvc-resize", ResourceVersion: "5", CreationTimestamp: metav1.NewTime(base.Add(-30 * time.Minute))},
		Spec:       corev1.PersistentVolumeClaimSpec{StorageClassName: ptr.To("fast-sc"), Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("20Gi")}}},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound, Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")}, Conditions: []corev1.PersistentVolumeClaimCondition{{Type: corev1.PersistentVolumeClaimResizing, Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(base.Add(-12 * time.Minute))}}},
	}
	vsStuck := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1",
		"kind":       "VolumeSnapshot",
		"metadata": map[string]any{
			"namespace":         "app",
			"name":              "snap-1",
			"resourceVersion":   "3",
			"creationTimestamp": base.Add(-20 * time.Minute).UTC().Format(time.RFC3339),
		},
		"status": map[string]any{"readyToUse": false},
	}}

	lProv := shLease("kube-system", provLease, "prov-0_1", 5*time.Second, base)
	lResz := shLease("kube-system", reszLease, "resz-0_2", 5*time.Second, base)
	lSnap := shLease("kube-system", snapLease, "snap-0_3", 5*time.Second, base)

	cs := fake.NewSimpleClientset(scImmediate, scWFFC, pvcPendingImmediate, pvcPendingWFFC, pvcResize, lProv, lResz, lSnap)
	d := probetest.NewDeps(cs, probetest.OpDyn(vsStuck))
	chk := NewOperatorWorkqueueCheck(d).(*operatorWorkqueueCheck)

	// Sweep 1: baseline.
	probetest.FreezeNow(d, base)
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
		t.Fatalf("sweep 1 expected Pass, got %+v", res)
	}

	// Simulate RV progress on pvc-resize at +10m (must reset its 15m zero-progress timer!).
	tMid := base.Add(10 * time.Minute)
	pvcResize.ResourceVersion = "6"
	_, _ = cs.CoreV1().PersistentVolumeClaims("app").Update(t.Context(), pvcResize, metav1.UpdateOptions{})
	for _, l := range []*struct {
		name, holder string
	}{{provLease, "prov-0_1"}, {reszLease, "resz-0_2"}, {snapLease, "snap-0_3"}} {
		cur, _ := cs.CoordinationV1().Leases("kube-system").Get(t.Context(), l.name, metav1.GetOptions{})
		cur.Spec.RenewTime = &metav1.MicroTime{Time: tMid.Add(-5 * time.Second)}
		_, _ = cs.CoordinationV1().Leases("kube-system").Update(t.Context(), cur, metav1.UpdateOptions{})
	}
	probetest.FreezeNow(d, tMid)
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
		t.Fatalf("sweep at +10m expected Pass, got %+v", res)
	}

	// Sweep 3 at +16m: provLease and snapLease hit 15m zero-progress; reszLease only has 6m since RV=6 so must NOT fire yet!
	tEnd := base.Add(16 * time.Minute)
	for _, name := range []string{provLease, reszLease, snapLease} {
		cur, _ := cs.CoordinationV1().Leases("kube-system").Get(t.Context(), name, metav1.GetOptions{})
		cur.Spec.RenewTime = &metav1.MicroTime{Time: tEnd.Add(-5 * time.Second)}
		_, _ = cs.CoordinationV1().Leases("kube-system").Update(t.Context(), cur, metav1.UpdateOptions{})
	}
	probetest.FreezeNow(d, tEnd)
	res3 := probetest.Drive(t, t.Context(), d, chk)
	if res3.Pass {
		t.Fatal("expected FAIL for provLease and snapLease")
	}
	if v, _ := shOpFrozenGauge(t, provLease, csiReasonProvPVCPending); v != 1 {
		t.Fatalf("expected provLease frozen=1, got %v", v)
	}
	if v, _ := shOpFrozenGauge(t, snapLease, csiReasonSnapshotStalled); v != 1 {
		t.Fatalf("expected snapLease frozen=1, got %v", v)
	}
	if v, _ := shOpFrozenGauge(t, reszLease, csiReasonResizerStalled); v != 0 {
		t.Fatalf("reszLease had RV progress at +10m so must not fire at +16m, got %v", v)
	}

	// Verify WFFC PVC alone does not trigger provLease.
	_ = cs.CoreV1().PersistentVolumeClaims("app").Delete(t.Context(), "pvc-imm", metav1.DeleteOptions{})
	probetest.FreezeNow(d, tEnd.Add(time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	if v, _ := shOpFrozenGauge(t, provLease, csiReasonProvPVCPending); v != 0 {
		t.Fatalf("WFFC PVC must not keep provLease frozen, got %v", v)
	}
}
