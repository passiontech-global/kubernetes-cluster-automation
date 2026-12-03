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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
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
		"spec":   map[string]any{"volumeSnapshotClassName": "snap-class"},
		"status": map[string]any{"readyToUse": false},
	}}
	vscStuck := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1",
		"kind":       "VolumeSnapshotClass",
		"metadata":   map[string]any{"name": "snap-class"},
		"driver":     "csi.driver.io",
	}}

	lProv := shLease("kube-system", provLease, "prov-0_1", 5*time.Second, base)
	lResz := shLease("kube-system", reszLease, "resz-0_2", 5*time.Second, base)
	lSnap := shLease("kube-system", snapLease, "snap-0_3", 5*time.Second, base)

	cs := fake.NewSimpleClientset(scImmediate, scWFFC, pvcPendingImmediate, pvcPendingWFFC, pvcResize, lProv, lResz, lSnap)
	d := probetest.NewDeps(cs, probetest.OpDyn(vsStuck, vscStuck))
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

func TestCSISidecarWatchdogMultiCSIIsolationAndNilSC(t *testing.T) {
	ebsProv := "external-provisioner-leader-ebs-csi-aws-com"
	efsProv := "external-provisioner-leader-efs-csi-com"
	ebsResz := "external-resizer-leader-ebs-csi-aws-com"
	efsResz := "external-resizer-leader-efs-csi-com"
	ebsSnap := "external-snapshotter-leader-ebs-csi-aws-com"
	efsSnap := "external-snapshotter-leader-efs-csi-com"
	for _, tc := range []struct{ op, reason string }{
		{ebsProv, csiReasonProvPVCPending},
		{efsProv, csiReasonProvPVCPending},
		{ebsResz, csiReasonResizerStalled},
		{efsResz, csiReasonResizerStalled},
		{ebsSnap, csiReasonSnapshotStalled},
		{efsSnap, csiReasonSnapshotStalled},
	} {
		testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, tc.op, tc.reason)
	}

	base := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	scEBS := &storagev1.StorageClass{
		ObjectMeta:        metav1.ObjectMeta{Name: "ebs-sc"},
		Provisioner:       "ebs.csi.aws.com",
		VolumeBindingMode: ptr.To(storagev1.VolumeBindingImmediate),
	}

	// Stalled PVC on ebs-sc, plus stalled PVCs with missing/nil SC (must NOT blame efs or ebs!).
	pvcEBSPend := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "pvc-ebs-pend", ResourceVersion: "1", CreationTimestamp: metav1.NewTime(base.Add(-20 * time.Minute))},
		Spec:       corev1.PersistentVolumeClaimSpec{StorageClassName: ptr.To("ebs-sc")},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
	}
	pvcMissingSCPend := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "pvc-missing-sc-pend", ResourceVersion: "1", CreationTimestamp: metav1.NewTime(base.Add(-20 * time.Minute))},
		Spec:       corev1.PersistentVolumeClaimSpec{StorageClassName: ptr.To("nonexistent-sc")},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
	}
	pvcNilSCResize := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "pvc-nil-sc-resz", ResourceVersion: "2", CreationTimestamp: metav1.NewTime(base.Add(-30 * time.Minute))},
		Spec:       corev1.PersistentVolumeClaimSpec{Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("20Gi")}}},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound, Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")}, Conditions: []corev1.PersistentVolumeClaimCondition{{Type: corev1.PersistentVolumeClaimResizing, Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(base.Add(-20 * time.Minute))}}},
	}
	pvcEBSResize := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "pvc-ebs-resz", ResourceVersion: "2", CreationTimestamp: metav1.NewTime(base.Add(-30 * time.Minute))},
		Spec:       corev1.PersistentVolumeClaimSpec{StorageClassName: ptr.To("ebs-sc"), Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("20Gi")}}},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound, Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")}, Conditions: []corev1.PersistentVolumeClaimCondition{{Type: corev1.PersistentVolumeClaimResizing, Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(base.Add(-20 * time.Minute))}}},
	}

	// Stalled snapshots: one resolved via VolumeSnapshotClass (ebs), one via VolumeSnapshotContent fallback (ebs), one unresolvable (no class/content).
	vscEBS := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1",
		"kind":       "VolumeSnapshotClass",
		"metadata":   map[string]any{"name": "ebs-vsc"},
		"driver":     "ebs.csi.aws.com",
	}}
	vscContentEBS := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1",
		"kind":       "VolumeSnapshotContent",
		"metadata":   map[string]any{"name": "ebs-content-1"},
		"spec":       map[string]any{"driver": "ebs.csi.aws.com"},
	}}
	vsViaClass := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1",
		"kind":       "VolumeSnapshot",
		"metadata": map[string]any{
			"namespace":         "app",
			"name":              "snap-ebs-class",
			"resourceVersion":   "1",
			"creationTimestamp": base.Add(-20 * time.Minute).UTC().Format(time.RFC3339),
		},
		"spec":   map[string]any{"volumeSnapshotClassName": "ebs-vsc"},
		"status": map[string]any{"readyToUse": false},
	}}
	vsViaContent := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1",
		"kind":       "VolumeSnapshot",
		"metadata": map[string]any{
			"namespace":         "app",
			"name":              "snap-ebs-content",
			"resourceVersion":   "1",
			"creationTimestamp": base.Add(-20 * time.Minute).UTC().Format(time.RFC3339),
		},
		"spec":   map[string]any{},
		"status": map[string]any{"readyToUse": false, "boundVolumeSnapshotContentName": "ebs-content-1"},
	}}
	vsUnresolvable := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1",
		"kind":       "VolumeSnapshot",
		"metadata": map[string]any{
			"namespace":         "app",
			"name":              "snap-unknown",
			"resourceVersion":   "1",
			"creationTimestamp": base.Add(-20 * time.Minute).UTC().Format(time.RFC3339),
		},
		"spec":   map[string]any{"volumeSnapshotClassName": "missing-vsc"},
		"status": map[string]any{"readyToUse": false},
	}}

	leases := []runtime.Object{
		shLease("kube-system", ebsProv, "ebs-prov-0_1", 5*time.Second, base),
		shLease("kube-system", efsProv, "efs-prov-0_1", 5*time.Second, base),
		shLease("kube-system", ebsResz, "ebs-resz-0_1", 5*time.Second, base),
		shLease("kube-system", efsResz, "efs-resz-0_1", 5*time.Second, base),
		shLease("kube-system", ebsSnap, "ebs-snap-0_1", 5*time.Second, base),
		shLease("kube-system", efsSnap, "efs-snap-0_1", 5*time.Second, base),
	}

	objs := append([]runtime.Object{scEBS, pvcEBSPend, pvcMissingSCPend, pvcNilSCResize, pvcEBSResize}, leases...)
	cs := fake.NewSimpleClientset(objs...)
	d := probetest.NewDeps(cs, probetest.OpDyn(vscEBS, vscContentEBS, vsViaClass, vsViaContent, vsUnresolvable))
	chk := NewOperatorWorkqueueCheck(d).(*operatorWorkqueueCheck)

	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, t.Context(), d, chk)

	t2 := base.Add(16 * time.Minute)
	for _, name := range []string{ebsProv, efsProv, ebsResz, efsResz, ebsSnap, efsSnap} {
		cur, _ := cs.CoordinationV1().Leases("kube-system").Get(t.Context(), name, metav1.GetOptions{})
		cur.Spec.RenewTime = &metav1.MicroTime{Time: t2.Add(-5 * time.Second)}
		_, _ = cs.CoordinationV1().Leases("kube-system").Update(t.Context(), cur, metav1.UpdateOptions{})
	}
	probetest.FreezeNow(d, t2)
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if res2.Pass {
		t.Fatal("expected EBS CSI Leases to flag")
	}

	// EBS leases MUST be frozen; EFS leases MUST remain 0 (isolated from EBS and nil-SC objects).
	for _, op := range []struct {
		name, reason string
		want         float64
	}{
		{ebsProv, csiReasonProvPVCPending, 1},
		{efsProv, csiReasonProvPVCPending, 0},
		{ebsResz, csiReasonResizerStalled, 1},
		{efsResz, csiReasonResizerStalled, 0},
		{ebsSnap, csiReasonSnapshotStalled, 1},
		{efsSnap, csiReasonSnapshotStalled, 0},
	} {
		if v, _ := shOpFrozenGauge(t, op.name, op.reason); v != op.want {
			t.Fatalf("lease %s (%s) frozen gauge = %v, want %v", op.name, op.reason, v, op.want)
		}
	}

	// Remove class-resolved snapshot so only content-fallback EBS snapshot remains; verify fallback works.
	_ = d.Dyn.Resource(k8smeta.GVRVolumeSnapshot).Namespace("app").Delete(t.Context(), "snap-ebs-class", metav1.DeleteOptions{})
	t3 := t2.Add(time.Minute)
	for _, name := range []string{ebsSnap, efsSnap} {
		cur, _ := cs.CoordinationV1().Leases("kube-system").Get(t.Context(), name, metav1.GetOptions{})
		cur.Spec.RenewTime = &metav1.MicroTime{Time: t3.Add(-5 * time.Second)}
		_, _ = cs.CoordinationV1().Leases("kube-system").Update(t.Context(), cur, metav1.UpdateOptions{})
	}
	probetest.FreezeNow(d, t3)
	_ = probetest.Drive(t, t.Context(), d, chk)
	if v, _ := shOpFrozenGauge(t, ebsSnap, csiReasonSnapshotStalled); v != 1 {
		t.Fatalf("expected content-fallback snapshot to keep ebsSnap frozen=1, got %v", v)
	}
	if v, _ := shOpFrozenGauge(t, efsSnap, csiReasonSnapshotStalled); v != 0 {
		t.Fatalf("expected efsSnap to remain 0 on content-fallback ebs snapshot, got %v", v)
	}
}

func TestCSISidecarWatchdogStaticEmptyStorageClassAndSnapContentBlocked(t *testing.T) {
	provLease := "external-provisioner-leader-ebs-csi-aws-com"
	snapLease := "external-snapshotter-leader-ebs-csi-aws-com"
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, provLease, csiReasonProvPVCPending)
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, snapLease, csiReasonSnapshotStalled)

	base := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)

	defSC := &storagev1.StorageClass{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "ebs-default",
			Annotations: map[string]string{"storageclass.kubernetes.io/is-default-class": "true"},
		},
		Provisioner:       "ebs.csi.aws.com",
		VolumeBindingMode: ptr.To(storagev1.VolumeBindingImmediate),
	}
	// Explicit storageClassName: "" opts out of dynamic provisioning (static PV binding)
	// and must NEVER map to defSC or blame the default CSI provisioner.
	staticPVC := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "app",
			Name:              "pvc-static-empty-sc",
			ResourceVersion:   "1",
			CreationTimestamp: metav1.NewTime(base.Add(-30 * time.Minute)),
		},
		Spec:   corev1.PersistentVolumeClaimSpec{StorageClassName: ptr.To("")},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
	}
	dynamicNilPVC := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "pvc-nil-sc"},
		Spec:       corev1.PersistentVolumeClaimSpec{StorageClassName: nil},
	}
	if got := resolvePVCStorageClass(staticPVC, map[string]*storagev1.StorageClass{"ebs-default": defSC}, defSC); got != nil {
		t.Fatalf("resolvePVCStorageClass(storageClassName=\"\") = %v, want nil", got.Name)
	}
	if got := resolvePVCStorageClass(dynamicNilPVC, map[string]*storagev1.StorageClass{"ebs-default": defSC}, defSC); got != defSC {
		t.Fatalf("resolvePVCStorageClass(storageClassName=nil) = %v, want defSC", got)
	}

	provLeaderPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "kube-system",
			Name:            "ebs-prov-ctrl-0",
			UID:             types.UID("csi-pod-prov"),
			OwnerReferences: shCtlrOwned("ebs-prov-ctrl"),
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	snapLeaderPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "kube-system",
			Name:            "ebs-snap-ctrl-0",
			UID:             types.UID("csi-pod-snap"),
			OwnerReferences: shCtlrOwned("ebs-snap-ctrl"),
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	vscEBS := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1",
		"kind":       "VolumeSnapshotClass",
		"metadata":   map[string]any{"name": "ebs-vsc"},
		"driver":     "ebs.csi.aws.com",
	}}
	vsEBS := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1",
		"kind":       "VolumeSnapshot",
		"metadata": map[string]any{
			"namespace":         "app",
			"name":              "snap-ebs-1",
			"resourceVersion":   "1",
			"creationTimestamp": base.Add(-20 * time.Minute).UTC().Format(time.RFC3339),
		},
		"spec":   map[string]any{"volumeSnapshotClassName": "ebs-vsc"},
		"status": map[string]any{"readyToUse": false},
	}}

	lProv := shLease("kube-system", provLease, "ebs-prov-ctrl-0_1", 5*time.Second, base)
	lSnap := shLease("kube-system", snapLease, "ebs-snap-ctrl-0_2", 5*time.Second, base)

	cs := fake.NewSimpleClientset(defSC, staticPVC, provLeaderPod, snapLeaderPod, lProv, lSnap)
	provEvictCount := 0
	cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			if ca, ok := act.(ktesting.CreateAction); ok && strings.Contains(fmt.Sprint(ca.GetObject()), "ebs-prov-ctrl-0") {
				provEvictCount++
			}
			return true, act.(ktesting.CreateAction).GetObject(), nil
		}
		return false, nil, nil
	})
	dyn := probetest.OpDyn(vscEBS, vsEBS)
	blockSnapContent := false
	dyn.PrependReactor("list", "volumesnapshotcontents", func(ktesting.Action) (bool, runtime.Object, error) {
		if blockSnapContent {
			return true, nil, fmt.Errorf("apiserver timeout listing volumesnapshotcontents")
		}
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, dyn)
	chk := NewOperatorWorkqueueCheck(d).(*operatorWorkqueueCheck)

	// Sweep 1 at base.
	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, t.Context(), d, chk)

	// Sweep 2 at +16m: static PVC must NOT blame/evict provLease; stalled snapshot flags snapLease.
	t2 := base.Add(16 * time.Minute)
	for _, name := range []string{provLease, snapLease} {
		cur, _ := cs.CoordinationV1().Leases("kube-system").Get(t.Context(), name, metav1.GetOptions{})
		cur.Spec.RenewTime = &metav1.MicroTime{Time: t2.Add(-5 * time.Second)}
		_, _ = cs.CoordinationV1().Leases("kube-system").Update(t.Context(), cur, metav1.UpdateOptions{})
	}
	probetest.FreezeNow(d, t2)
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if res2.Pass {
		t.Fatal("expected snapLease stall failure")
	}
	if v, _ := shOpFrozenGauge(t, provLease, csiReasonProvPVCPending); v != 0 {
		t.Fatalf("static storageClassName=\"\" PVC must not freeze default CSI provisioner, got %v", v)
	}
	if provEvictCount != 0 {
		t.Fatalf("static storageClassName=\"\" PVC must not evict default CSI provisioner, got evictions=%d", provEvictCount)
	}
	if v, _ := shOpFrozenGauge(t, snapLease, csiReasonSnapshotStalled); v != 1 {
		t.Fatalf("expected snapLease frozen=1, got %v", v)
	}

	// Sweep 3 at +17m with VolumeSnapshotContent list blocked -> evalFailed carries snapLease frozen + InfraErr.
	blockSnapContent = true
	t3 := t2.Add(time.Minute)
	for _, name := range []string{provLease, snapLease} {
		cur, _ := cs.CoordinationV1().Leases("kube-system").Get(t.Context(), name, metav1.GetOptions{})
		cur.Spec.RenewTime = &metav1.MicroTime{Time: t3.Add(-5 * time.Second)}
		_, _ = cs.CoordinationV1().Leases("kube-system").Update(t.Context(), cur, metav1.UpdateOptions{})
	}
	probetest.FreezeNow(d, t3)
	res3 := probetest.Drive(t, t.Context(), d, chk)
	if res3.Pass || res3.Infra == nil {
		t.Fatalf("expected carried FAIL with InfraErr when VolumeSnapshotContent list is blocked, got %+v", res3)
	}
	if v, _ := shOpFrozenGauge(t, snapLease, csiReasonSnapshotStalled); v != 1 {
		t.Fatalf("expected snapLease frozen=1 carried on snapContentBlocked, got %v", v)
	}
}
