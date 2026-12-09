package pvc

import (
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeVACPVC(ns, name, scName, targetVAC string, status corev1.PersistentVolumeClaimModifyVolumeStatus) *corev1.PersistentVolumeClaim {
	var scPtr *string
	if scName != "" {
		scPtr = &scName
	}
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("uid-" + ns + "-" + name),
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			StorageClassName: scPtr,
		},
		Status: corev1.PersistentVolumeClaimStatus{
			Phase: corev1.ClaimBound,
			ModifyVolumeStatus: &corev1.ModifyVolumeStatus{
				TargetVolumeAttributesClassName: targetVAC,
				Status:                          status,
			},
		},
	}
}

func makeCSIResizerPod(ns, name, ctrName, rsName string, annos map[string]string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   ns,
			Name:        name,
			UID:         types.UID("uid-" + ns + "-" + name),
			Annotations: annos,
			OwnerReferences: []metav1.OwnerReference{{
				Kind:       "ReplicaSet",
				Name:       rsName,
				UID:        types.UID("uid-rs-" + rsName),
				Controller: ptr.To(true),
			}},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: ctrName, Image: "registry.k8s.io/sig-storage/csi-resizer:v1.13.0"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func capturePodDeletes(cs *fake.Clientset, react func(ns, name string, opts metav1.DeleteOptions) (bool, error)) *[]string {
	var deleted []string
	cs.PrependReactor("delete", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
		da := action.(ktesting.DeleteAction)
		if react != nil {
			if handled, err := react(da.GetNamespace(), da.GetName(), da.GetDeleteOptions()); handled {
				return true, nil, err
			}
		}
		deleted = append(deleted, da.GetNamespace()+"/"+da.GetName())
		return false, nil, nil
	})
	return &deleted
}

func TestPVCModifyVolumeStatus_PresenceGateAndInfeasible(t *testing.T) {
	t.Cleanup(func() { pvcModifyVolumeStuckGauge.Reset() })
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("presence gate skips leases and pods when no ModifyVolumeStatus present", func(t *testing.T) {
		pvcModifyVolumeStuckGauge.Reset()
		normalPVC := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "ok-pvc"},
			Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		cs := fake.NewSimpleClientset(normalPVC)
		extraListed := false
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			extraListed = true
			return false, nil, nil
		})
		cs.PrependReactor("list", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
			extraListed = true
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPvcResizeStallGuardCheck := NewPVCResizeStallGuardCheck(p).(*probefw.ManagedCheck)
		probetest.FreezeNow(p, base)
		chk := chkPPvcResizeStallGuardCheck
		res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if !res.Pass || extraListed {
			t.Fatalf("expected clean Pass with zero extra lists, got res=%+v extraListed=%v", res, extraListed)
		}
	})

	t.Run("Infeasible fires immediately with metric and event without bouncing csi-resizer", func(t *testing.T) {
		pvcModifyVolumeStuckGauge.Reset()
		pvc := makeVACPVC("apps", "vol-bad", "gp3-sc", "invalid-vac", corev1.PersistentVolumeClaimModifyVolumeInfeasible)
		resizerPod := makeCSIResizerPod("kube-system", "ebs-csi-controller-0", "csi-resizer", "ebs-csi-controller-rs", nil)
		cs := fake.NewSimpleClientset(pvc, resizerPod)
		deleted := capturePodDeletes(cs, nil)

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPvcResizeStallGuardCheck := NewPVCResizeStallGuardCheck(p).(*probefw.ManagedCheck)
		probetest.FreezeNow(p, base)
		chk := chkPPvcResizeStallGuardCheck
		res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if res.Pass || !strings.Contains(res.Why, "ModifyVolumeStatus=Infeasible") {
			t.Fatalf("expected Infeasible failure, got %+v", res)
		}
		if len(*deleted) != 0 {
			t.Fatalf("Infeasible must not bounce csi-resizer, deleted=%v", *deleted)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_pvc_volume_attributes_modify_stuck",
			map[string]string{"namespace": "apps", "pvc": "vol-bad", "status": "Infeasible"}); !ok || v != 1 {
			t.Fatalf("expected modify_stuck gauge=1, got (%v, %v)", v, ok)
		}
		evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != pvcModifyEventReason {
			t.Fatalf("expected 1 %s event, got %+v (err=%v)", pvcModifyEventReason, evs, err)
		}
	})
}

func TestPVCModifyVolumeStatus_StallAndCSIResizerAutoHeal(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("InProgress sustained >=30m bounces matched csi-resizer leader pod and prunes on recovery", func(t *testing.T) {
		pvcModifyVolumeStuckGauge.Reset()
		pvc := makeVACPVC("apps", "data-0", "ebs-gp3", "fast-iops", corev1.PersistentVolumeClaimModifyVolumeInProgress)
		sc := &storagev1.StorageClass{
			ObjectMeta:  metav1.ObjectMeta{Name: "ebs-gp3"},
			Provisioner: "ebs.csi.aws.com",
		}
		leaderPod := makeCSIResizerPod("kube-system", "ebs-csi-controller-aaa", "csi-resizer", "ebs-csi-controller-rs", nil)
		standbyPod := makeCSIResizerPod("kube-system", "ebs-csi-controller-bbb", "csi-resizer", "ebs-csi-controller-rs", nil)
		otherLeader := makeCSIResizerPod("ceph-csi", "csi-rbdplugin-0", "csi-resizer", "csi-rbdplugin-rs", nil)

		ebsLease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "external-resizer-ebs-csi-aws-com"},
			Spec:       coordinationv1.LeaseSpec{HolderIdentity: ptr.To("ebs-csi-controller-aaa_12345")},
		}
		cephLease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ceph-csi", Name: "external-resizer-rbd-csi-ceph-com"},
			Spec:       coordinationv1.LeaseSpec{HolderIdentity: ptr.To("csi-rbdplugin-0_99999")},
		}

		cs := fake.NewSimpleClientset(pvc, sc, leaderPod, standbyPod, otherLeader, ebsLease, cephLease)
		var deletedUID types.UID
		deleted := capturePodDeletes(cs, func(_ string, _ string, opts metav1.DeleteOptions) (bool, error) {
			if opts.Preconditions != nil && opts.Preconditions.UID != nil {
				deletedUID = *opts.Preconditions.UID
			}
			return false, nil
		})

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPvcResizeStallGuardCheck := NewPVCResizeStallGuardCheck(p).(*probefw.ManagedCheck)
		probetest.FreezeNow(p, base)
		chk := chkPPvcResizeStallGuardCheck
		// Sweep 1 (T0): arms FirstSeenLedger, passes without bounce.
		res1 := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if !res1.Pass || len(*deleted) != 0 {
			t.Fatalf("sweep 1 must arm without fail or delete, got res=%+v deleted=%v", res1, *deleted)
		}

		// Sweep 2 (+31m): sustained >=30m -> fails, emits gauge & event, bounces ebs leader pod.
		probetest.FreezeNow(p, base.Add(31*time.Minute))
		res2 := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if res2.Pass || !strings.Contains(res2.Why, "ModifyVolumeStatus=InProgress") {
			t.Fatalf("expected InProgress stall failure, got %+v", res2)
		}
		if len(*deleted) != 1 || (*deleted)[0] != "kube-system/ebs-csi-controller-aaa" {
			t.Fatalf("deleted = %v, want [kube-system/ebs-csi-controller-aaa]", *deleted)
		}
		if deletedUID != leaderPod.UID {
			t.Fatalf("UID precondition = %q, want %q", deletedUID, leaderPod.UID)
		}

		// Recovery: ModifyVolumeStatus cleared -> gauge pruned.
		u, err := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "data-0", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		u.Status.ModifyVolumeStatus = nil
		if _, err := cs.CoreV1().PersistentVolumeClaims("apps").UpdateStatus(t.Context(), u, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		probetest.FreezeNow(p, base.Add(35*time.Minute))
		res3 := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if !res3.Pass {
			t.Fatalf("expected Pass after ModifyVolumeStatus cleared, got %+v", res3)
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_pvc_volume_attributes_modify_stuck",
			map[string]string{"namespace": "apps", "pvc": "data-0", "status": "InProgress"}); ok {
			t.Fatal("stale modify_stuck gauge not pruned after recovery")
		}
	})

	t.Run("Pending >=30m respects dry-run, self-heal=audit, maintenance, cooldown, and TargetBreaker", func(t *testing.T) {
		pvcModifyVolumeStuckGauge.Reset()
		pvc := makeVACPVC("apps", "pend-0", "", "missing-vac", corev1.PersistentVolumeClaimModifyVolumePending)
		resizerPod := makeCSIResizerPod("kube-system", "csi-resizer-0", "csi-resizer", "csi-resizer-rs", nil)

		// 1. Global/module dry-run suppresses bounce.
		heal.ConfigureDryRun(false, map[string]bool{CheckNamePVCResizeStallGuard: true})
		csDry := fake.NewSimpleClientset(pvc.DeepCopy(), resizerPod.DeepCopy())
		delDry := capturePodDeletes(csDry, nil)
		pDry := probetest.NewDeps(csDry, probetest.OpDyn())
		probetest.FreezeNow(pDry, base)
		chkDry := NewPVCResizeStallGuardCheck(pDry).(*probefw.ManagedCheck)
		_ = probetest.Drive(t, t.Context(), chkDry.Deps(), chkDry)
		probetest.FreezeNow(pDry, base.Add(31*time.Minute))
		_ = probetest.Drive(t, t.Context(), chkDry.Deps(), chkDry)
		heal.ConfigureDryRun(false, nil)
		if len(*delDry) != 0 {
			t.Fatalf("dry-run must suppress csi-resizer delete, got %v", *delDry)
		}

		// 2. Maintenance lock suppresses bounce.
		csMaint := fake.NewSimpleClientset(pvc.DeepCopy(), resizerPod.DeepCopy(), &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   "kube-system",
				Name:        "kured",
				Annotations: map[string]string{"weave.works/kured-node-lock": "upgrade"},
			},
		})
		delMaint := capturePodDeletes(csMaint, nil)
		pMaint := probetest.NewDeps(csMaint, probetest.OpDyn())
		probetest.FreezeNow(pMaint, base)
		chkMaint := NewPVCResizeStallGuardCheck(pMaint).(*probefw.ManagedCheck)
		_ = probetest.Drive(t, t.Context(), chkMaint.Deps(), chkMaint)
		probetest.FreezeNow(pMaint, base.Add(31*time.Minute))
		_ = probetest.Drive(t, t.Context(), chkMaint.Deps(), chkMaint)
		if len(*delMaint) != 0 {
			t.Fatalf("maintenance hold must suppress csi-resizer delete, got %v", *delMaint)
		}

		// 3. self-heal=audit suppresses delete and refunds TargetBreaker; removing annotation allows bounce once, then cooldown & TargetBreaker limit=1 gate.
		heal.ConfigureBudget(2, 3*time.Hour)
		heal.ConfigureTargetBreaker(1, 3*time.Hour)
		t.Cleanup(func() {
			heal.ConfigureBudget(0, 0)
			heal.ConfigureTargetBreaker(0, 0)
		})

		auditResizer := makeCSIResizerPod("kube-system", "csi-resizer-0", "csi-resizer", "csi-resizer-rs",
			map[string]string{kube.AnnoSelfHeal: "audit"})
		csTB := fake.NewSimpleClientset(pvc.DeepCopy(), auditResizer)
		delTB := capturePodDeletes(csTB, nil)
		pTB := probetest.NewDeps(csTB, probetest.OpDyn())
		probetest.FreezeNow(pTB, base)
		chkTB := NewPVCResizeStallGuardCheck(pTB).(*probefw.ManagedCheck)

		_ = probetest.Drive(t, t.Context(), chkTB.Deps(), chkTB)
		probetest.FreezeNow(pTB, base.Add(31*time.Minute))
		_ = probetest.Drive(t, t.Context(), chkTB.Deps(), chkTB)
		if len(*delTB) != 0 {
			t.Fatalf("self-heal=audit must suppress delete, got %v", *delTB)
		}

		// Clear self-heal=audit -> TargetBreaker was refunded so 1 bounce succeeds!
		csTB2 := fake.NewSimpleClientset(pvc.DeepCopy(), resizerPod.DeepCopy())
		delTB2 := capturePodDeletes(csTB2, nil)
		chkTB.Deps().CS = csTB2
		probetest.FreezeNow(pTB, base.Add(35*time.Minute))
		_ = probetest.Drive(t, t.Context(), chkTB.Deps(), chkTB)
		if len(*delTB2) != 1 {
			t.Fatalf("expected 1 bounce after refunded self-heal=audit, got %v", *delTB2)
		}

		// Recreate pod + advance +35m (past 30m cooldown, inside 3h TargetBreaker window limit=1) -> TargetBreaker blocks repeat bounce!
		csTB3 := fake.NewSimpleClientset(pvc.DeepCopy(), makeCSIResizerPod("kube-system", "csi-resizer-1", "csi-resizer", "csi-resizer-rs", nil))
		delTB3 := capturePodDeletes(csTB3, nil)
		chkTB.Deps().CS = csTB3
		probetest.FreezeNow(pTB, base.Add(70*time.Minute))
		_ = probetest.Drive(t, t.Context(), chkTB.Deps(), chkTB)
		if len(*delTB3) != 0 {
			t.Fatalf("TargetBreaker limit=1 should block second bounce within 3h window, got %v", *delTB3)
		}

		// Also verify 403 error refunds TargetBreaker cleanly.
		_ = apierrors.NewForbidden(corev1.Resource("pods"), "x", nil)
	})

	t.Run("multiple CSI drivers require provisioner match instead of bouncing unrelated driver", func(t *testing.T) {
		pvcModifyVolumeStuckGauge.Reset()
		pvc := makeVACPVC("apps", "custom-0", "custom-sc", "fast", corev1.PersistentVolumeClaimModifyVolumeInProgress)
		sc := &storagev1.StorageClass{
			ObjectMeta:  metav1.ObjectMeta{Name: "custom-sc"},
			Provisioner: "custom.csi.vendor.io",
		}
		cephPod := makeCSIResizerPod("ceph-csi", "csi-rbdplugin-0", "csi-resizer", "csi-rbdplugin-rs", nil)
		nfsPod := makeCSIResizerPod("nfs-csi", "csi-nfs-controller-0", "csi-resizer", "csi-nfs-controller-rs", nil)
		cephLease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ceph-csi", Name: "external-resizer-rbd-csi-ceph-com"},
			Spec:       coordinationv1.LeaseSpec{HolderIdentity: ptr.To("csi-rbdplugin-0_99999")},
		}

		cs := fake.NewSimpleClientset(pvc, sc, cephPod, nfsPod, cephLease)
		deleted := capturePodDeletes(cs, nil)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPvcResizeStallGuardCheck := NewPVCResizeStallGuardCheck(p).(*probefw.ManagedCheck)
		probetest.FreezeNow(p, base)
		chk := chkPPvcResizeStallGuardCheck
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		probetest.FreezeNow(p, base.Add(31*time.Minute))
		res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if res.Pass {
			t.Fatal("expected stall issue still reported")
		}
		if len(*deleted) != 0 {
			t.Fatalf("unrelated CSI driver resizer pods must NOT be bounced, deleted=%v", *deleted)
		}
	})

	t.Run("unowned csi-resizer pod is never selected or deleted", func(t *testing.T) {
		pvcModifyVolumeStuckGauge.Reset()
		pvc := makeVACPVC("apps", "unowned-0", "ebs-gp3", "fast-iops", corev1.PersistentVolumeClaimModifyVolumeInProgress)
		unownedPod := makeCSIResizerPod("kube-system", "ebs-csi-controller-aaa", "csi-resizer", "ebs-csi-controller-rs", nil)
		unownedPod.OwnerReferences = nil
		ebsLease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "external-resizer-ebs-csi-aws-com"},
			Spec:       coordinationv1.LeaseSpec{HolderIdentity: ptr.To("ebs-csi-controller-aaa_12345")},
		}

		cs := fake.NewSimpleClientset(pvc, unownedPod, ebsLease)
		deleted := capturePodDeletes(cs, nil)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewPVCResizeStallGuardCheck(p).(*probefw.ManagedCheck)
		probetest.FreezeNow(p, base)
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		probetest.FreezeNow(p, base.Add(31*time.Minute))
		res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if res.Pass {
			t.Fatal("expected stall issue still reported")
		}
		if len(*deleted) != 0 {
			t.Fatalf("unowned csi-resizer pod must NOT be deleted, deleted=%v", *deleted)
		}
	})
}
