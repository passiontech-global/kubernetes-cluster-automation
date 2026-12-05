// pvc_posture_audit_test.go — tests for P2-2 proactive fsGroup /
// SELinuxMount large-PVC posture audit in pvc-lifecycle-guard.
package pvc

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestPVCLifecycleFSGroupAndSELinuxPostureAudit(t *testing.T) {
	t.Cleanup(func() {
		pvcFSGroupPostureRiskGauge.Reset()
		csiSELinuxMountPostureRiskGauge.Reset()
	})

	base := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	pvcBig := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "data-big"},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("100Gi")}},
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvcRWX := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "shared-rwx"},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany},
			Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("5Gi")}},
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvcSmall := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "small-rwo"},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")}},
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvcSTSVol := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "vol-db-0"},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("60Gi")}},
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}

	makeDeploy := func(name, pvcName string, replicas int32, fsGroup *int64, policy *corev1.PodFSGroupChangePolicy) *appsv1.Deployment {
		return &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: name},
			Spec: appsv1.DeploymentSpec{
				Replicas: ptr.To(replicas),
				Template: corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						SecurityContext: &corev1.PodSecurityContext{
							FSGroup:             fsGroup,
							FSGroupChangePolicy: policy,
						},
						Volumes: []corev1.Volume{{
							Name:         "v",
							VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: pvcName}},
						}},
					},
				},
			},
		}
	}

	onRoot := corev1.FSGroupChangeOnRootMismatch
	always := corev1.FSGroupChangeAlways

	depRiskBig := makeDeploy("web-big", "data-big", 2, ptr.To(int64(1000)), nil)
	depRiskRWX := makeDeploy("web-rwx", "shared-rwx", 1, ptr.To(int64(1000)), &always)
	depSafePolicy := makeDeploy("web-safe-policy", "data-big", 2, ptr.To(int64(1000)), &onRoot)
	depNoFSGroup := makeDeploy("web-no-fsgroup", "data-big", 2, nil, nil)
	depScaledZero := makeDeploy("web-zero", "data-big", 0, ptr.To(int64(1000)), nil)
	depSmallPVC := makeDeploy("web-small", "small-rwo", 2, ptr.To(int64(1000)), nil)

	stsRisk := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "db"},
		Spec: appsv1.StatefulSetSpec{
			Replicas:             ptr.To(int32(1)),
			VolumeClaimTemplates: []corev1.PersistentVolumeClaim{{ObjectMeta: metav1.ObjectMeta{Name: "vol"}}},
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					SecurityContext: &corev1.PodSecurityContext{FSGroup: ptr.To(int64(999))},
				},
			},
		},
	}

	drvMissing := &storagev1.CSIDriver{ObjectMeta: metav1.ObjectMeta{Name: "cephfs.csi.ceph.com"}}
	drvFalse := &storagev1.CSIDriver{
		ObjectMeta: metav1.ObjectMeta{Name: "nfs.csi.k8s.io"},
		Spec:       storagev1.CSIDriverSpec{SELinuxMount: ptr.To(false)},
	}
	drvOK := &storagev1.CSIDriver{
		ObjectMeta: metav1.ObjectMeta{Name: "rbd.csi.ceph.com"},
		Spec:       storagev1.CSIDriverSpec{SELinuxMount: ptr.To(true)},
	}

	cs := fake.NewSimpleClientset(
		pvcBig, pvcRWX, pvcSmall, pvcSTSVol,
		depRiskBig, depRiskRWX, depSafePolicy, depNoFSGroup, depScaledZero, depSmallPVC,
		stsRisk,
		drvMissing, drvFalse, drvOK,
	)
	var csiDriverLists atomic.Int32
	cs.PrependReactor("list", "csidrivers", func(ktesting.Action) (bool, runtime.Object, error) {
		csiDriverLists.Add(1)
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewPVCLifecycleGuardCheck(p).(*pvcLifecycleGuardCheck)

	// Sweep 1: HeavyCadence due -> detects risky workloads + CSIDrivers missing seLinuxMount.
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected posture audit FAIL with nil Infra, got %+v", res)
	}
	if csiDriverLists.Load() != 1 {
		t.Fatalf("expected 1 csidrivers list on sweep 1, got %d", csiDriverLists.Load())
	}

	for _, want := range []struct{ kind, name, pvc string }{
		{"Deployment", "web-big", "data-big"},
		{"Deployment", "web-rwx", "shared-rwx"},
		{"StatefulSet", "db", "vol-db-0"},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_pvc_fsgroup_posture_risk", map[string]string{
			"namespace": "prod", "kind": want.kind, "name": want.name, "pvc": want.pvc,
		}); !ok || v != 1 {
			t.Fatalf("expected fsgroup posture gauge=1 for %+v, got (%v, %v)", want, v, ok)
		}
	}
	for _, skip := range []string{"web-safe-policy", "web-no-fsgroup", "web-zero", "web-small"} {
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_pvc_fsgroup_posture_risk", map[string]string{
			"namespace": "prod", "kind": "Deployment", "name": skip, "pvc": "data-big",
		}); ok {
			t.Fatalf("deployment %s should NOT be flagged", skip)
		}
	}

	for _, drv := range []string{"cephfs.csi.ceph.com", "nfs.csi.k8s.io"} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_csi_selinux_mount_posture_risk", map[string]string{"driver": drv}); !ok || v != 1 {
			t.Fatalf("expected csi selinux posture gauge=1 for %s, got (%v, %v)", drv, v, ok)
		}
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_csi_selinux_mount_posture_risk", map[string]string{"driver": "rbd.csi.ceph.com"}); ok {
		t.Fatal("driver with seLinuxMount=true must not be flagged")
	}

	// Verify FSGroupRecursiveChownRisk Warning Events emitted.
	evs, _ := cs.EventsV1().Events("prod").List(t.Context(), metav1.ListOptions{})
	fsgroupEvts := 0
	for _, ev := range evs.Items {
		if ev.Reason == pvcPostureEventReason {
			fsgroupEvts++
		}
	}
	if fsgroupEvts != 3 {
		t.Fatalf("expected 3 FSGroupRecursiveChownRisk events, got %d", fsgroupEvts)
	}

	// Verify strictly detect-only (zero workload mutations).
	for _, act := range cs.Actions() {
		if act.GetVerb() != "list" && act.GetVerb() != "get" && !(act.GetVerb() == "create" && act.GetResource().Resource == "events") {
			t.Fatalf("unexpected mutating action %s on %s", act.GetVerb(), act.GetResource().Resource)
		}
	}

	// Sweep 2 at +10m (<30m HeavyCadence): carries findings without re-listing CSIDrivers.
	probetest.FreezeNow(p, base.Add(10*time.Minute))
	resCached := probetest.Drive(t, t.Context(), p, chk)
	if resCached.Pass || csiDriverLists.Load() != 1 {
		t.Fatalf("expected cached posture failure without re-listing at +10m (lists=%d), got %+v", csiDriverLists.Load(), resCached)
	}

	// Fix all risks in cluster, advance past 30m HeavyCadence -> gauges prune and check passes.
	depRiskBig.Spec.Template.Spec.SecurityContext.FSGroupChangePolicy = &onRoot
	depRiskRWX.Spec.Template.Spec.SecurityContext.FSGroupChangePolicy = &onRoot
	stsRisk.Spec.Template.Spec.SecurityContext.FSGroupChangePolicy = &onRoot
	_, _ = cs.AppsV1().Deployments("prod").Update(t.Context(), depRiskBig, metav1.UpdateOptions{})
	_, _ = cs.AppsV1().Deployments("prod").Update(t.Context(), depRiskRWX, metav1.UpdateOptions{})
	_, _ = cs.AppsV1().StatefulSets("prod").Update(t.Context(), stsRisk, metav1.UpdateOptions{})
	drvMissing.Spec.SELinuxMount = ptr.To(true)
	drvFalse.Spec.SELinuxMount = ptr.To(true)
	_, _ = cs.StorageV1().CSIDrivers().Update(t.Context(), drvMissing, metav1.UpdateOptions{})
	_, _ = cs.StorageV1().CSIDrivers().Update(t.Context(), drvFalse, metav1.UpdateOptions{})

	probetest.FreezeNow(p, base.Add(31*time.Minute))
	resRecovered := probetest.Drive(t, t.Context(), p, chk)
	if !resRecovered.Pass || resRecovered.Infra != nil {
		t.Fatalf("expected Pass after fixing all fsGroup/SELinuxMount risks, got %+v", resRecovered)
	}
	if csiDriverLists.Load() != 2 {
		t.Fatalf("expected 2nd csidrivers list after 30m cadence, got %d", csiDriverLists.Load())
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_pvc_fsgroup_posture_risk", map[string]string{
		"namespace": "prod", "kind": "Deployment", "name": "web-big", "pvc": "data-big",
	}); ok {
		t.Fatal("stale fsgroup posture gauge not pruned on recovery")
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_csi_selinux_mount_posture_risk", map[string]string{"driver": "cephfs.csi.ceph.com"}); ok {
		t.Fatal("stale csi selinux posture gauge not pruned on recovery")
	}
}

func TestPVCLifecycleCSIDriverForbiddenIsCleanNoOp(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "csidrivers", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "storage.k8s.io", Resource: "csidrivers"}, "", errors.New("forbidden"))
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewPVCLifecycleGuardCheck(p))
	if !res.Pass || res.Infra != nil {
		t.Fatalf("403 Forbidden on CSIDriver list must be clean no-op, got %+v", res)
	}
}
