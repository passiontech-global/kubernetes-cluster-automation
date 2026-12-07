package pvc

import (
	"errors"
	"net/http"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestPVCLifecycleDefaultStorageClassAnomalies(t *testing.T) {
	t.Run("zero_defaults_and_multiple_defaults_emit_and_prune", func(t *testing.T) {
		t.Cleanup(func() {
			storageClassDefaultAnomalyGauge.DeleteLabelValues("zero_defaults")
			storageClassDefaultAnomalyGauge.DeleteLabelValues("multiple_defaults")
		})
		scA := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "sc-a"}, Provisioner: "ebs.csi"}
		scB := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "sc-b"}, Provisioner: "ceph.csi"}
		cs := fake.NewSimpleClientset(scA, scB)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)

		res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if !res.Pass {
			t.Fatalf("passive default SC anomaly should not fail Pass, got %+v", res)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_storageclass_default_anomaly", map[string]string{"reason": "zero_defaults"}); !ok || v != 1 {
			t.Fatalf("zero_defaults = (%v, %v), want (1, true)", v, ok)
		}

		scA.Annotations = map[string]string{"storageclass.kubernetes.io/is-default-class": "true"}
		scB.Annotations = map[string]string{"storageclass.kubernetes.io/is-default-class": "true"}
		_, _ = cs.StorageV1().StorageClasses().Update(t.Context(), scA, metav1.UpdateOptions{})
		_, _ = cs.StorageV1().StorageClasses().Update(t.Context(), scB, metav1.UpdateOptions{})
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_storageclass_default_anomaly", map[string]string{"reason": "zero_defaults"}); ok {
			t.Fatal("stale zero_defaults gauge not pruned")
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_storageclass_default_anomaly", map[string]string{"reason": "multiple_defaults"}); !ok || v != 1 {
			t.Fatalf("multiple_defaults = (%v, %v), want (1, true)", v, ok)
		}

		scB.Annotations = nil
		_, _ = cs.StorageV1().StorageClasses().Update(t.Context(), scB, metav1.UpdateOptions{})
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_storageclass_default_anomaly", map[string]string{"reason": "multiple_defaults"}); ok {
			t.Fatal("stale multiple_defaults gauge not pruned")
		}
	})
}

func TestPVCLifecycleRWORollingUpdateDeadlockAndOptInHeal(t *testing.T) {
	now := time.Now()
	t.Cleanup(func() {
		rwoRollingUpdateDeadlockGauge.DeleteLabelValues("apps", "stateful-api", "data-0")
	})

	scDefault := &storagev1.StorageClass{
		ObjectMeta:  metav1.ObjectMeta{Name: "fast", Annotations: map[string]string{"storageclass.kubernetes.io/is-default-class": "true"}},
		Provisioner: "rbd.csi",
	}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
		}},
	}
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "stateful-api"},
		Spec: appsv1.DeploymentSpec{
			Strategy: appsv1.DeploymentStrategy{Type: appsv1.RollingUpdateDeploymentStrategyType},
		},
	}
	rsOld := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "stateful-api-old",
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "stateful-api"}},
		},
	}
	rsNew := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "stateful-api-new",
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "stateful-api"}},
		},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "data-0"},
		Spec:       corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	oldPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "stateful-api-old-0", UID: "uid-old",
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Hour)),
			OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "stateful-api-old", UID: "rs-old", Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Volumes: []corev1.Volume{{
				Name:         "data",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-0"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	newPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "stateful-api-new-0", UID: "uid-new",
			CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
			OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "stateful-api-new", UID: "rs-new", Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-2",
			Volumes: []corev1.Volume{{
				Name:         "data",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-0"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodPending},
	}
	ev := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-multiattach"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "stateful-api-new-0"},
		Reason:         "FailedAttachVolume",
		Message:        "Multi-Attach error for volume \"pvc-data-0\" Volume is already used by pod(s) stateful-api-old-0",
		FirstTimestamp: metav1.NewTime(now.Add(-15 * time.Minute)),
	}

	// Default: detect-only (no pod deletion).
	cs := fake.NewSimpleClientset(scDefault, node, dep, rsOld, rsNew, pvc, oldPod, newPod, ev)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)
	res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
	if res.Pass {
		t.Fatalf("expected RWO deadlock failure, got %+v", res)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_rwo_rollingupdate_deadlock", map[string]string{
		"namespace": "apps", "deployment": "stateful-api", "pvc": "data-0",
	}); !ok || v != 1 {
		t.Fatalf("rwo_rollingupdate_deadlock = (%v, %v), want (1, true)", v, ok)
	}
	if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), "stateful-api-old-0", metav1.GetOptions{}); err != nil {
		t.Fatalf("default detect-only must not delete old pod: %v", err)
	}

	// Opt-in heal enabled: UID-deletes oldPod.
	t.Setenv("NODE_AUTOMATION_RWO_DEADLOCK_HEAL_ENABLED", "true")
	p2 := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p2, now)
	chk2 := NewPVCLifecycleGuardCheck(p2).(*probefw.ManagedCheck)
	_ = probetest.Drive(t, t.Context(), chk2.Deps(), chk2)
	if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), "stateful-api-old-0", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected old pod deleted under opt-in heal, got err=%v", err)
	}
}

func TestPVCLifecycleCSINodeVolumePressureAndOptInTaint(t *testing.T) {
	now := time.Now()
	t.Cleanup(func() {
		csiVolumePressureGauge.DeleteLabelValues("worker-csi", "ebs.csi.aws.com")
	})

	scDefault := &storagev1.StorageClass{
		ObjectMeta:  metav1.ObjectMeta{Name: "fast", Annotations: map[string]string{"storageclass.kubernetes.io/is-default-class": "true"}},
		Provisioner: "ebs.csi.aws.com",
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-csi"}}
	csiNode := &storagev1.CSINode{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-csi"},
		Spec: storagev1.CSINodeSpec{
			Drivers: []storagev1.CSINodeDriver{{
				Name:        "ebs.csi.aws.com",
				NodeID:      "i-123",
				Allocatable: &storagev1.VolumeNodeResources{Count: ptr.To(int32(10))},
			}},
		},
	}
	cs := fake.NewSimpleClientset(scDefault, node, csiNode)
	for i := range 9 {
		_, err := cs.StorageV1().VolumeAttachments().Create(t.Context(), &storagev1.VolumeAttachment{
			ObjectMeta: metav1.ObjectMeta{Name: "va-" + string(rune('a'+i))},
			Spec: storagev1.VolumeAttachmentSpec{
				Attacher: "ebs.csi.aws.com",
				NodeName: "worker-csi",
			},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
	}

	// Default (unset): taint enabled, adds PreferNoSchedule taint.
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)
	res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
	if res.Pass {
		t.Fatalf("expected csinode volume pressure failure at 9/10 (90%%), got %+v", res)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_csinode_volume_pressure", map[string]string{
		"node": "worker-csi", "driver": "ebs.csi.aws.com",
	}); !ok || v != 1 {
		t.Fatalf("csinode_volume_pressure = (%v, %v), want (1, true)", v, ok)
	}
	gotNode, _ := cs.CoreV1().Nodes().Get(t.Context(), "worker-csi", metav1.GetOptions{})
	if !kube.HasTaint(gotNode.Spec.Taints, csiVolumePressureTaint) {
		t.Fatalf("expected PreferNoSchedule taint %s by default when unset, got %v", csiVolumePressureTaint, gotNode.Spec.Taints)
	}

	// Explicit "false" opt-out: detect-only, no taint.
	gotNode.Spec.Taints = nil
	_, _ = cs.CoreV1().Nodes().Update(t.Context(), gotNode, metav1.UpdateOptions{})
	t.Setenv("NODE_AUTOMATION_CSINODE_TAINT_ENABLED", "false")
	p2 := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p2, now)
	chk2 := NewPVCLifecycleGuardCheck(p2).(*probefw.ManagedCheck)
	_ = probetest.Drive(t, t.Context(), chk2.Deps(), chk2)
	gotNode, _ = cs.CoreV1().Nodes().Get(t.Context(), "worker-csi", metav1.GetOptions{})
	if kube.HasTaint(gotNode.Spec.Taints, csiVolumePressureTaint) {
		t.Fatal("explicit NODE_AUTOMATION_CSINODE_TAINT_ENABLED=false must not taint node")
	}
}

func TestPVCLifecycleRWODeadlock403RefundsGrantAndDisruption(t *testing.T) {
	now := time.Now()
	t.Cleanup(func() {
		rwoRollingUpdateDeadlockGauge.Reset()
		heal.ConfigureBudget(0, 0)
	})
	heal.ConfigureBudget(1, time.Hour)
	t.Setenv("NODE_AUTOMATION_RWO_DEADLOCK_HEAL_ENABLED", "true")

	sc := &storagev1.StorageClass{
		ObjectMeta:  metav1.ObjectMeta{Name: "default-sc", Annotations: map[string]string{"storageclass.kubernetes.io/is-default-class": "true"}},
		Provisioner: "ebs.csi",
	}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api"}}
	rsOld := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-rs-old",
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "api"}},
		},
	}
	rsNew := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-rs-new",
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "api"}},
		},
	}
	pvc1 := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "data-1"},
		Spec:       corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvc2 := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "data-2"},
		Spec:       corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	old1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-old-1", UID: "u-old-1",
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Hour)),
			OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs-old", UID: "rs-old-1", Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Volumes: []corev1.Volume{{
				Name: "d", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-1"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	new1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-new-1", UID: "u-new-1",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs-new", UID: "rs-new-1", Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name: "d", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-1"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodPending},
	}
	ev1 := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-1"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "api-new-1"},
		Reason:         "FailedAttachVolume",
		Message:        "Multi-Attach error for volume",
		FirstTimestamp: metav1.NewTime(now.Add(-15 * time.Minute)),
	}
	old2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-old-2", UID: "u-old-2",
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Hour)),
			OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs-old", UID: "rs-old-1", Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Volumes: []corev1.Volume{{
				Name: "d", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-2"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	new2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-new-2", UID: "u-new-2",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "api-rs-new", UID: "rs-new-1", Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name: "d", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-2"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodPending},
	}
	ev2 := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-2"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "api-new-2"},
		Reason:         "FailedAttachVolume",
		Message:        "Multi-Attach error for volume",
		FirstTimestamp: metav1.NewTime(now.Add(-15 * time.Minute)),
	}

	cs := fake.NewSimpleClientset(sc, node, dep, rsOld, rsNew, pvc1, pvc2, old1, new1, ev1, old2, new2, ev2)
	cs.PrependReactor("delete", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		da, ok := a.(ktesting.DeleteAction)
		if ok && da.GetName() == "api-old-1" {
			return true, nil, &apierrors.StatusError{ErrStatus: metav1.Status{
				Status: metav1.StatusFailure, Reason: metav1.StatusReasonForbidden, Code: http.StatusForbidden,
			}}
		}
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)
	beforeErrs := probetest.CounterSnapshot(t, p.Name)

	_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
	probetest.AssertCounterDelta(t, p.Name, beforeErrs, 0)
	if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), "api-old-2", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected api-old-2 deleted after api-old-1 403 refunded grant and disruption slot, got err=%v", err)
	}
}

func TestPVCRWOAndOrphanSTSListErrorRecordsInfraErr(t *testing.T) {
	// Non-403 PVC list error must set summaryRep InfraErr.
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "persistentvolumeclaims", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("pvc list timeout")
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Infra == nil {
		t.Fatal("expected non-403 PVC list error to record InfraErr on Result")
	}

	// 403 Forbidden on PVC list must NOT set InfraErr.
	cs403 := fake.NewSimpleClientset()
	cs403.PrependReactor("list", "persistentvolumeclaims", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "persistentvolumeclaims"}, "", errors.New("forbidden"))
	})
	p403 := probetest.NewDeps(cs403, probetest.OpDyn())
	chk403 := NewPVCLifecycleGuardCheck(p403).(*probefw.ManagedCheck)
	res403 := probetest.Drive(t, t.Context(), p403, chk403)
	if res403.Infra != nil {
		t.Fatalf("403 PVC list must not set InfraErr, got %v", res403.Infra)
	}
}

func TestPVCLifecycleRWOSameReplicaSetSkipped(t *testing.T) {
	now := time.Now()
	t.Cleanup(func() { rwoRollingUpdateDeadlockGauge.Reset() })

	sc := &storagev1.StorageClass{
		ObjectMeta:  metav1.ObjectMeta{Name: "fast", Annotations: map[string]string{"storageclass.kubernetes.io/is-default-class": "true"}},
		Provisioner: "rbd.csi",
	}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "app"},
		Spec:       appsv1.DeploymentSpec{Strategy: appsv1.DeploymentStrategy{Type: appsv1.RollingUpdateDeploymentStrategyType}},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "app-rs", OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "app"}}},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "data-0"},
		Spec:       corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	oldPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "app-rs-0", UID: "u-0",
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Hour)),
			OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "app-rs", UID: "rs-same", Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Volumes:  []corev1.Volume{{Name: "d", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-0"}}}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	newPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "app-rs-1", UID: "u-1",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "app-rs", UID: "rs-same", Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{Name: "d", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-0"}}}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodPending},
	}
	ev := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-same"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "app-rs-1"},
		Reason:         "FailedAttachVolume",
		Message:        "Multi-Attach error for volume",
		FirstTimestamp: metav1.NewTime(now.Add(-15 * time.Minute)),
	}

	cs := fake.NewSimpleClientset(sc, node, dep, rs, pvc, oldPod, newPod, ev)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	res := probetest.Drive(t, t.Context(), p, NewPVCLifecycleGuardCheck(p))
	if !res.Pass {
		t.Fatalf("same-ReplicaSet pods must NOT trigger RWORollingUpdateDeadlock (H8), got %+v", res)
	}
}
