package pvc

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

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
)

func seedCSIVolumeAttachments(t *testing.T, cs *fake.Clientset, node, attacher string, count int) {
	t.Helper()
	for i := range count {
		_, err := cs.StorageV1().VolumeAttachments().Create(t.Context(), &storagev1.VolumeAttachment{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("va-%s-%d", attacher, i)},
			Spec: storagev1.VolumeAttachmentSpec{
				Attacher: attacher,
				NodeName: node,
			},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestPVCLifecycleCSINodeHysteresisTaintAndAutoUntaint(t *testing.T) {
	now := time.Now()
	t.Cleanup(func() {
		csiVolumePressureGauge.Reset()
	})

	scDefault := &storagev1.StorageClass{
		ObjectMeta:  metav1.ObjectMeta{Name: "fast", Annotations: map[string]string{"storageclass.kubernetes.io/is-default-class": "true"}},
		Provisioner: "ebs.csi.aws.com",
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-csi-hyst"}}
	csiNode := &storagev1.CSINode{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-csi-hyst"},
		Spec: storagev1.CSINodeSpec{
			Drivers: []storagev1.CSINodeDriver{{
				Name:        "ebs.csi.aws.com",
				NodeID:      "i-hyst",
				Allocatable: &storagev1.VolumeNodeResources{Count: ptr.To(int32(10))},
			}},
		},
	}
	cs := fake.NewSimpleClientset(scDefault, node, csiNode)

	// 8/10 (80% in [80%, 90%) band) on untainted node: must NOT taint.
	seedCSIVolumeAttachments(t, cs, "worker-csi-hyst", "ebs.csi.aws.com", 8)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)
	_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
	gotNode, _ := cs.CoreV1().Nodes().Get(t.Context(), "worker-csi-hyst", metav1.GetOptions{})
	if kube.HasTaint(gotNode.Spec.Taints, csiVolumePressureTaint) {
		t.Fatal("80% must not taint an untainted node")
	}

	// 9/10 (>=90%): default-on taints node PreferNoSchedule.
	_, err := cs.StorageV1().VolumeAttachments().Create(t.Context(), &storagev1.VolumeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: "va-ebs.csi.aws.com-8"},
		Spec: storagev1.VolumeAttachmentSpec{
			Attacher: "ebs.csi.aws.com",
			NodeName: "worker-csi-hyst",
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
	gotNode, _ = cs.CoreV1().Nodes().Get(t.Context(), "worker-csi-hyst", metav1.GetOptions{})
	if !kube.HasTaint(gotNode.Spec.Taints, csiVolumePressureTaint) {
		t.Fatal("expected >=90% to apply CSI pressure taint by default")
	}

	// Drop to 8/10 ([80%, 90%) hysteresis band): tainted node MUST stay tainted.
	_ = cs.StorageV1().VolumeAttachments().Delete(t.Context(), "va-ebs.csi.aws.com-8", metav1.DeleteOptions{})
	_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
	gotNode, _ = cs.CoreV1().Nodes().Get(t.Context(), "worker-csi-hyst", metav1.GetOptions{})
	if !kube.HasTaint(gotNode.Spec.Taints, csiVolumePressureTaint) {
		t.Fatal("expected [80%, 90%) hysteresis band to retain CSI pressure taint")
	}

	// Drop to 7/10 (<80%) with NODE_AUTOMATION_CSINODE_TAINT_ENABLED="false":
	// must NOT untaint when taint gate is disabled.
	_ = cs.StorageV1().VolumeAttachments().Delete(t.Context(), "va-ebs.csi.aws.com-7", metav1.DeleteOptions{})
	t.Setenv("NODE_AUTOMATION_CSINODE_TAINT_ENABLED", "false")
	pDisabled := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(pDisabled, now.Add(time.Minute))
	chkDisabled := NewPVCLifecycleGuardCheck(pDisabled).(*probefw.ManagedCheck)
	_ = probetest.Drive(t, t.Context(), chkDisabled.Deps(), chkDisabled)
	gotNode, _ = cs.CoreV1().Nodes().Get(t.Context(), "worker-csi-hyst", metav1.GetOptions{})
	if !kube.HasTaint(gotNode.Spec.Taints, csiVolumePressureTaint) {
		t.Fatalf("expected <80%% recovery NOT to untaint when taint gate is false, got %v", gotNode.Spec.Taints)
	}

	// With NODE_AUTOMATION_CSINODE_TAINT_ENABLED="true": <80% auto-untaints.
	t.Setenv("NODE_AUTOMATION_CSINODE_TAINT_ENABLED", "true")
	pEnabled := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(pEnabled, now.Add(2*time.Minute))
	chkEnabled := NewPVCLifecycleGuardCheck(pEnabled).(*probefw.ManagedCheck)
	_ = probetest.Drive(t, t.Context(), chkEnabled.Deps(), chkEnabled)
	gotNode, _ = cs.CoreV1().Nodes().Get(t.Context(), "worker-csi-hyst", metav1.GetOptions{})
	if kube.HasTaint(gotNode.Spec.Taints, csiVolumePressureTaint) {
		t.Fatalf("expected <80%% recovery to untaint when taint gate is true, got %v", gotNode.Spec.Taints)
	}
}

func TestPVCLifecycleCSINodeMultiDriverAndUntaintGuards(t *testing.T) {
	now := time.Now()
	t.Cleanup(func() {
		csiVolumePressureGauge.Reset()
	})

	scDefault := &storagev1.StorageClass{
		ObjectMeta:  metav1.ObjectMeta{Name: "fast", Annotations: map[string]string{"storageclass.kubernetes.io/is-default-class": "true"}},
		Provisioner: "ebs.csi.aws.com",
	}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-csi-multi"},
		Spec: corev1.NodeSpec{
			Taints: []corev1.Taint{{
				Key:    csiVolumePressureTaint,
				Value:  "true",
				Effect: corev1.TaintEffectPreferNoSchedule,
			}},
		},
	}
	csiNode := &storagev1.CSINode{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-csi-multi"},
		Spec: storagev1.CSINodeSpec{
			Drivers: []storagev1.CSINodeDriver{
				{
					Name:        "ebs.csi.aws.com",
					NodeID:      "i-multi-1",
					Allocatable: &storagev1.VolumeNodeResources{Count: ptr.To(int32(10))},
				},
				{
					Name:        "efs.csi.aws.com",
					NodeID:      "i-multi-2",
					Allocatable: &storagev1.VolumeNodeResources{Count: ptr.To(int32(10))},
				},
			},
		},
	}
	cs := fake.NewSimpleClientset(scDefault, node, csiNode)
	// ebs is <80% (5/10), efs is in [80%, 90%) (8/10) -> must NOT untaint.
	seedCSIVolumeAttachments(t, cs, "worker-csi-multi", "ebs.csi.aws.com", 5)
	seedCSIVolumeAttachments(t, cs, "worker-csi-multi", "efs.csi.aws.com", 8)

	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)
	_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
	gotNode, _ := cs.CoreV1().Nodes().Get(t.Context(), "worker-csi-multi", metav1.GetOptions{})
	if !kube.HasTaint(gotNode.Spec.Taints, csiVolumePressureTaint) {
		t.Fatal("must not untaint while another CSI driver on node is >=80%")
	}

	// Self-heal dry-run annotation suppresses untaint even when all drivers <80%.
	_ = cs.StorageV1().VolumeAttachments().Delete(t.Context(), "va-efs.csi.aws.com-7", metav1.DeleteOptions{})
	gotNode.Annotations = map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled}
	_, _ = cs.CoreV1().Nodes().Update(t.Context(), gotNode, metav1.UpdateOptions{})
	_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
	gotNode, _ = cs.CoreV1().Nodes().Get(t.Context(), "worker-csi-multi", metav1.GetOptions{})
	if !kube.HasTaint(gotNode.Spec.Taints, csiVolumePressureTaint) {
		t.Fatal("expected self-heal=disabled annotation to suppress untaint via heal.PatchObject")
	}

	// Clear self-heal=false -> untaints and stamps untaint cooldown.
	delete(gotNode.Annotations, kube.AnnoSelfHeal)
	_, _ = cs.CoreV1().Nodes().Update(t.Context(), gotNode, metav1.UpdateOptions{})
	_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
	gotNode, _ = cs.CoreV1().Nodes().Get(t.Context(), "worker-csi-multi", metav1.GetOptions{})
	if kube.HasTaint(gotNode.Spec.Taints, csiVolumePressureTaint) {
		t.Fatal("expected untaint when all drivers <80% and dry-run cleared")
	}

	// Re-apply taint externally: cooldown blocks immediate re-untaint until >=30m.
	gotNode.Spec.Taints = []corev1.Taint{{Key: csiVolumePressureTaint, Value: "true", Effect: corev1.TaintEffectPreferNoSchedule}}
	_, _ = cs.CoreV1().Nodes().Update(t.Context(), gotNode, metav1.UpdateOptions{})
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
	gotNode, _ = cs.CoreV1().Nodes().Get(t.Context(), "worker-csi-multi", metav1.GetOptions{})
	if !kube.HasTaint(gotNode.Spec.Taints, csiVolumePressureTaint) {
		t.Fatal("expected untaint cooldown to defer repeat untaint within 30m")
	}

	probetest.FreezeNow(p, now.Add(csiTaintCooldown+time.Minute))
	_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
	gotNode, _ = cs.CoreV1().Nodes().Get(t.Context(), "worker-csi-multi", metav1.GetOptions{})
	if kube.HasTaint(gotNode.Spec.Taints, csiVolumePressureTaint) {
		t.Fatal("expected untaint to succeed once 30m cooldown elapsed")
	}
}

func TestPVCLifecycleCSINodeListErrorRecordsInfraAndSkipsBlindTaint(t *testing.T) {
	csiVolumePressureGauge.Reset()
	t.Cleanup(csiVolumePressureGauge.Reset)
	t.Setenv("NODE_AUTOMATION_CSI_PRESSURE_TAINT_ENABLED", "true")

	sc := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "default-sc", Annotations: map[string]string{"storageclass.kubernetes.io/is-default-class": "true"}}, Provisioner: "ebs.csi"}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "worker-csi-err",
			Annotations: map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled},
		},
	}
	csiNode := &storagev1.CSINode{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-csi-err"},
		Spec: storagev1.CSINodeSpec{
			Drivers: []storagev1.CSINodeDriver{{Name: "ebs.csi.aws.com", Allocatable: &storagev1.VolumeNodeResources{Count: ptr.To(int32(10))}}},
		},
	}
	cs := fake.NewSimpleClientset(sc, node, csiNode)
	for i := range 9 {
		_, _ = cs.StorageV1().VolumeAttachments().Create(t.Context(), &storagev1.VolumeAttachment{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("va-%d", i)},
			Spec:       storagev1.VolumeAttachmentSpec{NodeName: "worker-csi-err", Attacher: "ebs.csi.aws.com", Source: storagev1.VolumeAttachmentSource{PersistentVolumeName: ptr.To("pv")}},
		}, metav1.CreateOptions{})
	}
	var failNodes atomic.Bool
	failNodes.Store(true)
	cs.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		if failNodes.Load() {
			return true, nil, errors.New("node list timeout")
		}
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewPVCLifecycleGuardCheck(p))
	if res.Infra == nil {
		t.Fatalf("expected AllNodes error recorded as InfraErr (M16), got %+v", res)
	}
	failNodes.Store(false)
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "worker-csi-err", metav1.GetOptions{})
	if kube.HasTaint(got.Spec.Taints, csiVolumePressureTaint) {
		t.Fatal("must NOT taint node blindly when AllNodes failed and self-heal=disabled could not be inspected")
	}
}

func TestPVCLifecycleCSINodeSkipsAlreadyTaintedNode(t *testing.T) {
	csiVolumePressureGauge.Reset()
	t.Cleanup(csiVolumePressureGauge.Reset)
	t.Setenv("NODE_AUTOMATION_CSI_PRESSURE_TAINT_ENABLED", "true")

	sc := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "default-sc", Annotations: map[string]string{"storageclass.kubernetes.io/is-default-class": "true"}}, Provisioner: "ebs.csi"}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-already-tainted"},
		Spec: corev1.NodeSpec{
			Taints: []corev1.Taint{{Key: csiVolumePressureTaint, Value: "true", Effect: corev1.TaintEffectPreferNoSchedule}},
		},
	}
	csiNode := &storagev1.CSINode{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-already-tainted"},
		Spec: storagev1.CSINodeSpec{
			Drivers: []storagev1.CSINodeDriver{{Name: "ebs.csi.aws.com", Allocatable: &storagev1.VolumeNodeResources{Count: ptr.To(int32(10))}}},
		},
	}
	cs := fake.NewSimpleClientset(sc, node, csiNode)
	for i := range 9 {
		_, _ = cs.StorageV1().VolumeAttachments().Create(t.Context(), &storagev1.VolumeAttachment{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("va-tainted-%d", i)},
			Spec:       storagev1.VolumeAttachmentSpec{NodeName: "worker-already-tainted", Attacher: "ebs.csi.aws.com", Source: storagev1.VolumeAttachmentSource{PersistentVolumeName: ptr.To("pv")}},
		}, metav1.CreateOptions{})
	}
	var patches atomic.Int32
	cs.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	_ = probetest.Drive(t, t.Context(), p, NewPVCLifecycleGuardCheck(p))
	if patches.Load() != 0 {
		t.Fatalf("expected 0 node patch calls for already-tainted node (M16), got %d", patches.Load())
	}
}

func TestPVCLifecycleCSINodeAndVA403CarriesActiveGauge(t *testing.T) {
	csiVolumePressureGauge.Reset()
	t.Cleanup(csiVolumePressureGauge.Reset)
	t.Setenv("NODE_AUTOMATION_CSI_PRESSURE_TAINT_ENABLED", "false")

	sc := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "default-sc", Annotations: map[string]string{"storageclass.kubernetes.io/is-default-class": "true"}}, Provisioner: "ebs.csi"}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-403"}}
	csiNode := &storagev1.CSINode{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-403"},
		Spec: storagev1.CSINodeSpec{
			Drivers: []storagev1.CSINodeDriver{{Name: "ebs.csi.aws.com", Allocatable: &storagev1.VolumeNodeResources{Count: ptr.To(int32(10))}}},
		},
	}
	cs := fake.NewSimpleClientset(sc, node, csiNode)
	seedCSIVolumeAttachments(t, cs, "worker-403", "ebs.csi.aws.com", 9)

	var denyResource atomic.Value
	denyResource.Store("")
	cs.PrependReactor("list", "volumeattachments", func(ktesting.Action) (bool, runtime.Object, error) {
		if denyResource.Load().(string) == "va" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "storage.k8s.io", Resource: "volumeattachments"}, "", errors.New("forbidden"))
		}
		return false, nil, nil
	})
	cs.PrependReactor("list", "csinodes", func(ktesting.Action) (bool, runtime.Object, error) {
		if denyResource.Load().(string) == "csi" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "storage.k8s.io", Resource: "csinodes"}, "", errors.New("forbidden"))
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewPVCLifecycleGuardCheck(p)
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sweep 1 expected CSINode volume pressure failure")
	}

	// 403 on VolumeAttachments must carry active CSINode volume-pressure gauge.
	denyResource.Store("va")
	resVA := probetest.Drive(t, t.Context(), p, chk)
	if resVA.Pass || resVA.Infra != nil {
		t.Fatalf("403 volumeattachments must carry active failure without Infra, got %+v", resVA)
	}
	if m := probetest.FindMetric(t, "node_automation_csinode_volume_pressure", map[string]string{
		"node": "worker-403", "driver": "ebs.csi.aws.com",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("403 volumeattachments must carry gauge=1, got %v", m)
	}

	// 403 on CSINodes must also carry active CSINode volume-pressure gauge.
	denyResource.Store("csi")
	resCSI := probetest.Drive(t, t.Context(), p, chk)
	if resCSI.Pass || resCSI.Infra != nil {
		t.Fatalf("403 csinodes must carry active failure without Infra, got %+v", resCSI)
	}
	if m := probetest.FindMetric(t, "node_automation_csinode_volume_pressure", map[string]string{
		"node": "worker-403", "driver": "ebs.csi.aws.com",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("403 csinodes must carry gauge=1, got %v", m)
	}
}
