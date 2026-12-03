package pvc

import (
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestCSIStaleVolumeInUseDetectionAndPruning(t *testing.T) {
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		csiStaleVolumeInUseGauge.DeleteLabelValues("worker-1", "ebs.csi.aws.com", "pv-stale")
	})

	readyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "n1"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
				{Type: corev1.NodeConditionType(nodecond.CondCSIStaleGlobalMount), Status: corev1.ConditionTrue},
			},
			VolumesAttached: []corev1.AttachedVolume{
				{Name: "kubernetes.io/csi/ebs.csi.aws.com^vol-stale"},
				{Name: "kubernetes.io/csi/ebs.csi.aws.com^vol-live"},
			},
			VolumesInUse: []corev1.UniqueVolumeName{
				"kubernetes.io/csi/ebs.csi.aws.com^vol-stale",
				"kubernetes.io/csi/ebs.csi.aws.com^vol-live",
			},
		},
	}
	notReadyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-dead", UID: "n2"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionFalse},
			},
			VolumesInUse: []corev1.UniqueVolumeName{
				"kubernetes.io/csi/ebs.csi.aws.com^vol-dead-node",
			},
		},
	}
	pvStale := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pv-stale"},
		Spec: corev1.PersistentVolumeSpec{
			PersistentVolumeSource: corev1.PersistentVolumeSource{
				CSI: &corev1.CSIPersistentVolumeSource{Driver: "ebs.csi.aws.com", VolumeHandle: "vol-stale"},
			},
		},
	}
	pvLive := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pv-live"},
		Spec: corev1.PersistentVolumeSpec{
			PersistentVolumeSource: corev1.PersistentVolumeSource{
				CSI: &corev1.CSIPersistentVolumeSource{Driver: "ebs.csi.aws.com", VolumeHandle: "vol-live"},
			},
		},
	}
	pvcLive := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "claim-live"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-live"},
	}
	livePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-0", UID: "p-live"},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Volumes: []corev1.Volume{{
				Name:         "data",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "claim-live"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	// Completed pod referencing pv-stale must NOT suppress detection.
	donePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "job-1", UID: "p-done"},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Volumes: []corev1.Volume{{
				Name:         "data",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "claim-stale"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	pvcStale := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "claim-stale"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-stale"},
	}
	vaStale := &storagev1.VolumeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: "va-stale"},
		Spec: storagev1.VolumeAttachmentSpec{
			Attacher: "ebs.csi.aws.com",
			NodeName: "worker-1",
			Source:   storagev1.VolumeAttachmentSource{PersistentVolumeName: ptr.To("pv-stale")},
		},
		Status: storagev1.VolumeAttachmentStatus{Attached: true},
	}

	cs := fake.NewSimpleClientset(readyNode, notReadyNode, pvStale, pvLive, pvcLive, pvcStale, livePod, donePod, vaStale)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewCSIStaleVolumeInUseGuard(p).(*csiStaleVolumeInUseGuardCheck)

	// First sweep: tracks first-seen, must pass.
	probetest.FreezeNow(p, base)
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if !res1.Pass {
		t.Fatalf("expected Pass on initial sighting, got %+v", res1)
	}

	// Second sweep at +16m: confirmed stale, fails + emits gauge + event.
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatalf("expected failure after >=15m, got Pass")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_csi_stale_volume_inuse", map[string]string{
		"node": "worker-1", "driver": "ebs.csi.aws.com", "volume": "pv-stale",
	}); !ok || v != 1 {
		t.Fatalf("gauge = (%v, %v), want (1, true)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_csi_stale_volume_inuse", map[string]string{
		"node": "worker-1", "driver": "ebs.csi.aws.com", "volume": "pv-live",
	}); ok {
		t.Fatal("mounted live volume must not emit stale gauge")
	}

	evs, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != csiStaleVolumeEventReason {
		t.Fatalf("expected 1 %s event, got %d err=%v", csiStaleVolumeEventReason, len(evs.Items), err)
	}

	// Clear stale volume from node status -> Pass + pruned gauge.
	nCopy := readyNode.DeepCopy()
	nCopy.Status.VolumesAttached = []corev1.AttachedVolume{{Name: "kubernetes.io/csi/ebs.csi.aws.com^vol-live"}}
	nCopy.Status.VolumesInUse = []corev1.UniqueVolumeName{"kubernetes.io/csi/ebs.csi.aws.com^vol-live"}
	_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), nCopy, metav1.UpdateOptions{})

	probetest.FreezeNow(p, base.Add(20*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if !res3.Pass {
		t.Fatalf("expected Pass after stale volume cleared, got %+v", res3)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_csi_stale_volume_inuse", map[string]string{
		"node": "worker-1", "driver": "ebs.csi.aws.com", "volume": "pv-stale",
	}); ok {
		t.Fatal("stale gauge should be pruned after recovery")
	}
}

func TestCSIStaleVolumeInUseOptInHealBounceCapAndBreaker(t *testing.T) {
	base := time.Date(2026, 11, 29, 11, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		csiStaleVolumeInUseGauge.DeleteLabelValues("worker-1", "ebs.csi.aws.com", "vol-a")
		csiStaleVolumeInUseGauge.DeleteLabelValues("worker-2", "ceph.csi.ceph.com", "vol-b")
		heal.ConfigureTargetBreaker(0, 0)
	})
	heal.ConfigureTargetBreaker(1, 3*time.Hour)

	makeNode := func(name string, vol corev1.UniqueVolumeName) *corev1.Node {
		return &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{
					{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
					{Type: corev1.NodeConditionType(nodecond.PodTeardownWedged), Status: corev1.ConditionTrue},
				},
				VolumesInUse: []corev1.UniqueVolumeName{vol},
			},
		}
	}
	makeCSIPod := func(ns, name, node, driver string) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: ns, Name: name, UID: types.UID("uid-" + name),
				OwnerReferences: []metav1.OwnerReference{{Kind: "DaemonSet", Name: "csi-node", Controller: ptr.To(true)}},
			},
			Spec: corev1.PodSpec{
				NodeName: node,
				Volumes: []corev1.Volume{{
					Name:         "plugin-dir",
					VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/kubelet/plugins/" + driver}},
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
	}

	objs := []runtime.Object{
		makeNode("worker-1", "kubernetes.io/csi/ebs.csi.aws.com^vol-a"),
		makeNode("worker-2", "kubernetes.io/csi/ceph.csi.ceph.com^vol-b"),
		makeCSIPod("kube-system", "ebs-csi-node-1", "worker-1", "ebs.csi.aws.com"),
		makeCSIPod("kube-system", "ceph-csi-node-2", "worker-2", "ceph.csi.ceph.com"),
	}

	// Explicit opt-out (env gate false): observe-only, no pod deleted.
	t.Setenv("NODE_AUTOMATION_CSI_STALE_VOLUME_BOUNCE_ENABLED", "false")
	csDefault := fake.NewSimpleClientset(objs...)
	pDef := probetest.NewDeps(csDefault, probetest.OpDyn())
	chkDef := NewCSIStaleVolumeInUseGuard(pDef).(*csiStaleVolumeInUseGuardCheck)
	if chkDef.bounceEnabled {
		t.Fatal("expected bounceEnabled=false when opted out")
	}
	probetest.FreezeNow(pDef, base)
	_ = probetest.Drive(t, t.Context(), pDef, chkDef)
	probetest.FreezeNow(pDef, base.Add(16*time.Minute))
	_ = probetest.Drive(t, t.Context(), pDef, chkDef)
	if _, err := csDefault.CoreV1().Pods("kube-system").Get(t.Context(), "ebs-csi-node-1", metav1.GetOptions{}); err != nil {
		t.Fatalf("explicit gate=false must not delete CSI pod: %v", err)
	}

	// Default-on (unset): bounces at most 1 pod per sweep (cap=1).
	t.Setenv("NODE_AUTOMATION_CSI_STALE_VOLUME_BOUNCE_ENABLED", "")
	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewCSIStaleVolumeInUseGuard(p).(*csiStaleVolumeInUseGuardCheck)
	if !chk.bounceEnabled {
		t.Fatal("expected NODE_AUTOMATION_CSI_STALE_VOLUME_BOUNCE_ENABLED default true")
	}

	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "ebs-csi-node-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected ebs-csi-node-1 bounced, got err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "ceph-csi-node-2", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected ceph-csi-node-2 deferred by cap=1/sweep, got err=%v", err)
	}

	// Recreate ebs-csi-node-1: within 1h cooldown + TargetBreaker(1), must NOT re-bounce on worker-1;
	// instead cap allows worker-2 to bounce on the next sweep!
	_, _ = cs.CoreV1().Pods("kube-system").Create(t.Context(), makeCSIPod("kube-system", "ebs-csi-node-1-new", "worker-1", "ebs.csi.aws.com"), metav1.CreateOptions{})
	probetest.FreezeNow(p, base.Add(30*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "ebs-csi-node-1-new", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected worker-1 protected by cooldown/breaker, got err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "ceph-csi-node-2", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected ceph-csi-node-2 bounced on second sweep, got err=%v", err)
	}
}

func TestCSIStaleVolumeInUseSkipsNonDSPodsAndControllerAttachStates(t *testing.T) {
	base := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		csiStaleVolumeInUseGauge.Reset()
		heal.ConfigureTargetBreaker(0, 0)
	})
	heal.ConfigureTargetBreaker(0, 0)
	t.Setenv("NODE_AUTOMATION_CSI_STALE_VOLUME_BOUNCE_ENABLED", "true")

	// Node-1 has VolumesInUse with non-DaemonSet pod matching driver via HostPath/Args/Env:
	// podMatchesCSIDriver must require isDaemonSetPod FIRST and NOT bounce the non-DS pod.
	nodeNonDS := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-nonds"},
		Status: corev1.NodeStatus{
			Conditions:   []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			VolumesInUse: []corev1.UniqueVolumeName{"kubernetes.io/csi/ebs.csi.aws.com^vol-nonds"},
		},
	}
	nonDSControllerPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: "ebs-csi-controller-0", UID: "u-ctrl",
			OwnerReferences: []metav1.OwnerReference{{Kind: "StatefulSet", Name: "ebs-csi-controller", Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-nonds",
			Volumes: []corev1.Volume{{
				Name:         "plugin-dir",
				VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/kubelet/plugins/ebs.csi.aws.com"}},
			}},
			Containers: []corev1.Container{{
				Name: "ctrl",
				Args: []string{"--endpoint=unix:///csi/ebs.csi.aws.com/csi.sock"},
				Env:  []corev1.EnvVar{{Name: "DRIVER", Value: "ebs.csi.aws.com"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// Node-2 has inAttached-only (VolumesInUse empty) -> node-plugin NOT the blocker, must NOT bounce.
	nodeAttachedOnly := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-attached-only"},
		Status: corev1.NodeStatus{
			Conditions:      []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			VolumesAttached: []corev1.AttachedVolume{{Name: "kubernetes.io/csi/ebs.csi.aws.com^vol-att"}},
		},
	}
	dsPod2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: "ebs-csi-node-2", UID: "u-ds2",
			OwnerReferences: []metav1.OwnerReference{{Kind: "DaemonSet", Name: "csi-node", Controller: ptr.To(true)}},
		},
		Spec:   corev1.PodSpec{NodeName: "worker-attached-only"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// Node-3 has VolumesInUse BUT VolumeAttachment.Status.Attached == true -> vaState=="attached", must NOT bounce.
	nodeVAAttached := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-va-attached"},
		Status: corev1.NodeStatus{
			Conditions:   []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			VolumesInUse: []corev1.UniqueVolumeName{"kubernetes.io/csi/ebs.csi.aws.com^vol-va"},
		},
	}
	pvVA := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pv-va"},
		Spec: corev1.PersistentVolumeSpec{
			PersistentVolumeSource: corev1.PersistentVolumeSource{
				CSI: &corev1.CSIPersistentVolumeSource{Driver: "ebs.csi.aws.com", VolumeHandle: "vol-va"},
			},
		},
	}
	vaAttached := &storagev1.VolumeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: "va-att"},
		Spec: storagev1.VolumeAttachmentSpec{
			Attacher: "ebs.csi.aws.com",
			NodeName: "worker-va-attached",
			Source:   storagev1.VolumeAttachmentSource{PersistentVolumeName: ptr.To("pv-va")},
		},
		Status: storagev1.VolumeAttachmentStatus{Attached: true},
	}
	dsPod3 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: "ebs-csi-node-3", UID: "u-ds3",
			OwnerReferences: []metav1.OwnerReference{{Kind: "DaemonSet", Name: "csi-node", Controller: ptr.To(true)}},
		},
		Spec:   corev1.PodSpec{NodeName: "worker-va-attached"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cs := fake.NewSimpleClientset(nodeNonDS, nonDSControllerPod, nodeAttachedOnly, dsPod2, nodeVAAttached, pvVA, vaAttached, dsPod3)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewCSIStaleVolumeInUseGuard(p).(*csiStaleVolumeInUseGuardCheck)

	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected findings reported even when bounce is skipped")
	}

	for _, kept := range []string{"ebs-csi-controller-0", "ebs-csi-node-2", "ebs-csi-node-3"} {
		if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), kept, metav1.GetOptions{}); err != nil {
			t.Fatalf("pod %s must NOT be bounced: %v", kept, err)
		}
	}
}

func TestCSIStaleVolumeInUseVolumeAttachments403SetsUnknownAndSkipsBounce(t *testing.T) {
	t.Cleanup(func() { csiStaleVolumeInUseGauge.Reset() })
	t.Setenv("NODE_AUTOMATION_CSI_STALE_VOLUME_HEAL_ENABLED", "true")

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-va-err"},
		Status: corev1.NodeStatus{
			Conditions:   []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			VolumesInUse: []corev1.UniqueVolumeName{"kubernetes.io/csi/ebs.csi.aws.com^vol-err"},
		},
	}
	pv := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pv-err"},
		Spec: corev1.PersistentVolumeSpec{
			PersistentVolumeSource: corev1.PersistentVolumeSource{
				CSI: &corev1.CSIPersistentVolumeSource{Driver: "ebs.csi.aws.com", VolumeHandle: "vol-err"},
			},
		},
	}
	dsPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: "ebs-csi-node-err", UID: "u-ds-err",
			OwnerReferences: []metav1.OwnerReference{{Kind: "DaemonSet", Name: "csi-node", Controller: ptr.To(true)}},
		},
		Spec:   corev1.PodSpec{NodeName: "worker-va-err"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	cs := fake.NewSimpleClientset(node, pv, dsPod)
	cs.PrependReactor("list", "volumeattachments", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "storage.k8s.io", Resource: "volumeattachments"}, "", errors.New("forbidden"))
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewCSIStaleVolumeInUseGuard(p).(*csiStaleVolumeInUseGuardCheck)

	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected stale volume detection despite VolumeAttachment 403")
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "ebs-csi-node-err", metav1.GetOptions{}); err != nil {
		t.Fatalf("CSI node-plugin pod must NOT bounce when VolumeAttachment state is unknown (H38a): %v", err)
	}
}
