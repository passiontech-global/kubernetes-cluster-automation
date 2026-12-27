package resources

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/version"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
)

func TestUserNSMountAttrIDMapStorageChecks(t *testing.T) {
	k8sVersionSkewGauge.Reset()
	t.Cleanup(k8sVersionSkewGauge.Reset)

	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-1"},
		Status: corev1.NodeStatus{
			NodeInfo: corev1.NodeSystemInfo{
				KubeletVersion:          "v1.33.0",
				ContainerRuntimeVersion: "containerd://2.0.2",
				KernelVersion:           "6.8.0",
			},
		},
	}
	scNFS := &storagev1.StorageClass{
		ObjectMeta:  metav1.ObjectMeta{Name: "nfs-sc"},
		Provisioner: "nfs.csi.k8s.io",
	}
	pvcNFS := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "shared-data"},
		Spec: corev1.PersistentVolumeClaimSpec{
			StorageClassName: ptr.To("nfs-sc"),
		},
	}
	podBlock := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pod-block", UID: types.UID("u1")},
		Spec: corev1.PodSpec{
			NodeName:  "w-1",
			HostUsers: ptr.To(false),
			Containers: []corev1.Container{{
				Name:          "app",
				VolumeDevices: []corev1.VolumeDevice{{Name: "raw", DevicePath: "/dev/xvda"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	podInlineNFS := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pod-nfs", UID: types.UID("u2")},
		Spec: corev1.PodSpec{
			NodeName:  "w-1",
			HostUsers: ptr.To(false),
			Volumes: []corev1.Volume{{
				Name:         "nfs",
				VolumeSource: corev1.VolumeSource{NFS: &corev1.NFSVolumeSource{Server: "10.0.0.5", Path: "/export"}},
			}},
			Containers: []corev1.Container{{Name: "app"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	podPVC := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pod-pvc", UID: types.UID("u3")},
		Spec: corev1.PodSpec{
			NodeName:  "w-1",
			HostUsers: ptr.To(false),
			Volumes: []corev1.Volume{{
				Name:         "data",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "shared-data"}},
			}},
			Containers: []corev1.Container{{Name: "app"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	podEvent := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pod-ev", UID: types.UID("u4")},
		Spec: corev1.PodSpec{
			NodeName:   "w-1",
			HostUsers:  ptr.To(false),
			Containers: []corev1.Container{{Name: "app"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodPending},
	}
	idmapEv := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "pod-ev.1"},
		Type:           corev1.EventTypeWarning,
		Reason:         "FailedMount",
		Message:        "failed to create idmapped mount: MOUNT_ATTR_IDMAP operation not supported",
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "pod-ev"},
	}

	cs := fake.NewSimpleClientset(node, scNFS, pvcNFS, podBlock, podInlineNFS, podPVC, podEvent, idmapEv)
	cs.Discovery().(*fakediscovery.FakeDiscovery).FakedServerVersion = &version.Info{Major: "1", Minor: "33", GitVersion: "v1.33.0"}
	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewK8sVersionSkewAPIGuardCheck(d)

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected FAIL for hostUsers=false MOUNT_ATTR_IDMAP incompatibilities")
	}
	if got := testutil.ToFloat64(k8sVersionSkewGauge.WithLabelValues("w-1", skewReasonUserNSStorageIDMapIncompat)); got != 1 {
		t.Fatalf("expected userns_storage_idmap_incompatible gauge=1, got %v", got)
	}
	evs, err := cs.EventsV1().Events("apps").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 4 {
		t.Fatalf("expected 4 PodUserNSIncompatible Warning events, got %d (err=%v)", len(evs.Items), err)
	}
}

func TestK8sVersionSkewRefreshesServerVersionOnUpgrade(t *testing.T) {
	k8sVersionSkewGauge.Reset()
	t.Cleanup(k8sVersionSkewGauge.Reset)

	base := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-1"},
		Status:     corev1.NodeStatus{NodeInfo: corev1.NodeSystemInfo{KubeletVersion: "v1.33.0"}},
	}
	cs := fake.NewSimpleClientset(node)
	fd := cs.Discovery().(*fakediscovery.FakeDiscovery)
	fd.FakedServerVersion = &version.Info{Major: "1", Minor: "33", GitVersion: "v1.33.0"}
	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := NewK8sVersionSkewAPIGuardCheck(d)

	if res := probetest.Drive(t, context.Background(), d, chk); !res.Pass {
		t.Fatalf("expected PASS on matching 1.33, got %+v", res)
	}

	// Simulate upgrade to 1.34 inside the 5m cache TTL: apiserver + kubelet both now 1.34.
	fd.FakedServerVersion = &version.Info{Major: "1", Minor: "34", GitVersion: "v1.34.0"}
	n, _ := cs.CoreV1().Nodes().Get(context.Background(), "w-1", metav1.GetOptions{})
	n.Status.NodeInfo.KubeletVersion = "v1.34.0"
	_, _ = cs.CoreV1().Nodes().Update(context.Background(), n, metav1.UpdateOptions{})
	probetest.FreezeNow(d, base.Add(1*time.Minute))

	res2 := probetest.Drive(t, context.Background(), d, chk)
	if !res2.Pass {
		t.Fatalf("expected ServerVersion cache re-fetch on upgrade to avoid false kubelet_newer_than_apiserver, got %+v", res2)
	}
}

func TestPodResizeMinAgeClampedToPositiveFloor(t *testing.T) {
	podResizeWedgedGauge.Reset()
	t.Cleanup(podResizeWedgedGauge.Reset)

	t.Setenv("NODE_AUTOMATION_POD_RESIZE_MIN_AGE", "0s")
	base := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	freshPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "brand-new", UID: "u1"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:               corev1.PodResizePending,
				Status:             corev1.ConditionTrue,
				Reason:             corev1.PodReasonDeferred,
				LastTransitionTime: metav1.NewTime(base.Add(-10 * time.Second)),
			}},
		},
	}
	cs := fake.NewSimpleClientset(freshPod)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := NewPodResizeWedgeGuardCheck(d)

	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass {
		t.Fatalf("brand-new 10s pod must not be flagged/evicted when NODE_AUTOMATION_POD_RESIZE_MIN_AGE=0s is clamped to 1m floor, got %+v", res)
	}
}

func TestSchedulerFragmentationRespectsRequiredNodeAffinity(t *testing.T) {
	nA := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-a", Labels: map[string]string{"pool": "gpu"}},
	}
	nB := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-b", Labels: map[string]string{"pool": "cpu"}},
	}
	pod := &corev1.Pod{
		Spec: corev1.PodSpec{
			Affinity: &corev1.Affinity{
				NodeAffinity: &corev1.NodeAffinity{
					RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
						NodeSelectorTerms: []corev1.NodeSelectorTerm{{
							MatchExpressions: []corev1.NodeSelectorRequirement{{
								Key:      "pool",
								Operator: corev1.NodeSelectorOpIn,
								Values:   []string{"gpu"},
							}},
						}},
					},
				},
			},
		},
	}
	if !schedFragNodeMatchesPod(nA, pod) {
		t.Fatal("node-a with pool=gpu must match required NodeAffinity")
	}
	if schedFragNodeMatchesPod(nB, pod) {
		t.Fatal("node-b with pool=cpu must NOT match required NodeAffinity")
	}
}

func TestQuotaPressureGC403BreakAndMetaHelmSecrets(t *testing.T) {
	quotaPressureGCGauge.Reset()
	t.Cleanup(quotaPressureGCGauge.Reset)

	base := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	rq := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "pods-q"},
		Status: corev1.ResourceQuotaStatus{
			Hard: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("10")},
			Used: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("9")},
		},
	}
	p1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "done-1", UID: "p1", CreationTimestamp: metav1.NewTime(base.Add(-1 * time.Hour))},
		Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	p2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "done-2", UID: "p2", CreationTimestamp: metav1.NewTime(base.Add(-1 * time.Hour))},
		Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	cs := fake.NewSimpleClientset(rq, p1, p2)
	deleteCalls := 0
	cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		deleteCalls++
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", nil)
	})
	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := NewQuotaPressureGC(d)

	_ = probetest.Drive(t, context.Background(), d, chk)
	if deleteCalls != 1 {
		t.Fatalf("expected quota-pressure-gc to break per-namespace on first 403 delete, saw %d delete calls", deleteCalls)
	}
}
