// k8s_version_skew_api_guard_userns_test.go — unit tests for Wave 19 #7
// controller-side K8s 1.33+ spec.hostUsers == false Pod↔Node compatibility guard.
package resources

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/version"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestK8sVersionSkewGuardHostUsersCompatibility(t *testing.T) {
	k8sVersionSkewGauge.Reset()
	t.Cleanup(k8sVersionSkewGauge.Reset)

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// Compatible node: containerd >= 2.0, kernel >= 6.3.
	nodeGood := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-good"},
		Status: corev1.NodeStatus{
			NodeInfo: corev1.NodeSystemInfo{
				KubeletVersion:          "v1.33.1",
				ContainerRuntimeVersion: "containerd://2.0.2",
				KernelVersion:           "6.8.0-45-generic",
			},
		},
	}
	// Incompatible node: containerd 1.7.24 (<2.0) AND kernel 6.1.0 (<6.3).
	nodeOld := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-old"},
		Status: corev1.NodeStatus{
			NodeInfo: corev1.NodeSystemInfo{
				KubeletVersion:          "v1.33.1",
				ContainerRuntimeVersion: "containerd://1.7.24",
				KernelVersion:           "6.1.0-25-amd64",
			},
		},
	}

	podCompat := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "userns-ok", UID: "pod-ok"},
		Spec:       corev1.PodSpec{NodeName: "w-good", HostUsers: ptr.To(false)},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	podIncompat := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "userns-bad", UID: "pod-bad"},
		Spec:       corev1.PodSpec{NodeName: "w-old", HostUsers: ptr.To(false)},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	podHostUsersTrue := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "normal-pod", UID: "pod-norm"},
		Spec:       corev1.PodSpec{NodeName: "w-old", HostUsers: ptr.To(true)},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cs := fake.NewSimpleClientset(nodeGood, nodeOld, podCompat, podIncompat, podHostUsersTrue)
	cs.Discovery().(*fakediscovery.FakeDiscovery).FakedServerVersion = &version.Info{
		Major: "1", Minor: "33", GitVersion: "v1.33.1",
	}

	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewK8sVersionSkewAPIGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on incompatible hostUsers=false Pod↔Node, got %+v", res)
	}

	for _, reason := range []string{skewReasonUserNSRuntimeIncompat, skewReasonUserNSKernelIncompat} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_k8s_version_skew", map[string]string{
			"node": "w-old", "reason": reason,
		}); !ok || v != 1 {
			t.Fatalf("expected skew gauge=1 for w-old/%s, got (%v, %v)", reason, v, ok)
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_k8s_version_skew", map[string]string{
			"node": "w-good", "reason": reason,
		}); ok {
			t.Fatalf("compatible node w-good must not emit %s", reason)
		}
	}

	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) < 2 {
		t.Fatalf("expected >=2 PodUserNSIncompatible Warning Events, got %d (err=%v)", len(evs.Items), err)
	}
	for _, ev := range evs.Items {
		if ev.Reason != userNSIncompatibleEventReason || ev.Regarding.Name != "userns-bad" {
			t.Fatalf("unexpected event: %+v", ev)
		}
	}
}

func TestUserNSStaticPVCExplicitEmptyStorageClassNotTreatedAsDefault(t *testing.T) {
	empty := ""
	pvcStatic := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "static-claim"},
		Spec:       corev1.PersistentVolumeClaimSpec{StorageClassName: &empty},
	}
	scByName := map[string]*storagev1.StorageClass{
		"default-nfs": {
			ObjectMeta:  metav1.ObjectMeta{Name: "default-nfs"},
			Provisioner: "nfs.csi.k8s.io",
		},
	}
	nonIDMap := parseLowerCommaSet(defaultUserNSNonIDMapProvisioners)
	if prov, bad := pvcNonIDMapProvisioner(pvcStatic, nil, scByName, "default-nfs", nonIDMap); bad {
		t.Fatalf("static PV with *StorageClassName==\"\" must NOT fall back to defaultSC, got (%q, true)", prov)
	}
}
