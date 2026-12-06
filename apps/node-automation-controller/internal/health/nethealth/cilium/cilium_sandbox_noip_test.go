package cilium

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
)

func TestCiliumStaleCEPDetectedWhenPodSandboxHasNoIP(t *testing.T) {
	pod := probetest.PodWithPhase("rabbitmq", "rabbitmq-passiontech-server-0", corev1.PodRunning, false, time.Hour)
	pod.UID = "pod-uid-rmq"
	pod.Spec.NodeName = "worker-production-02"
	pod.Status.PodIP = ""
	pod.Status.HostIP = "172.29.0.16"
	pod.Status.Conditions = append(pod.Status.Conditions, corev1.PodCondition{
		Type:    corev1.PodReadyToStartContainers,
		Status:  corev1.ConditionFalse,
		Reason:  "PodSandboxNotReady",
		Message: "pod sandbox has no IP address",
	})
	pod.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "apps/v1",
		Kind:       "StatefulSet",
		Name:       "rabbitmq-passiontech-server",
		UID:        "sts-uid",
		Controller: ptr.To(true),
	}}
	cep := cepObjFull("rabbitmq", "rabbitmq-passiontech-server-0", 4242, "10.0.2.122", "172.29.0.16", "pod-uid-rmq")

	t.Cleanup(func() {
		ciliumMissingCEPPodsGauge.DeleteLabelValues("rabbitmq", "rabbitmq-passiontech-server-0", "worker-production-02")
	})

	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn(cep))
	chk := NewCiliumMissingEndpointsCheck(p).(*ciliumMissingEndpointsCheck)
	if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass {
		t.Fatalf("first sighting inside streak window must pass: %+v", res)
	}
	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass {
		t.Fatalf("stale CEP with PodSandboxNotReady IP-less pod must fail on 2nd sweep: %+v", res)
	}
	if _, err := cs.CoreV1().Pods("rabbitmq").Get(t.Context(), "rabbitmq-passiontech-server-0", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected IP-less PodSandboxNotReady pod with stale CEP to be recycled, err=%v", err)
	}
}
