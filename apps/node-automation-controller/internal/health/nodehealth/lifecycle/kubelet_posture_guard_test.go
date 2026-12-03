package lifecycle

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func postureTestNode(
	name string,
	ready bool,
	capMem, allocMem string,
	podCIDR string,
	podCIDRs []string,
	allocPods string,
	labels map[string]string,
) *corev1.Node {
	readyStatus := corev1.ConditionTrue
	if !ready {
		readyStatus = corev1.ConditionFalse
	}
	capRes := corev1.ResourceList{}
	if capMem != "" {
		capRes[corev1.ResourceMemory] = resource.MustParse(capMem)
	}
	allocRes := corev1.ResourceList{}
	if allocMem != "" {
		allocRes[corev1.ResourceMemory] = resource.MustParse(allocMem)
	}
	if allocPods != "" {
		allocRes[corev1.ResourcePods] = resource.MustParse(allocPods)
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Spec: corev1.NodeSpec{
			PodCIDR:  podCIDR,
			PodCIDRs: podCIDRs,
		},
		Status: corev1.NodeStatus{
			Capacity:    capRes,
			Allocatable: allocRes,
			Conditions:  []corev1.NodeCondition{{Type: corev1.NodeReady, Status: readyStatus}},
		},
	}
}

func TestKubeletPostureGuardDetectionAndExemptions(t *testing.T) {
	base := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	// 1. Healthy worker: 512Mi reserved, /24 (254 usable) >= 110 pods.
	healthyWorker := postureTestNode("worker-ok", true, "8Gi", "7680Mi", "10.244.1.0/24", nil, "110", nil)
	// 2. Zero memory reservation worker: Capacity == Allocatable, healthy /25 (126 >= 110).
	zeroMemWorker := postureTestNode("worker-nomem", true, "8Gi", "8Gi", "", []string{"10.244.2.0/25", "fd00::/64"}, "110", nil)
	// 3. Undersized PodCIDR worker: /26 (62 usable) < 110 pods, 512Mi reserved.
	smallCIDRWorker := postureTestNode("worker-smallcidr", true, "8Gi", "7680Mi", "10.244.3.0/26", nil, "110", nil)
	// 4. Control-plane and virtual nodes with bad posture must be skipped.
	cpNode := postureTestNode("cp-1", true, "8Gi", "8Gi", "10.244.4.0/28", nil, "110",
		map[string]string{"node-role.kubernetes.io/control-plane": ""})
	virtNode := postureTestNode("vk-1", true, "8Gi", "8Gi", "10.244.5.0/28", nil, "110",
		map[string]string{"liqo.io/type": "virtual-node"})
	// 5. NotReady worker must be skipped.
	notReadyWorker := postureTestNode("worker-notready", false, "8Gi", "8Gi", "10.244.6.0/28", nil, "110", nil)
	// 6. IPv6-only worker must not trigger podcidr_undersized.
	ipv6Worker := postureTestNode("worker-v6", true, "8Gi", "7680Mi", "", []string{"fd00:10::/64"}, "110", nil)

	cs := fake.NewSimpleClientset(healthyWorker, zeroMemWorker, smallCIDRWorker, cpNode, virtNode, notReadyWorker, ipv6Worker)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewKubeletPostureGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected finding failure without infra error, got %+v", res)
	}
	for _, skip := range []string{"worker-ok", "cp-1", "vk-1", "worker-notready", "worker-v6"} {
		if strings.Contains(res.Why, skip) {
			t.Fatalf("did not expect %q in Why: %s", skip, res.Why)
		}
	}

	if m := probetest.FindMetric(t, "node_automation_kubelet_posture_risk", map[string]string{
		"node": "worker-nomem", "reason": kubeletPostureReasonZeroMemReserve,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected zero_memory_reservation gauge=1 for worker-nomem, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_kubelet_posture_risk", map[string]string{
		"node": "worker-smallcidr", "reason": kubeletPostureReasonPodCIDRSmall,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected podcidr_undersized gauge=1 for worker-smallcidr, got %v", m)
	}

	events, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(events.Items) != 2 {
		t.Fatalf("expected 2 KubeletPostureRisk Warning events, got %d", len(events.Items))
	}
	for _, ev := range events.Items {
		if ev.Reason != kubeletPostureEventReason {
			t.Fatalf("unexpected event reason %q", ev.Reason)
		}
	}

	// Zero mutations check.
	for _, act := range cs.Actions() {
		if act.GetVerb() != "list" && act.GetVerb() != "get" && !(act.GetVerb() == "create" && act.GetResource().Resource == "events") {
			t.Fatalf("unexpected mutating action %s on %s", act.GetVerb(), act.GetResource().Resource)
		}
	}
}

func TestKubeletPostureGuardHeavyCadenceAndEventDedup(t *testing.T) {
	base := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	badNode := postureTestNode("worker-bad", true, "8Gi", "8Gi", "10.244.1.0/26", nil, "110", nil)
	cs := fake.NewSimpleClientset(badNode)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewKubeletPostureGuardCheck(p)

	// Sweep 1 (t=0): due -> detects both reasons, emits 2 events.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatal("expected failure on sweep 1")
	}

	// Fix node posture in cluster, run inside HeavyCadence (t+10m) -> cached failure.
	fixed := postureTestNode("worker-bad", true, "8Gi", "7680Mi", "10.244.1.0/24", nil, "110", nil)
	_, err := cs.CoreV1().Nodes().Update(t.Context(), fixed, metav1.UpdateOptions{})
	if err != nil {
		t.Fatalf("update node: %v", err)
	}
	probetest.FreezeNow(p, base.Add(10*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatal("expected cached failure inside HeavyCadence")
	}

	// Advance past HeavyCadence (t+31m) -> re-scans and clears gauges.
	probetest.FreezeNow(p, base.Add(probefw.HeavyScanInterval+time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if !res3.Pass {
		t.Fatalf("expected Pass after node posture fixed and HeavyCadence elapsed, got %+v", res3)
	}
	if m := probetest.FindMetric(t, "node_automation_kubelet_posture_risk", map[string]string{
		"node": "worker-bad", "reason": kubeletPostureReasonZeroMemReserve,
	}); m != nil {
		t.Fatalf("expected gauge deleted after recovery, got %v", m)
	}

	// Re-introduce bad posture at t+2h (still inside 6h event cooldown): gauge returns, no new events.
	_, err = cs.CoreV1().Nodes().Update(t.Context(), badNode, metav1.UpdateOptions{})
	if err != nil {
		t.Fatalf("update node bad again: %v", err)
	}
	probetest.FreezeNow(p, base.Add(2*time.Hour))
	res4 := probetest.Drive(t, t.Context(), p, chk)
	if res4.Pass {
		t.Fatal("expected failure at t+2h")
	}
	events, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(events.Items) != 2 {
		t.Fatalf("expected event cooldown (6h) to suppress duplicates at t+2h, got %d events", len(events.Items))
	}

	// Past 6h cooldown (t+6h31m): re-emits events.
	probetest.FreezeNow(p, base.Add(6*time.Hour+31*time.Minute))
	res5 := probetest.Drive(t, t.Context(), p, chk)
	if res5.Pass {
		t.Fatal("expected failure at t+6h31m")
	}
	events, err = cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events after 6h: %v", err)
	}
	if len(events.Items) != 4 {
		t.Fatalf("expected 4 events after 6h cooldown expiry, got %d", len(events.Items))
	}
}
