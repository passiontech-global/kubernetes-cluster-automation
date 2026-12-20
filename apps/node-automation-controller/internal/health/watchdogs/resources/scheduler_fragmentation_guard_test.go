package resources

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
)

func makeFragNode(name string, cpu, mem, gpu string, labels map[string]string, taints []corev1.Taint, unsched bool) *corev1.Node {
	alloc := corev1.ResourceList{
		corev1.ResourceCPU:    resource.MustParse(cpu),
		corev1.ResourceMemory: resource.MustParse(mem),
	}
	if gpu != "" {
		alloc[schedFragResNvidia] = resource.MustParse(gpu)
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Spec:       corev1.NodeSpec{Unschedulable: unsched, Taints: taints},
		Status: corev1.NodeStatus{
			Allocatable: alloc,
			Conditions:  []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
		},
	}
}

func makeFragRunningPod(ns, name, node, cpu, mem, gpu string) *corev1.Pod {
	req := corev1.ResourceList{}
	if cpu != "" {
		req[corev1.ResourceCPU] = resource.MustParse(cpu)
	}
	if mem != "" {
		req[corev1.ResourceMemory] = resource.MustParse(mem)
	}
	if gpu != "" {
		req[schedFragResNvidia] = resource.MustParse(gpu)
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: corev1.PodSpec{
			NodeName:   node,
			Containers: []corev1.Container{{Name: "c", Resources: corev1.ResourceRequirements{Requests: req}}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func makeFragPendingPod(ns, name, app string, createdAt time.Time, cpu, mem, gpu, msg string, selector map[string]string, tols []corev1.Toleration) *corev1.Pod {
	req := corev1.ResourceList{}
	if cpu != "" {
		req[corev1.ResourceCPU] = resource.MustParse(cpu)
	}
	if mem != "" {
		req[corev1.ResourceMemory] = resource.MustParse(mem)
	}
	if gpu != "" {
		req[schedFragResNvidia] = resource.MustParse(gpu)
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         ns,
			Labels:            map[string]string{"app": app},
			CreationTimestamp: metav1.NewTime(createdAt),
		},
		Spec: corev1.PodSpec{
			NodeSelector: selector,
			Tolerations:  tols,
			Containers:   []corev1.Container{{Name: "c", Resources: corev1.ResourceRequirements{Requests: req}}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			Conditions: []corev1.PodCondition{{
				Type:    corev1.PodScheduled,
				Status:  corev1.ConditionFalse,
				Reason:  corev1.PodReasonUnschedulable,
				Message: msg,
			}},
		},
	}
}

func TestSchedulerFragmentationGuardDetectsGPUStranding(t *testing.T) {
	schedFragStrandedGauge.Reset()
	t.Cleanup(func() { schedFragStrandedGauge.Reset() })

	now := time.Date(2026, 12, 20, 19, 0, 0, 0, time.UTC)

	// 4 Ready GPU nodes, each with 2 GPUs total, 1 GPU used -> 1 free GPU per node (4 free aggregate >= 2.0 * 2).
	// A Pending pod requesting 2 GPUs cannot fit on any single node -> MUST flag fragmentation!
	gpuTaint := []corev1.Taint{{Key: "nvidia.com/gpu", Value: "present", Effect: corev1.TaintEffectNoSchedule}}
	gpuTol := []corev1.Toleration{{Key: "nvidia.com/gpu", Operator: corev1.TolerationOpEqual, Value: "present", Effect: corev1.TaintEffectNoSchedule}}

	cs := fake.NewSimpleClientset(
		makeFragNode("gpu-1", "16", "64Gi", "2", map[string]string{"pool": "gpu"}, gpuTaint, false),
		makeFragNode("gpu-2", "16", "64Gi", "2", map[string]string{"pool": "gpu"}, gpuTaint, false),
		makeFragNode("gpu-3", "16", "64Gi", "2", map[string]string{"pool": "gpu"}, gpuTaint, false),
		makeFragNode("gpu-4", "16", "64Gi", "2", map[string]string{"pool": "gpu"}, gpuTaint, false),
		makeFragRunningPod("ml", "used-1", "gpu-1", "2", "8Gi", "1"),
		makeFragRunningPod("ml", "used-2", "gpu-2", "2", "8Gi", "1"),
		makeFragRunningPod("ml", "used-3", "gpu-3", "2", "8Gi", "1"),
		makeFragRunningPod("ml", "used-4", "gpu-4", "2", "8Gi", "1"),
		makeFragPendingPod("ml", "big-train-0", "big-train", now.Add(-20*time.Minute), "4", "16Gi", "2",
			"0/4 nodes are available: 4 Insufficient nvidia.com/gpu.",
			map[string]string{"pool": "gpu"}, gpuTol),
	)

	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, now)
	chk := NewSchedulerFragmentationGuardCheck(d)

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatalf("expected failure when 2-GPU pod is stranded across 4x1 free GPU nodes")
	}
	if got := testutil.ToFloat64(schedFragStrandedGauge.WithLabelValues("ml", "big-train", "nvidia.com/gpu")); got != 1 {
		t.Fatalf("expected node_automation_scheduler_fragmentation_stranded=1, got %v", got)
	}

	evs, err := cs.EventsV1().Events("ml").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	found := false
	for _, ev := range evs.Items {
		if ev.Reason == schedFragEventReason && ev.Regarding.Name == "big-train-0" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected Warning Event %s for ml/big-train-0", schedFragEventReason)
	}
}

func TestSchedulerFragmentationGuardNegativeFilters(t *testing.T) {
	schedFragStrandedGauge.Reset()
	t.Cleanup(func() { schedFragStrandedGauge.Reset() })

	now := time.Date(2026, 12, 20, 20, 0, 0, 0, time.UTC)

	t.Run("tainted_gpu_pool_not_tolerated_must_not_false_alert", func(t *testing.T) {
		schedFragStrandedGauge.Reset()
		// 1 CPU node with 2 CPU free (can't fit 4 CPU pod), PLUS 4 tainted GPU nodes with 3 CPU free each.
		// Pending CPU pod has NO toleration for the GPU pool taint -> MUST NOT count GPU pool free CPU!
		gpuTaint := []corev1.Taint{{Key: "nvidia.com/gpu", Value: "true", Effect: corev1.TaintEffectNoSchedule}}
		cs := fake.NewSimpleClientset(
			makeFragNode("cpu-1", "4", "16Gi", "", nil, nil, false),
			makeFragRunningPod("apps", "busy-cpu", "cpu-1", "2", "4Gi", ""),
			makeFragNode("gpu-1", "16", "64Gi", "4", nil, gpuTaint, false),
			makeFragNode("gpu-2", "16", "64Gi", "4", nil, gpuTaint, false),
			makeFragNode("gpu-3", "16", "64Gi", "4", nil, gpuTaint, false),
			makeFragNode("gpu-4", "16", "64Gi", "4", nil, gpuTaint, false),
			makeFragPendingPod("apps", "api-0", "api", now.Add(-30*time.Minute), "4", "4Gi", "",
				"0/5 nodes are available: 1 Insufficient cpu, 4 node(s) had untolerated taint {nvidia.com/gpu: true}.",
				nil, nil),
		)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, now)
		chk := NewSchedulerFragmentationGuardCheck(d)

		res := probetest.Drive(t, context.Background(), d, chk)
		if !res.Pass {
			t.Fatalf("tainted GPU pool must NOT cause false fragmentation alert for untolerated CPU pod, got %+v", res)
		}
	})

	t.Run("nodeSelector_and_unschedulable_and_single_fit_and_young_pending_filtered", func(t *testing.T) {
		schedFragStrandedGauge.Reset()
		cs := fake.NewSimpleClientset(
			// Matches selector=a, but unschedulable=true -> excluded.
			makeFragNode("n-cordoned-1", "4", "16Gi", "", map[string]string{"pool": "a"}, nil, true),
			makeFragNode("n-cordoned-2", "4", "16Gi", "", map[string]string{"pool": "a"}, nil, true),
			// Wrong selector=b -> excluded for pool=a pod.
			makeFragNode("n-pool-b-1", "4", "16Gi", "", map[string]string{"pool": "b"}, nil, false),
			makeFragNode("n-pool-b-2", "4", "16Gi", "", map[string]string{"pool": "b"}, nil, false),
			// Pool c has 2 nodes where n-pool-c-1 CAN fit 4 CPU individually -> NOT fragmented!
			makeFragNode("n-pool-c-1", "8", "16Gi", "", map[string]string{"pool": "c"}, nil, false),
			makeFragNode("n-pool-c-2", "2", "16Gi", "", map[string]string{"pool": "c"}, nil, false),
			// Pool d has fragmented capacity, but pod is only 5m old (<15m) -> too young!
			makeFragNode("n-pool-d-1", "3", "16Gi", "", map[string]string{"pool": "d"}, nil, false),
			makeFragNode("n-pool-d-2", "3", "16Gi", "", map[string]string{"pool": "d"}, nil, false),
			makeFragNode("n-pool-d-3", "3", "16Gi", "", map[string]string{"pool": "d"}, nil, false),
			makeFragPendingPod("apps", "sel-a-0", "sel-a", now.Add(-20*time.Minute), "4", "4Gi", "",
				"0/9 nodes are available: 9 Insufficient cpu.", map[string]string{"pool": "a"}, nil),
			makeFragPendingPod("apps", "fit-c-0", "fit-c", now.Add(-20*time.Minute), "4", "4Gi", "",
				"0/9 nodes are available: 1 Insufficient cpu.", map[string]string{"pool": "c"}, nil),
			makeFragPendingPod("apps", "young-d-0", "young-d", now.Add(-5*time.Minute), "4", "4Gi", "",
				"0/9 nodes are available: 3 Insufficient cpu.", map[string]string{"pool": "d"}, nil),
		)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, now)
		chk := NewSchedulerFragmentationGuardCheck(d)

		res := probetest.Drive(t, context.Background(), d, chk)
		if !res.Pass {
			t.Fatalf("expected clean pass for cordoned/selector-mismatch/single-fit/young pending pods, got %+v", res)
		}
	})
}
