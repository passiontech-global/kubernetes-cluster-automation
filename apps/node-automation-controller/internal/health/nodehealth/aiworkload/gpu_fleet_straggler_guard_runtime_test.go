package aiworkload

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func makeReadyGPUNode(name string, gpus string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status: corev1.NodeStatus{
			Capacity:    corev1.ResourceList{gpuResourceNvidia: resource.MustParse(gpus)},
			Allocatable: corev1.ResourceList{gpuResourceNvidia: resource.MustParse(gpus)},
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			},
		},
	}
}

func TestGPUFleetStragglerMultiGPUShmPosture(t *testing.T) {
	gpuStragglerNodeGauge.Reset()
	gpuZombieWorkloadGauge.Reset()
	gpuPodShmDefault64MiGauge.Reset()
	gpuDCGMExporterStaleGauge.Reset()
	t.Cleanup(func() {
		gpuStragglerNodeGauge.Reset()
		gpuZombieWorkloadGauge.Reset()
		gpuPodShmDefault64MiGauge.Reset()
		gpuDCGMExporterStaleGauge.Reset()
	})

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	node := makeReadyGPUNode("gpu-n1", "8")

	// Multi-GPU pod WITHOUT /dev/shm emptyDir(Memory) -> MUST flag.
	badPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "train-0",
			Namespace: "ml",
			Labels:    map[string]string{"app": "nccl-trainer"},
		},
		Spec: corev1.PodSpec{
			NodeName: "gpu-n1",
			Containers: []corev1.Container{{
				Name: "trainer",
				Resources: corev1.ResourceRequirements{
					Limits: corev1.ResourceList{gpuResourceNvidia: resource.MustParse("4")},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// Multi-GPU pod WITH /dev/shm emptyDir(Memory) -> MUST NOT flag.
	goodPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "infer-0",
			Namespace: "ml",
			Labels:    map[string]string{"app": "vllm-infer"},
		},
		Spec: corev1.PodSpec{
			NodeName: "gpu-n1",
			Volumes: []corev1.Volume{{
				Name:         "dshm",
				VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}},
			}},
			Containers: []corev1.Container{{
				Name: "infer",
				Resources: corev1.ResourceRequirements{
					Limits: corev1.ResourceList{gpuResourceNvidia: resource.MustParse("2")},
				},
				VolumeMounts: []corev1.VolumeMount{{Name: "dshm", MountPath: "/dev/shm"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// Single-GPU pod without /dev/shm -> MUST NOT flag.
	singleGPUPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "single-0",
			Namespace: "ml",
			Labels:    map[string]string{"app": "single-gpu"},
		},
		Spec: corev1.PodSpec{
			NodeName: "gpu-n1",
			Containers: []corev1.Container{{
				Name: "worker",
				Resources: corev1.ResourceRequirements{
					Limits: corev1.ResourceList{gpuResourceNvidia: resource.MustParse("1")},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// Multi-GPU pod with explicit opt-out annotation -> MUST NOT flag.
	exemptPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "exempt-0",
			Namespace:   "ml",
			Labels:      map[string]string{"app": "exempt-job"},
			Annotations: map[string]string{gpuShmExemptAnno: "true"},
		},
		Spec: corev1.PodSpec{
			NodeName: "gpu-n1",
			Containers: []corev1.Container{{
				Name: "worker",
				Resources: corev1.ResourceRequirements{
					Limits: corev1.ResourceList{gpuResourceNvidia: resource.MustParse("2")},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cs := fake.NewSimpleClientset(node, badPod, goodPod, singleGPUPod, exemptPod)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = ""
	probetest.FreezeNow(d, now)

	chk := NewGPUFleetStragglerGuardCheck(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected advisory /dev/shm posture audit not to fail health verdict, got %+v", res)
	}
	if got := testutil.ToFloat64(gpuPodShmDefault64MiGauge.WithLabelValues("ml", "nccl-trainer")); got != 1 {
		t.Fatalf("expected node_automation_gpu_pod_shm_default_64mi=1 for ml/nccl-trainer, got %v", got)
	}
	for _, wl := range []string{"vllm-infer", "single-gpu", "exempt-job"} {
		if m := probetest.FindMetric(t, "node_automation_gpu_pod_shm_default_64mi", map[string]string{
			"namespace": "ml", "workload": wl,
		}); m != nil {
			t.Fatalf("did not expect /dev/shm metric for %s, got %+v", wl, m)
		}
	}

	evs, err := cs.EventsV1().Events("ml").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	found := false
	for _, ev := range evs.Items {
		if ev.Reason == gpuEventShmDefault64Mi && ev.Regarding.Name == "train-0" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected Warning Event %s for ml/train-0", gpuEventShmDefault64Mi)
	}
}

func TestGPUFleetStragglerDCGMExporterStaleObserveAndOptInBounce(t *testing.T) {
	gpuStragglerNodeGauge.Reset()
	gpuZombieWorkloadGauge.Reset()
	gpuPodShmDefault64MiGauge.Reset()
	gpuDCGMExporterStaleGauge.Reset()
	t.Cleanup(func() {
		gpuStragglerNodeGauge.Reset()
		gpuZombieWorkloadGauge.Reset()
		gpuPodShmDefault64MiGauge.Reset()
		gpuDCGMExporterStaleGauge.Reset()
	})

	base := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "DCGM_FI_DEV_GPU_TEMP"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "gpu-n1"}, Value: 450},
			}
		case strings.Contains(query, ".*dcgm.*"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "gpu-n2"}, Value: 0},
			}
		default:
			return nil
		}
	})

	makeScene := func() (*fake.Clientset, *corev1.Pod, *corev1.Pod) {
		n1 := makeReadyGPUNode("gpu-n1", "4")
		n2 := makeReadyGPUNode("gpu-n2", "4")
		p1 := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "dcgm-exporter-n1",
				Namespace: "gpu-operator",
				UID:       types.UID("uid-dcgm-1"),
				Labels:    map[string]string{"app": "dcgm-exporter"},
			},
			Spec:   corev1.PodSpec{NodeName: "gpu-n1"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		p2 := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "dcgm-exporter-n2",
				Namespace: "gpu-operator",
				UID:       types.UID("uid-dcgm-2"),
				Labels:    map[string]string{"app": "dcgm-exporter"},
			},
			Spec:   corev1.PodSpec{NodeName: "gpu-n2"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		return fake.NewSimpleClientset(n1, n2, p1, p2), p1, p2
	}

	// 1. Default false -> observe-only even after >=10m stale.
	cs1, _, _ := makeScene()
	d1 := probetest.NewDeps(cs1, probetest.OpDyn())
	d1.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	chk1 := NewGPUFleetStragglerGuardCheck(d1)

	probetest.FreezeNow(d1, base)
	res1 := probetest.Drive(t, context.Background(), d1, chk1)
	if res1.Pass {
		t.Fatalf("expected failure on stale dcgm-exporter")
	}
	probetest.FreezeNow(d1, base.Add(12*time.Minute))
	_ = probetest.Drive(t, context.Background(), d1, chk1)

	if _, err := cs1.CoreV1().Pods("gpu-operator").Get(context.Background(), "dcgm-exporter-n1", metav1.GetOptions{}); err != nil {
		t.Fatalf("default false must NOT bounce dcgm-exporter-n1, got err=%v", err)
	}
	if got := testutil.ToFloat64(gpuDCGMExporterStaleGauge.WithLabelValues("gpu-n1", gpuDCGMReasonMetricsStale)); got != 1 {
		t.Fatalf("expected metrics_stale gauge=1 for gpu-n1, got %v", got)
	}
	if got := testutil.ToFloat64(gpuDCGMExporterStaleGauge.WithLabelValues("gpu-n2", gpuDCGMReasonTargetDown)); got != 1 {
		t.Fatalf("expected target_down gauge=1 for gpu-n2, got %v", got)
	}

	// 2. Opt-in true -> bounces at most 1 pod per sweep after >=10m stale!
	t.Setenv(gpuDCGMExporterHealEnv, "true")
	cs2, _, _ := makeScene()
	d2 := probetest.NewDeps(cs2, probetest.OpDyn())
	d2.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	pol := heal.NewPolicy()
	pol.ConfigureBudget(10, time.Hour)
	pol.ConfigureTargetBreaker(5, time.Hour)
	d2.Policy = pol
	chk2 := NewGPUFleetStragglerGuardCheck(d2)

	// Sweep 1 at T0 (<10m): no bounce yet.
	probetest.FreezeNow(d2, base)
	_ = probetest.Drive(t, context.Background(), d2, chk2)
	if _, err := cs2.CoreV1().Pods("gpu-operator").Get(context.Background(), "dcgm-exporter-n1", metav1.GetOptions{}); err != nil {
		t.Fatalf("must not bounce before 10m persistence, got err=%v", err)
	}

	// Sweep 2 at T+11m (>=10m): bounces gpu-n1 (first in sorted order), leaves gpu-n2 untouched (max 1/sweep).
	probetest.FreezeNow(d2, base.Add(11*time.Minute))
	_ = probetest.Drive(t, context.Background(), d2, chk2)
	if _, err := cs2.CoreV1().Pods("gpu-operator").Get(context.Background(), "dcgm-exporter-n1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected dcgm-exporter-n1 bounced after >=10m stale, got err=%v", err)
	}
	if _, err := cs2.CoreV1().Pods("gpu-operator").Get(context.Background(), "dcgm-exporter-n2", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected max 1 dcgm-exporter bounce per sweep (gpu-n2 kept), got err=%v", err)
	}
}

func TestGPUFleetStragglerIdleVRAMZombieLeakObserveAndOptInTaint(t *testing.T) {
	gpuStragglerNodeGauge.Reset()
	gpuZombieWorkloadGauge.Reset()
	gpuPodShmDefault64MiGauge.Reset()
	gpuDCGMExporterStaleGauge.Reset()
	t.Cleanup(func() {
		gpuStragglerNodeGauge.Reset()
		gpuZombieWorkloadGauge.Reset()
		gpuPodShmDefault64MiGauge.Reset()
		gpuDCGMExporterStaleGauge.Reset()
	})

	base := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	fbVal := 2048.0 // 2048 MiB (>512 MiB)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, gpuDCGMFBUsedQuery) {
			mu.Lock()
			v := fbVal
			mu.Unlock()
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "gpu-idle-leak"}, Value: v},
				{Labels: map[string]string{"node": "gpu-busy-ok"}, Value: v},
			}
		}
		return nil
	})

	makeNodesAndPod := func() *fake.Clientset {
		idleNode := makeReadyGPUNode("gpu-idle-leak", "4")
		busyNode := makeReadyGPUNode("gpu-busy-ok", "4")
		userPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "llm-0", Namespace: "ai"},
			Spec: corev1.PodSpec{
				NodeName: "gpu-busy-ok",
				Containers: []corev1.Container{{
					Name: "vllm",
					Resources: corev1.ResourceRequirements{
						Limits: corev1.ResourceList{gpuResourceNvidia: resource.MustParse("1")},
					},
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		return fake.NewSimpleClientset(idleNode, busyNode, userPod)
	}

	// 1. Default false (even though general GPU straggler taint defaults true!):
	//    vram_zombie_leak emits gauge + fails check, does NOT taint node!
	cs1 := makeNodesAndPod()
	d1 := probetest.NewDeps(cs1, probetest.OpDyn())
	d1.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	probetest.FreezeNow(d1, base)
	chk1 := NewGPUFleetStragglerGuardCheck(d1)

	res1 := probetest.Drive(t, context.Background(), d1, chk1)
	if res1.Pass {
		t.Fatalf("expected failure on idle VRAM zombie leak")
	}
	if got := testutil.ToFloat64(gpuStragglerNodeGauge.WithLabelValues("gpu-idle-leak", gpuStragglerReasonVRAMZombieLeak)); got != 1 {
		t.Fatalf("expected straggler gauge=1 for vram_zombie_leak on gpu-idle-leak, got %v", got)
	}
	if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
		"node": "gpu-busy-ok", "reason": gpuStragglerReasonVRAMZombieLeak,
	}); m != nil {
		t.Fatalf("busy node with user GPU pod must NOT be flagged as vram_zombie_leak, got %+v", m)
	}
	n1, err := cs1.CoreV1().Nodes().Get(context.Background(), "gpu-idle-leak", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get node: %v", err)
	}
	if kube.HasTaint(n1.Spec.Taints, gpuStragglerTaintKey) {
		t.Fatalf("default false must NOT taint gpu-idle-leak for vram_zombie_leak")
	}

	// 2. Opt-in true -> applies soft PreferNoSchedule taint and auto-untaints on recovery!
	t.Setenv(gpuVRAMZombieTaintEnv, "true")
	cs2 := makeNodesAndPod()
	d2 := probetest.NewDeps(cs2, probetest.OpDyn())
	d2.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	pol := heal.NewPolicy()
	pol.ConfigureBudget(10, time.Hour)
	pol.ConfigureTargetBreaker(5, time.Hour)
	d2.Policy = pol
	probetest.FreezeNow(d2, base)
	chk2 := NewGPUFleetStragglerGuardCheck(d2)

	_ = probetest.Drive(t, context.Background(), d2, chk2)
	n2, err := cs2.CoreV1().Nodes().Get(context.Background(), "gpu-idle-leak", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get node: %v", err)
	}
	if !kube.HasTaint(n2.Spec.Taints, gpuStragglerTaintKey) {
		t.Fatalf("expected PreferNoSchedule taint on gpu-idle-leak when %s=true", gpuVRAMZombieTaintEnv)
	}

	// Recovery: VRAM drops to 100 MiB -> taint auto-removed.
	mu.Lock()
	fbVal = 100.0
	mu.Unlock()
	probetest.FreezeNow(d2, base.Add(5*time.Minute))
	resRec := probetest.Drive(t, context.Background(), d2, chk2)
	if !resRec.Pass {
		t.Fatalf("expected clean pass after VRAM drops below 512 MiB, got %+v", resRec)
	}
	n2Rec, err := cs2.CoreV1().Nodes().Get(context.Background(), "gpu-idle-leak", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get node after recovery: %v", err)
	}
	if kube.HasTaint(n2Rec.Spec.Taints, gpuStragglerTaintKey) {
		t.Fatalf("expected PreferNoSchedule taint removed after clean recovery")
	}
}
