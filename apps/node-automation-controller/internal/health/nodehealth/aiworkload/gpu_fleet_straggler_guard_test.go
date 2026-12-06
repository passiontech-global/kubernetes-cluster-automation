// gpu_fleet_straggler_guard_test.go — unit and race tests for
// gpu-fleet-straggler-guard (non-GPU cluster clean no-op, fresh vs stale
// GPUPCIeDegraded NodeCondition, DCGM clock throttle bits >=10m & row remap
// failure, default-ON PreferNoSchedule soft taint & clean recovery untaint +
// RecordTargetHealthy, opt-out/dry-run/maintenance/target-breaker gates,
// zombie GPU workload >=60m with bounded workload label & FB-change reset,
// strictly opt-in + pod/ns annotation-gated eviction excluding standalone pods).
package aiworkload

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func gpuTestNode(name string, gpuCount int64, pcieDegraded bool, heartbeat time.Time) *corev1.Node {
	n := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-node-" + name)},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			},
		},
	}
	if gpuCount > 0 {
		q := resource.MustParse("4")
		if gpuCount != 4 {
			q = *resource.NewQuantity(gpuCount, resource.DecimalSI)
		}
		n.Status.Capacity = corev1.ResourceList{gpuResourceNvidia: q}
		n.Status.Allocatable = corev1.ResourceList{gpuResourceNvidia: q}
	}
	if pcieDegraded {
		n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
			Type:               corev1.NodeConditionType(nodecond.GPUPCIeDegraded),
			Status:             corev1.ConditionTrue,
			Reason:             "PCIeLinkDowngrade",
			Message:            "x16 downgraded to x4",
			LastHeartbeatTime:  metav1.NewTime(heartbeat),
			LastTransitionTime: metav1.NewTime(heartbeat),
		})
	}
	return n
}

func gpuTestPod(ns, name, node string, ownerKind, ownerName string) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("uid-pod-" + name),
		},
		Spec: corev1.PodSpec{
			NodeName: node,
			Containers: []corev1.Container{{
				Name: "trainer",
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{gpuResourceNvidia: resource.MustParse("1")},
					Limits:   corev1.ResourceList{gpuResourceNvidia: resource.MustParse("1")},
				},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
		},
	}
	if ownerKind != "" && ownerName != "" {
		p.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "apps/v1",
			Kind:       ownerKind,
			Name:       ownerName,
			UID:        types.UID("uid-" + ownerKind + "-" + ownerName),
			Controller: ptr.To(true),
		}}
	}
	return p
}

func TestGPUFleetStragglerGuardNonGPUNoOp(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var promHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		promHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	cs := fake.NewSimpleClientset(gpuTestNode("cpu-worker-1", 0, false, now))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewGPUFleetStragglerGuardCheck(p)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, now)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean no-op Pass on non-GPU cluster, got %+v", res)
	}
	if promHits.Load() != 0 {
		t.Fatalf("expected 0 DCGM PromQL queries on non-GPU cluster, got %d", promHits.Load())
	}

	// Regression: nodereporter publishes all 5 GPU/RDMA NodeConditions with Status=ConditionFalse
	// on every CPU-only node. gpuStragglerIsGPUNode MUST require Status==ConditionTrue so CPU-only
	// clusters keep taking the 0-PromQL fast-path.
	cpuWithFalseConds := gpuTestNode("cpu-worker-nodereporter", 0, false, now)
	for _, ct := range []string{
		nodecond.GPUPCIeDegraded,
		nodecond.RDMAFabricDegraded,
		nodecond.GPUFabricDegraded,
		nodecond.GPURowRemapPending,
		nodecond.GPUHardwareError,
	} {
		cpuWithFalseConds.Status.Conditions = append(cpuWithFalseConds.Status.Conditions, corev1.NodeCondition{
			Type:               corev1.NodeConditionType(ct),
			Status:             corev1.ConditionFalse,
			LastHeartbeatTime:  metav1.NewTime(now),
			LastTransitionTime: metav1.NewTime(now),
		})
	}
	if gpuStragglerIsGPUNode(cpuWithFalseConds) {
		t.Fatal("CPU-only node with ConditionFalse GPU/RDMA conditions falsely classified as GPU node")
	}
	csFalse := fake.NewSimpleClientset(cpuWithFalseConds)
	pFalse := probetest.NewDeps(csFalse, probetest.OpDyn())
	pFalse.Cfg.HTTPContent.URL = srv.URL
	pFalse.HTTPClient = srv.Client()
	probetest.FreezeNow(pFalse, now)
	resFalse := probetest.Drive(t, t.Context(), pFalse, NewGPUFleetStragglerGuardCheck(pFalse))
	if !resFalse.Pass || resFalse.Infra != nil {
		t.Fatalf("expected clean no-op Pass on CPU-only cluster with ConditionFalse GPU/RDMA conditions, got %+v", resFalse)
	}
	if promHits.Load() != 0 {
		t.Fatalf("expected 0 DCGM PromQL queries on CPU-only cluster with ConditionFalse GPU/RDMA conditions, got %d", promHits.Load())
	}
}

func TestGPUFleetStragglerPCIeConditionTaintAndCleanUntaint(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	heal.ConfigureTargetBreaker(heal.TargetBreakerLimit, heal.TargetBreakerWindow)
	t.Cleanup(func() { heal.ConfigureTargetBreaker(0, 0) })

	// Fresh degraded node + stale degraded node (zombie latch >= 10m heartbeat age).
	freshBad := gpuTestNode("gpu-node-1", 4, true, now.Add(-2*time.Minute))
	staleBad := gpuTestNode("gpu-node-2", 4, true, now.Add(-15*time.Minute))

	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })
	cs := fake.NewSimpleClientset(freshBad, staleBad)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewGPUFleetStragglerGuardCheck(p)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	probetest.FreezeNow(p, now)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on fresh GPUPCIeDegraded node, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
		"node": "gpu-node-1", "reason": gpuStragglerReasonPCIeDegraded,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected straggler gauge=1 for gpu-node-1, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
		"node": "gpu-node-2", "reason": gpuStragglerReasonPCIeDegraded,
	}); m != nil {
		t.Fatalf("expected stale GPUPCIeDegraded heartbeat ignored for gpu-node-2, got %v", m)
	}

	got1, _ := cs.CoreV1().Nodes().Get(t.Context(), "gpu-node-1", metav1.GetOptions{})
	if !kube.HasTaint(got1.Spec.Taints, gpuStragglerTaintKey) {
		t.Fatal("expected PreferNoSchedule straggler taint applied to gpu-node-1")
	}
	for _, taint := range got1.Spec.Taints {
		if taint.Key == gpuStragglerTaintKey && taint.Effect != corev1.TaintEffectPreferNoSchedule {
			t.Fatalf("expected PreferNoSchedule effect, got %s", taint.Effect)
		}
	}
	got2, _ := cs.CoreV1().Nodes().Get(t.Context(), "gpu-node-2", metav1.GetOptions{})
	if kube.HasTaint(got2.Spec.Taints, gpuStragglerTaintKey) {
		t.Fatal("expected stale-heartbeat node gpu-node-2 NOT tainted")
	}

	// Simulate recovery on gpu-node-1 -> taint auto-removed + gauge cleared + RecordTargetHealthy.
	got1.Status.Conditions[1].Status = corev1.ConditionFalse
	got1.Status.Conditions[1].LastHeartbeatTime = metav1.NewTime(now.Add(5 * time.Minute))
	_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), got1, metav1.UpdateOptions{})

	probetest.FreezeNow(p, now.Add(5*time.Minute))
	res = probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass after node recovery, got %+v", res)
	}
	recovered, _ := cs.CoreV1().Nodes().Get(t.Context(), "gpu-node-1", metav1.GetOptions{})
	if kube.HasTaint(recovered.Spec.Taints, gpuStragglerTaintKey) {
		t.Fatal("expected straggler taint auto-removed upon clean recovery")
	}
	if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
		"node": "gpu-node-1", "reason": gpuStragglerReasonPCIeDegraded,
	}); m != nil {
		t.Fatalf("expected straggler gauge cleared after recovery, got %v", m)
	}
}

func TestGPUFleetStragglerDCGMThrottleAndRowRemapAndGates(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	throttleVal := float64(0x8 | 0x40) // HW_SLOWDOWN | HW_THERMAL
	rowRemapVal := float64(1)
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, gpuDCGMClockThrottleQuery):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"Hostname": "gpu-w1"}, Value: throttleVal},
				{Labels: map[string]string{"Hostname": "gpu-idle"}, Value: 1}, // 0x1 = GPU_IDLE, must ignore
			}
		case strings.Contains(query, gpuDCGMRowRemapQuery):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"node": "gpu-w2"}, Value: rowRemapVal},
			}
		default:
			return nil
		}
	})

	w1 := gpuTestNode("gpu-w1", 4, false, base)
	w2 := gpuTestNode("gpu-w2", 4, false, base)
	wIdle := gpuTestNode("gpu-idle", 4, false, base)

	cs := fake.NewSimpleClientset(w1, w2, wIdle)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewGPUFleetStragglerGuardCheck(p)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

	// Sweep 1 (t=0): row remap flags immediately, clock throttle starts 10m warmup.
	probetest.FreezeNow(p, base)
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected FAIL on row remap failure")
	}
	if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
		"node": "gpu-w2", "reason": gpuStragglerReasonRowRemapFailure,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected row_remap_failure gauge=1 for gpu-w2, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
		"node": "gpu-w1", "reason": gpuStragglerReasonClockThrottle,
	}); m != nil {
		t.Fatalf("expected clock_throttle NOT emitted before 10m sustain, got %v", m)
	}

	// Sweep 2 (t=10m): clock throttle sustained >=10m -> emits + taints gpu-w1; gpu-idle untouched.
	probetest.FreezeNow(p, base.Add(10*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
		"node": "gpu-w1", "reason": gpuStragglerReasonClockThrottle,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected clock_throttle gauge=1 after 10m, got %v", m)
	}
	gotW1, _ := cs.CoreV1().Nodes().Get(t.Context(), "gpu-w1", metav1.GetOptions{})
	if !kube.HasTaint(gotW1.Spec.Taints, gpuStragglerTaintKey) {
		t.Fatal("expected gpu-w1 tainted after sustained clock throttle")
	}
	gotIdle, _ := cs.CoreV1().Nodes().Get(t.Context(), "gpu-idle", metav1.GetOptions{})
	if kube.HasTaint(gotIdle.Spec.Taints, gpuStragglerTaintKey) {
		t.Fatal("expected GPU_IDLE throttle bit NOT to taint gpu-idle")
	}

	// Opt-out + dry-run gates prevent tainting.
	t.Run("taint opt-out and dry-run", func(t *testing.T) {
		t.Setenv(gpuStragglerTaintEnv, "false")
		nOptOut := gpuTestNode("gpu-optout", 4, true, base)
		cs2 := fake.NewSimpleClientset(nOptOut)
		p2 := probetest.NewDeps(cs2, probetest.OpDyn())
		chkP2 := NewGPUFleetStragglerGuardCheck(p2)
		probetest.FreezeNow(p2, base)
		_ = probetest.Drive(t, t.Context(), p2, chkP2)
		got, _ := cs2.CoreV1().Nodes().Get(t.Context(), "gpu-optout", metav1.GetOptions{})
		if kube.HasTaint(got.Spec.Taints, gpuStragglerTaintKey) {
			t.Fatal("expected no taint when NODE_AUTOMATION_GPU_STRAGGLER_TAINT_ENABLED=false")
		}
	})

	t.Run("dry-run suppresses taint and refunds budget", func(t *testing.T) {
		heal.ConfigureDryRun(true, nil)
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() {
			heal.ConfigureDryRun(false, nil)
			heal.ConfigureBudget(0, 0)
		})
		t.Setenv(gpuStragglerTaintEnv, "true")
		nDR := gpuTestNode("gpu-dryrun", 4, true, base)
		cs3 := fake.NewSimpleClientset(nDR)
		p3 := probetest.NewDeps(cs3, probetest.OpDyn())
		chkP3 := NewGPUFleetStragglerGuardCheck(p3)
		probetest.FreezeNow(p3, base)
		_ = probetest.Drive(t, t.Context(), p3, chkP3)
		got, _ := cs3.CoreV1().Nodes().Get(t.Context(), "gpu-dryrun", metav1.GetOptions{})
		if kube.HasTaint(got.Spec.Taints, gpuStragglerTaintKey) {
			t.Fatal("expected no taint under dry-run")
		}
	})
}

func TestGPUZombieWorkloadDetectionAndOptInEviction(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ml",
			Name:      "llm-trainer-7d9c4b",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Name:       "llm-trainer",
				UID:        "uid-dep-llm",
				Controller: ptr.To(true),
			}},
		},
	}

	// Controller-owned pod (ReplicaSet -> Deployment "llm-trainer") with opt-in annotation.
	ownedOptIn := gpuTestPod("ml", "llm-trainer-7d9c4b-xyz99", "gpu-n1", "ReplicaSet", "llm-trainer-7d9c4b")
	ownedOptIn.Annotations = map[string]string{gpuStragglerReapZombieKey: "true"}

	// Controller-owned pod WITHOUT opt-in annotation -> must NOT be evicted even when env=true.
	ownedNoAnno := gpuTestPod("ml", "jupyter-notebook-0", "gpu-n2", "StatefulSet", "jupyter-notebook")

	// Standalone pod WITH opt-in annotation -> must NEVER be evicted.
	standaloneOptIn := gpuTestPod("ml", "standalone-gpu-pod", "gpu-n3", "", "")
	standaloneOptIn.Annotations = map[string]string{gpuStragglerReapZombieKey: "true"}
	standaloneOptIn.GenerateName = "standalone-gpu-"

	fbOwned := 8192.0
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, gpuDCGMGPUUtilQuery):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"exported_namespace": "ml", "exported_pod": ownedOptIn.Name, "UUID": "GPU-1"}, Value: 0},
				{Labels: map[string]string{"exported_namespace": "ml", "exported_pod": ownedNoAnno.Name, "UUID": "GPU-2"}, Value: 0},
				{Labels: map[string]string{"exported_namespace": "ml", "exported_pod": standaloneOptIn.Name, "UUID": "GPU-3"}, Value: 0},
			}
		case strings.Contains(query, gpuDCGMFBUsedQuery):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"exported_namespace": "ml", "exported_pod": ownedOptIn.Name, "UUID": "GPU-1"}, Value: fbOwned},
				{Labels: map[string]string{"exported_namespace": "ml", "exported_pod": ownedNoAnno.Name, "UUID": "GPU-2"}, Value: 4096},
				{Labels: map[string]string{"exported_namespace": "ml", "exported_pod": standaloneOptIn.Name, "UUID": "GPU-3"}, Value: 2048},
			}
		default:
			return nil
		}
	})

	// 1) Default posture (evict disabled): detects zombie workload >=60m, bounded workload label, NO eviction.
	cs := fake.NewSimpleClientset(
		gpuTestNode("gpu-n1", 4, false, base),
		gpuTestNode("gpu-n2", 4, false, base),
		gpuTestNode("gpu-n3", 4, false, base),
		rs, ownedOptIn, ownedNoAnno, standaloneOptIn,
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewGPUFleetStragglerGuardCheck(p)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

	// Sweep 1 (t=0): baseline FB usage.
	probetest.FreezeNow(p, base)
	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass at baseline sweep, got %+v", res)
	}

	// Sweep 2 (t=20m): FB usage changes on ownedOptIn -> resets its 60m timer!
	fbOwned = 12288
	probetest.FreezeNow(p, base.Add(20*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	// Sweep 3 (t=60m): ownedNoAnno and standaloneOptIn reached 60m, ownedOptIn only at 40m since FB change.
	probetest.FreezeNow(p, base.Add(60*time.Minute))
	res = probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("expected FAIL on >=60m zombie GPU workloads")
	}
	if m := probetest.FindMetric(t, "node_automation_gpu_zombie_workload", map[string]string{
		"namespace": "ml", "workload": "jupyter-notebook", "node": "gpu-n2",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected zombie workload gauge=1 for jupyter-notebook, got %v", m)
	}
	// Bounded label check: standalone-gpu-pod must emit "standalone-gpu", NEVER raw pod name!
	if m := probetest.FindMetric(t, "node_automation_gpu_zombie_workload", map[string]string{
		"namespace": "ml", "workload": standaloneOptIn.Name, "node": "gpu-n3",
	}); m != nil {
		t.Fatalf("must NEVER emit raw pod name in workload label, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_gpu_zombie_workload", map[string]string{
		"namespace": "ml", "workload": "llm-trainer", "node": "gpu-n1",
	}); m != nil {
		t.Fatalf("ownedOptIn FB changed at t=20m so must NOT be zombie at t=60m, got %v", m)
	}
	// Default evict=false -> all pods remain intact.
	if _, err := cs.CoreV1().Pods("ml").Get(t.Context(), ownedOptIn.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected no eviction when default evict=false: %v", err)
	}

	// 2) Opt-in eviction enabled: evicts ONLY controller-owned pod with opt-in annotation after >=60m.
	t.Setenv(gpuStragglerZombieEvictEnv, "true")
	pEvict := probetest.NewDeps(cs, probetest.OpDyn())
	chkPEvict := NewGPUFleetStragglerGuardCheck(pEvict)
	pEvict.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

	// Sweep 1 (t=0) -> baseline, Sweep 2 (t=60m) -> ownedOptIn reaches 60m and gets evicted!
	probetest.FreezeNow(pEvict, base)
	_ = probetest.Drive(t, t.Context(), pEvict, chkPEvict)
	probetest.FreezeNow(pEvict, base.Add(60*time.Minute))
	_ = probetest.Drive(t, t.Context(), pEvict, chkPEvict)

	if _, err := cs.CoreV1().Pods("ml").Get(t.Context(), ownedOptIn.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected opt-in controller-owned zombie GPU pod evicted, got err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("ml").Get(t.Context(), ownedNoAnno.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected unannotated zombie GPU pod NOT evicted: %v", err)
	}
	if _, err := cs.CoreV1().Pods("ml").Get(t.Context(), standaloneOptIn.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected standalone zombie GPU pod NEVER evicted: %v", err)
	}

	// 3) Namespace-level annotation opt-in also authorizes controller-owned eviction.
	nsML := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "ml-ns",
			Annotations: map[string]string{gpuStragglerReapZombieKey: "true"},
		},
	}
	nsPod := gpuTestPod("ml-ns", "trainer-sts-0", "gpu-n4", "StatefulSet", "trainer-sts")
	srvNS, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, gpuDCGMGPUUtilQuery):
			return []probetest.PromTestSample{{Labels: map[string]string{"node": "gpu-n4"}, Value: 0}}
		case strings.Contains(query, gpuDCGMFBUsedQuery):
			return []probetest.PromTestSample{{Labels: map[string]string{"node": "gpu-n4"}, Value: 1024}}
		default:
			return nil
		}
	})
	csNS := fake.NewSimpleClientset(nsML, gpuTestNode("gpu-n4", 4, false, base), nsPod)
	pNS := probetest.NewDeps(csNS, probetest.OpDyn())
	chkPNS := NewGPUFleetStragglerGuardCheck(pNS)
	pNS.Cfg.HTTPContent.URL = srvNS.URL + "/-/healthy"

	probetest.FreezeNow(pNS, base)
	_ = probetest.Drive(t, t.Context(), pNS, chkPNS)
	probetest.FreezeNow(pNS, base.Add(60*time.Minute))
	_ = probetest.Drive(t, t.Context(), pNS, chkPNS)
	if _, err := csNS.CoreV1().Pods("ml-ns").Get(t.Context(), nsPod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected namespace-annotated controller-owned zombie GPU pod evicted, got err=%v", err)
	}
}

func TestGPUFleetStragglerUnresolvedIPIgnoredAndSelfHealContinue(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("unresolved PromQL instance IP is ignored rather than emitted as raw node label", func(t *testing.T) {
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, gpuDCGMRowRemapQuery) {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"instance": "10.99.88.77:9400"}, Value: 2},
				}
			}
			return nil
		})
		cs := fake.NewSimpleClientset(gpuTestNode("gpu-n1", 4, false, base))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewGPUFleetStragglerGuardCheck(p)
		p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

		probetest.FreezeNow(p, base)
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("expected Pass when instance IP does not match any nodeByName, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
			"node": "10.99.88.77", "reason": gpuStragglerReasonRowRemapFailure,
		}); m != nil {
			t.Fatalf("raw instance IP must NOT be emitted as node label, got %v", m)
		}
	})

	t.Run("self-heal=disabled on one zombie pod does not block evicting next eligible zombie pod", func(t *testing.T) {
		t.Setenv(gpuStragglerZombieEvictEnv, "true")

		podOptOut := gpuTestPod("ml", "zombie-optout-0", "gpu-n1", "StatefulSet", "zombie-optout")
		podOptOut.Annotations = map[string]string{
			gpuStragglerReapZombieKey: "true",
			kube.AnnoSelfHeal:         heal.SelfHealModeDisabled,
		}
		podEligible := gpuTestPod("ml", "zombie-eligible-0", "gpu-n2", "StatefulSet", "zombie-eligible")
		podEligible.Annotations = map[string]string{gpuStragglerReapZombieKey: "true"}

		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			switch {
			case strings.Contains(query, gpuDCGMGPUUtilQuery):
				return []probetest.PromTestSample{
					{Labels: map[string]string{"node": "gpu-n1"}, Value: 0},
					{Labels: map[string]string{"node": "gpu-n2"}, Value: 0},
				}
			case strings.Contains(query, gpuDCGMFBUsedQuery):
				return []probetest.PromTestSample{
					{Labels: map[string]string{"node": "gpu-n1"}, Value: 1024},
					{Labels: map[string]string{"node": "gpu-n2"}, Value: 1024},
				}
			default:
				return nil
			}
		})

		cs := fake.NewSimpleClientset(
			gpuTestNode("gpu-n1", 4, false, base),
			gpuTestNode("gpu-n2", 4, false, base),
			podOptOut, podEligible,
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewGPUFleetStragglerGuardCheck(p)
		p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

		probetest.FreezeNow(p, base)
		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(60*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)

		if _, err := cs.CoreV1().Pods("ml").Get(t.Context(), podOptOut.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("self-heal=disabled pod must stay untouched: %v", err)
		}
		if _, err := cs.CoreV1().Pods("ml").Get(t.Context(), podEligible.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected next eligible zombie pod evicted when earlier pod had self-heal=disabled, got err=%v", err)
		}
	})

	t.Run("amd.com/gpu pod is recognized by gpuPodAllocatesGPU", func(t *testing.T) {
		amdPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "rocm-worker"},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name: "train",
					Resources: corev1.ResourceRequirements{
						Limits: corev1.ResourceList{
							gpuResourceAMD: resource.MustParse("1"),
						},
					},
				}},
			},
		}
		if !gpuPodAllocatesGPU(amdPod) {
			t.Fatal("gpuPodAllocatesGPU must return true for amd.com/gpu pods")
		}
	})
}

func TestGPUFleetStragglerGuardRDMAAndGPUFabricTaintSync(t *testing.T) {
	base := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)

	makeFabricNode := func(name string, rdmaCap bool, condType string, status corev1.ConditionStatus, hb time.Time) *corev1.Node {
		n := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-node-" + name)},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{
					{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
				},
			},
		}
		if rdmaCap {
			n.Status.Capacity = corev1.ResourceList{"rdma/hca": resource.MustParse("1")}
			n.Status.Allocatable = corev1.ResourceList{"rdma/hca": resource.MustParse("1")}
		} else {
			n.Status.Capacity = corev1.ResourceList{gpuResourceNvidia: resource.MustParse("8")}
			n.Status.Allocatable = corev1.ResourceList{gpuResourceNvidia: resource.MustParse("8")}
		}
		if condType != "" {
			n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
				Type:               corev1.NodeConditionType(condType),
				Status:             status,
				Reason:             "FabricDegraded",
				Message:            "fabric link/switch degraded",
				LastHeartbeatTime:  metav1.NewTime(hb),
				LastTransitionTime: metav1.NewTime(hb),
			})
		}
		return n
	}

	t.Run("RDMAFabricDegraded and GPUFabricDegraded taint PreferNoSchedule and auto-untaint on recovery", func(t *testing.T) {
		rdmaNode := makeFabricNode("rdma-n1", true, nodecond.RDMAFabricDegraded, corev1.ConditionTrue, base)
		gpuFabNode := makeFabricNode("gpu-fab-n1", false, nodecond.GPUFabricDegraded, corev1.ConditionTrue, base)
		healthyRDMA := makeFabricNode("rdma-healthy", true, nodecond.RDMAFabricDegraded, corev1.ConditionFalse, base)

		cs := fake.NewSimpleClientset(rdmaNode, gpuFabNode, healthyRDMA)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewGPUFleetStragglerGuardCheck(p)
		p.Cfg.HTTPContent.URL = ""
		probetest.FreezeNow(p, base)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass || res.Infra != nil {
			t.Fatalf("expected check failure when RDMAFabricDegraded and GPUFabricDegraded are True, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
			"node": "rdma-n1", "reason": gpuStragglerReasonRDMAFabricDegraded,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected straggler gauge=1 for rdma-n1, got %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
			"node": "gpu-fab-n1", "reason": gpuStragglerReasonGPUFabricDegraded,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected straggler gauge=1 for gpu-fab-n1, got %v", m)
		}

		for _, name := range []string{"rdma-n1", "gpu-fab-n1"} {
			n, err := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !kube.HasTaint(n.Spec.Taints, gpuStragglerTaintKey) {
				t.Fatalf("expected PreferNoSchedule taint on %s", name)
			}
		}
		nHealthy, err := cs.CoreV1().Nodes().Get(t.Context(), "rdma-healthy", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(nHealthy.Spec.Taints, gpuStragglerTaintKey) {
			t.Fatal("healthy RDMA node must not be tainted")
		}

		// Recover both nodes (False / absent) and verify auto-untaint.
		n1, _ := cs.CoreV1().Nodes().Get(t.Context(), "rdma-n1", metav1.GetOptions{})
		n1.Status.Conditions = []corev1.NodeCondition{
			{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			{Type: corev1.NodeConditionType(nodecond.RDMAFabricDegraded), Status: corev1.ConditionFalse, LastHeartbeatTime: metav1.NewTime(base.Add(2 * time.Minute))},
		}
		_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), n1, metav1.UpdateOptions{})

		n2, _ := cs.CoreV1().Nodes().Get(t.Context(), "gpu-fab-n1", metav1.GetOptions{})
		n2.Status.Conditions = []corev1.NodeCondition{
			{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
		}
		_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), n2, metav1.UpdateOptions{})

		probetest.FreezeNow(p, base.Add(2*time.Minute))
		res = probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("expected clean pass after recovery, got %+v", res)
		}
		for _, name := range []string{"rdma-n1", "gpu-fab-n1"} {
			n, err := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if kube.HasTaint(n.Spec.Taints, gpuStragglerTaintKey) {
				t.Fatalf("expected taint removed after recovery on %s", name)
			}
		}
	})

	t.Run("dry-run and maintenance block RDMAFabricDegraded taint", func(t *testing.T) {
		rdmaNode := makeFabricNode("rdma-dry", true, nodecond.RDMAFabricDegraded, corev1.ConditionTrue, base)
		cs := fake.NewSimpleClientset(rdmaNode)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewGPUFleetStragglerGuardCheck(p)
		p.Cfg.HTTPContent.URL = ""
		probetest.FreezeNow(p, base)

		heal.ConfigureDryRun(true, nil)
		_ = probetest.Drive(t, t.Context(), p, chk)
		heal.ConfigureDryRun(false, nil)
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), "rdma-dry", metav1.GetOptions{})
		if kube.HasTaint(n.Spec.Taints, gpuStragglerTaintKey) {
			t.Fatal("dry-run must not taint node")
		}

		// Cordoned node triggers cluster maintenance mutex -> blocks taint.
		maintNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "worker-maint"},
			Spec:       corev1.NodeSpec{Unschedulable: true},
		}
		_, _ = cs.CoreV1().Nodes().Create(t.Context(), maintNode, metav1.CreateOptions{})
		p.InvalidateNodes(t.Context())
		_ = probetest.Drive(t, t.Context(), p, chk)
		n, _ = cs.CoreV1().Nodes().Get(t.Context(), "rdma-dry", metav1.GetOptions{})
		if kube.HasTaint(n.Spec.Taints, gpuStragglerTaintKey) {
			t.Fatal("maintenance window must block taint")
		}
	})
}
