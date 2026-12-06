package aiworkload

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func xidGPUNode(name, bootID string, cordoned bool, conds ...corev1.NodeCondition) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			UID:  types.UID("uid-" + name),
		},
		Spec: corev1.NodeSpec{Unschedulable: cordoned},
		Status: corev1.NodeStatus{
			NodeInfo: corev1.NodeSystemInfo{BootID: bootID},
			Capacity: corev1.ResourceList{
				gpuResourceNvidia: resource.MustParse("8"),
			},
			Allocatable: corev1.ResourceList{
				gpuResourceNvidia: resource.MustParse("8"),
			},
			Conditions: conds,
		},
	}
}

func xidGPUPod(ns, name, nodeName, ownerKind, ownerName string, gpus string, extraLabels map[string]string) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("uid-" + ns + "-" + name),
			Labels:    extraLabels,
		},
		Spec: corev1.PodSpec{
			NodeName: nodeName,
			Containers: []corev1.Container{{
				Name:  "trainer",
				Image: "nvcr.io/pytorch:latest",
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	if ownerKind != "" {
		ctrl := true
		p.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "batch/v1",
			Kind:       ownerKind,
			Name:       ownerName,
			UID:        types.UID("owner-" + ownerName),
			Controller: &ctrl,
		}}
	}
	if gpus != "" {
		q := resource.MustParse(gpus)
		p.Spec.Containers[0].Resources = corev1.ResourceRequirements{
			Requests: corev1.ResourceList{gpuResourceNvidia: q},
			Limits:   corev1.ResourceList{gpuResourceNvidia: q},
		}
	}
	return p
}

func TestGPUFleetStragglerXidOptInDefaultFalseObserveOnly(t *testing.T) {
	gpuStragglerNodeGauge.Reset()
	t.Cleanup(gpuStragglerNodeGauge.Reset)

	now := time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)
	n1 := xidGPUNode("gpu-1", "boot-1", true,
		corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
		corev1.NodeCondition{
			Type:               corev1.NodeConditionType(nodecond.GPUHardwareError),
			Status:             corev1.ConditionTrue,
			Reason:             "Xid79",
			LastHeartbeatTime:  metav1.NewTime(now.Add(-time.Minute)),
			LastTransitionTime: metav1.NewTime(now.Add(-time.Minute)),
		},
	)
	n2 := xidGPUNode("gpu-2", "boot-2", false,
		corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
		corev1.NodeCondition{
			Type:               corev1.NodeConditionType(nodecond.GPURowRemapPending),
			Status:             corev1.ConditionTrue,
			Reason:             "Xid63",
			LastHeartbeatTime:  metav1.NewTime(now.Add(-time.Minute)),
			LastTransitionTime: metav1.NewTime(now.Add(-time.Minute)),
		},
	)
	pod := xidGPUPod("ml", "nccl-0", "gpu-1", "Job", "nccl-job", "8", nil)

	cs := fake.NewSimpleClientset(n1, n2, pod)
	chk := NewGPUFleetStragglerGuardCheck(probetest.NewDeps(cs, probetest.OpDyn())).(*gpuFleetStragglerGuardCheck)
	if chk.xidRemediateEnabled {
		t.Fatal("xidRemediateEnabled must default to false")
	}
	probetest.FreezeNow(chk.Deps, now)

	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass {
		t.Fatalf("expected FAIL observation for Xid signals, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
		"node": "gpu-1", "reason": gpuXidReasonHardwareError,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected gpu_hardware_error gauge=1, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
		"node": "gpu-2", "reason": gpuXidReasonRowRemapPending,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected gpu_row_remap_pending gauge=1, got %v", m)
	}

	// Default false: pod must NOT be evicted and n2 must NOT be cordoned/reboot-annotated.
	if _, err := cs.CoreV1().Pods("ml").Get(t.Context(), "nccl-0", metav1.GetOptions{}); err != nil {
		t.Fatalf("opt-in default false must not evict pod: %v", err)
	}
	gotN2, _ := cs.CoreV1().Nodes().Get(t.Context(), "gpu-2", metav1.GetOptions{})
	if gotN2.Spec.Unschedulable || gotN2.Annotations[gpuXidRebootRequestedAnno] != "" {
		t.Fatalf("opt-in default false must not cordon or mark reboot on n2: unsched=%v annos=%+v",
			gotN2.Spec.Unschedulable, gotN2.Annotations)
	}
}

func TestGPUFleetStragglerFatalXidFastEvictPodsAndGuards(t *testing.T) {
	gpuStragglerNodeGauge.Reset()
	t.Cleanup(gpuStragglerNodeGauge.Reset)
	t.Setenv(gpuXidRemediateEnv, "true")

	now := time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)
	mkFatal := func(name string) *corev1.Node {
		return xidGPUNode(name, "boot-"+name, true,
			corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			corev1.NodeCondition{
				Type:              corev1.NodeConditionType(nodecond.GPUHardwareError),
				Status:            corev1.ConditionTrue,
				Reason:            "Xid79",
				LastHeartbeatTime: metav1.NewTime(now.Add(-time.Minute)),
			},
		)
	}
	n1 := mkFatal("gpu-a")
	n2 := mkFatal("gpu-b")

	// Eligible pods on gpu-a: controller-owned GPU pod + bare explicit GPU job pod.
	podOwned := xidGPUPod("ml", "train-a", "gpu-a", "Job", "job-a", "8", nil)
	podJobBare := xidGPUPod("ml", "train-bare", "gpu-a", "", "", "4", map[string]string{"job-name": "bare-job"})
	// Non-eligible pods on gpu-a: non-GPU pod, kube-system pod, kmc-* pod, unowned non-job pod.
	podNonGPU := xidGPUPod("ml", "cpu-sidecar", "gpu-a", "ReplicaSet", "sidecar-rs", "", nil)
	podSys := xidGPUPod("kube-system", "dcgm-exporter", "gpu-a", "DaemonSet", "dcgm", "1", nil)
	podKMC := xidGPUPod("kmc-tenant1", "etcd-gpu", "gpu-a", "StatefulSet", "etcd", "1", nil)
	podBare := xidGPUPod("ml", "ad-hoc", "gpu-a", "", "", "1", nil)
	// Pod on 2nd fatal node gpu-b -> must wait for next sweep (max 1 GPU node/sweep).
	podB := xidGPUPod("ml", "train-b", "gpu-b", "Job", "job-b", "8", nil)

	cs := fake.NewSimpleClientset(n1, n2, podOwned, podJobBare, podNonGPU, podSys, podKMC, podBare, podB)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	pol := heal.NewPolicy()
	pol.ConfigureBudget(10, time.Hour)
	pol.ConfigureTargetBreaker(2, time.Hour)
	d.Policy = pol
	chk := NewGPUFleetStragglerGuardCheck(d).(*gpuFleetStragglerGuardCheck)
	probetest.FreezeNow(chk.Deps, now)

	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass {
		t.Fatalf("expected FAIL verdict, got %+v", res)
	}

	evictedUIDs := map[string]types.UID{}
	for _, act := range cs.Actions() {
		if act.GetVerb() == "create" && act.GetResource().Resource == "pods" && act.GetSubresource() == "eviction" {
			ca := act.(ktesting.CreateAction)
			ev, ok := ca.GetObject().(*policyv1.Eviction)
			if !ok || ev.DeleteOptions == nil || ev.DeleteOptions.Preconditions == nil || ev.DeleteOptions.Preconditions.UID == nil {
				t.Fatalf("eviction must carry UIDDeleteOptions precondition, got %+v", ca.GetObject())
			}
			evictedUIDs[ev.Namespace+"/"+ev.Name] = *ev.DeleteOptions.Preconditions.UID
		}
	}

	// Eligible GPU pods on gpu-a evicted with UID preconditions.
	if evictedUIDs["ml/train-a"] != podOwned.UID {
		t.Fatalf("expected controller-owned GPU pod ml/train-a on gpu-a to be evicted with UID %q, got %+v", podOwned.UID, evictedUIDs)
	}
	if evictedUIDs["ml/train-bare"] != podJobBare.UID {
		t.Fatalf("expected explicit GPU job pod ml/train-bare on gpu-a to be evicted with UID %q, got %+v", podJobBare.UID, evictedUIDs)
	}
	// Protected / non-GPU / non-job / 2nd node pods must NOT be evicted in Sweep 1.
	for _, keep := range []string{
		"ml/cpu-sidecar",
		"kube-system/dcgm-exporter",
		"kmc-tenant1/etcd-gpu",
		"ml/ad-hoc",
		"ml/train-b", // max 1 GPU node/sweep
	} {
		if _, ok := evictedUIDs[keep]; ok {
			t.Fatalf("pod %s must NOT be evicted on sweep 1: %+v", keep, evictedUIDs)
		}
	}

	// Sweep 2 immediately: gpu-a is on cooldown, so gpu-b fast-evicts next!
	probetest.FreezeNow(chk.Deps, now.Add(time.Minute))
	_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
	evictedB := false
	for _, act := range cs.Actions() {
		if act.GetVerb() == "create" && act.GetResource().Resource == "pods" && act.GetSubresource() == "eviction" {
			ev := act.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
			if ev.Namespace == "ml" && ev.Name == "train-b" {
				evictedB = true
			}
		}
	}
	if !evictedB {
		t.Fatal("expected second GPU node gpu-b to fast-evict on subsequent sweep")
	}
}

func TestGPUFleetStragglerXid63CordonRebootEscalateAndRMARecurrence(t *testing.T) {
	gpuStragglerNodeGauge.Reset()
	t.Cleanup(gpuStragglerNodeGauge.Reset)
	t.Setenv(gpuXidRemediateEnv, "true")

	var mu sync.Mutex
	var escalations []heal.EscalationEvent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var ev heal.EscalationEvent
		if err := json.NewDecoder(r.Body).Decode(&ev); err == nil {
			mu.Lock()
			escalations = append(escalations, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	n1 := xidGPUNode("gpu-x63-a", "boot-1", false,
		corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
		corev1.NodeCondition{
			Type:              corev1.NodeConditionType(nodecond.GPURowRemapPending),
			Status:            corev1.ConditionTrue,
			Reason:            "Xid63",
			LastHeartbeatTime: metav1.NewTime(now.Add(-time.Minute)),
		},
	)
	n2 := xidGPUNode("gpu-x63-b", "boot-2", false,
		corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
		corev1.NodeCondition{
			Type:              corev1.NodeConditionType(nodecond.GPURowRemapPending),
			Status:            corev1.ConditionTrue,
			Reason:            "Xid63",
			LastHeartbeatTime: metav1.NewTime(now.Add(-time.Minute)),
		},
	)

	// First verify Maintenance holds block cordon+reboot.
	kuredDS := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "kube-system",
			Name:        "kured",
			Annotations: map[string]string{nodecond.KuredLockAnno: `{"nodeID":""}`},
		},
	}
	csHold := fake.NewSimpleClientset(n1, kuredDS)
	chkHold := NewGPUFleetStragglerGuardCheck(probetest.NewDeps(csHold, probetest.OpDyn())).(*gpuFleetStragglerGuardCheck)
	probetest.FreezeNow(chkHold.Deps, now)
	_ = probetest.Drive(t, t.Context(), chkHold.Deps, chkHold)
	gotHold, _ := csHold.CoreV1().Nodes().Get(t.Context(), "gpu-x63-a", metav1.GetOptions{})
	if gotHold.Spec.Unschedulable {
		t.Fatal("maintenance lock must block Xid 63 cordon")
	}

	// Live Xid 63 run with two nodes -> caps at max 1 node per sweep, cordons + reboot mark + escalate.
	cs := fake.NewSimpleClientset(n1, n2)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	pol := heal.NewPolicy()
	pol.ConfigureBudget(10, time.Hour)
	pol.ConfigureTargetBreaker(3, time.Hour)
	pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL, Cooldown: time.Millisecond})
	d.Policy = pol
	chk := NewGPUFleetStragglerGuardCheck(d).(*gpuFleetStragglerGuardCheck)
	probetest.FreezeNow(chk.Deps, now)

	_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

	gotA, _ := cs.CoreV1().Nodes().Get(t.Context(), "gpu-x63-a", metav1.GetOptions{})
	if !gotA.Spec.Unschedulable || gotA.Annotations[gpuXidRebootRequestedAnno] == "" || gotA.Annotations[gpuXidRebootBootIDAnno] != "boot-1" {
		t.Fatalf("expected gpu-x63-a cordoned + reboot marked with boot-1, unsched=%v annos=%+v",
			gotA.Spec.Unschedulable, gotA.Annotations)
	}
	gotB, _ := cs.CoreV1().Nodes().Get(t.Context(), "gpu-x63-b", metav1.GetOptions{})
	if gotB.Spec.Unschedulable {
		t.Fatal("expected max 1 GPU node cordoned per sweep for Xid 63")
	}

	// Poll briefly for async escalation delivery.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		nEsc := len(escalations)
		mu.Unlock()
		if nEsc >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if len(escalations) == 0 || escalations[0].GuardrailReason != "gpu_row_remap_pending_reboot" {
		mu.Unlock()
		t.Fatalf("expected Xid 63 reboot escalation, got %+v", escalations)
	}
	mu.Unlock()

	// Clear gpu-x63-b so sweeps act on gpu-x63-a deterministically.
	_ = cs.CoreV1().Nodes().Delete(t.Context(), "gpu-x63-b", metav1.DeleteOptions{})

	// Consecutive sweeps (>=4) waiting for reboot on the SAME BootID ("boot-1") must NOT
	// trip TargetBreaker or falsely escalate RMA!
	for i := 1; i <= 4; i++ {
		tWait := now.Add(time.Duration(i*3) * time.Minute)
		nWait, _ := cs.CoreV1().Nodes().Get(t.Context(), "gpu-x63-a", metav1.GetOptions{})
		nWait.Status.Conditions = []corev1.NodeCondition{
			{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			{
				Type:              corev1.NodeConditionType(nodecond.GPURowRemapPending),
				Status:            corev1.ConditionTrue,
				Reason:            "Xid63WaitingReboot",
				LastHeartbeatTime: metav1.NewTime(tWait.Add(-time.Minute)),
			},
		}
		if _, err := cs.CoreV1().Nodes().Update(t.Context(), nWait, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		probetest.FreezeNow(chk.Deps, tWait)
		chk.InvalidateNodes(t.Context())
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
		nCheck, _ := cs.CoreV1().Nodes().Get(t.Context(), "gpu-x63-a", metav1.GetOptions{})
		if nCheck.Annotations[gpuXidRMARequiredAnno] != "" {
			t.Fatalf("sweep %d on same BootID must NOT trigger false RMA: annos=%+v", i, nCheck.Annotations)
		}
	}

	// Simulate post-reboot recurrence: node comes back with new BootID="boot-1-restarted"
	// (even if someone uncordoned it) and GPURowRemapPending=True is still active.
	gotA, _ = cs.CoreV1().Nodes().Get(t.Context(), "gpu-x63-a", metav1.GetOptions{})
	gotA.Spec.Unschedulable = false
	gotA.Status.NodeInfo.BootID = "boot-1-restarted"
	tRec := now.Add(20 * time.Minute)
	gotA.Status.Conditions = []corev1.NodeCondition{
		{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
		{
			Type:              corev1.NodeConditionType(nodecond.GPURowRemapPending),
			Status:            corev1.ConditionTrue,
			Reason:            "Xid63Recurred",
			LastHeartbeatTime: metav1.NewTime(tRec.Add(-time.Minute)),
		},
	}
	if _, err := cs.CoreV1().Nodes().Update(t.Context(), gotA, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)

	probetest.FreezeNow(chk.Deps, tRec)
	chk.InvalidateNodes(t.Context())
	_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

	gotRMA, _ := cs.CoreV1().Nodes().Get(t.Context(), "gpu-x63-a", metav1.GetOptions{})
	if !gotRMA.Spec.Unschedulable || gotRMA.Annotations[gpuXidRMARequiredAnno] == "" {
		t.Fatalf("expected node kept cordoned + RMA annotation on post-reboot recurrence, unsched=%v annos=%+v",
			gotRMA.Spec.Unschedulable, gotRMA.Annotations)
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		foundRMA := false
		for _, e := range escalations {
			if e.GuardrailReason == "gpu_row_remap_rma_required" && strings.EqualFold(e.Severity, "critical") {
				foundRMA = true
			}
		}
		mu.Unlock()
		if foundRMA {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	t.Fatalf("expected critical RMA escalation, got %+v", escalations)
}

func TestGPUFleetStragglerXidStaleHeartbeatIgnored(t *testing.T) {
	gpuStragglerNodeGauge.Reset()
	t.Cleanup(gpuStragglerNodeGauge.Reset)
	t.Setenv(gpuXidRemediateEnv, "true")

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	stale := now.Add(-15 * time.Minute)
	n1 := xidGPUNode("gpu-stale-fatal", "boot-1", true,
		corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
		corev1.NodeCondition{
			Type:              corev1.NodeConditionType(nodecond.GPUHardwareError),
			Status:            corev1.ConditionTrue,
			Reason:            "Xid79",
			LastHeartbeatTime: metav1.NewTime(stale),
		},
	)
	n2 := xidGPUNode("gpu-stale-x63", "boot-2", false,
		corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
		corev1.NodeCondition{
			Type:              corev1.NodeConditionType(nodecond.GPURowRemapPending),
			Status:            corev1.ConditionTrue,
			Reason:            "Xid63",
			LastHeartbeatTime: metav1.NewTime(stale),
		},
	)
	pod := xidGPUPod("ml", "train-stale", "gpu-stale-fatal", "Job", "job-s", "8", nil)

	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })
	cs := fake.NewSimpleClientset(n1, n2, pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	chk := NewGPUFleetStragglerGuardCheck(p).(*gpuFleetStragglerGuardCheck)
	probetest.FreezeNow(chk.Deps, now)

	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("stale >10m Xid heartbeats must pass cleanly, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
		"node": "gpu-stale-fatal", "reason": gpuXidReasonHardwareError,
	}); m != nil {
		t.Fatalf("stale GPUHardwareError must not emit gauge: %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_gpu_straggler_node", map[string]string{
		"node": "gpu-stale-x63", "reason": gpuXidReasonRowRemapPending,
	}); m != nil {
		t.Fatalf("stale GPURowRemapPending must not emit gauge: %v", m)
	}
	gotN2, _ := cs.CoreV1().Nodes().Get(t.Context(), "gpu-stale-x63", metav1.GetOptions{})
	if gotN2.Spec.Unschedulable {
		t.Fatal("stale GPURowRemapPending must NOT cordon node")
	}
	for _, a := range cs.Actions() {
		if a.GetSubresource() == "eviction" {
			t.Fatalf("stale GPUHardwareError must NOT evict pod: %+v", a)
		}
	}
}

func TestGPUFatalXidPerPodSelfHealDisabledOrDeferredContinuesToNextPod(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 30, 0, 0, time.UTC)

	runSub := func(t *testing.T, nodeName string, firstPodMutate func(*corev1.Pod)) {
		t.Helper()
		gpuStragglerNodeGauge.Reset()
		t.Cleanup(gpuStragglerNodeGauge.Reset)
		t.Setenv(gpuXidRemediateEnv, "true")

		n := xidGPUNode(nodeName, "boot-1", true,
			corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			corev1.NodeCondition{
				Type:              corev1.NodeConditionType(nodecond.GPUHardwareError),
				Status:            corev1.ConditionTrue,
				Reason:            "Xid79",
				LastHeartbeatTime: metav1.NewTime(now.Add(-time.Minute)),
			},
		)
		podFirst := xidGPUPod("ml", "aaa-skip", nodeName, "Job", "job-a", "4", nil)
		firstPodMutate(podFirst)
		podSecond := xidGPUPod("ml", "zzz-evict", nodeName, "Job", "job-b", "4", nil)

		srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })
		cs := fake.NewSimpleClientset(n, podFirst, podSecond)
		var evicted []string
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			ca := a.(ktesting.CreateAction)
			if ca.GetSubresource() == "eviction" {
				ev := ca.GetObject().(*policyv1.Eviction)
				evicted = append(evicted, ev.Namespace+"/"+ev.Name)
			}
			return true, ca.GetObject(), nil
		})

		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
		pol := heal.NewPolicy()
		pol.ConfigureBudget(10, time.Hour)
		pol.ConfigureTargetBreaker(5, time.Hour)
		p.Policy = pol

		chk := NewGPUFleetStragglerGuardCheck(p).(*gpuFleetStragglerGuardCheck)
		probetest.FreezeNow(chk.Deps, now)
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		if len(evicted) != 1 || evicted[0] != "ml/zzz-evict" {
			t.Fatalf("expected [ml/zzz-evict] evicted when 1st pod skipped, got %v", evicted)
		}
	}

	t.Run("EvictSelfHealDisabled continues to next pod", func(t *testing.T) {
		runSub(t, "gpu-multi-optout", func(p *corev1.Pod) {
			p.Annotations = map[string]string{kube.AnnoSelfHeal: "disabled"}
		})
	})

	t.Run("EvictDeferred continues to next pod", func(t *testing.T) {
		runSub(t, "gpu-multi-defer", func(p *corev1.Pod) {
			p.Annotations = map[string]string{
				nodecond.AnnoLastPodHealedAt: now.Add(-time.Minute).UTC().Format(time.RFC3339),
			}
		})
	})
}
