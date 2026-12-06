package hang

import (
	"fmt"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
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

func numaReadyWorker(name string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			UID:  types.UID("uid-" + name),
		},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			},
		},
	}
}

func numaFailedPod(ns, name, nodeName, ownerKind, ownerName string, age time.Duration, now time.Time) *corev1.Pod {
	ctrl := true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("uid-" + ns + "-" + name),
			CreationTimestamp: metav1.NewTime(now.Add(-age)),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       ownerKind,
				Name:       ownerName,
				UID:        types.UID("owner-" + ownerName),
				Controller: &ctrl,
			}},
		},
		Spec: corev1.PodSpec{NodeName: nodeName},
		Status: corev1.PodStatus{
			Phase:  corev1.PodFailed,
			Reason: numaTopologyReason,
		},
	}
}

func numaRunningPod(ns, name, nodeName, ownerName string) *corev1.Pod {
	ctrl := true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("uid-run-" + name),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       ownerName + "-abc",
				Controller: &ctrl,
			}},
		},
		Spec: corev1.PodSpec{NodeName: nodeName},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
		},
	}
}

func makeNUMABurstPods(ns, prefix, nodeName, ownerKind, ownerName string, count int, age time.Duration, now time.Time) []runtime.Object {
	out := make([]runtime.Object, 0, count)
	for i := range count {
		out = append(out, numaFailedPod(ns, fmt.Sprintf("%s-%d", prefix, i), nodeName, ownerKind, ownerName, age, now))
	}
	return out
}

func TestNodeHangNUMATopologyBurstOptInDefaultFalseObserveOnly(t *testing.T) {
	nodeHangNUMABurstGauge.Reset()
	t.Cleanup(nodeHangNUMABurstGauge.Reset)

	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	objs := []runtime.Object{
		numaReadyWorker("w1"),
		numaReadyWorker("w2"),
		numaReadyWorker("w3"),
		numaReadyWorker("w4"),
	}
	objs = append(objs, makeNUMABurstPods("ml", "train", "w1", "Job", "train-job", 3, 2*time.Minute, now)...)
	runPod := numaRunningPod("ml", "steady", "w1", "web")
	runPod.Status.Conditions = nil
	objs = append(objs, runPod)

	cs := fake.NewSimpleClientset(objs...)
	deletedPods := 0
	cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		deletedPods++
		return false, nil, nil
	})

	chk := NewNodeHangCheck(probetest.NewDeps(cs, probetest.OpDyn())).(*nodeHangCheck)
	if chk.numaTaintEnabled {
		t.Fatal("numaTaintEnabled must default to false (opt-in)")
	}
	probetest.FreezeNow(chk.Deps, now)

	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass || !strings.Contains(res.Why, "NUMA TopologyAffinityError") {
		t.Fatalf("expected FAIL reporting NUMA TopologyAffinityError burst, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_node_hang_numa_topology_burst", map[string]string{
		"node": "w1", "owner": "ml/Job/train-job",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected NUMA burst gauge=1, got %v", m)
	}

	gotW1, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if kube.HasTaint(gotW1.Spec.Taints, numaTopologyTaintKey) {
		t.Fatalf("opt-in default false must NOT taint node w1: %+v", gotW1.Spec.Taints)
	}
	if gotW1.Spec.Unschedulable {
		t.Fatal("NUMA burst must NEVER hard-cordon node w1")
	}
	if deletedPods != 0 {
		t.Fatalf("must NEVER evict/delete running pods, deleted=%d", deletedPods)
	}
}

func TestNodeHangNUMATopologyTaintAndAutoUntaintRecoveryAndExpiry(t *testing.T) {
	nodeHangNUMABurstGauge.Reset()
	t.Cleanup(nodeHangNUMABurstGauge.Reset)
	t.Setenv(numaTopologyTaintEnv, "true")

	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	runPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "running-gpu", UID: "uid-run-gpu"},
		Spec:       corev1.PodSpec{NodeName: "w1"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	objs := []runtime.Object{
		numaReadyWorker("w1"),
		numaReadyWorker("w2"),
		numaReadyWorker("w3"),
		numaReadyWorker("w4"),
		runPod,
	}
	objs = append(objs, makeNUMABurstPods("ml", "numa-fail", "w1", "ReplicaSet", "worker-7d8b9c6f5", 3, 2*time.Minute, now)...)

	cs := fake.NewSimpleClientset(objs...)
	deletedPods := 0
	cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		deletedPods++
		return false, nil, nil
	})

	chk := NewNodeHangCheck(probetest.NewDeps(cs, probetest.OpDyn())).(*nodeHangCheck)
	if !chk.numaTaintEnabled {
		t.Fatal("expected numaTaintEnabled=true when env gate set")
	}
	probetest.FreezeNow(chk.Deps, now)

	// Sweep 1: taints w1 (1/4 = 25% < 30%) with PreferNoSchedule + expiry annotation, never evicts running pod.
	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass {
		t.Fatalf("expected FAIL finding for active NUMA burst, got %+v", res)
	}
	gotW1, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !kube.HasTaint(gotW1.Spec.Taints, numaTopologyTaintKey) {
		t.Fatalf("expected PreferNoSchedule taint %s on w1, got %+v", numaTopologyTaintKey, gotW1.Spec.Taints)
	}
	var taintEffect corev1.TaintEffect
	for _, tt := range gotW1.Spec.Taints {
		if tt.Key == numaTopologyTaintKey {
			taintEffect = tt.Effect
		}
	}
	if taintEffect != corev1.TaintEffectPreferNoSchedule {
		t.Fatalf("expected PreferNoSchedule taint effect, got %q", taintEffect)
	}
	if gotW1.Spec.Unschedulable {
		t.Fatal("must NEVER hard-cordon NUMA-fragmented node")
	}
	if gotW1.Annotations[numaTopologyTaintUntilAnno] == "" {
		t.Fatal("expected auto-expire timestamp annotation on tainted node")
	}
	if deletedPods != 0 {
		t.Fatalf("must NEVER delete running pods, deleted=%d", deletedPods)
	}
	// Running pod must still exist untouched.
	if _, err := cs.CoreV1().Pods("ml").Get(t.Context(), "running-gpu", metav1.GetOptions{}); err != nil {
		t.Fatalf("running pod unexpectedly missing: %v", err)
	}

	// Sweep 2: advance past TTL expiry (31m) -> Failed pods are also >15m old OR mark fresh burst; auto-untaint must remove taint.
	// First verify explicit TTL expiry while an active burst still exists!
	for i := range 3 {
		freshPod := numaFailedPod("ml", fmt.Sprintf("fresh-%d", i), "w1", "Job", "new-job", time.Minute, now.Add(31*time.Minute))
		if _, err := cs.CoreV1().Pods("ml").Create(t.Context(), freshPod, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	probetest.FreezeNow(chk.Deps, now.Add(31*time.Minute))
	chk.InvalidateNodes(t.Context())
	_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
	gotW1Exp, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if kube.HasTaint(gotW1Exp.Spec.Taints, numaTopologyTaintKey) {
		t.Fatalf("expected auto-untaint on TTL expiry, taints=%+v", gotW1Exp.Spec.Taints)
	}

	// Re-taint at t0+45m after cooldown, then clean up burst pods -> recovery untaint.
	for i := range 3 {
		p2 := numaFailedPod("ml", fmt.Sprintf("fresh2-%d", i), "w1", "Job", "job2", time.Minute, now.Add(45*time.Minute))
		if _, err := cs.CoreV1().Pods("ml").Create(t.Context(), p2, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	probetest.FreezeNow(chk.Deps, now.Add(45*time.Minute))
	_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
	gotW1Re, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if !kube.HasTaint(gotW1Re.Spec.Taints, numaTopologyTaintKey) {
		t.Fatalf("expected re-taint after cooldown + fresh burst, taints=%+v", gotW1Re.Spec.Taints)
	}

	// Advance 20m so all burst pods exceed the 15m window -> burst cleared -> recovery auto-untaint.
	probetest.FreezeNow(chk.Deps, now.Add(65*time.Minute))
	resClear := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !resClear.Pass {
		t.Fatalf("expected PASS after burst window cleared, got %+v", resClear)
	}
	gotW1Clear, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if kube.HasTaint(gotW1Clear.Spec.Taints, numaTopologyTaintKey) {
		t.Fatalf("expected auto-untaint after burst cleared, taints=%+v", gotW1Clear.Spec.Taints)
	}
	if gotW1Clear.Annotations[numaTopologyTaintUntilAnno] != "" {
		t.Fatalf("expected expiry annotation cleared on untaint, got %q", gotW1Clear.Annotations[numaTopologyTaintUntilAnno])
	}
}

func TestNodeHangNUMATopologyTaintGuardsPoolCapPartitionMaintenanceDryRun(t *testing.T) {
	t.Setenv(numaTopologyTaintEnv, "true")
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	t.Run("blocks at >=30% eligible worker pool tainted", func(t *testing.T) {
		nodeHangNUMABurstGauge.Reset()
		// w1 already NUMA-tainted (1/4 = 25%); w2 bursting would make 2/4 = 50% >= 30% -> blocked.
		w1 := numaReadyWorker("w1")
		w1.Annotations = map[string]string{
			numaTopologyTaintUntilAnno: now.Add(20 * time.Minute).UTC().Format(time.RFC3339),
		}
		w1.Spec.Taints = []corev1.Taint{{
			Key:    numaTopologyTaintKey,
			Value:  numaTopologyTaintValue,
			Effect: corev1.TaintEffectPreferNoSchedule,
		}}
		objs := []runtime.Object{
			w1,
			numaReadyWorker("w2"),
			numaReadyWorker("w3"),
			numaReadyWorker("w4"),
		}
		objs = append(objs, makeNUMABurstPods("ml", "w1-p", "w1", "Job", "j1", 3, 2*time.Minute, now)...)
		objs = append(objs, makeNUMABurstPods("ml", "w2-p", "w2", "Job", "j2", 3, 2*time.Minute, now)...)

		cs := fake.NewSimpleClientset(objs...)
		chk := NewNodeHangCheck(probetest.NewDeps(cs, probetest.OpDyn())).(*nodeHangCheck)
		probetest.FreezeNow(chk.Deps, now)
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		gotW2, _ := cs.CoreV1().Nodes().Get(t.Context(), "w2", metav1.GetOptions{})
		if kube.HasTaint(gotW2.Spec.Taints, numaTopologyTaintKey) {
			t.Fatalf("pool cap (>=30%%) must block tainting w2: %+v", gotW2.Spec.Taints)
		}
	})

	t.Run("blocks when PartitionGuard frozen", func(t *testing.T) {
		nodeHangNUMABurstGauge.Reset()
		w1 := numaReadyWorker("w1")
		w2 := numaReadyWorker("w2")
		w3 := numaReadyWorker("w3")
		w4 := numaReadyWorker("w4")
		w3.Status.Conditions = []corev1.NodeCondition{{
			Type:               corev1.NodeReady,
			Status:             corev1.ConditionFalse,
			LastTransitionTime: metav1.NewTime(now.Add(-time.Minute)),
		}}
		w4.Status.Conditions = []corev1.NodeCondition{{
			Type:               corev1.NodeReady,
			Status:             corev1.ConditionFalse,
			LastTransitionTime: metav1.NewTime(now.Add(-time.Minute)),
		}}

		objs := []runtime.Object{w1, w2, w3, w4}
		objs = append(objs, makeNUMABurstPods("ml", "p", "w1", "Job", "j1", 3, 2*time.Minute, now)...)
		cs := fake.NewSimpleClientset(objs...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		pol := heal.NewPolicy()
		pol.ConfigurePartitionGuard(heal.PartitionGuardConfig{
			Enabled:    true,
			TripRatio:  0.25,
			ClearRatio: 0.1,
			Window:     10 * time.Minute,
			MinNodes:   2,
		})
		pol.ObserveClusterNodes([]corev1.Node{*w1, *w2, *w3, *w4}, now)
		if frozen, _ := pol.PartitionFrozen(); !frozen {
			t.Fatal("test setup: PartitionGuard expected frozen")
		}
		d.Policy = pol
		chk := NewNodeHangCheck(d).(*nodeHangCheck)
		probetest.FreezeNow(chk.Deps, now)
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		gotW1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if kube.HasTaint(gotW1.Spec.Taints, numaTopologyTaintKey) {
			t.Fatalf("PartitionGuard frozen must block NUMA taint: %+v", gotW1.Spec.Taints)
		}
	})

	t.Run("respects maintenance hold and dry-run", func(t *testing.T) {
		nodeHangNUMABurstGauge.Reset()
		objs := []runtime.Object{
			numaReadyWorker("w1"),
			numaReadyWorker("w2"),
			numaReadyWorker("w3"),
			numaReadyWorker("w4"),
		}
		objs = append(objs, makeNUMABurstPods("ml", "p", "w1", "Job", "j1", 3, 2*time.Minute, now)...)

		// 1. Maintenance hold (kured lock) blocks taint.
		kuredDS := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   "kube-system",
				Name:        "kured",
				Annotations: map[string]string{nodecond.KuredLockAnno: `{"nodeID":"w2"}`},
			},
		}
		csMaint := fake.NewSimpleClientset(append(objs, kuredDS)...)
		dMaint := probetest.NewDeps(csMaint, probetest.OpDyn())
		chkMaint := NewNodeHangCheck(dMaint).(*nodeHangCheck)
		probetest.FreezeNow(chkMaint.Deps, now)
		_ = probetest.Drive(t, t.Context(), chkMaint.Deps, chkMaint)
		gotMaint, _ := csMaint.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if kube.HasTaint(gotMaint.Spec.Taints, numaTopologyTaintKey) {
			t.Fatal("d.Maintenance must block NUMA taint")
		}

		// 2. Module dry-run blocks node mutation.
		csDry := fake.NewSimpleClientset(objs...)
		dDry := probetest.NewDeps(csDry, probetest.OpDyn())
		polDry := heal.NewPolicy()
		polDry.ConfigureDryRun(false, map[string]bool{CheckNameNodeHang: true})
		dDry.Policy = polDry
		chkDry := NewNodeHangCheck(dDry).(*nodeHangCheck)
		probetest.FreezeNow(chkDry.Deps, now)
		_ = probetest.Drive(t, t.Context(), chkDry.Deps, chkDry)
		gotDry, _ := csDry.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if kube.HasTaint(gotDry.Spec.Taints, numaTopologyTaintKey) {
			t.Fatal("dry-run must block NUMA taint mutation")
		}
	})
}
