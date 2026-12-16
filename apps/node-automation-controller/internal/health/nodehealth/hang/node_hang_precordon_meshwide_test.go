// node_hang_precordon_meshwide_test.go — coverage for the mesh-wide
// NebulaIsolated abort guard in node-hang-precordon.
package hang

import (
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// Single-worker NebulaIsolated (1/3) is a real isolated node — still cordons.
func TestNodeHangSingleNebulaIsolatedStillCordons(t *testing.T) {
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", nodecond.NebulaIsolated, 5*time.Minute, false),
		probetest.ReadyWorkerNode("w2", "", 0, false),
		probetest.ReadyWorkerNode("w3", "", 0, false),
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if res.Pass {
		t.Fatal("single NebulaIsolated worker must fail check")
	}
	n1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if !n1.Spec.Unschedulable {
		t.Fatal("single NebulaIsolated worker was not cordoned")
	}
}

// Mesh-wide NebulaIsolated (3/3) ignores NebulaIsolated for cordoning AND
// auto-uncordons a worker previously precordoned solely for NebulaIsolated.
func TestNodeHangMeshWideNebulaIsolatedUncordonsAndSkipsCordon(t *testing.T) {
	w1 := probetest.ReadyWorkerNode("w1", nodecond.NebulaIsolated, 10*time.Minute, true)
	w1.Annotations = map[string]string{nodeHangPreCordonAnno: nodeHangPreCordonValue}
	w2 := probetest.ReadyWorkerNode("w2", nodecond.NebulaIsolated, 10*time.Minute, false)
	w3 := probetest.ReadyWorkerNode("w3", nodecond.NebulaIsolated, 10*time.Minute, false)

	cs := fake.NewSimpleClientset(w1, w2, w3)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if !res.Pass {
		t.Fatalf("mesh-wide NebulaIsolated with no other hang latch must pass: %+v", res)
	}
	for _, name := range []string{"w1", "w2", "w3"} {
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		if n.Spec.Unschedulable {
			t.Fatalf("worker %s stayed unschedulable under mesh-wide NebulaIsolated", name)
		}
	}
}

// Under mesh-wide NebulaIsolated, a worker ALSO carrying a real local hang
// latch (e.g. KubeletPLEGUnhealthy) is still cordoned normally.
func TestNodeHangMeshWideNebulaIsolatedStillCordonsOtherLatch(t *testing.T) {
	w1 := probetest.ReadyWorkerNode("w1", nodecond.NebulaIsolated, 10*time.Minute, false)
	now := time.Now()
	w1.Status.Conditions = append(w1.Status.Conditions, corev1.NodeCondition{
		Type:               corev1.NodeConditionType(nodecond.KubeletPLEGUnhealthy),
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(now.Add(-5 * time.Minute)),
		LastHeartbeatTime:  metav1.NewTime(now),
	})
	w2 := probetest.ReadyWorkerNode("w2", nodecond.NebulaIsolated, 10*time.Minute, false)
	w3 := probetest.ReadyWorkerNode("w3", nodecond.NebulaIsolated, 10*time.Minute, false)

	cs := fake.NewSimpleClientset(w1, w2, w3)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if res.Pass {
		t.Fatal("worker with KubeletPLEGUnhealthy must fail even under mesh-wide NebulaIsolated")
	}
	n1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if !n1.Spec.Unschedulable {
		t.Fatal("worker with KubeletPLEGUnhealthy was not cordoned")
	}
}

// Fleet-wide NodeOverloaded (2/2 workers) ignores NodeOverloaded for cordoning
// AND auto-uncordons a worker previously precordoned solely for NodeOverloaded.
func TestNodeHangFleetWideNodeOverloadedUncordonsAndSkipsCordon(t *testing.T) {
	w1 := probetest.ReadyWorkerNode("w1", nodecond.NodeOverloaded, 20*time.Minute, true)
	w1.Annotations = map[string]string{nodeHangPreCordonAnno: nodeHangPreCordonValue}
	w2 := probetest.ReadyWorkerNode("w2", nodecond.NodeOverloaded, 20*time.Minute, false)

	cs := fake.NewSimpleClientset(w1, w2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if !res.Pass {
		t.Fatalf("fleet-wide NodeOverloaded with no other hang latch must pass: %+v", res)
	}
	for _, name := range []string{"w1", "w2"} {
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		if n.Spec.Unschedulable {
			t.Fatalf("worker %s stayed unschedulable under fleet-wide NodeOverloaded", name)
		}
		if _, ok := n.Annotations[nodeHangPreCordonAnno]; ok {
			t.Fatalf("worker %s kept stale precordon stamp under fleet-wide NodeOverloaded", name)
		}
	}
}

// Under fleet-wide NodeOverloaded (2/3 workers), a worker ALSO carrying a real
// local hang latch (e.g. KubeletPLEGUnhealthy) is still cordoned normally.
func TestNodeHangFleetWideNodeOverloadedStillCordonsOtherLatch(t *testing.T) {
	w1 := probetest.ReadyWorkerNode("w1", nodecond.NodeOverloaded, 20*time.Minute, false)
	now := time.Now()
	w1.Status.Conditions = append(w1.Status.Conditions, corev1.NodeCondition{
		Type:               corev1.NodeConditionType(nodecond.KubeletPLEGUnhealthy),
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(now.Add(-5 * time.Minute)),
		LastHeartbeatTime:  metav1.NewTime(now),
	})
	w2 := probetest.ReadyWorkerNode("w2", nodecond.NodeOverloaded, 20*time.Minute, false)
	w3 := probetest.ReadyWorkerNode("w3", "", 0, false)

	cs := fake.NewSimpleClientset(w1, w2, w3)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if res.Pass {
		t.Fatal("worker with KubeletPLEGUnhealthy must fail even under fleet-wide NodeOverloaded")
	}
	n1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if !n1.Spec.Unschedulable {
		t.Fatal("worker with KubeletPLEGUnhealthy was not cordoned")
	}
	n2, _ := cs.CoreV1().Nodes().Get(t.Context(), "w2", metav1.GetOptions{})
	if n2.Spec.Unschedulable {
		t.Fatal("worker with only fleet-wide NodeOverloaded must not be cordoned")
	}
}

// On <=3-worker clusters (e.g. cicd, ops), NodeOverloaded never hard-cordons and
// auto-uncordons any stale NodeOverloaded precordon so a small cluster cannot
// ping-pong, strand 3-replica LocalPV workloads, or trigger spurious CNPG
// primary switchovers while sibling workers oscillate.
func TestNodeHangSmallFleetNodeOverloadedSkipsCordonAndAutoUncordons(t *testing.T) {
	for _, tc := range []struct {
		name    string
		workers []string
	}{
		{name: "2-worker fleet", workers: []string{"vmi3792546", "vmi3507437"}},
		{name: "3-worker fleet", workers: []string{"vmi3826785", "vmi3792546", "vmi3507437"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := make([]runtime.Object, 0, len(tc.workers))
			w0 := probetest.ReadyWorkerNode(tc.workers[0], nodecond.NodeOverloaded, 20*time.Minute, true)
			w0.Annotations = map[string]string{nodeHangPreCordonAnno: nodeHangPreCordonValue}
			objs = append(objs, w0)
			for _, name := range tc.workers[1:] {
				objs = append(objs, probetest.ReadyWorkerNode(name, "", 0, false))
			}

			cs := fake.NewSimpleClientset(objs...)
			p := probetest.NewDeps(cs, probetest.OpDyn())
			chk := NewNodeHangCheck(p)
			res := probetest.Drive(t, t.Context(), p, chk)
			if !res.Pass {
				t.Fatalf("small-fleet NodeOverloaded must pass without hard-cordoning: %+v", res)
			}
			got0, _ := cs.CoreV1().Nodes().Get(t.Context(), tc.workers[0], metav1.GetOptions{})
			if got0.Spec.Unschedulable {
				t.Fatalf("%s stayed cordoned on %s under NodeOverloaded", tc.workers[0], tc.name)
			}
			if _, ok := got0.Annotations[nodeHangPreCordonAnno]; ok {
				t.Fatalf("%s kept stale precordon stamp after auto-uncordon", tc.workers[0])
			}

			// Subsequent sweep with sibling workers healthy must NOT re-cordon.
			res = probetest.Drive(t, t.Context(), p, chk)
			if !res.Pass {
				t.Fatalf("subsequent small-fleet NodeOverloaded sweep must pass: %+v", res)
			}
			got0, _ = cs.CoreV1().Nodes().Get(t.Context(), tc.workers[0], metav1.GetOptions{})
			if got0.Spec.Unschedulable {
				t.Fatalf("%s was re-cordoned on %s", tc.workers[0], tc.name)
			}
		})
	}
}

// On <=3-worker clusters, a real pre-reboot hang latch (e.g. KubeletPLEGUnhealthy)
// still cordons 1 worker via the cordoned==0 / <=35% ratio cap.
func TestNodeHangSmallFleetRealLatchStillCordons(t *testing.T) {
	for _, tc := range []struct {
		name    string
		workers []string
	}{
		{name: "2-worker fleet", workers: []string{"vmi3792546", "vmi3507437"}},
		{name: "3-worker fleet", workers: []string{"vmi3826785", "vmi3792546", "vmi3507437"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			w0 := probetest.ReadyWorkerNode(tc.workers[0], nodecond.NodeOverloaded, 20*time.Minute, false)
			w0.Status.Conditions = append(w0.Status.Conditions, corev1.NodeCondition{
				Type:               corev1.NodeConditionType(nodecond.KubeletPLEGUnhealthy),
				Status:             corev1.ConditionTrue,
				LastTransitionTime: metav1.NewTime(now.Add(-5 * time.Minute)),
				LastHeartbeatTime:  metav1.NewTime(now),
			})
			objs := make([]runtime.Object, 0, len(tc.workers))
			objs = append(objs, w0)
			for _, name := range tc.workers[1:] {
				objs = append(objs, probetest.ReadyWorkerNode(name, "", 0, false))
			}

			cs := fake.NewSimpleClientset(objs...)
			p := probetest.NewDeps(cs, probetest.OpDyn())
			res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
			if res.Pass {
				t.Fatalf("%s worker with KubeletPLEGUnhealthy must fail check", tc.name)
			}
			got0, _ := cs.CoreV1().Nodes().Get(t.Context(), tc.workers[0], metav1.GetOptions{})
			if !got0.Spec.Unschedulable {
				t.Fatalf("%s worker with KubeletPLEGUnhealthy was not cordoned", tc.name)
			}
		})
	}
}

func makeCNPGPod(ns, name, nodeName, role string, phase corev1.PodPhase) *corev1.Pod {
	pod := probetest.PodWithPhase(ns, name, phase, phase == corev1.PodRunning, 30*time.Minute)
	pod.Spec.NodeName = nodeName
	pod.Labels = map[string]string{
		"cnpg.io/cluster":      "cnpg-shared-pg",
		"cnpg.io/instanceRole": role,
	}
	return pod
}

// On >=4-worker fleets, a node hosting an active CNPG primary pod skips
// NodeOverloaded-only precordoning (and auto-uncordons a stale NodeOverloaded
// precordon) because spec.unschedulable=true triggers an immediate CNPG
// primary switchover. Real hang latches and non-primary CNPG pods still cordon.
func TestNodeHangCNPGPrimaryGuard(t *testing.T) {
	t.Run("skips NodeOverloaded cordon and auto-uncordons CNPG primary worker", func(t *testing.T) {
		w1 := probetest.ReadyWorkerNode("w1", nodecond.NodeOverloaded, 20*time.Minute, true)
		w1.Annotations = map[string]string{nodeHangPreCordonAnno: nodeHangPreCordonValue}
		w2 := probetest.ReadyWorkerNode("w2", "", 0, false)
		w3 := probetest.ReadyWorkerNode("w3", "", 0, false)
		w4 := probetest.ReadyWorkerNode("w4", "", 0, false)
		primaryPod := makeCNPGPod("cnpg-db", "cnpg-shared-pg-1", "w1", "primary", corev1.PodRunning)

		cs := fake.NewSimpleClientset(w1, w2, w3, w4, primaryPod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewNodeHangCheck(p)
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("NodeOverloaded on CNPG primary worker must pass without cordoning: %+v", res)
		}
		got1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if got1.Spec.Unschedulable {
			t.Fatal("CNPG primary worker stayed cordoned for NodeOverloaded")
		}
		if _, ok := got1.Annotations[nodeHangPreCordonAnno]; ok {
			t.Fatal("CNPG primary worker kept stale precordon stamp after auto-uncordon")
		}

		// Subsequent sweep must not re-cordon w1.
		res = probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("subsequent sweep on CNPG primary worker must pass: %+v", res)
		}
		got1, _ = cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if got1.Spec.Unschedulable {
			t.Fatal("CNPG primary worker was re-cordoned for NodeOverloaded")
		}
	})

	t.Run("CNPG replica and terminal primary pods do not suppress NodeOverloaded cordon", func(t *testing.T) {
		w1 := probetest.ReadyWorkerNode("w1", nodecond.NodeOverloaded, 20*time.Minute, false)
		w2 := probetest.ReadyWorkerNode("w2", "", 0, false)
		w3 := probetest.ReadyWorkerNode("w3", "", 0, false)
		w4 := probetest.ReadyWorkerNode("w4", "", 0, false)
		replicaPod := makeCNPGPod("cnpg-db", "cnpg-shared-pg-2", "w1", "replica", corev1.PodRunning)
		succeededPrimary := makeCNPGPod("cnpg-db", "cnpg-shared-pg-old", "w1", "primary", corev1.PodSucceeded)

		cs := fake.NewSimpleClientset(w1, w2, w3, w4, replicaPod, succeededPrimary)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
		if res.Pass {
			t.Fatal("overloaded worker with only CNPG replica / terminal pod must fail check")
		}
		got1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if !got1.Spec.Unschedulable {
			t.Fatal("overloaded worker with only CNPG replica / terminal pod was not cordoned")
		}
	})

	t.Run("CNPG primary worker with real hang latch still cordons", func(t *testing.T) {
		now := time.Now()
		w1 := probetest.ReadyWorkerNode("w1", nodecond.NodeOverloaded, 20*time.Minute, false)
		w1.Status.Conditions = append(w1.Status.Conditions, corev1.NodeCondition{
			Type:               corev1.NodeConditionType(nodecond.KubeletPLEGUnhealthy),
			Status:             corev1.ConditionTrue,
			LastTransitionTime: metav1.NewTime(now.Add(-5 * time.Minute)),
			LastHeartbeatTime:  metav1.NewTime(now),
		})
		w2 := probetest.ReadyWorkerNode("w2", "", 0, false)
		w3 := probetest.ReadyWorkerNode("w3", "", 0, false)
		w4 := probetest.ReadyWorkerNode("w4", "", 0, false)
		primaryPod := makeCNPGPod("cnpg-db", "cnpg-shared-pg-1", "w1", "primary", corev1.PodRunning)

		cs := fake.NewSimpleClientset(w1, w2, w3, w4, primaryPod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
		if res.Pass {
			t.Fatal("CNPG primary worker with KubeletPLEGUnhealthy must fail check")
		}
		got1, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if !got1.Spec.Unschedulable {
			t.Fatal("CNPG primary worker with KubeletPLEGUnhealthy was not cordoned")
		}
	})

	t.Run("pod list failure fails closed on NodeOverloaded cordon without lifting existing cordon or blocking real latches", func(t *testing.T) {
		now := time.Now()
		wHeld := probetest.ReadyWorkerNode("w1", nodecond.NodeOverloaded, 20*time.Minute, true)
		wHeld.Annotations = map[string]string{nodeHangPreCordonAnno: nodeHangPreCordonValue}
		wOv := probetest.ReadyWorkerNode("w2", nodecond.NodeOverloaded, 20*time.Minute, false)
		wHang := probetest.ReadyWorkerNode("w3", nodecond.KubeletPLEGUnhealthy, 5*time.Minute, false)
		wHang.Status.Conditions[len(wHang.Status.Conditions)-1].LastHeartbeatTime = metav1.NewTime(now)
		w4 := probetest.ReadyWorkerNode("w4", "", 0, false)
		w5 := probetest.ReadyWorkerNode("w5", "", 0, false)
		w6 := probetest.ReadyWorkerNode("w6", "", 0, false)

		cs := fake.NewSimpleClientset(wHeld, wOv, wHang, w4, w5, w6)
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver timeout")
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
		if res.Pass {
			t.Fatal("real hang latch w3 must still fail check when pod list fails")
		}
		gotHeld, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
		if !gotHeld.Spec.Unschedulable {
			t.Fatal("existing NodeOverloaded precordon on w1 must stay held when pod list fails")
		}
		gotOv, _ := cs.CoreV1().Nodes().Get(t.Context(), "w2", metav1.GetOptions{})
		if gotOv.Spec.Unschedulable {
			t.Fatal("new NodeOverloaded cordon on w2 must be deferred when pod list fails")
		}
		gotHang, _ := cs.CoreV1().Nodes().Get(t.Context(), "w3", metav1.GetOptions{})
		if !gotHang.Spec.Unschedulable {
			t.Fatal("real hang latch on w3 must still cordon when pod list fails")
		}
	})
}

// Fleet-wide StorageFabricDegraded (>=2 workers and >=50% of workers) skips
// cordoning and auto-uncordons a worker previously precordoned solely for
// StorageFabricDegraded so a shared SAN outage cannot cordon the whole cluster.
func TestNodeHangFleetWideStorageFabricGuard(t *testing.T) {
	condSF := corev1.NodeConditionType(nodecond.StorageFabricDegraded)
	w1 := probetest.ReadyWorkerNode("w1", condSF, 10*time.Minute, true)
	w1.Annotations = map[string]string{nodeHangPreCordonAnno: nodeHangPreCordonValue}
	w2 := probetest.ReadyWorkerNode("w2", condSF, 10*time.Minute, false)
	w3 := probetest.ReadyWorkerNode("w3", "", 0, false)

	cs := fake.NewSimpleClientset(w1, w2, w3)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if !res.Pass {
		t.Fatalf("fleet-wide StorageFabricDegraded with no other hang latch must pass: %+v", res)
	}
	for _, name := range []string{"w1", "w2"} {
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		if n.Spec.Unschedulable {
			t.Fatalf("worker %s stayed unschedulable under fleet-wide SAN outage", name)
		}
	}
}

// Single-worker cluster (workers <= 1) skips StorageFabricDegraded precordoning.
func TestNodeHangSingleWorkerStorageFabricGuard(t *testing.T) {
	condSF := corev1.NodeConditionType(nodecond.StorageFabricDegraded)
	w1 := probetest.ReadyWorkerNode("w1", condSF, 10*time.Minute, false)
	cs := fake.NewSimpleClientset(w1)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if !res.Pass {
		t.Fatalf("single-worker StorageFabricDegraded must pass without cordoning: %+v", res)
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if got.Spec.Unschedulable {
		t.Fatal("single-worker fleet must not cordon on StorageFabricDegraded")
	}
}
