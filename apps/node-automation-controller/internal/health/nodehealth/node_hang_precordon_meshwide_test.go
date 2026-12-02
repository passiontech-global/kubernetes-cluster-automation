// node_hang_precordon_meshwide_test.go — coverage for the mesh-wide
// NebulaIsolated abort guard in node-hang-precordon.
package nodehealth

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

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
	p := testProberDyn(cs, probetest.OpDyn())
	res := probetest.MustCheck[*nodeHangCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("single NebulaIsolated worker must fail check")
	}
	n1, _ := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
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
	p := testProberDyn(cs, probetest.OpDyn())
	res := probetest.MustCheck[*nodeHangCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if !res.Pass {
		t.Fatalf("mesh-wide NebulaIsolated with no other hang latch must pass: %+v", res)
	}
	for _, name := range []string{"w1", "w2", "w3"} {
		n, _ := cs.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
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
	p := testProberDyn(cs, probetest.OpDyn())
	res := probetest.MustCheck[*nodeHangCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("worker with KubeletPLEGUnhealthy must fail even under mesh-wide NebulaIsolated")
	}
	n1, _ := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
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
	p := testProberDyn(cs, probetest.OpDyn())
	res := probetest.MustCheck[*nodeHangCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if !res.Pass {
		t.Fatalf("fleet-wide NodeOverloaded with no other hang latch must pass: %+v", res)
	}
	for _, name := range []string{"w1", "w2"} {
		n, _ := cs.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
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
	p := testProberDyn(cs, probetest.OpDyn())
	res := probetest.MustCheck[*nodeHangCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("worker with KubeletPLEGUnhealthy must fail even under fleet-wide NodeOverloaded")
	}
	n1, _ := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
	if !n1.Spec.Unschedulable {
		t.Fatal("worker with KubeletPLEGUnhealthy was not cordoned")
	}
	n2, _ := cs.CoreV1().Nodes().Get(ctx, "w2", metav1.GetOptions{})
	if n2.Spec.Unschedulable {
		t.Fatal("worker with only fleet-wide NodeOverloaded must not be cordoned")
	}
}

// On <=2-worker clusters (e.g. cicd), NodeOverloaded never hard-cordons and
// auto-uncordons any stale NodeOverloaded precordon so a 2-node cluster cannot
// ping-pong or strand LocalPV workloads while the second worker oscillates.
func TestNodeHangSmallFleetNodeOverloadedSkipsCordonAndAutoUncordons(t *testing.T) {
	w1 := probetest.ReadyWorkerNode("vmi3792546", nodecond.NodeOverloaded, 20*time.Minute, true)
	w1.Annotations = map[string]string{nodeHangPreCordonAnno: nodeHangPreCordonValue}
	w2 := probetest.ReadyWorkerNode("vmi3507437", "", 0, false)

	cs := fake.NewSimpleClientset(w1, w2)
	p := testProberDyn(cs, probetest.OpDyn())
	res := probetest.MustCheck[*nodeHangCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if !res.Pass {
		t.Fatalf("small-fleet NodeOverloaded must pass without hard-cordoning: %+v", res)
	}
	got1, _ := cs.CoreV1().Nodes().Get(ctx, "vmi3792546", metav1.GetOptions{})
	if got1.Spec.Unschedulable {
		t.Fatal("vmi3792546 stayed cordoned on <=2-worker fleet under NodeOverloaded")
	}
	if _, ok := got1.Annotations[nodeHangPreCordonAnno]; ok {
		t.Fatal("vmi3792546 kept stale precordon stamp after auto-uncordon")
	}

	// Subsequent sweep with vmi3507437 still healthy must NOT re-cordon vmi3792546.
	res = probetest.MustCheck[*nodeHangCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if !res.Pass {
		t.Fatalf("subsequent small-fleet NodeOverloaded sweep must pass: %+v", res)
	}
	got1, _ = cs.CoreV1().Nodes().Get(ctx, "vmi3792546", metav1.GetOptions{})
	if got1.Spec.Unschedulable {
		t.Fatal("vmi3792546 was re-cordoned on <=2-worker fleet")
	}
}

// On <=2-worker clusters, a real pre-reboot hang latch (e.g. KubeletPLEGUnhealthy)
// still cordons 1/2 workers via the cordoned==0 ratio-cap exemption.
func TestNodeHangSmallFleetRealLatchStillCordons(t *testing.T) {
	now := time.Now()
	w1 := probetest.ReadyWorkerNode("vmi3792546", nodecond.NodeOverloaded, 20*time.Minute, false)
	w1.Status.Conditions = append(w1.Status.Conditions, corev1.NodeCondition{
		Type:               corev1.NodeConditionType(nodecond.KubeletPLEGUnhealthy),
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(now.Add(-5 * time.Minute)),
		LastHeartbeatTime:  metav1.NewTime(now),
	})
	w2 := probetest.ReadyWorkerNode("vmi3507437", "", 0, false)

	cs := fake.NewSimpleClientset(w1, w2)
	p := testProberDyn(cs, probetest.OpDyn())
	res := probetest.MustCheck[*nodeHangCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("small-fleet worker with KubeletPLEGUnhealthy must fail check")
	}
	got1, _ := cs.CoreV1().Nodes().Get(ctx, "vmi3792546", metav1.GetOptions{})
	if !got1.Spec.Unschedulable {
		t.Fatal("small-fleet worker with KubeletPLEGUnhealthy was not cordoned")
	}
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
	p := testProberDyn(cs, probetest.OpDyn())
	res := probetest.MustCheck[*nodeHangCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if !res.Pass {
		t.Fatalf("fleet-wide StorageFabricDegraded with no other hang latch must pass: %+v", res)
	}
	for _, name := range []string{"w1", "w2"} {
		n, _ := cs.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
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
	p := testProberDyn(cs, probetest.OpDyn())
	res := probetest.MustCheck[*nodeHangCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if !res.Pass {
		t.Fatalf("single-worker StorageFabricDegraded must pass without cordoning: %+v", res)
	}
	got, _ := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
	if got.Spec.Unschedulable {
		t.Fatal("single-worker fleet must not cordon on StorageFabricDegraded")
	}
}
