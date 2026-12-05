// node_hang_precordon_p2_test.go — tests for Wave 6 P2-1
// XFSFragmentationPressure (15m fuse) and P1-1 KubeletCheckpointMismatch
// (5m fuse) wiring in node-hang-precordon: fuse thresholds, heartbeat
// freshness, 35% fleet cap, dry-run/local-remediation yield, and
// auto-uncordon on recovery.
package hang

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestNodeHangPrecordonXFSFragmentationAndCheckpointMismatch(t *testing.T) {
	t.Run("XFSFragmentationPressure respects 15m fuse and auto-uncordons", func(t *testing.T) {
		base := time.Now()

		// Under 15m fuse (14m): must NOT cordon.
		wFresh := probetest.ReadyWorkerNode("w-xfs", condXFSFragmentationPressure, 14*time.Minute, false)
		w2 := probetest.ReadyWorkerNode("w2", "", 0, false)
		w3 := probetest.ReadyWorkerNode("w3", "", 0, false)
		cs := fake.NewSimpleClientset(wFresh, w2, w3)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)
		chk := NewNodeHangCheck(p)

		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("XFSFragmentationPressure at 14m (<15m fuse) must pass, got %+v", res)
		}
		got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-xfs", metav1.GetOptions{})
		if got.Spec.Unschedulable {
			t.Fatal("XFSFragmentationPressure cordoned before 15m fuse elapsed")
		}

		// Past 15m fuse (16m) with fresh heartbeat: MUST cordon + stamp.
		probetest.FreezeNow(p, base.Add(2*time.Minute))
		// Keep heartbeat fresh relative to base+2m.
		for i := range got.Status.Conditions {
			if got.Status.Conditions[i].Type == condXFSFragmentationPressure {
				got.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(base.Add(2 * time.Minute))
			}
		}
		_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), got, metav1.UpdateOptions{})
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("XFSFragmentationPressure >=15m must fail check")
		}
		got, _ = cs.CoreV1().Nodes().Get(t.Context(), "w-xfs", metav1.GetOptions{})
		if !got.Spec.Unschedulable || got.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
			t.Fatalf("expected w-xfs cordoned and stamped, unsched=%v anno=%q",
				got.Spec.Unschedulable, got.Annotations[nodeHangPreCordonAnno])
		}

		// Recovery: condition clears -> auto-uncordon lifts cordon and stamp.
		got.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
		_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), got, metav1.UpdateOptions{})
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("cleared XFSFragmentationPressure must pass: %+v", res)
		}
		gotAfter, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-xfs", metav1.GetOptions{})
		if gotAfter.Spec.Unschedulable {
			t.Fatal("w-xfs remained cordoned after XFSFragmentationPressure cleared")
		}
		if _, has := gotAfter.Annotations[nodeHangPreCordonAnno]; has {
			t.Fatal("precordon annotation not cleared on uncordon")
		}
	})

	t.Run("KubeletCheckpointMismatch respects 5m fuse and auto-uncordons", func(t *testing.T) {
		base := time.Now()

		// Under 5m fuse (4m): must NOT cordon.
		w1 := probetest.ReadyWorkerNode("w-ckpt", condKubeletCheckpointMismatch, 4*time.Minute, false)
		w2 := probetest.ReadyWorkerNode("w2", "", 0, false)
		w3 := probetest.ReadyWorkerNode("w3", "", 0, false)
		cs := fake.NewSimpleClientset(w1, w2, w3)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)
		chk := NewNodeHangCheck(p)

		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("KubeletCheckpointMismatch at 4m (<5m fuse) must pass, got %+v", res)
		}
		got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-ckpt", metav1.GetOptions{})
		if got.Spec.Unschedulable {
			t.Fatal("KubeletCheckpointMismatch cordoned before 5m fuse elapsed")
		}

		// Past 5m fuse (6m): MUST cordon + stamp.
		probetest.FreezeNow(p, base.Add(2*time.Minute))
		for i := range got.Status.Conditions {
			if got.Status.Conditions[i].Type == condKubeletCheckpointMismatch {
				got.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(base.Add(2 * time.Minute))
			}
		}
		_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), got, metav1.UpdateOptions{})
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("KubeletCheckpointMismatch >=5m must fail check")
		}
		got, _ = cs.CoreV1().Nodes().Get(t.Context(), "w-ckpt", metav1.GetOptions{})
		if !got.Spec.Unschedulable || got.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
			t.Fatalf("expected w-ckpt cordoned and stamped, unsched=%v anno=%q",
				got.Spec.Unschedulable, got.Annotations[nodeHangPreCordonAnno])
		}

		// Recovery clears cordon.
		got.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
		_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), got, metav1.UpdateOptions{})
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("cleared KubeletCheckpointMismatch must pass: %+v", res)
		}
		gotAfter, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-ckpt", metav1.GetOptions{})
		if gotAfter.Spec.Unschedulable {
			t.Fatal("w-ckpt remained cordoned after KubeletCheckpointMismatch cleared")
		}
	})

	t.Run("35pct fleet cap and dry-run block cordons for XFS and CheckpointMismatch", func(t *testing.T) {
		// 1 of 3 already cordoned -> 2/3 > 0.35 -> both w2 and w3 refused by fleet cap.
		w1 := probetest.ReadyWorkerNode("w1", "", 0, true)
		w2 := probetest.ReadyWorkerNode("w2", condXFSFragmentationPressure, 20*time.Minute, false)
		w3 := probetest.ReadyWorkerNode("w3", condKubeletCheckpointMismatch, 10*time.Minute, false)
		cs := fake.NewSimpleClientset(w1, w2, w3)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewNodeHangCheck(p)
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("expected check failure when workers carry fused conditions")
		}
		for _, name := range []string{"w2", "w3"} {
			n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
			if n.Spec.Unschedulable {
				t.Fatalf("fleet cap should prevent cordoning %s (1/3 already cordoned)", name)
			}
		}

		// Dry-run suppresses cordon patch even when under fleet cap.
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(false, map[string]bool{CheckNameNodeHang: true})
		wDry := probetest.ReadyWorkerNode("w-dry", condXFSFragmentationPressure, 20*time.Minute, false)
		csDry := fake.NewSimpleClientset(wDry, probetest.ReadyWorkerNode("w-ok1", "", 0, false), probetest.ReadyWorkerNode("w-ok2", "", 0, false))
		pDry := probetest.NewDeps(csDry, probetest.OpDyn())
		pDry.Policy = pol
		_ = probetest.Drive(t, t.Context(), pDry, NewNodeHangCheck(pDry))
		gotDry, _ := csDry.CoreV1().Nodes().Get(t.Context(), "w-dry", metav1.GetOptions{})
		if gotDry.Spec.Unschedulable {
			t.Fatal("dry-run must prevent precordon on XFSFragmentationPressure")
		}
	})

	t.Run("stale heartbeat does not cordon XFSFragmentationPressure or KubeletCheckpointMismatch", func(t *testing.T) {
		base := time.Now()
		staleNode := func(name string, cond corev1.NodeConditionType, age time.Duration) *corev1.Node {
			n := probetest.ReadyWorkerNode(name, cond, age, false)
			for i := range n.Status.Conditions {
				if n.Status.Conditions[i].Type == cond {
					n.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(base.Add(-nodeHangCondHeartbeatMaxAge - time.Minute))
				}
			}
			return n
		}
		w1 := staleNode("w-stale-xfs", condXFSFragmentationPressure, 20*time.Minute)
		w2 := staleNode("w-stale-ckpt", condKubeletCheckpointMismatch, 10*time.Minute)
		w3 := probetest.ReadyWorkerNode("w-ok", "", 0, false)
		cs := fake.NewSimpleClientset(w1, w2, w3)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)
		if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
			t.Fatalf("stale heartbeat latches must pass without cordoning: %+v", res)
		}
		for _, name := range []string{"w-stale-xfs", "w-stale-ckpt"} {
			n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
			if n.Spec.Unschedulable {
				t.Fatalf("stale heartbeat node %s must not be cordoned", name)
			}
		}
	})
}
