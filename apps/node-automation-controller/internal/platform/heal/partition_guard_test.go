package heal

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
)

func makePartitionWorker(name string, ready bool, conds ...corev1.NodeCondition) corev1.Node {
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	allConds := append([]corev1.NodeCondition{{Type: corev1.NodeReady, Status: status}}, conds...)
	return corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status:     corev1.NodeStatus{Conditions: allConds},
	}
}

func TestPartitionGuardNotReadyTripAndHysteresisClear(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	p := NewPolicy()
	p.ConfigureBudget(5, 5*time.Minute)
	p.ConfigurePartitionGuard(DefaultPartitionGuardConfig())

	var signals []PartitionGuardSignal
	p.SetPartitionGuardHook(func(sig PartitionGuardSignal) {
		signals = append(signals, sig)
	})

	// 10 workers + 3 control-plane + 1 virtual node (all Ready).
	nodes := make([]corev1.Node, 0, 14)
	for i := range 10 {
		nodes = append(nodes, makePartitionWorker(string(rune('a'+i)), true))
	}
	for i := range 3 {
		nodes = append(nodes, corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "cp-" + string(rune('0'+i)),
				Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""},
			},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}},
		})
	}
	nodes = append(nodes, corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "vk-0",
			Labels: map[string]string{"type": "virtual-kubelet"},
		},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}},
	})

	// Control-plane and virtual nodes must be excluded from the denominator.
	p.ObserveClusterNodes(nodes, now)
	if frozen, _ := p.PartitionFrozen(); frozen {
		t.Fatal("control-plane and virtual nodes must not trip partition guard")
	}

	// 2/10 (20%) transition to NotReady -> below 30% trip threshold.
	nodes[0] = makePartitionWorker("a", false)
	nodes[1] = makePartitionWorker("b", false)
	p.ObserveClusterNodes(nodes, now.Add(time.Minute))
	if frozen, _ := p.PartitionFrozen(); frozen {
		t.Fatal("20% NotReady must not trip 30% partition guard")
	}

	// 3rd worker (3/10 = 30%) transitions within 5m -> trips freeze!
	nodes[2] = makePartitionWorker("c", false)
	p.ObserveClusterNodes(nodes, now.Add(2*time.Minute))
	if frozen, reason := p.PartitionFrozen(); !frozen || reason != "not_ready" {
		t.Fatalf("PartitionFrozen = (%v, %q), want (true, not_ready)", frozen, reason)
	}
	if len(signals) != 1 || !signals[0].Frozen {
		t.Fatalf("signals = %+v, want 1 freeze trip", signals)
	}

	// Allowed must defer heals WITHOUT consuming budget tokens!
	dyn := testhelp.NewDynamicClient()
	proceed, unver := Allowed(t.Context(), logr.Discard(), GateOpts{
		Policy: p,
		CS:     fake.NewSimpleClientset(),
		Dyn:    dyn,
		Key:    "test-heal",
		Now:    now.Add(2 * time.Minute),
	})
	if proceed || unver {
		t.Fatalf("Allowed during partition freeze = (%v, %v), want (false, false)", proceed, unver)
	}

	// Even past the 5m transition window, if 20% (>=15% hysteresis clear) stay NotReady, stay frozen.
	nodes[0] = makePartitionWorker("a", true)
	p.ObserveClusterNodes(nodes, now.Add(10*time.Minute))
	if frozen, _ := p.PartitionFrozen(); !frozen {
		t.Fatal("20% still NotReady (>=15% clear threshold) should remain frozen")
	}

	// Drop to 1/10 (10% < 15%) -> hysteresis clears freeze!
	nodes[1] = makePartitionWorker("b", true)
	p.ObserveClusterNodes(nodes, now.Add(11*time.Minute))
	if frozen, _ := p.PartitionFrozen(); frozen {
		t.Fatal("10% NotReady (<15% clear threshold) should clear freeze")
	}
	if len(signals) != 2 || signals[1].Frozen {
		t.Fatalf("signals = %+v, want trip then clear", signals)
	}

	// All 5 budget tokens must still be intact because frozen Allowed calls didn't burn budget.
	for i := range 5 {
		ok, _ := Allowed(t.Context(), logr.Discard(), GateOpts{
			Policy: p,
			CS:     fake.NewSimpleClientset(),
			Dyn:    dyn,
			Key:    "after-clear",
			Now:    now.Add(11*time.Minute + time.Duration(i)*time.Second),
		})
		if !ok {
			t.Fatalf("post-clear grant %d denied — partition freeze burned budget tokens", i)
		}
	}
}

func TestPartitionGuardSharedConditionAndMinNodes(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	p := NewPolicy()
	p.ConfigurePartitionGuard(DefaultPartitionGuardConfig())

	// Single-worker fleet (< MinNodes=2) must never trip.
	single := []corev1.Node{makePartitionWorker("w0", true)}
	p.ObserveClusterNodes(single, now)
	single[0] = makePartitionWorker("w0", false)
	p.ObserveClusterNodes(single, now.Add(time.Minute))
	if frozen, _ := p.PartitionFrozen(); frozen {
		t.Fatal("single-worker fleet below MinNodes=2 must not trip")
	}

	// 4 workers: 2 assert NebulaIsolated=True within 5m (50% >= 30%) -> trip!
	fleet := []corev1.Node{
		makePartitionWorker("w0", true),
		makePartitionWorker("w1", true),
		makePartitionWorker("w2", true),
		makePartitionWorker("w3", true),
	}
	p.ObserveClusterNodes(fleet, now)
	cond := corev1.NodeCondition{Type: "NebulaIsolated", Status: corev1.ConditionTrue}
	fleet[0] = makePartitionWorker("w0", true, cond)
	fleet[1] = makePartitionWorker("w1", true, cond)
	p.ObserveClusterNodes(fleet, now.Add(2*time.Minute))
	if frozen, reason := p.PartitionFrozen(); !frozen || reason != "condition:NebulaIsolated" {
		t.Fatalf("PartitionFrozen = (%v, %q), want (true, condition:NebulaIsolated)", frozen, reason)
	}

	// Clear both -> 0% < 15% -> unfreezes.
	fleet[0] = makePartitionWorker("w0", true)
	fleet[1] = makePartitionWorker("w1", true)
	p.ObserveClusterNodes(fleet, now.Add(3*time.Minute))
	if frozen, _ := p.PartitionFrozen(); frozen {
		t.Fatal("expected partition freeze to clear after shared condition cleared")
	}
}
