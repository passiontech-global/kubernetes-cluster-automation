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

func TestPartitionGuardConditionClearNotPinnedByPreExistingNotReady(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	p := NewPolicy()
	p.ConfigurePartitionGuard(DefaultPartitionGuardConfig())

	// 10 workers: 2 (20% >= 15% ClearRatio) are pre-existing NotReady from well
	// before the 5m Window, so cold-boot does not trip not_ready.
	oldNotReady := corev1.NodeCondition{
		Type:               corev1.NodeReady,
		Status:             corev1.ConditionFalse,
		LastTransitionTime: metav1.NewTime(now.Add(-2 * time.Hour)),
	}
	nodes := make([]corev1.Node, 10)
	for i := range 2 {
		nodes[i] = corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: string(rune('a' + i))},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{oldNotReady}},
		}
	}
	for i := 2; i < 10; i++ {
		nodes[i] = makePartitionWorker(string(rune('a'+i)), true)
	}
	p.ObserveClusterNodes(nodes, now)
	if frozen, _ := p.PartitionFrozen(); frozen {
		t.Fatal("pre-existing NotReady outside window must not trip partition guard")
	}

	// 3 healthy workers transiently assert NebulaIsolated inside window (30% >= TripRatio).
	cond := corev1.NodeCondition{Type: "NebulaIsolated", Status: corev1.ConditionTrue}
	for i := 2; i < 5; i++ {
		nodes[i] = makePartitionWorker(string(rune('a'+i)), true, cond)
	}
	p.ObserveClusterNodes(nodes, now.Add(time.Minute))
	if frozen, reason := p.PartitionFrozen(); !frozen || reason != "condition:NebulaIsolated" {
		t.Fatalf("PartitionFrozen = (%v, %q), want (true, condition:NebulaIsolated)", frozen, reason)
	}

	// NebulaIsolated clears completely (0% < 15%) while the 2 unrelated pre-existing
	// NotReady workers remain NotReady -> guard MUST unfreeze!
	for i := 2; i < 5; i++ {
		nodes[i] = makePartitionWorker(string(rune('a'+i)), true)
	}
	p.ObserveClusterNodes(nodes, now.Add(2*time.Minute))
	if frozen, reason := p.PartitionFrozen(); frozen {
		t.Fatalf("expected condition:NebulaIsolated freeze to clear despite unrelated pre-existing NotReady workers, still frozen (%q)", reason)
	}
}

func TestPartitionGuardRequiresMinAffectedNodesAndSkipPartitionGuardGate(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()

	// 3-worker cluster: 1 worker down (33.3% >= 30%) must NOT freeze because affected=1 < MinNodes=2.
	p3 := NewPolicy()
	p3.ConfigurePartitionGuard(DefaultPartitionGuardConfig())
	three := []corev1.Node{
		makePartitionWorker("w0", true),
		makePartitionWorker("w1", true),
		makePartitionWorker("w2", true),
	}
	p3.ObserveClusterNodes(three, now)
	three[0] = makePartitionWorker("w0", false)
	p3.ObserveClusterNodes(three, now.Add(time.Minute))
	if frozen, reason := p3.PartitionFrozen(); frozen {
		t.Fatalf("1/3 worker down (affected=1 < MinNodes=2) must not freeze, got %q", reason)
	}

	// 2nd worker down (affected=2 >= 2, 66.7% >= 30%) -> freezes!
	three[1] = makePartitionWorker("w1", false)
	p3.ObserveClusterNodes(three, now.Add(2*time.Minute))
	if frozen, reason := p3.PartitionFrozen(); !frozen || reason != "not_ready" {
		t.Fatalf("2/3 workers down must freeze, got (%v, %q)", frozen, reason)
	}

	// 2-worker cluster: 1 worker down (50% >= 30%) must NOT freeze; 2/2 DOES freeze.
	p2 := NewPolicy()
	p2.ConfigurePartitionGuard(DefaultPartitionGuardConfig())
	two := []corev1.Node{makePartitionWorker("w0", true), makePartitionWorker("w1", true)}
	p2.ObserveClusterNodes(two, now)
	two[0] = makePartitionWorker("w0", false)
	p2.ObserveClusterNodes(two, now.Add(time.Minute))
	if frozen, _ := p2.PartitionFrozen(); frozen {
		t.Fatal("1/2 worker down (affected=1 < MinNodes=2) must not freeze")
	}

	// Allowed blocks when frozen by default, but allows when SkipPartitionGuard=true.
	cs := fake.NewSimpleClientset()
	dyn := testhelp.NewDynamicClient()
	if ok, unver := Allowed(t.Context(), logr.Discard(), GateOpts{
		Policy: p3, CS: cs, Dyn: dyn, Key: "normal-heal", Now: now.Add(2 * time.Minute),
	}); ok || unver {
		t.Fatalf("normal Allowed during freeze = (%v, %v), want (false, false)", ok, unver)
	}
	if ok, unver := Allowed(t.Context(), logr.Discard(), GateOpts{
		Policy: p3, CS: cs, Dyn: dyn, Key: "emergency-recovery", Now: now.Add(2 * time.Minute), SkipPartitionGuard: true,
	}); !ok || unver {
		t.Fatalf("SkipPartitionGuard=true Allowed during freeze = (%v, %v), want (true, false)", ok, unver)
	}
}
