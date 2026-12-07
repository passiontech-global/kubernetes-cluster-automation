package heal

import (
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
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

	// 10 workers + 3 control-plane (only 1/3 NotReady < majority) + 1 virtual node (NotReady).
	nodes := make([]corev1.Node, 0, 14)
	for i := range 10 {
		nodes = append(nodes, makePartitionWorker(string(rune('a'+i)), true))
	}
	for i := range 3 {
		cpStatus := corev1.ConditionTrue
		if i == 0 {
			cpStatus = corev1.ConditionFalse
		}
		nodes = append(nodes, corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "cp-" + string(rune('0'+i)),
				Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""},
			},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: cpStatus}}},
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

func TestPartitionGuardIgnoresPositiveAndLocalRemediationConditions(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()

	// Rollout of KernelReady=True, LocalRemediationInProgress=True, or CustomHealthy=True
	// on 100% of workers (both at cold-start and mid-stream) must NEVER trip frozen.
	g := NewPartitionGuard(DefaultPartitionGuardConfig())
	workers := []corev1.Node{
		makePartitionWorker("w0", true),
		makePartitionWorker("w1", true),
		makePartitionWorker("w2", true),
		makePartitionWorker("w3", true),
	}
	g.ObserveNodes(workers, now)

	benign := []corev1.NodeCondition{
		{Type: "KernelReady", Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(now.Add(time.Minute))},
		{Type: "CustomHealthy", Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(now.Add(time.Minute))},
		{Type: corev1.NodeConditionType(nodecond.CondLocalRemediation), Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(now.Add(time.Minute))},
	}
	for i := range workers {
		workers[i] = makePartitionWorker(workers[i].Name, true, benign...)
	}
	g.ObserveNodes(workers, now.Add(time.Minute))
	if frozen, reason := g.Status(); frozen {
		t.Fatalf("benign positive/L1 conditions tripped PartitionGuard (%q)", reason)
	}

	// Fault/pressure conditions MUST still trip the guard.
	for _, ct := range []corev1.NodeConditionType{
		corev1.NodeConditionType(nodecond.KernelDeadlock),
		corev1.NodeConditionType(nodecond.SpotTerminationPending),
		corev1.NodeConditionType(nodecond.HostNetworkProblems),
		corev1.NodeMemoryPressure,
	} {
		tg := NewPartitionGuard(DefaultPartitionGuardConfig())
		w := []corev1.Node{
			makePartitionWorker("w0", true),
			makePartitionWorker("w1", true),
			makePartitionWorker("w2", true),
			makePartitionWorker("w3", true),
		}
		tg.ObserveNodes(w, now)
		for i := range 2 {
			w[i] = makePartitionWorker(w[i].Name, true, corev1.NodeCondition{Type: ct, Status: corev1.ConditionTrue})
		}
		tg.ObserveNodes(w, now.Add(time.Minute))
		if frozen, reason := tg.Status(); !frozen || reason != "condition:"+string(ct) {
			t.Fatalf("fault condition %q: Status = (%v, %q), want (true, condition:%s)", ct, frozen, reason, ct)
		}
	}
}

func TestPartitionGuardSerializesConcurrentHookDelivery(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	g := NewPartitionGuard(DefaultPartitionGuardConfig())

	healthy := []corev1.Node{
		makePartitionWorker("w0", true),
		makePartitionWorker("w1", true),
		makePartitionWorker("w2", true),
	}
	down := []corev1.Node{
		makePartitionWorker("w0", false),
		makePartitionWorker("w1", false),
		makePartitionWorker("w2", true),
	}
	g.ObserveNodes(healthy, now)

	tripEntered := make(chan struct{})
	releaseTrip := make(chan struct{})
	var mu sync.Mutex
	var events []bool
	var observedFrozen []bool

	g.SetHook(func(sig PartitionGuardSignal) {
		mu.Lock()
		events = append(events, sig.Frozen)
		observedFrozen = append(observedFrozen, g.IsFrozen())
		mu.Unlock()
		if sig.Frozen {
			close(tripEntered)
			<-releaseTrip
		}
	})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		g.ObserveNodes(down, now.Add(time.Minute))
	}()

	<-tripEntered
	go func() {
		defer wg.Done()
		g.ObserveNodes(healthy, now.Add(2*time.Minute))
	}()

	// Give clear goroutine a chance to block on obsMu while trip hook is running.
	time.Sleep(15 * time.Millisecond)
	close(releaseTrip)
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 || !events[0] || events[1] {
		t.Fatalf("hook delivery sequence = %v, want [true false] in strict transition order", events)
	}
	if !observedFrozen[0] || observedFrozen[1] {
		t.Fatalf("IsFrozen observed inside hooks = %v, want [true false]", observedFrozen)
	}
}

func TestPartitionGuardCascadingClearReTripsWithoutUnfreezing(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	g := NewPartitionGuard(DefaultPartitionGuardConfig())
	var hooks []PartitionGuardSignal
	g.SetHook(func(sig PartitionGuardSignal) { hooks = append(hooks, sig) })

	workers := []corev1.Node{
		makePartitionWorker("w0", true),
		makePartitionWorker("w1", true),
		makePartitionWorker("w2", true),
		makePartitionWorker("w3", true),
	}
	g.ObserveNodes(workers, now)

	// Trip on MemoryPressure.
	for i := range 2 {
		workers[i] = makePartitionWorker(workers[i].Name, true, corev1.NodeCondition{
			Type: corev1.NodeMemoryPressure, Status: corev1.ConditionTrue,
			LastTransitionTime: metav1.NewTime(now.Add(time.Minute)),
		})
	}
	g.ObserveNodes(workers, now.Add(time.Minute))
	if frozen, reason := g.Status(); !frozen || reason != "condition:MemoryPressure" {
		t.Fatalf("Status = (%v, %q), want (true, condition:MemoryPressure)", frozen, reason)
	}

	// MemoryPressure clears while 2/4 workers simultaneously transition NotReady:
	// guard must stay frozen and transition directly to not_ready without unfreezing.
	for i := range 2 {
		workers[i] = makePartitionWorker(workers[i].Name, false)
	}
	g.ObserveNodes(workers, now.Add(2*time.Minute))
	if frozen, reason := g.Status(); !frozen || reason != "not_ready" {
		t.Fatalf("Status after cascade = (%v, %q), want (true, not_ready)", frozen, reason)
	}
	for _, h := range hooks {
		if !h.Frozen {
			t.Fatalf("unexpected unfreeze hook during cascading transition: %+v", hooks)
		}
	}
	if len(hooks) != 2 || hooks[1].Reason != "not_ready" {
		t.Fatalf("hooks = %+v, want [condition:MemoryPressure, not_ready]", hooks)
	}
}

func makePartitionCP(name string, ready bool, conds ...corev1.NodeCondition) corev1.Node {
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	allConds := append([]corev1.NodeCondition{{Type: corev1.NodeReady, Status: status}}, conds...)
	return corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""},
		},
		Status: corev1.NodeStatus{Conditions: allConds},
	}
}

func TestControlPlaneFreezeEtcdQuorumDegradedAndHysteresis(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	p := NewPolicy()
	p.ConfigurePartitionGuard(DefaultPartitionGuardConfig())

	nodes := []corev1.Node{
		makePartitionCP("cp-0", true),
		makePartitionCP("cp-1", true),
		makePartitionCP("cp-2", true),
		makePartitionWorker("w-0", true),
		makePartitionWorker("w-1", true),
		makePartitionWorker("w-2", true),
	}

	// Stale EtcdQuorumDegraded (>10m) must NOT trip.
	nodes[0] = makePartitionCP("cp-0", true, corev1.NodeCondition{
		Type:              corev1.NodeConditionType(nodecond.EtcdQuorumDegraded),
		Status:            corev1.ConditionTrue,
		LastHeartbeatTime: metav1.NewTime(now.Add(-11 * time.Minute)),
	})
	p.ObserveClusterNodes(nodes, now)
	if frozen, reason := p.PartitionFrozen(); frozen {
		t.Fatalf("stale EtcdQuorumDegraded must not trip, got (%v, %q)", frozen, reason)
	}

	// Fresh EtcdQuorumDegraded (<=10m) on ANY CP node trips immediately.
	nodes[0] = makePartitionCP("cp-0", true, corev1.NodeCondition{
		Type:              corev1.NodeConditionType(nodecond.EtcdQuorumDegraded),
		Status:            corev1.ConditionTrue,
		LastHeartbeatTime: metav1.NewTime(now.Add(-2 * time.Minute)),
	})
	p.ObserveClusterNodes(nodes, now)
	if frozen, reason := p.PartitionFrozen(); !frozen || reason != ReasonCPQuorumDegraded {
		t.Fatalf("fresh EtcdQuorumDegraded = (%v, %q), want (true, %q)", frozen, reason, ReasonCPQuorumDegraded)
	}

	// Recovery requires 2 consecutive clean sweeps AND >=3m elapsed.
	nodes[0] = makePartitionCP("cp-0", true)
	p.ObserveClusterNodes(nodes, now.Add(time.Minute)) // clean #1
	if frozen, _ := p.PartitionFrozen(); !frozen {
		t.Fatal("1 clean sweep must remain frozen (hysteresis)")
	}
	p.ObserveClusterNodes(nodes, now.Add(2*time.Minute)) // clean #2, only 1m since clean #1 (<3m)
	if frozen, _ := p.PartitionFrozen(); !frozen {
		t.Fatal("clean sweeps <3m apart must remain frozen")
	}
	p.ObserveClusterNodes(nodes, now.Add(4*time.Minute)) // clean #3, 3m since clean #1 -> clear!
	if frozen, reason := p.PartitionFrozen(); frozen {
		t.Fatalf("expected clear after >=2 clean sweeps and >=3m, still frozen (%q)", reason)
	}
}

func TestControlPlaneFreezeMajorityUnreadyKMSAndWatchCache(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	p := NewPolicy()
	p.ConfigurePartitionGuard(DefaultPartitionGuardConfig())

	nodes := []corev1.Node{
		makePartitionCP("cp-0", true),
		makePartitionCP("cp-1", true),
		makePartitionCP("cp-2", true),
		makePartitionWorker("w-0", true),
		makePartitionWorker("w-1", true),
	}
	p.ObserveClusterNodes(nodes, now)

	// 1/3 CP NotReady (< ceil(3/2)=2) must not trip.
	nodes[0] = makePartitionCP("cp-0", false)
	p.ObserveClusterNodes(nodes, now.Add(time.Minute))
	if frozen, reason := p.PartitionFrozen(); frozen {
		t.Fatalf("1/3 CP NotReady must not trip, got %q", reason)
	}

	// 2/3 CP degraded (1 NotReady + 1 fresh CondKMSv2Unhealthy) -> trips majority unready!
	nodes[1] = makePartitionCP("cp-1", true, corev1.NodeCondition{
		Type:              corev1.NodeConditionType(nodecond.CondKMSv2Unhealthy),
		Status:            corev1.ConditionTrue,
		LastHeartbeatTime: metav1.NewTime(now.Add(2 * time.Minute)),
	})
	p.ObserveClusterNodes(nodes, now.Add(2*time.Minute))
	if frozen, reason := p.PartitionFrozen(); !frozen || reason != ReasonCPMajorityUnready {
		t.Fatalf("2/3 CP degraded = (%v, %q), want (true, %q)", frozen, reason, ReasonCPMajorityUnready)
	}

	// Recover cp-0 & cp-1, then verify ApiserverWatchCacheWedged on 2/3 CPs also trips.
	nodes[0] = makePartitionCP("cp-0", true)
	nodes[1] = makePartitionCP("cp-1", true)
	p.ObserveClusterNodes(nodes, now.Add(3*time.Minute))
	p.ObserveClusterNodes(nodes, now.Add(6*time.Minute))
	if frozen, _ := p.PartitionFrozen(); frozen {
		t.Fatal("expected clear after 2 clean sweeps spanning 3m")
	}

	wc := corev1.NodeCondition{
		Type:              corev1.NodeConditionType(nodecond.ApiserverWatchCacheWedged),
		Status:            corev1.ConditionTrue,
		LastHeartbeatTime: metav1.NewTime(now.Add(7 * time.Minute)),
	}
	nodes[0] = makePartitionCP("cp-0", true, wc)
	nodes[1] = makePartitionCP("cp-1", true, wc)
	p.ObserveClusterNodes(nodes, now.Add(7*time.Minute))
	if frozen, reason := p.PartitionFrozen(); !frozen || reason != ReasonCPMajorityUnready {
		t.Fatalf("2/3 ApiserverWatchCacheWedged = (%v, %q), want (true, %q)", frozen, reason, ReasonCPMajorityUnready)
	}
}

func TestControlPlaneTripAndClearHysteresisTTLAndWorkerIsolation(t *testing.T) {
	t.Parallel()

	cur := time.Unix(1_700_000_000, 0).UTC()
	g := NewPartitionGuard(PartitionGuardConfig{
		Enabled:    true,
		TripRatio:  DefaultPartitionTripRatio,
		ClearRatio: DefaultPartitionClearRatio,
		Window:     DefaultPartitionWindow,
		MinNodes:   DefaultPartitionMinNodes,
		Now:        func() time.Time { return cur },
	})

	workers := []corev1.Node{
		makePartitionWorker("w-0", true),
		makePartitionWorker("w-1", true),
		makePartitionWorker("w-2", true),
	}
	g.ObserveNodes(workers, cur)

	// External CP trip freezes immediately.
	g.TripControlPlane("etcd_no_leader", 15*time.Minute, cur)
	if frozen, reason := g.Status(); !frozen || reason != "etcd_no_leader" {
		t.Fatalf("Status = (%v, %q), want (true, etcd_no_leader)", frozen, reason)
	}

	// Healthy worker sweeps must NOT clear an active CP trip.
	g.ObserveNodes(workers, cur.Add(time.Minute))
	if frozen, reason := g.Status(); !frozen || reason != "etcd_no_leader" {
		t.Fatalf("healthy workers cleared CP trip: (%v, %q)", frozen, reason)
	}

	// ClearControlPlane requires 2 clean sweeps AND >=3m.
	g.ClearControlPlane("etcd_no_leader", cur.Add(2*time.Minute)) // clean #1
	if frozen, _ := g.Status(); !frozen {
		t.Fatal("1st ClearControlPlane must stay frozen")
	}
	// Flapping re-trip resets clean streak!
	g.TripControlPlane("etcd_no_leader", 15*time.Minute, cur.Add(3*time.Minute))
	g.ClearControlPlane("etcd_no_leader", cur.Add(4*time.Minute)) // clean #1 again
	g.ClearControlPlane("etcd_no_leader", cur.Add(6*time.Minute)) // only 2m since 4m -> stay frozen
	if frozen, _ := g.Status(); !frozen {
		t.Fatal("expected hysteresis to stay frozen after re-trip reset streak")
	}
	g.ClearControlPlane("etcd_no_leader", cur.Add(7*time.Minute)) // 3m since 4m -> clear!
	if frozen, reason := g.Status(); frozen {
		t.Fatalf("expected ClearControlPlane to unfreeze after >=3m & >=2 sweeps, got %q", reason)
	}

	// TTL expiry clears stale trip if caller stops reporting.
	g.TripControlPlane("etcd_quorum_lost", 10*time.Minute, cur.Add(10*time.Minute))
	if frozen, _ := g.Status(); !frozen {
		t.Fatal("expected trip active before TTL")
	}
	cur = cur.Add(20 * time.Minute)
	if frozen, reason := g.Status(); frozen {
		t.Fatalf("expected TTL expiry to clear stale trip, still frozen (%q)", reason)
	}
}

func TestPartitionGuardIsFrozenAndStatusExpireWithNilNowAndDeliverClearHook(t *testing.T) {
	t.Parallel()

	// 1. Production config (Now == nil): expired cpTrip must expire on IsFrozen()/Status()
	//    and deliver the clear signal to hook outside the lock.
	gProd := NewPartitionGuard(PartitionGuardConfig{
		Enabled:    true,
		TripRatio:  DefaultPartitionTripRatio,
		ClearRatio: DefaultPartitionClearRatio,
		Window:     DefaultPartitionWindow,
		MinNodes:   DefaultPartitionMinNodes,
	})
	var signals []PartitionGuardSignal
	gProd.SetHook(func(sig PartitionGuardSignal) {
		signals = append(signals, sig)
		// Re-entrant read inside hook must NOT deadlock (no obsMu / mu held).
		_, _ = gProd.Status()
		_ = gProd.IsFrozen()
	})
	gProd.TripControlPlane("etcd_no_leader", 15*time.Millisecond, time.Now())
	time.Sleep(30 * time.Millisecond)
	if gProd.IsFrozen() {
		t.Fatal("expected expired CP trip to unfreeze on IsFrozen() even when Now == nil")
	}
	if len(signals) != 2 || !signals[0].Frozen || signals[1].Frozen {
		t.Fatalf("expected trip then clear signal on IsFrozen() expiry, got %+v", signals)
	}

	// 2. Status() expiry also delivers clear hook outside lock.
	cur := time.Unix(1_700_000_000, 0).UTC()
	gClock := NewPartitionGuard(PartitionGuardConfig{
		Enabled:    true,
		TripRatio:  DefaultPartitionTripRatio,
		ClearRatio: DefaultPartitionClearRatio,
		Window:     DefaultPartitionWindow,
		MinNodes:   DefaultPartitionMinNodes,
		Now:        func() time.Time { return cur },
	})
	var clockSignals []PartitionGuardSignal
	gClock.SetHook(func(sig PartitionGuardSignal) {
		_ = gClock.IsFrozen()
		clockSignals = append(clockSignals, sig)
	})
	gClock.TripControlPlane("apiserver_quorum", 10*time.Minute, cur)
	cur = cur.Add(15 * time.Minute)
	if frozen, reason := gClock.Status(); frozen || reason != "" {
		t.Fatalf("expected Status() to expire trip, got (%v, %q)", frozen, reason)
	}
	if len(clockSignals) != 2 || !clockSignals[0].Frozen || clockSignals[1].Frozen {
		t.Fatalf("expected trip then clear signal on Status() expiry, got %+v", clockSignals)
	}
}
