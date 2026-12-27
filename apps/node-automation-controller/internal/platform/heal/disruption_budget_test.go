package heal

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
)

func TestGlobalDisruptionBudgetObserveOnlyAndEnforceAndTier0Exempt(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	// 1. Default observe-only: records trip & invokes hook, still allows mutation.
	polObs := NewPolicy()
	cfg := DefaultGlobalDisruptionBudgetConfig()
	cfg.MaxMutations = 3
	cfg.Enforce = false
	polObs.ConfigureGlobalDisruptionBudget(cfg)

	var trips int
	var clears int
	polObs.SetGlobalDisruptionBudgetHook(func(sig GlobalDisruptionBudgetSignal) {
		if sig.Exhausted {
			trips++
		} else {
			clears++
		}
	})

	ctx := WithModule(t.Context(), "test-mod")
	for i := range 3 {
		allow, rec := polObs.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "test-mod", "ns/p", now.Add(time.Duration(i)*time.Second))
		if !allow || !rec {
			t.Fatalf("mutation %d unexpectedly (%v, %v) in observe-only", i, allow, rec)
		}
	}
	// 4th mutation exceeds cap 3 -> trips hook, still allows because Enforce=false, recorded=false.
	if allow, rec := polObs.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "test-mod", "ns/p4", now.Add(4*time.Second)); !allow || rec {
		t.Fatalf("observe-only exhausted = (%v, %v), want (true, false)", allow, rec)
	}
	if trips != 1 {
		t.Fatalf("expected 1 trip signal, got %d", trips)
	}
	if exhausted, _ := polObs.GlobalDisruptionBudgetStatus(now.Add(5 * time.Second)); !exhausted {
		t.Fatal("expected budget status exhausted during cool-off")
	}
	// After 15m cool-off -> clears!
	if exhausted, _ := polObs.GlobalDisruptionBudgetStatus(now.Add(16 * time.Minute)); exhausted {
		t.Fatal("expected budget status cleared after cool-off")
	}
	if clears != 1 {
		t.Fatalf("expected 1 clear signal, got %d", clears)
	}

	// 2. Enforce mode: blocks Tier-1/2 on budget exhaustion, exempts Tier-0 emergency!
	polEnf := NewPolicy()
	cfgEnf := DefaultGlobalDisruptionBudgetConfig()
	cfgEnf.MaxMutations = 2
	cfgEnf.Enforce = true
	polEnf.ConfigureGlobalDisruptionBudget(cfgEnf)

	if allow, rec := polEnf.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "m", "t1", now); !allow || !rec {
		t.Fatalf("1st mutation = (%v, %v), want (true, true)", allow, rec)
	}
	if allow, rec := polEnf.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "m", "t2", now.Add(time.Second)); !allow || !rec {
		t.Fatalf("2nd mutation = (%v, %v), want (true, true)", allow, rec)
	}
	if allow, rec := polEnf.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "m", "t3", now.Add(2*time.Second)); allow || rec {
		t.Fatalf("3rd Tier-1/2 mutation = (%v, %v), want (false, false)", allow, rec)
	}
	// Tier-0 emergency bypasses the disruption budget even while exhausted (recorded=false).
	if allow, rec := polEnf.CheckGlobalDisruptionBudget(WithTier0Emergency(ctx), DisruptionKindWorkload, "webhook-breaker", "wh", now.Add(3*time.Second)); !allow || rec {
		t.Fatalf("Tier-0 emergency mutation = (%v, %v), want (true, false)", allow, rec)
	}

	// 3. Cordon budget = max(2, 5% Ready workers): 60 ready workers => 3 cordons allowed.
	polCordon := NewPolicy()
	cfgCordon := DefaultGlobalDisruptionBudgetConfig()
	cfgCordon.Enforce = true
	polCordon.ConfigureGlobalDisruptionBudget(cfgCordon)
	nodes := make([]corev1.Node, 60)
	for i := range nodes {
		nodes[i] = corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w-" + string(rune('a'+i%26)) + string(rune('0'+i/26))},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		}
	}
	polCordon.ObserveClusterNodes(nodes, now)
	for i := range 3 {
		if allow, rec := polCordon.CheckGlobalDisruptionBudget(ctx, DisruptionKindNodeCordon, "m", "w", now.Add(time.Duration(i)*time.Second)); !allow || !rec {
			t.Fatalf("cordon %d of 3 (5%% of 60) = (%v, %v), want (true, true)", i+1, allow, rec)
		}
	}
	if allow, rec := polCordon.CheckGlobalDisruptionBudget(ctx, DisruptionKindNodeCordon, "m", "w4", now.Add(4*time.Second)); allow || rec {
		t.Fatalf("4th cordon = (%v, %v), want (false, false)", allow, rec)
	}
}

func TestCrossControllerManagedFieldsRevertWar(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	pol := NewPolicy()
	cfg := DefaultGlobalDisruptionBudgetConfig()
	cfg.Enforce = true
	pol.ConfigureGlobalDisruptionBudget(cfg)

	var seenMgr string
	pol.SetCrossControllerOscillationHook(func(sig CrossControllerOscillationSignal) {
		seenMgr = sig.Manager
	})

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "api",
			UID:       "uid-api-1",
		},
	}
	pol.RecordDisruptionObjectMutation(dep, "deployment/apps/api", now)

	// External controller (karpenter / kustomize-controller) writes 2m AFTER our mutation.
	revertTime := metav1.NewTime(now.Add(2 * time.Minute))
	dep.ManagedFields = []metav1.ManagedFieldsEntry{
		{Manager: "kustomize-controller", Time: &revertTime},
	}

	if pol.CheckExternalRevertWar(WithModule(t.Context(), "test-mod"), nil, dep, "deployment/apps/api", now.Add(3*time.Minute)) {
		t.Fatal("expected revert war to be blocked in enforce mode")
	}
	if seenMgr != "kustomize-controller" {
		t.Fatalf("oscillation hook manager = %q, want kustomize-controller", seenMgr)
	}
	// Tier-0 emergency breaker is exempt from managedFields revert-war blocking.
	if !pol.CheckExternalRevertWar(WithTier0Emergency(WithModule(t.Context(), "webhook-breaker")), nil, dep, "deployment/apps/api", now.Add(3*time.Minute)) {
		t.Fatal("Tier-0 emergency breaker must bypass CheckExternalRevertWar")
	}
}

func TestGlobalDisruptionBudgetDryRunSkipRefundAndActionClassification(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	cs := fake.NewClientset()
	dyn := testhelp.NewDynamicClient()

	// 1. Dry-run context (-mode=auditor / module dry-run) must NEVER record hits or trip budget.
	polDry := NewPolicy()
	cfgDry := DefaultGlobalDisruptionBudgetConfig()
	cfgDry.MaxMutations = 2
	cfgDry.Enforce = false
	polDry.ConfigureGlobalDisruptionBudget(cfgDry)
	polDry.ConfigureDryRun(true, nil)
	var dryTrips int
	polDry.SetGlobalDisruptionBudgetHook(func(sig GlobalDisruptionBudgetSignal) {
		if sig.Exhausted {
			dryTrips++
		}
	})
	dryCtx := WithModule(t.Context(), "test-mod")
	for i := range 5 {
		if allow, rec := polDry.CheckGlobalDisruptionBudget(dryCtx, DisruptionKindWorkload, "test-mod", fmt.Sprintf("ns/p-%d", i), now.Add(time.Duration(i)*time.Second)); !allow || rec {
			t.Fatalf("dry-run CheckGlobalDisruptionBudget = (%v, %v) at %d, want (true, false)", allow, rec, i)
		}
	}
	if dryTrips != 0 {
		t.Fatalf("dry-run caused %d false global disruption budget trips, want 0", dryTrips)
	}

	// 2. RefundGrant + refundMutationGrants on 403/404/409/dry-run prevent budget leaks.
	polRef := NewPolicy()
	cfgRef := DefaultGlobalDisruptionBudgetConfig()
	cfgRef.MaxMutations = 2
	cfgRef.Enforce = true
	polRef.ConfigureGlobalDisruptionBudget(cfgRef)
	polRef.ConfigureBudget(2, 5*time.Minute)

	ctx := WithPolicy(WithModule(t.Context(), "test-mod"), polRef)
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-0", UID: "u1"}}
	for i := range 5 {
		ts := now.Add(time.Duration(i) * time.Second)
		proceed, unver := Allowed(ctx, logr.Discard(), GateOpts{
			CS:     cs,
			Dyn:    dyn,
			Key:    fmt.Sprintf("k-%d", i),
			Action: "patch-pod",
			Now:    ts,
			Policy: polRef,
		})
		if !proceed || unver {
			t.Fatalf("Allowed(%d) = (%v,%v), want (true,false) — prior 403s must have refunded", i, proceed, unver)
		}
		executed, err := PatchObject(ctx, MutationOpts{
			CS:            cs,
			Obj:           pod,
			Action:        "patch-pod",
			Now:           ts,
			BudgetGranted: true,
			Policy:        polRef,
		}, func(context.Context) error {
			return apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, pod.Name, errors.New("rbac"))
		})
		if executed || !apierrors.IsForbidden(err) {
			t.Fatalf("PatchObject(%d) = (%v,%v), want (false, Forbidden)", i, executed, err)
		}
	}

	// 3. Recovery uncordons/untaints and node label patches must NOT consume DisruptionKindNodeCordon.
	polNode := NewPolicy()
	cfgNode := DefaultGlobalDisruptionBudgetConfig()
	cfgNode.Enforce = true
	cfgNode.MinCordonFloor = 2
	polNode.ConfigureGlobalDisruptionBudget(cfgNode)
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w-1", UID: "n1"}}
	nodeCtx := WithPolicy(WithModule(t.Context(), "node-mod"), polNode)
	for i, act := range []string{"node-hang-uncordon", "untaint-recovered-node", "patch-node-label", "uncordon-cilium-dataplane-gray-failure"} {
		proceed, _ := Allowed(nodeCtx, logr.Discard(), GateOpts{
			CS:     cs,
			Dyn:    dyn,
			Obj:    node,
			Key:    fmt.Sprintf("rec-%d", i),
			Action: act,
			Now:    now.Add(time.Duration(i) * time.Second),
			Policy: polNode,
		})
		if !proceed {
			t.Fatalf("recovery/label action %q unexpectedly blocked", act)
		}
	}
	// Cordon budget must still have full capacity (2 cordons allowed, 3rd blocked).
	for i := range 2 {
		executed, err := PatchObject(nodeCtx, MutationOpts{
			CS:             cs,
			Obj:            node,
			Action:         "reboot-orchestrator-cordon-lock",
			Now:            now.Add(time.Duration(10+i) * time.Second),
			DisruptionKind: DisruptionKindNodeCordon,
			Policy:         polNode,
		}, func(context.Context) error { return nil })
		if !executed || err != nil {
			t.Fatalf("direct cordon %d = (%v,%v), want (true,nil)", i+1, executed, err)
		}
	}
	executed, err := PatchObject(nodeCtx, MutationOpts{
		CS:             cs,
		Obj:            node,
		Action:         "node-hang-precordon",
		Now:            now.Add(15 * time.Second),
		DisruptionKind: DisruptionKindNodeCordon,
		Policy:         polNode,
	}, func(context.Context) error { return nil })
	if executed || err != nil {
		t.Fatalf("3rd direct cordon = (%v,%v), want blocked (false,nil)", executed, err)
	}

	// 4. lastMutatedAt hard-cap bounds memory under >maxTrackedRevertObjects flood.
	polCap := NewPolicy()
	polCap.ConfigureGlobalDisruptionBudget(DefaultGlobalDisruptionBudgetConfig())
	for i := range maxTrackedRevertObjects + 250 {
		o := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: fmt.Sprintf("cm-%d", i)}}
		polCap.RecordDisruptionObjectMutation(o, fmt.Sprintf("cm-%d", i), now.Add(time.Duration(i)*time.Millisecond))
	}
	dg := polCap.disruption.Load()
	dg.mu.Lock()
	gotLen := len(dg.lastMutatedAt)
	dg.mu.Unlock()
	if gotLen > maxTrackedRevertObjects {
		t.Fatalf("lastMutatedAt len = %d, want <= %d", gotLen, maxTrackedRevertObjects)
	}
}

func TestDisruptionBudgetRefundAsymmetryAndNodeTaintInference(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	cs := fake.NewClientset()
	dyn := testhelp.NewDynamicClient()
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w-1", UID: "uid-w1"}}

	// 1. Dry-run RefundGrantForAction must NOT steal a live sibling's grant at the same now.
	pol1 := NewPolicy()
	pol1.ConfigureBudget(1, 10*time.Minute)
	pol1.ConfigureGlobalDisruptionBudget(GlobalDisruptionBudgetConfig{
		Enabled: true, Enforce: true, MaxMutations: 1, Window: 15 * time.Minute, CoolOff: 15 * time.Minute,
	})
	pol1.ConfigureDryRun(false, map[string]bool{"dry-mod": true})

	liveCtx := WithPolicy(WithModule(t.Context(), "live-mod"), pol1)
	dryCtx := WithPolicy(WithModule(t.Context(), "dry-mod"), pol1)
	if ok, _ := Allowed(liveCtx, logr.Discard(), GateOpts{CS: cs, Dyn: dyn, Key: "live/1", Now: now, Policy: pol1}); !ok {
		t.Fatal("live sibling grant must succeed")
	}
	// Dry-run sibling calls RefundGrantForAction at the same now -> must be a no-op.
	pol1.RefundGrantForAction(dryCtx, "delete-pod", now)
	if ok, _ := Allowed(liveCtx, logr.Discard(), GateOpts{CS: cs, Dyn: dyn, Key: "live/2", Now: now.Add(time.Second), Policy: pol1}); ok {
		t.Fatal("dry-run RefundGrantForAction stole live sibling's budget grant")
	}

	// 2. RefundGrantForAction for taint/cordon refunds cordonHits without erasing workloadHits at same now.
	pol2 := NewPolicy()
	pol2.ConfigureBudget(5, 10*time.Minute)
	pol2.ConfigureGlobalDisruptionBudget(GlobalDisruptionBudgetConfig{
		Enabled: true, Enforce: true, MaxMutations: 1, MinCordonFloor: 1, Window: 15 * time.Minute, CoolOff: 15 * time.Minute,
	})
	ctx2 := WithPolicy(WithModule(t.Context(), "mixed-mod"), pol2)
	if ok, _ := Allowed(ctx2, logr.Discard(), GateOpts{CS: cs, Dyn: dyn, Action: "delete-pod", Key: "w/1", Now: now, Policy: pol2}); !ok {
		t.Fatal("workload grant must succeed")
	}
	if ok, _ := Allowed(ctx2, logr.Discard(), GateOpts{CS: cs, Dyn: dyn, Action: "taint-dark-node", Key: "n/1", Now: now, Policy: pol2}); !ok {
		t.Fatal("cordon grant must succeed")
	}
	pol2.RefundGrantForAction(ctx2, "taint-dark-node", now)
	// Cordon bucket was refunded -> new cordon succeeds.
	if allow, _ := pol2.CheckGlobalDisruptionBudget(ctx2, DisruptionKindNodeCordon, "m", "n/2", now.Add(time.Second)); !allow {
		t.Fatal("expected cordon bucket to have been refunded")
	}
	// Workload bucket (max 1) was NOT touched -> next workload hit must be blocked.
	if allow, _ := pol2.CheckGlobalDisruptionBudget(ctx2, DisruptionKindWorkload, "m", "w/2", now.Add(2*time.Second)); allow {
		t.Fatal("taint RefundGrantForAction must not pop sibling workload hit at same now")
	}

	// 3. Observe-only exhausted (recorded=false) + 403 in PatchObject must NOT pop prior hit at same now.
	pol3 := NewPolicy()
	pol3.ConfigureGlobalDisruptionBudget(GlobalDisruptionBudgetConfig{
		Enabled: true, Enforce: false, MaxMutations: 1, Window: 15 * time.Minute, CoolOff: 15 * time.Minute,
	})
	ctx3 := WithPolicy(WithModule(t.Context(), "obs-mod"), pol3)
	if allow, rec := pol3.CheckGlobalDisruptionBudget(ctx3, DisruptionKindWorkload, "m", "t/1", now); !allow || !rec {
		t.Fatalf("first hit = (%v, %v), want (true, true)", allow, rec)
	}
	// Second mutation at same now hits observe-only exhaustion (recorded=false) and returns 403.
	_, _ = PatchObject(ctx3, MutationOpts{
		CS: cs, Obj: node, Action: "patch-workload", DisruptionKind: DisruptionKindWorkload, Now: now, Policy: pol3,
	}, func(context.Context) error {
		return apierrors.NewForbidden(corev1.Resource("nodes"), "w-1", errors.New("rbac"))
	})
	dg3 := pol3.disruption.Load()
	dg3.mu.Lock()
	gotWorkloadHits := len(dg3.workloadHits)
	dg3.mu.Unlock()
	if gotWorkloadHits != 1 {
		t.Fatalf("observe-only unrecorded 403 popped prior hit: workloadHits=%d, want 1", gotWorkloadHits)
	}

	// 4. Direct node-taint PatchObject infers DisruptionKindNodeCordon when BudgetGranted=false & DisruptionKind=="".
	pol4 := NewPolicy()
	pol4.ConfigureGlobalDisruptionBudget(GlobalDisruptionBudgetConfig{
		Enabled: true, Enforce: true, MaxMutations: 10, MinCordonFloor: 2, Window: 15 * time.Minute, CoolOff: 15 * time.Minute,
	})
	ctx4 := WithPolicy(WithModule(t.Context(), "partition-pod-evictor"), pol4)
	for i := range 2 {
		exec, err := PatchObject(ctx4, MutationOpts{
			CS: cs, Obj: node, Action: "taint-partitioned-node", Now: now.Add(time.Duration(i) * time.Second), Policy: pol4,
		}, func(context.Context) error { return nil })
		if !exec || err != nil {
			t.Fatalf("direct taint %d = (%v, %v), want (true, nil)", i+1, exec, err)
		}
	}
	exec3, err3 := PatchObject(ctx4, MutationOpts{
		CS: cs, Obj: node, Action: "taint-kubelet-reaper-node", Now: now.Add(3 * time.Second), Policy: pol4,
	}, func(context.Context) error { return nil })
	if exec3 || err3 != nil {
		t.Fatalf("3rd direct taint = (%v, %v), want blocked (false, nil)", exec3, err3)
	}
	// Tier-0 emergency explicitly opts out.
	execT0, errT0 := PatchObject(WithTier0Emergency(ctx4), MutationOpts{
		CS: cs, Obj: node, Action: "taint-dead-node-out-of-service", Now: now.Add(4 * time.Second), Policy: pol4,
	}, func(context.Context) error { return nil })
	if !execT0 || errT0 != nil {
		t.Fatalf("Tier-0 emergency direct taint = (%v, %v), want (true, nil)", execT0, errT0)
	}

	// 5. Strict bucket isolation: RefundGrantForAction never crosses buckets
	// (workload refund must not pop cordonHits; cordon refund must not pop workloadHits).
	pol5 := NewPolicy()
	pol5.ConfigureBudget(5, 10*time.Minute)
	pol5.ConfigureGlobalDisruptionBudget(GlobalDisruptionBudgetConfig{
		Enabled: true, Enforce: true, MaxMutations: 1, MinCordonFloor: 1, Window: 15 * time.Minute, CoolOff: 15 * time.Minute,
	})
	ctx5 := WithPolicy(WithModule(t.Context(), "iso-mod"), pol5)
	if allow, rec := pol5.CheckGlobalDisruptionBudget(ctx5, DisruptionKindNodeCordon, "cordon-mod", "n/1", now); !allow || !rec {
		t.Fatalf("cordon hit = (%v, %v), want (true, true)", allow, rec)
	}
	// Workload refund at same now (when workloadHits is empty) must NOT steal cordonHits.
	pol5.RefundGrantForAction(ctx5, "delete-pod", now)
	if allow, _ := pol5.CheckGlobalDisruptionBudget(ctx5, DisruptionKindNodeCordon, "cordon-mod", "n/2", now.Add(time.Second)); allow {
		t.Fatal("workload RefundGrantForAction must NOT steal sibling cordon hit at same now")
	}

	// 6. SkipPartitionGuard + RefundFleetBudget + WithTier0Emergency PatchObject
	// never pops an earlier live sibling's workload hit at the same sweep now.
	pol6 := NewPolicy()
	pol6.ConfigureBudget(2, 10*time.Minute)
	pol6.ConfigureGlobalDisruptionBudget(GlobalDisruptionBudgetConfig{
		Enabled: true, Enforce: true, MaxMutations: 1, Window: 15 * time.Minute, CoolOff: 15 * time.Minute,
	})
	ctx6 := WithPolicy(WithModule(t.Context(), "restore-mod"), pol6)
	if ok, _, rec := AllowedTracked(ctx6, logr.Discard(), GateOpts{CS: cs, Dyn: dyn, Key: "live/1", Now: now, Policy: pol6}); !ok || !rec {
		t.Fatalf("live workload AllowedTracked = (%v, %v), want (true, true)", ok, rec)
	}
	if ok, _, rec := AllowedTracked(ctx6, logr.Discard(), GateOpts{CS: cs, Dyn: dyn, Key: "restore/1", Now: now, SkipPartitionGuard: true, Policy: pol6}); !ok || rec {
		t.Fatalf("SkipPartitionGuard AllowedTracked = (%v, %v), want (true, false)", ok, rec)
	}
	// 403 on Tier-0 restore PatchObject refunds fleet budget only, preserving live/1's workload hit.
	_, _ = PatchObject(WithTier0Emergency(ctx6), MutationOpts{
		CS: cs, Obj: node, Action: "restore-preempting-job", Now: now, BudgetGranted: true, Policy: pol6,
	}, func(context.Context) error {
		return apierrors.NewForbidden(corev1.Resource("jobs"), "j-1", errors.New("rbac"))
	})
	if allow, _ := pol6.CheckGlobalDisruptionBudget(ctx6, DisruptionKindWorkload, "live-mod", "live/2", now.Add(time.Second)); allow {
		t.Fatal("SkipPartitionGuard restore 403 must NOT pop earlier live workload hit at same now")
	}

	// 7. SkipDisruptionRefund=true in PatchObject preserves earlier workload hit on 403.
	pol7 := NewPolicy()
	pol7.ConfigureBudget(5, 10*time.Minute)
	pol7.ConfigureGlobalDisruptionBudget(GlobalDisruptionBudgetConfig{
		Enabled: true, Enforce: false, MaxMutations: 1, Window: 15 * time.Minute, CoolOff: 15 * time.Minute,
	})
	ctx7 := WithPolicy(WithModule(t.Context(), "resize-mod"), pol7)
	if ok, _, rec := AllowedTracked(ctx7, logr.Discard(), GateOpts{CS: cs, Dyn: dyn, Key: "w/1", Now: now, Policy: pol7}); !ok || !rec {
		t.Fatalf("first hit = (%v, %v), want (true, true)", ok, rec)
	}
	if ok, _, rec := AllowedTracked(ctx7, logr.Discard(), GateOpts{CS: cs, Dyn: dyn, Key: "w/2", Now: now, Policy: pol7}); !ok || rec {
		t.Fatalf("second observe-only hit = (%v, %v), want (true, false)", ok, rec)
	}
	_, _ = PatchObject(ctx7, MutationOpts{
		CS: cs, Obj: node, Action: "resize-pod", Now: now, BudgetGranted: true, SkipDisruptionRefund: true, Policy: pol7,
	}, func(context.Context) error {
		return apierrors.NewForbidden(corev1.Resource("pods"), "p-2", errors.New("rbac"))
	})
	dg7 := pol7.disruption.Load()
	dg7.mu.Lock()
	hits7 := len(dg7.workloadHits)
	dg7.mu.Unlock()
	if hits7 != 1 {
		t.Fatalf("SkipDisruptionRefund=true 403 popped prior workload hit: hits=%d, want 1", hits7)
	}
}
