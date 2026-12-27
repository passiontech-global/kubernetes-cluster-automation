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
		if !polObs.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "test-mod", "ns/p", now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("mutation %d unexpectedly denied in observe-only", i)
		}
	}
	// 4th mutation exceeds cap 3 -> trips hook, still allows because Enforce=false.
	if !polObs.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "test-mod", "ns/p4", now.Add(4*time.Second)) {
		t.Fatal("observe-only must not deny mutation")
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

	if !polEnf.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "m", "t1", now) {
		t.Fatal("1st mutation must proceed")
	}
	if !polEnf.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "m", "t2", now.Add(time.Second)) {
		t.Fatal("2nd mutation must proceed")
	}
	if polEnf.CheckGlobalDisruptionBudget(ctx, DisruptionKindWorkload, "m", "t3", now.Add(2*time.Second)) {
		t.Fatal("3rd Tier-1/2 mutation must be blocked in enforce mode")
	}
	// Tier-0 emergency bypasses the disruption budget even while exhausted.
	if !polEnf.CheckGlobalDisruptionBudget(WithTier0Emergency(ctx), DisruptionKindWorkload, "webhook-breaker", "wh", now.Add(3*time.Second)) {
		t.Fatal("Tier-0 emergency mutation must bypass disruption budget")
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
		if !polCordon.CheckGlobalDisruptionBudget(ctx, DisruptionKindNodeCordon, "m", "w", now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("cordon %d of 3 (5%% of 60) must be allowed", i+1)
		}
	}
	if polCordon.CheckGlobalDisruptionBudget(ctx, DisruptionKindNodeCordon, "m", "w4", now.Add(4*time.Second)) {
		t.Fatal("4th cordon must be blocked when 5% of 60 Ready workers = 3")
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
		if !polDry.CheckGlobalDisruptionBudget(dryCtx, DisruptionKindWorkload, "test-mod", fmt.Sprintf("ns/p-%d", i), now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("dry-run CheckGlobalDisruptionBudget returned false at %d", i)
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
