package heal

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
)

var ctx = context.Background()

// planAwareDyn is a dynamic fake that knows the PlanList kind (and
// every other CRD the sweep lists) via the platform/testhelp table.
func planAwareDyn(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return testhelp.NewDynamicClient(objs...)
}

// cordonedNow builds a node inside the active-cordon window —
// maintenance mutex signal (a).
func cordonedNow(name string) *corev1.Node {
	t := metav1.NewTime(time.Now())
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: corev1.NodeSpec{
			Unschedulable: true,
			Taints: []corev1.Taint{
				{Key: kube.UnschedulableTaintKey, TimeAdded: &t}},
		},
	}
}

func pod(ns, name string, uid types.UID, phase corev1.PodPhase,
	created time.Time) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: name, UID: uid,
			CreationTimestamp: metav1.NewTime(created),
		},
		Status: corev1.PodStatus{Phase: phase},
	}
}

// AllowedV's cooldown check runs BEFORE the mutex: a cooled-down key
// defers (false, false) even when every maintenance read would fail
// — proven here by a clientset whose lists all error.
func TestAllowedCooledDownShortCircuits(t *testing.T) {
	var heals state.CooldownSet
	now := time.Now()
	heals.Stamp("k", now.Add(-time.Minute))

	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "*",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	proceed, unverifiable := Allowed(ctx, logr.Discard(), GateOpts{Verdict: nil, CS: cs, Dyn: nil, Heals: &heals, Key: "k", Cooldown: 5 * time.Minute, Now: now})
	if proceed || unverifiable {
		t.Fatalf("cooled-down AllowedV = (%v,%v), want (false,false)",
			proceed, unverifiable)
	}
}

// A held mutex defers without the unverifiable flag — normal
// operation, no IncError owed by the caller. The Scope verdict
// evaluates ALL four signals, so the dyn client must be wired —
// nil dyn is unverifiable by contract (see the next test).
func TestAllowedMaintenanceHeld(t *testing.T) {
	cs := fake.NewSimpleClientset(cordonedNow("w1"))
	proceed, unverifiable := Allowed(ctx, logr.Discard(), GateOpts{Verdict: nil, CS: cs, Dyn: planAwareDyn(), Heals: &state.CooldownSet{}, Key: "k", Cooldown: time.Minute, Now: time.Now()})
	if proceed || unverifiable {
		t.Fatalf("held AllowedV = (%v,%v), want (false,false)",
			proceed, unverifiable)
	}
}

// An unverifiable mutex (nil dyn is a wiring bug, not "no signal")
// fails closed AND flags it — the caller IncErrors on this path.
func TestAllowedUnverifiableFailsClosed(t *testing.T) {
	cs := fake.NewSimpleClientset()
	proceed, unverifiable := Allowed(ctx, logr.Discard(), GateOpts{Verdict: nil, CS: cs, Dyn: nil, Heals: &state.CooldownSet{}, Key: "k", Cooldown: time.Minute, Now: time.Now()})
	if proceed || !unverifiable {
		t.Fatalf("unverifiable AllowedV = (%v,%v), want (false,true)",
			proceed, unverifiable)
	}
}

// Clear maintenance + no cooldown = proceed.
func TestAllowedProceeds(t *testing.T) {
	cs := fake.NewSimpleClientset()
	proceed, unverifiable := Allowed(ctx, logr.Discard(), GateOpts{Verdict: nil, CS: cs, Dyn: planAwareDyn(), Heals: &state.CooldownSet{}, Key: "k", Cooldown: time.Minute, Now: time.Now()})
	if !proceed || unverifiable {
		t.Fatalf("clear AllowedV = (%v,%v), want (true,false)",
			proceed, unverifiable)
	}
}

// A nil heals pointer skips the cooldown check: a key that WOULD be
// cooled proceeds when the mutex is clear.
func TestAllowedNilHealsSkipsCooldown(t *testing.T) {
	cs := fake.NewSimpleClientset()
	proceed, _ := Allowed(ctx, logr.Discard(), GateOpts{Verdict: nil, CS: cs, Dyn: planAwareDyn(), Key: "k", Cooldown: time.Hour, Now: time.Now()})
	if !proceed {
		t.Fatal("nil heals blocked the heal")
	}
}

// A shared Verdict memoizes the mutex across preamble calls: two
// AllowedV calls against a cordoned-then-cleared view still see the
// FIRST evaluation — one node list total, not one per call.
func TestAllowedVSharedVerdictMemoizes(t *testing.T) {
	cs := fake.NewSimpleClientset()
	var lists int
	cs.PrependReactor("list", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			lists++
			return false, nil, nil // tracker serves the (empty) list
		})
	var v maintenance.Verdict
	now := time.Now()
	for i := 0; i < 2; i++ {
		proceed, unverifiable := Allowed(ctx, logr.Discard(), GateOpts{Verdict: &v, CS: cs, Dyn: planAwareDyn(), Heals: &state.CooldownSet{}, Key: "k", Cooldown: time.Minute, Now: now})
		if !proceed || unverifiable {
			t.Fatalf("call %d = (%v,%v), want (true,false)", i, proceed, unverifiable)
		}
	}
	if lists != 1 {
		t.Fatalf("node lists = %d, want 1 (memoized verdict)", lists)
	}
}

// A delivered delete stamps the ledger — the pod is gone and the
// key reads cooled.
func TestDeletePodStampsOnDelivery(t *testing.T) {
	p := pod("ns1", "op-abc-1", "uid-1", corev1.PodRunning, time.Now())
	cs := fake.NewSimpleClientset(p)
	var heals state.CooldownSet
	now := time.Now()

	deleted, err := DeletePod(ctx, cs, &heals, "k", p, now)
	if err != nil || !deleted {
		t.Fatalf("DeletePod = (%v,%v)", deleted, err)
	}
	if _, err := cs.CoreV1().Pods("ns1").Get(ctx, "op-abc-1",
		metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("pod still present: %v", err)
	}
	if !heals.CooledDown("k", time.Hour, now) {
		t.Fatal("delivered delete did not stamp the ledger")
	}
}

// The delete carries the UID precondition and no propagation policy
// — "delete the pod I vetted, not a same-named recreate", with the
// apiserver's default propagation like every reference site.
func TestDeletePodUIDPrecondition(t *testing.T) {
	p := pod("ns1", "op-abc-1", "uid-42", corev1.PodRunning, time.Now())
	cs := fake.NewSimpleClientset(p)
	var got metav1.DeleteOptions
	cs.PrependReactor("delete", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			got = a.(ktesting.DeleteAction).GetDeleteOptions()
			return false, nil, nil // unhandled — the tracker deletes
		})
	if _, err := DeletePod(ctx, cs, nil, "k", p, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got.Preconditions == nil || got.Preconditions.UID == nil ||
		*got.Preconditions.UID != "uid-42" {
		t.Fatalf("DeleteOptions = %+v, want UID precondition uid-42", got)
	}
	if got.PropagationPolicy != nil {
		t.Fatalf("PropagationPolicy = %v, want unset (apiserver default)",
			*got.PropagationPolicy)
	}
}

// A failed delete surfaces the error and does NOT stamp — the next
// sweep must retry, not sit out the whole cooldown.
func TestDeletePodFailureLeavesLedgerUnstamped(t *testing.T) {
	p := pod("ns1", "op-abc-1", "uid-1", corev1.PodRunning, time.Now())
	cs := fake.NewSimpleClientset(p)
	cs.PrependReactor("delete", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	var heals state.CooldownSet
	now := time.Now()

	deleted, err := DeletePod(ctx, cs, &heals, "k", p, now)
	if deleted || err == nil {
		t.Fatalf("DeletePod = (%v,%v), want (false, err)", deleted, err)
	}
	if heals.CooledDown("k", time.Hour, now) {
		t.Fatal("failed delete stamped the ledger")
	}
}

// A nil heals pointer skips the stamp — same contract as Allowed.
func TestDeletePodNilHeals(t *testing.T) {
	p := pod("ns1", "op-abc-1", "uid-1", corev1.PodRunning, time.Now())
	cs := fake.NewSimpleClientset(p)
	if deleted, err := DeletePod(ctx, cs, nil, "k", p, time.Now()); err != nil || !deleted {
		t.Fatalf("DeletePod nil heals = (%v,%v)", deleted, err)
	}
}

// A delivered eviction stamps the ledger and removes the pod — the
// same delivered-only contract DeletePod pins.
func TestEvictPodStampsOnDelivery(t *testing.T) {
	p := pod("ns1", "op-abc-1", "uid-1", corev1.PodRunning, time.Now())
	cs := fake.NewSimpleClientset(p)
	testhelp.EmulateEviction(cs)
	var heals state.CooldownSet
	now := time.Now()

	evicted, refused, err := EvictPod(ctx, cs, &heals, "k", p, now)
	if err != nil || refused || !evicted {
		t.Fatalf("EvictPod = (%v,%v,%v), want (true,false,nil)", evicted, refused, err)
	}
	if _, err := cs.CoreV1().Pods("ns1").Get(ctx, "op-abc-1",
		metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("delivered eviction left the pod behind: %v", err)
	}
	if !heals.CooledDown("k", time.Hour, now) {
		t.Fatal("delivered eviction did not stamp the ledger")
	}
}

// The eviction carries the UID precondition on its DeleteOptions —
// "kill the pod I vetted, not a same-named recreate" — with no
// propagation policy, matching DeletePod's wire shape.
func TestEvictPodUIDPrecondition(t *testing.T) {
	p := pod("ns1", "op-abc-1", "uid-42", corev1.PodRunning, time.Now())
	cs := fake.NewSimpleClientset(p)
	var got metav1.DeleteOptions
	cs.PrependReactor("create", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			ca, ok := a.(ktesting.CreateAction)
			if !ok || ca.GetSubresource() != "eviction" {
				return false, nil, nil
			}
			got = *ca.GetObject().(*policyv1.Eviction).DeleteOptions
			return true, nil, nil
		})
	if _, _, err := EvictPod(ctx, cs, nil, "k", p, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got.Preconditions == nil || got.Preconditions.UID == nil ||
		*got.Preconditions.UID != types.UID("uid-42") {
		t.Fatalf("Eviction DeleteOptions = %+v, want UID precondition uid-42", got)
	}
	if got.PropagationPolicy != nil {
		t.Fatalf("PropagationPolicy = %v, want unset (apiserver default)",
			*got.PropagationPolicy)
	}
}

// A PDB with disruptionsAllowed==0 refuses the eviction with HTTP
// 429 — a DEFERRAL, not a failure: (false, true, nil) so the caller
// keeps the pod, counts no error and stamps no ledger.
func TestEvictPodPDBRefusalDefers(t *testing.T) {
	p := pod("ns1", "op-abc-1", "uid-1", corev1.PodRunning, time.Now())
	cs := fake.NewSimpleClientset(p)
	cs.PrependReactor("create", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			ca, ok := a.(ktesting.CreateAction)
			if !ok || ca.GetSubresource() != "eviction" {
				return false, nil, nil
			}
			return true, nil, apierrors.NewTooManyRequests(
				"pdb allows no disruptions", 0)
		})
	var heals state.CooldownSet
	now := time.Now()

	evicted, refused, err := EvictPod(ctx, cs, &heals, "k", p, now)
	if evicted || !refused || err != nil {
		t.Fatalf("EvictPod 429 = (%v,%v,%v), want (false,true,nil)", evicted, refused, err)
	}
	if heals.CooledDown("k", time.Hour, now) {
		t.Fatal("PDB refusal stamped the ledger")
	}
	if _, err := cs.CoreV1().Pods("ns1").Get(ctx, "op-abc-1",
		metav1.GetOptions{}); err != nil {
		t.Fatalf("PDB-refused pod must stay, get err = %v", err)
	}
}

// EvictPodNotFound separates the ordinary 404 race (the pod vanished
// since the census) from real PDB/L1/quorum deferrals, so a caller can
// handle it quietly. The wrapper's refused contract is unchanged.
func TestEvictPodNotFoundSeparates404FromRefusal(t *testing.T) {
	for _, tc := range []struct {
		name         string
		err          error
		wantNotFound bool
	}{
		{"gone since census", apierrors.NewNotFound(
			corev1.Resource("pods"), "op-abc-1"), true},
		{"pdb floor", apierrors.NewTooManyRequests(
			"pdb allows no disruptions", 0), false},
		{"uid conflict", apierrors.NewConflict(
			corev1.Resource("pods"), "op-abc-1", errors.New("recreated")), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pod("ns1", "op-abc-1", "uid-1", corev1.PodRunning, time.Now())
			cs := fake.NewSimpleClientset(p)
			cs.PrependReactor("create", "pods",
				func(a ktesting.Action) (bool, runtime.Object, error) {
					ca, ok := a.(ktesting.CreateAction)
					if !ok || ca.GetSubresource() != "eviction" {
						return false, nil, nil
					}
					return true, nil, tc.err
				})
			evicted, refused, notFound, err := EvictPodNotFound(
				ctx, cs, nil, "k", p, time.Now())
			if err != nil || evicted || !refused || notFound != tc.wantNotFound {
				t.Fatalf("EvictPodNotFound = (%v,%v,%v,%v), want (false,true,%v,nil)",
					evicted, refused, notFound, err, tc.wantNotFound)
			}
			// The wrapper keeps the old fold: all three are refused.
			_, refused2, err2 := EvictPod(ctx, cs, nil, "k", p, time.Now())
			if err2 != nil || !refused2 {
				t.Fatalf("EvictPod wrapper = (%v,%v), want (true,nil)", refused2, err2)
			}
		})
	}
}

// Any other API failure is (false, false, err) and does NOT stamp —
// the caller meters it and the next sweep retries.
func TestEvictPodFailurePassthrough(t *testing.T) {
	p := pod("ns1", "op-abc-1", "uid-1", corev1.PodRunning, time.Now())
	cs := fake.NewSimpleClientset(p)
	cs.PrependReactor("create", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			ca, ok := a.(ktesting.CreateAction)
			if !ok || ca.GetSubresource() != "eviction" {
				return false, nil, nil
			}
			return true, nil, errors.New("api down")
		})
	var heals state.CooldownSet
	now := time.Now()

	evicted, refused, err := EvictPod(ctx, cs, &heals, "k", p, now)
	if evicted || refused || err == nil {
		t.Fatalf("EvictPod failure = (%v,%v,%v), want (false,false,err)", evicted, refused, err)
	}
	if heals.CooledDown("k", time.Hour, now) {
		t.Fatal("failed eviction stamped the ledger")
	}
}

func TestOldestRunningPod(t *testing.T) {
	old := time.Now().Add(-time.Hour)
	recent := time.Now()
	terminating := pod("ns1", "op-abc-3", "u3", corev1.PodRunning, old.Add(-time.Hour))
	terminating.DeletionTimestamp = &metav1.Time{Time: recent}

	for _, tc := range []struct {
		name     string
		pods     []corev1.Pod
		prefixes []string
		want     string // "" expects nil
	}{
		{"empty", nil, []string{"op"}, ""},
		{"no prefixes", []corev1.Pod{
			*pod("ns1", "op-abc-1", "u1", corev1.PodRunning, old)},
			nil, ""},
		{"oldest running wins", []corev1.Pod{
			*pod("ns1", "op-abc-2", "u2", corev1.PodRunning, recent),
			*pod("ns1", "op-abc-1", "u1", corev1.PodRunning, old)},
			[]string{"op"}, "op-abc-1"},
		{"non-running skipped", []corev1.Pod{
			*pod("ns1", "op-abc-1", "u1", corev1.PodPending, old),
			*pod("ns1", "op-abc-2", "u2", corev1.PodRunning, recent)},
			[]string{"op"}, "op-abc-2"},
		{"terminating skipped", []corev1.Pod{
			*terminating,
			*pod("ns1", "op-abc-4", "u4", corev1.PodRunning, recent)},
			[]string{"op"}, "op-abc-4"},
		// The dash is required: a bare "op2-" name and the exact
		// deployment name itself are not "op-" pods.
		{"prefix needs the dash", []corev1.Pod{
			*pod("ns1", "op", "u1", corev1.PodRunning, old),
			*pod("ns1", "op2-abc-1", "u2", corev1.PodRunning, old),
			*pod("ns1", "op-abc-1", "u3", corev1.PodRunning, recent)},
			[]string{"op"}, "op-abc-1"},
		{"any prefix matches", []corev1.Pod{
			*pod("ns1", "other-abc-1", "u1", corev1.PodRunning, old)},
			[]string{"op", "other"}, "other-abc-1"},
		{"no match", []corev1.Pod{
			*pod("ns1", "unrelated-1", "u1", corev1.PodRunning, old)},
			[]string{"op"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := OldestRunningPod(tc.pods, tc.prefixes...)
			if tc.want == "" {
				if got != nil {
					t.Fatalf("OldestRunningPod = %s, want nil", got.Name)
				}
				return
			}
			if got == nil || got.Name != tc.want {
				t.Fatalf("OldestRunningPod = %v, want %s", got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Gate — the nil-heals/zero-cooldown AllowedV shape every
// maintenance-gated module repeats. The pair contract is AllowedV's:
// proceed=false on a held mutex or a spent budget, unverifiable=true
// (fail closed) when the maintenance read itself fails.
// ---------------------------------------------------------------------------

func TestGateProceedsWhenClear(t *testing.T) {
	resetBudget(t)
	cs := fake.NewSimpleClientset()
	proceed, unverifiable := Gate(ctx, logr.Discard(), nil, cs,
		planAwareDyn(), "k", time.Now())
	if !proceed || unverifiable {
		t.Fatalf("clear Gate = (%v,%v), want (true,false)",
			proceed, unverifiable)
	}
}

func TestGateHeldMutexDefers(t *testing.T) {
	resetBudget(t)
	cs := fake.NewSimpleClientset(cordonedNow("w1"))
	proceed, unverifiable := Gate(ctx, logr.Discard(), nil, cs,
		planAwareDyn(), "k", time.Now())
	if proceed || unverifiable {
		t.Fatalf("held Gate = (%v,%v), want (false,false)",
			proceed, unverifiable)
	}
}

func TestGateUnverifiableFailsClosed(t *testing.T) {
	resetBudget(t)
	cs := fake.NewSimpleClientset()
	proceed, unverifiable := Gate(ctx, logr.Discard(), nil, cs,
		nil, "k", time.Now()) // nil dyn = wiring bug -> unverifiable
	if proceed || !unverifiable {
		t.Fatalf("unverifiable Gate = (%v,%v), want (false,true)",
			proceed, unverifiable)
	}
}

// Gate has no heals ledger — a target stamped hot still proceeds
// (the cooldown lives in the caller's own stamp checks), and a spent
// aggregate budget defers exactly like a held mutex.
func TestGateBudgetExhaustedDefers(t *testing.T) {
	resetBudget(t)
	ConfigureBudget(1, time.Hour)
	cs := fake.NewSimpleClientset()
	now := time.Now()
	if proceed, unverifiable := Gate(ctx, logr.Discard(), nil, cs,
		planAwareDyn(), "k1", now); !proceed || unverifiable {
		t.Fatalf("first Gate = (%v,%v), want (true,false)",
			proceed, unverifiable)
	}
	proceed, unverifiable := Gate(ctx, logr.Discard(), nil, cs,
		planAwareDyn(), "k2", now)
	if proceed || unverifiable {
		t.Fatalf("budget-spent Gate = (%v,%v), want (false,false)",
			proceed, unverifiable)
	}
}

// The sweep overlay's quorum reservation: two pods of the same
// controller inside one sweep share ONE disruption slot — the
// second DeletePod defers (false, nil) with no API call and no
// ledger stamp, so two parallel checks cannot each delete a pod of
// the same 2-replica workload and take it to zero.
func TestDeletePodQuorumReservation(t *testing.T) {
	ctrl := true
	owner := metav1.OwnerReference{
		APIVersion: "apps/v1", Kind: "ReplicaSet",
		Name: "web-6d9f", Controller: &ctrl,
	}
	p1 := pod("ns1", "web-0", "u1", corev1.PodRunning, time.Now())
	p1.OwnerReferences = []metav1.OwnerReference{owner}
	p2 := pod("ns1", "web-1", "u2", corev1.PodRunning, time.Now())
	p2.OwnerReferences = []metav1.OwnerReference{owner}
	cs := fake.NewSimpleClientset(p1, p2)
	var heals state.CooldownSet
	sctx := kube.WithSweepOverlay(ctx)
	now := time.Now()

	deleted, err := DeletePod(sctx, cs, &heals, "k1", p1, now)
	if err != nil || !deleted {
		t.Fatalf("first DeletePod = (%v,%v), want (true,nil)", deleted, err)
	}
	deleted, err = DeletePod(sctx, cs, &heals, "k2", p2, now)
	if err != nil || deleted {
		t.Fatalf("second same-owner DeletePod = (%v,%v), want (false,nil) deferral",
			deleted, err)
	}
	if _, gerr := cs.CoreV1().Pods("ns1").Get(ctx, "web-1",
		metav1.GetOptions{}); gerr != nil {
		t.Fatal("denied pod must survive — no API delete was issued")
	}
	if heals.CooledDown("k2", time.Hour, now) {
		t.Fatal("denied delete must not stamp the ledger")
	}
}

// EvictPod reports the same reservation denial as refused=true —
// the existing "PDB said no, deferral" contract every caller
// already handles (EvictPodV refunds the grant on refused).
func TestEvictPodQuorumReservation(t *testing.T) {
	ctrl := true
	owner := metav1.OwnerReference{
		APIVersion: "apps/v1", Kind: "ReplicaSet",
		Name: "web-6d9f", Controller: &ctrl,
	}
	p1 := pod("ns1", "web-0", "u1", corev1.PodRunning, time.Now())
	p1.OwnerReferences = []metav1.OwnerReference{owner}
	p2 := pod("ns1", "web-1", "u2", corev1.PodRunning, time.Now())
	p2.OwnerReferences = []metav1.OwnerReference{owner}
	cs := fake.NewSimpleClientset(p1, p2)
	sctx := kube.WithSweepOverlay(ctx)
	now := time.Now()

	evicted, refused, err := EvictPod(sctx, cs, nil, "k1", p1, now)
	if err != nil || !evicted || refused {
		t.Fatalf("first EvictPod = (%v,%v,%v), want (true,false,nil)",
			evicted, refused, err)
	}
	evicted, refused, err = EvictPod(sctx, cs, nil, "k2", p2, now)
	if err != nil || evicted || !refused {
		t.Fatalf("second same-owner EvictPod = (%v,%v,%v), want (false,true,nil)",
			evicted, refused, err)
	}
	if _, gerr := cs.CoreV1().Pods("ns1").Get(ctx, "web-1",
		metav1.GetOptions{}); gerr != nil {
		t.Fatal("denied pod must survive — no eviction was issued")
	}
}

// ---------------------------------------------------------------------------
// AllowedOnNode / AllowedUpgradeOnly — the tiered-Scope gates: a
// node-scoped hold blocks only its own node's DaemonSet heals, and
// only a cluster-wide hold blocks annotation-only nudges.
// ---------------------------------------------------------------------------

// clusterWidePlan builds an autopilot Plan mid-upgrade — mutex
// signal (c), the ClusterWide half of the Scope.
func clusterWidePlan() *unstructured.Unstructured {
	u := testhelp.Unstructured(
		k8smeta.AutopilotPlanGVR.GroupVersion().WithKind("Plan"),
		"", "upgrading", nil)
	u.Object["status"] = map[string]any{"state": "Upgrading"}
	return u
}

func TestAllowedOnNodeScope(t *testing.T) {
	resetBudget(t)
	cs := fake.NewSimpleClientset(cordonedNow("w1"))
	dyn := planAwareDyn()
	now := time.Now()

	// The held node defers — normal operation, no IncError owed.
	proceed, unverifiable := Allowed(ctx, logr.Discard(), GateOpts{Scope: ScopeNode, NodeName: "w1", Verdict: nil, CS: cs, Dyn: dyn, Key: "k", Cooldown: time.Minute, Now: now})
	if proceed || unverifiable {
		t.Fatalf("held-node AllowedOnNode = (%v,%v), want (false,false)",
			proceed, unverifiable)
	}
	// A DIFFERENT node proceeds — the drain is scoped, not
	// cluster-wide.
	proceed, unverifiable = Allowed(ctx, logr.Discard(), GateOpts{Scope: ScopeNode, NodeName: "w2", Verdict: nil, CS: cs, Dyn: dyn, Key: "k", Cooldown: time.Minute, Now: now})
	if !proceed || unverifiable {
		t.Fatalf("other-node AllowedOnNode = (%v,%v), want (true,false)",
			proceed, unverifiable)
	}
}

func TestAllowedOnNodeClusterWideDefers(t *testing.T) {
	resetBudget(t)
	cs := fake.NewSimpleClientset()
	dyn := planAwareDyn(clusterWidePlan())
	proceed, unverifiable := Allowed(ctx, logr.Discard(), GateOpts{Scope: ScopeNode, NodeName: "w1", Verdict: nil, CS: cs, Dyn: dyn, Key: "k", Cooldown: time.Minute, Now: time.Now()})
	if proceed || unverifiable {
		t.Fatalf("cluster-wide AllowedOnNode = (%v,%v), want (false,false)",
			proceed, unverifiable)
	}
}

func TestAllowedUpgradeOnlyScope(t *testing.T) {
	resetBudget(t)
	now := time.Now()

	// Node-scoped hold does NOT block an annotation-only nudge.
	cs := fake.NewSimpleClientset(cordonedNow("w1"))
	proceed, unverifiable := Allowed(ctx, logr.Discard(), GateOpts{Scope: ScopeClusterWideOnly, SkipBudget: true, Verdict: nil, CS: cs, Dyn: planAwareDyn(), Key: "k", Now: now})
	if !proceed || unverifiable {
		t.Fatalf("node-scoped AllowedUpgradeOnly = (%v,%v), want (true,false)",
			proceed, unverifiable)
	}
	// Cluster-wide hold DOES.
	proceed, unverifiable = Allowed(ctx, logr.Discard(), GateOpts{Scope: ScopeClusterWideOnly, SkipBudget: true, Verdict: nil, CS: fake.NewSimpleClientset(), Dyn: planAwareDyn(clusterWidePlan()), Key: "k", Now: now})
	if proceed || unverifiable {
		t.Fatalf("cluster-wide AllowedUpgradeOnly = (%v,%v), want (false,false)",
			proceed, unverifiable)
	}
	// Unverifiable fails closed like every gate.
	proceed, unverifiable = Allowed(ctx, logr.Discard(), GateOpts{Scope: ScopeClusterWideOnly, SkipBudget: true, Verdict: nil, CS: fake.NewSimpleClientset(), Dyn: nil, Key: "k", Now: now})
	if proceed || !unverifiable {
		t.Fatalf("unverifiable AllowedUpgradeOnly = (%v,%v), want (false,true)",
			proceed, unverifiable)
	}
}

// DeletePod/EvictPod map 404 and 409 to clean deferrals — the pod
// is already gone or was recreated under a new UID, so no heal was
// needed, no error is owed, and (for EvictPod) the grant refunds.
func TestDeletePodNotFoundConflict(t *testing.T) {
	p := pod("ns1", "gone", "u1", corev1.PodRunning, time.Now())

	// 404: fake clientset has no such pod.
	deleted, err := DeletePod(ctx, fake.NewSimpleClientset(), nil,
		"k", p, time.Now())
	if err != nil || deleted {
		t.Fatalf("404 DeletePod = (%v,%v), want (false,nil)", deleted, err)
	}

	// 409: UID precondition loses to a recreated pod.
	ctrl := true
	repl := p.DeepCopy()
	repl.UID = "u2"
	repl.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "ReplicaSet",
		Name: "rs-x", Controller: &ctrl}}
	p.OwnerReferences = repl.OwnerReferences
	cs := fake.NewSimpleClientset(repl)
	cs.PrependReactor("delete", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewConflict(
				corev1.Resource("pods"), "gone",
				errors.New("the object has been modified"))
		})
	deleted, err = DeletePod(ctx, cs, nil, "k", p, time.Now())
	if err != nil || deleted {
		t.Fatalf("409 DeletePod = (%v,%v), want (false,nil)", deleted, err)
	}
}

func TestEvictPodNotFoundConflict(t *testing.T) {
	p := pod("ns1", "gone", "u1", corev1.PodRunning, time.Now())

	evicted, refused, err := EvictPod(ctx, fake.NewSimpleClientset(),
		nil, "k", p, time.Now())
	if err != nil || evicted || !refused {
		t.Fatalf("404 EvictPod = (%v,%v,%v), want (false,true,nil)",
			evicted, refused, err)
	}

	ctrl := true
	p.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "ReplicaSet",
		Name: "rs-y", Controller: &ctrl}}
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("create", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewConflict(
				corev1.Resource("pods"), "gone",
				errors.New("the object has been modified"))
		})
	evicted, refused, err = EvictPod(ctx, cs, nil, "k", p, time.Now())
	if err != nil || evicted || !refused {
		t.Fatalf("409 EvictPod = (%v,%v,%v), want (false,true,nil)",
			evicted, refused, err)
	}
}

func ownedPodPair(rsName string) (*corev1.Pod, *corev1.Pod) {
	ctrl := true
	owner := metav1.OwnerReference{
		APIVersion: "apps/v1", Kind: "ReplicaSet",
		Name: rsName, Controller: &ctrl,
	}
	p1 := pod("ns1", rsName+"-0", "u1", corev1.PodRunning, time.Now())
	p1.OwnerReferences = []metav1.OwnerReference{owner}
	p2 := pod("ns1", rsName+"-1", "u2", corev1.PodRunning, time.Now())
	p2.OwnerReferences = []metav1.OwnerReference{owner}
	return p1, p2
}

// ForceDeletePod checks PodClaimedPVCs before preparePodDisruption so a
// refused PVC-holding pod does not consume the workload's disruption slot.
func TestForceDeletePodWithPVCDoesNotReserveDisruption(t *testing.T) {
	p1, p2 := ownedPodPair("sts-pvc")
	p1.Spec.Volumes = []corev1.Volume{{
		Name:         "data",
		VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "pvc-1"}},
	}}
	cs := fake.NewSimpleClientset(p1, p2)
	sctx := kube.WithSweepOverlay(ctx)
	now := time.Now()

	deleted, err := ForceDeletePod(sctx, cs, nil, "k1", p1, now)
	if err != nil || deleted {
		t.Fatalf("ForceDeletePod(PVC) = (%v,%v), want (false,nil)", deleted, err)
	}
	// Sibling pod without PVC must still acquire the workload slot.
	deleted, err = DeletePod(sctx, cs, nil, "k2", p2, now)
	if err != nil || !deleted {
		t.Fatalf("sibling DeletePod after PVC refusal = (%v,%v), want (true,nil)", deleted, err)
	}
}

// DeletePod and ForceDeletePod release the workload disruption slot on
// all non-executed API errors (403, 404, 409, 429, 5xx).
func TestDeleteAndForceDeleteReleaseDisruptionOnAPIRefusals(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name        string
		force       bool
		reactorErr  error
		wantErr     bool
		wantSibling bool
	}{
		{
			name:        "DeletePod 403 releases slot",
			reactorErr:  apierrors.NewForbidden(corev1.Resource("pods"), "x", errors.New("rbac")),
			wantErr:     true,
			wantSibling: true,
		},
		{
			name:        "DeletePod 404 releases slot",
			reactorErr:  apierrors.NewNotFound(corev1.Resource("pods"), "x"),
			wantSibling: true,
		},
		{
			name:        "DeletePod 409 releases slot",
			reactorErr:  apierrors.NewConflict(corev1.Resource("pods"), "x", errors.New("uid")),
			wantSibling: true,
		},
		{
			name:        "DeletePod 429 releases slot",
			reactorErr:  apierrors.NewTooManyRequests("apf busy", 1),
			wantErr:     true,
			wantSibling: true,
		},
		{
			name:        "DeletePod 500 releases slot",
			reactorErr:  apierrors.NewInternalError(errors.New("boom")),
			wantErr:     true,
			wantSibling: true,
		},
		{
			name:        "ForceDeletePod 403 releases slot",
			force:       true,
			reactorErr:  apierrors.NewForbidden(corev1.Resource("pods"), "x", errors.New("rbac")),
			wantErr:     true,
			wantSibling: true,
		},
		{
			name:        "ForceDeletePod 404 releases slot",
			force:       true,
			reactorErr:  apierrors.NewNotFound(corev1.Resource("pods"), "x"),
			wantSibling: true,
		},
		{
			name:        "ForceDeletePod 409 releases slot",
			force:       true,
			reactorErr:  apierrors.NewConflict(corev1.Resource("pods"), "x", errors.New("uid")),
			wantSibling: true,
		},
		{
			name:        "ForceDeletePod 429 releases slot",
			force:       true,
			reactorErr:  apierrors.NewTooManyRequests("apf busy", 1),
			wantErr:     true,
			wantSibling: true,
		},
		{
			name:        "ForceDeletePod 500 releases slot",
			force:       true,
			reactorErr:  apierrors.NewInternalError(errors.New("boom")),
			wantErr:     true,
			wantSibling: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p1, p2 := ownedPodPair("rs-del")
			cs := fake.NewSimpleClientset(p1, p2)
			cs.PrependReactor("delete", "pods",
				func(a ktesting.Action) (bool, runtime.Object, error) {
					da := a.(ktesting.DeleteAction)
					if da.GetName() == p1.Name {
						return true, nil, tc.reactorErr
					}
					return false, nil, nil
				})
			sctx := kube.WithSweepOverlay(ctx)

			var deleted bool
			var err error
			if tc.force {
				deleted, err = ForceDeletePod(sctx, cs, nil, "k1", p1, now)
			} else {
				deleted, err = DeletePod(sctx, cs, nil, "k1", p1, now)
			}
			if deleted || (err != nil) != tc.wantErr {
				t.Fatalf("first delete = (%v,%v), want (false, err=%v)", deleted, err, tc.wantErr)
			}

			sibDeleted, sibErr := DeletePod(sctx, cs, nil, "k2", p2, now)
			if sibErr != nil || sibDeleted != tc.wantSibling {
				t.Fatalf("sibling DeletePod = (%v,%v), want (%v,nil)", sibDeleted, sibErr, tc.wantSibling)
			}
		})
	}
}

// EvictPod/EvictPodV release the disruption slot on 404/409/429 (and
// EvictPodV refunds its single budget grant), while a quorum-denied
// (deferred=true) call must NOT release the prior pod's reservation.
func TestEvictPodReleasesDisruptionOnAPIRefusalsAndPreservesDeferred(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name       string
		reactorErr error
	}{
		{"404", apierrors.NewNotFound(corev1.Resource("pods"), "x")},
		{"409", apierrors.NewConflict(corev1.Resource("pods"), "x", errors.New("uid"))},
		{"429", apierrors.NewTooManyRequests("pdb", 1)},
	} {
		t.Run("EvictPodV/"+tc.name, func(t *testing.T) {
			resetBudget(t)
			ConfigureBudget(1, time.Minute)
			p1, p2 := ownedPodPair("rs-evict")
			cs := fake.NewSimpleClientset(p1, p2)
			dyn := planAwareDyn()
			cs.PrependReactor("create", "pods",
				func(a ktesting.Action) (bool, runtime.Object, error) {
					if a.GetSubresource() != "eviction" {
						return false, nil, nil
					}
					ca := a.(ktesting.CreateAction)
					ev := ca.GetObject().(*policyv1.Eviction)
					if ev.Name == p1.Name {
						return true, nil, tc.reactorErr
					}
					return false, nil, nil
				})
			sctx := kube.WithSweepOverlay(ctx)

			proceed, unver, evicted, refused, err := EvictPodV(
				sctx, logr.Discard(), nil, cs, dyn, nil, "k1", time.Minute, p1, now)
			if !proceed || unver || evicted || !refused || err != nil {
				t.Fatalf("EvictPodV = (%v,%v,%v,%v,%v), want (true,false,false,true,nil)",
					proceed, unver, evicted, refused, err)
			}
			b := defaultPolicy.budget.Load()
			b.mu.Lock()
			used := len(b.grants)
			b.mu.Unlock()
			if used != 0 {
				t.Fatalf("budget grants = %d after refused EvictPodV, want 0 (refunded once)", used)
			}

			// Sibling pod must acquire the released slot and succeed.
			sibEvicted, sibRefused, sibErr := EvictPod(sctx, cs, nil, "k2", p2, now)
			if sibErr != nil || !sibEvicted || sibRefused {
				t.Fatalf("sibling EvictPod = (%v,%v,%v), want (true,false,nil)",
					sibEvicted, sibRefused, sibErr)
			}
		})
	}

	for _, tc := range []struct {
		name       string
		reactorErr error
	}{
		{"403", apierrors.NewForbidden(corev1.Resource("pods"), "x", errors.New("rbac"))},
		{"500", apierrors.NewInternalError(errors.New("boom"))},
	} {
		t.Run("EvictPod/"+tc.name+" releases slot", func(t *testing.T) {
			p1, p2 := ownedPodPair("rs-evict-err")
			cs := fake.NewSimpleClientset(p1, p2)
			cs.PrependReactor("create", "pods",
				func(a ktesting.Action) (bool, runtime.Object, error) {
					if a.GetSubresource() != "eviction" {
						return false, nil, nil
					}
					ca := a.(ktesting.CreateAction)
					ev := ca.GetObject().(*policyv1.Eviction)
					if ev.Name == p1.Name {
						return true, nil, tc.reactorErr
					}
					return false, nil, nil
				})
			sctx := kube.WithSweepOverlay(ctx)

			evicted, refused, err := EvictPod(sctx, cs, nil, "k1", p1, now)
			if evicted || refused || err == nil {
				t.Fatalf("EvictPod = (%v,%v,%v), want (false,false,non-nil)", evicted, refused, err)
			}
			sibEvicted, sibRefused, sibErr := EvictPod(sctx, cs, nil, "k2", p2, now)
			if sibErr != nil || !sibEvicted || sibRefused {
				t.Fatalf("sibling EvictPod = (%v,%v,%v), want (true,false,nil)",
					sibEvicted, sibRefused, sibErr)
			}
		})
	}

	t.Run("quorum-denied deferred does not release prior reservation", func(t *testing.T) {
		p1, p2 := ownedPodPair("rs-defer")
		p3 := pod("ns1", "rs-defer-2", "u3", corev1.PodRunning, now)
		p3.OwnerReferences = p1.OwnerReferences
		cs := fake.NewSimpleClientset(p1, p2, p3)
		sctx := kube.WithSweepOverlay(ctx)

		// Reserve slot via p1.
		if !kube.TryReserveWorkloadDisruption(sctx, p1) {
			t.Fatal("initial reserve failed")
		}
		// p2 hits deferred=true (quorum already reserved) — must NOT release p1's slot.
		evicted, refused, err := EvictPod(sctx, cs, nil, "k2", p2, now)
		if err != nil || evicted || !refused {
			t.Fatalf("p2 EvictPod = (%v,%v,%v), want (false,true,nil)", evicted, refused, err)
		}
		// p3 must STILL see the slot occupied.
		if kube.TryReserveWorkloadDisruption(sctx, p3) {
			t.Fatal("deferred EvictPod released prior reservation")
		}
	})
}

func TestOldestRunningPodFunc(t *testing.T) {
	now := time.Now()
	pTerm := pod("ns1", "app-term", "u1", corev1.PodRunning, now.Add(-40*time.Minute))
	delAt := metav1.NewTime(now)
	pTerm.DeletionTimestamp = &delAt
	pPend := pod("ns1", "app-pend", "u2", corev1.PodPending, now.Add(-30*time.Minute))
	pOther := pod("ns1", "other-1", "u3", corev1.PodRunning, now.Add(-25*time.Minute))
	pOlder := pod("ns1", "app-old", "u4", corev1.PodRunning, now.Add(-20*time.Minute))
	pNewer := pod("ns1", "app-new", "u5", corev1.PodRunning, now.Add(-10*time.Minute))

	pods := []corev1.Pod{*pTerm, *pPend, *pOther, *pNewer, *pOlder}
	got := OldestRunningPodFunc(pods, func(p *corev1.Pod) bool {
		return strings.HasPrefix(p.Name, "app-")
	})
	if got == nil || got.Name != "app-old" {
		t.Fatalf("OldestRunningPodFunc = %v, want app-old", got)
	}
	if none := OldestRunningPodFunc(pods, func(p *corev1.Pod) bool {
		return p.Namespace == "missing"
	}); none != nil {
		t.Fatalf("expected nil when nothing matches, got %v", none.Name)
	}
}
