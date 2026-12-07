// controller_lease_guard_test.go — coverage for the
// controller-lease-guard check: the leaseTransitions flap detector,
// the expired-lease-with-running-pods bounce (incl. the 30m cooldown
// and the maintenance-mutex gate), the healthy/fresh-lease no-ops
// and the kube-state-metrics 401-wedge persistence window + bounce.
package leases

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// ---------------------------------------------------------------------------
// pure helpers — leaseStaleWindow / controllerRunningPods / pruneTransitions
// ---------------------------------------------------------------------------

// The wedge window is [10m, 2h): nil renewTime can't be judged, and
// the 2h ceiling excludes an abandoned corpse.
func TestLeaseStaleWindowBoundaries(t *testing.T) {
	now := time.Now()
	build := func(renewAge time.Duration) *coordinationv1.Lease {
		l := cpLease("kube-system", "l", "h", renewAge, 0, now)
		if renewAge < 0 { // negative → nil renewTime
			l.Spec.RenewTime = nil
		}
		return l
	}
	cases := []struct {
		name      string
		renewAge  time.Duration
		nilRenew  bool
		wantStale bool
	}{
		{"nil renewTime", 0, true, false},
		{"exactly 10m — window opens inclusive", 10 * time.Minute, false, true},
		{"9m59s — still fresh", 9*time.Minute + 59*time.Second, false, false},
		{"exactly 2h — max excluded (corpse)", 2 * time.Hour, false, false},
		{"2h minus 1s — inside window", 2*time.Hour - time.Second, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var l *coordinationv1.Lease
			if tc.nilRenew {
				l = build(-1)
			} else {
				l = build(tc.renewAge)
			}
			if got := leaseStaleWindow(l, now); got != tc.wantStale {
				t.Fatalf("leaseStaleWindow = %v, want %v", got, tc.wantStale)
			}
		})
	}
}

// controllerRunningPods attributes Running pods to the lease's
// controller: holder named directly (verbatim and "<pod>_<uuid>"
// stripped), siblings via the shared controller owner UID, the
// "<lease>-*" fallback when the holder pod is gone — and refuses
// mirror-annotated, Pending and terminating pods.
func TestControllerRunningPodsAttribution(t *testing.T) {
	lease := cpLease("kube-system", "kube-controller-manager", "kube-controller-manager-pod_abc-123", 0, 0, time.Now())

	holder := corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "kube-controller-manager-pod", UID: "pod-uid",
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs",
			UID: "rs-uid", Controller: ptr.To(true),
		}},
	}}
	holder.Status.Phase = corev1.PodRunning
	sibling := corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "kube-controller-manager-pod-xyz", UID: "sib-uid",
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs",
			UID: "rs-uid", Controller: ptr.To(true),
		}},
	}}
	sibling.Status.Phase = corev1.PodRunning
	otherController := corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "unrelated", UID: "other-uid",
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "other",
			UID: "other-rs-uid", Controller: ptr.To(true),
		}},
	}}
	mirror := corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "kube-controller-manager-node1", Annotations: map[string]string{
			"kubernetes.io/config.mirror": "true",
		},
	}}
	pending := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "kube-controller-manager-pending"}}
	pending.Status.Phase = corev1.PodPending
	terminating := corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name:              "kube-controller-manager-dying",
		DeletionTimestamp: &metav1.Time{Time: time.Now()},
	}}
	unrelatedFallback := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "kube-controller-manager-orphan"}}
	unrelatedFallback.Status.Phase = corev1.PodRunning

	pods := []*corev1.Pod{&holder, &sibling, &otherController, &mirror,
		&pending, &terminating, &unrelatedFallback}

	got, ambiguous := controllerRunningPods(lease, pods)
	if ambiguous {
		t.Fatalf("positively-attributed set reported ambiguous: %v", got)
	}
	names := map[string]bool{}
	for _, p := range got {
		names[p.Name] = true
	}
	for _, want := range []string{"kube-controller-manager-pod", "kube-controller-manager-pod-xyz"} {
		if !names[want] {
			t.Fatalf("controller pod %s missing from %v", want, names)
		}
	}
	for _, unwant := range []string{"unrelated", "kube-controller-manager-node1",
		"kube-controller-manager-pending", "kube-controller-manager-dying",
		"kube-controller-manager-orphan"} {
		if names[unwant] {
			t.Fatalf("pod %s must not be attributed (got %v)", unwant, names)
		}
	}
	// When Pass 1 positively attributes the holder pod, the "<lease>-*"
	// prefix fallback does not run — "orphan" is excluded until the
	// holder pod is gone.

	// Holder pod gone: pods named "<lease name>-*" are still the
	// wedged controller's targets — a single-owner fallback set is
	// not ambiguous even though the only member has no owner ref.
	gone, fallbackAmbiguous := controllerRunningPods(lease,
		[]*corev1.Pod{&unrelatedFallback, &mirror})
	if len(gone) != 1 || gone[0].Name != "kube-controller-manager-orphan" {
		t.Fatalf("holder-gone fallback = %v, want only the <lease>-* pod", gone)
	}
	if fallbackAmbiguous {
		t.Fatal("single-owner fallback set reported ambiguous")
	}

	// Verbatim holder identity without the "_<uuid>" suffix matches.
	verbatimLease := cpLease("kube-system", "l", "pod_abc-123", 0, 0, time.Now())
	plainPod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod_abc-123", UID: "u"}}
	plainPod.Status.Phase = corev1.PodRunning
	if got, amb := controllerRunningPods(verbatimLease, []*corev1.Pod{&plainPod}); amb || len(got) != 1 {
		t.Fatalf("verbatim holder identity not matched: %v", got)
	}

	// Empty/nil holder identity and no "<lease>-*" pods → nothing.
	emptyLease := cpLease("kube-system", "empty", "", 0, 0, time.Now())
	if got, amb := controllerRunningPods(emptyLease, pods); amb || len(got) != 0 {
		t.Fatalf("empty holder identity attributed pods: %v", got)
	}
}

// The "<lease>-*" fallback matching pods from MORE than one
// controller owner is ambiguous: an expired cert-manager lease also
// name-matches cert-manager-cainjector / cert-manager-webhook
// replicas, and deleting the oldest would kill a healthy component.
func TestControllerRunningPodsAmbiguousFallback(t *testing.T) {
	lease := cpLease("cert-manager", "cert-manager", "", 0, 0, time.Now())
	controller := corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "cert-manager-controller-abc", UID: "u1",
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "Deployment",
			Name: "cert-manager-controller", UID: "dep-1", Controller: ptr.To(true),
		}},
	}}
	cainjector := corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "cert-manager-cainjector-xyz", UID: "u2",
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "Deployment",
			Name: "cert-manager-cainjector", UID: "dep-2", Controller: ptr.To(true),
		}},
	}}
	webhook := corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "cert-manager-webhook-www", UID: "u3",
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "Deployment",
			Name: "cert-manager-webhook", UID: "dep-3", Controller: ptr.To(true),
		}},
	}}
	for _, p := range []*corev1.Pod{&controller, &cainjector, &webhook} {
		p.Status.Phase = corev1.PodRunning
	}
	got, ambiguous := controllerRunningPods(lease,
		[]*corev1.Pod{&controller, &cainjector, &webhook})
	if !ambiguous {
		t.Fatalf("multi-controller fallback set not flagged ambiguous: %v", got)
	}
	if len(got) != 3 {
		t.Fatalf("ambiguous fallback pods = %v, want all three matches", got)
	}

	// A single-controller fallback set (one Deployment owning both
	// replicas) is positively attributable — not ambiguous.
	replica1 := corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "cert-manager-a", UID: "r1",
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "Deployment",
			Name: "cert-manager", UID: "dep-0", Controller: ptr.To(true),
		}},
	}}
	replica2 := replica1
	replica2.Name = "cert-manager-b"
	replica2.UID = "r2"
	replica2.Status.Phase = corev1.PodRunning
	replica1.Status.Phase = corev1.PodRunning
	got, ambiguous = controllerRunningPods(lease,
		[]*corev1.Pod{&replica1, &replica2})
	if ambiguous || len(got) != 2 {
		t.Fatalf("single-owner fallback = %v ambiguous=%v, want both pods, not ambiguous", got, ambiguous)
	}
}

// An expired lease whose holder pod is gone and whose "<lease>-*"
// fallback matches pods from MULTIPLE controllers heals nothing: the
// name-prefix guess is ambiguous (an expired cert-manager lease also
// matches cainjector/webhook replicas), so the oldest healthy
// component must survive while the lease still reports.
func TestLeaseGuardAmbiguousFallbackSkipsHeal(t *testing.T) {
	lease := cpLease("cert-manager", "cert-manager", "",
		20*time.Minute, 1, time.Now())
	cainjector := probetest.ReadyPodWithIP("cert-manager",
		"cert-manager-cainjector-abc", "10.0.0.21", nil)
	cainjector.OwnerReferences = []metav1.OwnerReference{{
		Kind: "Deployment", Name: "cert-manager-cainjector",
		UID: "dep-cainj", Controller: ptr.To(true)}}
	webhook := probetest.ReadyPodWithIP("cert-manager",
		"cert-manager-webhook-def", "10.0.0.22", nil)
	webhook.OwnerReferences = []metav1.OwnerReference{{
		Kind: "Deployment", Name: "cert-manager-webhook",
		UID: "dep-hook", Controller: ptr.To(true)}}
	cs := fake.NewSimpleClientset(lease, cainjector, webhook)
	_, ch := leaseGuardProber(cs)

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("expired lease with running pods must fail")
	}
	for _, name := range []string{"cert-manager-cainjector-abc", "cert-manager-webhook-def"} {
		if _, err := cs.CoreV1().Pods("cert-manager").Get(t.Context(), name, metav1.GetOptions{}); err != nil {
			t.Fatalf("ambiguous fallback must heal nothing — %s died: %v", name, err)
		}
	}
	m := probetest.FindMetric(t, "node_automation_controller_lease_unhealthy",
		map[string]string{"namespace": "cert-manager",
			"lease": "cert-manager", "reason": "expired_with_running_pods"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("lease must still report expired_with_running_pods: %v", m)
	}
}

// pruneTransitions drops only keys absent from the live set; a nil
// live map clears everything (live[k] is false for all keys).
func TestPruneTransitions(t *testing.T) {
	t.Run("stale removed, live retained", func(t *testing.T) {
		p := &controllerLeaseGuardCheck{transitions: map[string][]leaseTransitionSample{
			"gone":  {{transitions: 1}},
			"alive": {{transitions: 2}},
		}}
		p.pruneTransitions(map[string]bool{"alive": true})
		if _, ok := p.transitions["gone"]; ok {
			t.Fatal("stale entry not pruned")
		}
		if _, ok := p.transitions["alive"]; !ok {
			t.Fatal("live entry pruned")
		}
	})
	t.Run("empty live map clears history", func(t *testing.T) {
		p := &controllerLeaseGuardCheck{transitions: map[string][]leaseTransitionSample{
			"a": {}, "b": {},
		}}
		p.pruneTransitions(map[string]bool{})
		if len(p.transitions) != 0 {
			t.Fatalf("empty live map must clear history, kept %v", p.transitions)
		}
	})
	t.Run("nil live map behaves as empty (clears)", func(t *testing.T) {
		p := &controllerLeaseGuardCheck{transitions: map[string][]leaseTransitionSample{
			"a": {},
		}}
		p.pruneTransitions(nil)
		if len(p.transitions) != 0 {
			t.Fatalf("nil live map must clear history, kept %v", p.transitions)
		}
	})
}

type leaseGuardTestHarness struct {
	*controllerLeaseGuardCheck
	mc *probefw.ManagedCheck
}

func (h *leaseGuardTestHarness) Run(ctx context.Context) probefw.Result {
	return h.mc.Run(ctx)
}

// leaseGuardProber builds the prober carrying ONLY this check — the
// package's shared testProber list stays untouched while the check
// still rides the standard Deps/OpDyn wiring.
func leaseGuardProber(cs *fake.Clientset) (*probefw.Deps, *leaseGuardTestHarness) {
	p := probetest.NewDeps(cs, probetest.OpDyn())
	c := &controllerLeaseGuardCheck{Deps: p}
	mc := probefw.NewManagedCheck(p, probefw.CheckSpec{
		Name:      CheckNameControllerLeaseGuard,
		Gauge:     controllerLeaseUnhealthyGauge,
		WhyPrefix: "controller leases unhealthy: ",
		JoinSep:   ", ",
		Run:       c.run,
	})
	return p, &leaseGuardTestHarness{controllerLeaseGuardCheck: c, mc: mc}
}

// ksmOwnerRef builds the ReplicaSet controller ownerRef a real
// kube-state-metrics pod carries — the bounce heal refuses a
// controller-less pod (deleting it would never be recreated).
func ksmOwnerRef(rsName string) []metav1.OwnerReference {
	return []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "ReplicaSet",
		Name: rsName, UID: types.UID("rs-" + rsName), Controller: ptr.To(true),
	}}
}

// cpLease builds a control-plane Lease whose renewTime is renewAge
// old (relative to at), holder is the holderIdentity ("" leaves it
// unset) and transitions the spec.leaseTransitions counter.
func cpLease(ns, name, holder string, renewAge time.Duration,
	transitions int32, at time.Time) *coordinationv1.Lease {

	rt := metav1.NewMicroTime(at.Add(-renewAge))
	l := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: coordinationv1.LeaseSpec{
			RenewTime:        &rt,
			LeaseTransitions: ptr.To(transitions),
		},
	}
	if holder != "" {
		l.Spec.HolderIdentity = ptr.To(holder)
	}
	return l
}

// A lease whose transitions climbed >=5 inside the flap window is
// election churn — FAIL + gauge; the counter needs two samples, so
// the first sighting passes before the jump is observed.
func TestLeaseGuardFlapping(t *testing.T) {
	base := time.Now()
	cs := fake.NewSimpleClientset(
		cpLease("kube-system", "flux-leader", "a_1", time.Minute, 0, base))
	p, ch := leaseGuardProber(cs)
	probetest.FreezeNow(p, base)

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("first transitions sighting must pass: %+v", res)
	}

	l, err := cs.CoordinationV1().Leases("kube-system").
		Get(t.Context(), "flux-leader", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	*l.Spec.LeaseTransitions = 6
	if _, err := cs.CoordinationV1().Leases("kube-system").
		Update(t.Context(), l, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(p, base.Add(5*time.Minute))

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("flapping lease did not fail the check")
	}
	m := probetest.FindMetric(t, "node_automation_controller_lease_unhealthy",
		map[string]string{"namespace": "kube-system",
			"lease": "flux-leader", "reason": "flapping"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("lease_unhealthy flapping series = %v, want 1", m)
	}
}

// A stale renewTime (>10m, <2h) while the holder's pods still run is
// the wedged-elector signature — FAIL + gauge and the oldest Running
// controller pod gets a UID-preconditioned delete.
func TestLeaseGuardExpiredLeaseBouncesHolder(t *testing.T) {
	holder := probetest.ReadyPodWithIP("kube-system",
		"cilium-operator-7d9f4d5b8c-x1", "10.0.0.9", nil)
	holder.OwnerReferences = ksmOwnerRef("cilium-operator-7d9f4d5b8c")
	cs := fake.NewSimpleClientset(
		cpLease("kube-system", "cilium-operator",
			"cilium-operator-7d9f4d5b8c-x1_abc", 20*time.Minute, 1, time.Now()),
		holder)
	_, ch := leaseGuardProber(cs)

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("expired lease with running pods must fail")
	}
	if _, err := cs.CoreV1().Pods("kube-system").
		Get(t.Context(), "cilium-operator-7d9f4d5b8c-x1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("wedged holder pod was not bounced: %v", err)
	}
	m := probetest.FindMetric(t, "node_automation_controller_lease_unhealthy",
		map[string]string{"namespace": "kube-system",
			"lease": "cilium-operator", "reason": "expired_with_running_pods"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("lease_unhealthy expired series = %v, want 1", m)
	}
}

// The 30m cooldown suppresses a repeat bounce: the lease is still
// stale (still FAIL) but the respawned holder pod survives.
func TestLeaseGuardExpiredLeaseCooldown(t *testing.T) {
	orig := probetest.ReadyPodWithIP("kube-system",
		"cool-op-5bd4f9b7c9-x2", "10.0.0.11", nil)
	orig.OwnerReferences = ksmOwnerRef("cool-op-5bd4f9b7c9")
	cs := fake.NewSimpleClientset(
		cpLease("kube-system", "cool-op",
			"cool-op-5bd4f9b7c9-x2_def", 20*time.Minute, 1, time.Now()),
		orig)
	_, ch := leaseGuardProber(cs)

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("expired lease with running pods must fail")
	}
	if _, err := cs.CoreV1().Pods("kube-system").
		Get(t.Context(), "cool-op-5bd4f9b7c9-x2", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("first bounce never landed: %v", err)
	}

	// The controller respawns the pod — a second sweep inside the
	// cooldown must not delete it again.
	respawn := probetest.ReadyPodWithIP("kube-system",
		"cool-op-5bd4f9b7c9-x2", "10.0.0.12", nil)
	respawn.OwnerReferences = ksmOwnerRef("cool-op-5bd4f9b7c9")
	respawn.UID = types.UID("uid-respawn")
	if _, err := cs.CoreV1().Pods("kube-system").
		Create(t.Context(), respawn, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("still-stale lease must keep failing")
	}
	if _, err := cs.CoreV1().Pods("kube-system").
		Get(t.Context(), "cool-op-5bd4f9b7c9-x2", metav1.GetOptions{}); err != nil {
		t.Fatalf("cooldown did not suppress the repeat bounce: %v", err)
	}
}

// Deliberate maintenance (kured holding the node lock) gates the
// bounce — the stale lease still FAILs + reports, but no pod dies
// mid-drain.
func TestLeaseGuardExpiredLeaseMaintenanceGate(t *testing.T) {
	cs := fake.NewSimpleClientset(
		cpLease("kube-system", "gated-op",
			"gated-op-7f9c4dbb68-y3_ghi", 20*time.Minute, 1, time.Now()),
		probetest.ReadyPodWithIP("kube-system",
			"gated-op-7f9c4dbb68-y3", "10.0.0.13", nil),
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: "kured",
			Annotations: map[string]string{nodecond.KuredLockAnno: "w1"}}})
	_, ch := leaseGuardProber(cs)

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("expired lease must still fail under maintenance")
	}
	if _, err := cs.CoreV1().Pods("kube-system").
		Get(t.Context(), "gated-op-7f9c4dbb68-y3", metav1.GetOptions{}); err != nil {
		t.Fatalf("maintenance mutex did not gate the bounce: %v", err)
	}
}

// stateful-split-brain — a jump of 4 transitions inside 10m is thrashing: the
// dedicated gauge fires and the check fails, but below the flap
// threshold (5/15m) no unhealthy flapping series appears.
func TestLeaseGuardThrashing(t *testing.T) {
	testutil.CleanupMetric(t, controllerLeaseThrashingGauge, "kube-system", "thrash-op")
	base := time.Now()
	cs := fake.NewSimpleClientset(
		cpLease("kube-system", "thrash-op", "a_1", time.Minute, 0, base))
	p, ch := leaseGuardProber(cs)
	probetest.FreezeNow(p, base)

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("first transitions sighting must pass: %+v", res)
	}

	l, err := cs.CoordinationV1().Leases("kube-system").
		Get(t.Context(), "thrash-op", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	*l.Spec.LeaseTransitions = 4
	if _, err := cs.CoordinationV1().Leases("kube-system").
		Update(t.Context(), l, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(p, base.Add(8*time.Minute))

	res := probetest.Drive(t, t.Context(), ch.Deps, ch)
	if res.Pass {
		t.Fatal("4 transitions inside 10m did not fail the check")
	}
	m := probetest.FindMetric(t, "node_automation_controller_lease_thrashing",
		map[string]string{"namespace": "kube-system", "lease": "thrash-op"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("thrashing gauge = %v, want 1", m)
	}
	// Below the flap threshold — no flapping series.
	if m := probetest.FindMetric(t, "node_automation_controller_lease_unhealthy",
		map[string]string{"namespace": "kube-system",
			"lease": "thrash-op", "reason": "flapping"}); m != nil {
		t.Fatal("4/10m must not emit the flapping reason")
	}
}

// A lease renewing normally (fresh renewTime) with running pods is
// healthy — no finding, no delete.
func TestLeaseGuardFreshLeaseNoAction(t *testing.T) {
	cs := fake.NewSimpleClientset(
		cpLease("kube-system", "fresh-op",
			"fresh-op-6cd9e7f5a4-z4_jkl", time.Minute, 2, time.Now()),
		probetest.ReadyPodWithIP("kube-system",
			"fresh-op-6cd9e7f5a4-z4", "10.0.0.14", nil))
	_, ch := leaseGuardProber(cs)

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("fresh lease must pass: %+v", res)
	}
	if _, err := cs.CoreV1().Pods("kube-system").
		Get(t.Context(), "fresh-op-6cd9e7f5a4-z4", metav1.GetOptions{}); err != nil {
		t.Fatalf("healthy controller pod deleted: %v", err)
	}
}

// A lease stale past the 2h ceiling is an abandoned corpse, not a
// wedged elector — no finding even with pods running.
func TestLeaseGuardLongStaleLeaseIgnored(t *testing.T) {
	cs := fake.NewSimpleClientset(
		cpLease("node-ops", "corpse-op",
			"corpse-op-8bf4d7c9a5-w5_mno", 3*time.Hour, 4, time.Now()),
		probetest.ReadyPodWithIP("node-ops",
			"corpse-op-8bf4d7c9a5-w5", "10.0.0.15", nil))
	_, ch := leaseGuardProber(cs)

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("lease stale past the ceiling must pass: %+v", res)
	}
	if _, err := cs.CoreV1().Pods("node-ops").
		Get(t.Context(), "corpse-op-8bf4d7c9a5-w5", metav1.GetOptions{}); err != nil {
		t.Fatalf("corpse-lease pod deleted: %v", err)
	}
}

// A kube-state-metrics pod whose log tail shows a stuck 401 /
// expired SA token must persist the persistence window before the
// bounce fires — first sighting passes, past 10m the pod is deleted
// and the gauge reports the wedge.
func TestLeaseGuardKSMWedgeBounce(t *testing.T) {
	base := time.Now()
	pod := probetest.ReadyPodWithIP("monitoring",
		"kube-state-metrics-6cc5c9d9b4-x1", "10.0.0.7",
		map[string]string{"app.kubernetes.io/name": "kube-state-metrics"})
	pod.OwnerReferences = ksmOwnerRef("kube-state-metrics-6cc5c9d9b4")
	cs := fake.NewSimpleClientset(pod)
	p, ch := leaseGuardProber(cs)
	ch.ksmLogProbe = func(context.Context, *corev1.Pod) (string, time.Time, time.Time, error) {
		return leaseReasonKSMUnauthorized, time.Time{}, time.Time{}, nil
	}
	probetest.FreezeNow(p, base)

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("first wedge sighting inside the window must pass: %+v", res)
	}
	probetest.FreezeNow(p, base.Add(ksmWedgeMinAge+time.Minute))

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("persisted ksm wedge did not fail the check")
	}
	if _, err := cs.CoreV1().Pods("monitoring").
		Get(t.Context(), "kube-state-metrics-6cc5c9d9b4-x1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("wedged ksm pod was not bounced: %v", err)
	}
	m := probetest.FindMetric(t, "node_automation_controller_lease_unhealthy",
		map[string]string{"namespace": "monitoring",
			"lease": "kube-state-metrics-6cc5c9d9b4-x1", "reason": "ksm_unauthorized"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("lease_unhealthy ksm series = %v, want 1", m)
	}
}

// The persisted twin of TestLeaseGuardKSMWedgeBounce: an operator
// restart wiped the in-RAM ledger, but the pod carries a first-seen
// stamp already past ksmWedgeMinAge — the first post-restart sweep
// resumes the window and the bounce fires without a fresh 10m wait.
func TestLeaseGuardKSMWedgeRestartResume(t *testing.T) {
	pod := probetest.ReadyPodWithIP("monitoring",
		"kube-state-metrics-6cc5c9d9b4-x2", "10.0.0.8",
		map[string]string{"app.kubernetes.io/name": "kube-state-metrics"})
	pod.OwnerReferences = ksmOwnerRef("kube-state-metrics-6cc5c9d9b4")
	pod.Annotations = map[string]string{
		kube.AnnoFirstSeenKSMWedge: `{"monitoring/kube-state-metrics-6cc5c9d9b4-x2":"` +
			time.Now().Add(-(ksmWedgeMinAge + time.Minute)).
				UTC().Format(time.RFC3339) + `"}`}
	cs := fake.NewSimpleClientset(pod)
	_, ch := leaseGuardProber(cs)
	ch.ksmLogProbe = func(context.Context, *corev1.Pod) (string, time.Time, time.Time, error) {
		return leaseReasonKSMUnauthorized, time.Time{}, time.Time{}, nil
	}

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("persisted wedge window did not resume on the first post-restart sweep")
	}
	if _, err := cs.CoreV1().Pods("monitoring").
		Get(t.Context(), "kube-state-metrics-6cc5c9d9b4-x2", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("wedged ksm pod was not bounced on the resumed window: %v", err)
	}
}

// A pods-list failure in one namespace infra-fails the sweep with ONE
// grouped error + carry-forward per namespace — not once per stale
// lease sharing the same memoized failed list — and namespaces whose
// pod lists still work keep judging their leases: the flux-system
// transitions jump still lands as flapping on the following sweep.
func TestLeaseGuardPodsListErrorOncePerNamespace(t *testing.T) {
	base := time.Now()
	cs := fake.NewSimpleClientset(
		cpLease("kube-system", "op-a", "op-a-x_1", 20*time.Minute, 0, base),
		cpLease("kube-system", "op-b", "op-b-x_2", 20*time.Minute, 0, base),
		cpLease("flux-system", "flux-op", "flux-op-x_3", time.Minute, 0, base),
	)
	podLists := 0
	cs.PrependReactor("list", "pods",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			// The lease-side census lists cluster-wide (the snapshot
			// census shape) — count every pod LIST the sweep pays.
			podLists++
			return true, nil, errors.New("api down")
		})
	p, ch := leaseGuardProber(cs)
	probetest.FreezeNow(p, base)

	res := probetest.Drive(t, t.Context(), ch.Deps, ch)
	if res.Pass || res.Infra == nil {
		t.Fatalf("pods list failure must infra-fail the sweep: %+v", res)
	}
	if !strings.Contains(res.Infra.Error(), "list pods in kube-system") {
		t.Fatalf("Infra = %v, want the kube-system pods list error", res.Infra)
	}
	if podLists != 1 {
		t.Fatalf("pods listed %d times in one sweep, want 1 — the sweep snapshot shares ONE census between the lease loop and the KSM wedge scan, and its memoized error reaches both", podLists)
	}

	// kube-system's stale leases are skipped (no pods to judge the
	// expired signature against) but stay live in the ledger; a
	// namespace with working lists keeps being judged — the flux
	// lease's transitions jump lands as flapping next sweep.
	l, err := cs.CoordinationV1().Leases("flux-system").
		Get(t.Context(), "flux-op", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	*l.Spec.LeaseTransitions = 7
	if _, err := cs.CoordinationV1().Leases("flux-system").
		Update(t.Context(), l, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(p, base.Add(5*time.Minute))

	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); res.Pass {
		t.Fatal("flux-system flap must still fail the sweep")
	}
	m := probetest.FindMetric(t, "node_automation_controller_lease_unhealthy",
		map[string]string{"namespace": "flux-system",
			"lease": "flux-op", "reason": leaseReasonFlapping})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("flux-system flap series = %v, want 1", m)
	}
}

// ---------------------------------------------------------------------------
// carryNamespace — "not evaluated" must not read as "resolved"
// ---------------------------------------------------------------------------

// A namespace whose scan never ran this sweep (a list error) carries
// its HELD state forward: the emitted gauge tuples re-register under
// the same keys so Prune keeps the series, and the flap-history keys
// stay live so the persistence window is not re-armed. Only the
// failed namespace's keys carry — a working namespace's state is
// never the carry's business.
func TestCarryNamespaceRestoresHeldState(t *testing.T) {
	_, ch := leaseGuardProber(fake.NewSimpleClientset())

	// Land the state a completed sweep leaves behind, in TWO
	// namespaces so the prefix filter is exercised: one unhealthy
	// tuple + one thrashing tuple + flap history on kube-system,
	// matching state on flux-system.
	var rep, thrashRep probefw.SweepReport
	rep.Flag(controllerLeaseUnhealthyGauge,
		"kube-system/op-a/"+leaseReasonExpiredRunningPods,
		[]string{"kube-system", "op-a", leaseReasonExpiredRunningPods})
	rep.Flag(controllerLeaseUnhealthyGauge,
		"flux-system/op-b/"+leaseReasonFlapping,
		[]string{"flux-system", "op-b", leaseReasonFlapping})
	thrashRep.Flag(controllerLeaseThrashingGauge, "kube-system/op-a",
		[]string{"kube-system", "op-a"})
	thrashRep.Flag(controllerLeaseThrashingGauge, "flux-system/op-b",
		[]string{"flux-system", "op-b"})
	rep.Close(ch.mc.Emitted(), controllerLeaseUnhealthyGauge.DeleteLabelValues)
	thrashRep.Close(&ch.thrashEmitted,
		controllerLeaseThrashingGauge.DeleteLabelValues)
	ch.transitions = map[string][]leaseTransitionSample{
		"kube-system/op-a": {{at: time.Now(), transitions: 7}},
		"flux-system/op-b": {{at: time.Now(), transitions: 2}},
	}

	var carryRep, carryThrash probefw.SweepReport
	liveLeases := map[string]bool{}
	ch.carryNamespace(&carryRep, &carryThrash, liveLeases, ch.mc.Emitted().Last(), "kube-system")

	if got := carryRep.Flagged(); got != 1 {
		t.Fatalf("carried unhealthy tuples = %d, want 1 — kube-system's tuple only", got)
	}
	if got := carryThrash.Flagged(); got != 1 {
		t.Fatalf("carried thrashing tuples = %d, want 1 — kube-system's tuple only", got)
	}
	if !liveLeases["kube-system/op-a"] {
		t.Fatal("kube-system's flap history dropped — the window would re-arm on one API flap")
	}
	if liveLeases["flux-system/op-b"] {
		t.Fatal("flux-system's transitions leaked into kube-system's carry")
	}
}

// Standalone pods (GetControllerOf == nil) matching an expired lease's
// holderIdentity or "<lease>-*" prefix must still trigger detection but
// must never be deleted because no controller would recreate them.
func TestLeaseGuardSkipsStandalonePodHeal(t *testing.T) {
	lease := cpLease("kube-system", "solo-worker", "solo-worker-pod_123",
		20*time.Minute, 1, time.Now())
	standalone := probetest.ReadyPodWithIP("kube-system", "solo-worker-pod", "10.0.0.55", nil)
	cs := fake.NewSimpleClientset(lease, standalone)
	_, ch := leaseGuardProber(cs)

	res := probetest.Drive(t, t.Context(), ch.Deps, ch)
	if res.Pass {
		t.Fatal("expired lease with running standalone pod must fail")
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "solo-worker-pod", metav1.GetOptions{}); err != nil {
		t.Fatalf("standalone pod without controller owner was deleted: %v", err)
	}
}

func TestLeaseGuardMonitorsK0smotronAndCAPINamespaces(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		ns    string
		lease string
	}{
		{"k0smotron", "k0smotron-operator-leader"},
		{"capi-system", "controller-leader-election-capi"},
	} {
		t.Run(tc.ns, func(t *testing.T) {
			testutil.CleanupMetric(t, controllerLeaseUnhealthyGauge, tc.ns, tc.lease, leaseReasonExpiredRunningPods)
			lease := cpLease(tc.ns, tc.lease, tc.lease+"-0_abc", 20*time.Minute, 1, now)
			pod := probetest.ReadyPodWithIP(tc.ns, tc.lease+"-0", "10.0.0.61", nil)
			cs := fake.NewSimpleClientset(lease, pod)
			_, ch := leaseGuardProber(cs)

			res := probetest.Drive(t, t.Context(), ch.Deps, ch)
			if res.Pass {
				t.Fatalf("expired lease in %s with running pod must fail sweep", tc.ns)
			}
			m := probetest.FindMetric(t, "node_automation_controller_lease_unhealthy",
				map[string]string{"namespace": tc.ns, "lease": tc.lease, "reason": leaseReasonExpiredRunningPods})
			if m == nil || m.GetGauge().GetValue() != 1 {
				t.Fatalf("lease_unhealthy metric for %s/%s = %v, want 1", tc.ns, tc.lease, m)
			}
		})
	}
}
