// operator_selfheal_test.go — the operator-workqueue-watchdog operator-workqueue watchdog
// driven through the fake clientset + fake dynamic client (the
// self-healing checks half of the old self_healing_checks_test.go).
package apiserver

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// shLease builds a leader-election Lease renewing `age` before `at`.
func shLease(ns, name, holder string, age time.Duration, at time.Time) *coordinationv1.Lease {
	rt := metav1.NewMicroTime(at.Add(-age))
	return &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: coordinationv1.LeaseSpec{
			RenewTime:      &rt,
			HolderIdentity: &holder,
		},
	}
}

// shCtlrOwned returns the ReplicaSet controller owner reference a
// leader-pod fixture carries under `controller` — healOperatorLeader
// only deletes pods a controller will recreate, and keys the cooldown
// on kube.PodControllerKey (the controller name), so replacement
// leaders must share the controller name for the cooldown to carry.
func shCtlrOwned(controller string) []metav1.OwnerReference {
	ctlr := true
	return []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "ReplicaSet",
		Name: controller, UID: types.UID(controller + "-uid"),
		Controller: &ctlr,
	}}
}

// shRenewLease moves renewTime to just before `at` — the "still
// renewing" precondition the watchdog requires as test time advances.
func shRenewLease(t *testing.T, cs *fake.Clientset, ns, name string, at time.Time) {
	t.Helper()
	lease, err := cs.CoordinationV1().Leases(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get lease %s/%s: %v", ns, name, err)
	}
	rt := metav1.NewMicroTime(at.Add(-2 * time.Second))
	lease.Spec.RenewTime = &rt
	if _, err := cs.CoordinationV1().Leases(ns).
		Update(ctx, lease, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("renew lease: %v", err)
	}
}

func shOpFrozenGauge(t *testing.T, operator, reason string) (float64, bool) {
	t.Helper()
	m := probetest.FindMetric(t, "node_automation_operator_workqueue_frozen",
		map[string]string{"operator": operator, "reason": reason})
	if m == nil {
		return 0, false
	}
	return m.GetGauge().GetValue(), true
}

func shOpHealsCount(t *testing.T, operator, reason string) float64 {
	t.Helper()
	m := probetest.FindMetric(t, "node_automation_operator_workqueue_heals_total",
		map[string]string{"operator": operator, "reason": reason})
	if m == nil {
		return 0
	}
	return m.GetCounter().GetValue()
}

// ---------------------------------------------------------------------------
// operator-workqueue-watchdog — stuck predicates
// ---------------------------------------------------------------------------

func TestOperatorStuckPredicates(t *testing.T) {
	stale := probetest.UnstructuredObj("scylla.scylladb.com/v1", "ScyllaCluster", "scylla", "db", 5, 3)
	if !staleObservedGeneration(stale) {
		t.Fatal("observedGeneration<generation must read as stuck")
	}
	caught := probetest.UnstructuredObj("scylla.scylladb.com/v1", "ScyllaCluster", "scylla", "db", 5, 5)
	if staleObservedGeneration(caught) {
		t.Fatal("observedGeneration==generation must not read as stuck")
	}
	// No status at all — the controller never touched the object:
	// observedGeneration reads 0 < generation → the strongest stuck
	// signal there is.
	never := probetest.UnstructuredObj("scylla.scylladb.com/v1", "ScyllaCluster", "scylla", "db", 1, 0)
	if !staleObservedGeneration(never) {
		t.Fatal("missing observedGeneration must read as stuck")
	}
	// Populated status WITHOUT status.observedGeneration (omitted/null) or
	// with explicit observedGeneration=0 alongside populated conditions/phase
	// means the CRD does not implement/populate status.observedGeneration —
	// must NOT false-positive.
	noOGWithPhase := probetest.UnstructuredObj("dragonflydb.io/v1alpha1", "Dragonfly", "db", "cache", 3, 0)
	_ = unstructured.SetNestedField(noOGWithPhase.Object, "Ready", "status", "phase")
	if staleObservedGeneration(noOGWithPhase) {
		t.Fatal("populated status without observedGeneration must not read as stale_observed_generation")
	}
	nullOGWithConds := probetest.UnstructuredObj("external-secrets.io/v1", "ExternalSecret", "apps", "es", 3, 0)
	_ = unstructured.SetNestedField(nullOGWithConds.Object, nil, "status", "observedGeneration")
	_ = unstructured.SetNestedSlice(nullOGWithConds.Object, []any{
		map[string]any{"type": "Ready", "status": "True"},
	}, "status", "conditions")
	if staleObservedGeneration(nullOGWithConds) {
		t.Fatal("null observedGeneration with populated status must not read as stale_observed_generation")
	}
	zeroOGWithConds := probetest.UnstructuredObj("example.io/v1", "Widget", "apps", "w1", 3, 0)
	_ = unstructured.SetNestedField(zeroOGWithConds.Object, int64(0), "status", "observedGeneration")
	_ = unstructured.SetNestedSlice(zeroOGWithConds.Object, []any{
		map[string]any{"type": "Ready", "status": "True"},
	}, "status", "conditions")
	if staleObservedGeneration(zeroOGWithConds) {
		t.Fatal("observedGeneration=0 with populated conditions must not read as stale_observed_generation")
	}
	zeroOGWithPhase := probetest.UnstructuredObj("example.io/v1", "Widget", "apps", "w2", 3, 0)
	_ = unstructured.SetNestedField(zeroOGWithPhase.Object, int64(0), "status", "observedGeneration")
	_ = unstructured.SetNestedField(zeroOGWithPhase.Object, "Ready", "status", "phase")
	if staleObservedGeneration(zeroOGWithPhase) {
		t.Fatal("observedGeneration=0 with populated phase must not read as stale_observed_generation")
	}
	zeroOGNoSignals := probetest.UnstructuredObj("scylla.scylladb.com/v1", "ScyllaCluster", "scylla", "db", 2, 0)
	_ = unstructured.SetNestedField(zeroOGNoSignals.Object, int64(0), "status", "observedGeneration")
	if !staleObservedGeneration(zeroOGNoSignals) {
		t.Fatal("observedGeneration=0 without conditions or phase must still read as stuck")
	}

	// Certificate condition-level observedGeneration predicate.
	certNoConds := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate", "apps", "tls", 2, 0)
	if condObservedGenStale(certNoConds) {
		t.Fatal("Certificate without conditions must not double-fire stale_observed_generation")
	}
	certHealthy := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate", "apps", "tls", 2, 0)
	_ = unstructured.SetNestedSlice(certHealthy.Object, []any{
		map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(2)},
	}, "status", "conditions")
	if condObservedGenStale(certHealthy) {
		t.Fatal("Certificate with matching condition observedGeneration must not read as stuck")
	}
	certStale := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate", "apps", "tls", 3, 0)
	_ = unstructured.SetNestedSlice(certStale.Object, []any{
		map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(1)},
	}, "status", "conditions")
	if !condObservedGenStale(certStale) {
		t.Fatal("Certificate with lagging condition observedGeneration must read as stuck")
	}
	certNoCondOG := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate", "apps", "tls", 3, 0)
	_ = unstructured.SetNestedSlice(certNoCondOG.Object, []any{
		map[string]any{"type": "Ready", "status": "True"},
	}, "status", "conditions")
	if condObservedGenStale(certNoCondOG) {
		t.Fatal("conditions without observedGeneration field must not read as stale")
	}
	certZeroCondOG := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate", "apps", "tls", 3, 0)
	_ = unstructured.SetNestedSlice(certZeroCondOG.Object, []any{
		map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(0)},
	}, "status", "conditions")
	if condObservedGenStale(certZeroCondOG) {
		t.Fatal("conditions with observedGeneration=0 must not read as stale")
	}

	// Suspended flux objects are parked, not stuck.
	suspended := probetest.UnstructuredObj("helm.toolkit.fluxcd.io/v2", "HelmRelease", "apps", "hr", 5, 3)
	_ = unstructured.SetNestedField(suspended.Object, true, "spec", "suspend")
	if fluxUnsuspendedStaleGen(suspended) {
		t.Fatal("suspended HelmRelease must not count as stuck")
	}
	active := probetest.UnstructuredObj("helm.toolkit.fluxcd.io/v2", "HelmRelease", "apps", "hr", 5, 3)
	if !fluxUnsuspendedStaleGen(active) {
		t.Fatal("non-suspended stale HelmRelease must count as stuck")
	}

	// Gateway-API: empty/absent status.parents reads as stuck; the
	// generation signal lives inside each parent's conditions —
	// these types carry no top-level status.observedGeneration.
	route := probetest.UnstructuredObj("gateway.networking.k8s.io/v1", "HTTPRoute", "apps", "r", 1, 0)
	if !gatewayStatusStuck(route) {
		t.Fatal("route with no status.parents must read as stuck")
	}
	_ = unstructured.SetNestedSlice(route.Object,
		[]any{map[string]any{
			"parentRef": map[string]any{"name": "gw"},
			"conditions": []any{map[string]any{
				"type": "Accepted", "status": "True", "observedGeneration": int64(1)}},
		}},
		"status", "parents")
	if gatewayStatusStuck(route) {
		t.Fatal("route attached at the current generation must not read as stuck")
	}
	staleRoute := probetest.UnstructuredObj("gateway.networking.k8s.io/v1", "HTTPRoute", "apps", "r", 5, 0)
	_ = unstructured.SetNestedSlice(staleRoute.Object,
		[]any{map[string]any{
			"parentRef": map[string]any{"name": "gw"},
			"conditions": []any{map[string]any{
				"type": "Accepted", "status": "True", "observedGeneration": int64(3)}},
		}},
		"status", "parents")
	if !gatewayStatusStuck(staleRoute) {
		t.Fatal("route whose parents only saw gen 3 must read as stuck at gen 5")
	}
}

// ---------------------------------------------------------------------------
// operator-workqueue-watchdog — operator-workqueue-watchdog
// ---------------------------------------------------------------------------

// No Lease at all → nothing to judge, the check stays quiet.
func TestCheckOperatorWorkqueuesNoLeaseQuiet(t *testing.T) {
	p := testProberDyn(fake.NewSimpleClientset(), probetest.OpDyn())
	if res := probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps)); !res.Pass || res.Infra != nil {
		t.Fatalf("absent leases must pass quietly, got %+v", res)
	}
}

// A stale renewTime means the holder is GONE — a dead operator is a
// different failure class; the check neither tracks nor freezes.
func TestCheckOperatorWorkqueuesStaleLeaseQuiet(t *testing.T) {
	base := time.Now()
	cs := fake.NewSimpleClientset(
		shLease("scylla-operator", "scylla-operator-lock",
			"scylla-operator-abc_uid", 5*time.Minute, base))
	stuck := probetest.UnstructuredObj("scylla.scylladb.com/v1", "ScyllaCluster",
		"scylla", "db", 5, 3)
	p := testProberDyn(cs, probetest.OpDyn(stuck))
	p.Now = func() time.Time { return base }

	if res := probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps)); !res.Pass {
		t.Fatalf("stale lease must pass quietly, got %+v", res)
	}
	if keys := probetest.LedgerKeys(&probetest.MustCheck[*operatorWorkqueueCheck](t, p).opFirstSeen); len(keys) != 0 {
		t.Fatalf("stale-lease operator must not be tracked: %v", keys)
	}
}

// A renewing Lease plus a ScyllaCluster stuck on
// observedGeneration<generation: first sighting tracks silently, past
// the 20m window the gauge goes to 1 AND the leader pod is deleted —
// holderIdentity's "<pod>_<uuid>" prefix resolves it.
func TestCheckOperatorWorkqueuesStuckThenHeals(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "scylla-operator", kcmReasonStaleGen)
	base := time.Now()
	leader := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "scylla-operator", Name: "scylla-operator-7d9f",
			UID:             types.UID("leader-uid-1"),
			Labels:          map[string]string{"app.kubernetes.io/name": "scylla-operator"},
			OwnerReferences: shCtlrOwned("scylla-operator-6f9d"),
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	cs := fake.NewSimpleClientset(
		shLease("scylla-operator", "scylla-operator-lock",
			"scylla-operator-7d9f_3f2a1", 2*time.Second, base),
		leader)
	stuck := probetest.UnstructuredObj("scylla.scylladb.com/v1", "ScyllaCluster",
		"scylla", "db", 5, 3)
	p := testProberDyn(cs, probetest.OpDyn(stuck))
	p.Now = func() time.Time { return base }
	before := shOpHealsCount(t, "scylla-operator", kcmReasonStaleGen)

	// First sighting — tracked, not frozen, no heal.
	if res := probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps)); !res.Pass {
		t.Fatalf("first-seen signature must pass: %+v", res)
	}
	if keys := probetest.LedgerKeys(&probetest.MustCheck[*operatorWorkqueueCheck](t, p).opFirstSeen); len(keys) != 1 {
		t.Fatalf("signature not tracked: %v", keys)
	}
	if v, ok := shOpFrozenGauge(t, "scylla-operator", kcmReasonStaleGen); ok && v != 0 {
		t.Fatalf("frozen gauge = %v before the window, want absent/0", v)
	}
	if _, err := cs.CoreV1().Pods("scylla-operator").
		Get(ctx, "scylla-operator-7d9f", metav1.GetOptions{}); err != nil {
		t.Fatal("leader pod must not be deleted before the stuck window")
	}

	// Past the 20m stuck window — frozen + healed.
	at := base.Add(21 * time.Minute)
	shRenewLease(t, cs, "scylla-operator", "scylla-operator-lock", at)
	p.Now = func() time.Time { return at }
	res := probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("stuck >=20m with a renewing lease must FAIL")
	}
	if v, _ := shOpFrozenGauge(t, "scylla-operator", kcmReasonStaleGen); v != 1 {
		t.Fatalf("frozen gauge = %v, want 1", v)
	}
	_, err := cs.CoreV1().Pods("scylla-operator").
		Get(ctx, "scylla-operator-7d9f", metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("leader pod must be deleted, got err=%v", err)
	}
	if got := shOpHealsCount(t, "scylla-operator", kcmReasonStaleGen); got != before+1 {
		t.Fatalf("heals total = %v, want %v", got, before+1)
	}
	// The heal stamp landed on the Lease — the durable cooldown.
	gotLease, err := cs.CoordinationV1().Leases("scylla-operator").
		Get(ctx, "scylla-operator-lock", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gotLease.Annotations[operatorHealAnno] == "" {
		t.Fatal("heal stamp annotation missing on the Lease")
	}
}

// Inside the 1h heal cooldown a replacement leader is left alone —
// the wider of the in-RAM ledger and the persisted stamp governs.
func TestCheckOperatorWorkqueuesHealCooldown(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "scylla-operator", kcmReasonStaleGen)
	base := time.Now()
	cs := fake.NewSimpleClientset(
		shLease("scylla-operator", "scylla-operator-lock",
			"scylla-operator-7d9f_3f2a1", 2*time.Second, base),
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "scylla-operator", Name: "scylla-operator-7d9f",
			UID:             types.UID("leader-uid-1"),
			Labels:          map[string]string{"app.kubernetes.io/name": "scylla-operator"},
			OwnerReferences: shCtlrOwned("scylla-operator-6f9d"),
		},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		})
	stuck := probetest.UnstructuredObj("scylla.scylladb.com/v1", "ScyllaCluster",
		"scylla", "db", 5, 3)
	p := testProberDyn(cs, probetest.OpDyn(stuck))
	p.Now = func() time.Time { return base }
	// Seed first-seen long ago so the signature is already frozen.
	probetest.MustCheck[*operatorWorkqueueCheck](t, p).opFirstSeen.
		Observe("scylla-operator/scyllaclusters/scylla/db/"+kcmReasonStaleGen, base.Add(-time.Hour))

	res := probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("precondition: stuck signature must FAIL")
	}
	// Replacement leader (new name suffix, new uid) inside the
	// cooldown — must NOT be deleted.
	replacement := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "scylla-operator", Name: "scylla-operator-88zz",
		UID:             types.UID("leader-uid-2"),
		Labels:          map[string]string{"app.kubernetes.io/name": "scylla-operator"},
		OwnerReferences: shCtlrOwned("scylla-operator-6f9d"),
	},
		Status: corev1.PodStatus{Phase: corev1.PodRunning}}
	if _, err := cs.CoreV1().Pods("scylla-operator").
		Create(ctx, replacement, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	at := base.Add(10 * time.Minute)
	shRenewLease(t, cs, "scylla-operator", "scylla-operator-lock", at)
	lease, _ := cs.CoordinationV1().Leases("scylla-operator").
		Get(ctx, "scylla-operator-lock", metav1.GetOptions{})
	holder := "scylla-operator-88zz_9b8c"
	lease.Spec.HolderIdentity = &holder
	if _, err := cs.CoordinationV1().Leases("scylla-operator").
		Update(ctx, lease, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	p.Now = func() time.Time { return at }
	res = probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("still-stuck signature must keep FAILING")
	}
	if _, err := cs.CoreV1().Pods("scylla-operator").
		Get(ctx, "scylla-operator-88zz", metav1.GetOptions{}); err != nil {
		t.Fatal("replacement leader deleted inside the 1h cooldown")
	}
}

// A fresh prober whose opHealed ledger is empty must STILL honor the
// cooldown — the persisted Lease annotation carries it across
// operator restarts.
func TestCheckOperatorWorkqueuesPersistedCooldown(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "scylla-operator", kcmReasonStaleGen)
	base := time.Now()
	lease := shLease("scylla-operator", "scylla-operator-lock",
		"scylla-operator-7d9f_3f2a1", 2*time.Second, base)
	lease.Annotations = map[string]string{
		operatorHealAnno: base.Add(-10 * time.Minute).UTC().Format(time.RFC3339),
	}
	cs := fake.NewSimpleClientset(lease,
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "scylla-operator", Name: "scylla-operator-7d9f",
			UID:             types.UID("leader-uid-1"),
			Labels:          map[string]string{"app.kubernetes.io/name": "scylla-operator"},
			OwnerReferences: shCtlrOwned("scylla-operator-6f9d"),
		},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		})
	stuck := probetest.UnstructuredObj("scylla.scylladb.com/v1", "ScyllaCluster",
		"scylla", "db", 5, 3)
	p := testProberDyn(cs, probetest.OpDyn(stuck))
	p.Now = func() time.Time { return base }
	probetest.MustCheck[*operatorWorkqueueCheck](t, p).opFirstSeen.
		Observe("scylla-operator/scyllaclusters/scylla/db/"+kcmReasonStaleGen, base.Add(-time.Hour))

	res := probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("stuck signature must FAIL regardless of heal cooldown")
	}
	if _, err := cs.CoreV1().Pods("scylla-operator").
		Get(ctx, "scylla-operator-7d9f", metav1.GetOptions{}); err != nil {
		t.Fatal("leader pod deleted inside the persisted cooldown")
	}
}

// Deliberate maintenance defers the heal: a cordoned node means a
// drain is in flight — killing a leader mid-drain is never safe.
// The frozen gauge still fires: detection and remediation are
// independent.
func TestCheckOperatorWorkqueuesMaintenanceDefers(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "scylla-operator", kcmReasonStaleGen)
	base := time.Now()
	cordoned := testutil.Node("n1", corev1.ConditionTrue, nil)
	cordoned.Spec.Unschedulable = true
	cs := fake.NewSimpleClientset(cordoned,
		shLease("scylla-operator", "scylla-operator-lock",
			"scylla-operator-7d9f_3f2a1", 2*time.Second, base),
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "scylla-operator", Name: "scylla-operator-7d9f",
			UID:             types.UID("leader-uid-1"),
			Labels:          map[string]string{"app.kubernetes.io/name": "scylla-operator"},
			OwnerReferences: shCtlrOwned("scylla-operator-6f9d"),
		},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		})
	stuck := probetest.UnstructuredObj("scylla.scylladb.com/v1", "ScyllaCluster",
		"scylla", "db", 5, 3)
	p := testProberDyn(cs, probetest.OpDyn(stuck))
	p.Now = func() time.Time { return base }
	probetest.MustCheck[*operatorWorkqueueCheck](t, p).opFirstSeen.
		Observe("scylla-operator/scyllaclusters/scylla/db/"+kcmReasonStaleGen, base.Add(-time.Hour))

	res := probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("maintenance must defer the heal, not the detection")
	}
	if v, _ := shOpFrozenGauge(t, "scylla-operator", kcmReasonStaleGen); v != 1 {
		t.Fatalf("frozen gauge = %v during maintenance, want 1", v)
	}
	if _, err := cs.CoreV1().Pods("scylla-operator").
		Get(ctx, "scylla-operator-7d9f", metav1.GetOptions{}); err != nil {
		t.Fatal("leader pod deleted during maintenance")
	}
}

// A suspended HelmRelease is parked, not stuck — the flux path must
// not freeze on deliberately-suspended objects.
func TestCheckOperatorWorkqueuesSuspendedFluxIgnored(t *testing.T) {
	operatorWorkqueueFrozenGauge.DeleteLabelValues("helm-controller", kcmReasonStaleGen)
	base := time.Now()
	cs := fake.NewSimpleClientset(
		shLease("flux-system", "helm-controller-leader-election",
			"helm-controller-aa_uid", 2*time.Second, base))
	suspended := probetest.UnstructuredObj("helm.toolkit.fluxcd.io/v2", "HelmRelease",
		"apps", "hr", 5, 3)
	_ = unstructured.SetNestedField(suspended.Object, true, "spec", "suspend")
	p := testProberDyn(cs, probetest.OpDyn(suspended))
	p.Now = func() time.Time { return base }
	probetest.MustCheck[*operatorWorkqueueCheck](t, p).opFirstSeen.
		Observe("helm-controller/helmreleases/apps/hr/"+kcmReasonStaleGen, base.Add(-time.Hour))

	if res := probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps)); !res.Pass {
		t.Fatalf("suspended HelmRelease must not freeze the check: %+v", res)
	}
	if _, ok := probetest.MustCheck[*operatorWorkqueueCheck](t, p).opFirstSeen.
		Seen("helm-controller/helmreleases/apps/hr", base); ok {
		t.Fatal("suspended-object tracking must be pruned")
	}
}

// When the leader can't be resolved by holderIdentity, the operator's
// pod label selector inside the Lease's namespace picks the pod.
func TestCheckOperatorWorkqueuesSelectorFallback(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "dragonfly-operator", opReasonNoPhase)
	base := time.Now()
	opPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace:       "dragonfly-operator-system",
		Name:            "dragonfly-operator-controller-manager-6f8bc-xy",
		UID:             types.UID("dr-uid-1"),
		Labels:          map[string]string{"control-plane": "controller-manager"},
		OwnerReferences: shCtlrOwned("dragonfly-operator-6f8bc"),
	},
		Status: corev1.PodStatus{Phase: corev1.PodRunning}}
	cs := fake.NewSimpleClientset(
		// Holder identity names a pod that doesn't exist (opaque
		// suffix) — the selector must resolve the real one.
		shLease("dragonfly-operator-system", "7898635c.dragonflydb.io",
			"does-not-exist_uuid", 2*time.Second, base),
		opPod)
	stuck := probetest.UnstructuredObj("dragonflydb.io/v1alpha1", "Dragonfly",
		"db", "cache", 9, 0)
	p := testProberDyn(cs, probetest.OpDyn(stuck))
	p.Now = func() time.Time { return base }
	probetest.MustCheck[*operatorWorkqueueCheck](t, p).opFirstSeen.
		Observe("dragonfly-operator/dragonflies/db/cache/"+opReasonNoPhase, base.Add(-time.Hour))

	if res := probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps)); res.Pass {
		t.Fatal("stuck dragonfly must FAIL")
	}
	if _, err := cs.CoreV1().Pods("dragonfly-operator-system").
		Get(ctx, opPod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("selector fallback must delete the resolved leader pod, err=%v", err)
	}
}

// ---------------------------------------------------------------------------
// operator-watchdog-leases — podNS override + leaseOptional + multi-candidate leases
// ---------------------------------------------------------------------------

// cert-manager elects its leader in kube-system but runs its pods in
// the cert-manager namespace — the heal must resolve and delete the
// pod in cert-manager, never a same-named pod in kube-system.
func TestCheckOperatorWorkqueuesCertManagerPodNS(t *testing.T) {
	base := time.Now()
	cs := fake.NewSimpleClientset(
		shLease("kube-system", "cert-manager-controller",
			"cert-manager-cm-7d9f_uid", 2*time.Second, base),
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "cert-manager", Name: "cert-manager-cm-7d9f",
			UID:             types.UID("cm-leader-1"),
			Labels:          map[string]string{"app.kubernetes.io/name": "cert-manager"},
			OwnerReferences: shCtlrOwned("cert-manager-7d9f"),
		},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		},
		// Decoy: same selector, wrong namespace — must survive.
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: "cert-manager-cm-7d9f",
			UID:    types.UID("cm-decoy"),
			Labels: map[string]string{"app.kubernetes.io/name": "cert-manager"},
		}})
	stuck := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate",
		"apps", "tls", 5, 3)
	p := testProberDyn(cs, probetest.OpDyn(stuck))
	p.Now = func() time.Time { return base }
	probetest.MustCheck[*operatorWorkqueueCheck](t, p).opFirstSeen.
		Observe("cert-manager/certificates/apps/tls/"+opReasonNoConditions, base.Add(-time.Hour))

	res := probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("stuck certificate must FAIL")
	}
	if _, err := cs.CoreV1().Pods("cert-manager").
		Get(ctx, "cert-manager-cm-7d9f", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("cert-manager-ns leader pod must be deleted, err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("kube-system").
		Get(ctx, "cert-manager-cm-7d9f", metav1.GetOptions{}); err != nil {
		t.Fatal("kube-system decoy pod must NOT be touched (podNS override)")
	}
}

// dragonfly-operator runs --leader-elect disabled (replicas:1): no
// Lease exists at all, so the Running-pod fallback must carry both
// the liveness proof and the heal path. A healthy Dragonfly with
// status.phase="Ready" and no status.observedGeneration must NOT trigger.
func TestCheckOperatorWorkqueuesDragonflyLeaseOptional(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "dragonfly-operator", opReasonNoPhase)
	base := time.Now()
	opPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       kube.DragonflyOperatorNS,
			Name:            "dragonfly-operator-controller-manager-6f8bc-xy",
			UID:             types.UID("dr-op-1"),
			Labels:          map[string]string{"control-plane": "controller-manager"},
			OwnerReferences: shCtlrOwned("dragonfly-operator-6f8bc"),
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	// Healthy Dragonfly: status.phase="Ready", no status.observedGeneration.
	healthy := probetest.UnstructuredObj("dragonflydb.io/v1alpha1", "Dragonfly",
		"db", "cache-ok", 9, 0)
	_ = unstructured.SetNestedField(healthy.Object, "Ready", "status", "phase")
	csHealthy := fake.NewSimpleClientset(opPod)
	pHealthy := testProberDyn(csHealthy, probetest.OpDyn(healthy))
	pHealthy.Now = func() time.Time { return base }
	if res := probetest.MustCheck[*operatorWorkqueueCheck](t, pHealthy).Run(probetest.SweepCtx(ctx, pHealthy.Deps)); !res.Pass {
		t.Fatalf("healthy Dragonfly with phase=Ready and no observedGeneration must pass: %+v", res)
	}
	if _, err := csHealthy.CoreV1().Pods(kube.DragonflyOperatorNS).
		Get(ctx, opPod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("healthy Dragonfly deleted leader pod: %v", err)
	}

	// NO lease — leaseOptional must carry the check when status.phase is absent.
	cs := fake.NewSimpleClientset(opPod)
	stuck := probetest.UnstructuredObj("dragonflydb.io/v1alpha1", "Dragonfly",
		"db", "cache", 9, 0)
	p := testProberDyn(cs, probetest.OpDyn(stuck))
	p.Now = func() time.Time { return base }
	probetest.MustCheck[*operatorWorkqueueCheck](t, p).opFirstSeen.
		Observe("dragonfly-operator/dragonflies/db/cache/"+opReasonNoPhase, base.Add(-time.Hour))

	res := probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("stuck dragonfly with live pod must FAIL (leaseOptional)")
	}
	if _, err := cs.CoreV1().Pods(kube.DragonflyOperatorNS).
		Get(ctx, opPod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("selector-fallback heal must delete the pod, err=%v", err)
	}
}

// operatorLease tries every candidate name — the second entry wins
// when the first is absent (Percona/medik8s election-id rotation).
func TestOperatorLeaseCandidateFallback(t *testing.T) {
	base := time.Now()
	cs := fake.NewSimpleClientset(
		shLease("operators", "second-choice",
			"holder_uid", 2*time.Second, base))
	op := operatorTarget{
		name: "x", leaseNS: "operators",
		leaseNames: []string{"missing-first", "second-choice"},
	}
	p := testProberDyn(cs, probetest.OpDyn())
	lease, err := probetest.MustCheck[*operatorWorkqueueCheck](t, p).operatorLease(ctx, op)
	if err != nil {
		t.Fatalf("operatorLease: %v", err)
	}
	if lease == nil || lease.Name != "second-choice" {
		t.Fatalf("lease = %v, want second-choice", lease)
	}
	// All candidates absent → (nil, nil), not an error.
	op.leaseNames = []string{"missing-first", "missing-second"}
	lease, err = probetest.MustCheck[*operatorWorkqueueCheck](t, p).operatorLease(ctx, op)
	if err != nil || lease != nil {
		t.Fatalf("absent candidates must give (nil,nil), got %v, %v", lease, err)
	}
}

// A operator-workqueue-watchdog target end-to-end: node-healthcheck-operator's renewing
// lease plus a never-reconciled NodeHealthCheck freezes the gauge.
func TestCheckOperatorWorkqueuesMedik8sTarget(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "node-healthcheck-operator", opReasonNoStatus)
	base := time.Now()
	cs := fake.NewSimpleClientset(
		shLease("operators", "e1f13584.medik8s.io",
			"nhc-aa_uid", 2*time.Second, base))
	nhc := probetest.UnstructuredObj("remediation.medik8s.io/v1alpha1",
		"NodeHealthCheck", "operators", "nhc", 3, 0)
	p := testProberDyn(cs, probetest.OpDyn(nhc))
	p.Now = func() time.Time { return base }
	probetest.MustCheck[*operatorWorkqueueCheck](t, p).opFirstSeen.
		Observe("node-healthcheck-operator/nodehealthchecks/operators/nhc/"+opReasonNoStatus,
			base.Add(-time.Hour))

	if res := probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps)); res.Pass {
		t.Fatal("never-reconciled NodeHealthCheck must FAIL")
	}
	if v, _ := shOpFrozenGauge(t, "node-healthcheck-operator",
		opReasonNoStatus); v != 1 {
		t.Fatalf("frozen gauge = %v, want 1", v)
	}
}

// When the resolved leader pod has no controller ownerReference,
// healStuckOperator filters it out BEFORE HealAllowedPersisted so no
// fleet budget token is spent on an unowned pod.
func TestCheckOperatorWorkqueuesUnownedPodSpendsNoBudget(t *testing.T) {
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "scylla-operator", kcmReasonStaleGen)

	base := time.Now()
	cs := fake.NewSimpleClientset(
		shLease("scylla-operator", "scylla-operator-lock",
			"scylla-operator-unowned_uid", 2*time.Second, base),
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "scylla-operator", Name: "scylla-operator-unowned",
			UID:    types.UID("unowned-1"),
			Labels: map[string]string{"app.kubernetes.io/name": "scylla-operator"},
		},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		})
	stuck := probetest.UnstructuredObj("scylla.scylladb.com/v1", "ScyllaCluster",
		"scylla", "db", 5, 3)
	p := testProberDyn(cs, probetest.OpDyn(stuck))
	p.Now = func() time.Time { return base }
	probetest.MustCheck[*operatorWorkqueueCheck](t, p).opFirstSeen.
		Observe("scylla-operator/scyllaclusters/scylla/db/"+kcmReasonStaleGen, base.Add(-time.Hour))

	if res := probetest.MustCheck[*operatorWorkqueueCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps)); res.Pass {
		t.Fatal("stuck signature must FAIL")
	}
	proceed, unverifiable := heal.Gate(ctx, logr.Discard(), nil, cs, probetest.OpDyn(), "probe", base)
	if !proceed || unverifiable {
		t.Fatalf("unowned leader pod spent a budget token: Gate = (%v,%v)",
			proceed, unverifiable)
	}
}

func TestCheckOperatorWorkqueues403ForbiddenRefundsBudgetAndSkipsIncError(t *testing.T) {
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "scylla-operator", kcmReasonStaleGen)

	base := time.Now()
	leader := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "scylla-operator", Name: "scylla-operator-403",
			UID:             types.UID("leader-uid-403"),
			Labels:          map[string]string{"app.kubernetes.io/name": "scylla-operator"},
			OwnerReferences: shCtlrOwned("scylla-operator-rs"),
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	cs := fake.NewSimpleClientset(
		shLease("scylla-operator", "scylla-operator-lock",
			"scylla-operator-403_uid", 2*time.Second, base),
		leader)
	cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "scylla-operator-403", nil)
	})
	stuck := probetest.UnstructuredObj("scylla.scylladb.com/v1", "ScyllaCluster",
		"scylla", "db", 5, 3)
	p := testProberDyn(cs, probetest.OpDyn(stuck))
	p.Now = func() time.Time { return base }
	chk := probetest.MustCheck[*operatorWorkqueueCheck](t, p)
	chk.Deps.Name = "test-op-wq-403-refund"
	chk.opFirstSeen.Observe("scylla-operator/scyllaclusters/scylla/db/"+kcmReasonStaleGen, base.Add(-time.Hour))

	if res := chk.Run(probetest.SweepCtx(ctx, p.Deps)); res.Pass {
		t.Fatal("stuck signature must FAIL")
	}
	if m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total", map[string]string{"queue": "test-op-wq-403-refund"}); m != nil && m.GetCounter().GetValue() != 0 {
		t.Fatalf("403 Pod Delete must not call metrics.IncError, got %v", m.GetCounter().GetValue())
	}
	proceed, unverifiable := heal.Gate(ctx, logr.Discard(), nil, cs, probetest.OpDyn(), "probe", base)
	if !proceed || unverifiable {
		t.Fatalf("403 Pod Delete leaked fleet budget grant: Gate = (%v,%v)", proceed, unverifiable)
	}
}
