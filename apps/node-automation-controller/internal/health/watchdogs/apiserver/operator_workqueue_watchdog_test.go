// operator_workqueue_watchdog_test.go — operator-watchdog-targets/operator-workqueue-watchdog coverage
// for the operator-workqueue-watchdog target list completeness and
// the never-reconciled stuck predicates.
package apiserver

import (
	"context"
	"strings"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

type opWorkqueueTestHarness struct {
	*operatorWorkqueueCheck
	mc *probefw.ManagedCheck
}

func (h *opWorkqueueTestHarness) Run(ctx context.Context) probefw.Result {
	return h.mc.Run(ctx)
}

func (h *opWorkqueueTestHarness) FirstSeen() *state.FirstSeenLedger {
	return h.mc.FirstSeen()
}

func (h *opWorkqueueTestHarness) Emitted() *state.GaugeLedger[string] {
	return h.mc.Emitted()
}

func newOpWorkqueueTestHarness(d *probefw.Deps) *opWorkqueueTestHarness {
	c, mc := newOperatorWorkqueueCheckWithSpec(d)
	return &opWorkqueueTestHarness{operatorWorkqueueCheck: c, mc: mc}
}

// ---------------------------------------------------------------------------
// operator-watchdog-targets — operator watchdog expansion
// ---------------------------------------------------------------------------

// The watchdog must cover the original five plus the operator-watchdog-targets additions
// and the operator-workqueue-watchdog expansion — notification-controller IS a target
// again but carries ZERO resources: its v1beta3 Alert/Provider/
// Receiver objects are static (no reconciler writes status on them),
// so no stuck signature can ever be accurate — the entry exists for
// lease liveness parity only — and never a duplicate name (a dup
// would share a first-seen keyspace and double-report).
func TestOperatorWatchdogTargetsComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, op := range operatorTargets {
		if seen[op.name] {
			t.Fatalf("duplicate operator target %q", op.name)
		}
		seen[op.name] = true
	}
	if len(operatorTargets) != 30 {
		t.Fatalf("operatorTargets = %d, want 30", len(operatorTargets))
	}
	for _, want := range []string{
		"source-controller", "cert-manager",
		"external-secrets", "rabbitmq-cluster-operator", "keda-operator",
		"argocd-operator", "kargo-controller", "everest-operator",
		"flux-operator",
		// operator-workqueue-watchdog additions.
		"notification-controller", "node-healthcheck-operator",
		"self-node-remediation-operator",
		"percona-xtradb-cluster-operator", "percona-postgresql-operator",
		"percona-server-mongodb-operator", "fluent-operator",
		// rollout-scale-flap additions.
		"argo-rollouts-controller", "cloudflare-tunnel-gateway-controller",
		// cp-observability-metrics operator-watchdog additions.
		"cloudnative-pg", "velero", "fence-agents-remediation-operator",
		"liqo-controller-manager",
		// k0smotron + CAPI phase-0 additions.
		"capi-controller-manager", "k0smotron-controller-manager",
		// Wave 20-2 KRO addition.
		"kro",
	} {
		if !seen[want] {
			t.Fatalf("missing operator target %q", want)
		}
	}
	// notification-controller may only ever watch the Lease — any
	// CR resource on it would resurrect the static-object false
	// positive the operator-watchdog-targets incident fix removed.
	// kro (W20-2) must remain observeOnly so leader pods are never deleted.
	for _, op := range operatorTargets {
		if op.name == "notification-controller" && len(op.resources) != 0 {
			t.Fatalf("notification-controller must carry no CR resources, got %d",
				len(op.resources))
		}
		if op.name == "kro" && !op.observeOnly {
			t.Fatal("kro operator target must set observeOnly=true")
		}
	}
}

// The two new never-reconciled predicates: empty status.conditions
// reads stuck, any condition reads healthy; an absent/empty
// status.phase reads stuck, any phase reads healthy.
func TestOperatorStuckPredicateShapes(t *testing.T) {
	bare := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate", "cm", "c", 1, 0)
	if !noStatusConditions(bare) {
		t.Fatal("Certificate with no status.conditions must read stuck")
	}
	_ = unstructured.SetNestedSlice(bare.Object,
		[]any{map[string]any{"type": "Ready", "status": "False"}},
		"status", "conditions")
	if noStatusConditions(bare) {
		t.Fatal("Certificate carrying conditions must not read stuck")
	}

	argocd := probetest.UnstructuredObj("argoproj.io/v1beta1", "ArgoCD", "cd", "arg", 1, 0)
	if !emptyStatusPhase(argocd) {
		t.Fatal("ArgoCD with no status.phase must read stuck")
	}
	_ = unstructured.SetNestedField(argocd.Object, "Available", "status", "phase")
	if emptyStatusPhase(argocd) {
		t.Fatal("ArgoCD with a phase must not read stuck")
	}
}

// A new watchdog target end-to-end: source-controller renewing its
// Lease while a GitRepository sits unreconciled past the window →
// frozen gauge + leader pod deleted.
func TestCheckOperatorWorkqueuesSourceControllerHeals(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "source-controller", kcmReasonStaleGen)
	base := time.Now()
	leader := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "flux-system", Name: "source-controller-7d9f",
		UID:             types.UID("sc-uid-1"),
		Labels:          map[string]string{"app": "source-controller"},
		OwnerReferences: shCtlrOwned("source-controller-7d9f"),
	},
		Status: corev1.PodStatus{Phase: corev1.PodRunning}}
	cs := fake.NewSimpleClientset(
		shLease("flux-system", "source-controller-leader-election",
			"source-controller-7d9f_3f2a1", 2*time.Second, base),
		leader)
	stuck := probetest.UnstructuredObj("source.toolkit.fluxcd.io/v1", "GitRepository",
		"apps", "repo", 5, 3)
	p := probetest.NewDeps(cs, probetest.OpDyn(stuck))
	chk := newOpWorkqueueTestHarness(p)
	p.Now = func() time.Time { return base }
	chk.FirstSeen().
		Observe("source-controller/gitrepositories/apps/repo/"+kcmReasonStaleGen, base.Add(-time.Hour))

	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("stuck gitrepository with a renewing lease must FAIL")
	}
	if v, _ := shOpFrozenGauge(t, "source-controller", kcmReasonStaleGen); v != 1 {
		t.Fatalf("frozen gauge = %v, want 1", v)
	}
	if _, err := cs.CoreV1().Pods("flux-system").
		Get(t.Context(), "source-controller-7d9f", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("leader pod must be deleted, err=%v", err)
	}
}

// A cert-manager Certificate never reconciled (no status.conditions)
// freezes under the no_status_conditions reason.
func TestCheckOperatorWorkqueuesCertManagerNoConditions(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "cert-manager", opReasonNoConditions)
	base := time.Now()
	cs := fake.NewSimpleClientset(
		// cert-manager elects leaders in kube-system (helm chart
		// default global.leaderElection.namespace).
		shLease("kube-system", "cert-manager-controller",
			"cert-manager-abc_uid", 2*time.Second, base))
	stuck := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate", "apps", "tls", 1, 0)
	p := probetest.NewDeps(cs, probetest.OpDyn(stuck))
	chk := newOpWorkqueueTestHarness(p)
	p.Now = func() time.Time { return base }
	chk.FirstSeen().
		Observe("cert-manager/certificates/apps/tls/"+opReasonNoConditions, base.Add(-time.Hour))

	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("never-reconciled Certificate must FAIL")
	}
	if v, _ := shOpFrozenGauge(t, "cert-manager", opReasonNoConditions); v != 1 {
		t.Fatalf("frozen gauge = %v, want 1", v)
	}
}

// Restart-resume: a Certificate carrying a persisted first-seen
// stamp older than stuckMinAge trips the window on the FIRST sweep —
// the in-RAM ledger is empty (operator restarted) but the annotation
// proves the signature held continuously.
func TestCheckOperatorWorkqueuesPersistedFirstSeenResume(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "cert-manager", opReasonNoConditions)
	base := time.Now()
	cs := fake.NewSimpleClientset(
		shLease("kube-system", "cert-manager-controller",
			"cert-manager-abc_uid", 2*time.Second, base))
	stuck := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate",
		"apps", "tls", 1, 0)
	stuck.SetAnnotations(map[string]string{
		kube.AnnoFirstSeenOperatorWorkqueue: `{"cert-manager/certificates/apps/tls/` +
			opReasonNoConditions + `":"` +
			base.Add(-time.Hour).UTC().Format(time.RFC3339) + `"}`,
	})
	p := probetest.NewDeps(cs, probetest.OpDyn(stuck))
	p.Now = func() time.Time { return base }

	if res := probetest.Drive(t, t.Context(), p, NewOperatorWorkqueueCheck(p)); res.Pass {
		t.Fatal("persisted first-seen must trip on the first post-restart sweep")
	}
	if v, _ := shOpFrozenGauge(t, "cert-manager", opReasonNoConditions); v != 1 {
		t.Fatalf("frozen gauge = %v, want 1", v)
	}
}

// limitRecordingDyn records the List options reaching the dynamic
// interface — the fake's ROOT list action strips Limit/Continue
// (client-go's NewRootListActionWithOptions keeps only the
// selectors), so the requested page bound is only observable here.
type limitRecordingDyn struct {
	dynamic.Interface
	listOpts []metav1.ListOptions
	listGvrs []schema.GroupVersionResource
}

func (d *limitRecordingDyn) Resource(gvr schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return &limitRecordingRI{NamespaceableResourceInterface: d.Interface.Resource(gvr), d: d, gvr: gvr}
}

type limitRecordingRI struct {
	dynamic.NamespaceableResourceInterface
	d   *limitRecordingDyn
	gvr schema.GroupVersionResource
}

func (r *limitRecordingRI) Namespace(ns string) dynamic.ResourceInterface {
	return &limitRecordingNS{
		ResourceInterface: r.NamespaceableResourceInterface.Namespace(ns), d: r.d, gvr: r.gvr}
}

type limitRecordingNS struct {
	dynamic.ResourceInterface
	d   *limitRecordingDyn
	gvr schema.GroupVersionResource
}

func (r *limitRecordingRI) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	r.d.listOpts = append(r.d.listOpts, opts)
	r.d.listGvrs = append(r.d.listGvrs, r.gvr)
	return r.NamespaceableResourceInterface.List(ctx, opts)
}

func (r *limitRecordingNS) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	r.d.listOpts = append(r.d.listOpts, opts)
	r.d.listGvrs = append(r.d.listGvrs, r.gvr)
	return r.ResourceInterface.List(ctx, opts)
}

// The CR scan pages its cluster-wide Lists: the first page request
// carries the shared Limit (an unpaged List would read whole CRDs on
// every 5m sweep), and sibling rows watching the same GVR (BUG-C5)
// still reuse one fetch — cert-manager watches certificates under
// two signatures, so exactly ONE paged List must fire while both
// signatures evaluate the objects.
func TestOperatorCRScanPagesListRequests(t *testing.T) {
	base := time.Now()
	never := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate",
		"apps", "tls-never", 1, 0)
	staleCond := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate",
		"apps", "tls-stale", 5, 0)
	_ = unstructured.SetNestedSlice(staleCond.Object, []any{
		map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(3)},
	}, "status", "conditions")
	dyn := &limitRecordingDyn{Interface: probetest.OpDyn(never, staleCond)}
	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	var certTarget operatorTarget
	for _, op := range operatorTargets {
		if op.name == "cert-manager" {
			certTarget = op
			break
		}
	}
	chk := newOpWorkqueueTestHarness(p)
	var rep probefw.SweepReport
	// The CR scan reads through the sweep-wide snapshot (Deps.
	// AllUnstructured) — the test runs under a sweep t.Context() so the
	// memo is live and both signature rows share one paged List.
	scanCtx := probefw.WithSweepSnapshot(t.Context())
	scan := chk.scanOperatorResources(scanCtx, logf.FromContext(t.Context()), certTarget, base, &rep, chk.FirstSeen())
	if scan.evalFailed {
		t.Fatal("paged CR scan reported an infra failure")
	}
	if len(dyn.listOpts) != 1 {
		t.Fatalf("certificate List requests = %d, want 1 (one fetch shared by both signatures)", len(dyn.listOpts))
	}
	// Census reads run at ResourceVersion "0" (watch-cache single
	// response) — pageOpts deliberately strips Limit under RV="0",
	// so Limit==0 is the intended shape, not an unpaged regression.
	if dyn.listOpts[0].ResourceVersion != "0" {
		t.Fatalf("List ResourceVersion = %q, want \"0\" (watch-cache census)",
			dyn.listOpts[0].ResourceVersion)
	}
	if !scan.live["cert-manager/certificates/apps/tls-never/"+opReasonNoConditions] {
		t.Fatalf("never-reconciled Certificate not judged live under %q: %v", opReasonNoConditions, scan.live)
	}
	if !scan.live["cert-manager/certificates/apps/tls-stale/"+kcmReasonStaleGen] {
		t.Fatalf("lagging-condition Certificate not judged live under %q: %v", kcmReasonStaleGen, scan.live)
	}
}

// ---------------------------------------------------------------------------
// opFrozenFlipZero / carryFrozen — the emitted-ledger prune action and
// the carry-forward the skip paths re-assert
// ---------------------------------------------------------------------------

// opFrozenFlipZero is the GaugeLedger delete func: a held "operator/
// reason" series that stopped being emitted flips to 0 rather than
// disappearing — the resolved edge stays visible on /metrics.
func TestOpFrozenFlipZero(t *testing.T) {
	const (
		op     = "unit-test-operator"
		reason = "unit-test-reason"
	)
	defer testutil.CleanupMetric(t,
		operatorWorkqueueFrozenGauge, op, reason)
	operatorWorkqueueFrozenGauge.WithLabelValues(op, reason).Set(1)

	if !opFrozenFlipZero(op, reason) {
		t.Fatal("flip must report the series handled (return true)")
	}
	m := probetest.FindMetric(t, "node_automation_operator_workqueue_frozen",
		map[string]string{"operator": op, "reason": reason})
	if m == nil || m.GetGauge().GetValue() != 0 {
		t.Fatalf("frozen gauge = %v, want a 0-valued series", m)
	}
}

// carryFrozen re-registers one operator's held tuples on the sweep
// report so the sweep-end prune keeps them — an operator skipped
// before evaluation (lease read error, dead pod) must not read as
// "resolved" and flap its series to 0.
func TestCarryFrozen(t *testing.T) {
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	chk := newOpWorkqueueTestHarness(p)

	// Seed the ledger's emitted set the way a prior sweep's
	// Reconcile leaves it: two operators' frozen tuples.
	chk.Emitted().Reconcile(map[string][]string{
		"op-a/no_status": {"op-a", "no_status"},
		"op-b/stale_gen": {"op-b", "stale_gen"},
	}, func(...string) bool { return true })

	var rep probefw.SweepReport
	chk.carryFrozen(&rep, chk.Emitted(), "op-a")

	// Only op-a's tuple may be carried — op-b's was never evaluated
	// either, but carryFrozen is scoped to the skipped operator.
	if rep.Flagged() != 1 {
		t.Fatalf("carried tuples = %d, want 1", rep.Flagged())
	}
	var ledger state.GaugeLedger[string]
	rep.Result(&ledger, func(...string) bool { return true }, "", ", ")
	last := ledger.Last()
	if _, ok := last["op-a/no_status"]; !ok {
		t.Fatalf("op-a tuple not carried into the ledger: %v", last)
	}
	if _, ok := last["op-b/stale_gen"]; ok {
		t.Fatalf("op-b tuple leaked into the report: %v", last)
	}
}

// Delayed-queue regression: when AllLeases was fetched at T0 (Lease
// RenewTime = T0 - 2s) and this check runs at T0 + 5m, lease age must
// be measured against LeasesFetchedAt (T0), not Now() (T0 + 5m).
func TestCheckOperatorWorkqueuesUsesLeasesFetchedAt(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "cert-manager", opReasonNoConditions)
	t0 := time.Now()
	cs := fake.NewSimpleClientset(
		shLease("kube-system", "cert-manager-controller",
			"cert-manager-abc_uid", 2*time.Second, t0))
	stuck := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate", "apps", "tls", 1, 0)
	p := probetest.NewDeps(cs, probetest.OpDyn(stuck))
	probetest.FreezeNow(p, t0)
	chk := newOpWorkqueueTestHarness(p)
	chk.FirstSeen().Observe("cert-manager/certificates/apps/tls/"+opReasonNoConditions, t0.Add(-time.Hour))

	sctx := probetest.SweepCtx(t.Context(), p)
	if _, err := p.AllLeases(sctx); err != nil {
		t.Fatalf("warm AllLeases: %v", err)
	}
	// Simulate 5m of worker-queue lag before this check runs.
	probetest.FreezeNow(p, t0.Add(5*time.Minute))

	res := chk.Run(sctx)
	if res.Pass {
		t.Fatal("aged Certificate signature must FAIL when Lease was live at LeasesFetchedAt")
	}
	if _, ok := chk.FirstSeen().Seen("cert-manager/certificates/apps/tls/"+opReasonNoConditions, t0); !ok {
		t.Fatal("opFirstSeen was reset due to worker-queue lag")
	}
}

// Multi-predicate GVR regression (Certificate: no_status_conditions +
// stale_observed_generation): when one predicate is healthy while the
// sibling predicate on the same object is still live, settleOperatorWindows
// must NOT call ClearPersistedFirstSeen on that object (eliminates
// add/remove annotation churn). Once BOTH predicates resolve, the stamp
// clears cleanly.
func TestOperatorWorkqueueMultiPredicateClearDeferredWhileLive(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "cert-manager", kcmReasonStaleGen)
	base := time.Now()
	cs := fake.NewSimpleClientset(
		shLease("kube-system", "cert-manager-controller",
			"cert-manager-abc_uid", 2*time.Second, base))
	// Certificate has conditions (no_status_conditions=false) with a stale
	// observedGeneration (stale_observed_generation=true), and carries a
	// leftover first-seen entry for no_status_conditions from an earlier phase.
	cert := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate", "apps", "tls-multi", 5, 0)
	_ = unstructured.SetNestedSlice(cert.Object, []any{
		map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(3)},
	}, "status", "conditions")
	noCondKey := "cert-manager/certificates/apps/tls-multi/" + opReasonNoConditions
	staleGenKey := "cert-manager/certificates/apps/tls-multi/" + kcmReasonStaleGen
	cert.SetAnnotations(map[string]string{
		kube.AnnoFirstSeenOperatorWorkqueue: `{"` + noCondKey + `":"` +
			base.Add(-time.Hour).UTC().Format(time.RFC3339) + `"}`,
	})

	dyn := probetest.OpDyn(cert)
	var patchBodies []string
	dyn.PrependReactor("patch", "certificates", func(action ktesting.Action) (bool, runtime.Object, error) {
		if pa, ok := action.(ktesting.PatchAction); ok {
			patchBodies = append(patchBodies, string(pa.GetPatch()))
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := newOpWorkqueueTestHarness(p)

	var certTarget operatorTarget
	for _, op := range operatorTargets {
		if op.name == "cert-manager" {
			certTarget = op
			break
		}
	}

	sctx := probetest.SweepCtx(t.Context(), p)
	var rep probefw.SweepReport
	scan := chk.scanOperatorResources(sctx, logf.FromContext(t.Context()), certTarget, base, &rep, chk.FirstSeen())
	chk.settleOperatorWindows(sctx, logf.FromContext(t.Context()), certTarget, &scan, &rep, chk.FirstSeen())

	if !scan.liveObjs["cert-manager/certificates/apps/tls-multi"] {
		t.Fatalf("expected liveObjs to record Certificate while stale_observed_generation is live: %+v", scan.liveObjs)
	}
	if !scan.live[staleGenKey] {
		t.Fatalf("expected stale_observed_generation to be live")
	}
	// Only the stamp for staleGenKey should have been patched (1 patch),
	// NOT a second clear-patch removing noCondKey while the object is live.
	if len(patchBodies) != 1 {
		t.Fatalf("expected exactly 1 patch (stamp only, no clear while sibling predicate live), got %d: %v",
			len(patchBodies), patchBodies)
	}

	// Next sweep: Certificate catches up (observedGeneration == 5) -> both
	// predicates healthy -> ClearPersistedFirstSeen clears both entries.
	updated, err := dyn.Resource(k8smeta.GVRCertificate).Namespace("apps").Get(t.Context(), "tls-multi", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_ = unstructured.SetNestedSlice(updated.Object, []any{
		map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(5)},
	}, "status", "conditions")
	if _, err := dyn.Resource(k8smeta.GVRCertificate).Namespace("apps").Update(t.Context(), updated, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	patchBodies = nil
	sctx2 := probetest.SweepCtx(t.Context(), p)
	var rep2 probefw.SweepReport
	scan2 := chk.scanOperatorResources(sctx2, logf.FromContext(t.Context()), certTarget, base.Add(time.Minute), &rep2, chk.FirstSeen())
	chk.settleOperatorWindows(sctx2, logf.FromContext(t.Context()), certTarget, &scan2, &rep2, chk.FirstSeen())
	if len(scan2.liveObjs) != 0 {
		t.Fatalf("expected no liveObjs after full resolution, got %v", scan2.liveObjs)
	}
	if len(patchBodies) == 0 {
		t.Fatal("expected ClearPersistedFirstSeen patch once all predicates on Certificate resolved")
	}
	after, err := dyn.Resource(k8smeta.GVRCertificate).Namespace("apps").Get(t.Context(), "tls-multi", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if after.GetAnnotations()[kube.AnnoFirstSeenOperatorWorkqueue] != "" {
		t.Fatalf("expected first-seen annotation cleared after full resolution, got %q",
			after.GetAnnotations()[kube.AnnoFirstSeenOperatorWorkqueue])
	}
}

func TestOperatorWorkqueueCAPIAndK0smotronTargets(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "capi-controller-manager", kcmReasonStaleGen)
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "k0smotron-controller-manager", opReasonNoConditions)
	base := time.Now()
	cs := fake.NewSimpleClientset(
		shLease("capi-system", "controller-leader-election-capi", "capi-pod_1", 2*time.Second, base),
		shLease("k0smotron", "k0smotron-operator-leader", "k0smotron-pod_1", 2*time.Second, base),
	)
	stuckCluster := probetest.UnstructuredObj("cluster.x-k8s.io/v1beta2", "Cluster", "kmc-nonprod", "child-a", 3, 1)
	stuckKCP := probetest.UnstructuredObj("controlplane.cluster.x-k8s.io/v1beta2", "K0smotronControlPlane", "kmc-nonprod", "child-a-cp", 1, 0)
	// Also put a v1beta1 Cluster mirror to verify dual-version deduplication skips v1beta1 when v1beta2 exists.
	dupClusterV1B1 := probetest.UnstructuredObj("cluster.x-k8s.io/v1beta1", "Cluster", "kmc-nonprod", "child-a", 3, 1)
	p := probetest.NewDeps(cs, probetest.OpDyn(stuckCluster, stuckKCP, dupClusterV1B1))
	probetest.FreezeNow(p, base)
	chk := newOpWorkqueueTestHarness(p)

	var capiTarget, k0sTarget operatorTarget
	for _, op := range operatorTargets {
		switch op.name {
		case "capi-controller-manager":
			capiTarget = op
		case "k0smotron-controller-manager":
			k0sTarget = op
		}
	}
	sctx := probetest.SweepCtx(t.Context(), p)
	var rep probefw.SweepReport
	capiScan := chk.scanOperatorResources(sctx, logf.FromContext(t.Context()), capiTarget, base, &rep, chk.FirstSeen())
	if !capiScan.liveObjs["capi-controller-manager/clusters/kmc-nonprod/child-a"] {
		t.Fatalf("expected stuck Cluster in capiScan.liveObjs: %v", capiScan.liveObjs)
	}
	for k := range capiScan.live {
		if strings.Contains(k, "clusters/kmc-nonprod/child-a") && strings.Count(k, kcmReasonStaleGen) > 1 {
			t.Fatalf("unexpected duplicate key %q", k)
		}
	}
	// Only one stale_observed_generation key for Cluster should be recorded across v1beta2+v1beta1.
	clusterKeys := 0
	for k := range capiScan.live {
		if strings.HasPrefix(k, "capi-controller-manager/clusters/kmc-nonprod/child-a/") &&
			strings.HasSuffix(k, "/"+kcmReasonStaleGen) {
			clusterKeys++
		}
	}
	if clusterKeys != 1 {
		t.Fatalf("cluster stale_observed_generation keys = %d, want 1 (live=%v)", clusterKeys, capiScan.live)
	}

	k0sScan := chk.scanOperatorResources(sctx, logf.FromContext(t.Context()), k0sTarget, base, &rep, chk.FirstSeen())
	if !k0sScan.live["k0smotron-controller-manager/k0smotroncontrolplanes/kmc-nonprod/child-a-cp/"+opReasonNoConditions] {
		t.Fatalf("expected stuck K0smotronControlPlane in k0sScan.live: %v", k0sScan.live)
	}

	// Legacy v1beta1 K0smotronControlPlane & RemoteMachine with status.ready=true
	// and no status.conditions are healthy (must NOT trigger no_status_conditions),
	// whereas missing or ready=false without conditions stays detectable as stuck.
	healthyKCPV1B1 := probetest.UnstructuredObj("controlplane.cluster.x-k8s.io/v1beta1", "K0smotronControlPlane", "kmc-nonprod", "healthy-v1b1-cp", 1, 0)
	healthyKCPV1B1.Object["status"] = map[string]any{"ready": true}
	unreadyKCPV1B1 := probetest.UnstructuredObj("controlplane.cluster.x-k8s.io/v1beta1", "K0smotronControlPlane", "kmc-nonprod", "unready-v1b1-cp", 1, 0)
	unreadyKCPV1B1.Object["status"] = map[string]any{"ready": false}

	healthyRMV1B1 := probetest.UnstructuredObj("infrastructure.cluster.x-k8s.io/v1beta1", "RemoteMachine", "kmc-nonprod", "healthy-v1b1-rm", 1, 0)
	healthyRMV1B1.Object["status"] = map[string]any{"ready": true}
	unreadyRMV1B1 := probetest.UnstructuredObj("infrastructure.cluster.x-k8s.io/v1beta1", "RemoteMachine", "kmc-nonprod", "unready-v1b1-rm", 1, 0)
	unreadyRMV1B1.Object["status"] = map[string]any{"ready": false}
	missingRMV1B1 := probetest.UnstructuredObj("infrastructure.cluster.x-k8s.io/v1beta1", "RemoteMachine", "kmc-nonprod", "missing-v1b1-rm", 1, 0)

	p2 := probetest.NewDeps(cs, probetest.OpDyn(healthyKCPV1B1, unreadyKCPV1B1, healthyRMV1B1, unreadyRMV1B1, missingRMV1B1))
	probetest.FreezeNow(p2, base)
	chk2 := newOpWorkqueueTestHarness(p2)
	sctx2 := probetest.SweepCtx(t.Context(), p2)
	var rep2 probefw.SweepReport
	v1b1Scan := chk2.scanOperatorResources(sctx2, logf.FromContext(t.Context()), k0sTarget, base, &rep2, chk2.FirstSeen())
	if v1b1Scan.live["k0smotron-controller-manager/k0smotroncontrolplanes/kmc-nonprod/healthy-v1b1-cp/"+opReasonNoConditions] {
		t.Fatalf("healthy v1beta1 K0smotronControlPlane with status.ready=true falsely flagged stuck: %v", v1b1Scan.live)
	}
	if v1b1Scan.live["k0smotron-controller-manager/remotemachines/kmc-nonprod/healthy-v1b1-rm/"+opReasonNoConditions] {
		t.Fatalf("healthy v1beta1 RemoteMachine with status.ready=true falsely flagged stuck: %v", v1b1Scan.live)
	}
	for _, wantKey := range []string{
		"k0smotron-controller-manager/k0smotroncontrolplanes/kmc-nonprod/unready-v1b1-cp/" + opReasonNoConditions,
		"k0smotron-controller-manager/remotemachines/kmc-nonprod/unready-v1b1-rm/" + opReasonNoConditions,
		"k0smotron-controller-manager/remotemachines/kmc-nonprod/missing-v1b1-rm/" + opReasonNoConditions,
	} {
		if !v1b1Scan.live[wantKey] {
			t.Fatalf("expected stuck v1beta1 key %q in scan.live: %v", wantKey, v1b1Scan.live)
		}
	}
}

func TestOperatorWorkqueueSkipsPausedCAPIAndK0smotronObjects(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "capi-controller-manager", opReasonNoConditions)
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "capi-controller-manager", kcmReasonStaleGen)
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "k0smotron-controller-manager", opReasonNoConditions)
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "k0smotron-controller-manager", kcmReasonStaleGen)

	base := time.Now()
	capiLease := shLease("capi-system", "controller-leader-election-capi", "capi-pod_1", 2*time.Second, base)
	k0sLease := shLease("k0smotron", "k0smotron-operator-leader", "k0smotron-pod_1", 2*time.Second, base)
	cs := fake.NewSimpleClientset(capiLease, k0sLease)
	renewLeases := func(at time.Time) {
		for _, l := range []*coordinationv1.Lease{
			shLease("capi-system", "controller-leader-election-capi", "capi-pod_1", 2*time.Second, at),
			shLease("k0smotron", "k0smotron-operator-leader", "k0smotron-pod_1", 2*time.Second, at),
		} {
			if _, err := cs.CoordinationV1().Leases(l.Namespace).Update(t.Context(), l, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}

	// 1. Paused RemoteMachine (v1beta1, no status.conditions) + paused KCP (v1beta2, no status.conditions).
	pausedRM := probetest.UnstructuredObj("infrastructure.cluster.x-k8s.io/v1beta1", "RemoteMachine", "kmc-nonprod", "paused-rm", 1, 0)
	pausedRM.SetAnnotations(map[string]string{kube.CAPIPausedAnno: " True "})

	pausedKCP := probetest.UnstructuredObj("controlplane.cluster.x-k8s.io/v1beta2", "K0smotronControlPlane", "kmc-nonprod", "paused-cp", 2, 0)
	pausedKCP.SetAnnotations(map[string]string{kube.CAPIPausedAnno: "true"})

	// 2. Paused Cluster via spec.paused=true (with stale gen and no conditions), plus unannotated child Machine + RemoteMachine.
	pausedSpecCluster := probetest.UnstructuredObj("cluster.x-k8s.io/v1beta2", "Cluster", "kmc-nonprod", "paused-spec-cl", 3, 1)
	_ = unstructured.SetNestedField(pausedSpecCluster.Object, true, "spec", "paused")
	childMachine := probetest.UnstructuredObj("cluster.x-k8s.io/v1beta2", "Machine", "kmc-nonprod", "paused-child-m", 1, 0)
	childMachine.SetLabels(map[string]string{kube.CAPIClusterLabel: "paused-spec-cl"})
	childRM := probetest.UnstructuredObj("infrastructure.cluster.x-k8s.io/v1beta1", "RemoteMachine", "kmc-nonprod", "paused-child-rm", 1, 0)
	childRM.SetLabels(map[string]string{kube.CAPIClusterLabel: "paused-spec-cl"})

	// 3. Paused Cluster via annotation.
	pausedAnnoCluster := probetest.UnstructuredObj("cluster.x-k8s.io/v1beta2", "Cluster", "kmc-nonprod", "paused-anno-cl", 1, 0)
	pausedAnnoCluster.SetAnnotations(map[string]string{kube.CAPIPausedAnno: "true"})

	dyn := probetest.OpDyn(pausedRM, pausedKCP, pausedSpecCluster, childMachine, childRM, pausedAnnoCluster)
	var rmPatches int
	dyn.PrependReactor("patch", "remotemachines", func(ktesting.Action) (bool, runtime.Object, error) {
		rmPatches++
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := newOpWorkqueueTestHarness(p)

	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("paused CAPI/k0smotron objects must pass on sweep 1, got %+v", res)
	}
	t2 := base.Add(30 * time.Minute)
	renewLeases(t2)
	probetest.FreezeNow(p, t2)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("paused CAPI/k0smotron objects must remain passing past stuckMinAge, got %+v", res)
	}
	if rmPatches != 0 {
		t.Fatalf("paused RemoteMachine triggered %d unexpected patch(es)", rmPatches)
	}
	if keys := probetest.LedgerKeys(chk.FirstSeen()); len(keys) != 0 {
		t.Fatalf("expected no opFirstSeen entries for paused CAPI/k0smotron objects, got %v", keys)
	}

	// 4. Unpaused unready RemoteMachine and unpaused stale Cluster MUST still freeze and alert!
	unpausedRM := probetest.UnstructuredObj("infrastructure.cluster.x-k8s.io/v1beta1", "RemoteMachine", "kmc-nonprod", "active-rm", 1, 0)
	unpausedRM.SetAnnotations(map[string]string{kube.CAPIPausedAnno: "false"})
	unpausedCluster := probetest.UnstructuredObj("cluster.x-k8s.io/v1beta2", "Cluster", "kmc-nonprod", "active-cl", 3, 1)

	dyn2 := probetest.OpDyn(pausedRM, pausedKCP, pausedSpecCluster, childMachine, childRM, unpausedRM, unpausedCluster)
	p2 := probetest.NewDeps(cs, dyn2)
	renewLeases(base)
	probetest.FreezeNow(p2, base)
	chk2 := newOpWorkqueueTestHarness(p2)
	if res := probetest.Drive(t, t.Context(), p2, chk2); !res.Pass {
		t.Fatalf("sweep 1 before stuckMinAge must pass, got %+v", res)
	}
	renewLeases(t2)
	probetest.FreezeNow(p2, t2)
	res2 := probetest.Drive(t, t.Context(), p2, chk2)
	if res2.Pass {
		t.Fatalf("unpaused stuck RemoteMachine + Cluster must FAIL past stuckMinAge, got %+v", res2)
	}
	if v, _ := shOpFrozenGauge(t, "k0smotron-controller-manager", opReasonNoConditions); v != 1 {
		t.Fatalf("k0smotron no_status_conditions frozen gauge = %v, want 1", v)
	}
	if v, _ := shOpFrozenGauge(t, "capi-controller-manager", kcmReasonStaleGen); v != 1 {
		t.Fatalf("capi stale_observed_generation frozen gauge = %v, want 1", v)
	}

	// 5. Pausing both previously-stuck objects clears their frozen gauges to 0 cleanly.
	unpausedRM.SetAnnotations(map[string]string{kube.CAPIPausedAnno: "true"})
	if _, err := dyn2.Resource(k8smeta.GVRRemoteMachine).Namespace("kmc-nonprod").Update(t.Context(), unpausedRM, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	_ = unstructured.SetNestedField(unpausedCluster.Object, true, "spec", "paused")
	if _, err := dyn2.Resource(k8smeta.GVRCAPICluster).Namespace("kmc-nonprod").Update(t.Context(), unpausedCluster, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	t3 := base.Add(35 * time.Minute)
	renewLeases(t3)
	probetest.FreezeNow(p2, t3)
	if res3 := probetest.Drive(t, t.Context(), p2, chk2); !res3.Pass {
		t.Fatalf("expected Pass after pausing stuck objects, got %+v", res3)
	}
	if v, _ := shOpFrozenGauge(t, "k0smotron-controller-manager", opReasonNoConditions); v != 0 {
		t.Fatalf("k0smotron no_status_conditions frozen gauge after pause = %v, want 0", v)
	}
	if v, _ := shOpFrozenGauge(t, "capi-controller-manager", kcmReasonStaleGen); v != 0 {
		t.Fatalf("capi stale_observed_generation frozen gauge after pause = %v, want 0", v)
	}
}

func TestCheckOperatorWorkqueuesKROObserveOnlyNeverDeletesPod(t *testing.T) {
	testutil.CleanupMetric(t, operatorWorkqueueFrozenGauge, "kro", opReasonNoConditions)
	base := time.Now()
	kroPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "kro-system",
			Name:            "kro-controller-0",
			UID:             types.UID("kro-uid-1"),
			Labels:          map[string]string{"app.kubernetes.io/name": "kro"},
			OwnerReferences: shCtlrOwned("kro-controller"),
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	cs := fake.NewSimpleClientset(kroPod)
	stuckRGD := probetest.UnstructuredObj("kro.run/v1", "ResourceGraphDefinition", "", "app-rgd", 1, 0)
	p := probetest.NewDeps(cs, probetest.OpDyn(stuckRGD))
	p.Now = func() time.Time { return base }
	chk := newOpWorkqueueTestHarness(p)
	chk.FirstSeen().Observe("kro/resourcegraphdefinitions//app-rgd/"+opReasonNoConditions, base.Add(-time.Hour))

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("stuck KRO RGD with Running pod must report FAIL")
	}
	if v, _ := shOpFrozenGauge(t, "kro", opReasonNoConditions); v != 1 {
		t.Fatalf("kro frozen gauge = %v, want 1", v)
	}
	if _, err := cs.CoreV1().Pods("kro-system").Get(t.Context(), "kro-controller-0", metav1.GetOptions{}); err != nil {
		t.Fatalf("observe-only kro pod must NEVER be deleted, err=%v", err)
	}
	for _, act := range cs.Actions() {
		if act.GetVerb() == "delete" {
			t.Fatalf("observe-only kro target issued unexpected delete action: %+v", act)
		}
	}
}
