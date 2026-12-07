// operator_watchdog_targets_rollout_gateway_test.go — coverage for the rollout-scale-flap
// operatorTargets rows: the argo-rollouts row tracks the Rollout GVR
// with the generic stale-generation signature, and the
// cloudflare-tunnel-gateway-controller row scopes its gateway/route
// resources to the cloudflare-tunnel GatewayClass via the cftOwns*
// filters.
package apiserver

import (
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// operatorTargetByName finds one watched-operator row by name.
func operatorTargetByName(t *testing.T, name string) operatorTarget {
	t.Helper()
	for _, tgt := range operatorTargets {
		if tgt.name == name {
			return tgt
		}
	}
	t.Fatalf("operatorTargets missing row %q", name)
	return operatorTarget{}
}

// The argo-rollouts row watches the Rollout GVR with the generic
// staleObservedGeneration signature — no custom predicate, same
// shape as the other typed-operator rows.
func TestArgoRolloutsTargetRow(t *testing.T) {
	tgt := operatorTargetByName(t, "argo-rollouts-controller")
	if tgt.leaseNS != "argo-rollouts" {
		t.Fatalf("leaseNS = %q, want argo-rollouts", tgt.leaseNS)
	}
	if tgt.leaseOptional {
		t.Fatal("argo-rollouts leader-elects — must not be leaseOptional")
	}
	if len(tgt.resources) != 1 || tgt.resources[0].gvr != k8smeta.GVRArgoRollout {
		t.Fatalf("resources = %+v, want exactly the Rollout GVR", tgt.resources)
	}
	if tgt.resources[0].stuck == nil {
		t.Fatal("Rollout row carries no stuck predicate")
	}
}

// cftGatewayFixture builds a Gateway carrying a gatewayClassName.
func cftGatewayFixture(class string) *unstructured.Unstructured {
	o := &unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{"gatewayClassName": class},
	}}
	o.SetNamespace("cloudflare-tunnel-system")
	o.SetName("http-gateway")
	return o
}

// The Gateway owns-filter keeps cloudflare-tunnel-classed objects
// (and unattributable ones, fail-open like cilium's filter) and
// drops provably foreign classes.
func TestCftOwnsGatewayObject(t *testing.T) {
	if !cftOwnsGatewayObject(t.Context(), nil, cftGatewayFixture("cloudflare-tunnel")) {
		t.Fatal("cloudflare-tunnel Gateway must be owned by the cft row")
	}
	if cftOwnsGatewayObject(t.Context(), nil, cftGatewayFixture("cilium")) {
		t.Fatal("cilium-classed Gateway must NOT be owned by the cft row")
	}
	if !cftOwnsGatewayObject(t.Context(), nil, cftGatewayFixture("")) {
		t.Fatal("unattributable Gateway stays in the stuck set (fail-open)")
	}
}

// cftOwnsRouteParent is the ciliumOwnsRouteParent shape keyed on the
// Gateway's spec.gatewayClassName directly (the class NAME is the
// stable identifier — the controller string is chart-version
// dependent). false requires at least one resolved parent AND none
// of them cloudflare-tunnel-classed; every failure mode (no refs,
// missing Gateway, foreign kind/group) keeps the route.
func TestCftOwnsRouteParent(t *testing.T) {
	// Parent resolves to a cloudflare-tunnel-class Gateway → owned.
	p := newGatewayClassAwareProber()
	chk := newOpWorkqueueTestHarness(p)
	putGateway(t, p.Dyn, gwFixture("apps", "gw-cft", cftGatewayClassName, 1))
	if !cftOwnsRouteParent(t.Context(), chk.operatorWorkqueueCheck,
		routeFixture("apps", "r", 1, []any{map[string]any{"name": "gw-cft"}})) {
		t.Fatal("route attached to a cloudflare-tunnel Gateway must be owned by the cft row")
	}

	// Parent resolves to a foreign-class Gateway → proven foreign.
	p = newGatewayClassAwareProber()
	chk = newOpWorkqueueTestHarness(p)
	putGateway(t, p.Dyn, gwFixture("apps", "gw-cilium", "cilium", 1))
	if cftOwnsRouteParent(t.Context(), chk.operatorWorkqueueCheck,
		routeFixture("apps", "r", 1, []any{map[string]any{"name": "gw-cilium"}})) {
		t.Fatal("route attached to a cilium-class Gateway must NOT be owned by the cft row")
	}

	// ParentRef names a Gateway that does not exist — orphan route,
	// no gateway controller will ever write status.parents → dropped.
	p = newGatewayClassAwareProber()
	chk = newOpWorkqueueTestHarness(p)
	if cftOwnsRouteParent(t.Context(), chk.operatorWorkqueueCheck,
		routeFixture("apps", "r", 1, []any{map[string]any{"name": "missing-gw"}})) {
		t.Fatal("unresolvable parent Gateway must drop the orphan route")
	}

	// No parentRefs at all → nothing to attribute → kept.
	if !cftOwnsRouteParent(t.Context(), chk.operatorWorkqueueCheck,
		routeFixture("apps", "r", 1, nil)) {
		t.Fatal("route without parentRefs must keep the route")
	}

	// A parentRef may point across namespaces — the ref's own
	// namespace field is honored over the route's.
	p = newGatewayClassAwareProber()
	chk = newOpWorkqueueTestHarness(p)
	putGateway(t, p.Dyn, gwFixture("infra", "gw-cft", cftGatewayClassName, 1))
	if !cftOwnsRouteParent(t.Context(), chk.operatorWorkqueueCheck,
		routeFixture("apps", "r", 1,
			[]any{map[string]any{"name": "gw-cft", "namespace": "infra"}})) {
		t.Fatal("cross-namespace cloudflare-tunnel parent must keep the route")
	}

	// Mixed parents — a foreign parent resolved first must not
	// short-circuit: one cft parent anywhere wins ownership.
	p = newGatewayClassAwareProber()
	chk = newOpWorkqueueTestHarness(p)
	putGateway(t, p.Dyn, gwFixture("apps", "gw-cilium", "cilium", 1))
	putGateway(t, p.Dyn, gwFixture("apps", "gw-cft", cftGatewayClassName, 1))
	if !cftOwnsRouteParent(t.Context(), chk.operatorWorkqueueCheck,
		routeFixture("apps", "r", 1, []any{
			map[string]any{"name": "gw-cilium"},
			map[string]any{"name": "gw-cft"},
		})) {
		t.Fatal("one cloudflare-tunnel parent among resolved parents must keep the route")
	}

	// Non-Gateway parent kinds (kind/group filters) are skipped
	// entirely — a Service-only parentRef proves nothing → kept.
	if !cftOwnsRouteParent(t.Context(), chk.operatorWorkqueueCheck,
		routeFixture("apps", "r", 1, []any{
			map[string]any{"name": "backend", "kind": "Service"},
			map[string]any{"name": "other", "group": "example.io"},
		})) {
		t.Fatal("non-Gateway parentRefs must not disprove cft ownership")
	}
}

// ---------------------------------------------------------------------------
// operator-workqueue-watchdog — reason-keyed FirstSeen + ExternalSecret v1beta1 dedup
// ---------------------------------------------------------------------------

// Distinct stuck reasons on the same object type carry DISTINCT
// first-seen keys — a never-reconciled Certificate fires ONLY
// no_status_conditions, while a Certificate whose conditions carry a
// lagging observedGeneration fires ONLY stale_observed_generation.
func TestOperatorFirstSeenKeyedPerReason(t *testing.T) {
	base := time.Now()
	never := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate",
		"apps", "tls-never", 5, 0)
	staleCond := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate",
		"apps", "tls-stale", 5, 0)
	_ = unstructured.SetNestedSlice(staleCond.Object, []any{
		map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(3)},
	}, "status", "conditions")
	healthy := probetest.UnstructuredObj("cert-manager.io/v1", "Certificate",
		"apps", "tls-ok", 5, 0)
	_ = unstructured.SetNestedSlice(healthy.Object, []any{
		map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(5)},
	}, "status", "conditions")

	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn(never, staleCond, healthy))
	chk := newOpWorkqueueTestHarness(p)
	var certTarget operatorTarget
	for _, op := range operatorTargets {
		if op.name == "cert-manager" {
			certTarget = op
			break
		}
	}
	var rep probefw.SweepReport
	scan := chk.scanOperatorResources(probefw.WithSweepSnapshot(t.Context()),
		logf.FromContext(t.Context()), certTarget, base, &rep, chk.FirstSeen())
	if !scan.live["cert-manager/certificates/apps/tls-never/"+opReasonNoConditions] {
		t.Fatalf("never-reconciled Certificate not judged live under %q: %v", opReasonNoConditions, scan.live)
	}
	if scan.live["cert-manager/certificates/apps/tls-never/"+kcmReasonStaleGen] {
		t.Fatalf("never-reconciled Certificate must not double-fire %q: %v", kcmReasonStaleGen, scan.live)
	}
	if !scan.live["cert-manager/certificates/apps/tls-stale/"+kcmReasonStaleGen] {
		t.Fatalf("lagging-condition Certificate not judged live under %q: %v", kcmReasonStaleGen, scan.live)
	}
	for _, reason := range []string{opReasonNoConditions, kcmReasonStaleGen} {
		if scan.live["cert-manager/certificates/apps/tls-ok/"+reason] {
			t.Fatalf("healthy Certificate falsely judged live under %q: %v", reason, scan.live)
		}
	}
}

// The external-secrets target scans ExternalSecrets under BOTH API
// versions (older installs still serve v1beta1) — but when the v1
// census came back non-empty the v1beta1 rows are SKIPPED: the same
// object served under two versions must not be scanned twice.
// ExternalSecret lacks observedGeneration in its CRD schema, so only
// no_status_conditions is watched (healthy ExternalSecrets with
// status.conditions and no observedGeneration stay quiet).
func TestExternalSecretV1Beta1SkippedWhenV1Present(t *testing.T) {
	base := time.Now()
	v1Stuck := probetest.UnstructuredObj("external-secrets.io/v1", "ExternalSecret",
		"apps", "stale-es", 5, 0)
	v1Healthy := probetest.UnstructuredObj("external-secrets.io/v1", "ExternalSecret",
		"apps", "healthy-es", 5, 0)
	_ = unstructured.SetNestedSlice(v1Healthy.Object, []any{
		map[string]any{"type": "Ready", "status": "True"},
	}, "status", "conditions")
	dyn := &limitRecordingDyn{Interface: probetest.OpDyn(v1Stuck, v1Healthy)}
	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	chk := newOpWorkqueueTestHarness(p)
	var esTarget operatorTarget
	for _, op := range operatorTargets {
		if op.name == "external-secrets" {
			esTarget = op
			break
		}
	}
	var rep probefw.SweepReport
	scan := chk.scanOperatorResources(probefw.WithSweepSnapshot(t.Context()),
		logf.FromContext(t.Context()), esTarget, base, &rep, chk.FirstSeen())
	for _, gvr := range dyn.listGvrs {
		if gvr == k8smeta.GVRExternalSecretV1Beta1 {
			t.Fatal("v1beta1 externalsecrets listed although v1 objects are present")
		}
	}
	if !scan.live["external-secrets/externalsecrets/apps/stale-es/"+opReasonNoConditions] {
		t.Fatalf("stuck ExternalSecret not judged live under %q: %v", opReasonNoConditions, scan.live)
	}
	if scan.live["external-secrets/externalsecrets/apps/healthy-es/"+opReasonNoConditions] ||
		scan.live["external-secrets/externalsecrets/apps/healthy-es/"+kcmReasonStaleGen] {
		t.Fatalf("healthy ExternalSecret without observedGeneration falsely judged live: %v", scan.live)
	}
}

// And the inverse: a cluster serving ONLY v1beta1 (or an empty v1
// census) still scans the v1beta1 rows.
func TestExternalSecretV1Beta1ScannedWhenV1Empty(t *testing.T) {
	base := time.Now()
	v1beta1 := probetest.UnstructuredObj("external-secrets.io/v1beta1", "ExternalSecret",
		"apps", "legacy-es", 5, 0)
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn(v1beta1))
	chk := newOpWorkqueueTestHarness(p)
	var esTarget operatorTarget
	for _, op := range operatorTargets {
		if op.name == "external-secrets" {
			esTarget = op
			break
		}
	}
	var rep probefw.SweepReport
	scan := chk.scanOperatorResources(probefw.WithSweepSnapshot(t.Context()),
		logf.FromContext(t.Context()), esTarget, base, &rep, chk.FirstSeen())
	if !scan.live["external-secrets/externalsecrets/apps/legacy-es/"+opReasonNoConditions] {
		t.Fatalf("v1beta1-only cluster must still produce live stuck key under %q: %v",
			opReasonNoConditions, scan.live)
	}
}
