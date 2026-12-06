// gateway_route_health_decode.go — the route-decode helpers of the
// gateway-route-health check: the unstructured shapes the sweep reads
// (Service backendRefs off spec.rules, the ReferenceGrant from/to
// tuples and their permits verdict, parent-condition→reason
// reduction) plus gatewayRouteCensus, the lazily-built cluster view
// the backend verdicts share.
package gateway

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
)

// ---------------------------------------------------------------------------
// route decode — the unstructured shapes the check reads
// ---------------------------------------------------------------------------

// routeBackendRef is one Service-typed backendRef decoded off a
// route's spec.rules — non-Service backends are filtered out before
// this struct exists. crossNS records whether the ref names a
// different namespace than the route's (the ReferenceGrant gate —
// negative-cache-guard): an unset namespace resolves to same-ns by default.
type routeBackendRef struct {
	ns, name string
	port     int64
	hasPort  bool
	crossNS  bool
}

// routeWorkload is one Deployment/StatefulSet/Rollout's downscaler verdict
// inputs: the pod-template labels a service selector matches against
// and the replica count IsIntentionallyDownscaled reads.
type routeWorkload struct {
	templateLabels map[string]string
	replicas       *int32
}

// gatewayRouteCensus is the lazily-built cluster view the backend
// checks share: the Services census loads ONCE on the first backend
// miss and indexes every service by "ns/name" (svcTried marks the
// attempt, svcErr a census-level inconclusive so one failed LIST does
// not re-list — and re-IncError — per backend ref), the
// Ready-endpoint census loaded on the first valid backend, and the
// per-namespace workload list loaded on the first zero-endpoint
// candidate — a cluster with no flagged routes pays nothing.
type gatewayRouteCensus struct {
	services map[string]*corev1.Service
	svcTried bool
	svcErr   bool
	esReady  map[string]map[string]bool
	esLoaded bool
	// esTried/esErr mirror svcTried/svcErr for the Ready-endpoint
	// census: the LIST attempts ONCE per sweep — a failure is a
	// census-level inconclusive, so later backend refs in the same
	// sweep share it instead of re-listing (and re-IncError'ing)
	// per ref.
	esTried      bool
	esErr        bool
	workloads    map[string][]routeWorkload
	wlLoaded     map[string]bool
	wlAllIndexed bool
	// grants/grantsTried/grantsErr lazily load the ReferenceGrant
	// census on the first cross-namespace backendRef — decoded
	// from/to entries, a load attempted flag so one error does not
	// re-list per ref, and an inconclusive flag so a list failure
	// flags nothing ("can't tell" is not "not permitted").
	grants           []routeGrant
	grantsTried      bool
	grantsErr        bool
	rolloutErrLogged bool
}

func newGatewayRouteCensus() *gatewayRouteCensus {
	return &gatewayRouteCensus{
		services:  map[string]*corev1.Service{},
		esReady:   map[string]map[string]bool{},
		workloads: map[string][]routeWorkload{},
		wlLoaded:  map[string]bool{},
	}
}

// routeGrant is one decoded ReferenceGrant: the namespace it lives
// in (the TO side's home — a grant in the backend's namespace is the
// only thing that may permit the ref) plus the raw from/to tuples.
type routeGrant struct {
	ns   string
	from []routeGrantFrom
	to   []routeGrantTo
}

// routeGrantFrom is one spec.from entry — group/kind/namespace of
// what may reference INTO the grant's namespace.
type routeGrantFrom struct{ group, kind, namespace string }

// routeGrantTo is one spec.to entry — group/kind/(optional)name of
// what may be referenced.
type routeGrantTo struct{ group, kind, name string }

// permitsRef reports whether the grant permits a cross-namespace
// reference from (fromGroup, fromKind, fromNS) to (toGroup, toKind, toName)
// in the grant's own namespace. Core group matches both "" and "core".
func (g routeGrant) permitsRef(fromGroup, fromKind, fromNS, toGroup, toKind, toName string) bool {
	fromOK := false
	for _, f := range g.from {
		if f.group == fromGroup && f.kind == fromKind &&
			f.namespace == fromNS {
			fromOK = true
		}
	}
	if !fromOK {
		return false
	}
	for _, t := range g.to {
		groupMatch := t.group == toGroup ||
			((toGroup == "" || toGroup == "core") && (t.group == "" || t.group == "core"))
		if groupMatch && t.kind == toKind &&
			(t.name == "" || t.name == toName) {
			return true
		}
	}
	return false
}

// decodeRouteGrant reduces one ReferenceGrant unstructured to the
// from/to tuples permits reads.
func decodeRouteGrant(u *unstructured.Unstructured) routeGrant {
	g := routeGrant{ns: u.GetNamespace()}
	if froms, ok := k8smeta.NestedSlice(u.Object, "spec", "from"); ok {
		for _, f := range froms {
			fm, ok := f.(map[string]any)
			if !ok {
				continue
			}
			g.from = append(g.from, routeGrantFrom{
				group:     mustNestedString(fm, "group"),
				kind:      mustNestedString(fm, "kind"),
				namespace: mustNestedString(fm, "namespace")})
		}
	}
	if tos, ok := k8smeta.NestedSlice(u.Object, "spec", "to"); ok {
		for _, t := range tos {
			tm, ok := t.(map[string]any)
			if !ok {
				continue
			}
			g.to = append(g.to, routeGrantTo{
				group: mustNestedString(tm, "group"),
				kind:  mustNestedString(tm, "kind"),
				name:  mustNestedString(tm, "name")})
		}
	}
	return g
}

// mustNestedString reads a string field, tolerating absence.
func mustNestedString(m map[string]any, field string) string {
	v, _ := k8smeta.NestedString(m, field)
	return v
}

// routeServiceBackendRef reports whether a backendRef points at a
// core Service: empty group ("" = core) and absent-or-"Service" kind.
// Non-Service backends (implementation-specific kinds, cross-group
// refs) are outside this check's verdict.
func routeServiceBackendRef(bm map[string]any) bool {
	group, _ := k8smeta.NestedString(bm, "group")
	kind, _ := k8smeta.NestedString(bm, "kind")
	return (group == "" || group == "core") &&
		(kind == "" || kind == "Service")
}

// routeBackendRefs decodes every Service backendRef off a route's
// spec.rules — ref namespace defaults to the route's own.
func routeBackendRefs(route *unstructured.Unstructured) []routeBackendRef {
	rules, found := k8smeta.NestedSlice(route.Object, "spec", "rules")
	if !found {
		return nil
	}
	var out []routeBackendRef
	for _, r := range rules {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		refs, _ := k8smeta.NestedSlice(rm, "backendRefs")
		for _, b := range refs {
			bm, ok := b.(map[string]any)
			if !ok || !routeServiceBackendRef(bm) {
				continue
			}
			name, _ := k8smeta.NestedString(bm, "name")
			if name == "" {
				continue
			}
			ns, _ := k8smeta.NestedString(bm, "namespace")
			crossNS := ns != "" && ns != route.GetNamespace()
			if ns == "" {
				ns = route.GetNamespace()
			}
			port, hasPort := k8smeta.NestedNumber(bm, "port")
			out = append(out, routeBackendRef{
				ns: ns, name: name, port: port, hasPort: hasPort, crossNS: crossNS})
		}
	}
	return out
}

// routeParentConditionReasons reduces a route's status.parents
// conditions to the failure reasons they prove: any parent reporting
// Accepted=False or ResolvedRefs=False flags the matching reason —
// one stuck attachment is enough to blackhole that parent.
// ResolvedRefs carries the more precise ref_not_permitted reason
// when the controller names it (negative-cache-guard) so alerting can tell a
// ReferenceGrant problem apart from a plain unresolved ref.
func routeParentConditionReasons(route *unstructured.Unstructured) map[string]bool {
	reasons := map[string]bool{}
	parents, found := k8smeta.NestedSlice(route.Object, "status", "parents")
	if !found {
		return reasons
	}
	for _, pr := range parents {
		pm, ok := pr.(map[string]any)
		if !ok {
			continue
		}
		for _, c := range k8smeta.Conditions(pm, "conditions") {
			switch {
			case c.Type == "Accepted" && c.Status == "False":
				reasons[routeReasonAcceptedFalse] = true
			case c.Type == "ResolvedRefs" && c.Reason == "RefNotPermitted":
				reasons[routeReasonRefNotPermitted] = true
			case c.Type == "ResolvedRefs" && c.Status == "False":
				reasons[routeReasonResolvedRefsFalse] = true
			}
		}
	}
	return reasons
}

// routeParentGatewayRefs returns "ns/name" keys for every spec.parentRefs
// entry targeting a Gateway (defaulting empty group/kind to Gateway API
// Gateway and empty namespace to the route's own namespace).
func routeParentGatewayRefs(route *unstructured.Unstructured) []string {
	refs, found := k8smeta.NestedSlice(route.Object, "spec", "parentRefs")
	if !found {
		return nil
	}
	var out []string
	for _, r := range refs {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		group, _ := k8smeta.NestedString(rm, "group")
		kind, _ := k8smeta.NestedString(rm, "kind")
		if (group != "" && group != "gateway.networking.k8s.io") ||
			(kind != "" && kind != "Gateway") {
			continue
		}
		name, _ := k8smeta.NestedString(rm, "name")
		if name == "" {
			continue
		}
		ns, _ := k8smeta.NestedString(rm, "namespace")
		if ns == "" {
			ns = route.GetNamespace()
		}
		out = append(out, ns+"/"+name)
	}
	return out
}

// gatewayCertRef is one cross-namespace core Secret ref under a
// Gateway's spec.listeners[*].tls.certificateRefs.
type gatewayCertRef struct {
	ns   string
	name string
}

// gatewayCrossNSCertSecretRefs extracts every cross-namespace core
// Secret reference from spec.listeners[*].tls.certificateRefs.
func gatewayCrossNSCertSecretRefs(gw *unstructured.Unstructured) []gatewayCertRef {
	listeners, found := k8smeta.NestedSlice(gw.Object, "spec", "listeners")
	if !found {
		return nil
	}
	gwNS := gw.GetNamespace()
	var out []gatewayCertRef
	for _, l := range listeners {
		lm, ok := l.(map[string]any)
		if !ok {
			continue
		}
		refs, _ := k8smeta.NestedSlice(lm, "tls", "certificateRefs")
		for _, r := range refs {
			rm, ok := r.(map[string]any)
			if !ok {
				continue
			}
			group, _ := k8smeta.NestedString(rm, "group")
			kind, _ := k8smeta.NestedString(rm, "kind")
			if (group != "" && group != "core") || (kind != "" && kind != "Secret") {
				continue
			}
			name, _ := k8smeta.NestedString(rm, "name")
			ns, _ := k8smeta.NestedString(rm, "namespace")
			if name == "" || ns == "" || ns == gwNS {
				continue
			}
			out = append(out, gatewayCertRef{ns: ns, name: name})
		}
	}
	return out
}

// gatewayListenerConditions returns every condition under
// status.listeners[*].conditions on a Gateway.
func gatewayListenerConditions(gw *unstructured.Unstructured) []k8smeta.Condition {
	listeners, found := k8smeta.NestedSlice(gw.Object, "status", "listeners")
	if !found {
		return nil
	}
	var out []k8smeta.Condition
	for _, l := range listeners {
		lm, ok := l.(map[string]any)
		if !ok {
			continue
		}
		out = append(out, k8smeta.Conditions(lm, "conditions")...)
	}
	return out
}
