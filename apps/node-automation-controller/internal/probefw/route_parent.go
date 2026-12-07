// route_parent.go — shared Gateway API parentRef->Gateway ownership
// attribution helper for operator workqueue watchdogs (Cilium and
// cloudflare-tunnel gateway controllers).
package probefw

import (
	"context"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
)

// OwnsRouteParent reports whether a Gateway API route's spec.parentRefs[]
// resolves to at least one Gateway for which ownsGateway(ctx, gw) returns
// (known=true, owned=true).
//
// Attribution rules:
//   - Routes with no Gateway parentRefs, or whose resolved Gateways cannot be
//     attributed (known=false), return true so unattributable stuck routes
//     stay visible.
//   - Routes with >=1 Gateway parentRef where every Gateway parent fails to
//     resolve via lookupGateway return false (orphaned route — no gateway
//     controller owns it).
//   - Routes whose Gateway parents all resolve cleanly to non-owned controllers
//     return false.
func OwnsRouteParent(
	ctx context.Context,
	route *unstructured.Unstructured,
	lookupGateway func(ctx context.Context, ns, name string) (*unstructured.Unstructured, bool),
	ownsGateway func(ctx context.Context, gw *unstructured.Unstructured) (known, owned bool),
) bool {
	if route == nil {
		return true
	}
	refs, found := k8smeta.NestedSlice(route.Object, "spec", "parentRefs")
	if !found || len(refs) == 0 {
		return true
	}
	resolved := false
	sawGatewayRef := false
	gatewayFound := false
	for _, ref := range refs {
		m, ok := ref.(map[string]any)
		if !ok {
			continue
		}
		if k, _ := k8smeta.NestedString(m, "kind"); k != "" && k != "Gateway" {
			continue
		}
		if g, _ := k8smeta.NestedString(m, "group"); g != "" && g != "gateway.networking.k8s.io" {
			continue
		}
		name, _ := k8smeta.NestedString(m, "name")
		if name == "" {
			continue
		}
		ns, _ := k8smeta.NestedString(m, "namespace")
		if ns == "" {
			ns = route.GetNamespace()
		}
		sawGatewayRef = true
		gw, ok := lookupGateway(ctx, ns, name)
		if !ok || gw == nil {
			continue
		}
		gatewayFound = true
		known, owned := ownsGateway(ctx, gw)
		if !known {
			continue
		}
		resolved = true
		if owned {
			return true
		}
	}
	if sawGatewayRef && !gatewayFound {
		return false
	}
	return !resolved
}
