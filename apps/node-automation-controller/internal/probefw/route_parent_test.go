package probefw

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestOwnsRouteParent(t *testing.T) {
	gws := map[string]*unstructured.Unstructured{
		"infra/gw-ours":   {Object: map[string]any{"spec": map[string]any{"gatewayClassName": "ours"}}},
		"infra/gw-theirs": {Object: map[string]any{"spec": map[string]any{"gatewayClassName": "theirs"}}},
		"infra/gw-unk":    {Object: map[string]any{"spec": map[string]any{"gatewayClassName": "unknown"}}},
	}
	lookup := func(_ context.Context, ns, name string) (*unstructured.Unstructured, bool) {
		g, ok := gws[ns+"/"+name]
		return g, ok
	}
	owns := func(_ context.Context, gw *unstructured.Unstructured) (known, owned bool) {
		cls, _ := gw.Object["spec"].(map[string]any)["gatewayClassName"].(string)
		if cls == "unknown" {
			return false, false
		}
		return true, cls == "ours"
	}

	makeRoute := func(refs ...map[string]any) *unstructured.Unstructured {
		raw := make([]any, 0, len(refs))
		for _, r := range refs {
			raw = append(raw, r)
		}
		return &unstructured.Unstructured{
			Object: map[string]any{
				"metadata": map[string]any{"namespace": "apps", "name": "r"},
				"spec":     map[string]any{"parentRefs": raw},
			},
		}
	}

	// Owned parent -> true.
	if !OwnsRouteParent(t.Context(), makeRoute(map[string]any{"namespace": "infra", "name": "gw-ours"}), lookup, owns) {
		t.Fatal("expected owned gateway parent to return true")
	}
	// Foreign parent -> false.
	if OwnsRouteParent(t.Context(), makeRoute(map[string]any{"namespace": "infra", "name": "gw-theirs"}), lookup, owns) {
		t.Fatal("expected foreign gateway parent to return false")
	}
	// Orphan (unresolved gateway) -> false.
	if OwnsRouteParent(t.Context(), makeRoute(map[string]any{"namespace": "infra", "name": "missing"}), lookup, owns) {
		t.Fatal("expected orphaned gateway ref to return false")
	}
	// Unknown class -> true (unattributable stays visible).
	if !OwnsRouteParent(t.Context(), makeRoute(map[string]any{"namespace": "infra", "name": "gw-unk"}), lookup, owns) {
		t.Fatal("expected unattributable gateway class to return true")
	}
	// No parentRefs -> true.
	if !OwnsRouteParent(t.Context(), makeRoute(), lookup, owns) {
		t.Fatal("expected empty parentRefs to return true")
	}
}
