// Identity usage-source extraction and reserved-range exemption for
// the cilium identity auditor: CEP/CES identity-id readers, the
// reserved-identity check used before orphan accounting.
// split from cilium_identity_auditor.go (see its header for the module contract).
package ciliumidentityauditor

import (
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
)

// endpointIdentityID extracts .status.identity.id — numeric in real
// objects (int64) but float64 in hand-built fixtures.
func endpointIdentityID(ep *unstructured.Unstructured) string {
	if id, ok := k8smeta.NestedNumber(
		ep.Object, "status", "identity", "id"); ok {
		return strconv.FormatInt(id, 10)
	}
	return ""
}

// sliceIdentityIDsWithCount extracts every endpoint's identity id from a
// CiliumEndpointSlice along with the total endpoint count. Upstream
// v2alpha1 CiliumEndpointSlice stores endpoints at top-level endpoints[]
// with top-level id (int64 or string); spec.endpoints[].identity.id is
// kept as a fallback for legacy fixtures.
func sliceIdentityIDsWithCount(ces *unstructured.Unstructured) ([]string, int) {
	endpoints, found := k8smeta.NestedSlice(ces.Object, "endpoints")
	if !found {
		endpoints, _ = k8smeta.NestedSlice(ces.Object, "spec", "endpoints")
	}
	out := make([]string, 0, len(endpoints))
	for _, e := range endpoints {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		if id, ok := extractEndpointEntryID(m); ok {
			out = append(out, id)
		}
	}
	return out, len(endpoints)
}

func extractEndpointEntryID(m map[string]any) (string, bool) {
	if id, ok := parseIdentityIDValue(m["id"]); ok {
		return id, true
	}
	if id, ok := k8smeta.NestedNumber(m, "identity", "id"); ok {
		return strconv.FormatInt(id, 10), true
	}
	if s, ok := k8smeta.NestedString(m, "identity", "id"); ok && s != "" {
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return s, true
		}
	}
	return "", false
}

func parseIdentityIDValue(v any) (string, bool) {
	switch n := v.(type) {
	case int64:
		return strconv.FormatInt(n, 10), true
	case int:
		return strconv.Itoa(n), true
	case float64:
		return strconv.FormatInt(int64(n), 10), true
	case string:
		s := strings.TrimSpace(n)
		if s == "" {
			return "", false
		}
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return s, true
		}
	}
	return "", false
}

// reservedIdentity exempts Cilium's reserved identity range from
// visitSecurityLabels invokes fn for every key/value pair stored under
// top-level .security-labels or fallback .spec.security-labels without
// copying the underlying map.
func visitSecurityLabels(id *unstructured.Unstructured, fn func(k, v string) bool) {
	raw, found, _ := unstructured.NestedFieldNoCopy(id.Object, "security-labels")
	if !found {
		raw, found, _ = unstructured.NestedFieldNoCopy(id.Object, "spec", "security-labels")
	}
	if !found || raw == nil {
		return
	}
	switch m := raw.(type) {
	case map[string]any:
		for k, v := range m {
			sv, _ := v.(string)
			if !fn(k, sv) {
				return
			}
		}
	case map[string]string:
		for k, v := range m {
			if !fn(k, v) {
				return
			}
		}
	}
}

// reservedIdentity determines whether id is exempt from orphan
// accounting: a numeric name <= ciliumReservedIDMax (upstream
// GC never reaps 1–255) or a security label carrying the `reserved:`
// prefix (reserved:host, reserved:world, ... — checked in metadata.labels,
// top-level security-labels, and .spec.security-labels for shape tolerance).
func reservedIdentity(id *unstructured.Unstructured) bool {
	if n, err := strconv.ParseInt(id.GetName(), 10, 64); err == nil &&
		n <= ciliumReservedIDMax {
		return true
	}
	for k := range id.GetLabels() {
		if strings.HasPrefix(k, "reserved:") {
			return true
		}
	}
	reserved := false
	visitSecurityLabels(id, func(k, _ string) bool {
		if strings.HasPrefix(k, "reserved:") {
			reserved = true
			return false
		}
		return true
	})
	return reserved
}
