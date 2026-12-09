// pv.go — PersistentVolume helpers shared across storage and datastore
// health checks.
package kube

import corev1 "k8s.io/api/core/v1"

// PinnedNodes / PVPinnedNodes:
// PVPinnedNodes extracts the hostnames a PersistentVolume's required
// nodeAffinity pins it to. Within a single NodeSelectorTerm, multiple
// kubernetes.io/hostname In MatchExpressions are ANDed (intersected);
// across NodeSelectorTerms, candidate hostnames are ORed (unioned).
// If pv has no required nodeAffinity or any NodeSelectorTerm lacks a
// kubernetes.io/hostname In constraint (e.g., zone-only affinity), it
// returns nil (fail closed).
func PVPinnedNodes(pv *corev1.PersistentVolume) []string {
	if pv == nil {
		return nil
	}
	na := pv.Spec.NodeAffinity
	if na == nil || na.Required == nil || len(na.Required.NodeSelectorTerms) == 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, term := range na.Required.NodeSelectorTerms {
		termPinned := false
		var termOrder []string
		var termNodes map[string]bool
		for _, expr := range term.MatchExpressions {
			if expr.Key != corev1.LabelHostname ||
				expr.Operator != corev1.NodeSelectorOpIn ||
				len(expr.Values) == 0 {
				continue
			}
			exprSet := make(map[string]bool, len(expr.Values))
			for _, v := range expr.Values {
				exprSet[v] = true
			}
			if !termPinned {
				termPinned = true
				termNodes = exprSet
				termOrder = make([]string, 0, len(expr.Values))
				seenOrder := make(map[string]bool, len(expr.Values))
				for _, v := range expr.Values {
					if !seenOrder[v] {
						seenOrder[v] = true
						termOrder = append(termOrder, v)
					}
				}
			} else {
				for n := range termNodes {
					if !exprSet[n] {
						delete(termNodes, n)
					}
				}
			}
		}
		if !termPinned {
			return nil
		}
		for _, v := range termOrder {
			if termNodes[v] && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}
