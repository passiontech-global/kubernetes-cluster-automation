// capi.go — shared Cluster API pause-detection and parent-Cluster lookup
// helpers used by k0smotron-hcp-guardian and operator-workqueue-watchdog so
// intentionally paused CAPI/k0smotron resources are never treated as
// unready or stalled.
package kube

import (
	"context"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const (
	// CAPIPausedAnno is the upstream Cluster API annotation that pauses
	// reconciliation on any CAPI/k0smotron resource when set to "true".
	CAPIPausedAnno = "cluster.x-k8s.io/paused"
	// CAPIClusterLabel is the upstream Cluster API label linking child
	// objects (K0smotronControlPlane, Machine, RemoteMachine) to their Cluster.
	CAPIClusterLabel = "cluster.x-k8s.io/cluster-name"
)

// HasCAPIPausedAnno reports whether obj carries cluster.x-k8s.io/paused=true
// (trimmed, case-insensitive), reading through the sweep overlay when active.
func HasCAPIPausedAnno(ctx context.Context, obj metav1.Object) bool {
	if obj == nil {
		return false
	}
	val := strings.TrimSpace(EffectiveAnno(ctx, obj, CAPIPausedAnno))
	return strings.EqualFold(val, "true")
}

// CAPIClusterPaused reports whether a CAPI Cluster object is paused via
// spec.paused=true or metadata.annotations["cluster.x-k8s.io/paused"]="true".
func CAPIClusterPaused(ctx context.Context, cluster *unstructured.Unstructured) bool {
	if cluster == nil {
		return false
	}
	if HasCAPIPausedAnno(ctx, cluster) {
		return true
	}
	paused, found, err := unstructured.NestedBool(cluster.Object, "spec", "paused")
	return found && err == nil && paused
}

// CAPIParentClusterName returns the Cluster name owning obj via the
// cluster.x-k8s.io/cluster-name label or Cluster ownerReference, else fallback.
func CAPIParentClusterName(obj *unstructured.Unstructured, fallback string) string {
	if obj == nil {
		return fallback
	}
	if c := strings.TrimSpace(obj.GetLabels()[CAPIClusterLabel]); c != "" {
		return c
	}
	for _, ref := range obj.GetOwnerReferences() {
		if ref.Kind == "Cluster" && strings.HasPrefix(ref.APIVersion, "cluster.x-k8s.io/") && ref.Name != "" {
			return ref.Name
		}
	}
	return fallback
}

// IsCAPIObjOrClusterPaused reports whether obj itself is paused via
// cluster.x-k8s.io/paused="true" or belongs to a Cluster in pausedClusters
// (keyed as "<namespace>/<clusterName>").
func IsCAPIObjOrClusterPaused(ctx context.Context, obj *unstructured.Unstructured, pausedClusters map[string]bool, clusterNameFallback string) bool {
	if obj == nil {
		return false
	}
	if HasCAPIPausedAnno(ctx, obj) {
		return true
	}
	if len(pausedClusters) == 0 {
		return false
	}
	cname := CAPIParentClusterName(obj, clusterNameFallback)
	if cname == "" {
		return false
	}
	return pausedClusters[obj.GetNamespace()+"/"+cname]
}
