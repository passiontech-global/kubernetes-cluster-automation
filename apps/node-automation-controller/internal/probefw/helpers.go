// helpers.go — shared pod, report-formatting, and namespace/workload
// classification helpers for probefw checks (Prom helpers live in prom.go;
// heal gates live in heal_gates.go).
package probefw

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// PodUnreadySince returns when the pod's Ready condition last went
// non-True — the persistence clock for "stuck unready" heals. Absent
// Ready condition falls back to pod creation (a pod that never
// reported Ready is unready since birth).
func PodUnreadySince(pod *corev1.Pod) (time.Time, bool) {
	for _, c := range pod.Status.Conditions {
		if c.Type != corev1.PodReady {
			continue
		}
		if c.Status == corev1.ConditionTrue {
			return time.Time{}, false
		}
		if !c.LastTransitionTime.IsZero() {
			return c.LastTransitionTime.Time, true
		}
		return pod.CreationTimestamp.Time, true
	}
	return pod.CreationTimestamp.Time, true
}

// PodFromList resolves ns/name inside an already-fetched pod
// list — kept tiny to avoid a second cluster-wide List in the
// fallback path.
func PodFromList(items []corev1.Pod, ns, name string) *corev1.Pod {
	for i := range items {
		if items[i].Namespace == ns && items[i].Name == name {
			return &items[i]
		}
	}
	return nil
}

// LinkerdPodMatchesComponent matches a Pod in the linkerd namespace
// against a control-plane Deployment name ("linkerd-destination" or
// "linkerd-identity") via exact name, Deployment/ReplicaSet prefix, or
// the linkerd.io/control-plane-component label.
func LinkerdPodMatchesComponent(pod *corev1.Pod, component string) bool {
	if pod.Name == component || strings.HasPrefix(pod.Name, component+"-") {
		return true
	}
	short := strings.TrimPrefix(component, "linkerd-")
	return short != "" && pod.Labels["linkerd.io/control-plane-component"] == short
}

// MergeAnnoPatchLocally applies a landed
// {"metadata":{"annotations":{k:v|null}}} merge patch so later
// readers this run see the post-patch state — the serial sweep sees
// no apiserver echo, so without the mirror a second annotation write
// this sweep would compute its patch from the pre-write state
// (several reason-keys share one object's annotation map, so a stale
// read can resurrect a cleared key or drop a just-stamped one).
// Delegates to kube.RecordAnnoPatch: inside a sweep the delta lands
// on the overlay (the shared object is NEVER mutated — readers use
// kube.EffectiveAnno/AnnoTimeCtx); outside a sweep the helper keeps
// the legacy in-place mirror on the caller-private object.
// Malformed payloads are ignored — the input is always
// kube.MergePatchAnnos output.
func MergeAnnoPatchLocally(ctx context.Context, obj metav1.Object, data []byte) {
	kube.RecordAnnoPatch(ctx, obj, data)
}

// Section renders one findings family into a Why part: "" when
// findings is empty, otherwise fmt.Sprintf(format, args...,
// strings.Join(findings, ", ")) — format always ends in the %s the
// sorted-joined findings fill.
func Section(format string, findings []string, args ...any) string {
	if len(findings) == 0 {
		return ""
	}
	return fmt.Sprintf(format, append(args, strings.Join(findings, ", "))...)
}

// WhyFold folds section strings (Section output) into a probe Result:
// the non-empty sections joined with " | " become the Why, and a fold
// with nothing to report is a pass — the standard tail every
// collect→sort→join sweep ends with.
func WhyFold(sections ...string) Result {
	var parts []string
	for _, s := range sections {
		if s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		return Result{Pass: true}
	}
	return Result{Why: strings.Join(parts, " | ")}
}

// MedianF64 returns the median of vals (average of the two middle elements
// on even counts). Returns 0 when vals is empty. Does not mutate vals.
func MedianF64(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sorted := slices.Clone(vals)
	slices.Sort(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2
}

var coreSystemNamespaces = map[string]bool{
	"kube-system":     true,
	"kube-public":     true,
	"kube-node-lease": true,
	"k0s-system":      true,
}

var protectedSystemNamespaces = map[string]bool{
	"kube-system":      true,
	"kube-public":      true,
	"kube-node-lease":  true,
	"k0s-system":       true,
	"flux-system":      true,
	"node-ops":         true,
	"cert-manager":     true,
	"linkerd":          true,
	"linkerd-cni":      true,
	"cilium":           true,
	"medik8s":          true,
	"external-secrets": true,
	"k0smotron":        true,
	"capi-system":      true,
}

// IsK0smotronHostedCPNamespace reports whether ns is a k0smotron
// hosted control-plane tenant namespace (`kmc-*`), which generic
// pod-bouncers must skip so child control-plane pods are managed solely
// by k0smotron-hcp-guardian (and CNPG Kine DBs by pvc-auto-expand).
func IsK0smotronHostedCPNamespace(ns string) bool {
	return strings.HasPrefix(ns, "kmc-")
}

// IsCoreSystemNamespace reports whether ns is one of the Kubernetes core
// namespaces excluded from cluster policy / quota posture alerts.
func IsCoreSystemNamespace(ns string) bool {
	return coreSystemNamespaces[ns]
}

// IsProtectedSystemNamespace reports whether ns is a core or platform
// infrastructure namespace whose pods/workloads must be excluded from
// automated restart, eviction, or topology relaxation heals.
func IsProtectedSystemNamespace(ns string) bool {
	return protectedSystemNamespaces[ns]
}

// IsDBQuorumWorkload reports whether a PodTemplate / Deployment label set
// identifies a stateful quorum database or broker operator workload that
// guards against blind automated restarts or topology relaxations.
func IsDBQuorumWorkload(templateLabels map[string]string) bool {
	if kube.HasDBQuorumLabel(templateLabels) {
		return true
	}
	for _, k := range []string{"app.kubernetes.io/name", "app.kubernetes.io/part-of", "app.kubernetes.io/managed-by"} {
		v := strings.ToLower(templateLabels[k])
		if strings.Contains(v, "dragonfly") || strings.Contains(v, "percona") ||
			v == "nats" || strings.HasPrefix(v, "nats-") {
			return true
		}
	}
	return false
}
