// agent_pods.go — shared Cilium agent pod matcher across Cilium health
// checks: matches both kube-system and cilium namespaces while excluding
// auxiliary Cilium components (operator, envoy, node-init, hubble, spire).
package cilium

import (
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

var ciliumNonAgentPrefixes = []string{
	"cilium-operator-",
	"cilium-envoy-",
	"cilium-node-init-",
	"cilium-hubble-",
	"cilium-spire-",
}

// isCiliumAgentNamespace reports whether ns is a supported Cilium
// control-plane/agent namespace.
func isCiliumAgentNamespace(ns string) bool {
	return ns == "kube-system" || ns == "cilium"
}

// isCiliumNonAgentName reports whether name belongs to an auxiliary Cilium
// workload sharing the "cilium-" prefix.
func isCiliumNonAgentName(name string) bool {
	for _, pfx := range ciliumNonAgentPrefixes {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}

// isCiliumAgentPod reports whether p is a Cilium CNI agent DaemonSet pod
// (as opposed to cilium-operator, standalone cilium-envoy, node-init, hubble,
// or spire workloads).
func isCiliumAgentPod(p *corev1.Pod) bool {
	if p == nil || !isCiliumAgentNamespace(p.Namespace) || isCiliumNonAgentName(p.Name) {
		return false
	}
	return p.Labels["k8s-app"] == "cilium" ||
		p.Labels["app.kubernetes.io/name"] == "cilium-agent" ||
		strings.HasPrefix(p.Name, "cilium-")
}

// ciliumAgentPodsByNode indexes each node's Cilium agent pod, preferring
// non-terminating and Ready pods during rolling updates/maxSurge.
func ciliumAgentPodsByNode(pods []corev1.Pod) map[string]*corev1.Pod {
	out := make(map[string]*corev1.Pod)
	for i := range pods {
		p := &pods[i]
		if p.Spec.NodeName == "" || !isCiliumAgentPod(p) {
			continue
		}
		existing, ok := out[p.Spec.NodeName]
		if !ok ||
			(existing.DeletionTimestamp != nil && p.DeletionTimestamp == nil) ||
			((existing.DeletionTimestamp == nil) == (p.DeletionTimestamp == nil) &&
				kube.PodReadyCond(p) && !kube.PodReadyCond(existing)) {
			out[p.Spec.NodeName] = p
		}
	}
	return out
}
