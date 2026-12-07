// helmrelease-unlocker HelmRelease release-identity resolution —
// which release name and which namespaces (storage vs installed) a
// given HR maps to, mirroring upstream flux's own resolvers.
// split from helmrelease_unlocker.go (see its header for the module contract).
package helmreleaseunlocker

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
)

const fluxMaxReleaseNameLen = 53

// shortenReleaseName mirrors Flux's ShortenName(name) truncation for
// Helm release names exceeding 53 characters so sh.helm.release.v1
// label queries match what helm-controller actually writes and stay
// within Kubernetes' 63-char label value limit.
func shortenReleaseName(name string) string {
	if len(name) <= fluxMaxReleaseNameLen {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	hash := hex.EncodeToString(sum[:])[:10]
	prefix := strings.TrimRight(name[:fluxMaxReleaseNameLen-1-len(hash)], "-")
	if prefix == "" {
		return hash
	}
	return prefix + "-" + hash
}

// hrReleaseName mirrors upstream flux's GetReleaseName():
// spec.releaseName wins, then status.history[0].name (authoritative for
// any previously deployed revision), then "<targetNamespace>-<name>"
// when targetNamespace is set (shortened to Flux's 53-char max), then
// the bare object name. It is the `name=` label helm puts on its
// release secrets.
func hrReleaseName(hr *unstructured.Unstructured) string {
	if n, _ := k8smeta.NestedString(hr.Object, "spec", "releaseName"); n != "" {
		return n
	}
	if hist, ok := k8smeta.NestedSlice(hr.Object, "status", "history"); ok && len(hist) > 0 {
		if entry, ok := hist[0].(map[string]any); ok {
			if n, _ := k8smeta.NestedString(entry, "name"); n != "" {
				return n
			}
		}
	}
	if ns, _ := k8smeta.NestedString(hr.Object, "spec", "targetNamespace"); ns != "" {
		return shortenReleaseName(ns + "-" + hr.GetName())
	}
	return shortenReleaseName(hr.GetName())
}

// hrReleaseNS resolves where the release is INSTALLED —
// spec.targetNamespace || HR namespace (upstream flux's
// GetReleaseNamespace used to locate hook Jobs, pods, and every
// workload the chart renders). Hook Jobs live here, not in the
// storage namespace.
func hrReleaseNS(hr *unstructured.Unstructured) string {
	if ns, _ := k8smeta.NestedString(hr.Object, "spec", "targetNamespace"); ns != "" {
		return ns
	}
	return hr.GetNamespace()
}

// hrStorageNS mirrors upstream flux's GetStorageNamespace():
// spec.storageNamespace || HR namespace. This is where helm-controller
// writes the sh.helm.release.v1 secrets — spec.targetNamespace is NOT
// part of the chain (it only locates the installed release, not its
// bookkeeping).
func hrStorageNS(hr *unstructured.Unstructured) string {
	if ns, _ := k8smeta.NestedString(hr.Object, "spec", "storageNamespace"); ns != "" {
		return ns
	}
	return hr.GetNamespace()
}
