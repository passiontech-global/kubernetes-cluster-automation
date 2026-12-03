// k8s_version_skew_api_guard_helm.go — HeavyCadence Helm release manifest
// decoding and removed Kubernetes API GVK audit for k8s-version-skew-api-guard.
package resources

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"go.yaml.in/yaml/v3"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *k8sVersionSkewAPIGuardCheck) scanHelmDue(ctx context.Context, log logr.Logger, now time.Time, target k8sMinorVer) ([]helmRemovedAPIFinding, error) {
	if due, _ := c.helmCadence.DueIn(ctx, now); !due {
		return c.lastHelmFindings, nil
	}
	findings, err := c.scanHelmReleases(ctx, log, target)
	if err != nil {
		return nil, err
	}
	c.lastHelmFindings = findings
	c.helmCadence.Record(now, probefw.Result{Pass: len(findings) == 0})
	return findings, nil
}

func (c *k8sVersionSkewAPIGuardCheck) scanHelmReleases(ctx context.Context, log logr.Logger, target k8sMinorVer) ([]helmRemovedAPIFinding, error) {
	secrets, err := c.AllHelmReleaseSecretMeta(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.Info("WARN: helm secret list forbidden (RBAC) — skipping helm API audit", "error", err)
			return nil, nil
		}
		return nil, fmt.Errorf("list deployed helm secrets: %w", err)
	}

	type latestRel struct {
		secret  *corev1.Secret
		version int
		release string
	}
	latest := map[string]latestRel{}
	for i := range secrets {
		s := &secrets[i]
		if s.Labels["status"] != "deployed" {
			continue
		}
		if !strings.HasPrefix(s.Name, helmSecretNamePrefix) && string(s.Type) != helmReleaseSecretTypeName {
			continue
		}
		relName, ver := parseHelmSecretIdentity(s)
		if relName == "" {
			continue
		}
		key := s.Namespace + "/" + relName
		if cur, ok := latest[key]; !ok || ver > cur.version {
			latest[key] = latestRel{secret: s, version: ver, release: relName}
		}
	}

	var findings []helmRemovedAPIFinding
	seen := map[string]bool{}
	for _, item := range latest {
		gvks, ok := c.resolveHelmReleaseGVKs(ctx, log, item.secret)
		if !ok {
			continue
		}
		for _, gvk := range gvks {
			removedIn, removed := removedAPIVersion(gvk.apiVersion, gvk.kind, target)
			if !removed {
				continue
			}
			fullGVK := gvk.apiVersion + "/" + gvk.kind
			fk := item.secret.Namespace + "/" + item.release + "/" + fullGVK
			if seen[fk] {
				continue
			}
			seen[fk] = true
			findings = append(findings, helmRemovedAPIFinding{
				namespace: item.secret.Namespace,
				release:   item.release,
				gvk:       fullGVK,
				removedIn: removedIn,
			})
		}
	}

	slices.SortFunc(findings, func(a, b helmRemovedAPIFinding) int {
		if x := cmp.Compare(a.namespace, b.namespace); x != 0 {
			return x
		}
		if x := cmp.Compare(a.release, b.release); x != 0 {
			return x
		}
		return cmp.Compare(a.gvk, b.gvk)
	})
	return findings, nil
}

func (c *k8sVersionSkewAPIGuardCheck) resolveHelmReleaseGVKs(ctx context.Context, log logr.Logger, sec *corev1.Secret) ([]manifestGVK, bool) {
	cacheKey := ""
	if sec.UID != "" && sec.ResourceVersion != "" {
		cacheKey = string(sec.UID) + "/" + sec.ResourceVersion
		if cached, ok := c.helmGVKCache[cacheKey]; ok {
			return cached, true
		}
	}
	raw := sec.Data["release"]
	if len(raw) == 0 {
		full, err := c.CS.CoreV1().Secrets(sec.Namespace).Get(ctx, sec.Name, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				log.Info("WARN: failed to fetch helm release secret — skipping",
					"secret", sec.Namespace+"/"+sec.Name, "error", err)
			}
			return nil, false
		}
		raw = full.Data["release"]
		if cacheKey == "" && full.UID != "" && full.ResourceVersion != "" {
			cacheKey = string(full.UID) + "/" + full.ResourceVersion
		}
	}
	if len(raw) == 0 {
		return nil, false
	}
	manifest, derr := decodeHelmReleaseManifest(raw)
	if derr != nil {
		log.Info("WARN: failed to decode helm release secret — skipping",
			"secret", sec.Namespace+"/"+sec.Name, "error", derr)
		return nil, false
	}
	gvks := extractManifestGVKs(manifest)
	if cacheKey != "" {
		if c.helmGVKCache == nil {
			c.helmGVKCache = map[string][]manifestGVK{}
		}
		if len(c.helmGVKCache) >= 512 {
			clear(c.helmGVKCache)
		}
		c.helmGVKCache[cacheKey] = gvks
	}
	return gvks, true
}

func parseHelmSecretIdentity(s *corev1.Secret) (release string, ver int) {
	release = strings.TrimSpace(s.Labels["name"])
	if vStr := strings.TrimSpace(s.Labels["version"]); vStr != "" {
		if v, err := strconv.Atoi(vStr); err == nil {
			ver = v
		}
	}
	if strings.HasPrefix(s.Name, helmSecretNamePrefix) {
		rest := strings.TrimPrefix(s.Name, helmSecretNamePrefix)
		if idx := strings.LastIndex(rest, ".v"); idx > 0 {
			if release == "" {
				release = rest[:idx]
			}
			if ver == 0 {
				if v, err := strconv.Atoi(rest[idx+2:]); err == nil {
					ver = v
				}
			}
		} else if release == "" {
			release = rest
		}
	}
	return release, ver
}

func decodeHelmReleaseManifest(raw []byte) (string, error) {
	if len(raw) > helmReleaseMaxRawBytes {
		return "", fmt.Errorf("helm release payload exceeds %d MiB limit", helmReleaseMaxRawBytes>>20)
	}
	payload := raw
	if !isGzipBytes(payload) {
		trimmed := strings.TrimSpace(string(raw))
		decoded, err := base64.StdEncoding.DecodeString(trimmed)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
			if err != nil {
				return "", fmt.Errorf("base64 decode release: %w", err)
			}
		}
		payload = decoded
	}

	if isGzipBytes(payload) {
		gz, err := gzip.NewReader(bytes.NewReader(payload))
		if err != nil {
			return "", fmt.Errorf("gzip reader: %w", err)
		}
		defer func() { _ = gz.Close() }()
		limited := io.LimitReader(gz, helmReleaseMaxDecompressed+1)
		uncompressed, err := io.ReadAll(limited)
		if err != nil {
			return "", fmt.Errorf("gzip decompress: %w", err)
		}
		if len(uncompressed) > helmReleaseMaxDecompressed {
			return "", fmt.Errorf("decompressed helm release exceeds %d MiB limit", helmReleaseMaxDecompressed>>20)
		}
		payload = uncompressed
	} else if len(payload) > helmReleaseMaxDecompressed {
		return "", fmt.Errorf("helm release JSON exceeds %d MiB limit", helmReleaseMaxDecompressed>>20)
	}

	var rel struct {
		Manifest string `json:"manifest"`
	}
	if err := json.Unmarshal(payload, &rel); err != nil {
		return "", fmt.Errorf("json unmarshal release: %w", err)
	}
	return rel.Manifest, nil
}

func isGzipBytes(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

type manifestGVK struct {
	apiVersion string
	kind       string
}

func extractManifestGVKs(manifest string) []manifestGVK {
	if strings.TrimSpace(manifest) == "" {
		return nil
	}
	var out []manifestGVK
	dec := yaml.NewDecoder(strings.NewReader(manifest))
	for {
		var doc struct {
			APIVersion string `yaml:"apiVersion"`
			Kind       string `yaml:"kind"`
		}
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			// Malformed single doc: stop decoding this release manifest cleanly.
			break
		}
		av := strings.TrimSpace(doc.APIVersion)
		kind := strings.TrimSpace(doc.Kind)
		if av == "" || kind == "" {
			continue
		}
		out = append(out, manifestGVK{apiVersion: av, kind: kind})
	}
	return out
}

type removedAPISpec struct {
	apiVersion string
	kind       string
	major      int
	minor      int
}

var removedAPITable = []removedAPISpec{
	// Removed in 1.16
	{apiVersion: "extensions/v1beta1", kind: "Deployment", major: 1, minor: 16},
	{apiVersion: "extensions/v1beta1", kind: "DaemonSet", major: 1, minor: 16},
	{apiVersion: "extensions/v1beta1", kind: "ReplicaSet", major: 1, minor: 16},
	{apiVersion: "extensions/v1beta1", kind: "NetworkPolicy", major: 1, minor: 16},
	{apiVersion: "extensions/v1beta1", kind: "PodSecurityPolicy", major: 1, minor: 16},
	{apiVersion: "apps/v1beta1", kind: "Deployment", major: 1, minor: 16},
	{apiVersion: "apps/v1beta1", kind: "StatefulSet", major: 1, minor: 16},
	{apiVersion: "apps/v1beta2", kind: "Deployment", major: 1, minor: 16},
	{apiVersion: "apps/v1beta2", kind: "DaemonSet", major: 1, minor: 16},
	{apiVersion: "apps/v1beta2", kind: "StatefulSet", major: 1, minor: 16},
	{apiVersion: "apps/v1beta2", kind: "ReplicaSet", major: 1, minor: 16},
	// Removed in 1.22
	{apiVersion: "extensions/v1beta1", kind: "Ingress", major: 1, minor: 22},
	{apiVersion: "networking.k8s.io/v1beta1", kind: "Ingress", major: 1, minor: 22},
	{apiVersion: "networking.k8s.io/v1beta1", kind: "IngressClass", major: 1, minor: 22},
	{apiVersion: "admissionregistration.k8s.io/v1beta1", kind: "MutatingWebhookConfiguration", major: 1, minor: 22},
	{apiVersion: "admissionregistration.k8s.io/v1beta1", kind: "ValidatingWebhookConfiguration", major: 1, minor: 22},
	{apiVersion: "apiextensions.k8s.io/v1beta1", kind: "CustomResourceDefinition", major: 1, minor: 22},
	{apiVersion: "certificates.k8s.io/v1beta1", kind: "CertificateSigningRequest", major: 1, minor: 22},
	{apiVersion: "rbac.authorization.k8s.io/v1beta1", kind: "ClusterRole", major: 1, minor: 22},
	{apiVersion: "rbac.authorization.k8s.io/v1beta1", kind: "ClusterRoleBinding", major: 1, minor: 22},
	{apiVersion: "rbac.authorization.k8s.io/v1beta1", kind: "Role", major: 1, minor: 22},
	{apiVersion: "rbac.authorization.k8s.io/v1beta1", kind: "RoleBinding", major: 1, minor: 22},
	// Removed in 1.25
	{apiVersion: "policy/v1beta1", kind: "PodDisruptionBudget", major: 1, minor: 25},
	{apiVersion: "policy/v1beta1", kind: "PodSecurityPolicy", major: 1, minor: 25},
	{apiVersion: "batch/v1beta1", kind: "CronJob", major: 1, minor: 25},
	{apiVersion: "discovery.k8s.io/v1beta1", kind: "EndpointSlice", major: 1, minor: 25},
	{apiVersion: "autoscaling/v2beta1", kind: "HorizontalPodAutoscaler", major: 1, minor: 25},
	{apiVersion: "events.k8s.io/v1beta1", kind: "Event", major: 1, minor: 25},
	// Removed in 1.26
	{apiVersion: "autoscaling/v2beta2", kind: "HorizontalPodAutoscaler", major: 1, minor: 26},
	{apiVersion: "flowcontrol.apiserver.k8s.io/v1beta1", kind: "FlowSchema", major: 1, minor: 26},
	{apiVersion: "flowcontrol.apiserver.k8s.io/v1beta1", kind: "PriorityLevelConfiguration", major: 1, minor: 26},
	// Removed in 1.27
	{apiVersion: "storage.k8s.io/v1beta1", kind: "CSIStorageCapacity", major: 1, minor: 27},
	// Removed in 1.29
	{apiVersion: "flowcontrol.apiserver.k8s.io/v1beta2", kind: "FlowSchema", major: 1, minor: 29},
	{apiVersion: "flowcontrol.apiserver.k8s.io/v1beta2", kind: "PriorityLevelConfiguration", major: 1, minor: 29},
	// Removed in 1.32
	{apiVersion: "flowcontrol.apiserver.k8s.io/v1beta3", kind: "FlowSchema", major: 1, minor: 32},
	{apiVersion: "flowcontrol.apiserver.k8s.io/v1beta3", kind: "PriorityLevelConfiguration", major: 1, minor: 32},
	{apiVersion: "admissionregistration.k8s.io/v1alpha1", kind: "ValidatingAdmissionPolicy", major: 1, minor: 32},
	{apiVersion: "admissionregistration.k8s.io/v1alpha1", kind: "ValidatingAdmissionPolicyBinding", major: 1, minor: 32},
	{apiVersion: "resource.k8s.io/v1alpha2", kind: "ResourceClaim", major: 1, minor: 32},
	{apiVersion: "resource.k8s.io/v1alpha2", kind: "ResourceClaimTemplate", major: 1, minor: 32},
	{apiVersion: "resource.k8s.io/v1alpha2", kind: "ResourceClass", major: 1, minor: 32},
	{apiVersion: "resource.k8s.io/v1alpha2", kind: "PodSchedulingContext", major: 1, minor: 32},
	// Removed in 1.33
	{apiVersion: "networking.k8s.io/v1alpha1", kind: "ClusterCIDR", major: 1, minor: 33},
	// Removed in 1.34
	{apiVersion: "admissionregistration.k8s.io/v1beta1", kind: "ValidatingAdmissionPolicy", major: 1, minor: 34},
	{apiVersion: "admissionregistration.k8s.io/v1beta1", kind: "ValidatingAdmissionPolicyBinding", major: 1, minor: 34},
	{apiVersion: "storage.k8s.io/v1alpha1", kind: "VolumeAttributesClass", major: 1, minor: 34},
	{apiVersion: "resource.k8s.io/v1alpha3", kind: "ResourceClaim", major: 1, minor: 34},
	{apiVersion: "resource.k8s.io/v1alpha3", kind: "ResourceClaimTemplate", major: 1, minor: 34},
	{apiVersion: "resource.k8s.io/v1alpha3", kind: "DeviceClass", major: 1, minor: 34},
	{apiVersion: "resource.k8s.io/v1alpha3", kind: "ResourceSlice", major: 1, minor: 34},
	// Removed in 1.35
	{apiVersion: "networking.k8s.io/v1alpha1", kind: "IPAddress", major: 1, minor: 35},
	{apiVersion: "networking.k8s.io/v1alpha1", kind: "ServiceCIDR", major: 1, minor: 35},
	// Removed in 1.36
	{apiVersion: "storage.k8s.io/v1beta1", kind: "VolumeAttributesClass", major: 1, minor: 36},
	{apiVersion: "resource.k8s.io/v1beta1", kind: "ResourceClaim", major: 1, minor: 36},
	{apiVersion: "resource.k8s.io/v1beta1", kind: "ResourceClaimTemplate", major: 1, minor: 36},
	{apiVersion: "resource.k8s.io/v1beta1", kind: "DeviceClass", major: 1, minor: 36},
	{apiVersion: "resource.k8s.io/v1beta1", kind: "ResourceSlice", major: 1, minor: 36},
}

func removedAPIVersion(apiVersion, kind string, target k8sMinorVer) (string, bool) {
	if !target.valid {
		return "", false
	}
	for _, spec := range removedAPITable {
		if spec.apiVersion == apiVersion && spec.kind == kind {
			if target.major > spec.major || (target.major == spec.major && target.minor >= spec.minor) {
				return fmt.Sprintf("%d.%d", spec.major, spec.minor), true
			}
		}
	}
	return "", false
}
