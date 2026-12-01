// k8s_version_skew_api_guard.go — health check "k8s-version-skew-api-guard"
// (W10-2): observe-only check auditing Kubernetes version skew and
// upcoming removed/deprecated APIs in deployed Helm releases:
//  1. Every sweep: compares apiserver Discovery().ServerVersion() against
//     each Node's Status.NodeInfo.KubeletVersion (flagging kubelet >
//     apiserver or apiserver - kubelet > 2 minor versions), plus flags
//     minority fleet drift in ContainerRuntimeVersion and KernelVersion.
//  2. On HeavyCadence (30m): lists deployed Helm release Secrets
//     (owner=helm,status=deployed), bounded base64+gzip decodes the
//     latest deployed revision per release (8MiB cap against zip bombs),
//     parses YAML/JSON manifests, and flags GVKs removed/deprecated by
//     NODE_AUTOMATION_TARGET_K8S_MINOR (default: apiserver minor + 1).
//
// Emits node_automation_k8s_version_skew{node,reason} and
// node_automation_helm_removed_api{namespace,release,gvk} plus Warning Events.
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
	"github.com/prometheus/client_golang/prometheus"
	"go.yaml.in/yaml/v3"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/version"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameK8sVersionSkewAPIGuard is the registry check name for k8s-version-skew-api-guard.
	CheckNameK8sVersionSkewAPIGuard = "k8s-version-skew-api-guard"

	k8sSkewMaxMinorLag         = 2
	k8sSkewEventCooldown       = 30 * time.Minute
	k8sSkewMaxEventsSweep      = 20
	k8sSkewEventReason         = "K8sVersionSkewDetected"
	helmRemovedAPIEventReason  = "HelmRemovedAPIDetected"
	k8sSkewEventNamespace      = "kube-system"
	helmReleaseMaxRawBytes     = 16 << 20 // 16 MiB base64 input cap
	helmReleaseMaxDecompressed = 8 << 20  // 8 MiB decompressed zip-bomb cap

	skewReasonKubeletNewer    = "kubelet_newer_than_apiserver"
	skewReasonKubeletTooOld   = "kubelet_too_old"
	skewReasonRuntimeDrift    = "container_runtime_drift"
	skewReasonKernelDrift     = "kernel_version_drift"
	helmSecretNamePrefix      = "sh.helm.release.v1."
	helmReleaseSecretTypeName = "helm.sh/release.v1"
)

var (
	k8sVersionSkewGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_k8s_version_skew",
		Help: "1 while a Node exhibits kubelet/apiserver version skew or minority container runtime/kernel drift — k8s-version-skew-api-guard.",
	}, []string{"node", "reason"})

	helmRemovedAPIGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_helm_removed_api",
		Help: "1 while a deployed Helm release manifest references a Kubernetes API GVK removed in the target K8s minor — k8s-version-skew-api-guard.",
	}, []string{"namespace", "release", "gvk"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		k8sVersionSkewGauge,
		helmRemovedAPIGauge,
	)
}

type k8sMinorVer struct {
	major int
	minor int
	valid bool
}

type k8sVersionSkewAPIGuardCheck struct {
	*probefw.Deps

	targetMinorOverride k8sMinorVer
	serverVersionFn     func(context.Context) (*version.Info, error)

	skewEmitted      state.GaugeLedger[string]
	helmEmitted      state.GaugeLedger[string]
	eventCooldown    state.CooldownSet
	helmCadence      probefw.HeavyCadence
	lastHelmFindings []helmRemovedAPIFinding
	serverVerAt      time.Time
	cachedServerVer  k8sMinorVer
}

// NewK8sVersionSkewAPIGuardCheck constructs the k8s-version-skew-api-guard check,
// resolving env knobs once at construction.
func NewK8sVersionSkewAPIGuardCheck(d *probefw.Deps) probefw.Check {
	rawTarget := strings.TrimSpace(envx.Getenv("NODE_AUTOMATION_TARGET_K8S_MINOR", ""))
	var target k8sMinorVer
	if rawTarget != "" {
		var ok bool
		target, ok = parseK8sMinor(rawTarget)
		if !ok {
			envx.Warnf("invalid NODE_AUTOMATION_TARGET_K8S_MINOR — defaulting to apiserver minor + 1",
				"key", "NODE_AUTOMATION_TARGET_K8S_MINOR", "value", rawTarget)
		}
	}
	return &k8sVersionSkewAPIGuardCheck{
		Deps:                d,
		targetMinorOverride: target,
		helmCadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameK8sVersionSkewAPIGuard,
		},
	}
}

type nodeSkewFinding struct {
	node   string
	reason string
	detail string
}

type helmRemovedAPIFinding struct {
	namespace string
	release   string
	gvk       string
	removedIn string
}

func (c *k8sVersionSkewAPIGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, k8sSkewEventCooldown)

	var skewRep, helmRep, summaryRep probefw.SweepReport

	srvVer, srvErr := c.getServerVersion(ctx, now)
	if srvErr != nil {
		skewRep.CarryLedgerTo(&c.skewEmitted, "apiserver version query failed", &summaryRep, nil)
		summaryRep.InfraErr(fmt.Errorf("server version: %w", srvErr))
	}

	nodes, nodeErr := c.AllNodes(ctx)
	if nodeErr != nil {
		if srvErr == nil {
			skewRep.CarryLedgerTo(&c.skewEmitted, "node list failed", &summaryRep, nil)
		}
		summaryRep.InfraErr(fmt.Errorf("list nodes: %w", nodeErr))
	} else if srvErr == nil {
		nodeFindings := evaluateNodeSkew(nodes, srvVer)
		emittedEvents := 0
		for _, f := range nodeFindings {
			k := f.node + "/" + f.reason
			skewRep.Flag(k8sVersionSkewGauge, k, []string{f.node, f.reason})
			summaryRep.Find(f.node + " (" + f.reason + ": " + f.detail + ")")
			if emittedEvents < k8sSkewMaxEventsSweep {
				if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "skew:"+k, k8sSkewEventCooldown, now, kube.WarningEvent{
					Namespace: k8sSkewEventNamespace,
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Node",
						Name:       f.node,
					},
					Reason:            k8sSkewEventReason,
					Note:              f.detail,
					ReportingInstance: cmp.Or(c.Name, CheckNameK8sVersionSkewAPIGuard),
				}) {
					emittedEvents++
				}
			}
		}
	}

	if srvErr != nil && !c.targetMinorOverride.valid {
		helmRep.CarryLedgerTo(&c.helmEmitted, "apiserver version unavailable", &summaryRep, nil)
	} else {
		target := c.resolveTargetMinor(srvVer)
		helmFindings, helmErr := c.scanHelmDue(ctx, log, now, target)
		if helmErr != nil {
			helmRep.CarryLedgerTo(&c.helmEmitted, "helm secret scan failed", &summaryRep, nil)
			summaryRep.InfraErr(helmErr)
		} else {
			emittedEvents := 0
			for _, f := range helmFindings {
				k := f.namespace + "/" + f.release + "/" + f.gvk
				helmRep.Flag(helmRemovedAPIGauge, k, []string{f.namespace, f.release, f.gvk})
				summaryRep.Find(fmt.Sprintf("%s/%s uses removed API %s (target>=%d.%d, removed in %s)",
					f.namespace, f.release, f.gvk, target.major, target.minor, f.removedIn))
				if emittedEvents < k8sSkewMaxEventsSweep {
					note := fmt.Sprintf("Helm release %s/%s manifest contains Kubernetes API %s removed in %s (target %d.%d)",
						f.namespace, f.release, f.gvk, f.removedIn, target.major, target.minor)
					if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "helm:"+k, k8sSkewEventCooldown, now, kube.WarningEvent{
						Namespace: f.namespace,
						Regarding: corev1.ObjectReference{
							APIVersion: "v1",
							Kind:       "Namespace",
							Name:       f.namespace,
						},
						Reason:            helmRemovedAPIEventReason,
						Note:              note,
						ReportingInstance: cmp.Or(c.Name, CheckNameK8sVersionSkewAPIGuard),
					}) {
						emittedEvents++
					}
				}
			}
		}
	}

	skewRep.Close(&c.skewEmitted, k8sVersionSkewGauge.DeleteLabelValues)
	helmRep.Close(&c.helmEmitted, helmRemovedAPIGauge.DeleteLabelValues)
	return summaryRep.Verdict("k8s version skew / api guard: ", ", ")
}

func (c *k8sVersionSkewAPIGuardCheck) getServerVersion(ctx context.Context, now time.Time) (k8sMinorVer, error) {
	cadenceTTL := c.helmCadence.Interval
	if cadenceTTL <= 0 {
		cadenceTTL = probefw.HeavyScanInterval
	}
	if !c.serverVerAt.IsZero() && now.Sub(c.serverVerAt) < cadenceTTL {
		return c.cachedServerVer, nil
	}
	var info *version.Info
	var err error
	if c.serverVersionFn != nil {
		info, err = c.serverVersionFn(ctx)
	} else {
		info, err = c.CS.Discovery().ServerVersion()
	}
	if err != nil {
		return k8sMinorVer{}, err
	}
	var parsed k8sMinorVer
	if info != nil {
		if v, ok := parseVersionInfo(info); ok {
			parsed = v
		}
	}
	c.cachedServerVer = parsed
	c.serverVerAt = now
	return parsed, nil
}

func (c *k8sVersionSkewAPIGuardCheck) resolveTargetMinor(srv k8sMinorVer) k8sMinorVer {
	if c.targetMinorOverride.valid {
		return c.targetMinorOverride
	}
	if srv.valid && srv.major >= 1 {
		return k8sMinorVer{major: srv.major, minor: srv.minor + 1, valid: true}
	}
	return k8sMinorVer{major: 1, minor: 35, valid: true}
}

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

func evaluateNodeSkew(nodes []corev1.Node, srv k8sMinorVer) []nodeSkewFinding {
	var findings []nodeSkewFinding

	runtimeCounts := map[string]int{}
	kernelCounts := map[string]int{}
	for i := range nodes {
		ni := nodes[i].Status.NodeInfo
		if rt := strings.TrimSpace(ni.ContainerRuntimeVersion); rt != "" {
			runtimeCounts[rt]++
		}
		if kv := strings.TrimSpace(ni.KernelVersion); kv != "" {
			kernelCounts[kv]++
		}
		if srv.valid && srv.major >= 1 {
			kvStr := strings.TrimSpace(ni.KubeletVersion)
			if kv, ok := parseK8sMinor(kvStr); ok {
				switch {
				case kv.major > srv.major || (kv.major == srv.major && kv.minor > srv.minor):
					findings = append(findings, nodeSkewFinding{
						node:   nodes[i].Name,
						reason: skewReasonKubeletNewer,
						detail: fmt.Sprintf("kubelet %s is newer than apiserver %d.%d", kvStr, srv.major, srv.minor),
					})
				case kv.major < srv.major || (srv.minor-kv.minor) > k8sSkewMaxMinorLag:
					findings = append(findings, nodeSkewFinding{
						node:   nodes[i].Name,
						reason: skewReasonKubeletTooOld,
						detail: fmt.Sprintf("kubelet %s lags apiserver %d.%d by >%d minors", kvStr, srv.major, srv.minor, k8sSkewMaxMinorLag),
					})
				}
			}
		}
	}

	majRuntime := majorityValue(runtimeCounts)
	majKernel := majorityValue(kernelCounts)

	for i := range nodes {
		ni := nodes[i].Status.NodeInfo
		if majRuntime != "" {
			if rt := strings.TrimSpace(ni.ContainerRuntimeVersion); rt != "" && rt != majRuntime {
				findings = append(findings, nodeSkewFinding{
					node:   nodes[i].Name,
					reason: skewReasonRuntimeDrift,
					detail: fmt.Sprintf("containerRuntime %q differs from fleet majority %q", rt, majRuntime),
				})
			}
		}
		if majKernel != "" {
			if kv := strings.TrimSpace(ni.KernelVersion); kv != "" && kv != majKernel {
				findings = append(findings, nodeSkewFinding{
					node:   nodes[i].Name,
					reason: skewReasonKernelDrift,
					detail: fmt.Sprintf("kernel %q differs from fleet majority %q", kv, majKernel),
				})
			}
		}
	}

	slices.SortFunc(findings, func(a, b nodeSkewFinding) int {
		if x := cmp.Compare(a.node, b.node); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return findings
}

func majorityValue(counts map[string]int) string {
	if len(counts) < 2 {
		return ""
	}
	bestVal := ""
	bestCount := -1
	for val, cnt := range counts {
		if cnt > bestCount || (cnt == bestCount && val > bestVal) {
			bestVal = val
			bestCount = cnt
		}
	}
	return bestVal
}

func (c *k8sVersionSkewAPIGuardCheck) scanHelmReleases(ctx context.Context, log logr.Logger, target k8sMinorVer) ([]helmRemovedAPIFinding, error) {
	secrets, err := kube.ListAll(ctx, metav1.ListOptions{
		LabelSelector:   "owner=helm,status=deployed",
		Limit:           probefw.HealthListPageSize,
		ResourceVersion: "0",
	}, kube.Secrets(c.CS, metav1.NamespaceAll))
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
		raw := item.secret.Data["release"]
		if len(raw) == 0 {
			continue
		}
		manifest, derr := decodeHelmReleaseManifest(raw)
		if derr != nil {
			log.Info("WARN: failed to decode helm release secret — skipping",
				"secret", item.secret.Namespace+"/"+item.secret.Name, "error", derr)
			continue
		}
		gvks := extractManifestGVKs(manifest)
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

func parseVersionInfo(info *version.Info) (k8sMinorVer, bool) {
	if info == nil {
		return k8sMinorVer{}, false
	}
	if info.Major != "" && info.Minor != "" {
		if v, ok := parseK8sMinor(info.Major + "." + info.Minor); ok && v.major >= 1 {
			return v, true
		}
	}
	return parseK8sMinor(info.GitVersion)
}

func parseK8sMinor(raw string) (k8sMinorVer, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return k8sMinorVer{}, false
	}
	majorStr, rest, ok := strings.Cut(s, ".")
	if !ok {
		return k8sMinorVer{}, false
	}
	major, err := strconv.Atoi(digitsPrefix(majorStr))
	if err != nil {
		return k8sMinorVer{}, false
	}
	minorPart := rest
	if dot := strings.IndexAny(rest, ".+-"); dot >= 0 {
		minorPart = rest[:dot]
	}
	minorStr := digitsPrefix(minorPart)
	if minorStr == "" {
		return k8sMinorVer{}, false
	}
	minor, err := strconv.Atoi(minorStr)
	if err != nil {
		return k8sMinorVer{}, false
	}
	return k8sMinorVer{major: major, minor: minor, valid: true}, true
}

func digitsPrefix(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}
