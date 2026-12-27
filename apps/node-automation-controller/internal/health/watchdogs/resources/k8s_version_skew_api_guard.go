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
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/version"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameK8sVersionSkewAPIGuard is the registry check name for k8s-version-skew-api-guard.
	CheckNameK8sVersionSkewAPIGuard = "k8s-version-skew-api-guard"

	k8sSkewMaxMinorLag         = 2
	k8sServerVersionCacheTTL   = 5 * time.Minute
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
	targetMinorOverride      k8sMinorVer
	userNSNonIDMapProvs      map[string]bool
	userNSNonIDMapConfigured bool

	skewEmitted        state.GaugeLedger[string]
	helmEmitted        state.GaugeLedger[string]
	labelEmitted       state.GaugeLedger[string]
	labelEventCooldown state.CooldownSet
	helmCadence        probefw.HeavyCadence
	labelCadence       probefw.HeavyCadence
	lastHelmFindings   []helmRemovedAPIFinding
	lastLabelFindings  []deprecatedNodeSelectorFinding
	helmGVKCache       map[string][]manifestGVK
	serverVerAt        time.Time
	cachedServerVer    k8sMinorVer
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
	rawNonIDMap := envx.Getenv(envUserNSNonIDMapProvisioners, defaultUserNSNonIDMapProvisioners)
	nonIDMapProvs := parseLowerCommaSet(rawNonIDMap)
	c := &k8sVersionSkewAPIGuardCheck{
		targetMinorOverride:      target,
		userNSNonIDMapProvs:      nonIDMapProvs,
		userNSNonIDMapConfigured: true,
		helmCadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameK8sVersionSkewAPIGuard,
		},
		labelCadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameK8sVersionSkewAPIGuard + "-labels",
		},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameK8sVersionSkewAPIGuard,
		WhyPrefix:     "k8s version skew / api guard: ",
		JoinSep:       ", ",
		EventCooldown: k8sSkewEventCooldown,
		EventMaxSweep: k8sSkewMaxEventsSweep,
		Run:           c.run,
	})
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

func (c *k8sVersionSkewAPIGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	deps := sc.Deps
	now := sc.Now
	checkName := sc.Check.CheckName()
	skewEM := k8sevents.NewEventEmitter(deps.CS, sc.Log, sc.Check.EventCooldown(), k8sSkewEventCooldown, k8sSkewMaxEventsSweep, checkName, now)
	helmEM := k8sevents.NewEventEmitter(deps.CS, sc.Log, sc.Check.EventCooldown(), k8sSkewEventCooldown, k8sSkewMaxEventsSweep, checkName, now)

	var skewRep, helmRep, labelRep probefw.SweepReport

	srvVer, srvFromCache, srvErr := c.getServerVersion(deps, now, false)
	if srvErr != nil {
		skewRep.CarryLedgerTo(&c.skewEmitted, "apiserver version query failed", &sc.Report, nil)
		sc.Report.InfraErr(fmt.Errorf("server version: %w", srvErr))
	}

	nodes, nodeErr := deps.AllNodes(ctx)
	if nodeErr != nil {
		if srvErr == nil {
			skewRep.CarryLedgerTo(&c.skewEmitted, "node list failed", &sc.Report, nil)
		}
		sc.Report.InfraErr(fmt.Errorf("list nodes: %w", nodeErr))
	} else {
		if srvErr == nil {
			if srvFromCache && hasKubeletNewerThan(nodes, srvVer) {
				if fresh, _, ferr := c.getServerVersion(deps, now, true); ferr == nil {
					srvVer = fresh
				}
			}
			nodeFindings := evaluateNodeSkew(nodes, srvVer)
			for _, f := range nodeFindings {
				k := f.node + "/" + f.reason
				skewRep.Flag(k8sVersionSkewGauge, k, []string{f.node, f.reason})
				sc.Report.Find(f.node + " (" + f.reason + ": " + f.detail + ")")
				if !skewEM.Capped() {
					skewEM.Emit(ctx, "skew:"+k, k8sevents.WarningEvent{
						Namespace: "default",
						Regarding: corev1.ObjectReference{
							APIVersion: "v1",
							Kind:       "Node",
							Name:       f.node,
						},
						Reason: k8sSkewEventReason,
						Note:   f.detail,
					})
				}
			}
		}
		c.scanUserNSCompat(ctx, sc, nodes, &skewRep, skewEM)
	}

	if srvErr != nil && !c.targetMinorOverride.valid {
		helmRep.CarryLedgerTo(&c.helmEmitted, "apiserver version unavailable", &sc.Report, nil)
	} else {
		target := c.resolveTargetMinor(srvVer)
		helmFindings, helmErr := c.scanHelmDue(ctx, sc, target)
		if helmErr != nil {
			helmRep.CarryLedgerTo(&c.helmEmitted, "helm secret scan failed", &sc.Report, nil)
			sc.Report.InfraErr(helmErr)
		} else {
			for _, f := range helmFindings {
				k := f.namespace + "/" + f.release + "/" + f.gvk
				helmRep.Flag(helmRemovedAPIGauge, k, []string{f.namespace, f.release, f.gvk})
				sc.Report.Find(fmt.Sprintf("%s/%s uses removed API %s (target>=%d.%d, removed in %s)",
					f.namespace, f.release, f.gvk, target.major, target.minor, f.removedIn))
				if !helmEM.Capped() {
					note := fmt.Sprintf("Helm release %s/%s manifest contains Kubernetes API %s removed in %s (target %d.%d)",
						f.namespace, f.release, f.gvk, f.removedIn, target.major, target.minor)
					helmEM.Emit(ctx, "helm:"+k, k8sevents.WarningEvent{
						Namespace: "default",
						Regarding: corev1.ObjectReference{
							APIVersion: "v1",
							Kind:       "Namespace",
							Name:       f.namespace,
						},
						Reason: helmRemovedAPIEventReason,
						Note:   note,
					})
				}
			}
		}
	}

	labelFindings, labelErr := c.scanDeprecatedSelectorsDue(ctx, sc)
	if labelErr != nil {
		labelRep.CarryLedgerTo(&c.labelEmitted, "deprecated node selector audit failed", &sc.Report, nil)
		sc.Report.InfraErr(labelErr)
	} else {
		c.emitDeprecatedSelectorFindings(ctx, sc, &labelRep, labelFindings)
	}

	skewRep.Close(&c.skewEmitted, k8sVersionSkewGauge.DeleteLabelValues)
	helmRep.Close(&c.helmEmitted, helmRemovedAPIGauge.DeleteLabelValues)
	labelRep.Close(&c.labelEmitted, deprecatedNodeSelectorGauge.DeleteLabelValues)
	return sc.Finish()
}

func (c *k8sVersionSkewAPIGuardCheck) getServerVersion(deps *probefw.Deps, now time.Time, forceRefresh bool) (k8sMinorVer, bool, error) {
	if !forceRefresh && !c.serverVerAt.IsZero() && now.Sub(c.serverVerAt) < k8sServerVersionCacheTTL {
		return c.cachedServerVer, true, nil
	}
	info, err := deps.CS.Discovery().ServerVersion()
	if err != nil {
		return k8sMinorVer{}, false, err
	}
	var parsed k8sMinorVer
	if info != nil {
		if v, ok := parseVersionInfo(info); ok {
			parsed = v
		}
	}
	c.cachedServerVer = parsed
	c.serverVerAt = now
	return parsed, false, nil
}

func hasKubeletNewerThan(nodes []corev1.Node, srv k8sMinorVer) bool {
	if !srv.valid || srv.major < 1 {
		return false
	}
	for i := range nodes {
		if kv, ok := parseK8sMinor(strings.TrimSpace(nodes[i].Status.NodeInfo.KubeletVersion)); ok {
			if kv.major > srv.major || (kv.major == srv.major && kv.minor > srv.minor) {
				return true
			}
		}
	}
	return false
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
	total := 0
	bestVal := ""
	bestCount := 0
	tie := false
	for val, cnt := range counts {
		if cnt <= 0 {
			continue
		}
		total += cnt
		switch {
		case cnt > bestCount:
			bestVal = val
			bestCount = cnt
			tie = false
		case cnt == bestCount:
			tie = true
		}
	}
	if tie || total < 3 || bestCount*2 <= total {
		return ""
	}
	return bestVal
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
