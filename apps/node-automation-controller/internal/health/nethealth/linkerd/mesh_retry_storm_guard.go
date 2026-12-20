// mesh_retry_storm_guard.go — health check "mesh-retry-storm-guard" (Wave 19, #13):
// strictly presence-gated, strictly observe-only guard that detects live service-mesh
// retry amplification storms and high-risk retry policy misconfigurations across
// Linkerd (2.15+ Gateway API outbound_http_route_* AND legacy ServiceProfile
// rt_route metrics), Istio/Envoy (envoy_cluster_upstream_rq_retry grouped by
// cluster_name), and Gateway API HTTPRoute CRDs.
//
// Presence gate:
//   - Checks memoized AllPods for Linkerd/Istio/Envoy proxy containers/namespaces
//     and AllCRDs for ServiceProfile / VirtualService / HTTPRoute CRDs.
//   - On non-mesh clusters, returns Pass=true immediately with ZERO PromQL
//     queries and ZERO unstructured CRD lists.
//
// Strictly observe-only: emits node_automation_mesh_retry_storm{mesh,namespace,target,reason},
// cooldown-deduped Warning Events, and heal.Escalate. Never mutates CRDs or pods.
//
// SYMBOL HYGIENE: package-private symbols use the meshRetry* prefix.
package linkerd

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

const (
	// CheckNameMeshRetryStormGuard is the registry check name for mesh-retry-storm-guard.
	CheckNameMeshRetryStormGuard = "mesh-retry-storm-guard"

	meshRetryMeshEnvoy      = "envoy"
	meshRetryMeshLinkerd    = "linkerd"
	meshRetryMeshIstio      = "istio"
	meshRetryMeshGatewayAPI = "gateway-api"

	meshRetryReasonStormAmplification     = "retry_storm_amplification"
	meshRetryReasonMissingRetryBudget     = "missing_retry_budget"
	meshRetryReasonExcessiveRetryBudget   = "excessive_retry_budget"
	meshRetryReasonUnboundedRetriesNoTO   = "unbounded_retries_no_timeout"
	meshRetryReasonExcessiveRetryAttempts = "excessive_retry_attempts"
	meshRetryReasonHTTPRouteAggressive    = "httproute_aggressive_retry"

	meshRetryEventStorm   = "MeshRetryStormDetected"
	meshRetryEventPosture = "MeshRetryPostureRisk"

	meshRetryRatioThreshold      = 0.30
	meshRetryMinTotalRPS         = 10.0
	meshRetryStormPersistMinAge  = 5 * time.Minute
	meshRetryEventCooldown       = 30 * time.Minute
	meshRetryEscalateCooldown    = 30 * time.Minute
	meshRetryMaxEventsSweep      = 20
	meshRetryMaxBudgetRatio      = 0.30
	meshRetryMaxSafeAttemptsNoTO = 3
	meshRetryMaxSafeAttempts     = 5

	meshRetryCRDServiceProfile = "serviceprofiles.linkerd.io"
	meshRetryCRDVirtualService = "virtualservices.networking.istio.io"
	meshRetryCRDHTTPRoute      = "httproutes.gateway.networking.k8s.io"

	// Envoy raw metrics group by cluster_name (NOT Istio's destination_workload).
	meshRetryEnvoyRetryQuery = `sum by (namespace, cluster_name) (rate(envoy_cluster_upstream_rq_retry[5m]))`
	meshRetryEnvoyTotalQuery = `sum by (namespace, cluster_name) (rate(envoy_cluster_upstream_rq_total[5m]))`

	// Linkerd 2.15+ Gateway API HTTPRoute retry metrics.
	meshRetryLinkerdHTTPRouteRetryQuery = `sum by (namespace, parent_name, route_name) (rate(outbound_http_route_retry_requests_total[5m]))`
	meshRetryLinkerdHTTPRouteTotalQuery = `sum by (namespace, parent_name, route_name) (rate(outbound_http_route_requests_total[5m]))`

	// Linkerd legacy ServiceProfile retry metrics (route_actual_response_total
	// includes retries; route_response_total counts logical route responses).
	meshRetryLinkerdSPRetryQuery = `clamp_min(sum by (namespace, dst, rt_route) (rate(route_actual_response_total{direction="outbound",rt_route!=""}[5m])) - sum by (namespace, dst, rt_route) (rate(route_response_total{direction="outbound",rt_route!=""}[5m])), 0)`
	meshRetryLinkerdSPTotalQuery = `sum by (namespace, dst, rt_route) (rate(route_response_total{direction="outbound",rt_route!=""}[5m]))`
)

var meshRetryStormGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_mesh_retry_storm",
	Help: "1 while a service mesh exhibits a sustained retry amplification storm or unsafe retry policy posture — mesh-retry-storm-guard.",
}, []string{"mesh", "namespace", "target", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(meshRetryStormGauge)
}

type meshRetryFinding struct {
	mesh       string
	namespace  string
	target     string
	reason     string
	detail     string
	eventKind  string
	eventRes   string
	apiVersion string
	severity   string
	isPosture  bool
}

func (f meshRetryFinding) key() string {
	return f.mesh + "/" + f.namespace + "/" + f.target + "/" + f.reason
}

type meshRetryStormGuardCheck struct {
	*probefw.Deps

	stormFirstSeen   state.FirstSeenLedger
	crdCadence       probefw.HeavyCadence
	cachedPosture    []meshRetryFinding
	escalateCooldown state.CooldownSet
}

func (c *meshRetryStormGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	c.Deps = sc.Deps
	now := sc.Now
	log := sc.Log

	pods, err := c.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("pod list forbidden (403)")
		}
		return sc.CarryInfraFinish("pod list error", fmt.Errorf("list pods: %w", err))
	}

	hasMeshPods := meshRetryHasMeshPods(pods)
	crdVersions := map[string]string{}
	crdListTransientErr := false
	if c.Dyn != nil {
		crds, cerr := c.AllCRDs(ctx)
		switch {
		case cerr == nil:
			crdVersions = meshRetryIndexCRDVersions(crds)
		case kube.IsCRDAbsent(cerr) || apierrors.IsForbidden(cerr):
		default:
			crdListTransientErr = true
			log.V(1).Info("WARN: mesh-retry-storm-guard CRD list failed — preserving cached posture", "error", cerr)
		}
	}

	// Strictly presence-gated O(1) no-op on non-mesh clusters.
	if !hasMeshPods && len(crdVersions) == 0 && !crdListTransientErr {
		c.stormFirstSeen.Prune(func(string) bool { return false })
		c.cachedPosture = nil
		return sc.Finish()
	}

	c.escalateCooldown.PruneExpired(now, meshRetryEscalateCooldown)
	var findings []meshRetryFinding

	// 1) PromQL live retry-storm detection across Envoy, Linkerd 2.15+ HTTPRoute, and Linkerd legacy ServiceProfile.
	if hasMeshPods {
		sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
			Queries: []probefw.PromSweepQuery{
				{Name: "envoy_retry", Query: meshRetryEnvoyRetryQuery, Optional: true},
				{Name: "envoy_total", Query: meshRetryEnvoyTotalQuery, Optional: true},
				{Name: "l5d_route_retry", Query: meshRetryLinkerdHTTPRouteRetryQuery, Optional: true},
				{Name: "l5d_route_total", Query: meshRetryLinkerdHTTPRouteTotalQuery, Optional: true},
				{Name: "l5d_sp_retry", Query: meshRetryLinkerdSPRetryQuery, Optional: true},
				{Name: "l5d_sp_total", Query: meshRetryLinkerdSPTotalQuery, Optional: true},
			},
		})
		if sw.Skipped() {
			sc.CarryLedgerWhere("prometheus unavailable", func(_ string, lv []string) bool {
				return len(lv) >= 4 && lv[3] == meshRetryReasonStormAmplification
			})
		} else if !sw.Unconfigured {
			liveStormKeys := map[string]bool{}
			stormCandidates := make([]meshRetryFinding, 0)

			envoyErr := sw.At(0).Err != nil || sw.At(1).Err != nil
			l5dRouteErr := sw.At(2).Err != nil || sw.At(3).Err != nil
			l5dSPErr := sw.At(4).Err != nil || sw.At(5).Err != nil

			// Envoy (cluster_name).
			if !envoyErr {
				stormCandidates = append(stormCandidates, meshRetryEvaluatePairs(
					meshRetryMeshEnvoy,
					sw.At(0).Samples, sw.At(1).Samples,
					func(s promq.Sample) (string, string) {
						ns := cmp.Or(strings.TrimSpace(s.Label("namespace")), "default")
						target := strings.TrimSpace(s.Label("cluster_name"))
						return ns, target
					},
				)...)
			} else {
				sc.CarryLedgerWhere("envoy retry promql error", func(_ string, lv []string) bool {
					return len(lv) >= 4 && lv[0] == meshRetryMeshEnvoy && lv[3] == meshRetryReasonStormAmplification
				})
			}

			// Linkerd 2.15+ Gateway API HTTPRoute (outbound_http_route_*).
			if !l5dRouteErr {
				stormCandidates = append(stormCandidates, meshRetryEvaluatePairs(
					meshRetryMeshLinkerd,
					sw.At(2).Samples, sw.At(3).Samples,
					func(s promq.Sample) (string, string) {
						ns := cmp.Or(strings.TrimSpace(s.Label("namespace")), "default")
						parent := strings.TrimSpace(s.Label("parent_name"))
						route := strings.TrimSpace(s.Label("route_name"))
						target := meshRetryJoinTarget(parent, route)
						return ns, target
					},
				)...)
			}

			// Linkerd legacy ServiceProfile (route_actual_response_total / route_response_total).
			if !l5dSPErr {
				stormCandidates = append(stormCandidates, meshRetryEvaluatePairs(
					meshRetryMeshLinkerd,
					sw.At(4).Samples, sw.At(5).Samples,
					func(s promq.Sample) (string, string) {
						ns := cmp.Or(strings.TrimSpace(s.Label("namespace")), "default")
						svc := cmp.Or(strings.TrimSpace(s.Label("dst")), strings.TrimSpace(s.Label("dst_service")))
						route := strings.TrimSpace(s.Label("rt_route"))
						target := meshRetryJoinTarget(svc, route)
						return ns, target
					},
				)...)
			}

			if l5dRouteErr || l5dSPErr {
				sc.CarryLedgerWhere("linkerd retry promql error", func(_ string, lv []string) bool {
					return len(lv) >= 4 && lv[0] == meshRetryMeshLinkerd && lv[3] == meshRetryReasonStormAmplification
				})
			}

			for _, cand := range stormCandidates {
				k := cand.key()
				liveStormKeys[k] = true
				if probefw.Persisted(&c.stormFirstSeen, k, now, meshRetryStormPersistMinAge, log) {
					findings = append(findings, cand)
				}
			}
			c.stormFirstSeen.Prune(func(k string) bool {
				if liveStormKeys[k] {
					return true
				}
				if envoyErr && strings.HasPrefix(k, meshRetryMeshEnvoy+"/") {
					return true
				}
				if (l5dRouteErr || l5dSPErr) && strings.HasPrefix(k, meshRetryMeshLinkerd+"/") {
					return true
				}
				return false
			})
		}
	}

	// 2) HeavyCadence CRD retry posture audit (only for CRDs installed in the cluster).
	if crdListTransientErr {
		findings = append(findings, c.cachedPosture...)
		if len(c.cachedPosture) == 0 {
			sc.CarryLedgerWhere("crd list error", func(_ string, lv []string) bool {
				return len(lv) >= 4 && lv[3] != meshRetryReasonStormAmplification
			})
		}
	} else if len(crdVersions) > 0 && c.Dyn != nil {
		due, _ := c.crdCadence.DueIn(ctx, now)
		if due {
			posture, anyErr := c.auditRetryCRDs(ctx, crdVersions, c.cachedPosture)
			c.cachedPosture = posture
			if !anyErr {
				c.crdCadence.Record(now, probefw.Result{Pass: len(posture) == 0})
			}
		}
		findings = append(findings, c.cachedPosture...)
	} else {
		c.cachedPosture = nil
	}

	slices.SortFunc(findings, func(a, b meshRetryFinding) int {
		return cmp.Compare(a.key(), b.key())
	})

	policy := heal.ResolvePolicy(ctx, c.Policy)
	seen := map[string]bool{}
	for _, f := range findings {
		k := f.key()
		if seen[k] {
			continue
		}
		seen[k] = true
		sc.Emit(k, []string{f.mesh, f.namespace, f.target, f.reason}, f.detail)

		evReason := meshRetryEventStorm
		if f.isPosture {
			evReason = meshRetryEventPosture
		}
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "meshretry:"+k, k8sevents.WarningEvent{
				Namespace: cmp.Or(f.namespace, "default"),
				Regarding: corev1.ObjectReference{
					APIVersion: cmp.Or(f.apiVersion, "v1"),
					Kind:       cmp.Or(f.eventKind, "Service"),
					Namespace:  f.namespace,
					Name:       f.eventRes,
				},
				Reason: evReason,
				Note:   f.detail,
			})
		}

		if !c.escalateCooldown.CooledDown(k, meshRetryEscalateCooldown, now) {
			c.escalateCooldown.Stamp(k, now)
			policy.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameMeshRetryStormGuard,
				Severity:          cmp.Or(f.severity, "warning"),
				GuardrailReason:   f.reason,
				TargetKind:        cmp.Or(f.eventKind, "Service"),
				TargetNamespace:   f.namespace,
				TargetName:        f.target,
				EvidenceSummary:   f.detail,
				ManualRunbookHint: "Inspect service mesh retry budgets, perTryTimeout, and circuit-breaker limits; cap retryRatio <= 0.2 and set explicit perTryTimeout/backoff.",
			})
		}
	}

	return sc.Finish()
}

func meshRetryHasMeshPods(pods []corev1.Pod) bool {
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		if strings.HasPrefix(p.Namespace, "linkerd") || p.Namespace == "istio-system" {
			return true
		}
		if p.Labels["linkerd.io/control-plane-component"] != "" || p.Labels["istio"] != "" {
			return true
		}
		for j := range p.Spec.Containers {
			switch p.Spec.Containers[j].Name {
			case "linkerd-proxy", "istio-proxy", "envoy":
				return true
			}
		}
		for j := range p.Spec.InitContainers {
			switch p.Spec.InitContainers[j].Name {
			case "linkerd-proxy", "istio-proxy", "envoy":
				return true
			}
		}
	}
	return false
}

func meshRetryIndexCRDVersions(crds []apiextensionsv1.CustomResourceDefinition) map[string]string {
	out := map[string]string{}
	for i := range crds {
		name := crds[i].Name
		if name != meshRetryCRDServiceProfile && name != meshRetryCRDVirtualService && name != meshRetryCRDHTTPRoute {
			continue
		}
		if v := meshRetryPreferredCRDVersion(&crds[i]); v != "" {
			out[name] = v
		}
	}
	return out
}

func meshRetryPreferredCRDVersion(crd *apiextensionsv1.CustomResourceDefinition) string {
	for _, v := range crd.Spec.Versions {
		if v.Served && v.Storage {
			return v.Name
		}
	}
	for _, v := range crd.Spec.Versions {
		if v.Served {
			return v.Name
		}
	}
	return ""
}

func meshRetryJoinTarget(a, b string) string {
	switch {
	case a != "" && b != "":
		return a + "/" + b
	case a != "":
		return a
	default:
		return b
	}
}

func meshRetryEvaluatePairs(
	mesh string,
	retrySamples []promq.Sample,
	totalSamples []promq.Sample,
	keyFn func(promq.Sample) (ns, target string),
) []meshRetryFinding {
	type pair struct {
		ns     string
		target string
		retry  float64
		total  float64
	}
	byKey := map[string]*pair{}
	add := func(samples []promq.Sample, isRetry bool) {
		for _, s := range samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
				continue
			}
			ns, target := keyFn(s)
			if target == "" {
				continue
			}
			k := ns + "/" + target
			p := byKey[k]
			if p == nil {
				p = &pair{ns: ns, target: target}
				byKey[k] = p
			}
			if isRetry {
				p.retry += s.Value
			} else {
				p.total += s.Value
			}
		}
	}
	add(retrySamples, true)
	add(totalSamples, false)

	var out []meshRetryFinding
	for _, p := range byKey {
		if p.total < meshRetryMinTotalRPS || p.retry <= 0 {
			continue
		}
		ratio := p.retry / p.total
		if ratio <= meshRetryRatioThreshold {
			continue
		}
		out = append(out, meshRetryFinding{
			mesh:       mesh,
			namespace:  p.ns,
			target:     p.target,
			reason:     meshRetryReasonStormAmplification,
			detail:     fmt.Sprintf("%s retry storm on %s/%s: retry=%.1f/s total=%.1f/s (ratio=%.0f%% > 30%% sustained >=%s)", mesh, p.ns, p.target, p.retry, p.total, ratio*100, meshRetryStormPersistMinAge),
			eventKind:  "Service",
			eventRes:   p.target,
			apiVersion: "v1",
			severity:   "critical",
		})
	}
	return out
}

func (c *meshRetryStormGuardCheck) auditRetryCRDs(
	ctx context.Context,
	crdVersions map[string]string,
	prevPosture []meshRetryFinding,
) ([]meshRetryFinding, bool) {
	var out []meshRetryFinding
	anyTransientErr := false

	preserveMesh := func(mesh string) {
		for _, f := range prevPosture {
			if f.mesh == mesh {
				out = append(out, f)
			}
		}
	}

	if ver, ok := crdVersions[meshRetryCRDServiceProfile]; ok {
		gvr := schema.GroupVersionResource{Group: "linkerd.io", Version: ver, Resource: "serviceprofiles"}
		items, err := c.SafeAllUnstructured(ctx, gvr)
		switch {
		case err == nil:
			for i := range items {
				out = append(out, meshRetryAuditServiceProfile(&items[i], ver)...)
			}
		case kube.IsCRDAbsent(err) || apierrors.IsForbidden(err):
		default:
			anyTransientErr = true
			preserveMesh(meshRetryMeshLinkerd)
		}
	}

	if ver, ok := crdVersions[meshRetryCRDVirtualService]; ok {
		gvr := schema.GroupVersionResource{Group: "networking.istio.io", Version: ver, Resource: "virtualservices"}
		items, err := c.SafeAllUnstructured(ctx, gvr)
		switch {
		case err == nil:
			for i := range items {
				out = append(out, meshRetryAuditVirtualService(&items[i], ver)...)
			}
		case kube.IsCRDAbsent(err) || apierrors.IsForbidden(err):
		default:
			anyTransientErr = true
			preserveMesh(meshRetryMeshIstio)
		}
	}

	if ver, ok := crdVersions[meshRetryCRDHTTPRoute]; ok {
		gvr := schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: ver, Resource: "httproutes"}
		items, err := c.SafeAllUnstructured(ctx, gvr)
		switch {
		case err == nil:
			for i := range items {
				out = append(out, meshRetryAuditHTTPRoute(&items[i], ver)...)
			}
		case kube.IsCRDAbsent(err) || apierrors.IsForbidden(err):
		default:
			anyTransientErr = true
			preserveMesh(meshRetryMeshGatewayAPI)
		}
	}

	return out, anyTransientErr
}

func meshRetryAuditServiceProfile(obj *unstructured.Unstructured, ver string) []meshRetryFinding {
	routes, found, err := unstructured.NestedSlice(obj.Object, "spec", "routes")
	if err != nil || !found || len(routes) == 0 {
		return nil
	}
	hasRetryable := false
	for _, r := range routes {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if retryable, ok := rm["isRetryable"].(bool); ok && retryable {
			hasRetryable = true
			break
		}
	}
	if !hasRetryable {
		return nil
	}

	ns := cmp.Or(obj.GetNamespace(), "default")
	name := obj.GetName()
	budget, hasBudget, _ := unstructured.NestedMap(obj.Object, "spec", "retryBudget")
	if !hasBudget || len(budget) == 0 {
		return []meshRetryFinding{{
			mesh:       meshRetryMeshLinkerd,
			namespace:  ns,
			target:     name,
			reason:     meshRetryReasonMissingRetryBudget,
			detail:     fmt.Sprintf("Linkerd ServiceProfile %s/%s enables isRetryable=true without spec.retryBudget", ns, name),
			eventKind:  "ServiceProfile",
			eventRes:   name,
			apiVersion: "linkerd.io/" + ver,
			severity:   "warning",
			isPosture:  true,
		}}
	}
	if ratio, ok := meshRetryAsFloat(budget["retryRatio"]); ok && ratio > meshRetryMaxBudgetRatio {
		return []meshRetryFinding{{
			mesh:       meshRetryMeshLinkerd,
			namespace:  ns,
			target:     name,
			reason:     meshRetryReasonExcessiveRetryBudget,
			detail:     fmt.Sprintf("Linkerd ServiceProfile %s/%s configures spec.retryBudget.retryRatio=%.2f (>0.30)", ns, name, ratio),
			eventKind:  "ServiceProfile",
			eventRes:   name,
			apiVersion: "linkerd.io/" + ver,
			severity:   "warning",
			isPosture:  true,
		}}
	}
	return nil
}

func meshRetryAuditVirtualService(obj *unstructured.Unstructured, ver string) []meshRetryFinding {
	httpRoutes, found, err := unstructured.NestedSlice(obj.Object, "spec", "http")
	if err != nil || !found || len(httpRoutes) == 0 {
		return nil
	}
	ns := cmp.Or(obj.GetNamespace(), "default")
	name := obj.GetName()
	var out []meshRetryFinding
	for _, r := range httpRoutes {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		retries, ok := rm["retries"].(map[string]any)
		if !ok || len(retries) == 0 {
			continue
		}
		attempts, ok := meshRetryAsInt(retries["attempts"])
		if !ok || attempts <= 0 {
			continue
		}
		perTryTimeout, _ := retries["perTryTimeout"].(string)
		if attempts > meshRetryMaxSafeAttemptsNoTO && strings.TrimSpace(perTryTimeout) == "" {
			out = append(out, meshRetryFinding{
				mesh:       meshRetryMeshIstio,
				namespace:  ns,
				target:     name,
				reason:     meshRetryReasonUnboundedRetriesNoTO,
				detail:     fmt.Sprintf("Istio VirtualService %s/%s sets retries.attempts=%d (>3) without perTryTimeout", ns, name, attempts),
				eventKind:  "VirtualService",
				eventRes:   name,
				apiVersion: "networking.istio.io/" + ver,
				severity:   "warning",
				isPosture:  true,
			})
			break
		}
		if attempts > meshRetryMaxSafeAttempts {
			out = append(out, meshRetryFinding{
				mesh:       meshRetryMeshIstio,
				namespace:  ns,
				target:     name,
				reason:     meshRetryReasonExcessiveRetryAttempts,
				detail:     fmt.Sprintf("Istio VirtualService %s/%s sets retries.attempts=%d (>5)", ns, name, attempts),
				eventKind:  "VirtualService",
				eventRes:   name,
				apiVersion: "networking.istio.io/" + ver,
				severity:   "warning",
				isPosture:  true,
			})
			break
		}
	}
	return out
}

func meshRetryAuditHTTPRoute(obj *unstructured.Unstructured, ver string) []meshRetryFinding {
	rules, found, err := unstructured.NestedSlice(obj.Object, "spec", "rules")
	if err != nil || !found || len(rules) == 0 {
		return nil
	}
	ns := cmp.Or(obj.GetNamespace(), "default")
	name := obj.GetName()

	inspectRetryMap := func(retryMap map[string]any) (bool, string) {
		if len(retryMap) == 0 {
			return false, ""
		}
		attempts, ok := meshRetryAsInt(retryMap["attempts"])
		if !ok || attempts <= 0 {
			return false, ""
		}
		backoff, _ := retryMap["backoff"].(string)
		if attempts > meshRetryMaxSafeAttemptsNoTO {
			return true, fmt.Sprintf("Gateway API HTTPRoute %s/%s sets retry.attempts=%d (>3)", ns, name, attempts)
		}
		if attempts > 1 && strings.TrimSpace(backoff) == "" {
			return true, fmt.Sprintf("Gateway API HTTPRoute %s/%s sets retry.attempts=%d without backoff", ns, name, attempts)
		}
		return false, ""
	}

	for _, r := range rules {
		rm, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if retryMap, ok := rm["retry"].(map[string]any); ok {
			if bad, detail := inspectRetryMap(retryMap); bad {
				return []meshRetryFinding{{
					mesh:       meshRetryMeshGatewayAPI,
					namespace:  ns,
					target:     name,
					reason:     meshRetryReasonHTTPRouteAggressive,
					detail:     detail,
					eventKind:  "HTTPRoute",
					eventRes:   name,
					apiVersion: "gateway.networking.k8s.io/" + ver,
					severity:   "warning",
					isPosture:  true,
				}}
			}
		}
		if filters, ok := rm["filters"].([]any); ok {
			for _, flt := range filters {
				fm, ok := flt.(map[string]any)
				if !ok {
					continue
				}
				if retryMap, ok := fm["retry"].(map[string]any); ok {
					if bad, detail := inspectRetryMap(retryMap); bad {
						return []meshRetryFinding{{
							mesh:       meshRetryMeshGatewayAPI,
							namespace:  ns,
							target:     name,
							reason:     meshRetryReasonHTTPRouteAggressive,
							detail:     detail,
							eventKind:  "HTTPRoute",
							eventRes:   name,
							apiVersion: "gateway.networking.k8s.io/" + ver,
							severity:   "warning",
							isPosture:  true,
						}}
					}
				}
			}
		}
	}
	return nil
}

func meshRetryAsFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func meshRetryAsInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		return int64(x), true
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}
