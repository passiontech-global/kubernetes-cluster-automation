// gateway_route_health_backendtls.go — Wave 19 #11 strictly observe-only
// Gateway API extensions for gateway-route-health:
//  1. BackendTLSPolicy (gateway.networking.k8s.io/v1 & v1alpha3): audits
//     Accepted=False / ResolvedRefs=False sustained >=5m plus verifies
//     referenced CA ConfigMaps exist and carry valid X.509 PEM.
//  2. TCPRoute and UDPRoute (gateway.networking.k8s.io/v1alpha2): audits
//     Accepted=False / ResolvedRefs=False parent conditions.
//  3. Non-Istio Envoy Gateway / Cilium Gateway xDS disconnect: queries
//     envoy_control_plane_connected_state == 0 when Envoy/Cilium Gateway
//     pods exist.
//
// Presence-gated O(1) no-op when CRDs/pods are absent. Does NOT duplicate
// existing Gateway Listener Conflicted=True / ResolvedRefs=False checks
// in gateway_route_health_eval.go.
package gateway

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/certx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	backendTLSPolicyMinAge = 5 * time.Minute

	btlsReasonAcceptedFalse        = "accepted_false"
	btlsReasonResolvedRefsFalse    = "resolved_refs_false"
	btlsReasonCAConfigMapMissing   = "ca_configmap_missing"
	btlsReasonCAConfigMapInvalidCA = "ca_configmap_invalid_pem"

	btlsEventReason     = "BackendTLSPolicyUnhealthy"
	envoyXDSEventReason = "GatewayEnvoyXDSDisconnected"

	envoyXDSDisconnectedQuery = `envoy_control_plane_connected_state == 0`
)

var (
	gvrBackendTLSPolicyV1 = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1", Resource: "backendtlspolicies",
	}
	gvrBackendTLSPolicyV1Alpha3 = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1alpha3", Resource: "backendtlspolicies",
	}
	backendTLSPolicyGVRs = []schema.GroupVersionResource{
		gvrBackendTLSPolicyV1,
		gvrBackendTLSPolicyV1Alpha3,
	}
	gvrTCPRouteV1Alpha2 = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1alpha2", Resource: "tcproutes",
	}
	gvrUDPRouteV1Alpha2 = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1alpha2", Resource: "udproutes",
	}

	gatewayBackendTLSPolicyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_gateway_backend_tls_policy_unhealthy",
		Help: "1 while a Gateway API BackendTLSPolicy reports Accepted=False / ResolvedRefs=False >=5m or references a missing/invalid CA ConfigMap (observe-only).",
	}, []string{"namespace", "name", "reason"})

	gatewayEnvoyXDSDisconnectedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_gateway_envoy_xds_disconnected",
		Help: "1 while a non-Istio Envoy Gateway or Cilium Gateway Envoy proxy reports envoy_control_plane_connected_state == 0 (observe-only).",
	}, []string{"namespace", "pod"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		gatewayBackendTLSPolicyGauge,
		gatewayEnvoyXDSDisconnectedGauge,
	)
}

// gatewayCRDPresenceIndex returns a set of installed CRD names when AllCRDs
// returns a non-empty list. Returning nil means "unknown / empty (e.g. unit
// test dynfake without CRD objects)" and callers fall back to SafeAllUnstructured.
func (p *gatewayRouteHealthCheck) gatewayCRDPresenceIndex(ctx context.Context) map[string]bool {
	crds, err := p.AllCRDs(ctx)
	if err != nil || len(crds) == 0 {
		return nil
	}
	idx := make(map[string]bool, len(crds))
	for i := range crds {
		idx[crds[i].Name] = true
	}
	return idx
}

func crdAbsentInIndex(idx map[string]bool, crdName string) bool {
	return idx != nil && !idx[crdName]
}

// scanL4Routes audits TCPRoute and UDPRoute (gateway.networking.k8s.io/v1alpha2)
// parent conditions for Accepted=False and ResolvedRefs=False.
func (p *gatewayRouteHealthCheck) scanL4Routes(
	ctx context.Context,
	now time.Time,
	crdIdx map[string]bool,
	live map[string][]string,
	immediate map[string]bool,
	carryKind func(string),
	summaryRep *probefw.SweepReport,
) {
	l4Kinds := []struct {
		crdName string
		gvr     schema.GroupVersionResource
		kind    string
	}{
		{"tcproutes.gateway.networking.k8s.io", gvrTCPRouteV1Alpha2, "TCPRoute"},
		{"udproutes.gateway.networking.k8s.io", gvrUDPRouteV1Alpha2, "UDPRoute"},
	}

	for _, lk := range l4Kinds {
		if crdAbsentInIndex(crdIdx, lk.crdName) {
			continue
		}
		routes, err := p.SafeAllUnstructured(ctx, lk.gvr)
		switch {
		case kube.IsCRDAbsent(err):
			continue
		case apierrors.IsForbidden(err):
			carryKind(lk.kind)
			continue
		case err != nil:
			summaryRep.InfraErr(fmt.Errorf("list %s: %w", lk.gvr.Resource, err))
			carryKind(lk.kind)
			continue
		}
		for i := range routes {
			r := &routes[i]
			if r.GetDeletionTimestamp() != nil {
				continue
			}
			scanL4RouteParentConditions(r, lk.kind, now, live, immediate)
		}
	}
}

func scanL4RouteParentConditions(
	route *unstructured.Unstructured,
	kind string,
	now time.Time,
	live map[string][]string,
	immediate map[string]bool,
) {
	parents, found := k8smeta.NestedSlice(route.Object, "status", "parents")
	if !found {
		return
	}
	ns, name := route.GetNamespace(), route.GetName()
	flag := func(reason string, ltt time.Time) {
		k := kind + "/" + ns + "/" + name + "/" + reason
		live[k] = []string{kind, ns, name, reason}
		if !ltt.IsZero() && now.Sub(ltt) >= gatewayRouteUnhealthyMinAge {
			immediate[k] = true
		}
	}
	for _, pr := range parents {
		pm, ok := pr.(map[string]any)
		if !ok {
			continue
		}
		for _, c := range k8smeta.Conditions(pm, "conditions") {
			switch {
			case c.Type == "Accepted" && c.Status == "False":
				flag(routeReasonAcceptedFalse, c.LastTransitionTime)
			case c.Type == "ResolvedRefs" && c.Reason == "RefNotPermitted":
				flag(routeReasonRefNotPermitted, c.LastTransitionTime)
			case c.Type == "ResolvedRefs" && c.Status == "False":
				flag(routeReasonResolvedRefsFalse, c.LastTransitionTime)
			}
		}
	}
}

// scanBackendTLSPolicies audits BackendTLSPolicy (v1 and v1alpha3) for
// Accepted=False / ResolvedRefs=False sustained >=5m and validates that
// referenced CA ConfigMaps exist and carry valid X.509 PEM.
func (p *gatewayRouteHealthCheck) scanBackendTLSPolicies(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	crdIdx map[string]bool,
	btlsRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	if crdAbsentInIndex(crdIdx, "backendtlspolicies.gateway.networking.k8s.io") {
		p.btlsSince.Prune(func(string) bool { return false })
		return
	}
	policies, _, err := kube.ListFirstGVR(ctx, backendTLSPolicyGVRs, p.SafeAllUnstructured)
	switch {
	case kube.IsCRDAbsent(err):
		p.btlsSince.Prune(func(string) bool { return false })
		return
	case apierrors.IsForbidden(err):
		btlsRep.CarryLedgerTo(&p.btlsEmitted, "backendtlspolicy list forbidden (403)", summaryRep, nil)
		return
	case err != nil:
		btlsRep.CarryLedgerTo(&p.btlsEmitted, "backendtlspolicy list error", summaryRep, nil)
		summaryRep.InfraErr(fmt.Errorf("list backendtlspolicies: %w", err))
		return
	}

	liveFirstSeen := map[string]bool{}
	em := k8sevents.NewEventEmitter(p.CS, log, &p.eventCooldown, gwConflictEventCooldown,
		20, cmp.Or(p.Name, CheckNameGatewayRouteHealth), now)

	for i := range policies {
		pol := &policies[i]
		if pol.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := pol.GetNamespace(), pol.GetName()

		// 1. Check Accepted=False / ResolvedRefs=False sustained >=5m.
		for _, cond := range backendTLSPolicyConditions(pol) {
			reason := ""
			switch {
			case cond.Type == "Accepted" && cond.Status == "False":
				reason = btlsReasonAcceptedFalse
			case cond.Type == "ResolvedRefs" && cond.Status == "False":
				reason = btlsReasonResolvedRefsFalse
			default:
				continue
			}
			fsKey := "btls/" + ns + "/" + name + "/" + reason
			if !probefw.ConditionAgeOrPersisted(&p.btlsSince, fsKey, cond.LastTransitionTime, now, backendTLSPolicyMinAge, liveFirstSeen, log) {
				continue
			}
			k := ns + "/" + name + "/" + reason
			detail := fmt.Sprintf("BackendTLSPolicy/%s/%s(%s >=%s: %s)", ns, name, reason, backendTLSPolicyMinAge, cond.Message)
			btlsRep.Flag(gatewayBackendTLSPolicyGauge, k, []string{ns, name, reason})
			summaryRep.Find(detail)
			em.Emit(ctx, "btls/"+k, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("btls."+name, k, now),
				Namespace: cmp.Or(ns, "default"),
				Regarding: corev1.ObjectReference{
					APIVersion: pol.GetAPIVersion(),
					Kind:       "BackendTLSPolicy",
					Namespace:  ns,
					Name:       name,
					UID:        pol.GetUID(),
				},
				Reason:            btlsEventReason,
				Note:              fmt.Sprintf("BackendTLSPolicy %s/%s reports %s >=%s: %s", ns, name, reason, backendTLSPolicyMinAge, cond.Message),
				ReportingInstance: cmp.Or(p.Name, CheckNameGatewayRouteHealth),
				Now:               now,
			})
		}

		// 2. Verify referenced CA ConfigMaps exist and carry valid X.509 PEM.
		for _, cmName := range backendTLSPolicyCAConfigMapRefs(pol) {
			cm, cmErr := p.GetConfigMap(ctx, ns, cmName)
			switch {
			case apierrors.IsNotFound(cmErr) || (cmErr == nil && cm == nil):
				k := ns + "/" + name + "/" + btlsReasonCAConfigMapMissing
				detail := fmt.Sprintf("BackendTLSPolicy/%s/%s(%s: ConfigMap %s/%s missing)", ns, name, btlsReasonCAConfigMapMissing, ns, cmName)
				btlsRep.Flag(gatewayBackendTLSPolicyGauge, k, []string{ns, name, btlsReasonCAConfigMapMissing})
				summaryRep.Find(detail)
				em.Emit(ctx, "btls/"+k, k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("btls-ca."+name, k, now),
					Namespace: cmp.Or(ns, "default"),
					Regarding: corev1.ObjectReference{
						APIVersion: pol.GetAPIVersion(),
						Kind:       "BackendTLSPolicy",
						Namespace:  ns,
						Name:       name,
						UID:        pol.GetUID(),
					},
					Reason:            btlsEventReason,
					Note:              fmt.Sprintf("BackendTLSPolicy %s/%s references missing CA ConfigMap %s/%s", ns, name, ns, cmName),
					ReportingInstance: cmp.Or(p.Name, CheckNameGatewayRouteHealth),
					Now:               now,
				})
			case apierrors.IsForbidden(cmErr):
				btlsRep.CarryLedgerTo(&p.btlsEmitted, "backendtlspolicy configmap forbidden (403)", summaryRep, func(ek string, _ []string) bool {
					return strings.HasPrefix(ek, ns+"/"+name+"/ca_configmap_")
				})
			case cmErr != nil:
				summaryRep.InfraErr(fmt.Errorf("get backendtlspolicy ca configmap %s/%s: %w", ns, cmName, cmErr))
				btlsRep.CarryLedgerTo(&p.btlsEmitted, "backendtlspolicy configmap get error", summaryRep, func(ek string, _ []string) bool {
					return strings.HasPrefix(ek, ns+"/"+name+"/ca_configmap_")
				})
			default:
				if !configMapHasValidCAPEM(cm) {
					k := ns + "/" + name + "/" + btlsReasonCAConfigMapInvalidCA
					detail := fmt.Sprintf("BackendTLSPolicy/%s/%s(%s: ConfigMap %s/%s has no valid X.509 CA PEM)", ns, name, btlsReasonCAConfigMapInvalidCA, ns, cmName)
					btlsRep.Flag(gatewayBackendTLSPolicyGauge, k, []string{ns, name, btlsReasonCAConfigMapInvalidCA})
					summaryRep.Find(detail)
					em.Emit(ctx, "btls/"+k, k8sevents.WarningEvent{
						Name:      k8sevents.TruncatedEventName("btls-ca."+name, k, now),
						Namespace: cmp.Or(ns, "default"),
						Regarding: corev1.ObjectReference{
							APIVersion: pol.GetAPIVersion(),
							Kind:       "BackendTLSPolicy",
							Namespace:  ns,
							Name:       name,
							UID:        pol.GetUID(),
						},
						Reason:            btlsEventReason,
						Note:              fmt.Sprintf("BackendTLSPolicy %s/%s CA ConfigMap %s/%s contains no valid X.509 PEM certificate", ns, name, ns, cmName),
						ReportingInstance: cmp.Or(p.Name, CheckNameGatewayRouteHealth),
						Now:               now,
					})
				}
			}
		}
	}

	p.btlsSince.Prune(func(k string) bool { return liveFirstSeen[k] })
}

func backendTLSPolicyConditions(pol *unstructured.Unstructured) []k8smeta.Condition {
	var out []k8smeta.Condition
	if ancestors, found := k8smeta.NestedSlice(pol.Object, "status", "ancestors"); found {
		for _, anc := range ancestors {
			am, ok := anc.(map[string]any)
			if !ok {
				continue
			}
			out = append(out, k8smeta.Conditions(am, "conditions")...)
		}
	}
	out = append(out, k8smeta.Conditions(pol.Object, "status", "conditions")...)
	return out
}

func backendTLSPolicyCAConfigMapRefs(pol *unstructured.Unstructured) []string {
	seen := map[string]bool{}
	var out []string
	collect := func(path ...string) {
		refs, found := k8smeta.NestedSlice(pol.Object, path...)
		if !found {
			return
		}
		for _, raw := range refs {
			rm, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			group, _ := k8smeta.NestedString(rm, "group")
			kind, _ := k8smeta.NestedString(rm, "kind")
			if (group != "" && group != "core") || (kind != "" && kind != "ConfigMap") {
				continue
			}
			name, _ := k8smeta.NestedString(rm, "name")
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	// Gateway API v1: spec.validation.caCertificateRefs
	collect("spec", "validation", "caCertificateRefs")
	// Gateway API v1alpha3: spec.tls.caCertRefs
	collect("spec", "tls", "caCertRefs")
	return out
}

func configMapHasValidCAPEM(cm *corev1.ConfigMap) bool {
	if cm == nil {
		return false
	}
	checkBytes := func(raw []byte) bool {
		if len(raw) == 0 {
			return false
		}
		chain := certx.ParsePEMChain(raw)
		return chain.HasCert && chain.LeafErr == nil && len(chain.ParseErrors) == 0
	}
	if v, ok := cm.Data["ca.crt"]; ok {
		return checkBytes([]byte(v))
	}
	if v, ok := cm.BinaryData["ca.crt"]; ok {
		return checkBytes(v)
	}
	for _, v := range cm.Data {
		if checkBytes([]byte(v)) {
			return true
		}
	}
	for _, v := range cm.BinaryData {
		if checkBytes(v) {
			return true
		}
	}
	return false
}

// scanNonIstioEnvoyXDS queries envoy_control_plane_connected_state == 0 when
// non-Istio Envoy Gateway or Cilium Gateway Envoy pods exist in the cluster.
func (p *gatewayRouteHealthCheck) scanNonIstioEnvoyXDS(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	gcControllers map[string]string,
	xdsRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	if p.Cfg.HTTPContent.URL == "" && len(p.xdsEmitted.Last()) == 0 {
		return
	}

	hasNonIstioGatewayEnvoy := false
	for _, ctrl := range gcControllers {
		if ctrl == "io.cilium/gateway-controller" || ctrl == "gateway.envoyproxy.io/gatewayclass-controller" {
			hasNonIstioGatewayEnvoy = true
			break
		}
	}
	if !hasNonIstioGatewayEnvoy {
		pods, err := p.AllPods(ctx)
		if err != nil {
			if len(p.xdsEmitted.Last()) > 0 {
				xdsRep.CarryLedgerTo(&p.xdsEmitted, "pod list failed (envoy xds)", summaryRep, nil)
			}
			return
		}
		for i := range pods {
			if isNonIstioGatewayEnvoyPod(&pods[i]) {
				hasNonIstioGatewayEnvoy = true
				break
			}
		}
	}
	if !hasNonIstioGatewayEnvoy {
		return
	}

	sw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "envoy_xds_disconnected", Query: envoyXDSDisconnectedQuery, Optional: true},
		},
		Limit: 1,
	})
	if sw.Skipped() {
		xdsRep.CarryLedgerTo(&p.xdsEmitted, "envoy xds prom query skipped", summaryRep, nil)
		return
	}
	q := sw.At(0)
	if q.Err != nil {
		xdsRep.CarryLedgerTo(&p.xdsEmitted, "envoy xds prom query error", summaryRep, nil)
		return
	}

	em := k8sevents.NewEventEmitter(p.CS, log, &p.eventCooldown, gwConflictEventCooldown,
		20, cmp.Or(p.Name, CheckNameGatewayRouteHealth), now)

	for _, s := range q.Samples {
		ns := cmp.Or(s.Namespace(), s.Metric["exported_namespace"], "envoy-gateway-system")
		pod := cmp.Or(s.Pod(), s.Metric["instance"], "envoy-proxy")
		if ns == "istio-system" || strings.HasPrefix(pod, "istio-") {
			continue
		}
		k := ns + "/" + pod
		xdsRep.Flag(gatewayEnvoyXDSDisconnectedGauge, k, []string{ns, pod})
		summaryRep.Find(fmt.Sprintf("EnvoyGateway/%s/%s(xds_disconnected)", ns, pod))
		em.Emit(ctx, "envoy-xds/"+k, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("envoy-xds."+pod, k, now),
			Namespace: ns,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  ns,
				Name:       pod,
			},
			Reason:            envoyXDSEventReason,
			Note:              fmt.Sprintf("Non-Istio Gateway Envoy proxy %s/%s disconnected from xDS control plane (envoy_control_plane_connected_state==0)", ns, pod),
			ReportingInstance: cmp.Or(p.Name, CheckNameGatewayRouteHealth),
			Now:               now,
		})
	}
}

func isNonIstioGatewayEnvoyPod(pod *corev1.Pod) bool {
	if pod == nil || pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
		return false
	}
	if pod.Namespace == "istio-system" ||
		pod.Labels["istio.io/rev"] != "" ||
		pod.Labels["app"] == "istiod" ||
		pod.Labels["app"] == "istio-ingressgateway" {
		return false
	}
	if pod.Namespace == "envoy-gateway-system" ||
		pod.Labels["gateway.envoyproxy.io/owning-gateway-name"] != "" ||
		pod.Labels["app.kubernetes.io/managed-by"] == "envoy-gateway" ||
		pod.Labels["app.kubernetes.io/name"] == "envoy-gateway" ||
		pod.Labels["k8s-app"] == "cilium-envoy" ||
		pod.Labels["app.kubernetes.io/name"] == "cilium-envoy" {
		return true
	}
	return false
}
