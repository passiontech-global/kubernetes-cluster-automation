// wave20_p0_metrics.go — Prometheus metrics for Wave 20 P0 & GitOps guards:
//   - W20-1: CNPG-I plugin-barman-cloud & ObjectStore archiving/mTLS + synchronous standby stall
//   - W20-2: KRO ResourceGraphDefinition & generated-instance reconcile / CEL deadlock guard
//   - W20-7: Flux Operator (FluxInstance / ResourceSet / ResourceSetInputProvider) readiness
//     & PA3+ impersonation RBAC-403 guard
//
// Registered via wave20P0Collectors in init() following core.go's per-file
// collector table pattern so registration order is deterministic and touches
// only this file.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// CNPGBarmanPluginIssue marks (1) each CloudNativePG cluster or
// plugin-barman-cloud component exhibiting an ObjectStore reference, S3/R2
// credential Secret, plugin Deployment/EndpointSlice readiness, mTLS
// certificate expiry, or synchronous standby quorum-stall issue.
var CNPGBarmanPluginIssue = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_cnpg_barman_plugin_issue",
	Help: "1 while a CloudNativePG cluster or plugin-barman-cloud deployment has a Barman ObjectStore, credential Secret, plugin readiness, mTLS cert expiry, or synchronous standby quorum-stall issue.",
}, []string{"namespace", "cluster", "reason"})

// KRORGDUnhealthy marks (1) each KRO ResourceGraphDefinition, generated
// instance, or KRO controller experiencing sustained inactivity, Ready=False,
// CEL/DAG errors, or reconcile/workqueue stalls.
var KRORGDUnhealthy = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_kro_rgd_unhealthy",
	Help: "1 while a KRO ResourceGraphDefinition, generated instance, or KRO controller reports sustained unhealthy state, Ready=False, or reconcile/workqueue stalls.",
}, []string{"kind", "namespace", "name", "reason"})

// FluxOperatorResourceUnhealthy marks (1) each unsuspended Flux Operator
// FluxInstance, ResourceSet, or ResourceSetInputProvider stuck Ready=False
// >=15m.
var FluxOperatorResourceUnhealthy = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_flux_operator_resource_unhealthy",
	Help: "1 while an unsuspended Flux Operator FluxInstance, ResourceSet, or ResourceSetInputProvider reports Ready=False for >=15m.",
}, []string{"kind", "namespace", "name", "reason"})

// FluxImpersonationRBACDenied marks (1) each Flux Kustomization or HelmRelease
// reporting Ready=False due to Kubernetes RBAC 403 against an impersonated
// ServiceAccount (suppressing futile reconcile.fluxcd.io/requestedAt nudges).
var FluxImpersonationRBACDenied = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_flux_impersonation_rbac_denied",
	Help: "1 while a Flux Kustomization or HelmRelease is Ready=False due to impersonated ServiceAccount RBAC 403 forbidden errors.",
}, []string{"kind", "namespace", "name", "sa"})

var wave20P0Collectors = []prometheus.Collector{
	CNPGBarmanPluginIssue,
	KRORGDUnhealthy,
	FluxOperatorResourceUnhealthy,
	FluxImpersonationRBACDenied,
}

func init() {
	for _, c := range wave20P0Collectors {
		ctrlmetrics.Registry.MustRegister(c)
	}
}
