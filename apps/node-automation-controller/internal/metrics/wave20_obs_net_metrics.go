// wave20_obs_net_metrics.go — Prometheus gauge vectors for Wave 20
// observability, Cilium L7 Envoy, and kube-apiserver WatchList guards
// (W20-3, W20-4, W20-9, W20-11, W20-12). Registered via
// wave20ObsNetCollectors so registration order is deterministic and
// adding/maintaining these series touches only this file.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// CiliumEnvoyConfigIssue marks (1) each CiliumEnvoyConfig /
// CiliumClusterwideEnvoyConfig with dangling or zero-ready backends or
// cilium-envoy pod exhibiting OOM/restart/memory/overload pressure (W20-4).
var CiliumEnvoyConfigIssue = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_cilium_envoy_config_issue",
	Help: "1 while a CiliumEnvoyConfig/CiliumClusterwideEnvoyConfig has dangling or zero-ready backends or cilium-envoy pods exhibit OOM/overload pressure.",
}, []string{"kind", "namespace", "name", "reason"})

// AlertmanagerBlackhole marks (1) each active Alertmanager silent alerting
// blackhole signature (config reload failure, sustained cluster peer loss,
// alert suppression blackhole, or overly broad critical silence) (W20-3).
var AlertmanagerBlackhole = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_alertmanager_blackhole",
	Help: "1 while Alertmanager exhibits a silent alerting blackhole signature, by reason.",
}, []string{"reason"})

// ObjectStoreUnhealthy marks (1) each unhealthy condition on an observed
// distributed object store such as Garage S3 (cluster unhealthy, disconnected
// nodes, lost partition quorum, or sustained S3 API error spike) (W20-11).
var ObjectStoreUnhealthy = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_object_store_unhealthy",
	Help: "1 while an observed distributed object store reports cluster, quorum, node, or sustained S3 API errors, by store and reason.",
}, []string{"store", "reason"})

// TelemetryAgentDegraded marks (1) each degraded condition on a telemetry
// agent (Grafana Alloy or OBI): config load failure, unhealthy components,
// Loki dropped entries, or pod OOMKilled/CrashLoopBackOff (W20-12).
var TelemetryAgentDegraded = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_telemetry_agent_degraded",
	Help: "1 while a telemetry agent (alloy or obi) exhibits config, component, drop, or pod stability degradation, by component and reason.",
}, []string{"component", "reason"})

// APIServerWatchStreamAnomaly marks (1) each kube-apiserver WatchList /
// watch-cache anomaly: watch-cache re-initialization storms, sustained WATCH
// 429/5xx error rates, or sudden long-running WATCH stream jumps (W20-9).
var APIServerWatchStreamAnomaly = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_apiserver_watch_stream_anomaly",
	Help: "1 while kube-apiserver exhibits watch-cache re-init storms, sustained WATCH 429/5xx errors, or sudden long-running WATCH stream jumps, by resource and reason.",
}, []string{"resource", "reason"})

var wave20ObsNetCollectors = []prometheus.Collector{
	CiliumEnvoyConfigIssue,
	AlertmanagerBlackhole,
	ObjectStoreUnhealthy,
	TelemetryAgentDegraded,
	APIServerWatchStreamAnomaly,
}

func init() {
	for _, c := range wave20ObsNetCollectors {
		ctrlmetrics.Registry.MustRegister(c)
	}
}
