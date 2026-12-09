// metrics_nhc_breaker.go — series emitted by the Medik8s NodeHealthCheck
// static posture audit and opt-in global partition pause breaker inside
// fence-readiness-guard (W17-P0-2). Registered via nhcBreakerCollectors so
// registration order is deterministic and adding/maintaining NHC metrics
// touches only this file.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// NHCUnsafePosture marks (1) each Medik8s NodeHealthCheck CR exhibiting an
// unsafe static posture (min_healthy_too_low, overlapping_selectors, or
// short_unhealthy_duration), pruned via GaugeLedger on resolution.
var NHCUnsafePosture = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_nhc_unsafe_posture",
	Help: "1 while a Medik8s NodeHealthCheck CR has unsafe minHealthy, overlapping node selectors, or overly short unhealthyConditions duration.",
}, []string{"nhc", "reason"})

// NHCCircuitBreakerPaused marks (1) each Medik8s NodeHealthCheck CR currently
// carrying an active self-expiring global partition pause entry stamped by
// node-automation-controller, pruned via GaugeLedger on recovery or expiry.
var NHCCircuitBreakerPaused = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_nhc_circuit_breaker_paused",
	Help: "1 while the Medik8s NodeHealthCheck CR is paused by node-automation-controller's global partition breaker.",
}, []string{"nhc"})

// NHCCircuitBreakerTripsTotal counts global partition pause breaker trips by
// trigger reason (workers_not_ready, nebula_isolated, apiserver_degraded).
var NHCCircuitBreakerTripsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_nhc_circuit_breaker_trips_total",
	Help: "Total Medik8s NodeHealthCheck global partition pause breaker trips, by trigger reason.",
}, []string{"reason"})

var nhcBreakerCollectors = []prometheus.Collector{
	NHCUnsafePosture,
	NHCCircuitBreakerPaused,
	NHCCircuitBreakerTripsTotal,
}

func init() {
	for _, c := range nhcBreakerCollectors {
		ctrlmetrics.Registry.MustRegister(c)
	}
}
