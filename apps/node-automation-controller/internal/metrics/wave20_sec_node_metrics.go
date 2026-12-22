// wave20_sec_node_metrics.go — Prometheus gauge vectors for Wave 20 Security,
// K8s 1.37 OCI ImageVolume, k0s Autopilot, Localhost Seccomp/AppArmor Profile
// Drift, and Build-Plane Saturation guards (W20-5, W20-6, W20-8, W20-13).
// Registered via wave20SecNodeCollectors so registration order is deterministic
// and adding/maintaining these series touches only this file.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// EBPFSecurityDegraded marks (1) eBPF runtime security engine degradation
// (Cilium Tetragon / Falco): DaemonSet unavailability, pod OOMKill/CrashLoop,
// TracingPolicy load errors, ringbuffer/event drops, handler errors, or
// sustained Sigkill storms (W20-5), pruned via GaugeLedger on resolution.
var EBPFSecurityDegraded = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_ebpf_security_degraded",
	Help: "1 while an eBPF runtime security engine (tetragon/falco) is degraded (daemonset unavailable, OOM/crashloop, policy load error, ringbuf drop, handler error, or sigkill storm).",
}, []string{"engine", "node", "reason"})

// ImageVolumeIssue marks (1) pods carrying K8s 1.35+ OCI ImageVolume
// (spec.volumes[].image) with mutable/unpinned tags or stuck pull/mount
// failures (W20-6), pruned via GaugeLedger on resolution.
var ImageVolumeIssue = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_image_volume_issue",
	Help: "1 while a Pod declares an OCI ImageVolume with a mutable/unpinned tag or is stuck failing to pull/mount an ImageVolume.",
}, []string{"namespace", "pod", "volume", "reason"})

// AutopilotPlanStuck marks (1) k0s Autopilot Plans stuck in failed/incomplete
// states (>=15m) or stalled in in-progress upgrade states (>2h) (W20-8), pruned
// via GaugeLedger on resolution.
var AutopilotPlanStuck = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_autopilot_plan_stuck",
	Help: "1 while a k0s Autopilot Plan is stuck in a failed/incomplete state (>=15m) or stalled in an in-progress upgrade state (>2h).",
}, []string{"name", "state"})

// LocalhostProfileMissing marks (1) nodes where pods fail container creation
// due to a missing Localhost seccomp or AppArmor profile (W20-13), pruned via
// GaugeLedger on resolution.
var LocalhostProfileMissing = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_localhost_profile_missing",
	Help: "1 while a Pod fails container creation on a node due to a missing Localhost seccomp or AppArmor profile.",
}, []string{"node", "kind", "profile"})

// BuildPlaneDegraded marks (1) Concourse / BuildKit / NativeLink build-plane
// degradation (stalled workers, OOMKilled, CrashLoop, or Ready shortfall)
// (W20-13), pruned via GaugeLedger on resolution.
var BuildPlaneDegraded = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_build_plane_degraded",
	Help: "1 while a build-plane component (concourse, buildkitd, nativelink) is degraded (stalled workers, OOMKilled, CrashLoop, or Ready shortfall).",
}, []string{"component", "reason"})

var wave20SecNodeCollectors = []prometheus.Collector{
	EBPFSecurityDegraded,
	ImageVolumeIssue,
	AutopilotPlanStuck,
	LocalhostProfileMissing,
	BuildPlaneDegraded,
}

func init() {
	for _, c := range wave20SecNodeCollectors {
		ctrlmetrics.Registry.MustRegister(c)
	}
}
