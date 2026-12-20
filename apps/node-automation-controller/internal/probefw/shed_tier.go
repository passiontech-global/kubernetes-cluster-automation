// shed_tier.go — declarative ShedTier classification for cluster-health
// checks under P02 Adaptive Operator API Self-Throttling. Keeps
// registry_health.go sweep ordering untouched while separating Tier0 emergency
// breakers from Tier1 core checks and Tier2 posture/audit checks.
package probefw

import "maps"

// ShedTier classifies a cluster-health check's priority during apiserver
// throttling or latency spikes.
type ShedTier uint8

const (
	// Tier0Emergency covers critical self-healing breakers, DNS, watch-cache,
	// and node-hang protection checks that must NEVER be shed.
	Tier0Emergency ShedTier = iota
	// Tier1Core covers core workload, datastore, network, and storage liveness
	// checks whose cadence is stretched 2x under API pressure.
	Tier1Core
	// Tier2Posture covers heavy audit, drift, hygiene, and posture checks that
	// are automatically shed while API pressure is active.
	Tier2Posture
)

// String returns the Prometheus label / log representation of t.
func (t ShedTier) String() string {
	switch t {
	case Tier0Emergency:
		return "tier0_emergency"
	case Tier1Core:
		return "tier1_core"
	case Tier2Posture:
		return "tier2_posture"
	default:
		return "tier1_core"
	}
}

// ShedTierProvider may optionally be implemented by a Check to override
// DefaultShedTier.
type ShedTierProvider interface {
	ShedTier() ShedTier
}

var defaultCheckShedTiers = map[string]ShedTier{
	// Tier0Emergency — breakers, control-plane/DNS/hang guards: NEVER shed.
	"apf-selfheal-shield":              Tier0Emergency,
	"apf-quarantine-breaker":           Tier0Emergency,
	"apiserver-write-storm-breaker":    Tier0Emergency,
	"apiserver-relist-storm-breaker":   Tier0Emergency,
	"apiserver-admission-token-guard":  Tier0Emergency,
	"apiserver-node-reachability":      Tier0Emergency,
	"apiserver-audit-pipeline-guard":   Tier0Emergency,
	"etcd-cluster-health-guard":        Tier0Emergency,
	"stateful-quorum-maintenance-gate": Tier0Emergency,
	"dns-status-internal":              Tier0Emergency,
	"coredns-upstream":                 Tier0Emergency,
	"coredns-forward-saturation":       Tier0Emergency,
	"node-hang-precordon":              Tier0Emergency,
	"zone-gray-failure-guard":          Tier0Emergency,
	"cilium-datapath-map-guard":        Tier0Emergency,
	"cilium-bpf-map-pressure":          Tier0Emergency,
	"mesh-controlplane-watchdog":       Tier0Emergency,
	"scheduler-watchdog":               Tier0Emergency,
	"kcm-workqueue-watchdog":           Tier0Emergency,
	"operator-workqueue-watchdog":      Tier0Emergency,
	"controller-lease-guard":           Tier0Emergency,
	"kube-proxy-sync-guard":            Tier0Emergency,
	"fence-readiness-guard":            Tier0Emergency,
	"image-pull-storm":                 Tier0Emergency,

	// Tier2Posture — heavy audits, posture checks, and drift scans: shed under API pressure.
	"api-object-sprawl-report-gc":        Tier2Posture,
	"imagepull-secret-auditor":           Tier2Posture,
	"image-resilience-auditor":           Tier2Posture,
	"cluster-hygiene-guard":              Tier2Posture,
	"workload-dangling-refs-guard":       Tier2Posture,
	"workload-graceful-shutdown-auditor": Tier2Posture,
	"k8s-version-skew-api-guard":         Tier2Posture,
	"crd-stored-versions-guard":          Tier2Posture,
	"root-ca-drift-guard":                Tier2Posture,
	"sa-token-cert-lifecycle-guard":      Tier2Posture,
	"subpath-config-drift":               Tier2Posture,
	"env-secret-config-drift":            Tier2Posture,
	"mounted-secret-reload-guard":        Tier2Posture,
	"autoscaler-quota-posture-guard":     Tier2Posture,
	"kubelet-posture-guard":              Tier2Posture,
	"ingress-nginx-retirement-guard":     Tier2Posture,
	"admission-security-guard":           Tier2Posture,
	"workload-admission-block-guard":     Tier2Posture,
	"gatekeeper-health-guard":            Tier2Posture,
	"cloud-workload-identity-guard":      Tier2Posture,
	"kms-secret-migrator":                Tier2Posture,
	"kms-secret-canary-guard":            Tier2Posture,
	"vault-secrets-sync-guard":           Tier2Posture,
	"netpol-egress-lockout-guard":        Tier2Posture,
	"service-traffic-policy-guard":       Tier2Posture,
	"service-endpoints-hygiene-guard":    Tier2Posture,
	"service-cidr-exhaustion-guard":      Tier2Posture,
	"cilium-policy-bgp-guard":            Tier2Posture,
	"bgp-selector-posture-guard":         Tier2Posture,
	"runtime-security-drift-guard":       Tier2Posture,
	"flux-suspend-watchdog":              Tier2Posture,
	"multicluster-mesh-trust-guard":      Tier2Posture,
	"workload-connection-skew-guard":     Tier2Posture,
	"k8s-upgrade-gang-guard":             Tier2Posture,
	"ssa-field-manager-war-guard":        Tier2Posture,
	"olm-subscription-health":            Tier2Posture,
	"kargo-promotion-health":             Tier2Posture,
	"crossplane-resilience-guard":        Tier2Posture,
	"flux-image-automation-guard":        Tier2Posture,
	"resource-quota-check":               Tier2Posture,
	"http-content-check":                 Tier2Posture,
	"node-condition-sweeper":             Tier2Posture,
	"cpu-steal-taint-sync":               Tier2Posture,
	"onepassword-connect-sync-probe":     Tier2Posture,
	"observability-pipeline-guard":       Tier2Posture,
	"otel-collector-pipeline-guard":      Tier2Posture,
	"cilium-l2-lease-guard":              Tier2Posture,
	"cilium-egress-gateway-guard":        Tier2Posture,
	"cloud-cni-nat-guard":                Tier2Posture,
	"gpu-fleet-straggler-guard":          Tier2Posture,
	"ai-training-gang-guard":             Tier2Posture,
	"ai-inference-lws-guard":             Tier2Posture,
	"inference-pool-epp-guard":           Tier2Posture,
	"workflow-compute-guard":             Tier2Posture,
	"kafka-connect-rebalance-guard":      Tier2Posture,
	"kubevirt-vmi-migration-guard":       Tier2Posture,
	"cronjob-allow-runaway-guard":        Tier2Posture,
	"apiserver-event-churn-guard":        Tier2Posture,
	"kyverno-updaterequest-guard":        Tier2Posture,
	"volsync-dr-rpo-guard":               Tier2Posture,
	"scheduler-fragmentation-guard":      Tier2Posture,
}

// DefaultCheckShedTiers returns a read-only copy of the default check-name ->
// ShedTier classification table for contract verification.
func DefaultCheckShedTiers() map[string]ShedTier {
	return maps.Clone(defaultCheckShedTiers)
}

// DefaultShedTier returns the default ShedTier for checkName, defaulting
// unlisted checks to Tier1Core.
func DefaultShedTier(checkName string) ShedTier {
	if tier, ok := defaultCheckShedTiers[checkName]; ok {
		return tier
	}
	return Tier1Core
}

// ResolveShedTier returns chk's explicit ShedTier if chk implements
// ShedTierProvider, else DefaultShedTier(checkName).
func ResolveShedTier(checkName string, chk Check) ShedTier {
	if chk != nil {
		if prov, ok := chk.(ShedTierProvider); ok {
			return prov.ShedTier()
		}
	}
	return DefaultShedTier(checkName)
}
