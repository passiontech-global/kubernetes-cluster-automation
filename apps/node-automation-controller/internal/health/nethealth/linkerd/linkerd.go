// linkerd.go — the facade of the linkerd check package: the three
// sweep constructors (webhookguard-facade precedent). The duty files
// beside it own the check logic; the registry and the cluster-health
// sweep wire only these three entry points.
package linkerd

import (
	"fmt"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// NewLinkerdEndpointSyncCheck builds the netns-endpoint-sync endpoint-sync check
// backed by probefw.NewManagedCheck.
func NewLinkerdEndpointSyncCheck(d *probefw.Deps) probefw.Check {
	c := &linkerdEndpointSyncCheck{Deps: d}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameLinkerdEndpointSync,
		Gauge:     linkerdEndpointDesyncGauge,
		WhyPrefix: fmt.Sprintf("meshed services with EndpointSlice desync >=%s: ", linkerdEndpointDesyncMinAge),
		Run:       c.run,
	})
}

func loadLinkerdH2EvictEnabled() bool {
	return envx.Gate("LINKERD_H2_STREAM_GUARD_EVICT_ENABLED", true)
}

// NewLinkerdH2StreamGuardCheck builds the h2 guard — resolves
// LINKERD_H2_STREAM_GUARD_EVICT_ENABLED once at construction and backs the
// primary gauge ledger with probefw.NewManagedCheck.
func NewLinkerdH2StreamGuardCheck(d *probefw.Deps) probefw.Check {
	c := &linkerdH2StreamGuardCheck{
		Deps:         d,
		evictEnabled: loadLinkerdH2EvictEnabled(),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameLinkerdH2StreamGuard,
		Gauge:     linkerdH2StreamStalledGauge,
		WhyPrefix: "meshed pods with a linkerd-proxy failure signature (h2 stream storm / identity cert stall / OOM kill / outbound balancer wedge): ",
		Run:       c.run,
	})
}

// NewLinkerdProtocolDetectionStallCheck builds the opaque-ports stall check
// backed by probefw.NewManagedCheck.
func NewLinkerdProtocolDetectionStallCheck(d *probefw.Deps) probefw.Check {
	c := &linkerdProtocolDetectionStallCheck{Deps: d}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameLinkerdOpaqueStall,
		Gauge:     linkerdOpaquePortMissingGauge,
		WhyPrefix: "meshed pods exposing unannotated binary ports: ",
		Run:       c.run,
	})
}

// NewMeshRetryStormGuardCheck builds the strictly observe-only service mesh
// retry storm and retry policy posture guard (Wave 19, #13).
func NewMeshRetryStormGuardCheck(d *probefw.Deps) probefw.Check {
	c := &meshRetryStormGuardCheck{
		Deps: d,
		crdCadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameMeshRetryStormGuard + "/crd",
		},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameMeshRetryStormGuard,
		Gauge:         meshRetryStormGauge,
		WhyPrefix:     "mesh retry storm / posture risk: ",
		JoinSep:       ", ",
		EventCooldown: meshRetryEventCooldown,
		EventMaxSweep: meshRetryMaxEventsSweep,
		Run:           c.run,
	})
}
