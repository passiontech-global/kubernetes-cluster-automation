package probefw

import (
	"context"
	"testing"
)

type testTierCheck struct{ tier ShedTier }

func (c testTierCheck) Run(_ context.Context) Result { return Result{Pass: true} }
func (c testTierCheck) ShedTier() ShedTier           { return c.tier }

func TestDefaultAndResolveShedTier(t *testing.T) {
	t.Parallel()

	for _, name := range []string{
		"apf-selfheal-shield",
		"apiserver-write-storm-breaker",
		"apiserver-relist-storm-breaker",
		"etcd-cluster-health-guard",
		"stateful-quorum-maintenance-gate",
		"node-hang-precordon",
	} {
		if got := DefaultShedTier(name); got != Tier0Emergency {
			t.Fatalf("DefaultShedTier(%q) = %v, want Tier0Emergency", name, got)
		}
	}
	for _, name := range []string{
		"api-object-sprawl-report-gc",
		"imagepull-secret-auditor",
		"cluster-hygiene-guard",
		"bgp-selector-posture-guard",
		"runtime-security-drift-guard",
		"flux-suspend-watchdog",
		"scheduler-fragmentation-guard",
	} {
		if got := DefaultShedTier(name); got != Tier2Posture {
			t.Fatalf("DefaultShedTier(%q) = %v, want Tier2Posture", name, got)
		}
	}
	if got := DefaultShedTier("pod-restarts"); got != Tier1Core {
		t.Fatalf("DefaultShedTier(pod-restarts) = %v, want Tier1Core", got)
	}
	if got := ResolveShedTier("pod-restarts", testTierCheck{tier: Tier2Posture}); got != Tier2Posture {
		t.Fatalf("ResolveShedTier override = %v, want Tier2Posture", got)
	}
}
