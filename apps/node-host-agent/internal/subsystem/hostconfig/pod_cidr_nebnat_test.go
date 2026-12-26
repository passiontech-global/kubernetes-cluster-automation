package hostconfig

import (
	"slices"
	"testing"
)

func TestDesiredNebnatRulesPreservesPodCIDRSource(t *testing.T) {
	got := desiredNebnatRules("neb1", "103.186.101.23", "172.29.0.11", "172.29.0", nil, "10.242.11.0/24")
	podIdx := slices.Index(got, `oifname "neb1" ip saddr 10.242.11.0/24 return`)
	snatIdx := slices.Index(got, `oifname "neb1" snat to 103.186.101.23`)
	if podIdx < 0 {
		t.Fatalf("missing pod_cidr SNAT bypass rule in %v", got)
	}
	if snatIdx < 0 || podIdx >= snatIdx {
		t.Fatalf("pod_cidr bypass (idx %d) must precede catch-all SNAT (idx %d): %v", podIdx, snatIdx, got)
	}
}
