// shed_tier_contract_test.go — contract guard pinning probefw.DefaultCheckShedTiers
// against the live CheckReg rows in registry_health.go so dead or misspelled
// check names cannot silently drift from the cluster-health sweep roster.
package registry

import (
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func TestShedTierKeysExistInHealthRegistry(t *testing.T) {
	t.Parallel()

	registered := make(map[string]bool)
	for _, m := range Modules {
		if m.CheckReg != nil {
			registered[m.CheckReg.Name] = true
		}
	}

	tiers := probefw.DefaultCheckShedTiers()
	if len(tiers) == 0 {
		t.Fatal("DefaultCheckShedTiers returned an empty map")
	}
	for checkName, tier := range tiers {
		if !registered[checkName] {
			t.Errorf("defaultCheckShedTiers[%q] = %s does not match any registered CheckReg in registry_health.go",
				checkName, tier.String())
		}
	}
}
