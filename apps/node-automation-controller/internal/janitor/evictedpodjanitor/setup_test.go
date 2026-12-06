// setup_test.go — registration coverage for the evicted-pod-janitor module's
// Setup function.
package evictedpodjanitor

import (
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// The module must register its shell-operator queue name with the
// crontab-equivalent interval — the pairing is what keeps
// metrics/alerts compatible with the old hook names.
func TestSetupRegistersPeriodic(t *testing.T) {
	testutil.PeriodicContract(t, Setup, shared.Deps{
		Name: "evicted-pod-janitor",
		CS:   fake.NewSimpleClientset(),
	}, "evicted-pod-janitor", 10*time.Minute)
}

func TestSetupParsesTopologyAffinityGate(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_TOPOLOGY_AFFINITY_TOMBSTONE_GC_ENABLED", "true")
	mgr := testutil.NewStubManager()
	if err := Setup(shared.Deps{
		Name: "evicted-pod-janitor",
		CS:   fake.NewSimpleClientset(),
		Mgr:  mgr,
	}); err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	if len(mgr.Added) != 1 {
		t.Fatalf("expected 1 runnable added, got %d", len(mgr.Added))
	}
}
