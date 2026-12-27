// setup_test.go — registration coverage for the cluster health
// prober's Setup* function.
package clusterhealthprobes

import (
	"context"
	"fmt"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestSetupPeriodicModules(t *testing.T) {
	cs := fake.NewSimpleClientset()
	for _, tc := range []struct {
		name     string
		interval time.Duration
		setup    func(*testutil.StubManager) error
	}{
		{"cluster-health-probes", 5 * time.Minute,
			func(m *testutil.StubManager) error {
				return Setup(shared.Deps{
					Name: "cluster-health-probes",
					Mgr:  m, CS: cs, Dyn: testutil.NewDynamicClient()})
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// cluster-health-probes resolves its interval from env at
			// Setup — pin it so a stray CLUSTER_HEALTH_PROBES_INTERVAL
			// in the test environment can't flake the assertion.
			t.Setenv("CLUSTER_HEALTH_PROBES_INTERVAL", "")
			m := testutil.NewStubManager()
			if err := tc.setup(m); err != nil {
				t.Fatalf("setup: %v", err)
			}
			testutil.ExpectPeriodic(t, m, tc.name, tc.interval)
		})
	}
}

// The prober skips mgr.Add entirely when disabled — the kuberhealthy
// checker Pods were always-on, but a cluster can still opt out via
// CLUSTER_HEALTH_PROBES_ENABLED=false (setupModules evaluates the
// gate and stamps Deps.Disabled).
func TestSetupFeatureFlagVariants(t *testing.T) {
	m := testutil.NewStubManager()
	if err := Setup(shared.Deps{
		Name: "cluster-health-probes",
		Mgr:  m, CS: fake.NewSimpleClientset(), Dyn: testutil.NewDynamicClient(),
		Disabled: true}); err != nil {
		t.Fatalf("disabled setup must return nil, got %v", err)
	}
	if len(m.Added) != 0 {
		t.Fatalf("disabled module registered %d runnables, want 0", len(m.Added))
	}
}

func TestSetupRunTimeoutCovers124CheckWorstCase(t *testing.T) {
	t.Setenv("CLUSTER_HEALTH_PROBES_INTERVAL", "")
	t.Setenv("HEALTH_PER_CHECK_TIMEOUT", "")
	t.Setenv("HEALTH_CHECK_PARALLELISM", "")
	m := testutil.NewStubManager()
	regs := make([]shared.CheckReg, 151)
	for i := range regs {
		regs[i] = shared.CheckReg{
			Name: fmt.Sprintf("synthetic-check-%d", i),
			New:  func(*probefw.Deps) probefw.Check { return nil },
		}
	}
	if err := Setup(shared.Deps{
		Name:      "cluster-health-probes",
		Mgr:       m,
		CS:        fake.NewSimpleClientset(),
		Dyn:       testutil.NewDynamicClient(),
		CheckRegs: regs,
	}); err != nil {
		t.Fatalf("setup: %v", err)
	}
	testutil.ExpectPeriodic(t, m, "cluster-health-probes", 5*time.Minute)
	p := m.Added[0].(*shared.Periodic)
	if p.RunTimeout != 39*time.Minute {
		t.Fatalf("151-check RunTimeout = %v, want 39m (19 waves * 2m + 1m)", p.RunTimeout)
	}

	mEmpty := testutil.NewStubManager()
	if err := Setup(shared.Deps{
		Name: "cluster-health-probes",
		Mgr:  mEmpty,
		CS:   fake.NewSimpleClientset(),
		Dyn:  testutil.NewDynamicClient(),
	}); err != nil {
		t.Fatalf("setup empty: %v", err)
	}
	pEmpty := mEmpty.Added[0].(*shared.Periodic)
	if pEmpty.RunTimeout < 2*5*time.Minute {
		t.Fatalf("empty-roster RunTimeout = %v, want >= 10m (2*interval)", pEmpty.RunTimeout)
	}
}

type stubLongTimeoutCheck struct{ d time.Duration }

func (stubLongTimeoutCheck) Run(context.Context) probefw.Result {
	return probefw.Result{Pass: true}
}

func (c stubLongTimeoutCheck) PerCheckTimeout() time.Duration {
	return c.d
}

func TestSetupExtendsBudgetForPerCheckTimeoutProvider(t *testing.T) {
	t.Setenv("CLUSTER_HEALTH_PROBES_INTERVAL", "")
	t.Setenv("HEALTH_PER_CHECK_TIMEOUT", "")
	t.Setenv("HEALTH_CHECK_PARALLELISM", "")

	// Small subset carrying a 12m PerCheckTimeoutProvider expands RunTimeout beyond 2*interval (10m) to 13m.
	mSingle := testutil.NewStubManager()
	if err := Setup(shared.Deps{
		Name: "cluster-health-probes",
		Mgr:  mSingle,
		CS:   fake.NewSimpleClientset(),
		Dyn:  testutil.NewDynamicClient(),
		CheckRegs: []shared.CheckReg{{
			Name: "kine-cnpg-maint",
			New:  func(*probefw.Deps) probefw.Check { return stubLongTimeoutCheck{d: 12 * time.Minute} },
		}},
	}); err != nil {
		t.Fatalf("setup single: %v", err)
	}
	if pSingle := mSingle.Added[0].(*shared.Periodic); pSingle.RunTimeout != 13*time.Minute {
		t.Fatalf("single PerCheckTimeoutProvider RunTimeout = %v, want 13m", pSingle.RunTimeout)
	}

	// Synthetic 151-check fleet verifies the 39m RunTimeout formula.
	m := testutil.NewStubManager()
	regs := make([]shared.CheckReg, 151)
	for i := range regs {
		regs[i] = shared.CheckReg{
			Name: fmt.Sprintf("synthetic-check-%d", i),
			New:  func(*probefw.Deps) probefw.Check { return nil },
		}
	}
	regs[0] = shared.CheckReg{
		Name: "kine-cnpg-maint",
		New:  func(*probefw.Deps) probefw.Check { return stubLongTimeoutCheck{d: 12 * time.Minute} },
	}
	if err := Setup(shared.Deps{
		Name:      "cluster-health-probes",
		Mgr:       m,
		CS:        fake.NewSimpleClientset(),
		Dyn:       testutil.NewDynamicClient(),
		CheckRegs: regs,
	}); err != nil {
		t.Fatalf("setup: %v", err)
	}
	p := m.Added[0].(*shared.Periodic)
	if p.RunTimeout != 39*time.Minute {
		t.Fatalf("151-check RunTimeout = %v, want 39m", p.RunTimeout)
	}
}

func TestHealthCheckParallelismFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name string
		val  string
		want int
	}{
		{"unset defaults to 8", "", 8},
		{"negative clamps to 1", "-5", 1},
		{"zero clamps to 1", "0", 1},
		{"min 1", "1", 1},
		{"mid 12", "12", 12},
		{"max 16", "16", 16},
		{"above max clamps to 16", "32", 16},
		{"invalid falls back to 8", "not-an-int", 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HEALTH_CHECK_PARALLELISM", tc.val)
			cfg := setupConfigFromEnv()
			if cfg.parallelism != tc.want {
				t.Fatalf("parallelism = %d, want %d", cfg.parallelism, tc.want)
			}
		})
	}
}
