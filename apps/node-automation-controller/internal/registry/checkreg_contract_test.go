// checkreg_contract_test.go — the CheckReg row contract, proven
// against the live Modules table rather than a hand-maintained list:
// every row carries exactly one of Setup/CheckReg, every CheckReg has
// a non-empty Name (it becomes the kuberhealthy_check label value —
// ops contract) and a non-nil New (the constructor type itself is
// enforced at compile time — CheckReg.New is the typed
// func(*probefw.Deps) probefw.Check field, not `any`).
package registry

import (
	"slices"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// TestCheckRegContract walks every registry row: exactly one of
// Setup/CheckReg is set, and CheckReg rows are well-formed for the
// sweep that consumes them.
func TestCheckRegContract(t *testing.T) {
	for _, m := range Modules {
		t.Run(m.Name, func(t *testing.T) {
			switch {
			case m.Setup == nil && m.CheckReg == nil:
				t.Fatal("row has neither Setup nor CheckReg")
			case m.Setup != nil && m.CheckReg != nil:
				t.Fatal("row has both Setup and CheckReg — exactly one allowed")
			}
			if m.CheckReg == nil {
				return
			}
			if m.CheckReg.Name == "" {
				t.Fatal("CheckReg.Name is empty — it becomes the kuberhealthy_check label value")
			}
			// The row's module name doubles as the check name:
			// -modules selects checks by their kuberhealthy_check
			// label value and the predeclared queue series labels
			// match what an operator greps for — a row named
			// differently from its check would split that identity
			// for no gain.
			if m.Name != m.CheckReg.Name {
				t.Fatalf("module name %q != CheckReg.Name %q — check rows are named after the check",
					m.Name, m.CheckReg.Name)
			}
			// CheckReg.New's func type is enforced at compile time
			// now — a nil constructor is the only shape left that
			// could fail a sweep, so the contract pins non-nil.
			if m.CheckReg.New == nil {
				t.Fatal("CheckReg.New is nil — the row contributes nothing to the roster")
			}
		})
	}
}

// TestCheckRegSweepOrder pins the check roster order — the relative
// order of the health section's CheckReg rows in Modules is the
// cluster-health-probes sweep order verbatim (SetupModules collects
// in registry order), and that order is the ops contract the
// kuberhealthy checker Pods established. A reorder here reorders
// the sweep; this list is the migration-time checkDefs sequence
// kept as the explicit contract.
func TestCheckRegSweepOrder(t *testing.T) {
	want := loadOpsContractGolden(t).CheckSweepOrder
	var got []string
	for _, m := range Modules {
		if m.CheckReg != nil {
			got = append(got, m.CheckReg.Name)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckReg sweep order = %v,\nwant %v", got, want)
	}
}

// TestSetupModulesCheckRegGate drives SetupModules over a synthetic
// CheckReg row plus a spy module that captures the Deps it was
// handed: a gated-off check row contributes nothing to
// Deps.CheckRegs (the roster never sees the check), an enabled one
// contributes exactly its registration.
func TestSetupModulesCheckRegGate(t *testing.T) {
	checkRow := shared.Module{
		Name:      "spy-check",
		GateEnv:   "TEST_CHECKREG_GATE",
		DefaultOn: true,
		CheckReg: &shared.CheckReg{
			Name: "spy-check",
			New:  func(*probefw.Deps) probefw.Check { return nil },
		},
	}
	var got []shared.CheckReg
	spy := shared.Module{
		Name:              "checkreg-spy",
		ConsumesCheckRegs: true,
		Setup: func(d shared.Deps) error {
			got = d.CheckRegs
			return nil
		},
	}

	t.Run("gated off contributes nothing", func(t *testing.T) {
		t.Setenv("TEST_CHECKREG_GATE", "false")
		got = nil
		m := testutil.NewStubManager()
		if err := SetupModules(testDeps(m), []shared.Module{checkRow, spy}); err != nil {
			t.Fatalf("SetupModules: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("gated-off check row contributed %d regs, want 0", len(got))
		}
	})

	t.Run("enabled contributes its reg", func(t *testing.T) {
		t.Setenv("TEST_CHECKREG_GATE", "true")
		got = nil
		m := testutil.NewStubManager()
		if err := SetupModules(testDeps(m), []shared.Module{checkRow, spy}); err != nil {
			t.Fatalf("SetupModules: %v", err)
		}
		if len(got) != 1 || got[0].Name != "spy-check" {
			t.Fatalf("CheckRegs = %+v, want exactly the spy-check reg", got)
		}
	})

	t.Run("non-consumer rows get a nil roster", func(t *testing.T) {
		t.Setenv("TEST_CHECKREG_GATE", "true")
		var plain []shared.CheckReg
		plainSpy := shared.Module{
			Name: "plain-spy",
			Setup: func(d shared.Deps) error {
				plain = d.CheckRegs
				return nil
			},
		}
		m := testutil.NewStubManager()
		if err := SetupModules(testDeps(m), []shared.Module{checkRow, spy, plainSpy}); err != nil {
			t.Fatalf("SetupModules: %v", err)
		}
		if plain != nil {
			t.Fatalf("non-consumer CheckRegs = %+v, want nil", plain)
		}
	})
}

// TestFullFleetClusterHealthProberWiring verifies the entire live 149-check
// @health registry wires into cluster-health-probes cleanly, computes the
// expected worst-case RunTimeout, and executes one full sweep against the
// shared CRD-aware dynamic fake without errors or unregistered-GVR panics.
func TestFullFleetClusterHealthProberWiring(t *testing.T) {
	t.Setenv("CLUSTER_HEALTH_PROBES_ENABLED", "true")
	t.Setenv("CLUSTER_HEALTH_PROBES_INTERVAL", "")
	t.Setenv("HEALTH_PER_CHECK_TIMEOUT", "")
	t.Setenv("HEALTH_CHECK_PARALLELISM", "")
	for _, m := range Modules {
		if m.Group == groupHealth && m.GateEnv != "" {
			t.Setenv(m.GateEnv, "true")
		}
	}

	healthMods, err := FilterModules([]string{"@health"})
	if err != nil {
		t.Fatalf("FilterModules(@health): %v", err)
	}
	mgr := testutil.NewStubManager()
	deps := shared.Deps{
		Mgr: mgr,
		CS:  fake.NewSimpleClientset(),
		Dyn: testutil.NewDynamicClientWithCRDs(),
		Log: mgr.GetLogger(),
	}
	if err := SetupModules(deps, healthMods); err != nil {
		t.Fatalf("SetupModules(@health): %v", err)
	}
	if len(mgr.Added) != 1 {
		t.Fatalf("registered %d runnables for @health, want 1", len(mgr.Added))
	}
	per, ok := mgr.Added[0].(*shared.Periodic)
	if !ok {
		t.Fatalf("runnable type = %T, want *shared.Periodic", mgr.Added[0])
	}
	if per.RunTimeout != 39*time.Minute {
		t.Fatalf("149-check RunTimeout = %v, want 39m", per.RunTimeout)
	}
	if err := per.Fn(t.Context()); err != nil {
		t.Fatalf("full 149-check fleet sweep failed: %v", err)
	}
}
