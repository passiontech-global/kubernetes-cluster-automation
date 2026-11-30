// harness_test.go — the test wiring the check tests in this package
// share: the ctx shorthand and the testProber/testProberDyn wrappers
// binding this package's check constructors to the shared probetest
// prober (MustCheck, LedgerKeys live in probetest).
package nodehealth

import (
	"context"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

var ctx = context.Background()

// harnessChecks is this package's check roster in sweep order — both
// wrappers below pass the same slice through probetest.NewCheckProber.
// The sprawl-gc, controller-lease-guard and localpv-stranded-pods
// constructors live in the watchdogs/sprawl, watchdogs/leases and
// storage/localpv subpackages, keda-scaledobject-guard in gitops and
// apiserver-relist-storm in watchdogs (each with its own harness).
var harnessChecks = []func(*probefw.Deps) probefw.Check{
	NewNodeHangCheck,
	NewImagePullStormCheck,
	NewNamespaceTerminatingWedgedCheck,
	NewCPUStealTaintSyncCheck,
	NewNodeConditionSweeperCheck,
	NewImageResilienceAuditorCheck,
	NewDRAClaimWedgeGuardCheck,
	NewClusterHygieneGuardCheck,
	NewPodTerminatingSigkillGuard,
	NewAutoscalerNodeClaimGuard,
}

func testProber(cs *fake.Clientset) *probetest.Prober {
	return probetest.NewCheckProber(cs, nil, harnessChecks...)
}

func testProberDyn(cs *fake.Clientset, dyn dynamic.Interface) *probetest.Prober {
	return probetest.NewCheckProber(cs, dyn, harnessChecks...)
}
