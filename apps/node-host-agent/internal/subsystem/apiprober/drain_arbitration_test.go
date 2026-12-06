package apiprober

import (
	"context"
	"slices"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
)

func TestDrainArbitrationRecordsOwnerAndWaitsForOtherOwners(t *testing.T) {
	dir := t.TempDir()
	ledger := hoststate.NewHAProxyDrainLedger(dir)
	reg := prometheus.NewRegistry()

	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)

	cfg := Config{
		SocketPath:       ha.sockPath,
		BackendName:      "kube_apiserver",
		WatchdogStateDir: dir,
		DrainLedger:      ledger,
		Mode:             ModeEnforce,
		FailCycles:       2,
		FrozenCycles:     2,
		RecoverCycles:    2,
		GapMin:           10,
		HTTPClient:       bad.srv.Client(),
		TokenFile:        "",
		GuardSrc:         NewGuardReloader(t.TempDir()+"/absent.conf", GuardDefaults{}),
	}
	p, err := New(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate hub1 wedged -> apiprober drains and records ownership.
	bad.set(100, 200)
	good.set(50, 50)
	p.Cycle(context.Background())
	p.Cycle(context.Background())

	owners := ledger.Owners("kube_apiserver", "hub1")
	if !slices.Equal(owners, []string{hoststate.HAProxyOwnerAPIProber}) {
		t.Fatalf("owners after apiprober drain=%v want [apiprober]", owners)
	}

	// Another owner (ccm_lease_loss) also takes ownership on hub1.
	if err := ledger.EnterFrom("kube_apiserver", "hub1", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatal(err)
	}

	// hub1 becomes healthy across >= RecoverCycles cycles: apiprober exits its own
	// ownership, MUST NOT send enable server while ccm_lease_loss holds ownership.
	bad.set(300, 300)
	good.set(300, 300)
	p.Cycle(context.Background())
	p.Cycle(context.Background())
	p.Cycle(context.Background())

	if hasCmd(ha.commands(), "enable server kube_apiserver/hub1") {
		t.Fatalf("apiprober re-enabled hub1 while ccm_lease_loss still held ownership: %v", ha.commands())
	}
	if got := ledger.Owners("kube_apiserver", "hub1"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("owners after apiprober recovery=%v want [ccm_lease_loss]", got)
	}

	// Once ccm_lease_loss releases ownership (owners == 0), next healthy cycle re-enables.
	if _, err := ledger.ExitFrom("kube_apiserver", "hub1", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatal(err)
	}
	p.Cycle(context.Background())

	if !hasCmd(ha.commands(), "enable server kube_apiserver/hub1") {
		t.Fatalf("expected apiprober to re-enable hub1 once owners == 0, cmds=%v", ha.commands())
	}
	if got := ledger.Owners("kube_apiserver", "hub1"); len(got) != 0 {
		t.Fatalf("owners after re-enable=%v want empty", got)
	}
}
