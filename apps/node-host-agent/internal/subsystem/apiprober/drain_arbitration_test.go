package apiprober

import (
	"context"
	"slices"
	"strings"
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
	if _, _, err := ledger.ExitFrom("kube_apiserver", "hub1", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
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

func TestDrainArbitrationManualMaintEnableFailCreatesNoPhantomOwner(t *testing.T) {
	dir := t.TempDir()
	ledger := hoststate.NewHAProxyDrainLedger(dir)
	reg := prometheus.NewRegistry()

	fresh1 := newAPIStub(t)
	fresh2 := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", fresh1.addr()},
		[2]string{"hub2", fresh2.addr()},
	)
	ha.disabled["hub1"] = true // manual MAINT — apiprober never entered ledger
	ha.failReply = map[string]string{
		"enable server": "permission denied\n",
	}

	p, err := New(Config{
		SocketPath:        ha.sockPath,
		BackendName:       "kube_apiserver",
		CompanionBackends: []string{"konn_back"},
		WatchdogStateDir:  dir,
		DrainLedger:       ledger,
		Mode:              ModeEnforce,
		FailCycles:        2,
		FrozenCycles:      2,
		RecoverCycles:     2,
		GapMin:            10,
		HTTPClient:        fresh1.srv.Client(),
		TokenFile:         "",
		GuardSrc:          NewGuardReloader(t.TempDir()+"/absent.conf", GuardDefaults{}),
	}, reg)
	if err != nil {
		t.Fatal(err)
	}

	fresh1.set(100, 100)
	fresh2.set(100, 100)
	p.Cycle(context.Background())
	p.Cycle(context.Background())

	if !hasCmd(ha.commands(), "enable server kube_apiserver/hub1") {
		t.Fatalf("expected enable attempt for manual MAINT backend, cmds=%v", ha.commands())
	}
	if got := ledger.Snapshot(); len(got) != 0 {
		t.Fatalf("manual MAINT enable failure fabricated phantom ledger ownership: %v", got)
	}
}

func TestDrainArbitrationMissingCompanionBackendCreatesNoPhantomOwner(t *testing.T) {
	dir := t.TempDir()
	ledger := hoststate.NewHAProxyDrainLedger(dir)
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	ha.failReply = map[string]string{
		"disable server missing_comp/hub1": "No such backend.\n",
		"enable server missing_comp/hub1":  "No such backend.\n",
	}
	p, err := New(Config{
		SocketPath:        ha.sockPath,
		BackendName:       "kube_apiserver",
		CompanionBackends: []string{"missing_comp"},
		WatchdogStateDir:  dir,
		DrainLedger:       ledger,
		Mode:              ModeEnforce,
		FailCycles:        1,
		FrozenCycles:      1,
		RecoverCycles:     1,
		GapMin:            10,
		HTTPClient:        bad.srv.Client(),
		TokenFile:         "",
		GuardSrc:          NewGuardReloader(t.TempDir()+"/absent.conf", GuardDefaults{}),
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	bad.set(100, 200)
	good.set(100, 100)
	p.Cycle(context.Background())

	if got := ledger.Owners("kube_apiserver", "hub1"); !slices.Equal(got, []string{hoststate.HAProxyOwnerAPIProber}) {
		t.Fatalf("primary owners=%v want [apiprober]", got)
	}
	if got := ledger.Owners("missing_comp", "hub1"); len(got) != 0 {
		t.Fatalf("missing companion must not enter ledger: %v", got)
	}

	bad.set(200, 200)
	p.Cycle(context.Background())
	if got := ledger.Snapshot(); len(got) != 0 {
		t.Fatalf("expected empty ledger after recovery with 'No such backend.', got %v", got)
	}
}

func TestDrainArbitrationPrimaryOKCompanionFailRetriesNextCycle(t *testing.T) {
	dir := t.TempDir()
	ledger := hoststate.NewHAProxyDrainLedger(dir)
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	p, err := New(Config{
		SocketPath:        ha.sockPath,
		BackendName:       "kube_apiserver",
		CompanionBackends: []string{"konn_back"},
		WatchdogStateDir:  dir,
		DrainLedger:       ledger,
		Mode:              ModeEnforce,
		FailCycles:        1,
		FrozenCycles:      1,
		RecoverCycles:     1,
		GapMin:            10,
		HTTPClient:        bad.srv.Client(),
		TokenFile:         "",
		GuardSrc:          NewGuardReloader(t.TempDir()+"/absent.conf", GuardDefaults{}),
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	bad.set(100, 200)
	good.set(100, 100)
	p.Cycle(context.Background())
	if got := ledger.Owners("konn_back", "hub1"); !slices.Equal(got, []string{hoststate.HAProxyOwnerAPIProber}) {
		t.Fatalf("expected companion drain claim, got %v", got)
	}

	// Primary enable succeeds, companion enable fails transiently.
	ha.mu.Lock()
	ha.failReply = map[string]string{
		"enable server konn_back/hub1": "permission denied\n",
	}
	ha.mu.Unlock()
	bad.set(200, 200)
	p.Cycle(context.Background())

	if got := ledger.Owners("kube_apiserver", "hub1"); len(got) != 0 {
		t.Fatalf("primary should be released after enable, got %v", got)
	}
	if got := ledger.Owners("konn_back", "hub1"); !slices.Equal(got, []string{hoststate.HAProxyOwnerAPIProber}) {
		t.Fatalf("companion ownership should remain for retry, got %v", got)
	}

	// Transient companion fault clears -> next healthy cycle retries and clears companion claim.
	ha.mu.Lock()
	ha.failReply = nil
	ha.mu.Unlock()
	before := len(ha.commands())
	bad.set(300, 300)
	good.set(300, 300)
	p.Cycle(context.Background())

	newCmds := ha.commands()[before:]
	if !hasCmd(newCmds, "enable server konn_back/hub1") {
		t.Fatalf("expected companion enable retry on next healthy cycle, cmds=%v", newCmds)
	}
	if got := ledger.Snapshot(); len(got) != 0 {
		t.Fatalf("expected empty ledger after companion retry succeeded, got %v", got)
	}
}

func TestDrainArbitrationPruneRetiredServerClearsLedger(t *testing.T) {
	dir := t.TempDir()
	ledger := hoststate.NewHAProxyDrainLedger(dir)
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	p, err := New(Config{
		SocketPath:        ha.sockPath,
		BackendName:       "kube_apiserver",
		CompanionBackends: []string{"konn_back"},
		WatchdogStateDir:  dir,
		DrainLedger:       ledger,
		Mode:              ModeEnforce,
		FailCycles:        1,
		FrozenCycles:      1,
		RecoverCycles:     1,
		GapMin:            10,
		HTTPClient:        bad.srv.Client(),
		TokenFile:         "",
		GuardSrc:          NewGuardReloader(t.TempDir()+"/absent.conf", GuardDefaults{}),
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	bad.set(100, 200)
	good.set(100, 100)
	p.Cycle(context.Background())
	// Also test that ccm_lease_loss ownership on retired server is NOT cleared by apiprober.
	if err := ledger.EnterFrom("kube_apiserver", "hub1", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatal(err)
	}

	// Retire hub1 from HAProxy discovery.
	ha.mu.Lock()
	delete(ha.servers, "hub1")
	ha.order = []string{"hub2"}
	ha.mu.Unlock()
	p.Cycle(context.Background())

	if got := ledger.Owners("kube_apiserver", "hub1"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("expected apiprober claim pruned and ccm_lease_loss preserved, got %v", got)
	}
	if got := ledger.Owners("konn_back", "hub1"); len(got) != 0 {
		t.Fatalf("expected companion claim for retired hub1 pruned, got %v", got)
	}
}

func TestDrainArbitrationSkipsCompanionsAndBusyLoopWhileForeignOwnerHolds(t *testing.T) {
	// M-01: When ccm_lease_loss holds primary MAINT and apiprober holds no claim,
	// apiprober must NOT re-enable companion backends or call ArbitrateEnable repeatedly.
	dir := t.TempDir()
	ledger := hoststate.NewHAProxyDrainLedger(dir)
	if err := ledger.EnterFrom("kube_apiserver", "hub1", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatal(err)
	}

	s1 := newAPIStub(t)
	s2 := newAPIStub(t)
	s1.set(300, 300)
	s2.set(300, 300)
	ha := newFakeHAProxy(t, [2]string{"hub1", s1.addr()}, [2]string{"hub2", s2.addr()})
	ha.disabled["hub1"] = true

	p, err := New(Config{
		SocketPath:        ha.sockPath,
		BackendName:       "kube_apiserver",
		CompanionBackends: []string{"konn_back"},
		WatchdogStateDir:  dir,
		DrainLedger:       ledger,
		Mode:              ModeEnforce,
		FailCycles:        1,
		FrozenCycles:      1,
		RecoverCycles:     1,
		GapMin:            10,
		HTTPClient:        s1.srv.Client(),
		TokenFile:         "",
		GuardSrc:          NewGuardReloader(t.TempDir()+"/absent.conf", GuardDefaults{}),
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	// Run 3 healthy cycles while ccm_lease_loss owns kube_apiserver/hub1.
	for range 3 {
		p.Cycle(context.Background())
	}
	if hasCmd(ha.commands(), "enable server konn_back/hub1") {
		t.Fatalf("prematurely enabled companion konn_back/hub1 while ccm_lease_loss holds primary: %v", ha.commands())
	}
	if hasCmd(ha.commands(), "enable server kube_apiserver/hub1") {
		t.Fatalf("enabled primary while ccm_lease_loss holds primary: %v", ha.commands())
	}
}

func TestEmergencyUndrainBlockedByForeignOwnerAndAllowedWhenOnlyAPIProber(t *testing.T) {
	t.Run("foreign_owner_blocks_emergency_undrain", func(t *testing.T) {
		dir := t.TempDir()
		ledger := hoststate.NewHAProxyDrainLedger(dir)
		if err := ledger.EnterFrom("kube_apiserver", "hub1", hoststate.HAProxyOwnerAPIProber); err != nil {
			t.Fatal(err)
		}
		if err := ledger.EnterFrom("kube_apiserver", "hub1", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
			t.Fatal(err)
		}

		s1 := newAPIStub(t)
		s2 := newAPIStub(t)
		s1.set(100, 200)
		s2.set(50, 50)
		ha := newFakeHAProxy(t, [2]string{"hub1", s1.addr()}, [2]string{"hub2", s2.addr()})
		ha.disabled["hub1"] = true
		ha.statuses["hub2"] = "DOWN"

		p, err := New(Config{
			SocketPath:       ha.sockPath,
			BackendName:      "kube_apiserver",
			WatchdogStateDir: dir,
			DrainLedger:      ledger,
			Mode:             ModeEnforce,
			FailCycles:       1,
			FrozenCycles:     1,
			RecoverCycles:    3,
			GapMin:           10,
			HTTPClient:       s1.srv.Client(),
			GuardSrc:         NewGuardReloader(t.TempDir()+"/absent.conf", GuardDefaults{}),
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		p.stateFor("hub1").drained = true

		p.Cycle(context.Background())

		if hasCmd(ha.commands(), "enable server kube_apiserver/hub1") {
			t.Fatalf("emergencyUndrain bypassed foreign owner ccm_lease_loss: %v", ha.commands())
		}
		if got := ledger.Owners("kube_apiserver", "hub1"); !slices.Contains(got, hoststate.HAProxyOwnerCCMLeaseLoss) {
			t.Fatalf("expected ccm_lease_loss owner preserved, got %v", got)
		}
	})

	t.Run("only_apiprober_owner_allows_emergency_undrain_even_after_restart", func(t *testing.T) {
		dir := t.TempDir()
		ledger := hoststate.NewHAProxyDrainLedger(dir)
		if err := ledger.EnterFrom("kube_apiserver", "hub1", hoststate.HAProxyOwnerAPIProber); err != nil {
			t.Fatal(err)
		}

		s1 := newAPIStub(t)
		s2 := newAPIStub(t)
		s1.set(100, 200)
		s2.set(50, 50)
		ha := newFakeHAProxy(t, [2]string{"hub1", s1.addr()}, [2]string{"hub2", s2.addr()})
		ha.disabled["hub1"] = true
		ha.statuses["hub2"] = "DOWN"

		p, err := New(Config{
			SocketPath:        ha.sockPath,
			BackendName:       "kube_apiserver",
			CompanionBackends: []string{"konn_back"},
			WatchdogStateDir:  dir,
			DrainLedger:       ledger,
			Mode:              ModeEnforce,
			FailCycles:        1,
			FrozenCycles:      1,
			RecoverCycles:     3,
			GapMin:            10,
			HTTPClient:        s1.srv.Client(),
			GuardSrc:          NewGuardReloader(t.TempDir()+"/absent.conf", GuardDefaults{}),
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		// st.drained deliberately left false (e.g., fresh process restart where
		// only drainLedger persisted apiprober ownership).
		p.Cycle(context.Background())

		if !hasCmd(ha.commands(), "enable server kube_apiserver/hub1") {
			t.Fatalf("expected emergency enable for apiprober-owned hub1: %v", ha.commands())
		}
		if got := ledger.Owners("kube_apiserver", "hub1"); len(got) != 0 {
			t.Fatalf("expected apiprober claim released after emergency enable, got %v", got)
		}
	})
}

// M-24: ArbitrateEnable blocks foreign-owned companion recovery, steady-state
// b.up() does not enable unowned companions, and external-owner hold logs are
// edge-latched instead of spamming every 30s.
func TestDrainArbitrationUnownedCompanionsAndEdgeLatchedHoldLog(t *testing.T) {
	t.Run("foreign_owned_companion_not_enabled_on_primary_recovery", func(t *testing.T) {
		dir := t.TempDir()
		ledger := hoststate.NewHAProxyDrainLedger(dir)
		bad := newAPIStub(t)
		good := newAPIStub(t)
		ha := newFakeHAProxy(t, [2]string{"hub1", bad.addr()}, [2]string{"hub2", good.addr()})

		p, err := New(Config{
			SocketPath:        ha.sockPath,
			BackendName:       "kube_apiserver",
			CompanionBackends: []string{"konn_back"},
			WatchdogStateDir:  dir,
			DrainLedger:       ledger,
			Mode:              ModeEnforce,
			FailCycles:        1,
			FrozenCycles:      1,
			RecoverCycles:     1,
			GapMin:            10,
			HTTPClient:        bad.srv.Client(),
			TokenFile:         "",
			GuardSrc:          NewGuardReloader(t.TempDir()+"/absent.conf", GuardDefaults{}),
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		bad.set(100, 200)
		good.set(100, 100)
		p.Cycle(context.Background())

		// ccm_lease_loss also holds companion konn_back/hub1 in MAINT.
		if err := ledger.EnterFrom("konn_back", "hub1", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
			t.Fatal(err)
		}

		// Primary recovers (0 remaining owners on primary), so primary is re-enabled;
		// companion remains held by ccm_lease_loss and MUST NOT be enabled.
		bad.set(300, 300)
		before := len(ha.commands())
		p.Cycle(context.Background())

		newCmds := ha.commands()[before:]
		if !hasCmd(newCmds, "enable server kube_apiserver/hub1") {
			t.Fatalf("expected primary enable, cmds=%v", newCmds)
		}
		if hasCmd(newCmds, "enable server konn_back/hub1") {
			t.Fatalf("enabled foreign-owned companion konn_back/hub1: cmds=%v", newCmds)
		}
		if got := ledger.Owners("konn_back", "hub1"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
			t.Fatalf("companion owners=%v want [ccm_lease_loss]", got)
		}
	})

	t.Run("steady_state_up_does_not_enable_unowned_companions", func(t *testing.T) {
		dir := t.TempDir()
		ledger := hoststate.NewHAProxyDrainLedger(dir)
		s1 := newAPIStub(t)
		s2 := newAPIStub(t)
		s1.set(300, 300)
		s2.set(300, 300)
		ha := newFakeHAProxy(t, [2]string{"hub1", s1.addr()}, [2]string{"hub2", s2.addr()})

		p, err := New(Config{
			SocketPath:        ha.sockPath,
			BackendName:       "kube_apiserver",
			CompanionBackends: []string{"konn_back"},
			WatchdogStateDir:  dir,
			DrainLedger:       ledger,
			Mode:              ModeEnforce,
			FailCycles:        1,
			FrozenCycles:      1,
			RecoverCycles:     1,
			GapMin:            10,
			HTTPClient:        s1.srv.Client(),
			TokenFile:         "",
			GuardSrc:          NewGuardReloader(t.TempDir()+"/absent.conf", GuardDefaults{}),
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}

		for range 3 {
			p.Cycle(context.Background())
		}
		if hasCmd(ha.commands(), "enable server konn_back/hub1") {
			t.Fatalf("steady-state b.up() enabled unowned companion konn_back/hub1: %v", ha.commands())
		}
	})

	t.Run("external_owner_hold_log_edge_latched", func(t *testing.T) {
		buf := captureSlog(t)
		dir := t.TempDir()
		ledger := hoststate.NewHAProxyDrainLedger(dir)
		s1 := newAPIStub(t)
		s2 := newAPIStub(t)
		ha := newFakeHAProxy(t, [2]string{"hub1", s1.addr()}, [2]string{"hub2", s2.addr()})
		p, err := New(Config{
			SocketPath:        ha.sockPath,
			BackendName:       "kube_apiserver",
			CompanionBackends: []string{"konn_back"},
			WatchdogStateDir:  dir,
			DrainLedger:       ledger,
			Mode:              ModeEnforce,
			FailCycles:        1,
			FrozenCycles:      1,
			RecoverCycles:     1,
			GapMin:            10,
			HTTPClient:        s1.srv.Client(),
			TokenFile:         "",
			GuardSrc:          NewGuardReloader(t.TempDir()+"/absent.conf", GuardDefaults{}),
		}, prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}

		// ccm_lease_loss holds primary MAINT across 5 healthy apiprober cycles.
		if err := ledger.EnterFrom("kube_apiserver", "hub1", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
			t.Fatal(err)
		}
		ha.mu.Lock()
		ha.disabled["hub1"] = true
		ha.mu.Unlock()
		s1.set(300, 300)
		s2.set(300, 300)

		for range 5 {
			p.Cycle(context.Background())
		}
		if hasCmd(ha.commands(), "enable server konn_back/hub1") {
			t.Fatalf("M-24: enabled unowned companion while ccm_lease_loss holds primary: %v", ha.commands())
		}
		holdCount := strings.Count(buf.String(), "holding HAProxy server in MAINT")
		if holdCount != 1 {
			t.Fatalf("M-24: hold log count=%d want 1 (edge-latched across 5 cycles)\nlogs:\n%s", holdCount, buf.String())
		}
	})
}

// P2: When both apiprober and a foreign owner (ccm_lease_loss) drained primary
// and companion backends, and apiprober recovers while the foreign owner still
// holds primary, tryArbitratedEnable must release apiprober's companion ledger
// claims (without enabling companions in HAProxy) so the foreign owner is not
// blocked from re-enabling companions when it later recovers.
func TestDrainArbitrationReleasesCompanionClaimsWhenPrimaryHeldByForeignOwner(t *testing.T) {
	dir := t.TempDir()
	ledger := hoststate.NewHAProxyDrainLedger(dir)
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)

	p, err := New(Config{
		SocketPath:        ha.sockPath,
		BackendName:       "kube_apiserver",
		CompanionBackends: []string{"konn_back"},
		WatchdogStateDir:  dir,
		DrainLedger:       ledger,
		Mode:              ModeEnforce,
		FailCycles:        1,
		FrozenCycles:      1,
		RecoverCycles:     1,
		GapMin:            10,
		HTTPClient:        bad.srv.Client(),
		TokenFile:         "",
		GuardSrc:          NewGuardReloader(t.TempDir()+"/absent.conf", GuardDefaults{}),
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	// apiprober drains primary + companion on hub1.
	bad.set(100, 200)
	good.set(100, 100)
	p.Cycle(context.Background())

	// ccm_lease_loss also claims both primary and companion on hub1.
	if err := ledger.EnterFrom("kube_apiserver", "hub1", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatal(err)
	}
	if err := ledger.EnterFrom("konn_back", "hub1", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatal(err)
	}

	// hub1 recovers for apiprober while ccm_lease_loss still holds primary.
	bad.set(300, 300)
	good.set(300, 300)
	before := len(ha.commands())
	p.Cycle(context.Background())
	newCmds := ha.commands()[before:]

	// Must NOT enable primary or companion in HAProxy while foreign owner holds primary.
	if hasCmd(newCmds, "enable server kube_apiserver/hub1") || hasCmd(newCmds, "enable server konn_back/hub1") {
		t.Fatalf("unexpected enable while ccm_lease_loss holds primary: cmds=%v", newCmds)
	}
	// Both primary AND companion ledger claims for apiprober must be released.
	if got := ledger.Owners("kube_apiserver", "hub1"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("primary owners=%v want [ccm_lease_loss]", got)
	}
	if got := ledger.Owners("konn_back", "hub1"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("companion owners=%v want [ccm_lease_loss] (apiprober claim not released)", got)
	}

	// Now ccm_lease_loss recovers and calls ArbitrateEnable on companion: must succeed with 0 remaining owners!
	compEnabled := false
	res, err := ledger.ArbitrateEnable("konn_back", "hub1", hoststate.HAProxyOwnerCCMLeaseLoss, func() (bool, error) {
		compEnabled = true
		return true, nil
	})
	if err != nil || !res.Enabled || !compEnabled || len(res.RemainingOwners) != 0 {
		t.Fatalf("ccm_lease_loss companion enable blocked: res=%+v compEnabled=%v err=%v", res, compEnabled, err)
	}
}

func TestDrainArbitrationPrimaryHeldForeignDoesNotOrphanSoleOwnedCompanion(t *testing.T) {
	dir := t.TempDir()
	ledger := hoststate.NewHAProxyDrainLedger(dir)
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	p, err := New(Config{
		SocketPath:        ha.sockPath,
		BackendName:       "kube_apiserver",
		CompanionBackends: []string{"konn_back", "join_back"},
		WatchdogStateDir:  dir,
		DrainLedger:       ledger,
		Mode:              ModeEnforce,
		FailCycles:        1,
		FrozenCycles:      1,
		RecoverCycles:     1,
		GapMin:            10,
		HTTPClient:        bad.srv.Client(),
		TokenFile:         "",
		GuardSrc:          NewGuardReloader(t.TempDir()+"/absent.conf", GuardDefaults{}),
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	// apiprober drains primary + both companions.
	bad.set(100, 200)
	good.set(100, 100)
	p.Cycle(context.Background())

	// Foreign owner holds primary + konn_back, but did NOT drain join_back.
	if err := ledger.EnterFrom("kube_apiserver", "hub1", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatal(err)
	}
	if err := ledger.EnterFrom("konn_back", "hub1", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatal(err)
	}

	// hub1 recovers for apiprober while primary is still held by ccm_lease_loss.
	bad.set(300, 300)
	good.set(300, 300)
	p.Cycle(context.Background())

	// Shared companion konn_back releases apiprober's claim so foreign owner isn't blocked.
	if got := ledger.Owners("konn_back", "hub1"); !slices.Equal(got, []string{hoststate.HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("shared companion owners=%v want [ccm_lease_loss]", got)
	}
	// Sole-owned companion join_back MUST keep apiprober's claim so it isn't orphaned in MAINT.
	if got := ledger.Owners("join_back", "hub1"); !slices.Equal(got, []string{hoststate.HAProxyOwnerAPIProber}) {
		t.Fatalf("sole-owned companion orphaned: owners=%v want [apiprober]", got)
	}
}
