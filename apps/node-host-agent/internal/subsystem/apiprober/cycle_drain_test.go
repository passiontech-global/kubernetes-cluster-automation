package apiprober

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
)

func countCmd(cmds []string, want string) int {
	n := 0
	for _, c := range cmds {
		if c == want {
			n++
		}
	}
	return n
}

func TestReApplyDisableAfterHAProxyRestart(t *testing.T) {
	// HAProxy restart forgets runtime disables — a backend we marked
	// drained that shows UP again in `show stat` must get the disable
	// re-applied, not be treated as newly stale.
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	p := fixture(t, ha, ModeEnforce, nil)

	bad.set(100, 200)
	good.set(50, 50)
	for i := 0; i < 3; i++ {
		p.Cycle(context.Background())
	}
	if countCmd(ha.commands(), "disable server kube_apiserver/hub1") != 1 {
		t.Fatalf("expected 1 disable, cmds=%v", ha.commands())
	}

	// Simulate the restart: HAProxy reports hub1 UP again while the
	// prober's in-memory drained flag persists.
	ha.mu.Lock()
	ha.disabled["hub1"] = false
	ha.mu.Unlock()
	p.Cycle(context.Background())

	if got := countCmd(ha.commands(), "disable server kube_apiserver/hub1"); got != 2 {
		t.Fatalf("re-applied disable count=%d want 2, cmds=%v", got, ha.commands())
	}
}

func TestEnableFailureKeepsDrained(t *testing.T) {
	// If `enable server` is rejected on the socket, the backend must
	// stay marked drained — clearing the flag would forget the wedge.
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	p := fixture(t, ha, ModeEnforce, nil)

	bad.set(100, 200)
	good.set(50, 50)
	for i := 0; i < 3; i++ {
		p.Cycle(context.Background())
	}
	if !p.states["hub1"].drained {
		t.Fatal("hub1 not marked drained after wedge")
	}

	ha.mu.Lock()
	ha.failReply = map[string]string{"enable server": "No such server\n"}
	ha.mu.Unlock()
	for i := 0; i < 4; i++ { // >= RecoverCycles
		bad.set(300+int64(i), 300)
		p.Cycle(context.Background())
	}

	if !hasCmd(ha.commands(), "enable server kube_apiserver/hub1") {
		t.Fatalf("enable was never attempted, cmds=%v", ha.commands())
	}
	if !p.states["hub1"].drained {
		t.Fatal("drained flag cleared despite failed enable")
	}
	if got := promtest.ToFloat64(p.actions.WithLabelValues("hub1", "enable")); got != 0 {
		t.Fatalf("actions enable=%v want 0 (all enables failed)", got)
	}
	if got := promtest.ToFloat64(p.enabled.WithLabelValues("hub1")); got != 0 {
		t.Fatalf("enabled{hub1}=%v want 0", got)
	}
}

func TestExternalMaintBackendRecoversToEnable(t *testing.T) {
	// Backend found already MAINT (manual drain or agent restart lost
	// the drained flag): fresh probes still accumulate ok-cycles and
	// re-enable it after RecoverCycles.
	fresh1 := newAPIStub(t)
	fresh2 := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", fresh1.addr()},
		[2]string{"hub2", fresh2.addr()},
	)
	ha.disabled["hub1"] = true // externally drained → MAINT in show stat
	p := fixture(t, ha, ModeEnforce, nil)

	fresh1.set(50, 50)
	fresh2.set(60, 60)
	for i := 0; i < 3; i++ { // RecoverCycles
		p.Cycle(context.Background())
	}

	if !hasCmd(ha.commands(), "enable server kube_apiserver/hub1") {
		t.Fatalf("no enable for MAINT backend, cmds=%v", ha.commands())
	}
	if got := promtest.ToFloat64(p.actions.WithLabelValues("hub1", "enable")); got != 1 {
		t.Fatalf("actions enable=%v want 1", got)
	}
}

func TestVIPKeptWhenNoFreshController(t *testing.T) {
	// sig14b least-bad: a wedged sole controller must NOT drag the VIP
	// down — with fresh==0 the VIP is the only remaining path.
	ctrl := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"api_datahub_ctrl", ctrl.addr()},
		[2]string{"api_datahub_lb", "127.0.0.1:1"},
	)
	p := fixture(t, ha, ModeEnforce, nil)

	ctrl.set(100, 200) // frozen wedge
	for i := 0; i < 3; i++ {
		p.Cycle(context.Background())
	}

	if hasCmd(ha.commands(), "disable server kube_apiserver/api_datahub_lb") {
		t.Fatalf("VIP disabled with no fresh controller: %v", ha.commands())
	}
	if got := promtest.ToFloat64(p.enabled.WithLabelValues("api_datahub_lb")); got != 1 {
		t.Fatalf("enabled{api_datahub_lb}=%v want 1 (least-bad)", got)
	}
}

func TestVIPMaintReEnabledWhenControllersHealthy(t *testing.T) {
	// A VIP found in MAINT while all direct controllers are healthy
	// gets re-enabled — same reconcile path as external drains.
	ctrl := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"api_datahub_ctrl", ctrl.addr()},
		[2]string{"api_datahub_lb", "127.0.0.1:1"},
	)
	ha.disabled["api_datahub_lb"] = true
	p := fixture(t, ha, ModeEnforce, nil)

	ctrl.set(50, 50)
	p.Cycle(context.Background())

	if !hasCmd(ha.commands(), "enable server kube_apiserver/api_datahub_lb") {
		t.Fatalf("no enable for healthy VIP, cmds=%v", ha.commands())
	}
}

// H-11: when a direct controller is drained and the VIP is disabled, a
// probe-side auth/TLS fault (401) drops usablePrimaryFresh to 0. syncVIP MUST
// hold the VIP's drained state rather than triggering the "least-bad"
// re-enable back onto the known-wedged controller.
func TestVIPHeldDrainedOnProbeSideError(t *testing.T) {
	wedged := newAPIStub(t)
	healthy := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"ctrl1", wedged.addr()},
		[2]string{"ctrl2", healthy.addr()},
		[2]string{"api_lb", "127.0.0.1:1"},
	)
	p := fixture(t, ha, ModeEnforce, nil)

	// Phase 1: ctrl1 wedges (frozen), ctrl2 is fresh -> ctrl1 drained, api_lb disabled.
	wedged.set(100, 200)
	healthy.set(50, 50)
	for range 3 {
		p.Cycle(context.Background())
	}
	if !p.states["ctrl1"].drained || !p.states["api_lb"].drained {
		t.Fatalf("expected ctrl1 and api_lb drained: ctrl1=%v api_lb=%v",
			p.states["ctrl1"].drained, p.states["api_lb"].drained)
	}
	if got := promtest.ToFloat64(p.enabled.WithLabelValues("api_lb")); got != 0 {
		t.Fatalf("enabled{api_lb}=%v want 0 after VIP disable", got)
	}

	// Phase 2: probe-side 401 fault on both controllers -> usablePrimaryFresh == 0,
	// probeErrPrimary == 2. VIP MUST stay drained (no enable server api_lb).
	wedged.setStatus(http.StatusUnauthorized, http.StatusUnauthorized)
	healthy.setStatus(http.StatusUnauthorized, http.StatusUnauthorized)
	for range 3 {
		p.Cycle(context.Background())
	}
	if hasCmd(ha.commands(), "enable server kube_apiserver/api_lb") {
		t.Fatalf("VIP re-enabled onto wedged controller during probe-side 401: cmds=%v", ha.commands())
	}
	if !p.states["api_lb"].drained {
		t.Fatal("api_lb drained state cleared during probe-side 401")
	}
	if got := promtest.ToFloat64(p.enabled.WithLabelValues("api_lb")); got != 0 {
		t.Fatalf("enabled{api_lb}=%v want 0 while held on probeErr", got)
	}

	// Phase 3: probe credential recovers, ctrl2 ALSO returns apiserver 503 ->
	// probeErrPrimary == 0, usablePrimaryFresh == 0 -> genuine least-bad re-enables VIP.
	wedged.setStatus(0, 0)
	healthy.setStatus(http.StatusServiceUnavailable, http.StatusServiceUnavailable)
	p.Cycle(context.Background())
	if !hasCmd(ha.commands(), "enable server kube_apiserver/api_lb") {
		t.Fatalf("genuine least-bad did not re-enable VIP when probeErrPrimary==0: cmds=%v", ha.commands())
	}
	if p.states["api_lb"].drained {
		t.Fatal("api_lb stayed drained on genuine least-bad")
	}
}

func TestCycleReturnsOnCancelledCtx(t *testing.T) {
	// Discover succeeds, then the backend loop bails on ctx.Err() —
	// the per-backend check, not a discover failure. Cancel ctx when
	// discover's admin socket conn closes so socketCmd observes a live
	// ctx while probeBackends observes a cancelled ctx.
	ha := newFakeHAProxy(t, [2]string{"hub1", "127.0.0.1:1"})
	p := fixture(t, ha, ModeDryRun, nil)
	ctx, cancel := context.WithCancel(context.Background())
	baseDial := pipeDial(ha.statCSV())
	p.cfg.DialSocket = func(dctx context.Context, path string) (net.Conn, error) {
		nc, err := baseDial(dctx, path)
		if err != nil {
			return nil, err
		}
		return &cancelOnCloseConn{Conn: nc, cancel: cancel}, nil
	}

	p.Cycle(ctx)

	if got := promtest.ToFloat64(p.cycles.WithLabelValues("ok")); got != 1 {
		t.Fatalf("cycles ok=%v want 1 (discover completed)", got)
	}
}

type cancelOnCloseConn struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *cancelOnCloseConn) Close() error {
	err := c.Conn.Close()
	c.cancel()
	return err
}

func TestDryRunEnableOnRecovery(t *testing.T) {
	// Dry-run recovery: a MAINT backend with RecoverCycles fresh
	// probes logs "would enable" without touching the socket.
	fresh1 := newAPIStub(t)
	fresh2 := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", fresh1.addr()},
		[2]string{"hub2", fresh2.addr()},
	)
	ha.disabled["hub1"] = true // externally drained
	p := fixture(t, ha, ModeDryRun, nil)

	fresh1.set(50, 50)
	fresh2.set(60, 60)
	for i := 0; i < 3; i++ { // RecoverCycles
		p.Cycle(context.Background())
	}

	if got := promtest.ToFloat64(p.actions.WithLabelValues("hub1", "dryrun_enable")); got < 1 {
		t.Fatalf("dryrun_enable=%v want >=1", got)
	}
	for _, c := range ha.commands() {
		if !strings.HasPrefix(c, "show stat") {
			t.Fatalf("dry-run issued socket action: %v", ha.commands())
		}
	}
}

func TestEnableAfterHAProxyRestartCountsFresh(t *testing.T) {
	// Backend we drained shows UP again (HAProxy restart forgot the
	// disable) AND its probes recover: the successful enable path
	// counts the backend fresh again.
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	p := fixture(t, ha, ModeEnforce, nil)

	bad.set(100, 200)
	good.set(50, 50)
	for i := 0; i < 3; i++ {
		p.Cycle(context.Background())
	}
	if !p.states["hub1"].drained {
		t.Fatal("hub1 not drained after wedge")
	}

	// HAProxy restart forgets the runtime disable → hub1 reports UP
	// again; its probes recover at the same time.
	ha.mu.Lock()
	ha.disabled["hub1"] = false
	ha.mu.Unlock()
	for i := 0; i < 3; i++ {
		bad.set(300+int64(i), 300)
		p.Cycle(context.Background())
	}

	if got := promtest.ToFloat64(p.actions.WithLabelValues("hub1", "enable")); got != 1 {
		t.Fatalf("actions enable=%v want 1", got)
	}
	if p.states["hub1"].drained {
		t.Fatal("drained flag still set after successful enable")
	}
}

func TestDrainDisableFailureLeavesUndrained(t *testing.T) {
	// A wedged backend whose `disable server` is rejected stays
	// un-drained — the guard must not record an action that never
	// happened.
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	ha.failReply = map[string]string{"disable server": "socket read only\n"}
	p := fixture(t, ha, ModeEnforce, nil)

	bad.set(100, 200)
	good.set(50, 50)
	for i := 0; i < 3; i++ {
		p.Cycle(context.Background())
	}

	if !hasCmd(ha.commands(), "disable server kube_apiserver/hub1") {
		t.Fatalf("disable never attempted, cmds=%v", ha.commands())
	}
	if p.states["hub1"].drained {
		t.Fatal("drained flag set despite failed disable")
	}
	if got := promtest.ToFloat64(p.actions.WithLabelValues("hub1", "disable")); got != 0 {
		t.Fatalf("actions disable=%v want 0 (all disables failed)", got)
	}
}

func TestReApplyDisableFailure(t *testing.T) {
	// Drained backend shows UP again after a HAProxy restart while
	// still wedged → re-apply is attempted; when the socket rejects
	// it, the error branch is taken and drained stays set.
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	p := fixture(t, ha, ModeEnforce, nil)

	bad.set(100, 200)
	good.set(50, 50)
	for i := 0; i < 3; i++ {
		p.Cycle(context.Background())
	}
	if countCmd(ha.commands(), "disable server kube_apiserver/hub1") != 1 {
		t.Fatalf("expected 1 disable, cmds=%v", ha.commands())
	}

	// HAProxy restart forgets the disable AND the socket now rejects
	// further disables; the backend is still wedged → re-apply fails.
	ha.mu.Lock()
	ha.disabled["hub1"] = false
	ha.failReply = map[string]string{"disable server": "permission denied\n"}
	ha.mu.Unlock()
	p.Cycle(context.Background())

	if got := countCmd(ha.commands(), "disable server kube_apiserver/hub1"); got != 2 {
		t.Fatalf("re-apply attempts=%d want 2, cmds=%v", got, ha.commands())
	}
	if !p.states["hub1"].drained {
		t.Fatal("drained flag cleared despite failed re-apply")
	}
	if got := promtest.ToFloat64(p.actions.WithLabelValues("hub1", "disable")); got != 1 {
		t.Fatalf("actions disable=%v want 1 (re-apply failed)", got)
	}
}

func TestVIPDisableFailureLeavesUPEnabled(t *testing.T) {
	// A wedged controller triggers a VIP disable, but the socket
	// rejects it — the VIP must keep serving (enabled stays 1).
	ctrl1 := newAPIStub(t)
	ctrl2 := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"api_datahub_ctrl", ctrl1.addr()},
		[2]string{"api_datahub_lb", "127.0.0.1:1"},
		[2]string{"api_contabo_ctrl", ctrl2.addr()},
	)
	ha.failReply = map[string]string{"disable server": "permission denied\n"}
	p := fixture(t, ha, ModeEnforce, nil)

	ctrl1.set(500, 500)
	ctrl2.set(100, 3000)
	for i := 0; i < 2; i++ {
		p.Cycle(context.Background())
	}

	if !hasCmd(ha.commands(), "disable server kube_apiserver/api_datahub_lb") {
		t.Fatalf("VIP disable never attempted, cmds=%v", ha.commands())
	}
	if got := promtest.ToFloat64(p.actions.WithLabelValues("api_datahub_lb", "disable")); got != 0 {
		t.Fatalf("VIP actions disable=%v want 0 (disable failed)", got)
	}
	if got := promtest.ToFloat64(p.enabled.WithLabelValues("api_datahub_lb")); got != 1 {
		t.Fatalf("enabled{api_datahub_lb}=%v want 1 (still serving)", got)
	}
	if p.states["api_datahub_lb"].drained {
		t.Fatal("VIP drained flag set despite failed disable")
	}
}

func TestVIPEnableFailure(t *testing.T) {
	// A MAINT VIP with healthy controllers gets an enable attempt;
	// when the socket rejects it the VIP stays MAINT — no action
	// recorded, flag unchanged.
	ctrl := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"api_datahub_ctrl", ctrl.addr()},
		[2]string{"api_datahub_lb", "127.0.0.1:1"},
	)
	ha.disabled["api_datahub_lb"] = true
	ha.failReply = map[string]string{"enable server": "permission denied\n"}
	p := fixture(t, ha, ModeEnforce, nil)

	ctrl.set(50, 50)
	p.Cycle(context.Background())

	if !hasCmd(ha.commands(), "enable server kube_apiserver/api_datahub_lb") {
		t.Fatalf("VIP enable never attempted, cmds=%v", ha.commands())
	}
	if got := promtest.ToFloat64(p.actions.WithLabelValues("api_datahub_lb", "enable")); got != 0 {
		t.Fatalf("VIP actions enable=%v want 0 (enable failed)", got)
	}
	if got := promtest.ToFloat64(p.enabled.WithLabelValues("api_datahub_lb")); got != 0 {
		t.Fatalf("enabled{api_datahub_lb}=%v want 0 (still MAINT)", got)
	}
}

func TestVIPDryRunTransitions(t *testing.T) {
	// Dry-run VIP transitions: wedge → dryrun_disable (which marks
	// drained in memory), recovery → dryrun_enable. No real socket
	// action is ever issued.
	ctrl1 := newAPIStub(t)
	ctrl2 := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"api_datahub_ctrl", ctrl1.addr()},
		[2]string{"api_datahub_lb", "127.0.0.1:1"},
		[2]string{"api_contabo_ctrl", ctrl2.addr()},
	)
	p := fixture(t, ha, ModeDryRun, nil)

	ctrl1.set(500, 500)
	ctrl2.set(100, 3000)
	dir := t.TempDir()
	p.cfg.WatchdogStateDir = dir
	for i := 0; i < 3; i++ {
		p.Cycle(context.Background())
	}
	if got := promtest.ToFloat64(p.actions.WithLabelValues("api_datahub_lb", "dryrun_disable")); got != 1 {
		t.Fatalf("VIP dryrun_disable=%v want 1", got)
	}
	if p.states["api_datahub_lb"].drained {
		t.Fatal("dry-run mutated VIP st.drained=true")
	}
	if got := promtest.ToFloat64(p.enabled.WithLabelValues("api_datahub_lb")); got != 1 {
		t.Fatalf("dry-run VIP enabled gauge=%v want 1", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "apibe-drained-api_datahub_lb")); !os.IsNotExist(err) {
		t.Fatalf("dry-run wrote apibe-drained file (err=%v)", err)
	}

	// Controllers healthy again → the (in-memory) drained VIP is
	// re-enabled in dry-run terms.
	ctrl2.set(500, 500)
	for i := 0; i < 4; i++ { // RecoverCycles=3 for the direct ctrl
		p.Cycle(context.Background())
	}
	if got := promtest.ToFloat64(p.actions.WithLabelValues("api_datahub_lb", "dryrun_enable")); got != 1 {
		t.Fatalf("VIP dryrun_enable=%v want 1", got)
	}
	for _, c := range ha.commands() {
		if !strings.HasPrefix(c, "show stat") {
			t.Fatalf("dry-run issued socket action: %v", ha.commands())
		}
	}
}

func TestReapplyDrainsSkipsVIPOnHAProxyRestart(t *testing.T) {
	// A VIP previously drained while a controller was wedged must NOT be
	// re-disabled by reapplyDrains after HAProxy restarts when controllers
	// are healthy again — syncVIP handles the VIP transition without flapping.
	ctrl1 := newAPIStub(t)
	ctrl2 := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"api_datahub_ctrl1", ctrl1.addr()},
		[2]string{"api_datahub_ctrl2", ctrl2.addr()},
		[2]string{"api_datahub_lb", "127.0.0.1:1"},
	)
	p := fixture(t, ha, ModeEnforce, nil)

	ctrl1.set(500, 500)
	ctrl2.set(100, 3000)
	for range 2 {
		p.Cycle(context.Background())
	}
	if !p.states["api_datahub_lb"].drained {
		t.Fatal("expected VIP to be drained")
	}

	// Simulate controllers already healthy (drained=false) while VIP still
	// carries st.drained=true from the previous cycle and HAProxy restarted
	// (so VIP shows UP in show stat). reapplyDrains must NOT disable the VIP
	// right before syncVIP enables it.
	p.states["api_datahub_ctrl2"].drained = false
	p.states["api_datahub_ctrl2"].qfail = 0
	p.states["api_datahub_ctrl2"].frozen = 0
	p.states["api_datahub_ctrl2"].fail = 0
	ha.mu.Lock()
	ha.disabled["api_datahub_ctrl2"] = false
	ha.disabled["api_datahub_lb"] = false
	ha.mu.Unlock()
	ctrl2.set(500, 500)
	beforeCmds := len(ha.commands())
	p.Cycle(context.Background())

	cmds := ha.commands()[beforeCmds:]
	for _, cmd := range cmds {
		if strings.Contains(cmd, "disable server kube_apiserver/api_datahub_lb") {
			t.Fatalf("reapplyDrains flapped VIP with disable before syncVIP: %v", cmds)
		}
	}
	if !hasCmd(cmds, "enable server kube_apiserver/api_datahub_lb") {
		t.Fatalf("expected syncVIP to enable VIP without disable flap, cmds=%v", cmds)
	}
}

func TestEnableUpdatesStatusAndEnabledGaugeSameCycle(t *testing.T) {
	// Re-enabling a MAINT backend must update b.Status immediately so
	// exportEnabled and primaryFresh do not lag by one cycle.
	fresh1 := newAPIStub(t)
	fresh2 := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", fresh1.addr()},
		[2]string{"hub2", fresh2.addr()},
	)
	ha.disabled["hub1"] = true // MAINT
	p := fixture(t, ha, ModeEnforce, nil)

	fresh1.set(50, 50)
	fresh2.set(60, 60)
	for range 3 { // RecoverCycles=3
		p.Cycle(context.Background())
	}
	if !hasCmd(ha.commands(), "enable server kube_apiserver/hub1") {
		t.Fatalf("expected enable for hub1, cmds=%v", ha.commands())
	}
	if got := promtest.ToFloat64(p.enabled.WithLabelValues("hub1")); got != 1 {
		t.Fatalf("enabled{hub1}=%v want 1 in the same cycle enable succeeded", got)
	}
}

func TestVIPReEnablesWhenOnlyDrainedControllerHasProbeErrAndLiveControllerDies(t *testing.T) {
	// H-11 (S-4): When ctrl1 is already drained and hits a probe-side 401
	// error while ctrl2 (the only non-drained direct controller) genuinely
	// returns 503, probeErrPrimary must NOT count already-drained ctrl1 —
	// syncVIP must perform the genuine least-bad VIP re-enable.
	ctrl1 := newAPIStub(t)
	ctrl2 := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"ctrl1", ctrl1.addr()},
		[2]string{"ctrl2", ctrl2.addr()},
		[2]string{"api_lb", "127.0.0.1:1"},
	)
	p := fixture(t, ha, ModeEnforce, nil)

	// Phase 1: ctrl1 wedges, ctrl2 healthy -> ctrl1 drained, api_lb disabled.
	ctrl1.set(100, 200)
	ctrl2.set(50, 50)
	for range 3 {
		p.Cycle(context.Background())
	}
	if !p.states["ctrl1"].drained || !p.states["api_lb"].drained {
		t.Fatalf("expected ctrl1 and api_lb drained: ctrl1=%v api_lb=%v",
			p.states["ctrl1"].drained, p.states["api_lb"].drained)
	}

	// Phase 2: already-drained ctrl1 returns 401 (probe-side), while live ctrl2
	// genuinely fails with 503 (apiserver-side) -> genuine least-bad re-enables VIP.
	ctrl1.setStatus(http.StatusUnauthorized, http.StatusUnauthorized)
	ctrl2.setStatus(http.StatusServiceUnavailable, http.StatusServiceUnavailable)
	p.Cycle(context.Background())

	if !hasCmd(ha.commands(), "enable server kube_apiserver/api_lb") {
		t.Fatalf("VIP stayed pinned drained despite genuine 503 on only non-drained backend: cmds=%v", ha.commands())
	}
	if p.states["api_lb"].drained {
		t.Fatal("api_lb drained remained true on genuine least-bad")
	}
}

func TestEmergencyUndrainWhenUPCountDropsToZeroAndNoOscillation(t *testing.T) {
	// hub1 is drained by apiprober; hub2 then goes DOWN in HAProxy so
	// HAProxy UP count drops to 0 (<NOSRV>). Even while hub1 is still
	// wedged (not recovering normally), emergencyUndrain immediately
	// re-enables hub1, and on the next cycle fence_skip keeps hub1 UP.
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	p := fixture(t, ha, ModeEnforce, nil)

	bad.set(100, 3000)
	good.set(50, 50)
	for range 2 { // FailCycles=2 -> drained on cycle 2
		p.Cycle(context.Background())
	}
	if !p.states["hub1"].drained || !ha.isDisabled("hub1") {
		t.Fatalf("expected hub1 drained by apiprober; state=%+v disabled=%v", p.states["hub1"], ha.isDisabled("hub1"))
	}

	// hub2 dies in HAProxy (e.g. tcp-check failed -> DOWN).
	ha.mu.Lock()
	ha.statuses["hub2"] = "DOWN"
	ha.mu.Unlock()

	before := len(ha.commands())
	p.Cycle(context.Background())
	cmds := ha.commands()[before:]
	if !hasCmd(cmds, "enable server kube_apiserver/hub1") {
		t.Fatalf("expected emergency enable for hub1 when UP count dropped to 0, cmds=%v", cmds)
	}
	if ha.isDisabled("hub1") || p.states["hub1"].drained {
		t.Fatalf("expected hub1 enabled after emergency un-drain: disabled=%v drained=%v", ha.isDisabled("hub1"), p.states["hub1"].drained)
	}
	if got := promtest.ToFloat64(p.enabled.WithLabelValues("hub1")); got != 1 {
		t.Fatalf("enabled{hub1}=%v want 1 after emergency un-drain", got)
	}

	// Next cycle: hub1 is still wedged and hub2 is still DOWN -> fence skips drain, no oscillation.
	before = len(ha.commands())
	p.Cycle(context.Background())
	cmds = ha.commands()[before:]
	if hasCmd(cmds, "disable server kube_apiserver/hub1") {
		t.Fatalf("emergency un-drain oscillated back into MAINT on next cycle: cmds=%v", cmds)
	}
	if ha.isDisabled("hub1") {
		t.Fatal("hub1 unexpectedly disabled despite last-standing fence")
	}
}

func TestEmergencyUndrainSkipsManualMaintWithoutDrainedFlag(t *testing.T) {
	// Operator manually put hub1 in MAINT (st.drained == false, no ledger).
	// When hub2 is DOWN (0 UP backends), apiprober must NOT touch manual MAINT.
	s1 := newAPIStub(t)
	s2 := newAPIStub(t)
	s1.set(100, 3000)
	s2.set(50, 50)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", s1.addr()},
		[2]string{"hub2", s2.addr()},
	)
	ha.disabled["hub1"] = true
	ha.statuses["hub2"] = "DOWN"
	p := fixture(t, ha, ModeEnforce, nil)

	p.Cycle(context.Background())

	if hasCmd(ha.commands(), "enable server kube_apiserver/hub1") {
		t.Fatalf("emergencyUndrain touched manual MAINT backend without apiprober ownership: cmds=%v", ha.commands())
	}
	if !ha.isDisabled("hub1") {
		t.Fatal("manual MAINT cleared unexpectedly")
	}
}

func TestEmergencyUndrainDryRunDoesNotEnableSocket(t *testing.T) {
	s1 := newAPIStub(t)
	s2 := newAPIStub(t)
	s1.set(100, 3000)
	s2.set(50, 50)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", s1.addr()},
		[2]string{"hub2", s2.addr()},
	)
	ha.disabled["hub1"] = true
	ha.statuses["hub2"] = "DOWN"
	p := fixture(t, ha, ModeDryRun, nil)
	p.stateFor("hub1").drained = true

	p.Cycle(context.Background())

	if hasCmd(ha.commands(), "enable server kube_apiserver/hub1") {
		t.Fatalf("dry-run sent enable command: cmds=%v", ha.commands())
	}
	if got := promtest.ToFloat64(p.actions.WithLabelValues("hub1", "dryrun_enable")); got != 1 {
		t.Fatalf("dryrun_enable=%v want 1", got)
	}
}

func TestEmergencyUndrainRespectsVIPUp(t *testing.T) {
	// ctrl1 drained (MAINT), ctrl2 DOWN, api_lb UP -> HAProxy still has
	// 1 UP server (api_lb), so emergencyUndrain must NOT fire.
	ctrl1 := newAPIStub(t)
	ctrl2 := newAPIStub(t)
	ctrl1.set(100, 3000)
	ctrl2.set(50, 50)
	ha := newFakeHAProxy(t,
		[2]string{"ctrl1", ctrl1.addr()},
		[2]string{"ctrl2", ctrl2.addr()},
		[2]string{"api_lb", "127.0.0.1:1"},
	)
	ha.disabled["ctrl1"] = true
	ha.statuses["ctrl2"] = "DOWN"
	p := fixture(t, ha, ModeEnforce, nil)
	p.stateFor("ctrl1").drained = true

	p.Cycle(context.Background())

	if hasCmd(ha.commands(), "enable server kube_apiserver/ctrl1") {
		t.Fatalf("emergencyUndrain fired while api_lb VIP was UP: cmds=%v", ha.commands())
	}
}

func TestEmergencyUndrainPicksHealthiestCandidate(t *testing.T) {
	// hub1 (wedged, fail streak reached) and hub2 (fresh, ok < RecoverCycles)
	// are both apiprober-drained MAINT while hub3 goes DOWN (UP=0). Only hub2
	// (healthier non-stale) is re-enabled.
	s1 := newAPIStub(t)
	s2 := newAPIStub(t)
	s3 := newAPIStub(t)
	s1.set(100, 3000) // stale (gap=2900 > GapMin=1000)
	s2.set(50, 50)    // fresh (1 < RecoverCycles=3)
	s3.set(50, 50)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", s1.addr()},
		[2]string{"hub2", s2.addr()},
		[2]string{"hub3", s3.addr()},
	)
	ha.disabled["hub1"] = true
	ha.disabled["hub2"] = true
	ha.statuses["hub3"] = "DOWN"
	p := fixture(t, ha, ModeEnforce, nil)
	st1 := p.stateFor("hub1")
	st1.drained = true
	st1.fail = 1 // reaches FailCycles=2 on first probe -> stale
	p.stateFor("hub2").drained = true

	p.Cycle(context.Background())

	if !hasCmd(ha.commands(), "enable server kube_apiserver/hub2") {
		t.Fatalf("expected healthiest candidate hub2 re-enabled: cmds=%v", ha.commands())
	}
	if hasCmd(ha.commands(), "enable server kube_apiserver/hub1") {
		t.Fatalf("expected stale hub1 kept MAINT once hub2 restored UP=1: cmds=%v", ha.commands())
	}
}

// P1 #20: Foreign-MAINT (e.g. ccm_lease_loss) or DOWN primary backends hitting a
// probe-side 401/TLS error must NOT increment probeErrPrimary and hold the VIP
// in MAINT when zero UP direct controllers remain.
func TestVIPReEnablesWhenForeignMaintOrDownPeerHasProbeErr(t *testing.T) {
	for _, peerState := range []string{"MAINT", "DOWN"} {
		t.Run(peerState, func(t *testing.T) {
			ctrl1 := newAPIStub(t)
			ctrl2 := newAPIStub(t)
			ha := newFakeHAProxy(t,
				[2]string{"ctrl1", ctrl1.addr()},
				[2]string{"ctrl2", ctrl2.addr()},
				[2]string{"api_lb", "127.0.0.1:1"},
			)
			p := fixture(t, ha, ModeEnforce, nil)

			// Phase 1: ctrl1 wedges, ctrl2 healthy -> ctrl1 drained, api_lb disabled.
			ctrl1.set(100, 200)
			ctrl2.set(50, 50)
			for range 3 {
				p.Cycle(context.Background())
			}
			if !p.states["ctrl1"].drained || !p.states["api_lb"].drained {
				t.Fatalf("expected ctrl1 and api_lb drained: ctrl1=%v api_lb=%v",
					p.states["ctrl1"].drained, p.states["api_lb"].drained)
			}

			// Phase 2: ctrl2 goes into foreign MAINT or DOWN (not UP, not drained
			// by apiprober) AND hits probe-side 401. Zero UP direct backends exist,
			// so probeErrPrimary must be 0 and syncVIP must re-enable api_lb.
			ha.mu.Lock()
			if peerState == "MAINT" {
				ha.disabled["ctrl2"] = true
			} else {
				ha.statuses["ctrl2"] = "DOWN"
			}
			ha.mu.Unlock()
			ctrl2.setStatus(http.StatusUnauthorized, http.StatusUnauthorized)
			p.Cycle(context.Background())

			if !hasCmd(ha.commands(), "enable server kube_apiserver/api_lb") {
				t.Fatalf("peer=%s with 401 wrongly held VIP in MAINT: cmds=%v", peerState, ha.commands())
			}
			if p.states["api_lb"].drained {
				t.Fatalf("peer=%s: api_lb remained drained", peerState)
			}
		})
	}
}
