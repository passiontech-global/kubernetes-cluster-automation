// feeder_test.go — watchdog feeder loop, the G1..G6 remediate gates, and systemd-timestamp parsing.

package feeder_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/feeder"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

// --- Guard d: feeder + remediate ---

// runFeederSteps drives the feeder for n probe iterations. The real
// loop waits on a hoisted Timer reset at end-of-work — tests step it
// through runFeederOnce-style control: we expose the body via a
// context cancelled after n feeds.
func TestFeederGraceThenFail(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Feeder.Enabled = true
	e.H.Cfg.Feeder.Interval = time.Millisecond
	e.SetProp("k0scontroller.service", "MainPID", "4242")
	e.SetActive("k0scontroller.service", "active")
	// G3 passes: unit started long ago.
	e.SetUnitStart("k0scontroller.service", time.Hour)
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { e.H.Feeder().Run(ctx); close(done) }()
	// Grace period: probe fails but feeder keeps feeding
	// (ever_ok=0). Wait for >=1 notification then inspect.
	deadline := time.After(5 * time.Second)
	for e.NotifN() == 0 {
		select {
		case <-deadline:
			t.Fatal("feeder never fed during startup grace")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if e.NotifN() == 0 || e.NotifAt(0) != "WATCHDOG=1" {
		t.Fatalf("unexpected notify payload: %d", e.NotifN())
	}
	// Let the grace fails run out (8) → remediate triggers: probe
	// still dead → G1 fails → G2 active → G3 passes → G5 fresh
	// budget → G6 restart.
	deadline = time.After(5 * time.Second)
	for e.RstN() == 0 && !strings.Contains(e.LogLines(), "remediate:") {
		select {
		case <-deadline:
			t.Fatal("remediate never ran")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	<-done
}

func remediateLogged(e *env) bool {
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(e.State), "watchdog.log"))
	return strings.Contains(string(b), "remediate:")
}

func TestFeederFailPathRestarts(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Feeder.Enabled = true
	e.H.Cfg.Feeder.Interval = time.Millisecond
	e.SetProp("k0scontroller.service", "MainPID", "4242")
	e.SetActive("k0scontroller.service", "active")
	e.SetUnitStart("k0scontroller.service", time.Hour)
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.H.Feeder().Run(ctx); close(done) }()
	deadline := time.After(5 * time.Second)
	for e.RstN() == 0 {
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatal("remediate did not restart after grace fails")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	<-done
	if e.RstAt(0) != "k0scontroller.service" {
		t.Fatalf("wrong unit restarted: %v", e.RstAt(0))
	}
}

func TestFeederFeedsWhileAlive(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Feeder.Enabled = true
	e.H.Cfg.Feeder.Interval = time.Millisecond
	e.SetProp("k0scontroller.service", "MainPID", "4242")
	e.SetActive("k0scontroller.service", "active")
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = true

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.H.Feeder().Run(ctx); close(done) }()
	deadline := time.After(5 * time.Second)
	for e.NotifN() < 3 {
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatalf("feeder starved: %d", e.NotifN())
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	<-done
	if e.RstN() != 0 {
		t.Fatal("restart triggered while apiserver alive")
	}
}

func TestRemediateG1PassNoRestart(t *testing.T) {
	e := fixture(t)
	e.SetActive("k0scontroller.service", "active")
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = true // re-probe says alive
	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 0 {
		t.Fatal("G1 false-alarm still restarted")
	}
}

func TestRemediateG5RateLimited(t *testing.T) {
	e := fixture(t)
	e.SetActive("k0scontroller.service", "active")
	e.SetUnitStart("k0scontroller.service", time.Hour)
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
	// Fresh budget: last restart just now — on the SHARED
	// k0scontroller budget file, the same one sig13/cp-freeze/pki
	// spend, so a controller restart by any check cools this
	// remediate.
	h := e.H
	h.State.WriteEpochFile(filepath.Join(e.State, cdeps.FileRateRestart),
		h.Cfg.Clock.Now().Unix())
	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 0 {
		t.Fatal("G5 rate-limit bypassed")
	}
}

func TestPeerAPIServerCRLF(t *testing.T) {
	e := fixture(t)
	// A CRLF peer file must not leave '\r' glued to the URL — the
	// peer probe against the garbage URL always read dead.
	testutil.WriteFile(t, e.H.Cfg.Feeder.RemediatePeerFile,
		"PEER_APISERVER=\"https://10.0.0.2:6443\"\r\n")
	if got := e.H.Feeder().PeerAPIServer(); got != "https://10.0.0.2:6443" {
		t.Fatalf("peerAPIServer=%q want https://10.0.0.2:6443", got)
	}
}

func TestParseSystemdTimestampZones(t *testing.T) {
	// A Local-known abbrev resolves exactly — the normal same-host
	// case: the zone systemd stamped IS the agent's zone (whatever
	// the test host's TZ is).
	want := time.Date(2026, 1, 5, 10, 0, 0, 0, time.Local)
	got, err := feeder.ParseSystemdTimestamp(want.Format(feeder.SystemdTimestampLayout))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(want) {
		t.Fatalf("local-abbrev parse=%v want %v", got, want)
	}

	// A foreign abbrev must NOT leak Go's fabricated zero-offset
	// zone: "XXX" is no Local zone and no IANA zone either, so the
	// UTC fallback applies — the wall fields read as UTC under an
	// honest UTC location (the documented bounded residual error).
	got, err = feeder.ParseSystemdTimestamp("Mon 2026-01-05 10:00:00 XXX")
	if err != nil {
		t.Fatal(err)
	}
	if got.Location() != time.UTC {
		t.Fatalf("fabricated zone leaked: location=%v want UTC", got.Location())
	}
	if !got.Equal(time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("UTC fallback instant=%v want 10:00Z", got)
	}

	// A foreign-but-real zone name recovers the offset fabrication
	// would drop: "CET" exists in the tz database, so 10:00 CET
	// parses as 09:00Z even on a TZ=UTC agent.
	if _, err := time.LoadLocation("CET"); err != nil {
		t.Skip("no tzdata — IANA-name fallback untestable")
	}
	got, err = feeder.ParseSystemdTimestamp("Mon 2026-01-05 10:00:00 CET")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("CET parse=%v want 09:00Z", got)
	}
}

func TestRemediateMarksBudgetBeforeRestart(t *testing.T) {
	e := fixture(t)
	e.SetActive("k0scontroller.service", "active")
	e.SetUnitStart("k0scontroller.service", time.Hour)
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
	// The restart exec asserts the G5 budget file ALREADY exists when
	// the restart runs — a mid-restart kill must not leave it unspent.
	// HostExecFn is the one exec seam now: intercept the restart argv,
	// delegate everything else to the fixture dispatch.
	e.H.Cfg.HostExecFn = func(ctx context.Context, combined bool,
		budget time.Duration, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) >= 2 && args[0] == "restart" {
			if _, err := os.Stat(filepath.Join(e.State, cdeps.FileRateRestart)); err != nil {
				t.Errorf("G5 budget not marked before restart: %v", err)
			}
			e.Mu.Lock()
			defer e.Mu.Unlock()
			e.Rst = append(e.Rst, args[1])
			return "", nil
		}
		return e.HostExec(ctx, combined, budget, name, args...)
	}
	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 1 {
		t.Fatal("restart did not run")
	}
}

func TestRemediateSpendsSharedBudgetFile(t *testing.T) {
	e := fixture(t)
	e.SetActive("k0scontroller.service", "active")
	e.SetUnitStart("k0scontroller.service", time.Hour)
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
	// The shared budget file must land under WatchdogStateDir — the
	// same file the sig13/cp-freeze/pki checks read — so a remediate
	// restart cools every other k0scontroller restart path.
	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 1 {
		t.Fatal("restart did not run")
	}
	if _, err := os.Stat(filepath.Join(e.State, cdeps.FileRateRestart)); err != nil {
		t.Fatal("shared budget file not written into WatchdogStateDir")
	}
}

// --- Uncovered-path guards: Run loop branches ---

func TestFeederRunReturnsWhenMainPIDNeverAppears(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Feeder.Enabled = true
	e.H.Cfg.Feeder.Interval = time.Millisecond
	// No Props["k0scontroller.service:MainPID"] — every systemctl
	// show errors, so waitMainPID keeps polling (unitProp error
	// parity: a transient systemctl failure is never a MainPID).

	// A pre-cancelled context returns without a single notify — the
	// shell's exit-0 retry loop folded into the ctx check.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.H.Feeder().Run(ctx)
	if e.NotifN() != 0 || e.RstN() != 0 {
		t.Fatalf("acted with no MainPID: notif=%d rst=%d", e.NotifN(), e.RstN())
	}

	// A live context polls until cancellation: the interval timer
	// re-arms between polls and ctx.Done cuts the wait short.
	var polls atomic.Int32
	polledTwice := make(chan struct{})
	origExec := e.H.Cfg.HostExecFn
	e.H.Cfg.HostExecFn = func(ctx context.Context, combined bool,
		budget time.Duration, name string, args ...string) (string, error) {
		if polls.Add(1) == 2 {
			close(polledTwice)
		}
		return origExec(ctx, combined, budget, name, args...)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.H.Feeder().Run(ctx2); close(done) }()
	select {
	case <-polledTwice:
	case <-time.After(5 * time.Second):
		t.Fatal("feeder did not poll while MainPID unreadable")
	}
	cancel2()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel while MainPID unreadable")
	}
	if e.NotifN() != 0 {
		t.Fatalf("fed while MainPID unreadable: %d", e.NotifN())
	}
}

func TestFeederMainPIDDriftReArmsGrace(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Feeder.Enabled = true
	e.H.Cfg.Feeder.Interval = time.Millisecond
	e.SetActive("k0scontroller.service", "active")
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = true

	// The tracked MainPID flips mid-run — the instance we watched
	// ended (PartOf restart parity). The show answers come from a
	// counting stub so the flip needs no map write racing the loop.
	var shows atomic.Int64
	e.H.Cfg.HostExecFn = func(ctx context.Context, combined bool,
		budget time.Duration, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) >= 4 && args[0] == "show" && args[3] == "MainPID" {
			pid := "4242"
			if shows.Add(1) > 5 {
				pid = "5555"
			}
			return pid, nil
		}
		return e.HostExec(ctx, combined, budget, name, args...)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { e.H.Feeder().Run(ctx); close(done) }()
	deadline := time.After(5 * time.Second)
	for e.CountLogLines("instance ended") == 0 {
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatal("MainPID drift never logged")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	<-done
	if e.RstN() != 0 {
		t.Fatal("instance change triggered a restart")
	}
	// Re-armed grace: feeding continues on the new instance.
	if e.NotifN() == 0 {
		t.Fatal("feeding stopped after instance re-arm")
	}
}

func TestFeederNotifyFailRunsRemediate(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Feeder.Enabled = true
	e.H.Cfg.Feeder.Interval = time.Millisecond
	e.SetProp("k0scontroller.service", "MainPID", "4242")
	e.SetActive("k0scontroller.service", "active")
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = true
	// sd_notify fails every time — loud death: the failure path runs
	// inline instead of masking the watchdog timeout.
	e.H.Cfg.NotifyFn = func(string) error { return errors.New("notify socket gone") }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { e.H.Feeder().Run(ctx); close(done) }()
	deadline := time.After(5 * time.Second)
	for e.CountLogLines("sd_notify FAIL") == 0 {
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatal("notify failure never logged")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	<-done
	if e.RstN() != 0 {
		t.Fatal("restart ran although the apiserver answers (G1 false alarm)")
	}
	if e.CountLogLines("remediate:") == 0 {
		t.Fatal("remediation gates did not run on notify failure")
	}
}

// L-17: NotifyFn error must set Feeding gauge to 0 immediately even when
// RunRemediate exits early at Gate G1 (apiserver alive).
func TestFeederNotifyFailClearsFeedingGaugeOnG1Exit(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Feeder.Enabled = true
	e.H.Cfg.Feeder.Interval = 5 * time.Millisecond
	e.SetProp("k0scontroller.service", "MainPID", "4242")
	e.SetActive("k0scontroller.service", "active")
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = true

	var notifyCalls atomic.Int32
	failedNotified := make(chan struct{})
	e.H.Cfg.NotifyFn = func(string) error {
		if notifyCalls.Add(1) == 1 {
			return nil
		}
		select {
		case <-failedNotified:
		default:
			close(failedNotified)
		}
		return errors.New("notify socket gone")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { e.H.Feeder().Run(ctx); close(done) }()

	select {
	case <-failedNotified:
	case <-time.After(5 * time.Second):
		cancel()
		<-done
		t.Fatal("timed out waiting for notify failure")
	}
	// Wait briefly for RunRemediate G1 pass to complete, then cancel while
	// still on the same iteration or check Feeding == 0.
	deadline := time.After(5 * time.Second)
	for e.CountLogLines("G1 PASS:") == 0 {
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatal("G1 PASS never logged")
		case <-time.After(2 * time.Millisecond):
		}
	}
	if got := promtest.ToFloat64(e.H.Feeding); got != 0 {
		cancel()
		<-done
		t.Fatalf("L-17: Feeding gauge = %v after NotifyFn error + G1 exit, want 0", got)
	}
	cancel()
	<-done
}

// --- Uncovered-path guards: remediate gates ---

func TestRemediateG2UnitNotActive(t *testing.T) {
	e := fixture(t)
	e.SetActive("k0scontroller.service", "inactive")
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 0 {
		t.Fatal("restarted although the unit is already being restarted")
	}
	if e.CountLogLines("G2 PASS") == 0 {
		t.Fatal("G2 gate did not stop the restart")
	}
}

func TestRemediateG3UnreadableTimestamp(t *testing.T) {
	e := fixture(t)
	e.SetActive("k0scontroller.service", "active")
	e.SetProp("k0scontroller.service", "ActiveEnterTimestamp", "n/a")
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 0 {
		t.Fatal("restarted blind on an unreadable ActiveEnterTimestamp")
	}
	if e.CountLogLines("G3 PASS: unreadable") == 0 {
		t.Fatal("unreadable timestamp did not stop the restart")
	}
}

func TestRemediateG3FreshStartGrace(t *testing.T) {
	e := fixture(t)
	e.SetActive("k0scontroller.service", "active")
	// 10s old, well inside the 90s WDREM_FRESH_GRACE_S grace.
	e.SetUnitStart("k0scontroller.service", 10*time.Second)
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 0 {
		t.Fatal("restarted during the fresh-start grace")
	}
	if e.CountLogLines("started 10s ago") == 0 {
		t.Fatal("fresh-start grace did not stop the restart")
	}
}

func TestRemediateG4PeerAliveRestarts(t *testing.T) {
	e := fixture(t)
	peer := "https://10.0.0.2:6443"
	testutil.WriteFile(t, e.H.Cfg.Feeder.RemediatePeerFile,
		"PEER_APISERVER=\""+peer+"\"\n")
	e.SetActive("k0scontroller.service", "active")
	e.SetUnitStart("k0scontroller.service", time.Hour)
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
	e.Alive[peer] = true
	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 1 {
		t.Fatal("peer fence blocked the restart (G4 is WARN-only)")
	}
	if e.CountLogLines("G4: peer") == 0 {
		t.Fatal("peer-alive fence not logged")
	}
}

func TestRemediateG4PeerDeadWarnsAndRestarts(t *testing.T) {
	e := fixture(t)
	peer := "https://10.0.0.2:6443"
	testutil.WriteFile(t, e.H.Cfg.Feeder.RemediatePeerFile,
		"PEER_APISERVER=\""+peer+"\"\n")
	e.SetActive("k0scontroller.service", "active")
	e.SetUnitStart("k0scontroller.service", time.Hour)
	// Both apiservers dead — warn, then restart the local one anyway
	// (a dead local apiserver is not made worse by restarting it).
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
	e.Alive[peer] = false
	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 1 {
		t.Fatal("dead peer blocked the restart")
	}
	if e.CountLogLines("G4 WARNING") == 0 {
		t.Fatal("dead-peer warning not logged")
	}
}

func TestRemediateUnwritableBudgetDirStillRestarts(t *testing.T) {
	e := fixture(t)
	e.SetActive("k0scontroller.service", "active")
	e.SetUnitStart("k0scontroller.service", time.Hour)
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
	// WatchdogStateDir occupied by a regular file — the budget's
	// disk write fails (ENOTDIR) but the Store's RAM lastSpent
	// mirror still consumes the budget, so the restart proceeds
	// instead of storming or dying blind (ENOSPC/EROFS parity).
	if err := os.RemoveAll(e.State); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, e.State, "not a dir")
	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 1 {
		t.Fatal("restart blocked by unwritable budget dir")
	}
	// The RAM mirror must still hold the budget: an immediate
	// second remediate is rate-limited even though no file landed.
	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 1 {
		t.Fatal("RAM-mirror budget did not rate-limit the second remediate")
	}
}

func TestRemediateG6RestartFailSpendsBudget(t *testing.T) {
	e := fixture(t)
	e.SetActive("k0scontroller.service", "active")
	e.SetUnitStart("k0scontroller.service", time.Hour)
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
	// The restart exec fails after the gates — the budget was spent
	// BEFORE the restart call (shell stamp-on-success parity fix), so
	// a second remediate inside the window stays rate-limited.
	e.H.Cfg.HostExecFn = func(ctx context.Context, combined bool,
		budget time.Duration, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) >= 2 && args[0] == "restart" {
			return "", errors.New("systemctl: restart job failed")
		}
		return e.HostExec(ctx, combined, budget, name, args...)
	}
	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 0 {
		t.Fatal("restart recorded although systemctl failed")
	}
	if _, err := os.Stat(filepath.Join(e.State, cdeps.FileRateRestart)); err != nil {
		t.Fatalf("shared budget not spent before the failing restart: %v", err)
	}
	if e.CountLogLines("budget spent") == 0 {
		t.Fatal("restart failure not logged")
	}
}

func TestPeerAPIServerNoMatch(t *testing.T) {
	e := fixture(t)
	// A peer file without the PEER_APISERVER line reads as no peer —
	// the G4 fence is skipped, not probed against a garbage URL.
	testutil.WriteFile(t, e.H.Cfg.Feeder.RemediatePeerFile,
		"OTHER=1\nPEER_IGNORED=2\n")
	if got := e.H.Feeder().PeerAPIServer(); got != "" {
		t.Fatalf("peerAPIServer=%q want empty (no PEER_APISERVER line)", got)
	}
}

// --- Uncovered-path guards: systemd timestamp parsing ---

func TestParseSystemdTimestampErrors(t *testing.T) {
	for _, v := range []string{
		"",    // missing property
		"   ", // whitespace-only
		"n/a", // systemd's never-active value
		"garbage",
		"Mon 2026-01-05 10:00", // layout demands seconds + zone
	} {
		if _, err := feeder.ParseSystemdTimestamp(v); err == nil {
			t.Fatalf("ParseSystemdTimestamp(%q) accepted a non-timestamp", v)
		}
	}
}

func TestParseSystemdTimestampLocalAbbrevExact(t *testing.T) {
	// Swap Local for a named zone so the "abbrev defined in Local"
	// exact path is deterministic on any host: on a TZ=UTC agent the
	// literal "UTC" abbrev short-circuits into the UTC location and
	// never exercises the Local one.
	old := time.Local
	time.Local = time.FixedZone("CET", 3600)
	defer func() { time.Local = old }()

	got, err := feeder.ParseSystemdTimestamp("Mon 2026-01-05 10:00:00 CET")
	if err != nil {
		t.Fatal(err)
	}
	if got.Location() != time.Local {
		t.Fatalf("local-abbrev parse drifted out of Local: %v", got.Location())
	}
	if !got.Equal(time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("local-abbrev instant=%v want 09:00Z", got)
	}
}

func TestRemediateG5FutureSkewSelfHeals(t *testing.T) {
	e := fixture(t)
	e.SetActive("k0scontroller.service", "active")
	e.SetUnitStart("k0scontroller.service", time.Hour)
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false

	// Simulate a clock that jumped backward by 2h after an earlier spend:
	// FileRateRestart sits 2h in the future relative to e.Now.
	futureEpoch := e.Now.Add(2 * time.Hour).Unix()
	e.H.State.WriteEpochFile(filepath.Join(e.State, cdeps.FileRateRestart), futureEpoch)

	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 0 {
		t.Fatalf("G5 allowed restart while future-skewed cooldown active: %d", e.RstN())
	}
	// RateOK must have self-healed the future-skewed stamp back to e.Now.Unix()
	// and logged a non-negative delta (0s ago, never -7200s ago).
	if got := e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateRestart)); got != e.Now.Unix() {
		t.Fatalf("future-skewed FileRateRestart not healed: got %d want %d", got, e.Now.Unix())
	}
	if e.CountLogLines("G5 PASS: last restart 0s ago") == 0 {
		t.Fatalf("expected non-negative healed G5 log:\n%s", e.LogLines())
	}

	// Advance by RemediateMinRestart + 1s (well before the original +2h stamp):
	// remediation must now proceed instead of starving for 2h.
	e.Now = e.Now.Add(e.H.Cfg.Feeder.RemediateMinRestart + time.Second)
	e.SetUnitStart("k0scontroller.service", 2*time.Hour)
	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 1 {
		t.Fatalf("remediation remained starved after healed window elapsed: rst=%d\n%s",
			e.RstN(), e.LogLines())
	}
}

func TestRemediateG5SubMinuteClockStepBack(t *testing.T) {
	e := fixture(t)
	e.SetActive("k0scontroller.service", "active")
	e.SetUnitStart("k0scontroller.service", time.Hour)
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false

	// Sub-minute skew (30s in the future): benign NTP jitter keeps G5 closed
	// without rewriting the timestamp, and clamps negative delta in log to 0s.
	skewed := e.Now.Add(30 * time.Second).Unix()
	e.H.State.WriteEpochFile(filepath.Join(e.State, cdeps.FileRateRestart), skewed)

	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 0 {
		t.Fatalf("G5 allowed restart on sub-minute skew: %d", e.RstN())
	}
	if e.CountLogLines("G5 PASS: last restart 0s ago") == 0 {
		t.Fatalf("expected clamped 0s ago G5 log:\n%s", e.LogLines())
	}
	if got := e.H.State.Epoch(filepath.Join(e.State, cdeps.FileRateRestart)); got != skewed {
		t.Fatalf("sub-minute skew rewrote epoch: got %d want %d", got, skewed)
	}
}

func TestRemediateG4bHoldCancelsPromptly(t *testing.T) {
	e := fixture(t)
	peer := "https://10.0.0.2:6443"
	testutil.WriteFile(t, e.H.Cfg.Feeder.RemediatePeerFile,
		"PEER_APISERVER=\""+peer+"\"\n")
	// Force G4b secondary controller hold (SelfAPI > PeerAPI) with real time.Sleep.
	e.H.Cfg.Hub.SelfAPI = "https://10.0.0.9:6443"
	e.H.Cfg.Hub.PeerAPI = peer
	e.H.Cfg.SleepFn = time.Sleep
	e.SetActive("k0scontroller.service", "active")
	e.SetUnitStart("k0scontroller.service", time.Hour)
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
	e.Alive[peer] = false

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	e.H.Feeder().RunRemediate(ctx)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("G4b hold did not cancel promptly on ctx cancel (took %v)", elapsed)
	}
	if e.RstN() != 0 {
		t.Fatalf("restarted after cancelled hold: %d", e.RstN())
	}
}

func TestRemediateG4AndG4bUseHubPeerAPIWithoutPeerFile(t *testing.T) {
	t.Run("G4_peer_alive", func(t *testing.T) {
		e := fixture(t)
		_ = os.Remove(e.H.Cfg.Feeder.RemediatePeerFile)
		e.H.Cfg.Hub.PeerAPI = "10.0.0.2:6443"
		e.SetActive("k0scontroller.service", "active")
		e.SetUnitStart("k0scontroller.service", time.Hour)
		e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
		e.Alive["https://10.0.0.2:6443/readyz"] = true

		e.H.Feeder().RunRemediate(context.Background())
		if e.RstN() != 1 {
			t.Fatalf("restarts=%d want 1", e.RstN())
		}
		if e.CountLogLines("G4: peer https://10.0.0.2:6443/readyz alive") == 0 {
			t.Fatalf("G4 Hub.PeerAPI fallback not logged:\n%s", e.LogLines())
		}
	})

	t.Run("G4b_secondary_holds_via_HubPeerAPI", func(t *testing.T) {
		e := fixture(t)
		_ = os.Remove(e.H.Cfg.Feeder.RemediatePeerFile)
		e.H.Cfg.Hub.SelfAPI = "https://10.0.0.9:6443"
		e.H.Cfg.Hub.PeerAPI = "https://10.0.0.2:6443"
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		held := false
		e.H.Cfg.SleepFn = func(d time.Duration) {
			if d >= 30*time.Second {
				held = true
				cancel()
			}
		}
		e.SetActive("k0scontroller.service", "active")
		e.SetUnitStart("k0scontroller.service", time.Hour)
		e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
		e.Alive["https://10.0.0.2:6443/readyz"] = false

		e.H.Feeder().RunRemediate(ctx)
		if !held {
			t.Fatalf("G4b hold did not run:\n%s", e.LogLines())
		}
		if e.RstN() != 0 {
			t.Fatalf("restarted after cancelled G4b Hub.PeerAPI hold: %d", e.RstN())
		}
		if e.CountLogLines("G4b: secondary controller") == 0 {
			t.Fatalf("G4b hold did not engage without peer file:\n%s", e.LogLines())
		}
	})

	t.Run("G4b_recheck_uses_HubPeerAPI_when_peer_file_absent", func(t *testing.T) {
		e := fixture(t)
		_ = os.Remove(e.H.Cfg.Feeder.RemediatePeerFile)
		e.H.Cfg.Hub.SelfAPI = "https://10.0.0.9:6443"
		e.H.Cfg.Hub.PeerAPI = "10.0.0.2:6443"
		var peerMu sync.Mutex
		peerAlive := false
		e.H.Cfg.ProbeFn = func(_ context.Context, url string) bool {
			peerMu.Lock()
			defer peerMu.Unlock()
			if url == "https://10.0.0.2:6443/readyz" {
				return peerAlive
			}
			return false
		}
		e.H.Cfg.SleepFn = func(d time.Duration) {
			if d >= 30*time.Second {
				peerMu.Lock()
				peerAlive = true
				peerMu.Unlock()
			}
		}
		e.SetActive("k0scontroller.service", "active")
		e.SetUnitStart("k0scontroller.service", time.Hour)

		e.H.Feeder().RunRemediate(context.Background())
		if e.RstN() != 1 {
			t.Fatalf("restarts=%d want 1", e.RstN())
		}
		if e.CountLogLines("G4b recheck: peer https://10.0.0.2:6443/readyz recovered during the hold") == 0 {
			t.Fatalf("G4b recheck Hub.PeerAPI fallback not logged:\n%s", e.LogLines())
		}
	})
}

func TestRefreshWatchdogConfAndRunRemediateConcurrent(t *testing.T) {
	e := fixture(t)
	_ = os.Remove(e.H.Cfg.Feeder.RemediatePeerFile)
	confPath := filepath.Join(t.TempDir(), "node-watchdog.conf")
	if err := fsx.WriteFileAtomic(confPath, "API_SELF=10.0.0.9:6443\nAPI_PEER=10.0.0.2:6443\n"); err != nil {
		t.Fatal(err)
	}
	e.H.Cfg.WatchdogSrc = watchdogconf.NewReloader(confPath, nil)
	e.H.RefreshWatchdogConf()
	e.H.Cfg.SleepFn = func(time.Duration) {}
	var mu sync.Mutex
	seenURLs := map[string]bool{}
	e.H.Cfg.ProbeFn = func(_ context.Context, url string) bool {
		mu.Lock()
		seenURLs[url] = true
		mu.Unlock()
		return false
	}
	e.H.Cfg.PgWireFn = func(context.Context, string) bool { return true }
	e.SetActive("k0scontroller.service", "active")
	e.SetUnitStart("k0scontroller.service", time.Hour)

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			peer := "10.0.0.2:6443"
			if i%2 == 1 {
				peer = "10.0.0.3:6443"
			}
			_ = fsx.WriteFileAtomic(confPath, "API_SELF=10.0.0.9:6443\nAPI_PEER="+peer+"\n")
			e.H.RefreshWatchdogConf()
		}
	}()
	go func() {
		defer wg.Done()
		for range 500 {
			e.H.Feeder().RunRemediate(context.Background())
			mu.Lock()
			both := seenURLs["https://10.0.0.2:6443/readyz"] && seenURLs["https://10.0.0.3:6443/readyz"]
			mu.Unlock()
			if both {
				break
			}
			time.Sleep(time.Millisecond)
		}
		close(stop)
	}()
	wg.Wait()
	if !seenURLs["https://10.0.0.2:6443/readyz"] || !seenURLs["https://10.0.0.3:6443/readyz"] {
		t.Fatalf("RunRemediate did not observe both peer URLs concurrently: %v", seenURLs)
	}
}
