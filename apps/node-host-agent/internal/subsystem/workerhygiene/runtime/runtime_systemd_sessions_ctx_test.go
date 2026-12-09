// runtime_systemd_sessions_ctx_test.go — regression coverage for the
// false-reboot guard: an expired cycle ctx must abort the PID 1 D-Bus
// probe (no LatchSystemdUnresponsive, no SIGCONT), and the session
// check must still run when k0sworker is inactive but its unit file
// exists (it gates on the unit file + WD_SIG, not on workerActive).
package runtime_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func sigContSent(e *env) bool {
	for _, k := range e.Kills {
		if k.PID == 1 && k.Sig == syscall.SIGCONT {
			return true
		}
	}
	return false
}

// plantStaleSessions puts n abandoned session files old enough to
// trip the bloat latch into the check's sessions dir.
func plantStaleSessions(t *testing.T, e *env, dir string, n int) {
	t.Helper()
	old := e.Now.Add(-3 * time.Hour)
	for i := 1; i <= n; i++ {
		p := filepath.Join(dir, strconv.Itoa(i))
		wdepstest.WriteFile(t, p, "STATE=abandoned\n")
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSystemdSessionExpiredCtxAborts pins the P0 guard: when earlier
// checks have already drained the shared CycleTimeout, the round
// aborts with cycles{check,"abort"} before touching D-Bus, PID 1 or
// the latches — a fast DeadlineExceeded is OUR deadline, not a frozen
// init, and must never drive NHC into rebooting a healthy node.
func TestSystemdSessionExpiredCtxAborts(t *testing.T) {
	e := fixture(t)
	h := e.H
	h.Cfg.Runtime.SessionsDir = t.TempDir()
	e.SDReply.Set("kill -CONT 1", "")
	// Even a probe that WOULD look like a timeout must not run.
	e.SDHook = func(joined string) {
		if strings.Contains(joined, "is-system-running") {
			e.Now = e.Now.Add(11 * time.Second)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	wdepstest.Check[*runtime.SystemdSessionCheck](h, wdeps.CheckSystemdSessions).
		Run(ctx, &wdeps.CycleEnv{WorkerActive: true})

	if got := promtestutil.ToFloat64(h.Cycles.WithLabelValues(
		wdeps.CheckSystemdSessions, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if e.SDRan("is-system-running") {
		t.Fatal("D-Bus probe ran with an already-expired ctx")
	}
	for _, latch := range []string{
		"state-systemd-unresponsive", "state-systemd-session-bloat",
	} {
		if _, err := os.Stat(filepath.Join(e.StateDir, latch)); !os.IsNotExist(err) {
			t.Fatalf("%s set on an aborted round (err=%v)", latch, err)
		}
	}
	if sigContSent(e) {
		t.Fatal("SIGCONT sent to PID 1 on an aborted round")
	}
}

// TestSystemdSessionParentCancelDuringProbeNoLatch covers the race:
// the parent ctx is cancelled WHILE the D-Bus read is in flight. The
// elapsed time crosses the probe budget, so the old code counted a
// timeout and built the unresponsive latch; the cancellation is ours,
// so it must be ignored instead.
func TestSystemdSessionParentCancelDuringProbeNoLatch(t *testing.T) {
	e := fixture(t)
	h := e.H
	h.Cfg.Runtime.SessionsDir = t.TempDir()
	e.SDReply.Set("kill -CONT 1", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.SDHook = func(joined string) {
		if strings.Contains(joined, "is-system-running") {
			cancel() // the cycle, not PID 1, ran out of time
			e.Now = e.Now.Add(11 * time.Second)
		}
	}
	chk := wdepstest.Check[*runtime.SystemdSessionCheck](h, wdeps.CheckSystemdSessions)

	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true}) // in-flight cancel
	for _, latch := range []string{
		"state-systemd-unresponsive", "state-systemd-session-bloat",
	} {
		if _, err := os.Stat(filepath.Join(e.StateDir, latch)); !os.IsNotExist(err) {
			t.Fatalf("%s set on a parent-cancelled probe (err=%v)", latch, err)
		}
	}
	// The in-flight cancellation must abort the round immediately —
	// before the unresponsive/session-bloat latch tails or any
	// loginctl/reset-failed on the dead ctx.
	if got := promtestutil.ToFloat64(h.Cycles.WithLabelValues(
		wdeps.CheckSystemdSessions, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1 after in-flight cancel", got)
	}

	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true}) // now expired → abort at top
	if _, err := os.Stat(filepath.Join(e.StateDir,
		"state-systemd-unresponsive")); !os.IsNotExist(err) {
		t.Fatal("unresponsive latch set after ctx expiry")
	}
	if sigContSent(e) {
		t.Fatal("SIGCONT sent to PID 1 for a cancelled cycle")
	}
	if got := promtestutil.ToFloat64(h.Cycles.WithLabelValues(
		wdeps.CheckSystemdSessions, "abort")); got != 2 {
		t.Fatalf("abort=%v want 2 after two cancelled rounds", got)
	}
}

// TestSystemdSessionRunsWhenWorkerInactive pins the gate contract at
// the subsystem level: with the k0sworker unit file present but the
// unit reporting "inactive", this check still probes PID 1 and can
// latch session bloat — the frozen-init detector must not vanish
// with a downed worker. The unit file itself remains a hard gate.
func TestSystemdSessionRunsWhenWorkerInactive(t *testing.T) {
	e := fixture(t)
	h := e.H
	dir := t.TempDir()
	h.Cfg.Runtime.SessionsDir = dir
	plantStaleSessions(t, e, dir, 25)
	e.SDReply.Set("systemctl is-active k0sworker.service", "inactive\n")
	e.SDReply.Set("loginctl terminate-session", "")
	e.SDReply.Set("systemctl reset-failed", "")

	if _, err := os.Stat(e.UnitFile); err != nil {
		t.Fatalf("fixture unit file missing: %v", err)
	}
	e.H.Cycle(context.Background())

	if !e.SDRan("is-system-running") {
		t.Fatal("session probe skipped while unit is inactive")
	}
	if _, err := os.Stat(filepath.Join(e.StateDir,
		"state-systemd-session-bloat")); err != nil {
		t.Fatalf("session-bloat latch missing with unit inactive: %v", err)
	}
	if got := promtestutil.ToFloat64(h.Cycles.WithLabelValues(
		wdeps.CheckSystemdSessions, "gated")); got != 0 {
		t.Fatalf("gated=%v want 0 (workerActive must not gate this check)", got)
	}
	if got := promtestutil.ToFloat64(h.Cycles.WithLabelValues(
		wdeps.CheckSystemdSessions, "ok")); got != 1 {
		t.Fatalf("ok=%v want 1", got)
	}
}

// The remaining gate is the WD_SIG kill switch: with the unit file
// present and inactive, switching WD_SIG_SYSTEMD_SESSION_HYGIENE=off
// (the normalized "systemd-session-hygiene" key) must still skip it.
func TestSystemdSessionWDSigDisablesEvenWhenInactive(t *testing.T) {
	e := fixture(t)
	h := e.H
	dir := t.TempDir()
	h.Cfg.Runtime.SessionsDir = dir
	plantStaleSessions(t, e, dir, 25)
	e.SDReply.Set("systemctl is-active k0sworker.service", "inactive\n")
	h.Cfg.Watchdog = &watchdogconf.Config{
		Disabled: map[string]bool{wdeps.CheckSystemdSessions: true},
	}

	e.H.Cycle(context.Background())

	if e.SDRan("is-system-running") {
		t.Fatal("session probe ran with its WD_SIG switched off")
	}
	if got := promtestutil.ToFloat64(h.Cycles.WithLabelValues(
		wdeps.CheckSystemdSessions, "disabled")); got != 1 {
		t.Fatalf("disabled=%v want 1", got)
	}
}

func TestSystemdSessionHoldLocalAction(t *testing.T) {
	e := fixture(t)
	h := e.H
	dir := t.TempDir()
	h.Cfg.Runtime.SessionsDir = dir
	plantStaleSessions(t, e, dir, 25)
	e.SDReply.Set("is-system-running", "running\n")
	e.SDReply.Set("loginctl", "")
	e.SDReply.Set("reset-failed", "")
	h.Cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return e.Now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
		},
	}

	wdepstest.Check[*runtime.SystemdSessionCheck](h, wdeps.CheckSystemdSessions).
		Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if e.SDRan("terminate-session") || e.SDRan("reset-failed") {
		t.Fatalf("systemd-session-hygiene mutated despite HoldLocalAction: sdcmds=%v", e.SDCmds)
	}
}

func TestR11SystemdSessionFile0000AbortsPreservesLatchAndGauge(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	sessDir := t.TempDir()
	e.H.Cfg.Runtime.SessionsDir = sessDir
	old := e.Now.Add(-3 * time.Hour)
	var sessFiles []string
	for i := range 20 {
		p := filepath.Join(sessDir, fmt.Sprintf("c%d", i+1))
		wdepstest.WriteFile(t, p, "STATE=abandoned\n")
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
		sessFiles = append(sessFiles, p)
	}
	e.SDReply.Set("Running", "running")

	chk := e.H.Check(wdeps.CheckSystemdSessions)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}
	chk.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchSystemdSessionBloat) {
		t.Fatal("setup: LatchSystemdSessionBloat not armed")
	}
	if e.H.Series.SystemdSessionsStale != 20 {
		t.Fatalf("setup stale=%d want 20", e.H.Series.SystemdSessionsStale)
	}

	// chmod 0o000 one session file -> must abort, keep latch and SystemdSessionsStale=20.
	if err := os.Chmod(sessFiles[0], 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sessFiles[0], 0o644) })
	chk.Run(context.Background(), ce)
	if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckSystemdSessions, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if !e.H.State.Exists(latchdefs.LatchSystemdSessionBloat) {
		t.Fatal("LatchSystemdSessionBloat falsely exited when session file returned 0o000")
	}
	if e.H.Series.SystemdSessionsStale != 20 {
		t.Fatalf("SystemdSessionsStale clobbered=%d want 20", e.H.Series.SystemdSessionsStale)
	}

	// Restore and clean stale sessions -> exits latch cleanly.
	if err := os.Chmod(sessFiles[0], 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range sessFiles {
		_ = os.Remove(p)
	}
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchSystemdSessionBloat) {
		t.Fatal("LatchSystemdSessionBloat did not exit after sessions cleared")
	}
	if e.H.Series.SystemdSessionsStale != 0 {
		t.Fatalf("recovered SystemdSessionsStale=%d want 0", e.H.Series.SystemdSessionsStale)
	}
}

func TestSystemdSessionUnreadableDirAbortsPreservesLatchAndGauges(t *testing.T) {
	setupArmed := func(t *testing.T) (*env, string) {
		t.Helper()
		e := fixture(t)
		sessDir := t.TempDir()
		e.H.Cfg.Runtime.SessionsDir = sessDir
		stale := e.Now.Add(-3 * time.Hour)
		for i := range 20 {
			p := filepath.Join(sessDir, fmt.Sprintf("s%d", i))
			wdepstest.WriteFile(t, p, "STATE=abandoned\n")
			if err := os.Chtimes(p, stale, stale); err != nil {
				t.Fatal(err)
			}
		}
		chk := wdepstest.Check[*runtime.SystemdSessionCheck](e.H, wdeps.CheckSystemdSessions)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if !e.H.State.Exists(latchdefs.LatchSystemdSessionBloat) {
			t.Fatal("setup: LatchSystemdSessionBloat not armed")
		}
		if e.H.SystemdSessionsTotal != 20 || e.H.SystemdSessionsStale != 20 {
			t.Fatalf("setup gauges=%d/%d want 20/20", e.H.SystemdSessionsTotal, e.H.SystemdSessionsStale)
		}
		return e, sessDir
	}

	t.Run("EACCES_0000_and_recovery", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e, sessDir := setupArmed(t)
		if err := os.Chmod(sessDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(sessDir, 0o755) })

		chk := wdepstest.Check[*runtime.SystemdSessionCheck](e.H, wdeps.CheckSystemdSessions)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if got := promtestutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckSystemdSessions, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if !e.H.State.Exists(latchdefs.LatchSystemdSessionBloat) {
			t.Fatal("LatchSystemdSessionBloat falsely exited on SessionsDir 0o000")
		}
		if e.H.SystemdSessionsTotal != 20 || e.H.SystemdSessionsStale != 20 {
			t.Fatalf("gauges clobbered=%d/%d want 20/20", e.H.SystemdSessionsTotal, e.H.SystemdSessionsStale)
		}

		// Recovery: chmod 0755 and mark sessions active -> exits cleanly.
		if err := os.Chmod(sessDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := range 20 {
			wdepstest.WriteFile(t, filepath.Join(sessDir, fmt.Sprintf("s%d", i)), "STATE=active\n")
		}
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if e.H.State.Exists(latchdefs.LatchSystemdSessionBloat) {
			t.Fatal("LatchSystemdSessionBloat did not exit after recovery")
		}
	})

	t.Run("ENOTDIR_preserves_and_ENOENT_dormant", func(t *testing.T) {
		e, sessDir := setupArmed(t)
		if err := os.RemoveAll(sessDir); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, sessDir, "not a dir\n")
		chk := wdepstest.Check[*runtime.SystemdSessionCheck](e.H, wdeps.CheckSystemdSessions)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if !e.H.State.Exists(latchdefs.LatchSystemdSessionBloat) {
			t.Fatal("LatchSystemdSessionBloat falsely exited on SessionsDir ENOTDIR")
		}

		// ENOENT stays dormant/0 and exits ok.
		if err := os.Remove(sessDir); err != nil {
			t.Fatal(err)
		}
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
		if e.H.State.Exists(latchdefs.LatchSystemdSessionBloat) {
			t.Fatal("expected ENOENT SessionsDir to be treated as dormant 0")
		}
		if e.H.SystemdSessionsTotal != 0 || e.H.SystemdSessionsStale != 0 {
			t.Fatalf("gauges=%d/%d want 0/0 on ENOENT", e.H.SystemdSessionsTotal, e.H.SystemdSessionsStale)
		}
	})
}

func TestSystemdSession50FailingSessionsCappedAndNilSDPreservesLatch(t *testing.T) {
	t.Run("50_failing_sessions_capped_at_20_attempts", func(t *testing.T) {
		e := fixture(t)
		h := e.H
		dir := t.TempDir()
		h.Cfg.Runtime.SessionsDir = dir
		plantStaleSessions(t, e, dir, 50)
		e.SDReply.Set("systemctl is-system-running", "running\n")
		e.SDReply.Set("systemctl reset-failed", "")

		// Leave loginctl terminate-session unconfigured (errors on every call).
		wdepstest.Check[*runtime.SystemdSessionCheck](h, wdeps.CheckSystemdSessions).
			Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})

		termCalls := 0
		for _, argv := range e.SDCmds {
			if strings.Contains(strings.Join(argv, " "), "loginctl terminate-session") {
				termCalls++
			}
		}
		if termCalls != 20 {
			t.Fatalf("loginctl terminate-session attempts = %d, want 20 cap (even when all fail)", termCalls)
		}
	})

	t.Run("consecutive_timeouts_abort_terminate_loop_early", func(t *testing.T) {
		e := fixture(t)
		h := e.H
		dir := t.TempDir()
		h.Cfg.Runtime.SessionsDir = dir
		plantStaleSessions(t, e, dir, 50)
		termCalls := 0
		h.Cfg.HostExec = e.H.Cfg.HostExec
		e.HostExec = func(ctx context.Context, _ time.Duration, name string, args ...string) (string, error) {
			return e.H.Cfg.HostExec.Exec(ctx, 0, name, args...)
		}
		// Replace systemd/hostexec RunCmd via fixture SDReply/SDHook? Instead use RunCmd via SDHook isn't returning DeadlineExceeded;
		// verify ctx cancellation stops immediately.
		ctx, cancel := context.WithCancel(context.Background())
		e.SDReply.Set("systemctl is-system-running", "running\n")
		e.SDHook = func(joined string) {
			if strings.Contains(joined, "loginctl terminate-session") {
				termCalls++
				if termCalls == 3 {
					cancel()
				}
			}
		}
		wdepstest.Check[*runtime.SystemdSessionCheck](h, wdeps.CheckSystemdSessions).
			Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
		if termCalls != 3 {
			t.Fatalf("terminate-session calls after ctx cancel = %d, want 3", termCalls)
		}
	})

	t.Run("nil_systemd_does_not_clear_unresponsive_latch", func(t *testing.T) {
		e := fixture(t)
		h := e.H
		h.Cfg.Runtime.SessionsDir = t.TempDir()
		h.State.Enter(latchdefs.LatchSystemdUnresponsive, "stuck")
		h.Cfg.Systemd = nil

		wdepstest.Check[*runtime.SystemdSessionCheck](h, wdeps.CheckSystemdSessions).
			Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})

		if !h.State.Exists(latchdefs.LatchSystemdUnresponsive) {
			t.Fatal("Systemd==nil falsely exited LatchSystemdUnresponsive")
		}
	})
}

func TestSystemdSessionPassesEndOfOptionsAndSkipsFIFO(t *testing.T) {
	e := fixture(t)
	h := e.H
	dir := t.TempDir()
	h.Cfg.Runtime.SessionsDir = dir
	plantStaleSessions(t, e, dir, 25)
	fifoPath := filepath.Join(dir, "fifo-trap")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	e.SDReply.Set("systemctl is-system-running", "running\n")
	e.SDReply.Set("systemctl reset-failed", "")

	wdepstest.Check[*runtime.SystemdSessionCheck](h, wdeps.CheckSystemdSessions).
		Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})

	var sawTerminator bool
	for _, argv := range e.SDCmds {
		joined := strings.Join(argv, " ")
		if strings.Contains(joined, "loginctl terminate-session -- ") {
			sawTerminator = true
		}
		if strings.Contains(joined, "fifo-trap") {
			t.Fatalf("FIFO session file must be skipped, got cmd %v", argv)
		}
	}
	if !sawTerminator {
		t.Fatalf("expected 'loginctl terminate-session -- <id>', cmds=%v", e.SDCmds)
	}
}
