// runtime_systemd_sessions.go — the systemd-session-hygiene guard
// (wdeps.CheckSystemdSessions). Every login/cron session PID 1
// tracks costs a logind record; abandoned ones (dead ssh, wedged
// scopes) are never reaped and the whole list is walked by every
// D-Bus session call — past a few dozen, systemctl/loginctl/
// kubelet's D-Bus traffic visibly stalls. The check counts
// sessions, times the is-system-running round trip as the D-Bus
// health signal, and reaps stale sessions plus the failed-unit
// bookkeeping when either trips.
package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	// systemdSessionStaleAge is the "abandoned" evidence bar — a
	// closing/abandoned session file untouched this long is stuck,
	// not tearing down (logind rewrites the file on state change,
	// so mtime approximates when the state was entered).
	systemdSessionStaleAge = 2 * time.Hour
	// systemdSessionAbandonedMin is the stale-session count that
	// trips the bloat latch — a couple of stuck sessions are
	// normal; dozens walk every D-Bus session call.
	systemdSessionAbandonedMin = 20
	// systemdDbusSlowSeconds is the is-system-running round trip
	// above which D-Bus itself is counted degraded.
	systemdDbusSlowSeconds = 3.0
	// systemdSessionMaxTerminate bounds loginctl calls per cycle —
	// each terminate is a D-Bus round trip on the bus that is
	// already slow.
	systemdSessionMaxTerminate = 20
	// systemdResetFailedInterval is the last-systemd-reset-failed
	// budget — dead-unit bookkeeping also feeds the unit-table
	// bloat the session janitor fights.
	systemdResetFailedInterval = 30 * time.Minute
	// systemdInitProbeBudget bounds the is-system-running probe for
	// the PID1-frozen detector — far under hostexec's 30s default so
	// a wedged init stalls one check cycle ~10s instead of 30s, and
	// far above systemdDbusSlowSeconds so "slow but answering" stays
	// inside the session-bloat domain.
	systemdInitProbeBudget = 10 * time.Second
	// systemdInitContInterval rate-limits the SIGCONT retry while
	// the unresponsive latch is held — a job-control-stopped PID1
	// resumes on the first signal; the do_wait wedge a SIGQUIT
	// freeze leaves behind ignores it and the NHC reboot path owns
	// recovery, so one signal per window is enough (no signal
	// storm against init).
	systemdInitContInterval = 15 * time.Minute
)

type SystemdSessionCheck struct {
	d *wdeps.Deps
	// unrespFails is the consecutive is-system-running probe-timeout
	// streak behind LatchSystemdUnresponsive — RAM-only like every
	// other check streak (a restart rebuilds it in ConsecNeeded
	// cycles while the frozen init stays frozen).
	unrespFails int
}

// Name returns the check label / WD_SIG key.
func (c *SystemdSessionCheck) Name() string { return wdeps.CheckSystemdSessions }

// sessionState returns the STATE= value of a logind session file —
// "" when unreadable or absent.
func sessionState(data []byte) string {
	for line := range strings.SplitSeq(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "STATE="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// scanSessions counts session state files and collects the ids of
// sessions stuck closing/abandoned longer than the stale-age bar.
// .ref companions and non-regular entries are skipped — they are
// bookkeeping, not sessions. An absent dir (ENOENT) yields zeroes (a
// host without logind is a dormant check, not an error); non-ENOENT
// read errors propagate so the caller aborts without clearing latches.
func (c *SystemdSessionCheck) scanSessions() (total int, stale []string, err error) {
	dir := c.d.Cfg.Runtime.SessionsDir
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil, nil
		}
		return 0, nil, err
	}
	now := c.d.Cfg.Seams.Host.Clock.Now()
	for _, en := range ents {
		if !en.Type().IsRegular() || strings.HasSuffix(en.Name(), ".ref") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, en.Name()))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return 0, nil, err
		}
		total++
		st := sessionState(data)
		if st != "closing" && st != "abandoned" {
			continue
		}
		info, err := en.Info()
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return 0, nil, err
		}
		if now.Sub(info.ModTime()) < systemdSessionStaleAge {
			continue
		}
		stale = append(stale, en.Name())
	}
	return total, stale, nil
}

// Run executes one systemd-session round.
func (c *SystemdSessionCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	// A check that runs after earlier ones already exhausted the shared
	// CycleTimeout must NOT probe PID 1: the D-Bus read would fail with
	// DeadlineExceeded instantly, be mistaken for a frozen init, build
	// LatchSystemdUnresponsive (NHC reboots a HEALTHY node) and SIGCONT
	// PID 1. Abort this round instead — no streak, no latch, no signal.
	if ctx.Err() != nil {
		c.d.CycleResult(wdeps.CheckSystemdSessions, "abort")
		return
	}
	// This check is gated ONLY by the k0sworker unit file (Cycle's
	// WD_REQUIRES early return) plus its own WD_SIG switch (subframe
	// dispatch) — NOT by workerActive. A D-Bus probe failure or an
	// intentionally inactive k0sworker is exactly when the PID 1
	// unresponsive detector is needed most, so it must still run.
	total, stale, scanErr := c.scanSessions()
	if scanErr != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: systemd-session-hygiene read %s failed: %v — inconclusive, keeping state",
			c.d.Cfg.Runtime.SessionsDir, scanErr))
		c.d.CycleResult(wdeps.CheckSystemdSessions, "abort")
		return
	}
	c.d.SystemdSessionsTotal = int64(total)
	c.d.SystemdSessionsStale = int64(len(stale))
	sd := c.d.Cfg.Systemd
	latency := -1.0
	probeTimedOut := false
	if sd != nil {
		// The SystemState read is itself the D-Bus probe —
		// ANY answer (running/degraded/offline) means D-Bus replied
		// and only the round-trip TIME is the signal. The
		// measurement uses the seam clock, not time.Now: the test
		// seam keeps latency deterministic. Bounded at
		// systemdInitProbeBudget: a manager that cannot answer
		// inside the budget is the PID1-frozen signature (a
		// SIGQUIT'd init stops servicing the manager socket while
		// kubelet keeps the node Ready — vmi3507437, 2026-11-07),
		// NOT merely slow — answered errors still count as alive.
		t0 := c.d.Cfg.Seams.Host.Clock.Now()
		// D-Bus SystemState property replaces the forked
		// `systemctl is-system-running` — same answered-vs-wedged
		// signal at property-read cost. The caller ctx carries the
		// probe budget so a manager that accepts the bus but never
		// answers still reads as the PID1-frozen signature.
		probeCtx, cancel := context.WithTimeout(ctx, systemdInitProbeBudget)
		_, probeErr := sd.SystemState(probeCtx)
		timedOutCtx := probeCtx.Err()
		cancel()
		elapsed := c.d.Cfg.Seams.Host.Clock.Now().Sub(t0)
		latency = elapsed.Seconds()
		c.d.SystemdDbusLatencySec = latency
		if probeErr != nil {
			// A non-zero exit is still a D-Bus round trip (degraded
			// reports exit 1); only log at debug level via suspect
			// — the latency number already carries the verdict.
			logger().Debug("workerhygiene: is-system-running probe non-ok",
				"error", probeErr)
			// If the PARENT cycle ctx was cancelled/exhausted during
			// the probe, the deadline is OURS, not PID 1's — an
			// answered-late/no-answer here is an aborted round, not
			// the frozen-init signature. Counting it would build
			// LatchSystemdUnresponsive and SIGCONT a healthy init.
			if ctx.Err() == nil {
				probeTimedOut = errors.Is(probeErr, context.DeadlineExceeded) ||
					errors.Is(timedOutCtx, context.DeadlineExceeded) ||
					elapsed >= systemdInitProbeBudget
			}
			// The parent cycle ctx expired DURING the probe: the
			// deadline is ours, not PID 1's. Abort the round right
			// here — falling through would zero unrespFails and
			// Exit() the unresponsive latch (destroying the evidence
			// of a REAL frozen init), write the session-bloat latch
			// from an incomplete scan, and run loginctl/reset-failed
			// on an already-cancelled ctx. The guard at the top of
			// Run only covers a ctx expired BEFORE the probe.
			if !probeTimedOut && ctx.Err() != nil {
				c.d.CycleResult(wdeps.CheckSystemdSessions, "abort")
				return
			}
		}
	}
	// PID1-frozen detector: consecutive probe timeouts Enter
	// LatchSystemdUnresponsive (nodereporter surfaces
	// SystemdUnresponsive; the NHC worker pool owns the reboot).
	// SIGCONT is the cheap first remedy — it revives a
	// job-control-stopped init, while the do_wait wedge the
	// SIGQUIT freeze leaves ignores it; either way the signal is
	// rate-limited and harmless.
	if sd == nil {
		// No systemd client wired: do not claim PID 1 responsiveness.
	} else if !probeTimedOut {
		c.unrespFails = 0
		c.d.State.Exit(latchdefs.LatchSystemdUnresponsive, nil)
	} else if !c.d.StreakPending(&c.unrespFails, fmt.Sprintf(
		"suspect: systemd-init-unresponsive is-system-running probe timeout %.0fs",
		latency)) {
		c.d.State.Enter(latchdefs.LatchSystemdUnresponsive,
			fmt.Sprintf("is-system-running timeout %.0fs", latency))
		if !c.d.CycleHoldLocalAction(ctx, e) &&
			c.d.State.RateTrySpend("last-systemd-init-cont", systemdInitContInterval) {
			if err := c.d.Cfg.Seams.Host.KillFn(1, syscall.SIGCONT); err != nil {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: systemd-init-unresponsive SIGCONT pid1 failed: %v",
					err))
			} else {
				c.d.State.AppendLog(latchdefs.ActionPrefix +
					"systemd-init-unresponsive SIGCONT pid1")
				c.d.Actions.WithLabelValues(
					wdeps.CheckSystemdSessions, "sigcont_pid1").Inc()
			}
		}
	}
	triggered := len(stale) >= systemdSessionAbandonedMin ||
		(sd != nil && !probeTimedOut && latency > systemdDbusSlowSeconds)
	if !triggered {
		if !probeTimedOut {
			c.d.State.Exit(latchdefs.LatchSystemdSessionBloat, nil)
		}
		c.d.CycleResult(wdeps.CheckSystemdSessions, "ok")
		return
	}
	c.d.State.Enter(latchdefs.LatchSystemdSessionBloat, fmt.Sprintf(
		"abandoned=%d dbus_latency=%.2fs", len(stale), latency))
	hx := c.d.Cfg.HostExec
	if hx == nil || probeTimedOut || c.d.CycleHoldLocalAction(ctx, e) {
		// No host exec wired, PID1 is frozen, or maintenance hold —
		// evidence + latch only; skip loginctl/systemctl mutations.
		c.d.CycleResult(wdeps.CheckSystemdSessions, "ok")
		return
	}
	reaped := 0
	attempted := 0
	const maxConsecTimeouts = 2
	consecTimeouts := 0
	for _, id := range stale {
		if ctx.Err() != nil || attempted >= systemdSessionMaxTerminate {
			break
		}
		attempted++
		if _, err := hx.Exec(ctx, hostexec.NSAll, "loginctl", "terminate-session", "--", id); err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: systemd-session-hygiene terminate-session %s failed: %v",
				id, err))
			if errors.Is(err, context.DeadlineExceeded) {
				consecTimeouts++
				if consecTimeouts >= maxConsecTimeouts {
					break
				}
			} else {
				consecTimeouts = 0
			}
			continue
		}
		consecTimeouts = 0
		reaped++
	}
	if reaped > 0 {
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: systemd-session-hygiene terminated %d stale session(s)", reaped))
		c.d.SystemdSessionsReaped += int64(reaped)
		c.d.Actions.WithLabelValues(wdeps.CheckSystemdSessions, "terminate_session").
			Add(float64(reaped))
	}
	if c.d.State.RateTrySpend("last-systemd-reset-failed", systemdResetFailedInterval) {
		if _, err := hx.Exec(ctx, hostexec.NSAll, "systemctl", "reset-failed"); err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: systemd-session-hygiene reset-failed failed: %v", err))
		} else {
			c.d.Actions.WithLabelValues(wdeps.CheckSystemdSessions, "reset_failed").Inc()
		}
	}
	c.d.CycleResult(wdeps.CheckSystemdSessions, "ok")
}
