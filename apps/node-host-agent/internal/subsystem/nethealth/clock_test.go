// clock_test.go — clock-unsync latch and rate-limited NTP daemon restart.

package nethealth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// --- clock-sync (H1) ---

func TestClockSyncLatchAndRateLimitedRestart(t *testing.T) {
	e := fixture(t, nil)
	e.n.cfg.HostRoot = t.TempDir()
	e.timex.Status = unix.STA_UNSYNC
	e.timex.Offset = 3_000_000 // +3s kernel = -3s slow (bounded forward step)
	e.sd.On("is-enabled systemd-timesyncd.service", "enabled\n")
	e.sd.On("is-active systemd-timesyncd.service", "active\n")
	e.sd.On("restart systemd-timesyncd.service", "")

	// Cycle 1: first failure — no latch, no restart yet.
	e.n.Cycle(context.Background())
	if stateExists(e, "clock-unsync") {
		t.Fatal("clock-unsync latch before ConsecNeeded")
	}
	if e.sd.Ran("restart") {
		t.Fatal("ntp restart before ConsecNeeded")
	}

	// Cycle 2: second consecutive failure → latch + restart.
	e.n.Cycle(context.Background())
	if !stateExists(e, "clock-unsync") {
		t.Fatal("clock-unsync latch missing after ConsecNeeded")
	}
	if !e.sd.Ran("restart systemd-timesyncd.service") {
		t.Fatalf("timesyncd not restarted, cmds=%v", e.sd.Cmds())
	}
	if _, err := os.Stat(filepath.Join(e.state, "last-ntp-restart")); err != nil {
		t.Fatal("last-ntp-restart budget not spent")
	}

	// Cycle 3 (still failing): the 30m budget blocks a re-restart.
	e.sd.ClearLog()
	e.n.Cycle(context.Background())
	if e.sd.Ran("restart systemd-timesyncd.service") {
		t.Fatal("restart inside last-ntp-restart cooldown")
	}

	// Budget expired → next failing cycle restarts again.
	e.now = e.now.Add(31 * time.Minute)
	e.n.Cycle(context.Background())
	if !e.sd.Ran("restart systemd-timesyncd.service") {
		t.Fatal("no restart after last-ntp-restart window elapsed")
	}

	// Clock syncs again → latch clears.
	e.timex.Status = 0
	e.n.Cycle(context.Background())
	if stateExists(e, "clock-unsync") {
		t.Fatal("clock-unsync latch kept after resync")
	}
}

func TestClockSyncEsterrorTooLarge(t *testing.T) {
	e := fixture(t, nil)
	e.n.cfg.HostRoot = t.TempDir()
	// No STA_UNSYNC — but esterror above 500ms is unhealthy on its own.
	// Bounded forward offset (+2s kernel = -2s slow) permits restart on unheld worker.
	e.timex.Esterror = 600_000
	e.timex.Offset = 2_000_000
	e.sd.On("is-enabled chronyd.service", "enabled\n")
	e.sd.On("is-active chronyd.service", "active\n")
	e.sd.On("restart chronyd.service", "")
	e.n.Cycle(context.Background())
	e.n.Cycle(context.Background())
	if !stateExists(e, "clock-unsync") {
		t.Fatal("clock-unsync latch missing on esterror > 500ms")
	}
	// timesyncd absent → falls through to the first enabled/active unit.
	if !e.sd.Ran("restart chronyd.service") {
		t.Fatalf("chronyd not restarted, cmds=%v", e.sd.Cmds())
	}
}

// On a chrony node, timesyncd's unit FILE exists (it ships with
// systemd) but the daemon is disabled — restarting it would start a
// second clock-discipline daemon fighting chrony over adjtimex. The
// picker must prefer the enabled/active unit, not UnitExists order.
func TestClockSyncPrefersEnabledDaemonOverInstalled(t *testing.T) {
	e := fixture(t, nil)
	e.n.cfg.HostRoot = t.TempDir()
	e.timex.Status = unix.STA_UNSYNC
	e.timex.Offset = 3_000_000
	// timesyncd installed but disabled (is-enabled → error), chrony
	// is the live daemon.
	e.sd.On("is-enabled chrony.service", "enabled\n")
	e.sd.On("is-active chrony.service", "active\n")
	e.sd.On("LoadState --value systemd-timesyncd.service", "loaded\n")
	e.sd.On("restart chrony.service", "")
	e.n.Cycle(context.Background())
	e.n.Cycle(context.Background())
	if e.sd.Ran("restart systemd-timesyncd.service") {
		t.Fatal("disabled timesyncd restarted on a chrony node — " +
			"would start a second sync daemon")
	}
	if !e.sd.Ran("restart chrony.service") {
		t.Fatalf("chrony not restarted, cmds=%v", e.sd.Cmds())
	}
}

func TestClockSyncAdjtimexErrorAborts(t *testing.T) {
	e := fixture(t, nil)
	e.adjErr = errors.New("operation not permitted")
	e.sd.On("is-enabled systemd-timesyncd.service", "enabled\n")
	e.sd.On("is-active systemd-timesyncd.service", "active\n")
	e.n.Cycle(context.Background())
	e.n.Cycle(context.Background())
	e.n.Cycle(context.Background())
	if stateExists(e, "clock-unsync") {
		t.Fatal("adjtimex error must not false-latch clock-unsync")
	}
	if e.sd.Ran("restart") {
		t.Fatal("ntp restart on adjtimex read failure")
	}
}

// No systemd client → the latch still arms (the evidence stands) but
// the restart is skipped with a throttled suspect line.
func TestClockSyncRestartSkippedWithoutSystemd(t *testing.T) {
	e := fixture(t, nil)
	e.n.cfg.HostRoot = t.TempDir()
	e.timex.Status = unix.STA_UNSYNC
	e.timex.Offset = 3_000_000
	e.n.cfg.Systemd = nil
	e.n.Cycle(context.Background())
	e.n.Cycle(context.Background())
	if !stateExists(e, "clock-unsync") {
		t.Fatal("clock-unsync latch missing without systemd")
	}
	if e.sd.Ran("restart") {
		t.Fatal("restart attempted without a systemd client")
	}
	if !strings.Contains(logLines(t, e), "ntp restart skipped — no systemd client") {
		t.Fatalf("missing no-systemd suspect line:\n%s", logLines(t, e))
	}
}

// Enabled-but-crashed unit: is-enabled answers, is-active errors —
// the second pick loop (enabled-only) must select it: a crashed
// daemon is the one that needs the restart most.
func TestClockSyncPicksEnabledButDownUnit(t *testing.T) {
	e := fixture(t, nil)
	e.n.cfg.HostRoot = t.TempDir()
	e.timex.Status = unix.STA_UNSYNC
	e.timex.Offset = 3_000_000
	// timesyncd disabled; chrony enabled but is-active unanswerable.
	e.sd.On("is-enabled chrony.service", "enabled\n")
	e.sd.On("restart chrony.service", "")
	e.n.Cycle(context.Background())
	e.n.Cycle(context.Background())
	if e.sd.Ran("restart systemd-timesyncd.service") {
		t.Fatal("disabled timesyncd picked over an enabled chrony")
	}
	if !e.sd.Ran("restart chrony.service") {
		t.Fatalf("enabled-but-down chrony not restarted, cmds=%v", e.sd.Cmds())
	}
}

// Active-but-not-enabled unit: both earlier loops miss (no
// enabled+active, no enabled-only hit), the third loop (active-only)
// picks it — the daemon runs, only the enablement link is missing,
// and restarting it beats leaving the clock unsynchronized.
func TestClockSyncPicksActiveButDisabledUnit(t *testing.T) {
	e := fixture(t, nil)
	e.n.cfg.HostRoot = t.TempDir()
	e.timex.Status = unix.STA_UNSYNC
	e.timex.Offset = 3_000_000
	e.sd.On("is-active chronyd.service", "active\n")
	e.sd.On("restart chronyd.service", "")
	e.n.Cycle(context.Background())
	e.n.Cycle(context.Background())
	if !e.sd.Ran("restart chronyd.service") {
		t.Fatalf("active-only chronyd not restarted, cmds=%v", e.sd.Cmds())
	}
}

// No enabled/active sync unit anywhere: the latch arms but the
// restart budget is NOT spent (nothing to restart) and the node
// gets a throttled explanation instead.
func TestClockSyncNoSyncUnitKeepsBudget(t *testing.T) {
	e := fixture(t, nil)
	e.n.cfg.HostRoot = t.TempDir()
	e.timex.Status = unix.STA_UNSYNC
	e.timex.Offset = 3_000_000
	// The fixture's sd fake misses every is-enabled/is-active →
	// errNoUnit → no unit qualifies.
	e.n.Cycle(context.Background())
	e.n.Cycle(context.Background())
	if !stateExists(e, "clock-unsync") {
		t.Fatal("clock-unsync latch missing without any sync unit")
	}
	if e.sd.Ran("restart") {
		t.Fatal("restart attempted without any sync unit")
	}
	if _, err := os.Stat(filepath.Join(e.state, "last-ntp-restart")); !os.IsNotExist(err) {
		t.Fatal("restart budget spent although nothing was restarted")
	}
	if !strings.Contains(logLines(t, e), "no enabled/active sync unit found") {
		t.Fatalf("missing no-sync-unit suspect line:\n%s", logLines(t, e))
	}
}

// A failed restart lands in the log — the latch stays armed (the
// clock is still unsynchronized) so the next budgeted cycle retries.
func TestClockSyncRestartFailureLogged(t *testing.T) {
	e := fixture(t, nil)
	e.n.cfg.HostRoot = t.TempDir()
	e.timex.Status = unix.STA_UNSYNC
	e.timex.Offset = 3_000_000
	e.sd.On("is-enabled systemd-timesyncd.service", "enabled\n")
	e.sd.On("is-active systemd-timesyncd.service", "active\n")
	e.sd.FailOn("restart systemd-timesyncd.service", errCmdFail)
	e.n.Cycle(context.Background())
	e.n.Cycle(context.Background())
	if !stateExists(e, "clock-unsync") {
		t.Fatal("clock-unsync latch missing after failed restart")
	}
	if !strings.Contains(logLines(t, e),
		"systemd-timesyncd.service restart failed") {
		t.Fatalf("missing restart-failure log:\n%s", logLines(t, e))
	}
}

func TestClockSyncINC11SlewVsStepGuards(t *testing.T) {
	t.Run("control-plane, etcd, and kine DB hosts are strictly slew-only (never restart NTP)", func(t *testing.T) {
		roles := []struct {
			name string
			file string
		}{
			{"etc_k0scontroller", filepath.Join("etc", "systemd", "system", "k0scontroller.service")},
			{"usrlib_k0scontroller", filepath.Join("usr", "lib", "systemd", "system", "k0scontroller.service")},
			{"etc_kine", filepath.Join("etc", "systemd", "system", "kine.service")},
			{"usrlib_etcd", filepath.Join("usr", "lib", "systemd", "system", "etcd.service")},
			{"kinedb_env", filepath.Join("opt", "apps", "postgres", ".env")},
		}
		for _, r := range roles {
			t.Run(r.name, func(t *testing.T) {
				e := fixture(t, nil)
				root := t.TempDir()
				e.n.cfg.HostRoot = root
				testutil.WriteFile(t, filepath.Join(root, r.file), "role=true\n")
				e.timex.Status = unix.STA_UNSYNC
				e.timex.Offset = 3_000_000 // +3s slow (would restart unheld worker)
				e.sd.On("is-enabled systemd-timesyncd.service", "enabled\n")
				e.sd.On("is-active systemd-timesyncd.service", "active\n")
				e.sd.On("restart systemd-timesyncd.service", "")
				e.n.Cycle(context.Background())
				e.n.Cycle(context.Background())
				if !stateExists(e, "clock-unsync") {
					t.Fatalf("%s: clock-unsync latch missing", r.name)
				}
				if e.sd.Ran("restart") {
					t.Fatalf("%s: restarted NTP daemon despite slew-only role: cmds=%v", r.name, e.sd.Cmds())
				}
				if _, err := os.Stat(filepath.Join(e.state, "last-ntp-restart")); !os.IsNotExist(err) {
					t.Fatalf("%s: spent last-ntp-restart budget", r.name)
				}
			})
		}
	})

	t.Run("uncordoned worker forbids backward step, unknown offset=0, and >10s forward step; cordoned allows unless held", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			coord       *nodecoord.Coord
			timex       unix.Timex
			wantRestart bool
		}{
			{
				name:        "coord_nil_fail_closed_backward",
				coord:       nil,
				timex:       unix.Timex{Status: unix.STA_UNSYNC, Offset: -3_000_000}, // -3s kernel = +3s fast
				wantRestart: false,
			},
			{
				name:        "coord_nil_fail_closed_unsynced_zero_offset",
				coord:       nil,
				timex:       unix.Timex{Status: unix.STA_UNSYNC, Offset: 0},
				wantRestart: false,
			},
			{
				name:        "coord_nil_fail_closed_esterror_zero_offset",
				coord:       nil,
				timex:       unix.Timex{Status: 0, Esterror: 600_000, Offset: 0},
				wantRestart: false,
			},
			{
				name: "uncordoned_worker_forbids_backward_step",
				coord: &nodecoord.Coord{
					GetNode: func(context.Context) (map[string]string, []string, error) {
						return map[string]string{}, nil, nil
					},
				},
				timex:       unix.Timex{Status: unix.STA_UNSYNC, Offset: -3_000_000},
				wantRestart: false,
			},
			{
				name: "uncordoned_worker_forbids_forward_over_10s",
				coord: &nodecoord.Coord{
					GetNode: func(context.Context) (map[string]string, []string, error) {
						return map[string]string{}, nil, nil
					},
				},
				timex:       unix.Timex{Status: unix.STA_UNSYNC, Offset: 15_000_000}, // +15s kernel = -15s slow
				wantRestart: false,
			},
			{
				name: "uncordoned_worker_held_forbids_bounded_forward",
				coord: &nodecoord.Coord{
					Now: func() time.Time { return time.Unix(1_700_000_000, 0) },
					GetNode: func(context.Context) (map[string]string, []string, error) {
						return map[string]string{
							nodecond.AnnoClusterMaintenanceUntil: time.Unix(1_700_000_300, 0).UTC().Format(time.RFC3339),
						}, nil, nil
					},
				},
				timex:       unix.Timex{Status: unix.STA_UNSYNC, Offset: 3_000_000},
				wantRestart: false,
			},
			{
				name: "cordoned_worker_held_still_forbids_backward",
				coord: &nodecoord.Coord{
					Now: func() time.Time { return time.Unix(1_700_000_000, 0) },
					GetNode: func(context.Context) (map[string]string, []string, error) {
						return map[string]string{
							nodecond.AnnoClusterMaintenanceUntil: time.Unix(1_700_000_300, 0).UTC().Format(time.RFC3339),
						}, []string{nodecoord.TaintNodeUnschedulable}, nil
					},
				},
				timex:       unix.Timex{Status: unix.STA_UNSYNC, Offset: -3_000_000},
				wantRestart: false,
			},
			{
				name: "cordoned_worker_allows_backward_step",
				coord: &nodecoord.Coord{
					GetNode: func(context.Context) (map[string]string, []string, error) {
						return map[string]string{}, []string{nodecoord.TaintNodeUnschedulable}, nil
					},
				},
				timex:       unix.Timex{Status: unix.STA_UNSYNC, Offset: -3_000_000},
				wantRestart: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := fixture(t, nil)
				e.n.cfg.HostRoot = t.TempDir()
				e.n.cfg.Coord = tc.coord
				e.timex = tc.timex
				e.sd.On("is-enabled systemd-timesyncd.service", "enabled\n")
				e.sd.On("is-active systemd-timesyncd.service", "active\n")
				e.sd.On("restart systemd-timesyncd.service", "")
				e.n.Cycle(context.Background())
				e.n.Cycle(context.Background())
				if !stateExists(e, "clock-unsync") {
					t.Fatal("clock-unsync latch missing")
				}
				if got := e.sd.Ran("restart systemd-timesyncd.service"); got != tc.wantRestart {
					t.Fatalf("restarted=%v want %v (cmds=%v)", got, tc.wantRestart, e.sd.Cmds())
				}
			})
		}
	})
}
