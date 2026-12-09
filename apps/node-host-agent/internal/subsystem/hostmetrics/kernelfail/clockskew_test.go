// clockskew_test.go — unit tests for timedatectl timesync-status parsing and
// the adjtimex -> timesyncd fallback flow in clockSkewProbe/checkClockSkew.
package kernelfail

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/escalate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/systemd"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestParseTimesyncStatusOffset(t *testing.T) {
	cases := []struct {
		name       string
		out        string
		wantOff    float64
		wantSynced bool
		wantOK     bool
	}{
		{
			name: "healthy positive ms offset (local slow -> negative unified offset)",
			out: "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
				"Poll interval: 4min 16s (min: 32s; max 4min 16s)\n" +
				"         Leap: normal\n" +
				"       Offset: +1.238ms\n" +
				" Packet count: 42\n",
			wantOff:    -0.001238,
			wantSynced: true,
			wantOK:     true,
		},
		{
			name: "healthy negative ms offset (local fast -> positive unified offset)",
			out: "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
				"       Offset: -40.430ms\n" +
				" Packet count: 12\n",
			wantOff:    0.04043,
			wantSynced: true,
			wantOK:     true,
		},
		{
			name: "large negative seconds offset (local fast -> positive unified offset)",
			out: "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
				"       Offset: -7.803s\n" +
				" Packet count: 5\n",
			wantOff:    7.803,
			wantSynced: true,
			wantOK:     true,
		},
		{
			name: "microseconds us and unicode micro sign",
			out: "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
				"       Offset: +500us\n" +
				" Packet count: 3\n",
			wantOff:    -0.0005,
			wantSynced: true,
			wantOK:     true,
		},
		{
			name: "unicode microsecond unit",
			out: "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
				"       Offset: -250µs\n" +
				" Packet count: 3\n",
			wantOff:    0.00025,
			wantSynced: true,
			wantOK:     true,
		},
		{
			name: "minutes unit",
			out: "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
				"       Offset: +2.5min\n" +
				" Packet count: 2\n",
			wantOff:    -150.0,
			wantSynced: true,
			wantOK:     true,
		},
		{
			name: "compound systemd timespan min + s",
			out: "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
				"       Offset: -1min 7.803s\n" +
				" Packet count: 4\n",
			wantOff:    67.803,
			wantSynced: true,
			wantOK:     true,
		},
		{
			name: "zero offset without unit",
			out: "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
				"       Offset: 0\n" +
				" Packet count: 1\n",
			wantOff:    0,
			wantSynced: true,
			wantOK:     true,
		},
		{
			name: "packet count zero signals silent stall",
			out: "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
				"Poll interval: 32s (min: 32s; max 4min 16s)\n" +
				" Packet count: 0\n",
			wantOff:    0,
			wantSynced: false,
			wantOK:     true,
		},
		{
			name: "server n/a and packet count zero signals silent stall",
			out: "       Server: n/a\n" +
				"Poll interval: 0 (min: 32s; max 4min 16s)\n" +
				" Packet count: 0\n",
			wantOff:    0,
			wantSynced: false,
			wantOK:     true,
		},
		{
			name: "server (null) signals unsynced",
			out: "       Server: (null)\n" +
				"       Offset: -3.2s\n" +
				" Packet count: 1\n",
			wantOff:    3.2,
			wantSynced: false,
			wantOK:     true,
		},
		{
			name: "missing server line marks unsynced while preserving offset",
			out: "Poll interval: 32s\n" +
				"       Offset: -7.803s\n" +
				" Packet count: 5\n",
			wantOff:    7.803,
			wantSynced: false,
			wantOK:     true,
		},
		{
			name:   "empty output is unparseable",
			out:    "",
			wantOK: false,
		},
		{
			name:   "garbage output is unparseable",
			out:    "Failed to query server: Unit not found\n",
			wantOK: false,
		},
		{
			name: "synced server without offset line is truncated/invalid",
			out: "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
				" Packet count: 10\n",
			wantOK: false,
		},
		{
			name: "corrupt offset on synced server is invalid",
			out: "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
				"       Offset: bogus\n" +
				" Packet count: 10\n",
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			off, synced, ok := parseTimesyncStatusOffset(tc.out)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (off=%v synced=%v)", ok, tc.wantOK, off, synced)
			}
			if !ok {
				return
			}
			if synced != tc.wantSynced {
				t.Fatalf("synced = %v, want %v (off=%v)", synced, tc.wantSynced, off)
			}
			if math.Abs(off-tc.wantOff) > 1e-9 {
				t.Fatalf("off = %.9f, want %.9f", off, tc.wantOff)
			}
		})
	}
}

func TestClockSkewProbeTimesyncdFallback(t *testing.T) {
	t.Run("silent stall: adjtimex clean but timedatectl reports +7.803s slow -> restarts and latches", func(t *testing.T) {
		f := kfixture(t)
		testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "timedatectl"), "#!/bin/sh\n")
		now := time.Unix(1_700_000_000, 0)
		f.deps.Clock.Set(func() time.Time { return now })
		// Kernel adjtimex looks healthy: STA_UNSYNC=0 and tiny +2ms offset.
		f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
			tx.Offset = 2_000_000 // +2ms in ns
			tx.Status = unix.STA_NANO
			return 0, nil
		}
		var restarted int
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			switch strings.Join(argv, " ") {
			case "timedatectl timesync-status":
				// Positive timedatectl Offset (+7.803s) = local clock 7.803s SLOW ->
				// bounded forward step allowed on unheld worker.
				return "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
					"       Offset: +7.803s\n" +
					" Packet count: 9\n", nil
			case "systemctl is-active systemd-timesyncd.service":
				return "active\n", nil
			case "systemctl restart systemd-timesyncd.service":
				restarted++
				return "", nil
			default:
				t.Fatalf("unexpected RunHostCmd: %v", argv)
				return "", nil
			}
		}

		for i := 0; i < clockSkewLatchNeeded; i++ {
			f.r.checkClockSkew(context.Background())
		}
		if restarted != 1 {
			t.Fatalf("timesyncd restarts = %d, want 1 (rate-limited across ticks)", restarted)
		}
		if _, err := os.Stat(filepath.Join(f.deps.StateDir, "state-clock-skew")); err != nil {
			t.Fatal("state-clock-skew latch missing after 5 ticks of +7.803s timesyncd offset")
		}
	})

	t.Run("silent stall: adjtimex clean but timedatectl reports -7.803s fast -> blocked uncordoned, restarts when cordoned", func(t *testing.T) {
		f := kfixture(t)
		testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "timedatectl"), "#!/bin/sh\n")
		f.r.deps.Coord = &nodecoord.Coord{
			GetNode: func(context.Context) (map[string]string, []string, error) {
				return map[string]string{}, nil, nil // uncordoned
			},
		}
		f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
			tx.Offset = 500_000
			tx.Status = unix.STA_NANO
			return 0, nil
		}
		restarted := false
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			switch strings.Join(argv, " ") {
			case "timedatectl timesync-status":
				// Negative timedatectl Offset (-7.803s) = local clock 7.803s FAST -> backward step!
				return "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
					"       Offset: -7.803s\n" +
					" Packet count: 9\n", nil
			case "systemctl is-active systemd-timesyncd.service":
				return "active\n", nil
			case "systemctl restart systemd-timesyncd.service":
				restarted = true
				return "", nil
			default:
				return "", nil
			}
		}
		f.r.checkClockSkew(context.Background())
		if restarted {
			t.Fatal("timedatectl Offset -7.803s (local fast / backward step) restarted timesyncd on uncordoned worker")
		}

		// Cordoned worker allows the backward step.
		f.r.deps.Coord = &nodecoord.Coord{
			GetNode: func(context.Context) (map[string]string, []string, error) {
				return map[string]string{}, []string{taintNodeUnschedulable}, nil
			},
		}
		f.r.timesyncHealthyAt = time.Time{}
		f.r.checkClockSkew(context.Background())
		if !restarted {
			t.Fatal("cordoned worker did not restart timesyncd on timedatectl Offset -7.803s")
		}
	})

	t.Run("silent stall: Packet count 0 / Server n/a with off==0 blocked uncordoned, restarts when cordoned", func(t *testing.T) {
		f := kfixture(t)
		testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "timedatectl"), "#!/bin/sh\n")
		f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
			tx.Offset = 0
			tx.Status = unix.STA_NANO
			return 0, nil
		}
		restarted := false
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			switch strings.Join(argv, " ") {
			case "timedatectl timesync-status":
				return "       Server: n/a\nPoll interval: 0\n Packet count: 0\n", nil
			case "systemctl is-active systemd-timesyncd.service":
				return "active\n", nil
			case "systemctl restart systemd-timesyncd.service":
				restarted = true
				return "", nil
			default:
				t.Fatalf("unexpected RunHostCmd: %v", argv)
				return "", nil
			}
		}

		off, synced, ok := f.r.clockSkewProbe(context.Background())
		if !ok || synced || off != 0 {
			t.Fatalf("probe = (off=%v, synced=%v, ok=%v), want (0, false, true)", off, synced, ok)
		}
		// Coord == nil (fail-closed) -> must NOT restart when !synced && off == 0.
		f.r.checkClockSkew(context.Background())
		if restarted {
			t.Fatal("timesyncd restarted on uncordoned/unknown worker when !synced and off==0")
		}
		// Cordoned worker -> allowed to restart.
		f.r.deps.Coord = &nodecoord.Coord{
			GetNode: func(context.Context) (map[string]string, []string, error) {
				return map[string]string{}, []string{taintNodeUnschedulable}, nil
			},
		}
		f.r.checkClockSkew(context.Background())
		if !restarted {
			t.Fatal("cordoned worker did not restart timesyncd when timedatectl reported Server: n/a / Packet count: 0")
		}
	})

	t.Run("healthy timesyncd smaller than adjtimex keeps larger magnitude and stays clean", func(t *testing.T) {
		f := kfixture(t)
		testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "timedatectl"), "#!/bin/sh\n")
		f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
			tx.Offset = -40_000_000 // -40ms in ns (local fast -> +0.04s unified)
			tx.Status = unix.STA_NANO
			return 0, nil
		}
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			if strings.Join(argv, " ") == "timedatectl timesync-status" {
				return "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
					"       Offset: +1.238ms\n" +
					" Packet count: 42\n", nil
			}
			t.Fatalf("unexpected RunHostCmd: %v", argv)
			return "", nil
		}

		off, synced, ok := f.r.clockSkewProbe(context.Background())
		if !ok || !synced || math.Abs(off-0.04) > 1e-9 {
			t.Fatalf("probe = (off=%v, synced=%v, ok=%v), want (0.04, true, true)", off, synced, ok)
		}
	})

	t.Run("timedatectl error falls back safely to adjtimex", func(t *testing.T) {
		f := kfixture(t)
		testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "timedatectl"), "#!/bin/sh\n")
		f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
			tx.Offset = 10_000_000 // +10ms in ns (local slow -> -0.01s unified)
			tx.Status = unix.STA_NANO
			return 0, nil
		}
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			if strings.Join(argv, " ") == "timedatectl timesync-status" {
				return "", errors.New("dbus unavailable")
			}
			t.Fatalf("unexpected RunHostCmd: %v", argv)
			return "", nil
		}

		off, synced, ok := f.r.clockSkewProbe(context.Background())
		if !ok || !synced || math.Abs(off-(-0.01)) > 1e-9 {
			t.Fatalf("probe = (off=%v, synced=%v, ok=%v), want (-0.01, true, true)", off, synced, ok)
		}
	})

	t.Run("chronyc host skips timedatectl on healthy adjtimex fast path", func(t *testing.T) {
		f := kfixture(t)
		testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "chronyc"), "#!/bin/sh\n")
		testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "timedatectl"), "#!/bin/sh\n")
		f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
			tx.Offset = 5_000_000 // +5ms in ns (local slow -> -0.005s unified)
			tx.Status = unix.STA_NANO
			return 0, nil
		}
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			t.Fatalf("healthy chronyc host must not fork: %v", argv)
			return "", nil
		}

		off, synced, ok := f.r.clockSkewProbe(context.Background())
		if !ok || !synced || math.Abs(off-(-0.005)) > 1e-9 {
			t.Fatalf("probe = (off=%v, synced=%v, ok=%v), want (-0.005, true, true)", off, synced, ok)
		}
	})

	t.Run("adjtimex ENOSYS falls back to timedatectl timesync-status", func(t *testing.T) {
		f := kfixture(t)
		testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "timedatectl"), "#!/bin/sh\n")
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			if strings.Join(argv, " ") == "timedatectl timesync-status" {
				return "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
					"       Offset: -40.430ms\n" +
					" Packet count: 8\n", nil
			}
			t.Fatalf("unexpected RunHostCmd: %v", argv)
			return "", nil
		}

		off, synced, ok := f.r.clockSkewProbe(context.Background())
		if !ok || !synced || math.Abs(off-0.04043) > 1e-9 {
			t.Fatalf("probe = (off=%v, synced=%v, ok=%v), want (0.04043, true, true)", off, synced, ok)
		}
	})

	t.Run("chronyc tracking failure falls back to timedatectl when present", func(t *testing.T) {
		f := kfixture(t)
		testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "chronyc"), "#!/bin/sh\n")
		testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "timedatectl"), "#!/bin/sh\n")
		f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
			tx.Offset = 1_000_000 // +1s slow in us (> 0.5s)
			tx.Status = 0
			return 0, nil
		}
		var cmds []string
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			cmd := strings.Join(argv, " ")
			cmds = append(cmds, cmd)
			switch cmd {
			case "chronyc tracking":
				return "", errors.New("chronyd not running")
			case "timedatectl timesync-status":
				return "       Server: 162.159.200.1 (time.cloudflare.com)\n" +
					"       Offset: -7.803s\n" +
					" Packet count: 5\n", nil
			default:
				t.Fatalf("unexpected RunHostCmd: %v", argv)
				return "", nil
			}
		}

		off, synced, ok := f.r.clockSkewProbe(context.Background())
		if !ok || !synced || math.Abs(off-7.803) > 1e-9 {
			t.Fatalf("probe = (off=%v, synced=%v, ok=%v), want (7.803, true, true)", off, synced, ok)
		}
		if len(cmds) != 2 || cmds[0] != "chronyc tracking" || cmds[1] != "timedatectl timesync-status" {
			t.Fatalf("cmds = %v, want [chronyc tracking, timedatectl timesync-status]", cmds)
		}
	})

	t.Run("prefers systemd.Client over RunHostCmd systemctl forks", func(t *testing.T) {
		f := kfixture(t)
		f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
			tx.Offset = 2_000_000 // +2s in us (local slow -> bounded forward step > 0.5s)
			tx.Status = 0
			return 0, nil
		}
		var sdCalls []string
		f.r.deps.Systemd = systemd.New(systemd.Config{
			HostRoot: "/",
			RunCmd: func(_ context.Context, argv []string) (string, error) {
				sdCalls = append(sdCalls, strings.Join(argv, " "))
				if len(argv) >= 3 && argv[1] == "is-active" {
					return "active\n", nil
				}
				return "", nil
			},
		})
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			t.Fatalf("RunHostCmd should not fork systemctl when Systemd client is wired: %v", argv)
			return "", nil
		}

		f.r.checkClockSkew(context.Background())
		if len(sdCalls) != 2 ||
			!strings.Contains(sdCalls[0], "is-active systemd-timesyncd.service") ||
			!strings.Contains(sdCalls[1], "restart systemd-timesyncd.service") {
			t.Fatalf("sdCalls = %v, want is-active + restart via systemd.Client", sdCalls)
		}
	})

	t.Run("rate-limits timedatectl timesync-status cross-check to 5m on healthy host", func(t *testing.T) {
		f := kfixture(t)
		now := time.Unix(1700000000, 0)
		f.deps.Clock.Set(func() time.Time { return now })
		testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "timedatectl"), "#!/bin/sh\n")
		f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
			tx.Offset = 5_000_000
			tx.Status = unix.STA_NANO
			return 0, nil
		}
		forks := 0
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			if strings.Join(argv, " ") == "timedatectl timesync-status" {
				forks++
				return "       Server: 162.159.200.1\n       Offset: +2.000ms\n Packet count: 10\n", nil
			}
			return "", nil
		}

		// Tick 1 forks once.
		if _, synced, ok := f.r.clockSkewProbe(context.Background()); !ok || !synced {
			t.Fatalf("expected healthy probe on tick 1")
		}
		// Tick 2 at +30s skips fork (rate-limited to 5m).
		now = now.Add(30 * time.Second)
		if _, synced, ok := f.r.clockSkewProbe(context.Background()); !ok || !synced {
			t.Fatalf("expected healthy probe on tick 2")
		}
		if forks != 1 {
			t.Fatalf("forks=%d want 1 within 5m rate limit", forks)
		}
		// Tick 3 at +5m re-probes once.
		now = now.Add(5 * time.Minute)
		_, _, _ = f.r.clockSkewProbe(context.Background())
		if forks != 2 {
			t.Fatalf("forks=%d want 2 after 5m elapsed", forks)
		}
	})

	t.Run("backs off timedatectl timesync-status for 5m after failure on non-timesyncd host", func(t *testing.T) {
		// M28b: failed timedatectl timesync-status must stamp timesyncAttemptedAt
		// so healthy non-timesyncd hosts don't fork every 30s forever.
		f := kfixture(t)
		now := time.Unix(1700000000, 0)
		f.deps.Clock.Set(func() time.Time { return now })
		testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "timedatectl"), "#!/bin/sh\n")
		f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
			tx.Offset = 5_000_000
			tx.Status = unix.STA_NANO
			return 0, nil
		}
		forks := 0
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			if strings.Join(argv, " ") == "timedatectl timesync-status" {
				forks++
				return "", errors.New("systemd-timesyncd not running")
			}
			return "", nil
		}

		if _, synced, ok := f.r.clockSkewProbe(context.Background()); !ok || !synced {
			t.Fatalf("expected adjtimex fallback ok=true, synced=true")
		}
		now = now.Add(30 * time.Second)
		_, _, _ = f.r.clockSkewProbe(context.Background())
		now = now.Add(30 * time.Second)
		_, _, _ = f.r.clockSkewProbe(context.Background())
		if forks != 1 {
			t.Fatalf("forks=%d want 1 within 5m failure backoff", forks)
		}
		now = now.Add(5 * time.Minute)
		_, _, _ = f.r.clockSkewProbe(context.Background())
		if forks != 2 {
			t.Fatalf("forks=%d want 2 after 5m backoff", forks)
		}
	})
}

func TestClockSkewINC11SlewVsStepGuards(t *testing.T) {
	t.Run("control-plane, etcd, and kine DB hosts are strictly slew-only even on forward skew or unsynced", func(t *testing.T) {
		roles := []struct {
			name string
			file string
		}{
			{name: "k0scontroller", file: filepath.Join("etc", "systemd", "system", "k0scontroller.service")},
			{name: "k0scontroller_usrlib", file: filepath.Join("usr", "lib", "systemd", "system", "k0scontroller.service")},
			{name: "kine_unit", file: filepath.Join("etc", "systemd", "system", "kine.service")},
			{name: "kine_usrlib", file: filepath.Join("usr", "lib", "systemd", "system", "kine.service")},
			{name: "etcd_unit", file: filepath.Join("etc", "systemd", "system", "etcd.service")},
			{name: "kine_db_env", file: filepath.Join("opt", "apps", "postgres", ".env")},
		}
		for _, role := range roles {
			t.Run(role.name, func(t *testing.T) {
				f := kfixture(t)
				testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, role.file), "role=true\n")
				testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "chronyc"), "#!/bin/sh\n")
				var stepped bool
				var escalated atomic.Int32
				var escBody string
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					b, _ := io.ReadAll(r.Body)
					escBody = string(b)
					escalated.Add(1)
					w.WriteHeader(http.StatusOK)
				}))
				defer srv.Close()
				esc := escalate.New(escalate.Config{
					WebhookURL: srv.URL,
					NodeName:   "cp-01",
					Timeout:    time.Second,
					Cooldown:   time.Minute,
				})
				defer esc.Close()
				f.r.deps.Escalate = esc
				f.r.deps.NodeName = "cp-01"
				f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
					tx.Offset = 3_000_000 // +3s in kernel adjtimex = 3s slow (would step on unheld worker)
					tx.Status = unix.STA_UNSYNC
					return 0, nil
				}
				f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
					switch strings.Join(argv, " ") {
					case "chronyc tracking":
						return "System time     : 3.0 seconds slow of NTP time\n" +
							"Leap status     : Not synchronised\n", nil
					case "chronyc makestep":
						stepped = true
						return "", nil
					default:
						stepped = true
						return "", errors.New("unexpected command: " + strings.Join(argv, " "))
					}
				}
				for i := 0; i < clockSkewLatchNeeded; i++ {
					f.r.checkClockSkew(context.Background())
				}
				if stepped {
					t.Fatalf("%s must be strictly slew-only (never run makestep or restart timesyncd)", role.name)
				}
				if _, err := os.Stat(filepath.Join(f.deps.StateDir, "state-clock-skew")); err != nil {
					t.Fatalf("%s missing ClockSkewDetected latch: %v", role.name, err)
				}
				if _, err := os.Stat(f.r.statePath(clockSteppedMarkerFile)); !os.IsNotExist(err) {
					t.Fatalf("%s wrote clock-stepped-at despite slew-only", role.name)
				}
				deadline := time.Now().Add(2 * time.Second)
				for escalated.Load() == 0 && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if escalated.Load() == 0 || !strings.Contains(escBody, "ClockSkewDetected") {
					t.Fatalf("%s expected ClockSkewDetected escalation, count=%d body=%q", role.name, escalated.Load(), escBody)
				}
			})
		}
	})

	t.Run("worker forbids backward step >1.0s unless cordoned (fail-closed on nil/error/uncordoned)", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			coord       *nodecoord.Coord
			wantStepped bool
		}{
			{
				name:        "coord_nil_fail_closed",
				coord:       nil,
				wantStepped: false,
			},
			{
				name: "coord_getnode_error_fail_closed",
				coord: &nodecoord.Coord{
					GetNode: func(context.Context) (map[string]string, []string, error) {
						return nil, nil, errors.New("apiserver timeout")
					},
				},
				wantStepped: false,
			},
			{
				name: "worker_uncordoned_forbids_backward_step",
				coord: &nodecoord.Coord{
					GetNode: func(context.Context) (map[string]string, []string, error) {
						return nil, []string{"node.kubernetes.io/disk-pressure"}, nil
					},
				},
				wantStepped: false,
			},
			{
				name: "worker_cordoned_allows_backward_step",
				coord: &nodecoord.Coord{
					GetNode: func(context.Context) (map[string]string, []string, error) {
						return nil, []string{taintNodeUnschedulable}, nil
					},
				},
				wantStepped: true,
			},
			{
				name: "worker_cordoned_with_maintenance_hold_suppresses_backward_step",
				coord: &nodecoord.Coord{
					GetNode: func(context.Context) (map[string]string, []string, error) {
						return map[string]string{
							nodecond.AnnoClusterMaintenanceUntil: "2099-01-01T00:00:00Z",
						}, []string{taintNodeUnschedulable}, nil
					},
				},
				wantStepped: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := kfixture(t)
				testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "chronyc"), "#!/bin/sh\n")
				f.r.deps.Coord = tc.coord
				f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
					tx.Offset = -3_000_000 // -3s kernel = +3s local fast (backward step)
					tx.Status = 0
					return 0, nil
				}
				var stepped bool
				f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
					switch strings.Join(argv, " ") {
					case "chronyc tracking":
						return "System time     : 3.0 seconds fast of NTP time\nLeap status     : Normal\n", nil
					case "chronyc makestep":
						stepped = true
						return "", nil
					default:
						return "", errors.New("unexpected: " + strings.Join(argv, " "))
					}
				}
				for i := 0; i < clockSkewLatchNeeded; i++ {
					f.r.checkClockSkew(context.Background())
				}
				if stepped != tc.wantStepped {
					t.Fatalf("stepped=%v want %v", stepped, tc.wantStepped)
				}
				if _, err := os.Stat(filepath.Join(f.deps.StateDir, "state-clock-skew")); err != nil {
					t.Fatalf("state-clock-skew latch missing: %v", err)
				}
				_, markerErr := os.Stat(f.r.statePath(clockSteppedMarkerFile))
				if tc.wantStepped && markerErr != nil {
					t.Fatalf("clock-stepped-at marker missing after step: %v", markerErr)
				}
				if !tc.wantStepped && !os.IsNotExist(markerErr) {
					t.Fatalf("clock-stepped-at marker written when step suppressed")
				}
			})
		}
	})

	t.Run("worker bounded forward step gated behind HoldLocalAction and <=10s bound", func(t *testing.T) {
		now := time.Unix(1_700_000_000, 0)

		t.Run("held_by_maintenance_suppresses_forward_step", func(t *testing.T) {
			f := kfixture(t)
			testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "chronyc"), "#!/bin/sh\n")
			f.r.deps.Coord = &nodecoord.Coord{
				Now: func() time.Time { return now },
				GetNode: func(context.Context) (map[string]string, []string, error) {
					return map[string]string{
						nodecond.AnnoClusterMaintenanceUntil: now.Add(5 * time.Minute).UTC().Format(time.RFC3339),
					}, nil, nil
				},
			}
			f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
				tx.Offset = 4_000_000 // +4s kernel = -4s slow (inside 0.5..10s)
				tx.Status = 0
				return 0, nil
			}
			var stepped bool
			f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
				if strings.Join(argv, " ") == "chronyc tracking" {
					return "System time     : 4.0 seconds slow of NTP time\nLeap status     : Normal\n", nil
				}
				if strings.Join(argv, " ") == "chronyc makestep" {
					stepped = true
				}
				return "", nil
			}
			f.r.checkClockSkew(context.Background())
			if stepped {
				t.Fatal("forward step must be suppressed when HoldLocalAction is active")
			}
		})

		t.Run("unheld_worker_steps_forward_inside_10s_bound", func(t *testing.T) {
			f := kfixture(t)
			testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "chronyc"), "#!/bin/sh\n")
			f.r.deps.Coord = &nodecoord.Coord{
				Now: func() time.Time { return now },
				GetNode: func(context.Context) (map[string]string, []string, error) {
					return map[string]string{}, nil, nil
				},
			}
			f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
				tx.Offset = 4_000_000 // +4s kernel = -4s slow
				tx.Status = 0
				return 0, nil
			}
			var stepped bool
			f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
				if strings.Join(argv, " ") == "chronyc tracking" {
					return "System time     : 4.0 seconds slow of NTP time\nLeap status     : Normal\n", nil
				}
				if strings.Join(argv, " ") == "chronyc makestep" {
					stepped = true
					return "", nil
				}
				return "", nil
			}
			f.r.checkClockSkew(context.Background())
			if !stepped {
				t.Fatal("bounded forward step (-4s) on unheld worker did not run makestep")
			}
			if _, err := os.Stat(f.r.statePath(clockSteppedMarkerFile)); err != nil {
				t.Fatalf("clock-stepped-at missing after forward step: %v", err)
			}
		})

		t.Run("uncordoned_worker_rejects_forward_step_over_10s", func(t *testing.T) {
			f := kfixture(t)
			testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "usr", "bin", "chronyc"), "#!/bin/sh\n")
			f.r.deps.Coord = &nodecoord.Coord{
				Now: func() time.Time { return now },
				GetNode: func(context.Context) (map[string]string, []string, error) {
					return map[string]string{}, nil, nil
				},
			}
			f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
				tx.Offset = 15_000_000 // +15s kernel = -15s slow (> 10s bound)
				tx.Status = 0
				return 0, nil
			}
			var stepped bool
			f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
				if strings.Join(argv, " ") == "chronyc tracking" {
					return "System time     : 15.0 seconds slow of NTP time\nLeap status     : Normal\n", nil
				}
				if strings.Join(argv, " ") == "chronyc makestep" {
					stepped = true
				}
				return "", nil
			}
			f.r.checkClockSkew(context.Background())
			if stepped {
				t.Fatal("forward step >10s on uncordoned worker must be slew-only")
			}
		})
	})

	t.Run("all three probes agree on sign on systemd-timesyncd worker (adjtimex vs timedatectl)", func(t *testing.T) {
		// Regression test for B-1: without chronyc, adjtimex negative Offset
		// (-3s = local clock 3s FAST) MUST be blocked on uncordoned worker!
		f := kfixture(t)
		f.r.deps.Coord = &nodecoord.Coord{
			GetNode: func(context.Context) (map[string]string, []string, error) {
				return map[string]string{}, nil, nil // uncordoned
			},
		}
		f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
			tx.Offset = -3_000_000_000 // -3s in ns (local clock 3s FAST -> backward step)
			tx.Status = unix.STA_NANO
			return 0, nil
		}
		restarted := false
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			if strings.Join(argv, " ") == "systemctl restart systemd-timesyncd.service" {
				restarted = true
			}
			return "active\n", nil
		}
		f.r.checkClockSkew(context.Background())
		if restarted {
			t.Fatal("adjtimex -3s (local fast / backward step) restarted timesyncd on uncordoned worker")
		}

		// Positive kernel adjtimex (+3s = local clock 3s SLOW -> bounded forward step)
		// MUST be allowed on unheld worker.
		f.r.deps.Adjtimex = func(tx *unix.Timex) (int, error) {
			tx.Offset = 3_000_000_000 // +3s in ns (local clock 3s SLOW)
			tx.Status = unix.STA_NANO
			return 0, nil
		}
		f.r.checkClockSkew(context.Background())
		if !restarted {
			t.Fatal("adjtimex +3s (local slow / bounded forward step) did not restart timesyncd on unheld worker")
		}
	})
}
