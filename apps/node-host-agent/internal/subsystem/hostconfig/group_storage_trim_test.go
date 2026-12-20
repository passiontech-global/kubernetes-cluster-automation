package hostconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFstrimTimerConverge(t *testing.T) {
	t.Run("unset skips cleanly", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/usr/lib/systemd/system/fstrim.timer", "[Timer]\nOnCalendar=weekly\n")
		c := loadCyc(t, r, vars, "node-b")
		c.convergeFstrimTimer()
		if c.errs != 0 {
			t.Fatalf("errs=%d, want 0", c.errs)
		}
		if hostExists(r, fstrimTimerDropIn) {
			t.Fatal("drop-in written when fstrim_timer_enabled is unset")
		}
		if len(sr.CallsMatching("fstrim.timer")) > 0 {
			t.Fatalf("fstrim.timer touched when unset: %v", sr.Calls())
		}
	})

	t.Run("enabled without unit file skips cleanly", func(t *testing.T) {
		vars := writeVarsDir(t, "fstrim_timer_enabled: true\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "node-b")
		c.convergeFstrimTimer()
		if c.errs != 0 {
			t.Fatalf("errs=%d, want 0", c.errs)
		}
		if hostExists(r, fstrimTimerDropIn) {
			t.Fatal("drop-in written without fstrim.timer unit")
		}
	})

	t.Run("enabled converges drop-in idempotently", func(t *testing.T) {
		vars := writeVarsDir(t, "fstrim_timer_enabled: true\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/usr/lib/systemd/system/fstrim.timer", "[Timer]\nOnCalendar=weekly\n")

		c := loadCyc(t, r, vars, "node-b")
		c.convergeFstrimTimer()
		if c.errs != 0 {
			t.Fatalf("errs=%d, want 0", c.errs)
		}
		got := hostRead(t, r, fstrimTimerDropIn)
		for _, want := range []string{
			"OnCalendar=\n",
			"OnCalendar=Sun *-*-* 04:00:00",
			"RandomizedDelaySec=1h",
			"Persistent=true",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("drop-in missing %q:\n%s", want, got)
			}
		}
		if len(sr.CallsMatching("systemctl daemon-reload")) != 1 {
			t.Fatalf("expected 1 daemon-reload, got %v", sr.Calls())
		}
		if len(sr.CallsMatching("systemctl enable fstrim.timer")) != 1 {
			t.Fatalf("expected enable fstrim.timer, got %v", sr.Calls())
		}
		if len(sr.CallsMatching("systemctl restart fstrim.timer")) != 1 {
			t.Fatalf("expected restart fstrim.timer on change, got %v", sr.Calls())
		}

		// Idempotent second run: no daemon-reload and no restart.
		sr.ClearLog()
		c2 := loadCyc(t, r, vars, "node-b")
		c2.convergeFstrimTimer()
		if len(sr.CallsMatching("systemctl daemon-reload")) != 0 ||
			len(sr.CallsMatching("systemctl restart fstrim.timer")) != 0 {
			t.Fatalf("unexpected reload/restart on unchanged cycle: %v", sr.Calls())
		}
	})

	t.Run("explicit false removes managed drop-in only", func(t *testing.T) {
		vars := writeVarsDir(t, "fstrim_timer_enabled: false\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, fstrimTimerDropIn, fstrimTimerBody)
		c := loadCyc(t, r, vars, "node-b")
		c.convergeFstrimTimer()
		if hostExists(r, fstrimTimerDropIn) {
			t.Fatal("managed drop-in not removed when disabled")
		}
		if len(sr.CallsMatching("systemctl daemon-reload")) != 1 {
			t.Fatalf("expected daemon-reload after removal, got %v", sr.Calls())
		}

		sr.ClearLog()
		hostWrite(t, r, fstrimTimerDropIn, "# unmanaged custom timer\n[Timer]\n")
		c.convergeFstrimTimer()
		if !hostExists(r, fstrimTimerDropIn) {
			t.Fatal("unmanaged drop-in should be preserved")
		}
	})
}

func TestFstrimCronAndDisableCleanup(t *testing.T) {
	mkDanglingSymlink := func(t *testing.T, r *Reconciler, hostRel, target string) {
		t.Helper()
		dst := r.hp(hostRel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, dst); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("explicit false removes drop_caches and hourly fstrim idempotently", func(t *testing.T) {
		vars := writeVarsDir(t, "fstrim_timer_enabled: false\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, cronHourlyFree, "#!/bin/sh\necho 1 > /proc/sys/vm/drop_caches\n")
		hostWrite(t, r, cronHourlyFstrim, "#!/bin/sh\nfstrim /\n")
		c := loadCyc(t, r, vars, "node-b")
		c.convergeFstrimTimer()
		if c.errs != 0 {
			t.Fatalf("errs=%d, want 0", c.errs)
		}
		if hostExists(r, cronHourlyFree) {
			t.Fatal("/etc/cron.hourly/free was not removed")
		}
		if hostExists(r, cronHourlyFstrim) {
			t.Fatal("/etc/cron.hourly/fstrim was not removed")
		}
		sr.ClearLog()
		c.convergeFstrimTimer()
		if c.errs != 0 || len(sr.Calls()) != 0 {
			t.Fatalf("second cycle not idempotent: errs=%d calls=%v", c.errs, sr.Calls())
		}
	})

	t.Run("unset removes drop_caches and hourly fstrim without disabling timer", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, cronHourlyFree, "#!/bin/sh\necho 1 > /proc/sys/vm/drop_caches\n")
		hostWrite(t, r, cronHourlyFstrim, "#!/bin/sh\nfstrim /\n")
		timerLink := "/etc/systemd/system/timers.target.wants/fstrim.timer"
		mkDanglingSymlink(t, r, timerLink, "/lib/systemd/system/fstrim.timer")

		c := loadCyc(t, r, vars, "node-b")
		c.convergeFstrimTimer()
		if hostExists(r, cronHourlyFree) || hostExists(r, cronHourlyFstrim) {
			t.Fatal("expected /etc/cron.hourly/{free,fstrim} removed when unset")
		}
		if _, err := os.Lstat(r.hp(timerLink)); err != nil {
			t.Fatalf("timer symlink should stay untouched when unset: %v", err)
		}
		if n := len(sr.CallsMatching("systemctl disable")); n != 0 {
			t.Fatalf("unexpected systemctl disable when unset: %v", sr.Calls())
		}
	})

	t.Run("enabled removes drop_caches but preserves hourly fstrim", func(t *testing.T) {
		vars := writeVarsDir(t, "fstrim_timer_enabled: true\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/usr/lib/systemd/system/fstrim.timer", "[Timer]\nOnCalendar=weekly\n")
		hostWrite(t, r, cronHourlyFree, "#!/bin/sh\necho 1 > /proc/sys/vm/drop_caches\n")
		hostWrite(t, r, cronHourlyFstrim, "#!/bin/sh\nfstrim /\n")

		c := loadCyc(t, r, vars, "node-b")
		c.convergeFstrimTimer()
		if hostExists(r, cronHourlyFree) {
			t.Fatal("/etc/cron.hourly/free should still be removed when timer enabled")
		}
		if !hostExists(r, cronHourlyFstrim) {
			t.Fatal("/etc/cron.hourly/fstrim should not be removed by enabled branch")
		}
	})

	t.Run("explicit false disables dangling fstrim.timer symlink idempotently", func(t *testing.T) {
		for _, hostPath := range fstrimTimerHostPaths {
			t.Run(filepath.Base(filepath.Dir(hostPath)), func(t *testing.T) {
				vars := writeVarsDir(t, "fstrim_timer_enabled: false\n")
				sr := newScripted(nil, nil)
				r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
					VarsDir: vars, Runner: sr}, nil)
				if err != nil {
					t.Fatal(err)
				}
				mkDanglingSymlink(t, r, hostPath, "/lib/systemd/system/fstrim.timer")

				c := loadCyc(t, r, vars, "node-b")
				c.convergeFstrimTimer()
				if n := len(sr.CallsMatching("systemctl disable --now fstrim.timer")); n != 1 {
					t.Fatalf("expected 1 DisableNow call for %s, got %v", hostPath, sr.Calls())
				}

				if err := os.Remove(r.hp(hostPath)); err != nil {
					t.Fatal(err)
				}
				sr.ClearLog()
				c.convergeFstrimTimer()
				if n := len(sr.CallsMatching("systemctl disable")); n != 0 {
					t.Fatalf("expected no DisableNow after symlink removed, got %v", sr.Calls())
				}
			})
		}
	})
}

func TestFstrimTimerDaemonSetModeWithoutUsrLib(t *testing.T) {
	t.Run("detected_via_systemd_load_state", func(t *testing.T) {
		vars := writeVarsDir(t, "fstrim_timer_enabled: true\n")
		sr := newScripted(map[string]string{
			"systemctl show -p LoadState --value fstrim.timer": "loaded",
		}, nil)
		r, err := New(Config{
			NodeName:   "node-b",
			HostRoot:   t.TempDir(),
			VarsDir:    vars,
			Standalone: false,
			Runner:     sr,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "node-b")
		c.convergeFstrimTimer()
		if c.errs != 0 {
			t.Fatalf("errs=%d, want 0", c.errs)
		}
		if !hostExists(r, fstrimTimerDropIn) {
			t.Fatal("DaemonSet mode skipped fstrim.timer drop-in despite LoadState=loaded")
		}
		if len(sr.CallsMatching("systemctl enable fstrim.timer")) != 1 {
			t.Fatalf("DaemonSet mode did not enable fstrim.timer: %v", sr.Calls())
		}
	})

	t.Run("detected_via_timers_target_wants", func(t *testing.T) {
		vars := writeVarsDir(t, "fstrim_timer_enabled: true\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{
			NodeName: "node-b",
			HostRoot: t.TempDir(),
			VarsDir:  vars,
			Runner:   sr,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/etc/systemd/system/timers.target.wants/fstrim.timer", "[Timer]\n")
		c := loadCyc(t, r, vars, "node-b")
		c.convergeFstrimTimer()
		if !hostExists(r, fstrimTimerDropIn) {
			t.Fatal("timers.target.wants/fstrim.timer was not detected by unitFileExists")
		}
	})
}
