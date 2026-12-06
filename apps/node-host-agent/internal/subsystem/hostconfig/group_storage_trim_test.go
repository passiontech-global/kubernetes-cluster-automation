package hostconfig

import (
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
