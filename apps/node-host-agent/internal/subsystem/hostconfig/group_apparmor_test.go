package hostconfig

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildkitRootlessAppArmor(t *testing.T) {
	t.Run("unset skips cleanly", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(nil, nil)
		hr := t.TempDir()
		r, err := New(Config{NodeName: "node-b", HostRoot: hr,
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, filepath.Join("proc", apparmorUsernsRestrictRel), "1\n")
		hostWrite(t, r, "/usr/sbin/apparmor_parser", "#!/bin/sh\n")
		c := loadCyc(t, r, vars, "node-b")
		c.convergeBuildkitAppArmor()
		if c.errs != 0 || hostExists(r, buildkitRootlessAppArmorPath) {
			t.Fatalf("errs=%d exists=%v, want 0/false when unset", c.errs, hostExists(r, buildkitRootlessAppArmorPath))
		}
	})

	t.Run("skips when userns sysctl absent or parser missing", func(t *testing.T) {
		vars := writeVarsDir(t, "buildkit_rootless_apparmor_enabled: true\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/usr/sbin/apparmor_parser", "#!/bin/sh\n")
		c := loadCyc(t, r, vars, "node-b")
		c.convergeBuildkitAppArmor()
		if c.errs != 0 || hostExists(r, buildkitRootlessAppArmorPath) {
			t.Fatalf("expected skip when userns sysctl absent: errs=%d exists=%v", c.errs, hostExists(r, buildkitRootlessAppArmorPath))
		}

		// Now add sysctl, remove parser.
		r2, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r2, filepath.Join("proc", apparmorUsernsRestrictRel), "1\n")
		c2 := loadCyc(t, r2, vars, "node-b")
		c2.convergeBuildkitAppArmor()
		if c2.errs != 0 || hostExists(r2, buildkitRootlessAppArmorPath) {
			t.Fatalf("expected skip when parser absent: errs=%d exists=%v", c2.errs, hostExists(r2, buildkitRootlessAppArmorPath))
		}
	})

	t.Run("converges profile, reloads once, never disables host restriction", func(t *testing.T) {
		vars := writeVarsDir(t, "buildkit_rootless_apparmor_enabled: true\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, filepath.Join("proc", apparmorUsernsRestrictRel), "1\n")
		hostWrite(t, r, "/usr/sbin/apparmor_parser", "#!/bin/sh\n")

		c := loadCyc(t, r, vars, "node-b")
		c.convergeBuildkitAppArmor()
		if c.errs != 0 {
			t.Fatalf("errs=%d, want 0", c.errs)
		}
		profile := hostRead(t, r, buildkitRootlessAppArmorPath)
		for _, want := range []string{
			"abi <abi/4.0>,",
			"profile buildkit-rootless flags=(attach_disconnected,mediate_deleted)",
			"userns,",
		} {
			if !strings.Contains(profile, want) {
				t.Fatalf("profile missing %q:\n%s", want, profile)
			}
		}
		if len(sr.CallsMatching("apparmor_parser -r /etc/apparmor.d/buildkit-rootless")) != 1 {
			t.Fatalf("expected 1 apparmor_parser -r call, got %v", sr.Calls())
		}
		// Ensure host-wide userns restriction sysctl is untouched.
		if got := hostRead(t, r, filepath.Join("proc", apparmorUsernsRestrictRel)); got != "1\n" {
			t.Fatalf("host userns restriction modified: %q", got)
		}

		// Idempotent second converge: no reload.
		sr.ClearLog()
		c2 := loadCyc(t, r, vars, "node-b")
		c2.convergeBuildkitAppArmor()
		if len(sr.CallsMatching("apparmor_parser")) != 0 {
			t.Fatalf("unexpected apparmor_parser call on unchanged profile: %v", sr.Calls())
		}
	})

	t.Run("parser failure counts cycle error", func(t *testing.T) {
		vars := writeVarsDir(t, "buildkit_rootless_apparmor_enabled: true\n")
		sr := newScripted(nil, map[string]bool{"apparmor_parser -r": true})
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, filepath.Join("proc", apparmorUsernsRestrictRel), "1\n")
		hostWrite(t, r, "/sbin/apparmor_parser", "#!/bin/sh\n")

		c := loadCyc(t, r, vars, "node-b")
		c.convergeBuildkitAppArmor()
		if c.errs != 1 {
			t.Fatalf("errs=%d, want 1 on apparmor_parser failure", c.errs)
		}
	})

	t.Run("explicit false unloads managed profile only", func(t *testing.T) {
		vars := writeVarsDir(t, "buildkit_rootless_apparmor_enabled: false\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/usr/sbin/apparmor_parser", "#!/bin/sh\n")
		hostWrite(t, r, buildkitRootlessAppArmorPath, buildkitRootlessAppArmorBody)

		c := loadCyc(t, r, vars, "node-b")
		c.convergeBuildkitAppArmor()
		if hostExists(r, buildkitRootlessAppArmorPath) {
			t.Fatal("managed AppArmor profile not removed when disabled")
		}
		if len(sr.CallsMatching("apparmor_parser -R "+buildkitRootlessAppArmorPath)) != 1 {
			t.Fatalf("expected apparmor_parser -R %s call, got %v", buildkitRootlessAppArmorPath, sr.Calls())
		}

		sr.ClearLog()
		hostWrite(t, r, buildkitRootlessAppArmorPath, "# unmanaged profile\nprofile custom {}\n")
		c.convergeBuildkitAppArmor()
		if !hostExists(r, buildkitRootlessAppArmorPath) {
			t.Fatal("unmanaged AppArmor profile should be preserved")
		}
	})
}
