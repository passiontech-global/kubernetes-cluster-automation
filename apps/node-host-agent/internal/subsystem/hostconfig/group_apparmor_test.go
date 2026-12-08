package hostconfig

import (
	"path/filepath"
	"strings"
	"testing"
)

type apparmorTestCase struct {
	name             string
	profile          apparmorProfile
	converge         func(*cyc)
	requiredContents []string
	forbiddenContent []string
}

func runAppArmorLifecycleTests(t *testing.T, tc apparmorTestCase) {
	t.Helper()

	t.Run("unset skips cleanly and leaves existing managed profile untouched", func(t *testing.T) {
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
		tc.converge(c)
		if c.errs != 0 || hostExists(r, tc.profile.path) {
			t.Fatalf("errs=%d exists=%v, want 0/false when unset", c.errs, hostExists(r, tc.profile.path))
		}

		// Pre-existing managed profile must remain untouched when var is undefined.
		hostWrite(t, r, tc.profile.path, tc.profile.body)
		c2 := loadCyc(t, r, vars, "node-b")
		tc.converge(c2)
		if c2.errs != 0 || !hostExists(r, tc.profile.path) || len(sr.CallsMatching("apparmor_parser")) != 0 {
			t.Fatalf("expected untouched profile when unset: errs=%d exists=%v calls=%v",
				c2.errs, hostExists(r, tc.profile.path), sr.Calls())
		}
	})

	t.Run("skips when userns sysctl absent or parser missing", func(t *testing.T) {
		vars := writeVarsDir(t, tc.profile.varName+": true\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/usr/sbin/apparmor_parser", "#!/bin/sh\n")
		c := loadCyc(t, r, vars, "node-b")
		tc.converge(c)
		if c.errs != 0 || hostExists(r, tc.profile.path) {
			t.Fatalf("expected skip when userns sysctl absent: errs=%d exists=%v", c.errs, hostExists(r, tc.profile.path))
		}

		// Now add sysctl, remove parser.
		r2, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r2, filepath.Join("proc", apparmorUsernsRestrictRel), "1\n")
		c2 := loadCyc(t, r2, vars, "node-b")
		tc.converge(c2)
		if c2.errs != 0 || hostExists(r2, tc.profile.path) {
			t.Fatalf("expected skip when parser absent: errs=%d exists=%v", c2.errs, hostExists(r2, tc.profile.path))
		}
	})

	t.Run("converges profile, reloads once, never disables host restriction", func(t *testing.T) {
		vars := writeVarsDir(t, tc.profile.varName+": true\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, filepath.Join("proc", apparmorUsernsRestrictRel), "1\n")
		hostWrite(t, r, "/usr/sbin/apparmor_parser", "#!/bin/sh\n")

		c := loadCyc(t, r, vars, "node-b")
		tc.converge(c)
		if c.errs != 0 {
			t.Fatalf("errs=%d, want 0", c.errs)
		}
		profile := hostRead(t, r, tc.profile.path)
		for _, want := range tc.requiredContents {
			if !strings.Contains(profile, want) {
				t.Fatalf("profile missing %q:\n%s", want, profile)
			}
		}
		for _, forbid := range tc.forbiddenContent {
			if strings.Contains(profile, forbid) {
				t.Fatalf("profile unexpectedly contains %q:\n%s", forbid, profile)
			}
		}
		if len(sr.CallsMatching("apparmor_parser -r "+tc.profile.path)) != 1 {
			t.Fatalf("expected 1 apparmor_parser -r call, got %v", sr.Calls())
		}
		// Ensure host-wide userns restriction sysctl is untouched.
		if got := hostRead(t, r, filepath.Join("proc", apparmorUsernsRestrictRel)); got != "1\n" {
			t.Fatalf("host userns restriction modified: %q", got)
		}

		// Idempotent second converge: no reload.
		sr.ClearLog()
		c2 := loadCyc(t, r, vars, "node-b")
		tc.converge(c2)
		if len(sr.CallsMatching("apparmor_parser")) != 0 {
			t.Fatalf("unexpected apparmor_parser call on unchanged profile: %v", sr.Calls())
		}
	})

	t.Run("parser failure counts cycle error", func(t *testing.T) {
		vars := writeVarsDir(t, tc.profile.varName+": true\n")
		sr := newScripted(nil, map[string]bool{"apparmor_parser -r": true})
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, filepath.Join("proc", apparmorUsernsRestrictRel), "1\n")
		hostWrite(t, r, "/sbin/apparmor_parser", "#!/bin/sh\n")

		c := loadCyc(t, r, vars, "node-b")
		tc.converge(c)
		if c.errs != 1 {
			t.Fatalf("errs=%d, want 1 on apparmor_parser failure", c.errs)
		}
	})

	t.Run("explicit false unloads managed profile only", func(t *testing.T) {
		vars := writeVarsDir(t, tc.profile.varName+": false\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/usr/sbin/apparmor_parser", "#!/bin/sh\n")
		hostWrite(t, r, tc.profile.path, tc.profile.body)

		c := loadCyc(t, r, vars, "node-b")
		tc.converge(c)
		if hostExists(r, tc.profile.path) {
			t.Fatal("managed AppArmor profile not removed when disabled")
		}
		if len(sr.CallsMatching("apparmor_parser -R "+tc.profile.path)) != 1 {
			t.Fatalf("expected apparmor_parser -R %s call, got %v", tc.profile.path, sr.Calls())
		}

		sr.ClearLog()
		hostWrite(t, r, tc.profile.path, "# unmanaged profile\nprofile custom {}\n")
		tc.converge(c)
		if !hostExists(r, tc.profile.path) {
			t.Fatal("unmanaged AppArmor profile should be preserved")
		}
		if len(sr.CallsMatching("apparmor_parser")) != 0 {
			t.Fatalf("unexpected apparmor_parser call on unmanaged profile: %v", sr.Calls())
		}
	})
}

func TestBuildkitRootlessAppArmor(t *testing.T) {
	runAppArmorLifecycleTests(t, apparmorTestCase{
		name:     "buildkit-rootless",
		profile:  buildkitRootlessAppArmor,
		converge: (*cyc).convergeBuildkitAppArmor,
		requiredContents: []string{
			"abi <abi/4.0>,",
			"profile buildkit-rootless flags=(attach_disconnected,mediate_deleted)",
			"userns,",
		},
	})
}

func TestNativelinkSandboxAppArmor(t *testing.T) {
	runAppArmorLifecycleTests(t, apparmorTestCase{
		name:     "nativelink-sandbox",
		profile:  nativelinkSandboxAppArmor,
		converge: (*cyc).convergeNativelinkSandboxAppArmor,
		requiredContents: []string{
			"abi <abi/4.0>,",
			"profile nativelink-sandbox flags=(attach_disconnected,mediate_deleted)",
			"userns,",
			"capability,",
			"network,",
			"mount,",
			"umount,",
			"remount,",
			"pivot_root,",
			"unix,",
			"ptrace,",
			"signal,",
			"file,",
			"deny @{PROC}/sys/kernel/core_pattern w,",
			"deny @{PROC}/sys/kernel/modprobe w,",
			"deny @{PROC}/sysrq-trigger rw,",
			"deny @{PROC}/kcore r,",
			"deny @{PROC}/kallsyms r,",
			"deny /sys/kernel/security/** rw,",
		},
		forbiddenContent: []string{
			"change_profile,",
			"unconfined",
		},
	})
}

func TestAppArmorCoexistence(t *testing.T) {
	vars := writeVarsDir(t, `fail2ban_enabled: false
ssh_hardening_enabled: false
buildkit_rootless_apparmor_enabled: true
nativelink_sandbox_apparmor_enabled: true
`)
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, filepath.Join("proc", apparmorUsernsRestrictRel), "1\n")
	hostWrite(t, r, "/usr/sbin/apparmor_parser", "#!/bin/sh\n")

	// First pass via groupSecurity converges both profiles independently.
	c := loadCyc(t, r, vars, "node-b")
	c.groupSecurity()
	if c.errs != 0 {
		t.Fatalf("errs=%d, want 0", c.errs)
	}
	if !hostExists(r, buildkitRootlessAppArmorPath) || !hostExists(r, nativelinkSandboxAppArmorPath) {
		t.Fatalf("both profiles should exist: buildkit=%v nativelink=%v",
			hostExists(r, buildkitRootlessAppArmorPath), hostExists(r, nativelinkSandboxAppArmorPath))
	}
	if len(sr.CallsMatching("apparmor_parser -r "+buildkitRootlessAppArmorPath)) != 1 ||
		len(sr.CallsMatching("apparmor_parser -r "+nativelinkSandboxAppArmorPath)) != 1 {
		t.Fatalf("expected 1 reload per profile, got %v", sr.Calls())
	}

	// Second pass is a strict no-op for both profiles.
	sr.ClearLog()
	c2 := loadCyc(t, r, vars, "node-b")
	c2.groupSecurity()
	if len(sr.CallsMatching("apparmor_parser")) != 0 {
		t.Fatalf("unexpected apparmor_parser calls on idempotent pass: %v", sr.Calls())
	}

	// Disabling nativelink_sandbox_apparmor_enabled leaves buildkit-rootless untouched.
	sr.ClearLog()
	patchVarsFile(t, vars, "cluster.yaml", `fail2ban_enabled: false
ssh_hardening_enabled: false
buildkit_rootless_apparmor_enabled: true
nativelink_sandbox_apparmor_enabled: false
`)
	c3 := loadCyc(t, r, vars, "node-b")
	c3.groupSecurity()
	if c3.errs != 0 {
		t.Fatalf("errs=%d, want 0", c3.errs)
	}
	if hostExists(r, nativelinkSandboxAppArmorPath) {
		t.Fatal("nativelink-sandbox profile should be removed when disabled")
	}
	if !hostExists(r, buildkitRootlessAppArmorPath) {
		t.Fatal("buildkit-rootless profile should remain when still enabled")
	}
	if len(sr.CallsMatching("apparmor_parser -R "+nativelinkSandboxAppArmorPath)) != 1 ||
		len(sr.CallsMatching("apparmor_parser -R "+buildkitRootlessAppArmorPath)) != 0 {
		t.Fatalf("unexpected apparmor_parser calls on selective disable: %v", sr.Calls())
	}

	// Leaving nativelink_sandbox_apparmor_enabled undefined while disabling buildkit
	// leaves nativelink-sandbox untouched if re-created externally.
	sr.ClearLog()
	hostWrite(t, r, nativelinkSandboxAppArmorPath, nativelinkSandboxAppArmorBody)
	patchVarsFile(t, vars, "cluster.yaml", `fail2ban_enabled: false
ssh_hardening_enabled: false
buildkit_rootless_apparmor_enabled: false
`)
	c4 := loadCyc(t, r, vars, "node-b")
	c4.groupSecurity()
	if c4.errs != 0 {
		t.Fatalf("errs=%d, want 0", c4.errs)
	}
	if hostExists(r, buildkitRootlessAppArmorPath) {
		t.Fatal("buildkit-rootless profile should be removed when disabled")
	}
	if !hostExists(r, nativelinkSandboxAppArmorPath) {
		t.Fatal("nativelink-sandbox profile should be untouched when var is undefined")
	}
	if len(sr.CallsMatching("apparmor_parser -R "+buildkitRootlessAppArmorPath)) != 1 ||
		len(sr.CallsMatching("apparmor_parser -R "+nativelinkSandboxAppArmorPath)) != 0 {
		t.Fatalf("unexpected apparmor_parser calls on buildkit disable: %v", sr.Calls())
	}
}

func TestAppArmorDaemonSetHostProbeAndKernelReload(t *testing.T) {
	vars := writeVarsDir(t, "nativelink_sandbox_apparmor_enabled: true\n")
	sr := newScripted(map[string]string{
		"sh -c command -v apparmor_parser": "/usr/sbin/apparmor_parser\n",
	}, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate DaemonSet mode: /host/usr/sbin is NOT mounted, only /proc and /sys.
	hostWrite(t, r, filepath.Join("proc", apparmorUsernsRestrictRel), "1\n")
	hostWrite(t, r, apparmorProfilesKernelPath, "cri-containerd.apparmor.d (enforce)\n")

	c := loadCyc(t, r, vars, "node-b")
	c.convergeNativelinkSandboxAppArmor()
	if c.errs != 0 {
		t.Fatalf("errs=%d, want 0", c.errs)
	}
	if !hostExists(r, nativelinkSandboxAppArmorPath) {
		t.Fatal("expected profile written via host PATH probe")
	}
	if len(sr.CallsMatching("apparmor_parser -r "+nativelinkSandboxAppArmorPath)) != 1 {
		t.Fatalf("expected 1 reload call, got %v", sr.Calls())
	}

	// File already present, but profile still absent from kernel profiles -> reload.
	sr.ClearLog()
	c2 := loadCyc(t, r, vars, "node-b")
	c2.convergeNativelinkSandboxAppArmor()
	if len(sr.CallsMatching("apparmor_parser -r "+nativelinkSandboxAppArmorPath)) != 1 {
		t.Fatalf("expected kernel-missing reload call, got %v", sr.Calls())
	}

	// Once profile appears in /sys/kernel/security/apparmor/profiles -> no-op.
	sr.ClearLog()
	hostWrite(t, r, apparmorProfilesKernelPath, "cri-containerd.apparmor.d (enforce)\nnativelink-sandbox (enforce)\n")
	c3 := loadCyc(t, r, vars, "node-b")
	c3.convergeNativelinkSandboxAppArmor()
	if len(sr.CallsMatching("apparmor_parser -r ")) != 0 {
		t.Fatalf("unexpected reload once kernel profile is loaded: %v", sr.Calls())
	}
}
