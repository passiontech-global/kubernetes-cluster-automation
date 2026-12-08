// group_apparmor.go — gated Ubuntu 24.04 AppArmor named profiles for
// rootless BuildKit (buildkit_rootless_apparmor_enabled) and NativeLink
// bubblewrap action sandboxing (nativelink_sandbox_apparmor_enabled).
// Grants userns inside the scoped profile without disabling host-wide
// kernel.apparmor_restrict_unprivileged_userns.
package hostconfig

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

const (
	apparmorUsernsRestrictRel    = "sys/kernel/apparmor_restrict_unprivileged_userns"
	apparmorProfilesKernelPath   = "/sys/kernel/security/apparmor/profiles"
	buildkitRootlessAppArmorPath = "/etc/apparmor.d/buildkit-rootless"
	buildkitRootlessProfileName  = "buildkit-rootless"
	buildkitRootlessAppArmorBody = managedDropInPrefix + ` - rootless BuildKit AppArmor profile (Ubuntu 24.04 userns).
abi <abi/4.0>,
#include <tunables/global>

profile buildkit-rootless flags=(attach_disconnected,mediate_deleted) {
  #include <abstractions/base>

  userns,

  capability,
  network,
  mount,
  umount,
  remount,
  pivot_root,
  unix,
  ptrace,
  signal,
  file,
  change_profile,

  deny @{PROC}/sys/kernel/core_pattern w,
  deny @{PROC}/sysrq-trigger w,
  deny @{PROC}/kcore r,
}
`
	nativelinkSandboxAppArmorPath = "/etc/apparmor.d/nativelink-sandbox"
	nativelinkSandboxProfileName  = "nativelink-sandbox"
	nativelinkSandboxAppArmorBody = managedDropInPrefix + ` - NativeLink bubblewrap sandbox AppArmor profile (Ubuntu 24.04 userns).
abi <abi/4.0>,
#include <tunables/global>

profile nativelink-sandbox flags=(attach_disconnected,mediate_deleted) {
  #include <abstractions/base>

  userns,

  capability,
  network,
  mount,
  umount,
  remount,
  pivot_root,
  unix,
  ptrace,
  signal,
  file,

  deny @{PROC}/sys/kernel/core_pattern w,
  deny @{PROC}/sys/kernel/modprobe w,
  deny @{PROC}/sysrq-trigger rw,
  deny @{PROC}/kcore r,
  deny @{PROC}/kallsyms r,
  deny /sys/kernel/security/** rw,
}
`
)

type apparmorProfile struct {
	varName string
	name    string
	path    string
	body    string
}

var (
	buildkitRootlessAppArmor = apparmorProfile{
		varName: "buildkit_rootless_apparmor_enabled",
		name:    buildkitRootlessProfileName,
		path:    buildkitRootlessAppArmorPath,
		body:    buildkitRootlessAppArmorBody,
	}
	nativelinkSandboxAppArmor = apparmorProfile{
		varName: "nativelink_sandbox_apparmor_enabled",
		name:    nativelinkSandboxProfileName,
		path:    nativelinkSandboxAppArmorPath,
		body:    nativelinkSandboxAppArmorBody,
	}
)

func (r *Reconciler) apparmorParserAvailable(ctx context.Context) bool {
	if r.fileExists("/usr/sbin/apparmor_parser") ||
		r.fileExists("/sbin/apparmor_parser") ||
		r.fileExists("/usr/bin/apparmor_parser") {
		return true
	}
	// In DaemonSet mode /host mounts /etc, /var, /sys, /run, /dev, /usr/local
	// (not /usr/sbin) while r.run() executes inside the host mount namespace
	// via nsenter. Probe the host PATH so apparmor_parser is detected reliably.
	out, err := r.run(ctx, "sh", "-c", "command -v apparmor_parser")
	return err == nil && strings.TrimSpace(out) != ""
}

func (r *Reconciler) apparmorProfileLoaded(name string) bool {
	b, err := os.ReadFile(r.hp(apparmorProfilesKernelPath))
	if err != nil {
		// AppArmorFS absent (e.g. unit tests without /sys mounted): rely on file change.
		return true
	}
	prefix := name + " ("
	for _, line := range strings.Split(string(b), "\n") {
		l := strings.TrimSpace(line)
		if l == name || strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}

func (c *cyc) convergeAppArmor() {
	c.convergeBuildkitAppArmor()
	c.convergeNativelinkSandboxAppArmor()
}

func (c *cyc) convergeBuildkitAppArmor() {
	c.convergeAppArmorProfile(buildkitRootlessAppArmor)
}

func (c *cyc) convergeNativelinkSandboxAppArmor() {
	c.convergeAppArmorProfile(nativelinkSandboxAppArmor)
}

func (c *cyc) convergeAppArmorProfile(p apparmorProfile) {
	r, ctx := c.r, c.ctx
	if c.vb(p.varName) {
		if _, err := os.Stat(filepath.Join(r.cfg.ProcRoot, apparmorUsernsRestrictRel)); err != nil {
			logger().Debug("security: apparmor_restrict_unprivileged_userns absent — skipping AppArmor profile",
				"profile", p.name, "path", filepath.Join(r.cfg.ProcRoot, apparmorUsernsRestrictRel))
			return
		}
		if !r.apparmorParserAvailable(ctx) {
			logger().Debug("security: apparmor_parser unavailable — skipping AppArmor profile",
				"profile", p.name)
			return
		}
		_ = r.ensureDir("/etc/apparmor.d", 0o755)
		ch, err := r.writeManaged(p.path, []byte(p.body), 0o644)
		if err == nil && (ch || !r.apparmorProfileLoaded(p.name)) {
			r.actions.WithLabelValues("apparmor_parser -r " + p.path).Inc()
			if out, rerr := r.run(ctx, "apparmor_parser", "-r", p.path); rerr != nil {
				c.err("security: apparmor_parser -r failed",
					"profile", p.name, "path", p.path, "out", out, "error", rerr)
			}
		}
		return
	}
	if _, u := c.t.Vars.Get(p.varName).(jinja.Undefined); !u {
		if b, err := os.ReadFile(r.hp(p.path)); err == nil &&
			strings.HasPrefix(string(b), managedDropInPrefix) {
			// Unload the kernel profile using its file path BEFORE removing
			// the file from /etc/apparmor.d (apparmor_parser -R requires a
			// file path or stdin, not a bare profile name).
			if r.apparmorParserAvailable(ctx) {
				if out, rerr := r.run(ctx, "apparmor_parser", "-R", p.path); rerr != nil {
					c.err("security: apparmor_parser -R failed",
						"profile", p.name, "path", p.path, "out", out, "error", rerr)
				} else {
					r.actions.WithLabelValues("apparmor_parser -R " + p.path).Inc()
				}
			}
			_, _ = r.removeManaged(p.path)
		}
	}
}
