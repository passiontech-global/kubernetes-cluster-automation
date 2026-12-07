// group_apparmor.go — gated Ubuntu 24.04 AppArmor named profile for
// rootless BuildKit (buildkit_rootless_apparmor_enabled). Grants userns
// inside profile "buildkit-rootless" without disabling host-wide
// kernel.apparmor_restrict_unprivileged_userns.
package hostconfig

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

const (
	apparmorUsernsRestrictRel    = "sys/kernel/apparmor_restrict_unprivileged_userns"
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
)

func (r *Reconciler) apparmorParserAvailable() bool {
	return r.fileExists("/usr/sbin/apparmor_parser") ||
		r.fileExists("/sbin/apparmor_parser") ||
		r.fileExists("/usr/bin/apparmor_parser")
}

func (c *cyc) convergeBuildkitAppArmor() {
	r, ctx := c.r, c.ctx
	if c.vb("buildkit_rootless_apparmor_enabled") {
		if _, err := os.Stat(filepath.Join(r.cfg.ProcRoot, apparmorUsernsRestrictRel)); err != nil {
			logger().Debug("security: apparmor_restrict_unprivileged_userns absent — skipping buildkit-rootless profile",
				"path", filepath.Join(r.cfg.ProcRoot, apparmorUsernsRestrictRel))
			return
		}
		if !r.apparmorParserAvailable() {
			logger().Debug("security: apparmor_parser unavailable — skipping buildkit-rootless profile")
			return
		}
		_ = r.ensureDir("/etc/apparmor.d", 0o755)
		ch, err := r.writeManaged(buildkitRootlessAppArmorPath, []byte(buildkitRootlessAppArmorBody), 0o644)
		if err == nil && ch {
			r.actions.WithLabelValues("apparmor_parser -r " + buildkitRootlessAppArmorPath).Inc()
			if out, rerr := r.run(ctx, "apparmor_parser", "-r", buildkitRootlessAppArmorPath); rerr != nil {
				c.err("security: apparmor_parser -r failed",
					"path", buildkitRootlessAppArmorPath, "out", out, "error", rerr)
			}
		}
		return
	}
	if _, u := c.t.Vars.Get("buildkit_rootless_apparmor_enabled").(jinja.Undefined); !u {
		if b, err := os.ReadFile(r.hp(buildkitRootlessAppArmorPath)); err == nil &&
			strings.HasPrefix(string(b), managedDropInPrefix) {
			// Unload the kernel profile using its file path BEFORE removing
			// the file from /etc/apparmor.d (apparmor_parser -R requires a
			// file path or stdin, not a bare profile name).
			if r.apparmorParserAvailable() {
				if out, rerr := r.run(ctx, "apparmor_parser", "-R", buildkitRootlessAppArmorPath); rerr != nil {
					c.err("security: apparmor_parser -R failed",
						"path", buildkitRootlessAppArmorPath, "out", out, "error", rerr)
				} else {
					r.actions.WithLabelValues("apparmor_parser -R " + buildkitRootlessAppArmorPath).Inc()
				}
			}
			_, _ = r.removeManaged(buildkitRootlessAppArmorPath)
		}
	}
}
