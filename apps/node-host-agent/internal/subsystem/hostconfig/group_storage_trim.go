// group_storage_trim.go — gated weekly fstrim.timer drop-in + unit
// enablement (fstrim_timer_enabled).
package hostconfig

import (
	"os"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

const (
	fstrimTimerUnit      = "fstrim.timer"
	fstrimTimerDropInDir = "/etc/systemd/system/fstrim.timer.d"
	fstrimTimerDropIn    = fstrimTimerDropInDir + "/99-node-ops.conf"
	cronHourlyFstrim     = "/etc/cron.hourly/fstrim"
	cronHourlyFree       = "/etc/cron.hourly/free"
	fstrimTimerBody      = managedDropInPrefix + ` - weekly fstrim schedule
[Timer]
OnCalendar=
OnCalendar=Sun *-*-* 04:00:00
RandomizedDelaySec=1h
Persistent=true
`
)

var fstrimTimerHostPaths = []string{
	"/etc/systemd/system/timers.target.wants/" + fstrimTimerUnit,
	"/etc/systemd/system/multi-user.target.wants/" + fstrimTimerUnit,
	"/etc/systemd/system/" + fstrimTimerUnit,
}

func (r *Reconciler) hostPathLstatExists(paths ...string) bool {
	for _, p := range paths {
		if _, err := os.Lstat(r.hp(p)); err == nil {
			return true
		}
	}
	return false
}

func (c *cyc) convergeFstrimTimer() {
	r, ctx := c.r, c.ctx
	_, _ = r.removeManaged(cronHourlyFree)
	if c.vb("fstrim_timer_enabled") {
		if !r.unitExists(ctx, fstrimTimerUnit) {
			logger().Warn("base: fstrim_timer_enabled=true but fstrim.timer unit not found — skipped")
			return
		}
		_ = r.ensureDir(fstrimTimerDropInDir, 0o755)
		ch, err := r.writeManaged(fstrimTimerDropIn, []byte(fstrimTimerBody), 0o644)
		if ch {
			r.daemonReload(ctx)
		}
		r.ensureService(ctx, fstrimTimerUnit, true, true)
		if err == nil && ch {
			r.restartService(ctx, fstrimTimerUnit)
		}
		return
	}
	_, _ = r.removeManaged(cronHourlyFstrim)
	if _, u := c.t.Vars.Get("fstrim_timer_enabled").(jinja.Undefined); !u {
		if b, err := os.ReadFile(r.hp(fstrimTimerDropIn)); err == nil &&
			strings.HasPrefix(string(b), managedDropInPrefix) {
			if ch, _ := r.removeManaged(fstrimTimerDropIn); ch {
				r.daemonReload(ctx)
			}
		}
		if r.hostPathLstatExists(fstrimTimerHostPaths...) {
			_ = r.sysd().DisableNow(ctx, fstrimTimerUnit)
		}
	}
}
