// group_timesync.go — time-sync converge (systemd-timesyncd): the
// NTP-server drop-in from cluster vars, unit state, and the
// RTC-in-UTC policy fix for the boot-skew class (cicd vmi2940967,
// 2026-11-19: the VM image stores UTC+7 local time in the RTC, boot
// came up ~5h fast, NTP stepped the kernel back mid-run and every
// wall-clock mtime written pre-step read as a future stamp). The
// skew monitor side (adjtimex/chronyc probe, makestep, latch) lives
// in hostmetrics/kernelfail clock-skew — this group converges the
// CONFIG that keeps the monitor from having anything to latch.
package hostconfig

import (
	"context"
	"os"
	"strings"
	"time"

	godbus "github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

const (
	timesyncUnit      = "systemd-timesyncd.service"
	timesyncDropinDir = "/etc/systemd/timesyncd.conf.d"
	timesyncDropin    = timesyncDropinDir + "/50-node-config-agent.conf"
)

func (c *cyc) groupTimesync() {
	r, ctx := c.r, c.ctx

	// chrony owns time sync when installed — flipping timesyncd on
	// under it would put two NTP clients in one adjtimex discipline.
	// RTC policy below still applies: UTC-in-RTC is a machine-level
	// contract, not a client choice.
	chrony := r.fileExists("/etc/chrony/chrony.conf") ||
		r.fileExists("/usr/lib/systemd/system/chrony.service")
	if chrony {
		c.timesyncRTC()
		return
	}

	// Server drop-in: only what vars provide. Without vars the
	// distro config (systemd's compiled-in fallback pool) stands —
	// writing an empty NTP= would WORSEEN a working node.
	var servers, fallback []string
	for _, s := range c.vs("ntp_servers") {
		if c.cfgScalar("ntp_servers", s) {
			servers = append(servers, s)
		}
	}
	for _, s := range c.vs("ntp_fallback_servers") {
		if c.cfgScalar("ntp_fallback_servers", s) {
			fallback = append(fallback, s)
		}
	}
	if len(servers) > 0 || len(fallback) > 0 {
		var b strings.Builder
		b.WriteString("# Managed by node-config-agent — time-sync converge\n")
		b.WriteString("[Time]\n")
		if len(servers) > 0 {
			b.WriteString("NTP=" + strings.Join(servers, " ") + "\n")
		}
		if len(fallback) > 0 {
			b.WriteString("FallbackNTP=" + strings.Join(fallback, " ") + "\n")
		}
		// VPS CPU-steal tuning: cap poll interval at 256s (default 2048s =
		// 34m drifts too far under steal bursts) and raise RootDistanceMaxSec
		// from 5s to 10s so transient steal-induced RTT spikes don't drop
		// valid NTP samples and silently stall timesyncd.
		b.WriteString("PollIntervalMinSec=32\n")
		b.WriteString("PollIntervalMaxSec=256\n")
		b.WriteString("RootDistanceMaxSec=10\n")
		// timesyncd only re-reads config on start; the changed
		// drop-in is worthless until the bounce lands.
		if ch, _ := r.writeManaged(timesyncDropin, []byte(b.String()), 0o644); ch {
			r.restartService(ctx, timesyncUnit)
		}
	}

	// Unit state: an installed-but-idle timesyncd leaves a freshly
	// booted VM on its RTC (exactly the boot-skew class) — converge
	// enable+start like the systemd_service tasks did. The unit file
	// gate keeps hosts without timesyncd (containers, minimal
	// images) out of systemctl's not-found error path.
	if r.fileExists("/usr/lib/systemd/system/"+timesyncUnit) || r.fileExists("/lib/systemd/system/"+timesyncUnit) {
		if err := r.sysd().EnsureService(ctx, timesyncUnit, true, true); err != nil {
			c.err("hostconfig: timesyncd converge failed", "unit", timesyncUnit, "error", err)
		}
	}

	c.timesyncRTC()
}

// timesyncRTC enforces the RTC-holds-UTC contract — the root cause
// of the boot-skew class. set-local-rtc 0 only rewrites the POLICY
// (re-interpreting the current RTC value), so it runs only from a
// clock NTP already stepped: converting policy on a skewed clock
// would bake the skew into the RTC and every future boot.
// Opt-out with the ntp_rtc_utc var set false (default on).
func (c *cyc) timesyncRTC() {
	r, ctx := c.r, c.ctx
	if v := c.v("ntp_rtc_utc"); v != "" && !c.vb("ntp_rtc_utc") {
		return
	}
	if !c.rtcLocal(ctx) {
		return
	}
	if !c.ntpSynced(ctx) {
		c.err("hostconfig: RTC holds local time but clock is not NTP-synchronized — " +
			"retry after the next sync")
		return
	}
	if err := c.setLocalRTCFalse(ctx); err != nil {
		c.err("hostconfig: set-local-rtc 0 failed", "error", err)
		return
	}
	// Bake the now-synced time into the RTC as UTC — without this the
	// corrected policy still leaves the old local-time value on disk
	// until whenever the host next writes the RTC.
	if _, err := r.run(ctx, "hwclock", "--systohc", "--utc"); err != nil {
		c.err("hostconfig: hwclock --systohc --utc failed", "error", err)
		return
	}
	r.actions.WithLabelValues("timedatectl set-local-rtc 0").Inc()
	logger().Info("hostconfig: RTC policy converged to UTC",
		"was", "local")
}

// rtcLocal checks whether the RTC is configured for local time via
// <HostRoot>/etc/adjtime line 3 ("LOCAL"), falling back to D-Bus
// org.freedesktop.timedate1 on production runners.
func (c *cyc) rtcLocal(ctx context.Context) bool {
	if raw, err := os.ReadFile(c.r.hp("/etc/adjtime")); err == nil {
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) >= 3 {
			return strings.EqualFold(strings.TrimSpace(lines[2]), "LOCAL")
		}
		return false
	}
	if c.r.isProductionRunner() {
		if v, ok := timedateDBusBoolProp(ctx, c.r.cfg.HostRoot, "LocalRTC"); ok {
			return v
		}
	}
	return false
}

// ntpSynced reports whether the kernel clock is NTP-synchronized via
// unix.Adjtimex (STA_UNSYNC cleared, state != TIME_ERROR), or D-Bus
// org.freedesktop.timedate1 when AdjtimexFn is unset on production runners.
func (c *cyc) ntpSynced(ctx context.Context) bool {
	if c.r.cfg.AdjtimexFn != nil {
		var tx unix.Timex
		st, err := c.r.cfg.AdjtimexFn(&tx)
		return err == nil && st != unix.TIME_ERROR && (tx.Status&unix.STA_UNSYNC) == 0
	}
	if c.r.isProductionRunner() {
		if v, ok := timedateDBusBoolProp(ctx, c.r.cfg.HostRoot, "NTPSynchronized"); ok {
			return v
		}
	}
	return false
}

func (c *cyc) setLocalRTCFalse(ctx context.Context) error {
	if c.r.isProductionRunner() {
		if err := timedateDBusSetLocalRTC(ctx, c.r.cfg.HostRoot, false); err == nil {
			return nil
		}
	}
	_, err := c.r.run(ctx, "timedatectl", "set-local-rtc", "0")
	return err
}

const (
	timedateDest  = "org.freedesktop.timedate1"
	timedatePath  = "/org/freedesktop/timedate1"
	timedateIface = "org.freedesktop.timedate1"
)

func (r *Reconciler) isProductionRunner() bool {
	switch r.cfg.Runner.(type) {
	case NsenterRunner, DirectRunner:
		return true
	default:
		return false
	}
}

func dialTimedateDBus(ctx context.Context, hostRoot string) (*godbus.Conn, context.CancelFunc, error) {
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	sock := hostRoot
	if sock == "" {
		sock = "/"
	}
	addr := "unix:path=" + strings.TrimRight(sock, "/") + "/run/dbus/system_bus_socket"
	conn, err := godbus.Dial(addr, godbus.WithContext(dctx))
	if err != nil {
		cancel()
		return nil, func() {}, err
	}
	if err := conn.Auth(nil); err != nil {
		_ = conn.Close()
		cancel()
		return nil, func() {}, err
	}
	if err := conn.Hello(); err != nil {
		_ = conn.Close()
		cancel()
		return nil, func() {}, err
	}
	return conn, func() {
		_ = conn.Close()
		cancel()
	}, nil
}

func timedateDBusBoolProp(ctx context.Context, hostRoot, prop string) (bool, bool) {
	conn, done, err := dialTimedateDBus(ctx, hostRoot)
	if err != nil {
		return false, false
	}
	defer done()
	v, err := conn.Object(timedateDest, timedatePath).GetProperty(timedateIface + "." + prop)
	if err != nil {
		return false, false
	}
	b, ok := v.Value().(bool)
	return b, ok
}

func timedateDBusSetLocalRTC(ctx context.Context, hostRoot string, local bool) error {
	conn, done, err := dialTimedateDBus(ctx, hostRoot)
	if err != nil {
		return err
	}
	defer done()
	return conn.Object(timedateDest, timedatePath).CallWithContext(
		ctx, timedateIface+".SetLocalRTC", 0, local, false, false,
	).Err
}
