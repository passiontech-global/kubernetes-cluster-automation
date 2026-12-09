// health.go — the nebula-health check proper (13-nebula-health.sh):
// socket bound, tun addressed, stats answering, plus the restart /
// timesyncd remedies. Moved verbatim out of the parent nethealth
// package's nebula_health.go.
package nebula

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
)

const (
	// nebulaNTPRestartInterval is the timesyncd restart budget when
	// a clock latch accompanies a Nebula failure — tighter than
	// checkClockSync's own 30m because the broken handshake is the
	// live outage; the latch just explains it.
	nebulaNTPRestartInterval = 10 * time.Minute
	// nebulaMinTxQueueLen is the minimum TUN txqueuelen enforced live
	// on neb1 (incident 2026-11-27 production: default 500 overflowed
	// under Cilium Geneve GSO bursts at 40-240 pkt/s; raising hitless
	// to 4096 dropped TX drops immediately to 0).
	nebulaMinTxQueueLen       = 4096
	nebulaTxQueueHealCooldown = 10 * time.Minute

	// consecutiveNebulaDPRestartsCounter persists back-to-back
	// dataplane-only restarts so an external lighthouse/mesh outage
	// (socket/tun/stats healthy, dataplane dead) backs off instead of
	// cycling nebula@interdc + flushing UDP conntrack every 30m.
	consecutiveNebulaDPRestartsCounter = "consecutive-nebula-dp-restarts"
	maxNebulaDPRestartShift            = 3
	maxNebulaDPRestartCooldown         = 4 * time.Hour
)

// udpSocketBound parses /proc/net/udp[6] for a socket bound to port —
// `ss -uHln "sport = :PORT"` parity (UNCONN sockets included — a raw
// parse of the hex local_address field).
func (n *Deps) udpSocketBound(port int) bool {
	want := fmt.Sprintf(":%04X", port)
	for _, f := range []string{n.ProcNetUDP(), n.ProcNetUDP6()} {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.HasSuffix(fields[1], want) {
				return true
			}
		}
	}
	return false
}

// hasIPv4Addr mirrors `ip -4 -o addr show dev <dev> | grep .` — a
// tun that failed to init has no address. The read rides the
// netlinkx LinkAddrs seam (host netns = pid 1, same target the
// nsenter'd `ip` saw) instead of forking ip.
func (n *Deps) hasIPv4Addr(_ context.Context, dev string) bool {
	addrs, err := n.LinkAddrs(1, dev)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if a.IPNet != nil && a.IPNet.IP.To4() != nil {
			return true
		}
	}
	return false
}

func (n *Deps) holdEmergencyHeal(ctx context.Context) bool {
	return n.HoldEmergencyHeal != nil && n.HoldEmergencyHeal(ctx)
}

func (n *Deps) stampLocalRemediation(ctx context.Context) {
	if n.StampLocalRemediation != nil {
		n.StampLocalRemediation(ctx)
	}
}

// NebulaRestart restarts nebula@<net> through the shared
// last-nebula-restart budget, reporting whether the restart succeeded.
func (n *Deps) NebulaRestart(ctx context.Context) bool {
	net := n.Watchdog().NebulaNet
	if n.Systemd() == nil {
		n.State.SuspectLog("nebula-no-systemd",
			"nebula restart skipped — no systemd client", suspectLogCadence)
		return false
	}
	if n.holdEmergencyHeal(ctx) {
		n.State.SuspectLog(latchdefs.LatchNebulaIsolated,
			"suspect: nebula unhealthy but cluster maintenance in progress — holding restart",
			suspectLogCadence)
		return false
	}
	if err := n.Systemd().Restart(ctx, "nebula@"+net); err != nil {
		n.State.AppendLog(fmt.Sprintf("nebula@%s restart failed: %v", net, err))
		return false
	}
	n.stampLocalRemediation(ctx)
	n.Actions.WithLabelValues(checkNebula, "restart").Inc()
	// DNS flows pinned to conntrack entries through the dead tunnel
	// stay blackholed until expiry — flush them now.
	n.FlushStaleUDPConntrack(ctx, checkNebula)
	return true
}

// CheckNebulaHealth — module 13: socket bound, tun addressed, stats
// answering, dataplane probes (only while nebula is the ACTIVE
// overlay — probing over tinc rules would misjudge the warm standby).
func (n *Deps) CheckNebulaHealth(ctx context.Context) {
	wd := n.Watchdog()
	net := wd.NebulaNet
	if !n.UnitEnabledActive(ctx, "nebula@"+net) {
		n.clearAlivePeers()
		// Nebula disabled/left mesh → drop ONLY this module's 5 states
		// via State.Exit (logs STATE-EXIT:, clears last-suspect-* and
		// ramEpochs, and avoids clobbering hostmetrics's
		// state-nebula-cert-expiring or mtu_blackhole's
		// state-nebula-mtu-blackhole).
		n.StateExit(latchdefs.LatchNebulaIsolated)
		n.StateExit(latchdefs.LatchNebulaDegraded)
		n.StateExit(latchdefs.LatchNebulaSlowpath)
		n.StateExit(latchdefs.LatchNebulaSiteedge)
		n.StateExit(latchdefs.LatchNebulaPMTUBlackhole)
		n.NebulaFails, n.NebulaDpFail, n.NebulaDeg = 0, 0, 0
		n.PMTUFails = 0
		n.SiteedgeRun = 0
		n.resetDPRestartStreak()
		n.Cycles.WithLabelValues(checkNebula, "gated").Inc()
		return
	}
	reason := ""
	dpFail := false // dataplane-dead counts its own counter
	switch {
	case !n.udpSocketBound(wd.NebulaPort):
		reason = fmt.Sprintf("nebula-no-socket udp/%d not bound", wd.NebulaPort)
	case !n.hasIPv4Addr(ctx, wd.NebulaDev):
		reason = "nebula-no-tun-addr dev=" + wd.NebulaDev
	case wd.NebulaStatsURL != "":
		if err := n.ProbeHTTP(ctx, wd.NebulaStatsURL, 5*time.Second); err != nil {
			reason = fmt.Sprintf("nebula-stats-dead %s: %v",
				wd.NebulaStatsURL, err)
		}
	}

	// Hitless live txqueuelen floor on neb1 (prevents Geneve GSO burst drops
	// even before a nebula@interdc config reload/restart).
	if reason == "" && wd.NebulaDev != "" {
		n.ensureNebulaTxQueueLen(ctx, wd.NebulaDev)
	}

	// Dataplane probes — ONLY while nebula is the active overlay.
	if reason == "" && wd.OverlayActive == "nebula" &&
		(len(wd.OverlayProbeTargets)+len(wd.OverlayProbeMarkers)) > 0 {
		targets, results := n.ProbeNebulaOverlay(ctx, wd)
		reason, dpFail = n.evalNebulaOverlay(ctx, wd, targets, results)
	} else if reason == "" {
		if wd.OverlayActive != "nebula" {
			n.clearAlivePeers()
			n.resetDPRestartStreak()
		}
		// overlay != nebula (or no probe config): don't probe through
		// the other overlay — clear leftover dataplane states.
		// Local daemon errors (reason != "") must NOT clear dataplane latches.
		n.NebulaDeg = 0
		n.PMTUFails = 0
		n.SiteedgeRun = 0
		n.StateExit(latchdefs.LatchNebulaDegraded)
		n.StateExit(latchdefs.LatchNebulaSlowpath)
		n.StateExit(latchdefs.LatchNebulaSiteedge)
		n.StateExit(latchdefs.LatchNebulaIsolated)
		n.StateExit(latchdefs.LatchNebulaPMTUBlackhole)
	}

	if reason == "" {
		n.NebulaFails, n.NebulaDpFail = 0, 0
		n.resetDPRestartStreak()
		n.Cycles.WithLabelValues(checkNebula, "ok").Inc()
		return
	}
	// nebula-conntrack-flush: a skewed/unsynced clock wedges the Nebula handshake
	// (cert not-yet-valid / replay window) — when a clock latch is
	// armed and Nebula is failing, bounce timesyncd under the
	// shared last-ntp-restart budget rather than only cycling
	// nebula.service.
	n.RestartTimesyncdOnClockLatch(ctx)
	fails := &n.NebulaFails
	if dpFail {
		fails = &n.NebulaDpFail
	}
	suspect := func(msg string) {
		// Key on the reason's leading token so a persisting cause
		// throttles to the cadence while a NEW cause still logs at
		// once.
		n.State.SuspectLog(strings.SplitN(reason, " ", 2)[0],
			msg, suspectLogCadence)
	}
	if subframe.Pending(n.ConsecNeeded(), fails,
		"suspect: "+reason, suspect) {
		n.Cycles.WithLabelValues(checkNebula, "ok").Inc()
		return
	}
	cooldown := n.nebulaRestartCooldown(dpFail)
	if n.State.RateOK("last-nebula-restart", cooldown) {
		if n.holdEmergencyHeal(ctx) {
			n.State.SuspectLog(latchdefs.LatchNebulaIsolated,
				"suspect: nebula unhealthy but cluster maintenance in progress — holding restart",
				suspectLogCadence)
		} else {
			// Spend rate limit before/regardless of NebulaRestart outcome so a
			// persistently failing restart cannot spam every cycle.
			n.State.RateSpend("last-nebula-restart")
			if n.NebulaRestart(ctx) {
				n.State.AppendLog(fmt.Sprintf(latchdefs.ActionNebulaRestart+
					"%s - %s (persisted %dx)", net, reason, *fails))
				if dpFail {
					n.incrDPRestartStreak()
				} else {
					n.resetDPRestartStreak()
				}
				n.NebulaFails, n.NebulaDpFail = 0, 0
			}
		}
	} else {
		// Confirmed streak but the restart budget is spent — the
		// suspect line still re-reminds at cadence.
		suspect("suspect: " + reason +
			subframe.Progress(*fails, n.ConsecNeeded()))
	}
	n.Cycles.WithLabelValues(checkNebula, "ok").Inc()
}

func (n *Deps) dpRestartStreak() int {
	if !n.dpRestartsKnown && n.State != nil {
		n.dpRestarts = n.State.Counter(consecutiveNebulaDPRestartsCounter)
		n.dpRestartsKnown = true
	}
	return n.dpRestarts
}

func (n *Deps) incrDPRestartStreak() {
	if n.State != nil {
		n.dpRestarts = n.State.Incr(consecutiveNebulaDPRestartsCounter)
	} else {
		n.dpRestarts++
	}
	n.dpRestartsKnown = true
}

func (n *Deps) resetDPRestartStreak() {
	if n.State != nil && (!n.dpRestartsKnown || n.dpRestarts != 0) {
		n.State.ResetCounter(consecutiveNebulaDPRestartsCounter)
	}
	n.dpRestarts = 0
	n.dpRestartsKnown = true
}

// nebulaRestartCooldown keeps local daemon failures (unbound UDP socket, missing
// tun address, dead stats endpoint) at MinRestart, while exponentially backing
// off back-to-back dataplane-only restarts (MinRestart -> 2x -> 4x -> 8x, capped
// at max(4h, MinRestart)) so unreachable upstream peers do not trigger disruptive
// nebula restarts and conntrack flushes every 30m.
func (n *Deps) nebulaRestartCooldown(dpFail bool) time.Duration {
	base := n.MinRestart()
	if !dpFail || base <= 0 || n.State == nil {
		return base
	}
	restarts := n.dpRestartStreak()
	if restarts <= 0 {
		return base
	}
	shift := min(restarts, maxNebulaDPRestartShift)
	capCooldown := max(maxNebulaDPRestartCooldown, base)
	if base > capCooldown>>shift {
		return capCooldown
	}
	return base << shift
}

func shouldRaiseTxQueueLen(dev string, raw []byte) (int, bool) {
	if dev == "" || dev == "lo" {
		return 0, false
	}
	cur, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || cur <= 0 || cur >= nebulaMinTxQueueLen {
		return 0, false
	}
	return cur, true
}

// ensureNebulaTxQueueLen checks <hostRoot>/sys/class/net/<dev>/tx_queue_len
// and raises it hitlessly to nebulaMinTxQueueLen when below the floor.
// Missing sysfs files (e.g. unit tests or unmounted host sysfs) are no-ops.
func (n *Deps) ensureNebulaTxQueueLen(ctx context.Context, dev string) {
	if n.LinkSetTxQLen == nil || dev == "" || dev == "lo" {
		return
	}
	root := "/"
	if n.HostRoot != nil {
		if r := n.HostRoot(); r != "" {
			root = r
		}
	}
	raw, err := os.ReadFile(filepath.Join(root, "sys", "class", "net", dev, "tx_queue_len"))
	if err != nil {
		return
	}
	cur, ok := shouldRaiseTxQueueLen(dev, raw)
	if !ok {
		return
	}
	if n.holdEmergencyHeal(ctx) {
		return
	}
	if !n.State.RateOK("last-nebula-txqueue", nebulaTxQueueHealCooldown) {
		return
	}
	if err := n.LinkSetTxQLen(1, dev, nebulaMinTxQueueLen); err != nil {
		n.State.SuspectLog("nebula-txqueue",
			fmt.Sprintf("suspect: nebula txqueuelen raise failed dev=%s %d->%d: %v",
				dev, cur, nebulaMinTxQueueLen, err),
			suspectLogCadence)
		return
	}
	n.State.RateSpend("last-nebula-txqueue")
	n.Actions.WithLabelValues(checkNebula, "txqueuelen").Inc()
	n.State.AppendLog(fmt.Sprintf("ACTION: nebula txqueuelen raised dev=%s %d->%d",
		dev, cur, nebulaMinTxQueueLen))
}

// RestartTimesyncdOnClockLatch — nebula-conntrack-flush: when the Nebula check is
// failing AND a clock latch (clock-unsync from the H1 check or the
// hostmetrics clock-skew latch) is armed, the handshake's
// not-before/replay-window math is a prime suspect. Restart
// systemd-timesyncd under the 10m last-ntp-restart budget — the
// budget file is shared with checkClockSync so the two remedies
// can't double-fire.
func (n *Deps) RestartTimesyncdOnClockLatch(ctx context.Context) {
	if !n.State.Exists(latchdefs.LatchClockUnsync) &&
		!n.State.Exists(latchdefs.LatchClockSkew) {
		return
	}
	if n.Systemd() == nil {
		return
	}
	var hostRoot string
	if n.HostRoot != nil {
		hostRoot = n.HostRoot()
	}
	var off float64
	if n.Adjtimex != nil {
		var tx unix.Timex
		if _, err := n.Adjtimex(&tx); err == nil {
			off = nodecoord.TimexOffsetSeconds(&tx)
		}
	}
	var coord *nodecoord.Coord
	if n.Coord != nil {
		coord = n.Coord()
	}
	// Pass synced=false: RestartTimesyncdOnClockLatch only runs when a clock
	// latch is already armed, so unknown/near-zero offsets (e.g. silent
	// timesyncd stalls where adjtimex reports Status=0, Offset=0) must fail
	// closed on uncordoned workers rather than risking a backward jump.
	if allow, role, reason := nodecoord.ShouldStepClock(ctx, coord, hostRoot, off, false); !allow {
		n.State.SuspectLog("nebula-ntp-suppressed-"+reason,
			fmt.Sprintf("suspect: clock latch while nebula unhealthy — timesyncd restart suppressed (slew-only: reason=%s role=%s offset=%.3fs)",
				reason, role, off),
			suspectLogCadence)
		return
	}
	// Never wake a dormant timesyncd: its unit file ships installed
	// on every Debian/Ubuntu host, so on a chrony node restart
	// would put a SECOND clock-discipline daemon on the box and the
	// two fight over adjtimex (restartNTPDaemon's pick logic
	// enforces the same installed ≠ in use rule). Enabled counts —
	// an enabled-but-crashed unit is the node's real daemon.
	if !n.Systemd().IsEnabled(ctx, "systemd-timesyncd.service") &&
		!n.Systemd().IsActive(ctx, "systemd-timesyncd.service") {
		return
	}
	if n.holdEmergencyHeal(ctx) {
		n.State.SuspectLog("nebula-ntp-hold",
			"suspect: clock latch while nebula unhealthy but cluster maintenance in progress — holding timesyncd restart",
			suspectLogCadence)
		return
	}
	if !n.State.RateTrySpend("last-ntp-restart", nebulaNTPRestartInterval) {
		return
	}
	n.stampLocalRemediation(ctx)
	n.State.AppendLog("ACTION: restarting " + latchdefs.ClockRestartUnits[0] +
		" — clock latch active while nebula unhealthy")
	if err := n.Systemd().Restart(ctx, latchdefs.ClockRestartUnits[0]); err != nil {
		n.State.AppendLog(fmt.Sprintf(
			latchdefs.ClockRestartUnits[0]+" restart failed: %v", err))
		return
	}
	n.Actions.WithLabelValues(checkNebula, "ntp_restart").Inc()
}
