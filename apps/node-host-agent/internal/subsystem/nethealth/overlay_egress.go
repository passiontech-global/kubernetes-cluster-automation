package nethealth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

// --- Check: overlay-egress (12-overlay-egress.sh) ---

func egressFwmarkRule() netlinkx.Rule {
	r := *netlinkx.NewRule()
	r.Family = unix.AF_INET
	r.Priority = 1390
	r.Mark = 0x2000
	r.Table = unix.RT_TABLE_MAIN
	return r
}

func egressRelayRule(ip string, table int) (netlinkx.Rule, error) {
	if netlinkx.IsReservedRouteTable(table) {
		return netlinkx.Rule{}, fmt.Errorf("overlay-egress: refusing reserved route table %d", table)
	}
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return netlinkx.Rule{}, fmt.Errorf("overlay-egress: invalid relay IP %q", ip)
	}
	r := *netlinkx.NewRule()
	r.Priority = 1500
	r.Table = table
	if ip4 := parsed.To4(); ip4 != nil {
		r.Family = unix.AF_INET
		r.Dst = &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}
	} else {
		r.Family = unix.AF_INET6
		r.Dst = &net.IPNet{IP: parsed.To16(), Mask: net.CIDRMask(128, 128)}
	}
	return r, nil
}

type egressCleanupPlan struct {
	relayRules   []netlinkx.Rule
	removeFwmark bool
}

// planEgressCleanup computes the exact non-protected netlink rules to delete
// when overlay egress is inactive or unconfigured. Keeping selection pure lets
// unit tests verify realistic kernel dumps (pref 0/32766/32767, main=254,
// local=255) without netlink syscalls.
func planEgressCleanup(allRules []netlink.Rule, stateIPs []string) egressCleanupPlan {
	rules1500 := prefRules(allRules, 1500)
	var plan egressCleanupPlan
	for _, ip := range stateIPs {
		for _, t := range ruleTablesFor(rules1500, ip) {
			ru, err := egressRelayRule(ip, t)
			if err != nil || netlinkx.IsProtectedKernelRule(ru) {
				continue
			}
			plan.relayRules = append(plan.relayRules, ru)
		}
	}
	plan.removeFwmark = hasFwmark2000Rule(allRules)
	return plan
}

// planEgressDrift separates stale non-reserved pref-1500 rules for relay from
// whether a rule targeting current table already exists.
func planEgressDrift(rules1500 []netlink.Rule, relay string, table int) (stale []netlinkx.Rule, hasCurrent bool) {
	for _, t := range ruleTablesFor(rules1500, relay) {
		if t == table {
			hasCurrent = true
			continue
		}
		ru, err := egressRelayRule(relay, t)
		if err != nil || netlinkx.IsProtectedKernelRule(ru) {
			continue
		}
		stale = append(stale, ru)
	}
	return stale, hasCurrent
}

func (n *NetHealth) enterEgressProbe(relay string) {
	n.egressProbeMu.Lock()
	defer n.egressProbeMu.Unlock()
	if n.egressProbeInFlight == nil {
		n.egressProbeInFlight = make(map[string]int)
	}
	n.egressProbeInFlight[relay]++
}

func (n *NetHealth) leaveEgressProbe(relay string) {
	n.egressProbeMu.Lock()
	defer n.egressProbeMu.Unlock()
	if cnt := n.egressProbeInFlight[relay]; cnt <= 1 {
		delete(n.egressProbeInFlight, relay)
	} else {
		n.egressProbeInFlight[relay] = cnt - 1
	}
}

func (n *NetHealth) isEgressProbeInFlight(relay string) bool {
	n.egressProbeMu.Lock()
	defer n.egressProbeMu.Unlock()
	return n.egressProbeInFlight[relay] > 0
}

func (n *NetHealth) anyEgressProbeInFlight() bool {
	n.egressProbeMu.Lock()
	defer n.egressProbeMu.Unlock()
	return len(n.egressProbeInFlight) > 0
}

func (n *NetHealth) ruleAdd(ru netlinkx.Rule) error {
	if n.cfg.ruleAddFn == nil {
		return errors.New("nethealth: ruleAddFn is nil")
	}
	return n.cfg.ruleAddFn(1, ru)
}

func (n *NetHealth) ruleDel(ru netlinkx.Rule) error {
	if netlinkx.IsProtectedKernelRule(ru) {
		return fmt.Errorf("nethealth: refusing to delete protected kernel rule (pref=%d table=%d)",
			ru.Priority, ru.Table)
	}
	if n.cfg.ruleDelFn == nil {
		return errors.New("nethealth: ruleDelFn is nil")
	}
	return n.cfg.ruleDelFn(1, ru)
}

// delEgressRelayRules removes pref-1500 rules for ip across the given
// tables — the multi-table cleanup the shell runs on relay removal.
func (n *NetHealth) delEgressRelayRules(ip string, tables []int) {
	for _, t := range tables {
		ru, err := egressRelayRule(ip, t)
		if err != nil {
			logger().Warn("nethealth: skipping invalid egress rule delete",
				"pref", 1500, "to", ip, "table", t, "error", err)
			continue
		}
		if err := n.ruleDel(ru); err != nil {
			logger().Warn("nethealth: netlink rule del failed",
				"pref", 1500, "to", ru.Dst.String(), "table", t, "error", err)
		}
	}
}

// overlayUp mirrors OVERLAY_UP = WD_TINC_ACTIVE || WD_NEBULA_ACTIVE.
func (n *NetHealth) overlayUp(ctx context.Context) bool {
	wd := n.cfg.Watchdog
	return n.unitEnabledActive(ctx, "nebula@"+wd.NebulaNet) ||
		n.unitEnabledActive(ctx, "tinc@"+wd.TincNet)
}

// ruleTablesFor returns every lookup table referenced by pref-1500
// rules whose dst selector is exactly ip as a host route (/32 v4,
// /128 v6) — the netlink read's `ip rule list pref 1500` + `to <ip>`
// text match. The host-route requirement mirrors the old exact-token
// match: a covering prefix like `to 8.8.8.0/24` never attributed its
// table to relay 8.8.8.8.
func ruleTablesFor(rules []netlink.Rule, ip string) []int {
	relay := net.ParseIP(ip)
	if relay == nil {
		return nil
	}
	wantFamily := unix.AF_INET6
	if relay.To4() != nil {
		wantFamily = unix.AF_INET
	}
	var out []int
	for _, r := range rules {
		if r.Family != wantFamily || r.Priority != 1500 || r.Dst == nil || netlinkx.IsReservedRouteTable(r.Table) {
			continue
		}
		ones, bits := r.Dst.Mask.Size()
		if ones != bits || !r.Dst.IP.Equal(relay) {
			continue
		}
		out = append(out, r.Table)
	}
	return out
}

// hasFwmark2000Rule reports whether the dump carries the pref-1390
// underlay-pin rule (`ip rule add pref 1390 fwmark 0x2000 lookup
// main`) — the netlink read of the old `ip rule list | grep
// "fwmark 0x2000"`. Mark equality is the honest check: the text
// substring also matched lookalike marks (0x20000), netlink does
// not.
func hasFwmark2000Rule(rules []netlink.Rule) bool {
	for _, r := range rules {
		if r.Family == unix.AF_INET && r.Mark == 0x2000 {
			return true
		}
	}
	return false
}

// prefRules filters the shared rule dump to one priority — the
// `ip rule list pref <n>` half of the read the check used to fork
// twice per cycle.
func prefRules(rules []netlink.Rule, pref int) []netlink.Rule {
	var out []netlink.Rule
	for _, r := range rules {
		if r.Priority == pref {
			out = append(out, r)
		}
	}
	return out
}

// checkOverlayEgress — sig4: conditional egress relays. Committed
// state lives in egress-state-<ip> files ("direct"|"relay"); the live
// ip rule is healed toward it each cycle. Underlay dead → relay
// immediately; underlay back → direct only after CONSEC_NEEDED fresh
// probes (anti-ping-pong hysteresis).
func (n *NetHealth) checkOverlayEgress(ctx context.Context) {
	wd := n.cfg.Watchdog
	relays := wd.OverlayEgressRelays
	table := wd.OverlayEgressTable
	if table == 0 {
		table = 100
	}
	if netlinkx.IsReservedRouteTable(table) {
		n.state.SuspectLog("egress-reserved-table", fmt.Sprintf(
			"overlay-egress: refusing reserved route table %d — cycle aborted", table),
			suspectLogCadence)
		n.cycles.WithLabelValues(checkEgress, "abort").Inc()
		return
	}
	up := n.overlayUp(ctx)

	if len(relays) == 0 || !up {
		n.clearAllEgress(ctx)
		n.cycles.WithLabelValues(checkEgress, "ok").Inc()
		return
	}

	// One netlink dump replaces the two `ip rule list` forks the
	// shell ran per cycle: the fwmark-0x2000 presence check and
	// every relay's pref-1500 table scan derive from the same
	// []netlink.Rule (netlinkx.Rules binds a handle inside the
	// host netns). Mutations below also run through netlinkx.
	allRules, err := n.cfg.rulesFn(1)
	if err != nil {
		n.state.SuspectLog("egress-rulelist", fmt.Sprintf(
			"overlay-egress: rule list failed: %v — cycle aborted", err),
			suspectLogCadence)
		n.cycles.WithLabelValues(checkEgress, "abort").Inc()
		return
	}
	if !hasFwmark2000Rule(allRules) {
		if aerr := n.ruleAdd(egressFwmarkRule()); aerr != nil {
			logger().Warn("nethealth: failed to add egress fwmark 0x2000 rule", "error", aerr)
		}
	}
	rules1500 := prefRules(allRules, 1500)

	inSet := make(map[string]bool, len(relays))
	for _, r := range relays {
		inSet[r] = true
	}
	for _, r := range relays {
		n.reconcileEgressRelay(ctx, r, table, rules1500, wd.OverlayEgressTCP[r])
	}
	n.pruneRemovedEgressRelays(inSet, rules1500)
	n.cycles.WithLabelValues(checkEgress, "ok").Inc()
}

func (n *NetHealth) clearAllEgress(_ context.Context) {
	// No overlay / empty list → remove every present watchdog rule + state
	// (avoid issuing redundant netlink deletes when rules are absent).
	if n.cfg.rulesFn != nil {
		allRules, err := n.cfg.rulesFn(1)
		if err != nil {
			logger().Warn("nethealth: egress cleanup rule dump failed — skipping netlink rule deletes", "error", err)
		} else {
			stateFiles := n.egressFiles("egress-state-")
			stateIPs := make([]string, 0, len(stateFiles))
			for _, f := range stateFiles {
				stateIPs = append(stateIPs, strings.TrimPrefix(filepath.Base(f), "egress-state-"))
			}
			plan := planEgressCleanup(allRules, stateIPs)
			for _, ru := range plan.relayRules {
				if derr := n.ruleDel(ru); derr != nil {
					logger().Warn("nethealth: netlink rule del failed",
						"pref", ru.Priority, "to", ru.Dst.String(), "table", ru.Table, "error", derr)
				}
			}
			if plan.removeFwmark {
				if derr := n.ruleDel(egressFwmarkRule()); derr != nil {
					logger().Warn("nethealth: failed to delete egress fwmark 0x2000 rule", "error", derr)
				}
			}
		}
	}
	for _, f := range n.egressFiles("egress-state-", "egress-ctr-", "egress-icmpblk-") {
		_ = os.Remove(f)
	}
	n.egressCtr.Clear()
}

func (n *NetHealth) reconcileEgressRelay(
	ctx context.Context,
	r string,
	table int,
	rules1500 []netlink.Rule,
	tcpPort string,
) {
	stf := filepath.Join(n.cfg.WatchdogStateDir, "egress-state-"+r)
	comm := fsx.ReadTrimmed(stf)
	if comm != "relay" {
		comm = "direct"
	}
	live := n.healEgressRelayDrift(ctx, r, comm, table, rules1500)
	probe, unprobeable := n.probeEgressUnderlay(ctx, r, live, table, tcpPort)
	live = n.applyEgressProbeResult(ctx, r, stf, comm, live, probe, unprobeable, table)

	// Serving via relay while the tunnel itself is unreachable →
	// the relay is dead too.
	if live == "relay" {
		if ok, _ := n.cfg.ping(ctx, r, 1, 4, false); !ok {
			n.state.SuspectLog("egress-unreach-"+r, fmt.Sprintf(
				"suspect: overlay-egress unreachable %s (relay down?)", r),
				suspectLogCadence)
		}
	}
}

func (n *NetHealth) healEgressRelayDrift(
	ctx context.Context,
	r, comm string,
	table int,
	rules1500 []netlink.Rule,
) string {
	// live reads the rule state AS THE PRUNE LEAVES IT: only a
	// rule pointing at the CURRENT table survives the stale-table
	// prune below.
	live := "direct"
	stale, hasCurrent := planEgressDrift(rules1500, r, table)
	if hasCurrent {
		live = "relay"
	}
	for _, ru := range stale {
		if derr := n.ruleDel(ru); derr != nil {
			logger().Warn("nethealth: netlink rule del failed",
				"pref", ru.Priority, "to", ru.Dst.String(), "table", ru.Table, "error", derr)
		}
		n.state.AppendLog(fmt.Sprintf(
			"cleanup: egress %s rule lookup %d stale (current table %d)", r, ru.Table, table))
	}
	if live == comm {
		return live
	}
	ru, herr := egressRelayRule(r, table)
	if herr == nil {
		if comm == "relay" {
			herr = n.ruleAdd(ru)
		} else {
			herr = n.ruleDel(ru)
		}
	}
	if herr != nil {
		n.state.SuspectLog("egress-heal-"+r, fmt.Sprintf(
			"suspect: heal egress %s rule -> %s table %d failed: %v",
			r, comm, table, herr), suspectLogCadence)
		return live
	}
	n.state.AppendLog(fmt.Sprintf(
		latchdefs.ActionEgressHeal+" %s rule -> %s table %d (was %s)", r, comm, table, live))
	n.flushPeerNebulaConntrack(ctx, checkEgress, r)
	return comm
}

const (
	egressTCPProbeCount   = 3
	egressTCPProbeTimeout = 5 * time.Second
)

func (n *NetHealth) markEgressICMPBlocked(icmpBlk, r, tcpPort string) {
	if _, err := os.Stat(icmpBlk); err != nil {
		if werr := fsx.WriteFileAtomic(icmpBlk,
			strconv.FormatInt(n.cfg.Clock.Now().Unix(), 10)+"\n"); werr != nil {
			logger().Warn("nethealth: egress "+
				"icmp-blocked marker write failed",
				"path", icmpBlk, "error", werr)
		}
		n.state.AppendLog(fmt.Sprintf(
			"egress %s: ICMP blocked but tcp/%s alive — treat as direct (provider blocks ICMP?)", r, tcpPort))
	}
}

func (n *NetHealth) probeEgressTCP(
	ctx context.Context,
	r, live string,
	table int,
	tcpPort string,
) (clean, unprobeable bool) {
	if live != "relay" {
		for range egressTCPProbeCount {
			if ctx.Err() != nil {
				return false, false
			}
			if err := n.cfg.tcpProbe(ctx, r, tcpPort, egressTCPProbeTimeout); err != nil {
				return false, false
			}
		}
		return ctx.Err() == nil, false
	}

	// live == "relay": try SO_MARK=0x2000 first so all 3 clean connects run
	// without dropping the live pref-1500 relay rule.
	markedClean := 0
	for range egressTCPProbeCount {
		if ctx.Err() != nil {
			return false, false
		}
		probeErr, markErr := n.cfg.tcpProbeMarked(ctx, r, tcpPort, egressTCPProbeTimeout)
		if markErr != nil {
			if !errors.Is(markErr, unix.EPERM) && !errors.Is(markErr, unix.EACCES) && !errors.Is(markErr, unix.ENOPROTOOPT) {
				logger().Debug("nethealth: marked tcp probe failed to set SO_MARK — falling back to rule drop",
					"relay", r, "error", markErr)
			}
			break
		}
		if probeErr != nil {
			return false, false
		}
		markedClean++
	}
	if markedClean == egressTCPProbeCount {
		return ctx.Err() == nil, false
	}

	// Guard against the 200ms route-guard debounce restoring pref 1500
	// while the rule-drop fallback TCP probe is in flight.
	n.enterEgressProbe(r)
	defer n.leaveEgressProbe(r)
	relayRule, derr := egressRelayRule(r, table)
	if derr == nil {
		derr = n.ruleDel(relayRule)
	}
	if derr != nil {
		logger().Warn("nethealth: probe-window rule del "+
			"failed — skipping TCP fallback probe this cycle",
			"relay", r, "table", table, "error", derr)
		return false, true
	}

	fallbackClean := true
	for range egressTCPProbeCount {
		if ctx.Err() != nil {
			fallbackClean = false
			break
		}
		if err := n.cfg.tcpProbe(ctx, r, tcpPort, egressTCPProbeTimeout); err != nil {
			fallbackClean = false
			break
		}
	}
	if ctx.Err() != nil {
		fallbackClean = false
	}

	aerr := n.ruleAdd(relayRule)
	if aerr != nil {
		aerr = n.ruleAdd(relayRule)
	}
	if aerr != nil {
		logger().Warn("nethealth: probe-window rule "+
			"restore failed — relay rule left removed "+
			"until next cycle's drift heal",
			"relay", r, "table", table, "error", aerr)
	}
	return fallbackClean, false
}

func (n *NetHealth) probeEgressUnderlay(
	ctx context.Context,
	r, live string,
	table int,
	tcpPort string,
) (probe string, unprobeable bool) {
	icmpBlk := filepath.Join(n.cfg.WatchdogStateDir, "egress-icmpblk-"+r)
	if tcpPort != "" {
		tcpClean, unprobe := n.probeEgressTCP(ctx, r, live, table, tcpPort)
		if unprobe {
			return "relay", true
		}
		if !tcpClean {
			return "relay", false
		}
		if ok, _ := n.cfg.ping(ctx, r, 2, 4, true); ok {
			_ = os.Remove(icmpBlk)
		} else {
			n.markEgressICMPBlocked(icmpBlk, r, tcpPort)
		}
		return "direct", false
	}
	if ok, _ := n.cfg.ping(ctx, r, 2, 4, true); ok {
		_ = os.Remove(icmpBlk)
		return "direct", false
	}
	return "relay", false
}

func (n *NetHealth) applyEgressProbeResult(
	ctx context.Context,
	r, stf, comm, live, probe string,
	unprobeable bool,
	table int,
) string {
	if probe == comm {
		n.egressCtr.Reset(r)
		return live
	}
	need := 1 // underlay dead → relay NOW (route is ready)
	if probe == "direct" {
		need = n.cfg.ConsecNeeded // recovery needs hysteresis
	}
	ctr := n.egressCtr.Hit(r)
	if ctr < need {
		n.state.SuspectLog("egress-probe-"+r, fmt.Sprintf(
			"suspect: egress %s probe=%s cur=%s%s", r, probe, comm,
			subframe.Progress(ctr, need)), suspectLogCadence)
		return live
	}
	n.egressCtr.Reset(r)
	if werr := fsx.WriteFileAtomic(stf, probe+"\n"); werr != nil {
		logger().Warn("nethealth: egress state commit "+
			"write failed — committed/live drift heals next cycle",
			"relay", r, "path", stf, "error", werr)
	}
	ru, rerr := egressRelayRule(r, table)
	if rerr != nil {
		logger().Warn("nethealth: invalid egress relay rule",
			"relay", r, "table", table, "error", rerr)
		n.state.SuspectLog("egress-apply-"+r, fmt.Sprintf(
			"suspect: overlay-egress %s rule table %d invalid: %v", r, table, rerr), suspectLogCadence)
		return live
	}
	if probe == "relay" {
		if err := n.ruleAdd(ru); err != nil {
			logger().Warn("nethealth: failed to add egress relay rule",
				"relay", r, "table", table, "error", err)
			n.state.SuspectLog("egress-apply-"+r, fmt.Sprintf(
				"suspect: overlay-egress %s rule add table %d failed: %v", r, table, err), suspectLogCadence)
			return live
		}
		if unprobeable {
			n.state.AppendLog(fmt.Sprintf(
				latchdefs.ActionEgress+"%s -> overlay relay table %d (unprobeable window — committed to live)", r, table))
		} else {
			n.state.AppendLog(fmt.Sprintf(
				latchdefs.ActionEgress+"%s -> overlay relay table %d (direct failed)", r, table))
		}
		n.actions.WithLabelValues(checkEgress, "rule_add").Inc()
	} else {
		if err := n.ruleDel(ru); err != nil {
			logger().Warn("nethealth: failed to delete egress relay rule",
				"relay", r, "table", table, "error", err)
			n.state.SuspectLog("egress-apply-"+r, fmt.Sprintf(
				"suspect: overlay-egress %s rule del table %d failed: %v", r, table, err), suspectLogCadence)
			return live
		}
		n.state.AppendLog(fmt.Sprintf(
			latchdefs.ActionEgress+"%s -> direct underlay (recovered)", r))
		n.actions.WithLabelValues(checkEgress, "rule_del").Inc()
	}
	n.flushPeerNebulaConntrack(ctx, checkEgress, r)
	return probe
}

func (n *NetHealth) pruneRemovedEgressRelays(inSet map[string]bool, rules1500 []netlink.Rule) {
	// Cleanup state/rules for relays removed from the list. One
	// relay can own 3 state files — the deletes are idempotent but
	// the log line is once per RELAY, not per file.
	pruned := map[string]bool{}
	for _, f := range append(append(n.egressFiles("egress-state-"),
		n.egressFiles("egress-ctr-")...),
		n.egressFiles("egress-icmpblk-")...) {
		base := filepath.Base(f)
		ip := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(base,
			"egress-state-"), "egress-ctr-"), "egress-icmpblk-")
		if inSet[ip] {
			continue
		}
		n.delEgressRelayRules(ip, ruleTablesFor(rules1500, ip))
		_ = os.Remove(f)
		n.egressCtr.Reset(ip)
		if !pruned[ip] {
			pruned[ip] = true
			n.state.AppendLog(fmt.Sprintf(
				"cleanup: egress state/rule for %s (no longer in OVERLAY_EGRESS_RELAYS)", ip))
		}
	}
}
