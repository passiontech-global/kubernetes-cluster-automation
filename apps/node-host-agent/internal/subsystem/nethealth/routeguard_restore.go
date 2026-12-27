// routeguard_restore.go — the restore path: locate and gate on
// /etc/nebula/<net>/nebula-up.sh (host mount-ns view, the
// `systemctl is-active nebula@<net>` check, the watchdog kill
// switch), then re-run the script through the runMountCmd nsenter
// seam — the bash guard's restore() per debounced delete burst.
package nethealth

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
)

// nebulaUpScript is the restore path as seen from the HOST mount
// namespace — the same path systemd's ExecStartPost ran.
func nebulaUpScript(net string) string {
	return "/etc/nebula/" + net + "/nebula-up.sh"
}

// nebulaUpExists stats the restore script through HostRoot — the
// no-op gate for plain workers without a converged nebula mesh.
func (n *NetHealth) nebulaUpExists(wd *watchdogconf.Config) bool {
	if wd.NebulaNet == "" {
		return false
	}
	fi, err := os.Stat(filepath.Join(n.cfg.HostRoot,
		"etc/nebula", wd.NebulaNet, "nebula-up.sh"))
	return err == nil && fi.Mode().IsRegular()
}

// restoreRouteGuard re-runs /etc/nebula/<net>/nebula-up.sh — the
// restore() the bash guard ran per burst. The script is idempotent
// and reads the overlay state file itself, so it only writes ip
// rules when nebula actually owns the dataplane (no rule stomping
// while overlay=tinc).
func (n *NetHealth) restoreRouteGuard(ctx context.Context) {
	wd := n.watchdogConf()
	if !wd.SignalEnabled(checkRouteGuard) {
		logger().Debug("route-guard: restore skipped — kill switch off " +
			"(WD_SIG_ROUTE_GUARD=off)")
		return
	}
	if !n.nebulaUpExists(wd) {
		logger().Debug("route-guard: restore skipped — nebula-up.sh gone "+
			"mid-run", "net", wd.NebulaNet)
		return
	}
	// bash gate: restore only while `systemctl is-active
	// nebula@<net>` says active — a deliberately stopped unit must
	// not be resurrected by its own delete events (inactive,
	// deactivating AND no-systemd all count as down; activating is
	// the unit's own ExecStartPost job).
	if n.cfg.Systemd == nil {
		logger().Debug("route-guard: restore skipped — no systemd client",
			"unit", "nebula@"+wd.NebulaNet)
		return
	}
	active, err := n.cfg.Systemd.Active(ctx, "nebula@"+wd.NebulaNet)
	if err != nil {
		// Fail closed: an unanswerable probe (dbus down, systemctl
		// missing) must not resurrect a possibly-stopped unit —
		// skip the restore this cycle.
		logger().Warn("route-guard: restore skipped — is-active probe "+
			"failed (fail closed)",
			"unit", "nebula@"+wd.NebulaNet,
			"error", err)
		return
	}
	if !active {
		logger().Debug("route-guard: restore skipped — nebula unit not "+
			"active",
			"unit", "nebula@"+wd.NebulaNet)
		return
	}
	if wd.NetlinkRouteGuardActive(n.cfg.NetlinkRouteGuard) {
		spec, ok, err := n.resolveNebulaRestoreSpec(wd)
		if err != nil {
			n.cycles.WithLabelValues(checkRouteGuard, "restore_error").Inc()
			n.state.AppendLog(fmt.Sprintf("route-guard: unsafe netlink restore spec: %v", err))
			logger().Warn("route-guard: refusing unsafe netlink restore spec", "error", err)
			return
		}
		if ok {
			n.restoreRouteGuardNetlink(spec)
			return
		}
		logger().Debug("route-guard: desired nebula spec unresolved — falling back to nebula-up.sh",
			"net", wd.NebulaNet)
	}
	if n.anyEgressProbeInFlight() {
		logger().Debug("route-guard: nebula-up.sh restore deferred — overlay-egress probe in flight")
		return
	}
	script := nebulaUpScript(wd.NebulaNet)
	// runMountCmd = nsenter -t 1 -m -n -- : the script gets the host
	// mount+net namespaces (host iptables/nft/sysctl, host /etc
	// files) — identical environment to the unit's ExecStartPost.
	if out, err := n.cfg.runMountCmd(ctx, []string{script}); err != nil {
		n.cycles.WithLabelValues(checkRouteGuard, "restore_error").Inc()
		n.state.AppendLog(fmt.Sprintf("route-guard: %s failed: %v (%s)",
			script, err, trimRunErr(out)))
		return
	}
	n.actions.WithLabelValues(checkRouteGuard, "restored").Inc()
	n.state.AppendLog("ACTION: route-guard re-ran nebula-up.sh after netlink delete")
}

type routeSession interface {
	Routes() ([]netlink.Route, error)
	RulesV4() ([]netlink.Rule, error)
	LinkIndex(name string) (int, error)
	RouteReplaceDefault(dev string, src net.IP, table int) error
	RouteSyncOwnedCIDRDev(dsts []*net.IPNet, dev string) error
	RuleAdd(rule netlinkx.Rule) error
}

type cfgRouteSession struct {
	cfg *Config
}

func (c cfgRouteSession) Routes() ([]netlink.Route, error)   { return c.cfg.routesFn(1) }
func (c cfgRouteSession) RulesV4() ([]netlink.Rule, error)   { return c.cfg.rulesFn(1) }
func (c cfgRouteSession) LinkIndex(name string) (int, error) { return c.cfg.linkIndexFn(1, name) }
func (c cfgRouteSession) RouteReplaceDefault(dev string, src net.IP, table int) error {
	return c.cfg.routeReplaceDefaultFn(1, dev, src, table)
}
func (c cfgRouteSession) RouteSyncOwnedCIDRDev(dsts []*net.IPNet, dev string) error {
	return c.cfg.routeSyncOwnedCIDRDevFn(1, dsts, dev)
}
func (c cfgRouteSession) RuleAdd(rule netlinkx.Rule) error { return c.cfg.ruleAddFn(1, rule) }

func (n *NetHealth) stripEgressProbing(items []string) []string {
	if len(items) == 0 || !n.anyEgressProbeInFlight() {
		return items
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		ip := strings.TrimSuffix(strings.TrimSpace(it), "/32")
		if n.isEgressProbeInFlight(ip) || n.isEgressProbeInFlight(it) {
			continue
		}
		out = append(out, it)
	}
	return out
}

func (n *NetHealth) restoreRouteGuardNetlink(spec NebulaRestoreSpec) {
	spec.ActiveRelays = n.stripEgressProbing(spec.ActiveRelays)
	spec.Targets = n.stripEgressProbing(spec.Targets)
	run := func(sess routeSession) error {
		currentRoutes, err := sess.Routes()
		if err != nil {
			n.cycles.WithLabelValues(checkRouteGuard, "restore_error").Inc()
			n.state.AppendLog(fmt.Sprintf("route-guard: netlink routes dump failed: %v", err))
			logger().Warn("route-guard: netlink routes dump failed", "error", err)
			return nil
		}
		currentRules, err := sess.RulesV4()
		if err != nil {
			n.cycles.WithLabelValues(checkRouteGuard, "restore_error").Inc()
			n.state.AppendLog(fmt.Sprintf("route-guard: netlink rules dump failed: %v", err))
			logger().Warn("route-guard: netlink rules dump failed", "error", err)
			return nil
		}
		devIdx, err := sess.LinkIndex(spec.Dev)
		if err != nil {
			n.cycles.WithLabelValues(checkRouteGuard, "restore_error").Inc()
			n.state.AppendLog(fmt.Sprintf("route-guard: netlink link lookup %s failed: %v", spec.Dev, err))
			logger().Warn("route-guard: netlink link lookup failed", "dev", spec.Dev, "error", err)
			return nil
		}
		spec.DevIfIndex = devIdx

		plan := ComputeNebulaRestorePlan(currentRoutes, currentRules, spec)
		if plan.SkippedReason != "" {
			n.cycles.WithLabelValues(checkRouteGuard, "restore_error").Inc()
			n.state.AppendLog("route-guard: " + plan.SkippedReason)
			logger().Warn("route-guard: restore plan rejected", "reason", plan.SkippedReason)
			return nil
		}
		if plan.IsEmpty() {
			logger().Debug("route-guard: netlink state already converged — no mutations",
				"dev", spec.Dev, "pub", spec.PubTable, "mark", spec.MarkTable)
			return nil
		}

		for _, rt := range plan.RoutesToAdd {
			if rt.Dev == "" || rt.Dev == "lo" || netlinkx.IsReservedRouteTable(rt.Table) {
				n.cycles.WithLabelValues(checkRouteGuard, "restore_error").Inc()
				n.state.AppendLog(fmt.Sprintf("route-guard: refusing unsafe route restore (dev=%q table=%d)", rt.Dev, rt.Table))
				return nil
			}
			if err := sess.RouteReplaceDefault(rt.Dev, rt.Src, rt.Table); err != nil {
				n.cycles.WithLabelValues(checkRouteGuard, "restore_error").Inc()
				n.state.AppendLog(fmt.Sprintf("route-guard: netlink route replace dev %s src %s table %d failed: %v",
					rt.Dev, rt.Src, rt.Table, err))
				logger().Warn("route-guard: netlink route replace failed",
					"dev", rt.Dev, "src", rt.Src, "table", rt.Table, "error", err)
				return nil
			}
		}

		for _, ru := range plan.RulesToAdd {
			if netlinkx.IsProtectedKernelRule(ru) || ru.Table <= 0 ||
				ru.Table == unix.RT_TABLE_COMPAT || ru.Table == unix.RT_TABLE_DEFAULT || ru.Table == unix.RT_TABLE_LOCAL {
				n.cycles.WithLabelValues(checkRouteGuard, "restore_error").Inc()
				n.state.AppendLog(fmt.Sprintf("route-guard: refusing protected rule restore (pref=%d table=%d)", ru.Priority, ru.Table))
				return nil
			}
			if err := sess.RuleAdd(ru); err != nil {
				n.cycles.WithLabelValues(checkRouteGuard, "restore_error").Inc()
				n.state.AppendLog(fmt.Sprintf("route-guard: netlink rule add pref %d table %d failed: %v",
					ru.Priority, ru.Table, err))
				logger().Warn("route-guard: netlink rule add failed",
					"pref", ru.Priority, "table", ru.Table, "error", err)
				return nil
			}
		}

		if len(plan.PodCIDRRoutesToAdd) > 0 {
			if spec.Dev == "" || spec.Dev == "lo" {
				n.cycles.WithLabelValues(checkRouteGuard, "restore_error").Inc()
				n.state.AppendLog(fmt.Sprintf("route-guard: refusing unsafe pod_cidr restore (dev=%q)", spec.Dev))
				return nil
			}
			if err := sess.RouteSyncOwnedCIDRDev(plan.WantPodCIDRRoutes, spec.Dev); err != nil {
				n.cycles.WithLabelValues(checkRouteGuard, "restore_error").Inc()
				n.state.AppendLog(fmt.Sprintf("route-guard: netlink pod_cidr sync dev %s failed: %v",
					spec.Dev, err))
				logger().Warn("route-guard: netlink pod_cidr sync failed",
					"dev", spec.Dev, "count", len(plan.WantPodCIDRRoutes), "error", err)
				return nil
			}
		}

		n.actions.WithLabelValues(checkRouteGuard, "restored").Inc()
		n.state.AppendLog(fmt.Sprintf("ACTION: route-guard restored %d routes, %d pod_cidr routes, and %d rules via netlinkx",
			len(plan.RoutesToAdd), len(plan.PodCIDRRoutesToAdd), len(plan.RulesToAdd)))
		return nil
	}
	if n.cfg.routeSessionFn != nil {
		if err := n.cfg.routeSessionFn(1, run); err != nil {
			n.cycles.WithLabelValues(checkRouteGuard, "restore_error").Inc()
			n.state.AppendLog(fmt.Sprintf("route-guard: netlink session open failed: %v", err))
			logger().Warn("route-guard: netlink session open failed", "error", err)
		}
		return
	}
	_ = run(cfgRouteSession{cfg: &n.cfg})
}
