// direct_tcp.go — the pref-1499 Direct-Underlay TCP bypass rule
// guard (nebula_direct_tcp_ports), moved verbatim out of the parent
// nethealth package's nebula_health.go.
package nebula

import (
	"context"
	"fmt"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
)

type tcpPortDirection struct {
	dir          string
	getPort      func(netlink.Rule) *netlink.RulePortRange
	getOtherPort func(netlink.Rule) *netlink.RulePortRange
	setPort      func(*netlink.Rule, *netlink.RulePortRange)
}

var directTCPDirections = []tcpPortDirection{
	{
		dir:          "dport",
		getPort:      func(r netlink.Rule) *netlink.RulePortRange { return r.Dport },
		getOtherPort: func(r netlink.Rule) *netlink.RulePortRange { return r.Sport },
		setPort:      func(r *netlink.Rule, pr *netlink.RulePortRange) { r.Dport = pr },
	},
	{
		dir:          "sport",
		getPort:      func(r netlink.Rule) *netlink.RulePortRange { return r.Sport },
		getOtherPort: func(r netlink.Rule) *netlink.RulePortRange { return r.Dport },
		setPort:      func(r *netlink.Rule, pr *netlink.RulePortRange) { r.Sport = pr },
	},
}

type missingDirectTCPRule struct {
	dir  string
	port int
	rule netlinkx.Rule
}

func directTCPRule(port int, setPort func(*netlink.Rule, *netlink.RulePortRange)) netlinkx.Rule {
	ru := *netlinkx.NewRule()
	ru.Family = unix.AF_INET
	ru.Priority = 1499
	ru.IPProto = unix.IPPROTO_TCP
	ru.Table = unix.RT_TABLE_MAIN
	setPort(&ru, netlinkx.NewRulePortRange(uint16(port), uint16(port)))
	return ru
}

// planMissingDirectTCPRules selects the exact missing pref-1499
// direct-underlay TCP bypass rules from rules for valid ports in 1..65535.
func planMissingDirectTCPRules(rules []netlink.Rule, ports []int) []missingDirectTCPRule {
	snapshot := netlinkx.FilterIPv4Rules(rules)
	var missing []missingDirectTCPRule
	for _, port := range ports {
		if port <= 0 || port > 65535 {
			continue
		}
		for _, spec := range directTCPDirections {
			if hasDirectTCPRule(snapshot, port, spec.getPort, spec.getOtherPort) {
				continue
			}
			ru := directTCPRule(port, spec.setPort)
			missing = append(missing, missingDirectTCPRule{
				dir:  spec.dir,
				port: port,
				rule: ru,
			})
			snapshot = append(snapshot, ru)
		}
	}
	return missing
}

// CheckNebulaDirectTCP enforces the pref-1499 Direct-Underlay TCP
// bypass rules (ipproto tcp dport/sport <port> lookup main) for every
// nebula_direct_tcp_ports entry — hostconfig installs them via
// nebula-up.sh + the T5b converge; this guard re-adds a rule the
// kernel lost between converges (same failure mode the netlink route
// guard covers for the overlay tables). Both dport and sport are
// required so return TCP traffic never asymmetric-routes over neb1.
// Only runs where the nebula dataplane is actively owned (overlay=nebula).
func (n *Deps) CheckNebulaDirectTCP(ctx context.Context) {
	wd := n.WatchdogConf()
	if wd == nil || wd.OverlayActive != "nebula" || !n.NebulaUpExists(wd) {
		n.Cycles.WithLabelValues(checkNebTCP, "gated").Inc()
		return
	}
	// One netlink dump per cycle replaces the per-cycle
	// `ip rule list pref 1499` nsenter fork — the same netlinkx.Rules
	// reader the overlay-egress check drives; missing rules are added
	// directly via netlinkx.RuleAdd.
	rules, err := n.Rules(1)
	if err != nil {
		n.Cycles.WithLabelValues(checkNebTCP, "open_error").Inc()
		return
	}
	if n.RuleAdd == nil {
		n.Cycles.WithLabelValues(checkNebTCP, "open_error").Inc()
		return
	}
	for _, item := range planMissingDirectTCPRules(rules, n.NebulaDirectTCPPorts()) {
		if err := n.RuleAdd(1, item.rule); err != nil {
			n.State.AppendLog(fmt.Sprintf(
				"nebula-direct-tcp: netlink rule add pref 1499 %s %d failed: %v",
				item.dir, item.port, err))
			n.Cycles.WithLabelValues(checkNebTCP, "restore_error").Inc()
			continue
		}
		n.Actions.WithLabelValues(checkNebTCP, "rule_add").Inc()
		n.State.AppendLog(fmt.Sprintf(
			"ACTION: re-added pref-1499 direct-underlay tcp %s %d rule", item.dir, item.port))
	}
	n.Cycles.WithLabelValues(checkNebTCP, "ok").Inc()
}

// hasDirectTCPRule reports whether the pref-1499 rule set already
// carries an exact single-port TCP lookup-main rule matching port via
// extract (with opposite-port unset).
func hasDirectTCPRule(rules []netlink.Rule, port int, extract, other func(netlink.Rule) *netlink.RulePortRange) bool {
	for _, r := range rules {
		if r.Family != unix.AF_INET || r.Priority != 1499 || r.IPProto != unix.IPPROTO_TCP || r.Table != unix.RT_TABLE_MAIN {
			continue
		}
		if other != nil && other(r) != nil {
			continue
		}
		if pr := extract(r); pr != nil &&
			int(pr.Start) == port && int(pr.End) == port {
			return true
		}
	}
	return false
}
