// rule_types.go — netlink rule/table helpers exposed safely above the
// raw vishvananda/netlink dependency.
package netlinkx

import (
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Linux kernel reserved IPv4 routing table IDs (uapi/linux/rtnetlink.h)
// and built-in policy-rule priorities:
// 0=unspec, 252=compat, 253=default, 254=main, 255=local;
// priorities 0 (lookup local), 32766 (lookup main), 32767 (lookup default).
const (
	rtTableCompat = 252
	rtTableLocal  = 255
	rtPrioLocal   = 0
	rtPrioMain    = 32766
	rtPrioDefault = 32767
)

// IsReservedRouteTable reports whether table is one of Linux's built-in
// kernel routing tables (<=0 unspec, 252 compat, 253 default, 254 main,
// 255 local) that foreign-table flushes and overlay table writes must
// never modify.
func IsReservedRouteTable(table int) bool {
	return table <= 0 || (table >= rtTableCompat && table <= rtTableLocal)
}

func isWildcardNet(n *net.IPNet) bool {
	if n == nil {
		return true
	}
	ones, _ := n.Mask.Size()
	return ones == 0
}

func isUnsetPortRange(p *RulePortRange) bool {
	return p == nil || (p.Start == 0 && p.End == 0)
}

// IsProtectedKernelRule reports whether rule matches one of Linux's
// built-in catch-all policy routing rules (pref 0 lookup local, pref
// 32766 lookup main, pref 32767 lookup default), targets table local
// (255), or is an unqualified catch-all targeting any reserved table.
// Targeted overlay bypass rules (e.g. pref 1400 fwmark 0x1000 lookup
// main or pref 1499 ipproto tcp dport/sport lookup main) carry explicit
// selectors and custom priorities, so they return false.
func IsProtectedKernelRule(rule Rule) bool {
	if rule.Priority == rtPrioLocal || rule.Priority == rtPrioMain || rule.Priority == rtPrioDefault {
		return true
	}
	if rule.Table == rtTableLocal {
		return true
	}
	unqualified := isWildcardNet(rule.Dst) &&
		isWildcardNet(rule.Src) &&
		rule.Mark == 0 &&
		rule.IPProto == 0 &&
		isUnsetPortRange(rule.Dport) &&
		isUnsetPortRange(rule.Sport) &&
		rule.IifName == "" &&
		rule.OifName == ""
	return unqualified && IsReservedRouteTable(rule.Table)
}

// Rule aliases netlink.Rule so subsystems configure policy rules
// through netlinkx without importing vishvananda/netlink directly.
type Rule = netlink.Rule

// Route aliases netlink.Route so subsystems inspect routing dumps
// through netlinkx without duplicating netlink types.
type Route = netlink.Route

// RulePortRange aliases netlink.RulePortRange.
type RulePortRange = netlink.RulePortRange

// NewRule returns an empty policy rule with kernel wildcard defaults.
func NewRule() *Rule { return netlink.NewRule() }

// FilterIPv4Rules returns only rules with Family == unix.AF_INET so IPv6 rules
// in mixed dumps can never mask IPv4 rules or enter IPv4 rule builders/mutations.
func FilterIPv4Rules(rules []Rule) []Rule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if r.Family == unix.AF_INET {
			out = append(out, r)
		}
	}
	return out
}

// NewRulePortRange returns a single or inclusive port range for Rule rules.
func NewRulePortRange(start, end uint16) *RulePortRange {
	return netlink.NewRulePortRange(start, end)
}
