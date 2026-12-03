// rule_types.go — netlink rule/table helpers exposed safely above the
// raw vishvananda/netlink dependency.
package netlinkx

import "github.com/vishvananda/netlink"

// Linux kernel reserved IPv4 routing table IDs (uapi/linux/rtnetlink.h):
// 0=unspec, 252=compat, 253=default, 254=main, 255=local.
const (
	rtTableCompat = 252
	rtTableLocal  = 255
)

// IsReservedRouteTable reports whether table is one of Linux's built-in
// kernel routing tables (<=0 unspec, 252 compat, 253 default, 254 main,
// 255 local) that foreign-table flushes and overlay table writes must
// never modify.
func IsReservedRouteTable(table int) bool {
	return table <= 0 || (table >= rtTableCompat && table <= rtTableLocal)
}

// Rule aliases netlink.Rule so subsystems configure policy rules
// through netlinkx without importing vishvananda/netlink directly.
type Rule = netlink.Rule

// RulePortRange aliases netlink.RulePortRange.
type RulePortRange = netlink.RulePortRange

// NewRule returns an empty policy rule with kernel wildcard defaults.
func NewRule() *Rule { return netlink.NewRule() }

// NewRulePortRange returns a single or inclusive port range for Rule rules.
func NewRulePortRange(start, end uint16) *RulePortRange {
	return netlink.NewRulePortRange(start, end)
}
