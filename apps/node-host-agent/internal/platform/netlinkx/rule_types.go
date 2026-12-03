package netlinkx

import "github.com/vishvananda/netlink"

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
