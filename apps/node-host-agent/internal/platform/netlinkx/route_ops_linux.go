//go:build linux

// route_ops_linux.go — policy-rule and route-table operations in pid's
// netns (netlinkx replacements for hostconfig's `ip rule` / `ip route` /
// `ip link` shell-outs).
package netlinkx

import (
	"errors"
	"fmt"
	"net"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// LinkExists reports whether a network interface named name exists in
// pid's network namespace.
func LinkExists(pid int, name string) (bool, error) {
	idx, err := LinkIndex(pid, name)
	return idx > 0, err
}

// LinkIndex returns the kernel interface index of name in pid's network
// namespace, or (0, nil) when the link does not exist.
func LinkIndex(pid int, name string) (int, error) {
	if name == "" {
		return 0, nil
	}
	idx := 0
	err := withRouteHandle(pid, func(h *netlink.Handle) error {
		l, lerr := h.LinkByName(name)
		if lerr != nil {
			var notFound netlink.LinkNotFoundError
			if errors.As(lerr, &notFound) {
				return nil
			}
			return lerr
		}
		idx = l.Attrs().Index
		return nil
	})
	return idx, err
}

// Routes returns all IPv4 routes across all routing tables in pid's netns.
func Routes(pid int) ([]netlink.Route, error) {
	var out []netlink.Route
	err := withRouteHandle(pid, func(h *netlink.Handle) error {
		var rerr error
		out, rerr = h.RouteListFiltered(netlink.FAMILY_V4,
			&netlink.Route{Table: unix.RT_TABLE_UNSPEC},
			netlink.RT_FILTER_TABLE)
		return rerr
	})
	return out, err
}

// RuleAdd installs a policy routing rule in pid's netns (ignoring EEXIST).
// Refuses kernel built-in rules (pref 0/32766/32767, table local, or
// unqualified catch-all rules targeting reserved tables) and rules targeting
// reserved tables other than qualified bypasses to main (254).
func RuleAdd(pid int, rule netlink.Rule) error {
	if IsProtectedKernelRule(rule) {
		return fmt.Errorf("rule add: refusing to add kernel protected rule (pref=%d table=%d)", rule.Priority, rule.Table)
	}
	if rule.Table <= 0 || rule.Table == unix.RT_TABLE_COMPAT || rule.Table == unix.RT_TABLE_DEFAULT || rule.Table == unix.RT_TABLE_LOCAL {
		return fmt.Errorf("rule add: refusing to add rule targeting reserved table %d", rule.Table)
	}
	return withRouteHandle(pid, func(h *netlink.Handle) error {
		err := h.RuleAdd(&rule)
		if errors.Is(err, unix.EEXIST) {
			return nil
		}
		return err
	})
}

// LinkSetTxQLen sets the transmit queue length on link name in pid's netns.
// Refuses empty names, the loopback interface ("lo"), and non-positive qlen.
func LinkSetTxQLen(pid int, name string, qlen int) error {
	if name == "" || name == "lo" {
		return fmt.Errorf("link set txqueuelen: refusing to modify protected interface %q", name)
	}
	if qlen <= 0 {
		return fmt.Errorf("link set txqueuelen: invalid qlen %d for %q", qlen, name)
	}
	return withRouteHandle(pid, func(h *netlink.Handle) error {
		l, err := h.LinkByName(name)
		if err != nil {
			return err
		}
		return h.LinkSetTxQLen(l, qlen)
	})
}

// RuleDel deletes a policy routing rule in pid's netns (ignoring ENOENT).
// Refuses kernel built-in rules (pref 0/32766/32767, table local, or
// unqualified catch-all rules targeting reserved tables).
func RuleDel(pid int, rule netlink.Rule) error {
	if IsProtectedKernelRule(rule) {
		return fmt.Errorf("rule del: refusing to delete kernel protected rule (pref=%d table=%d)", rule.Priority, rule.Table)
	}
	return withRouteHandle(pid, func(h *netlink.Handle) error {
		err := h.RuleDel(&rule)
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
			return nil
		}
		return err
	})
}

// RouteDelHost deletes a /32 host route in table from pid's netns.
// Refuses RT_TABLE_LOCAL (255), non-positive/unspec tables, 0.0.0.0,
// and loopback destinations.
func RouteDelHost(pid int, dst net.IP, table int) error {
	if table <= 0 || table == unix.RT_TABLE_LOCAL {
		return fmt.Errorf("route del host: refusing to delete from protected table %d", table)
	}
	ip4 := dst.To4()
	if ip4 == nil {
		return fmt.Errorf("route del host: invalid IPv4 %v", dst)
	}
	if ip4.Equal(net.IPv4zero) || ip4.IsLoopback() {
		return fmt.Errorf("route del host: refusing to delete protected IPv4 %s", ip4)
	}
	return withRouteHandle(pid, func(h *netlink.Handle) error {
		err := h.RouteDel(&netlink.Route{
			Dst:   &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)},
			Table: table,
		})
		if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	})
}

// RouteReplaceDefault replaces the IPv4 default route in table via dev with src.
// Refuses reserved tables, empty/loopback interface ("lo"), 0.0.0.0, and loopback IPs.
func RouteReplaceDefault(pid int, dev string, src net.IP, table int) error {
	if IsReservedRouteTable(table) {
		return fmt.Errorf("route replace default: refusing to write kernel reserved table %d", table)
	}
	if dev == "" || dev == "lo" {
		return fmt.Errorf("route replace default: refusing to write protected interface %q", dev)
	}
	ip4 := src.To4()
	if ip4 == nil {
		return fmt.Errorf("route replace default: invalid IPv4 src %v", src)
	}
	if ip4.Equal(net.IPv4zero) || ip4.IsLoopback() {
		return fmt.Errorf("route replace default: refusing protected IPv4 src %s", ip4)
	}
	return withRouteHandle(pid, func(h *netlink.Handle) error {
		link, lerr := h.LinkByName(dev)
		if lerr != nil {
			return lerr
		}
		return h.RouteReplace(&netlink.Route{
			LinkIndex: link.Attrs().Index,
			Src:       ip4,
			Table:     table,
			Scope:     netlink.SCOPE_LINK,
		})
	})
}

// RouteFlushTable deletes all IPv4 routes in table from pid's netns.
func RouteFlushTable(pid int, table int) error {
	if IsReservedRouteTable(table) {
		return fmt.Errorf("route flush table: refusing to flush kernel reserved table %d", table)
	}
	return withRouteHandle(pid, func(h *netlink.Handle) error {
		routes, rerr := h.RouteListFiltered(netlink.FAMILY_V4,
			&netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
		if rerr != nil {
			return rerr
		}
		var firstErr error
		for i := range routes {
			if derr := h.RouteDel(&routes[i]); derr != nil &&
				!errors.Is(derr, unix.ESRCH) && !errors.Is(derr, unix.ENOENT) &&
				firstErr == nil {
				firstErr = derr
			}
		}
		return firstErr
	})
}

// RouteTablesForDev returns the sorted unique non-reserved IPv4 routing
// table IDs containing routes out of dev in pid's netns. Kernel reserved
// tables (0/unspec, 252/compat, 253/default, 254/main, 255/local) are
// excluded so foreign-table cleanup never matches main or local.
func RouteTablesForDev(pid int, dev string) ([]int, error) {
	var tables []int
	err := withRouteHandle(pid, func(h *netlink.Handle) error {
		link, lerr := h.LinkByName(dev)
		if lerr != nil {
			var notFound netlink.LinkNotFoundError
			if errors.As(lerr, &notFound) {
				return nil
			}
			return lerr
		}
		routes, rerr := h.RouteListFiltered(netlink.FAMILY_V4,
			&netlink.Route{
				Table:     unix.RT_TABLE_UNSPEC,
				LinkIndex: link.Attrs().Index,
			},
			netlink.RT_FILTER_TABLE|netlink.RT_FILTER_OIF)
		if rerr != nil {
			return rerr
		}
		tables = filterCustomDevTables(routes)
		return nil
	})
	return tables, err
}

// filterCustomDevTables extracts sorted, unique, non-reserved routing
// table IDs from a netlink route dump. Keeping the filter pure lets
// non-root unit tests verify realistic kernel dumps containing main(254)
// and local(255) routes alongside custom overlay tables.
func filterCustomDevTables(routes []netlink.Route) []int {
	var tables []int
	seen := map[int]bool{}
	for i := range routes {
		tbl := routes[i].Table
		if IsReservedRouteTable(tbl) || seen[tbl] {
			continue
		}
		seen[tbl] = true
		tables = append(tables, tbl)
	}
	slices.Sort(tables)
	return tables
}
