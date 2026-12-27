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
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// LinkExists reports whether a network interface named name exists in
// pid's network namespace.
func LinkExists(pid int, name string) (bool, error) {
	idx, err := LinkIndex(pid, name)
	return idx > 0, err
}

// LinkExists reports whether a network interface named name exists in this session's netns.
func (s *RouteSession) LinkExists(name string) (bool, error) {
	idx, err := s.LinkIndex(name)
	return idx > 0, err
}

// LinkIndex returns the kernel interface index of name in pid's network
// namespace, or (0, nil) when the link does not exist.
func LinkIndex(pid int, name string) (int, error) {
	if name == "" {
		return 0, nil
	}
	idx := 0
	err := WithRouteSession(pid, func(s *RouteSession) error {
		var ierr error
		idx, ierr = s.LinkIndex(name)
		return ierr
	})
	return idx, err
}

// LinkIndex returns the kernel interface index of name in this session's netns,
// or (0, nil) when the link does not exist.
func (s *RouteSession) LinkIndex(name string) (int, error) {
	if name == "" {
		return 0, nil
	}
	h, err := s.handle()
	if err != nil {
		return 0, err
	}
	l, lerr := h.LinkByName(name)
	if lerr != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(lerr, &notFound) {
			return 0, nil
		}
		return 0, lerr
	}
	return l.Attrs().Index, nil
}

// Routes returns all IPv4 routes across all routing tables in pid's netns.
func Routes(pid int) ([]netlink.Route, error) {
	var out []netlink.Route
	err := WithRouteSession(pid, func(s *RouteSession) error {
		var rerr error
		out, rerr = s.Routes()
		return rerr
	})
	return out, err
}

// Routes returns all IPv4 routes across all routing tables in this session's netns.
func (s *RouteSession) Routes() ([]netlink.Route, error) {
	h, err := s.handle()
	if err != nil {
		return nil, err
	}
	return retryDumpInterrupted(func() ([]netlink.Route, error) {
		return h.RouteListFiltered(netlink.FAMILY_V4,
			&netlink.Route{Table: unix.RT_TABLE_UNSPEC},
			netlink.RT_FILTER_TABLE)
	})
}

// MainHostRouteIfaces returns IPv4 /32 host routes in RT_TABLE_MAIN mapped
// from IPv4 string to outgoing interface name in pid's network namespace.
func MainHostRouteIfaces(pid int) (map[string]string, error) {
	var out map[string]string
	err := WithRouteSession(pid, func(s *RouteSession) error {
		h, err := s.handle()
		if err != nil {
			return err
		}
		var rerr error
		out, rerr = mainHostRouteIfacesFromHandle(h)
		return rerr
	})
	return out, err
}

func mainHostRouteIfacesFromHandle(h routeHandleOps) (map[string]string, error) {
	links, lerr := retryDumpInterrupted(func() ([]netlink.Link, error) {
		return h.LinkList()
	})
	if lerr != nil {
		return nil, lerr
	}
	byIdx := make(map[int]string, len(links))
	for _, l := range links {
		if attrs := l.Attrs(); attrs != nil {
			byIdx[attrs.Index] = attrs.Name
		}
	}
	routes, rerr := retryDumpInterrupted(func() ([]netlink.Route, error) {
		return h.RouteListFiltered(netlink.FAMILY_V4,
			&netlink.Route{Table: unix.RT_TABLE_MAIN},
			netlink.RT_FILTER_TABLE)
	})
	if rerr != nil {
		return nil, rerr
	}
	out := make(map[string]string, len(routes))
	for _, r := range routes {
		if r.Dst == nil {
			continue
		}
		ones, bits := r.Dst.Mask.Size()
		ip4 := r.Dst.IP.To4()
		if bits != 32 || ones != 32 || ip4 == nil {
			continue
		}
		if ifName := byIdx[r.LinkIndex]; ifName != "" {
			ipStr := ip4.String()
			if prev := out[ipStr]; prev == "" || strings.HasPrefix(ifName, "cali") {
				out[ipStr] = ifName
			}
		}
	}
	return out, nil
}

// MainIPv4Routes returns all read-only IPv4 RTN_UNICAST routes in RT_TABLE_MAIN
// plus non-reserved tables carrying dev wireguard.cali, resolved with their
// outgoing interface name in pid's network namespace. Reserved non-main tables,
// non-unicast routes (RTN_THROW/RTN_BLACKHOLE/etc.), IPv6 routes, nil
// destinations, and loopback routes are ignored.
func MainIPv4Routes(pid int) ([]MainRoute, error) {
	var out []MainRoute
	err := WithRouteSession(pid, func(s *RouteSession) error {
		var rerr error
		out, rerr = s.MainIPv4Routes()
		return rerr
	})
	return out, err
}

// MainIPv4Routes returns all read-only IPv4 RTN_UNICAST routes in RT_TABLE_MAIN
// plus non-reserved tables carrying dev wireguard.cali, resolved with their
// outgoing interface name in this session's network namespace.
func (s *RouteSession) MainIPv4Routes() ([]MainRoute, error) {
	h, err := s.handle()
	if err != nil {
		return nil, err
	}
	return mainIPv4RoutesFromHandle(h)
}

func mainIPv4RoutesFromHandle(h routeHandleOps) ([]MainRoute, error) {
	links, lerr := retryDumpInterrupted(func() ([]netlink.Link, error) {
		return h.LinkList()
	})
	if lerr != nil {
		return nil, lerr
	}
	routes, rerr := retryDumpInterrupted(func() ([]netlink.Route, error) {
		return h.RouteListFiltered(netlink.FAMILY_V4,
			&netlink.Route{Table: unix.RT_TABLE_UNSPEC},
			netlink.RT_FILTER_TABLE)
	})
	if rerr != nil {
		return nil, rerr
	}
	return filterMainIPv4Routes(links, routes), nil
}

func filterMainIPv4Routes(links []netlink.Link, routes []netlink.Route) []MainRoute {
	byIdx := make(map[int]string, len(links))
	for _, l := range links {
		if attrs := l.Attrs(); attrs != nil && attrs.Name != "" {
			byIdx[attrs.Index] = attrs.Name
		}
	}
	out := make([]MainRoute, 0, len(routes))
	for _, r := range routes {
		if r.Type != unix.RTN_UNICAST || r.Dst == nil {
			continue
		}
		_, bits := r.Dst.Mask.Size()
		ip4 := r.Dst.IP.To4()
		if bits != 32 || ip4 == nil {
			continue
		}
		ifName := byIdx[r.LinkIndex]
		if ifName == "" || ifName == "lo" {
			continue
		}
		if r.Table != unix.RT_TABLE_MAIN && (IsReservedRouteTable(r.Table) || ifName != "wireguard.cali") {
			continue
		}
		var via net.IP
		if r.Gw != nil {
			via = r.Gw.To4()
		}
		var src net.IP
		if r.Src != nil {
			src = r.Src.To4()
		}
		mask := make(net.IPMask, net.IPv4len)
		copy(mask, r.Dst.Mask)
		out = append(out, MainRoute{
			Dst:   net.IPNet{IP: ip4.Mask(mask), Mask: mask},
			Dev:   ifName,
			Via:   via,
			Src:   src,
			Proto: int(r.Protocol),
			Table: r.Table,
		})
	}
	return out
}

func validateRuleAdd(rule netlink.Rule) error {
	if IsProtectedKernelRule(rule) {
		return fmt.Errorf("rule add: refusing to add kernel protected rule (pref=%d table=%d)", rule.Priority, rule.Table)
	}
	if rule.Table <= 0 || rule.Table == unix.RT_TABLE_COMPAT || rule.Table == unix.RT_TABLE_DEFAULT || rule.Table == unix.RT_TABLE_LOCAL {
		return fmt.Errorf("rule add: refusing to add rule targeting reserved table %d", rule.Table)
	}
	return nil
}

// RuleAdd installs a policy routing rule in pid's netns (ignoring EEXIST).
// Refuses kernel built-in rules (pref 0/32766/32767, table local, or
// unqualified catch-all rules targeting reserved tables) and rules targeting
// reserved tables other than qualified bypasses to main (254).
func RuleAdd(pid int, rule netlink.Rule) error {
	if err := validateRuleAdd(rule); err != nil {
		return err
	}
	return WithRouteSession(pid, func(s *RouteSession) error {
		return s.RuleAdd(rule)
	})
}

// RuleAdd installs a policy routing rule in this session's netns (ignoring EEXIST).
func (s *RouteSession) RuleAdd(rule netlink.Rule) error {
	if err := validateRuleAdd(rule); err != nil {
		return err
	}
	h, err := s.handle()
	if err != nil {
		return err
	}
	if err := h.RuleAdd(&rule); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	return nil
}

func validateLinkSetTxQLen(name string, qlen int) error {
	if name == "" || name == "lo" {
		return fmt.Errorf("link set txqueuelen: refusing to modify protected interface %q", name)
	}
	if qlen <= 0 {
		return fmt.Errorf("link set txqueuelen: invalid qlen %d for %q", qlen, name)
	}
	return nil
}

// LinkSetTxQLen sets the transmit queue length on link name in pid's netns.
// Refuses empty names, the loopback interface ("lo"), and non-positive qlen.
func LinkSetTxQLen(pid int, name string, qlen int) error {
	if err := validateLinkSetTxQLen(name, qlen); err != nil {
		return err
	}
	return WithRouteSession(pid, func(s *RouteSession) error {
		return s.LinkSetTxQLen(name, qlen)
	})
}

// LinkSetTxQLen sets the transmit queue length on link name in this session's netns.
func (s *RouteSession) LinkSetTxQLen(name string, qlen int) error {
	if err := validateLinkSetTxQLen(name, qlen); err != nil {
		return err
	}
	h, err := s.handle()
	if err != nil {
		return err
	}
	l, err := h.LinkByName(name)
	if err != nil {
		return err
	}
	return h.LinkSetTxQLen(l, qlen)
}

func validateRuleDel(rule netlink.Rule) error {
	if IsProtectedKernelRule(rule) {
		return fmt.Errorf("rule del: refusing to delete kernel protected rule (pref=%d table=%d)", rule.Priority, rule.Table)
	}
	// In Linux RTM_DELRULE, table=0 (RT_TABLE_UNSPEC) with priority<=0
	// acts as a wildcard across all tables/priorities (including main/local).
	if rule.Table <= 0 && rule.Priority <= 0 {
		return fmt.Errorf("rule del: refusing wildcard table/priority rule deletion (pref=%d table=%d)", rule.Priority, rule.Table)
	}
	return nil
}

// RuleDel deletes a policy routing rule in pid's netns (ignoring ENOENT).
// Refuses kernel built-in rules (pref 0/32766/32767, table local, or
// unqualified catch-all rules targeting reserved tables).
func RuleDel(pid int, rule netlink.Rule) error {
	if err := validateRuleDel(rule); err != nil {
		return err
	}
	return WithRouteSession(pid, func(s *RouteSession) error {
		return s.RuleDel(rule)
	})
}

// RuleDel deletes a policy routing rule in this session's netns (ignoring ENOENT).
func (s *RouteSession) RuleDel(rule netlink.Rule) error {
	if err := validateRuleDel(rule); err != nil {
		return err
	}
	h, err := s.handle()
	if err != nil {
		return err
	}
	if err := h.RuleDel(&rule); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}

func validateRouteDelHost(dst net.IP, table int) (net.IP, error) {
	// Block non-positive/unspec (<=0) and reserved kernel tables 252 (compat),
	// 253 (default), and 255 (local). RT_TABLE_MAIN (254) is intentionally
	// allowed because callers (e.g. hostconfig pruneHubHairpins) delete /32
	// host routes in main.
	if table <= 0 || table == unix.RT_TABLE_COMPAT || table == unix.RT_TABLE_DEFAULT || table == unix.RT_TABLE_LOCAL {
		return nil, fmt.Errorf("route del host: refusing to delete from protected table %d", table)
	}
	ip4 := dst.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("route del host: invalid IPv4 %v", dst)
	}
	if ip4.Equal(net.IPv4zero) || ip4.IsLoopback() {
		return nil, fmt.Errorf("route del host: refusing to delete protected IPv4 %s", ip4)
	}
	return ip4, nil
}

// RouteDelHost deletes a /32 host route in table from pid's netns.
// Refuses non-positive/unspec tables, RT_TABLE_COMPAT (252), RT_TABLE_DEFAULT (253),
// RT_TABLE_LOCAL (255), 0.0.0.0, and loopback destinations. RT_TABLE_MAIN (254)
// is allowed for /32 host route cleanup.
func RouteDelHost(pid int, dst net.IP, table int) error {
	if _, err := validateRouteDelHost(dst, table); err != nil {
		return err
	}
	return WithRouteSession(pid, func(s *RouteSession) error {
		return s.RouteDelHost(dst, table)
	})
}

// RouteDelHost deletes a /32 host route in table from this session's netns.
func (s *RouteSession) RouteDelHost(dst net.IP, table int) error {
	ip4, err := validateRouteDelHost(dst, table)
	if err != nil {
		return err
	}
	h, err := s.handle()
	if err != nil {
		return err
	}
	err = h.RouteDel(&netlink.Route{
		Dst:   &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)},
		Table: table,
	})
	if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

func validateRouteReplaceDefault(dev string, src net.IP, table int) (net.IP, error) {
	if IsReservedRouteTable(table) {
		return nil, fmt.Errorf("route replace default: refusing to write kernel reserved table %d", table)
	}
	if dev == "" || dev == "lo" {
		return nil, fmt.Errorf("route replace default: refusing to write protected interface %q", dev)
	}
	ip4 := src.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("route replace default: invalid IPv4 src %v", src)
	}
	if ip4.Equal(net.IPv4zero) || ip4.IsLoopback() {
		return nil, fmt.Errorf("route replace default: refusing protected IPv4 src %s", ip4)
	}
	return ip4, nil
}

// RouteReplaceDefault replaces the IPv4 default route in table via dev with src.
// Refuses reserved tables, empty/loopback interface ("lo"), 0.0.0.0, and loopback IPs.
func RouteReplaceDefault(pid int, dev string, src net.IP, table int) error {
	if _, err := validateRouteReplaceDefault(dev, src, table); err != nil {
		return err
	}
	return WithRouteSession(pid, func(s *RouteSession) error {
		return s.RouteReplaceDefault(dev, src, table)
	})
}

// RouteReplaceDefault replaces the IPv4 default route in table via dev with src in this session's netns.
func (s *RouteSession) RouteReplaceDefault(dev string, src net.IP, table int) error {
	ip4, err := validateRouteReplaceDefault(dev, src, table)
	if err != nil {
		return err
	}
	h, err := s.handle()
	if err != nil {
		return err
	}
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
}

var reservedCIDRBlocks = []*net.IPNet{
	{IP: net.IPv4(0, 0, 0, 0).To4(), Mask: net.CIDRMask(8, 32)},      // RFC 1122 "this network" / unspecified
	{IP: net.IPv4(127, 0, 0, 0).To4(), Mask: net.CIDRMask(8, 32)},    // RFC 1122 loopback
	{IP: net.IPv4(169, 254, 0, 0).To4(), Mask: net.CIDRMask(16, 32)}, // RFC 3927 link-local
	{IP: net.IPv4(224, 0, 0, 0).To4(), Mask: net.CIDRMask(4, 32)},    // RFC 5771 multicast
	{IP: net.IPv4(240, 0, 0, 0).To4(), Mask: net.CIDRMask(4, 32)},    // RFC 1112 reserved/broadcast
}

func cidrsOverlapV4(a, b *net.IPNet) bool {
	return a.Contains(b.IP) || b.Contains(a.IP)
}

func validateRouteReplaceCIDRDev(dst *net.IPNet, dev string) (*net.IPNet, error) {
	if dev == "" || dev == "lo" {
		return nil, fmt.Errorf("route replace cidr: refusing to write protected interface %q", dev)
	}
	if dst == nil || dst.IP == nil || dst.IP.To4() == nil {
		return nil, fmt.Errorf("route replace cidr: invalid IPv4 dst %v", dst)
	}
	ones, bits := dst.Mask.Size()
	if bits != 32 || ones <= 0 || ones > 32 {
		return nil, fmt.Errorf("route replace cidr: refusing default or invalid prefix %s", dst)
	}
	ip4 := dst.IP.To4()
	mask := net.CIDRMask(ones, 32)
	canon := &net.IPNet{
		IP:   ip4.Mask(mask),
		Mask: mask,
	}
	for _, res := range reservedCIDRBlocks {
		if cidrsOverlapV4(canon, res) {
			return nil, fmt.Errorf("route replace cidr: refusing reserved IPv4 CIDR %s (overlaps %s)", canon, res)
		}
	}
	return canon, nil
}

// PodCIDRRouteProto tags RT_TABLE_MAIN peer PodCIDR routes owned by node-host-agent
// so reconciliation and rollback never delete unrelated static or CNI routes.
const PodCIDRRouteProto = 199

// RouteReplaceCIDRDev replaces a specific non-default IPv4 CIDR route in the
// main routing table pointing directly out dev (used for peer PodCIDRs over neb1
// so pref-1499 underlay port bypass rules still resolve PodCIDRs via neb1).
func RouteReplaceCIDRDev(pid int, dst *net.IPNet, dev string) error {
	canon, err := validateRouteReplaceCIDRDev(dst, dev)
	if err != nil {
		return err
	}
	return WithRouteSession(pid, func(s *RouteSession) error {
		return s.RouteReplaceCIDRDev(canon, dev)
	})
}

// RouteReplaceCIDRDev replaces a specific non-default IPv4 CIDR route in the
// main routing table via dev in this session's netns.
func (s *RouteSession) RouteReplaceCIDRDev(dst *net.IPNet, dev string) error {
	canon, err := validateRouteReplaceCIDRDev(dst, dev)
	if err != nil {
		return err
	}
	h, err := s.handle()
	if err != nil {
		return err
	}
	link, lerr := h.LinkByName(dev)
	if lerr != nil {
		return lerr
	}
	return h.RouteReplace(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       canon,
		Table:     unix.RT_TABLE_MAIN,
		Scope:     netlink.SCOPE_LINK,
		Protocol:  PodCIDRRouteProto,
	})
}

// RouteSyncOwnedCIDRDev reconciles the set of agent-owned (Protocol == PodCIDRRouteProto)
// non-default IPv4 CIDR routes in RT_TABLE_MAIN pointing out dev. Obsolete owned routes
// are deleted, while routes with any other protocol are left untouched (and never
// overwritten on CIDR collision). Passing an empty dsts slice removes all owned
// PodCIDR routes (used on rollback/disable).
func RouteSyncOwnedCIDRDev(pid int, dsts []*net.IPNet, dev string) error {
	if len(dsts) > 0 && (dev == "" || dev == "lo") {
		return fmt.Errorf("route sync cidr: refusing to write protected interface %q", dev)
	}
	canonDsts := make([]*net.IPNet, 0, len(dsts))
	for _, dst := range dsts {
		canon, err := validateRouteReplaceCIDRDev(dst, dev)
		if err != nil {
			return err
		}
		canonDsts = append(canonDsts, canon)
	}
	return WithRouteSession(pid, func(s *RouteSession) error {
		return s.RouteSyncOwnedCIDRDev(canonDsts, dev)
	})
}

// RouteSyncOwnedCIDRDev reconciles agent-owned PodCIDR routes in this session's netns.
func (s *RouteSession) RouteSyncOwnedCIDRDev(dsts []*net.IPNet, dev string) error {
	if len(dsts) > 0 && (dev == "" || dev == "lo") {
		return fmt.Errorf("route sync cidr: refusing to write protected interface %q", dev)
	}
	canonDsts := make([]*net.IPNet, 0, len(dsts))
	want := make(map[string]*net.IPNet, len(dsts))
	for _, dst := range dsts {
		canon, err := validateRouteReplaceCIDRDev(dst, dev)
		if err != nil {
			return err
		}
		key := canon.String()
		if _, dup := want[key]; dup {
			continue
		}
		want[key] = canon
		canonDsts = append(canonDsts, canon)
	}
	h, err := s.handle()
	if err != nil {
		return err
	}
	linkIdx := 0
	if len(canonDsts) > 0 {
		link, lerr := h.LinkByName(dev)
		if lerr != nil {
			return lerr
		}
		linkIdx = link.Attrs().Index
	} else if dev != "" && dev != "lo" {
		link, lerr := h.LinkByName(dev)
		if lerr == nil && link != nil && link.Attrs() != nil {
			linkIdx = link.Attrs().Index
		} else if lerr != nil {
			var notFound netlink.LinkNotFoundError
			if !errors.As(lerr, &notFound) {
				return lerr
			}
		}
	}

	existing, rerr := retryDumpInterrupted(func() ([]netlink.Route, error) {
		return h.RouteListFiltered(netlink.FAMILY_V4,
			&netlink.Route{Table: unix.RT_TABLE_MAIN},
			netlink.RT_FILTER_TABLE)
	})
	if rerr != nil {
		return rerr
	}

	// Refuse replacing any pre-existing non-PodCIDRRouteProto route in
	// RT_TABLE_MAIN so a misconfigured peer pod_cidr can never clobber
	// kernel/connected/CNI/static routes.
	foreignDst := make(map[string]int)
	for i := range existing {
		rt := &existing[i]
		if rt.Table != unix.RT_TABLE_MAIN || rt.Dst == nil || rt.Protocol == PodCIDRRouteProto {
			continue
		}
		foreignDst[rt.Dst.String()] = int(rt.Protocol)
	}

	var firstErr error
	for _, dst := range canonDsts {
		key := dst.String()
		if proto, conflict := foreignDst[key]; conflict {
			if firstErr == nil {
				firstErr = fmt.Errorf("route sync cidr: refusing to overwrite non-owned route %s in main table (proto %d)", key, proto)
			}
			continue
		}
		if rerr := h.RouteReplace(&netlink.Route{
			LinkIndex: linkIdx,
			Dst:       dst,
			Table:     unix.RT_TABLE_MAIN,
			Scope:     netlink.SCOPE_LINK,
			Protocol:  PodCIDRRouteProto,
		}); rerr != nil && firstErr == nil {
			firstErr = rerr
		}
	}

	for i := range existing {
		rt := &existing[i]
		if rt.Table != unix.RT_TABLE_MAIN || rt.Protocol != PodCIDRRouteProto || rt.Dst == nil {
			continue
		}
		if _, keep := want[rt.Dst.String()]; keep && rt.LinkIndex == linkIdx {
			continue
		}
		if derr := h.RouteDel(rt); derr != nil &&
			!errors.Is(derr, unix.ESRCH) && !errors.Is(derr, unix.ENOENT) &&
			firstErr == nil {
			firstErr = derr
		}
	}
	return firstErr
}

func validateRouteFlushTable(table int) error {
	if IsReservedRouteTable(table) {
		return fmt.Errorf("route flush table: refusing to flush kernel reserved table %d", table)
	}
	return nil
}

// RouteFlushTable deletes all IPv4 routes in table from pid's netns.
func RouteFlushTable(pid int, table int) error {
	if err := validateRouteFlushTable(table); err != nil {
		return err
	}
	return WithRouteSession(pid, func(s *RouteSession) error {
		return s.RouteFlushTable(table)
	})
}

// RouteFlushTable deletes all IPv4 routes in table from this session's netns.
func (s *RouteSession) RouteFlushTable(table int) error {
	if err := validateRouteFlushTable(table); err != nil {
		return err
	}
	h, err := s.handle()
	if err != nil {
		return err
	}
	routes, rerr := retryDumpInterrupted(func() ([]netlink.Route, error) {
		return h.RouteListFiltered(netlink.FAMILY_V4,
			&netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	})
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
}

// RouteTablesForDev returns the sorted unique non-reserved IPv4 routing
// table IDs containing routes out of dev in pid's netns. Kernel reserved
// tables (0/unspec, 252/compat, 253/default, 254/main, 255/local) are
// excluded so foreign-table cleanup never matches main or local.
func RouteTablesForDev(pid int, dev string) ([]int, error) {
	var tables []int
	err := WithRouteSession(pid, func(s *RouteSession) error {
		var rerr error
		tables, rerr = s.RouteTablesForDev(dev)
		return rerr
	})
	return tables, err
}

// RouteTablesForDev returns the sorted unique non-reserved IPv4 routing
// table IDs containing routes out of dev in this session's netns.
func (s *RouteSession) RouteTablesForDev(dev string) ([]int, error) {
	h, err := s.handle()
	if err != nil {
		return nil, err
	}
	link, lerr := h.LinkByName(dev)
	if lerr != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(lerr, &notFound) {
			return nil, nil
		}
		return nil, lerr
	}
	routes, rerr := retryDumpInterrupted(func() ([]netlink.Route, error) {
		return h.RouteListFiltered(netlink.FAMILY_V4,
			&netlink.Route{
				Table:     unix.RT_TABLE_UNSPEC,
				LinkIndex: link.Attrs().Index,
			},
			netlink.RT_FILTER_TABLE|netlink.RT_FILTER_OIF)
	})
	if rerr != nil {
		return nil, rerr
	}
	return filterCustomDevTables(routes), nil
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
