// route_ops_linux_test.go — tests guarding Linux kernel reserved routing
// tables (unspec, compat, default, main, local), built-in policy rules,
// host route deletes, and loopback interface protection.
package netlinkx

import (
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestReservedRouteTablesRefused(t *testing.T) {
	reserved := []int{
		unix.RT_TABLE_UNSPEC,  // 0
		unix.RT_TABLE_COMPAT,  // 252
		unix.RT_TABLE_DEFAULT, // 253
		unix.RT_TABLE_MAIN,    // 254
		unix.RT_TABLE_LOCAL,   // 255
		-1,
	}
	for _, tbl := range reserved {
		if !IsReservedRouteTable(tbl) {
			t.Fatalf("IsReservedRouteTable(%d) = false, want true", tbl)
		}
		if err := RouteFlushTable(1, tbl); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("RouteFlushTable(1, %d) = %v, want refusal error", tbl, err)
		}
		if err := RouteReplaceDefault(1, "neb1", net.ParseIP("10.0.0.1"), tbl); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("RouteReplaceDefault(1, %d) = %v, want refusal error", tbl, err)
		}
	}
	for _, custom := range []int{1, 100, 101, 251, 256, 1000} {
		if IsReservedRouteTable(custom) {
			t.Fatalf("IsReservedRouteTable(%d) = true, want false", custom)
		}
	}
}

func TestFilterCustomDevTablesExcludesReserved(t *testing.T) {
	// Realistic Linux netlink route dump for a Nebula tunnel interface (neb1):
	// kernel always attaches connected/local routes in main(254) and local(255)
	// alongside custom policy routing tables (100, 101, stale 102, 188).
	dump := []netlink.Route{
		{Table: unix.RT_TABLE_UNSPEC},
		{Table: unix.RT_TABLE_MAIN},
		{Table: unix.RT_TABLE_LOCAL},
		{Table: unix.RT_TABLE_DEFAULT},
		{Table: unix.RT_TABLE_COMPAT},
		{Table: 188},
		{Table: 100},
		{Table: 102},
		{Table: 101},
		{Table: 102}, // duplicate
		{Table: unix.RT_TABLE_MAIN},
	}
	got := filterCustomDevTables(dump)
	want := []int{100, 101, 102, 188}
	if !slices.Equal(got, want) {
		t.Fatalf("filterCustomDevTables() = %v, want %v", got, want)
	}
}

func TestProtectedKernelRulesRefused(t *testing.T) {
	mkRule := func(prio, table int) Rule {
		r := *NewRule()
		r.Family = unix.AF_INET
		r.Priority = prio
		r.Table = table
		return r
	}

	protected := []struct {
		name string
		rule Rule
	}{
		{"pref 0 lookup local", mkRule(0, unix.RT_TABLE_LOCAL)},
		{"pref 32766 lookup main", mkRule(32766, unix.RT_TABLE_MAIN)},
		{"pref 32767 lookup default", mkRule(32767, unix.RT_TABLE_DEFAULT)},
		{"custom pref lookup local", func() Rule {
			r := mkRule(1500, unix.RT_TABLE_LOCAL)
			r.Dst = &net.IPNet{IP: net.ParseIP("10.0.0.1").To4(), Mask: net.CIDRMask(32, 32)}
			return r
		}()},
		{"unqualified lookup main", mkRule(1400, unix.RT_TABLE_MAIN)},
		{"unqualified lookup unspec", mkRule(1400, unix.RT_TABLE_UNSPEC)},
		{"zero-mask src/dst lookup main", func() Rule {
			r := mkRule(-1, unix.RT_TABLE_MAIN)
			r.Src = &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
			r.Dst = &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
			return r
		}()},
		{"zero port range lookup main", func() Rule {
			r := mkRule(1400, unix.RT_TABLE_MAIN)
			r.Dport = &RulePortRange{Start: 0, End: 0}
			r.Sport = &RulePortRange{Start: 0, End: 0}
			return r
		}()},
	}
	for _, tc := range protected {
		if !IsProtectedKernelRule(tc.rule) {
			t.Errorf("%s: IsProtectedKernelRule = false, want true", tc.name)
		}
		if err := RuleDel(1, tc.rule); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%s: RuleDel = %v, want refusal error", tc.name, err)
		}
	}

	// Wildcard table=0 + priority=-1 even with a qualifier must be refused by RuleDel (M1).
	wildcardRule := mkRule(-1, unix.RT_TABLE_UNSPEC)
	wildcardRule.Mark = 0x1000
	if err := RuleDel(1, wildcardRule); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("wildcard Table=0 Priority=-1 RuleDel = %v, want refusal error", err)
	}

	// Legitimate targeted rules that hostconfig manages must NOT be blocked.
	allowed := []struct {
		name string
		rule Rule
	}{
		{"pref 1499 tcp dport bypass", func() Rule {
			r := mkRule(1499, unix.RT_TABLE_MAIN)
			r.IPProto = unix.IPPROTO_TCP
			r.Dport = NewRulePortRange(22, 22)
			return r
		}()},
		{"pref 1400 fwmark bypass", func() Rule {
			r := mkRule(1400, unix.RT_TABLE_MAIN)
			r.Mark = 0x1000
			return r
		}()},
		{"pref 1500 overlay target", func() Rule {
			r := mkRule(1500, 100)
			r.Dst = &net.IPNet{IP: net.ParseIP("10.0.1.10").To4(), Mask: net.CIDRMask(32, 32)}
			return r
		}()},
		{"pref 1490 marker cidr", func() Rule {
			r := mkRule(1490, 101)
			r.Dst = &net.IPNet{IP: net.ParseIP("172.29.0.0").To4(), Mask: net.CIDRMask(24, 32)}
			return r
		}()},
	}
	for _, tc := range allowed {
		if IsProtectedKernelRule(tc.rule) {
			t.Errorf("%s: IsProtectedKernelRule = true, want false", tc.name)
		}
	}
}

func TestRouteDelHostGuards(t *testing.T) {
	refused := []struct {
		name  string
		ip    net.IP
		table int
	}{
		{"local table 255", net.ParseIP("10.0.1.10"), unix.RT_TABLE_LOCAL},
		{"default table 253", net.ParseIP("10.0.1.10"), unix.RT_TABLE_DEFAULT},
		{"compat table 252", net.ParseIP("10.0.1.10"), unix.RT_TABLE_COMPAT},
		{"unspec table 0", net.ParseIP("10.0.1.10"), unix.RT_TABLE_UNSPEC},
		{"negative table", net.ParseIP("10.0.1.10"), -1},
		{"zero ip", net.IPv4zero, unix.RT_TABLE_MAIN},
		{"loopback ip", net.ParseIP("127.0.0.1"), unix.RT_TABLE_MAIN},
		{"ipv6", net.ParseIP("::1"), unix.RT_TABLE_MAIN},
		{"nil ip", nil, unix.RT_TABLE_MAIN},
	}
	for _, tc := range refused {
		if _, err := validateRouteDelHost(tc.ip, tc.table); err == nil {
			t.Errorf("%s: validateRouteDelHost(%v, %d) = nil, want error", tc.name, tc.ip, tc.table)
		}
		if err := RouteDelHost(1, tc.ip, tc.table); err == nil {
			t.Errorf("%s: RouteDelHost(%v, %d) = nil, want error", tc.name, tc.ip, tc.table)
		}
	}

	// RT_TABLE_MAIN (254) MUST remain allowed for /32 host route cleanup
	// (e.g. hostconfig pruneHubHairpins), as well as custom overlay tables.
	allowed := []struct {
		name  string
		ip    net.IP
		table int
	}{
		{"main table 254 host ip", net.ParseIP("10.0.1.10"), unix.RT_TABLE_MAIN},
		{"custom table 100 host ip", net.ParseIP("172.29.0.10"), 100},
	}
	for _, tc := range allowed {
		ip4, err := validateRouteDelHost(tc.ip, tc.table)
		if err != nil {
			t.Errorf("%s: validateRouteDelHost(%v, %d) = %v, want nil", tc.name, tc.ip, tc.table, err)
		}
		if !ip4.Equal(tc.ip.To4()) {
			t.Errorf("%s: ip4 = %v, want %v", tc.name, ip4, tc.ip)
		}
	}

	// Exercise RouteSession.RouteDelHost end-to-end against fake handle:
	// 0/252/253/255 must refuse without mutating, while 254 deletes the /32.
	fh := &fakeRouteHandle{}
	sess, err := openRouteSessionWith(1, netnsOps{
		sameNetNS: func(int) (bool, error) { return true, nil },
	}, func() (routeHandleOps, error) { return fh, nil })
	if err != nil {
		t.Fatalf("openRouteSessionWith: %v", err)
	}
	defer func() { _ = sess.Close() }()
	for _, tbl := range []int{0, unix.RT_TABLE_COMPAT, unix.RT_TABLE_DEFAULT, unix.RT_TABLE_LOCAL} {
		if err := sess.RouteDelHost(net.ParseIP("10.0.1.10"), tbl); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("sess.RouteDelHost(10.0.1.10, %d) = %v, want refusal", tbl, err)
		}
	}
	if fh.mutCalls != 0 {
		t.Fatalf("refused tables mutated handle: mutCalls=%d", fh.mutCalls)
	}
	if err := sess.RouteDelHost(net.ParseIP("10.0.1.10"), unix.RT_TABLE_MAIN); err != nil {
		t.Fatalf("sess.RouteDelHost(10.0.1.10, RT_TABLE_MAIN): %v", err)
	}
	if len(fh.delRoutes) != 1 || fh.delRoutes[0].Table != unix.RT_TABLE_MAIN || fh.delRoutes[0].Dst.String() != "10.0.1.10/32" {
		t.Fatalf("delRoutes = %+v, want [10.0.1.10/32 table 254]", fh.delRoutes)
	}
}

func TestLinkDelRefusesLoopbackAndEmpty(t *testing.T) {
	for _, name := range []string{"", "lo", "lxc_health", "cilium_host", "cilium_net", "cilium_vxlan", "cilium_wg0", "neb1", "nebula0"} {
		if err := LinkDel(1, name); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("LinkDel(1, %q) = %v, want refusal error", name, err)
		}
	}
}

func TestLinkSetTxQLenGuards(t *testing.T) {
	for _, name := range []string{"", "lo"} {
		if err := LinkSetTxQLen(1, name, 4096); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("LinkSetTxQLen(1, %q, 4096) = %v, want refusal error", name, err)
		}
	}
	for _, qlen := range []int{0, -1} {
		if err := LinkSetTxQLen(1, "neb1", qlen); err == nil || !strings.Contains(err.Error(), "invalid qlen") {
			t.Errorf("LinkSetTxQLen(1, neb1, %d) = %v, want invalid qlen error", qlen, err)
		}
	}
}

func TestRuleAddRefusesProtectedAndReservedTables(t *testing.T) {
	mkRule := func(prio, table int) Rule {
		r := *NewRule()
		r.Family = unix.AF_INET
		r.Priority = prio
		r.Table = table
		return r
	}
	refused := []struct {
		name string
		rule Rule
	}{
		{"pref 0 local", mkRule(0, unix.RT_TABLE_LOCAL)},
		{"pref 32766 main", mkRule(32766, unix.RT_TABLE_MAIN)},
		{"pref 32767 default", mkRule(32767, unix.RT_TABLE_DEFAULT)},
		{"targeted local", func() Rule {
			r := mkRule(1500, unix.RT_TABLE_LOCAL)
			r.Dst = &net.IPNet{IP: net.ParseIP("8.8.8.8").To4(), Mask: net.CIDRMask(32, 32)}
			return r
		}()},
		{"unqualified main", mkRule(1390, unix.RT_TABLE_MAIN)},
		{"targeted compat 252", func() Rule {
			r := mkRule(1500, unix.RT_TABLE_COMPAT)
			r.Dst = &net.IPNet{IP: net.ParseIP("8.8.8.8").To4(), Mask: net.CIDRMask(32, 32)}
			return r
		}()},
		{"targeted default 253", func() Rule {
			r := mkRule(1500, unix.RT_TABLE_DEFAULT)
			r.Dst = &net.IPNet{IP: net.ParseIP("8.8.8.8").To4(), Mask: net.CIDRMask(32, 32)}
			return r
		}()},
		{"targeted unspec 0", func() Rule {
			r := mkRule(1500, unix.RT_TABLE_UNSPEC)
			r.Dst = &net.IPNet{IP: net.ParseIP("8.8.8.8").To4(), Mask: net.CIDRMask(32, 32)}
			return r
		}()},
	}
	for _, tc := range refused {
		if err := RuleAdd(1, tc.rule); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%s: RuleAdd = %v, want refusal error", tc.name, err)
		}
	}
}

func TestRouteReplaceDefaultRefusesProtectedTargets(t *testing.T) {
	cases := []struct {
		name  string
		dev   string
		src   net.IP
		table int
	}{
		{"empty dev", "", net.ParseIP("10.0.0.1"), 100},
		{"loopback dev", "lo", net.ParseIP("10.0.0.1"), 100},
		{"zero ip", "neb1", net.IPv4zero, 100},
		{"loopback ip", "neb1", net.ParseIP("127.0.0.1"), 100},
		{"nil ip", "neb1", nil, 100},
		{"ipv6 src", "neb1", net.ParseIP("fd00::1"), 100},
	}
	for _, tc := range cases {
		if err := RouteReplaceDefault(1, tc.dev, tc.src, tc.table); err == nil {
			t.Errorf("%s: RouteReplaceDefault(%q, %v, %d) = nil, want error", tc.name, tc.dev, tc.src, tc.table)
		}
	}
}

func TestRoutesAndLinkIndexSelf(t *testing.T) {
	pid := os.Getpid()
	idx, err := LinkIndex(pid, "lo")
	if err != nil || idx <= 0 {
		t.Fatalf("LinkIndex(%d, lo) = (%d, %v), want >0 nil", pid, idx, err)
	}
	missingIdx, err := LinkIndex(pid, "nonexistent-if-xyz")
	if err != nil || missingIdx != 0 {
		t.Fatalf("LinkIndex(%d, nonexistent) = (%d, %v), want (0, nil)", pid, missingIdx, err)
	}
	routes, err := Routes(pid)
	if err != nil {
		t.Fatalf("Routes(%d): %v", pid, err)
	}
	foundLocal := false
	for _, r := range routes {
		if r.Table == unix.RT_TABLE_LOCAL {
			foundLocal = true
			break
		}
	}
	if !foundLocal {
		t.Fatalf("Routes(%d) missing RT_TABLE_LOCAL (255) entries; got %d routes", pid, len(routes))
	}
}

func TestFilterIPv4RulesMixedKernelDumpAndReservedProtection(t *testing.T) {
	_, overlayV4, _ := net.ParseCIDR("172.29.0.0/16")
	_, overlayV6, _ := net.ParseCIDR("fd00:29::/48")

	// Realistic mixed IPv4 + IPv6 kernel-dump fixture matching `ip rule show`
	// on dual-stack nodes, including kernel reserved rules/tables.
	dump := []Rule{
		{Family: unix.AF_INET, Priority: 0, Table: unix.RT_TABLE_LOCAL},
		{Family: unix.AF_INET6, Priority: 0, Table: unix.RT_TABLE_LOCAL},
		{Family: unix.AF_INET, Priority: 1400, Mark: 0x1000, Mask: func() *uint32 { v := uint32(0x1000); return &v }(), Table: unix.RT_TABLE_MAIN},
		{Family: unix.AF_INET6, Priority: 1400, Mark: 0x2000, Table: 100},
		{Family: unix.AF_INET6, Priority: 1499, IPProto: unix.IPPROTO_TCP, Dport: NewRulePortRange(6443, 6443), Table: unix.RT_TABLE_MAIN},
		{Family: unix.AF_INET, Priority: 1500, Dst: overlayV4, Table: 100},
		{Family: unix.AF_INET6, Priority: 1500, Dst: overlayV6, Table: 100},
		{Family: unix.AF_INET, Priority: 32766, Table: unix.RT_TABLE_MAIN},
		{Family: unix.AF_INET6, Priority: 32766, Table: unix.RT_TABLE_MAIN},
		{Family: unix.AF_INET, Priority: 32767, Table: unix.RT_TABLE_DEFAULT},
	}

	got := FilterIPv4Rules(dump)
	if len(got) != 5 {
		t.Fatalf("FilterIPv4Rules len = %d, want 5 IPv4 rules; got=%+v", len(got), got)
	}
	for _, r := range got {
		if r.Family != unix.AF_INET {
			t.Fatalf("FilterIPv4Rules leaked non-AF_INET rule: %+v", r)
		}
		if r.Priority == 1499 {
			t.Fatalf("FilterIPv4Rules leaked IPv6 pref 1499 rule: %+v", r)
		}
	}
	// Reserved kernel rules/tables remain protected in filtered output.
	if !IsProtectedKernelRule(got[0]) || !IsProtectedKernelRule(got[3]) || !IsProtectedKernelRule(got[4]) {
		t.Fatalf("protected kernel rules failed guard after filtering: %+v", got)
	}
	if !IsReservedRouteTable(unix.RT_TABLE_DEFAULT) || !IsReservedRouteTable(unix.RT_TABLE_MAIN) || !IsReservedRouteTable(unix.RT_TABLE_LOCAL) {
		t.Fatal("reserved route tables must stay protected")
	}
}

func TestRulesV4SelfAndRouteHandleTimeout(t *testing.T) {
	pid := os.Getpid()
	rules, err := RulesV4(pid)
	if err != nil {
		t.Fatalf("RulesV4(%d): %v", pid, err)
	}
	for _, r := range rules {
		if r.Family != unix.AF_INET {
			t.Fatalf("RulesV4 returned non-AF_INET rule: %+v", r)
		}
	}
	var sawLocal bool
	for _, r := range rules {
		if r.Priority == 0 && r.Table == unix.RT_TABLE_LOCAL {
			sawLocal = true
			break
		}
	}
	if !sawLocal {
		t.Fatalf("RulesV4(%d) missing pref 0 local rule; got %d rules", pid, len(rules))
	}
}

type fakeRouteLink struct {
	attrs netlink.LinkAttrs
}

func (l fakeRouteLink) Attrs() *netlink.LinkAttrs { return &l.attrs }
func (l fakeRouteLink) Type() string              { return "dummy" }

type fakeRouteHandle struct {
	links             map[string]netlink.Link
	routes            []netlink.Route
	rules             []netlink.Rule
	timeout           time.Duration
	timeoutErr        error
	closed            int
	mutCalls          int
	addedRules        []netlink.Rule
	delRoutes         []netlink.Route
	replRoutes        []netlink.Route
	qdiscs            []netlink.Qdisc
	replQdiscs        []netlink.Qdisc
	linkListIntrLeft  int
	routeListIntrLeft int
	linkListCalls     int
	routeListCalls    int
}

func (f *fakeRouteHandle) LinkByName(name string) (netlink.Link, error) {
	if l, ok := f.links[name]; ok {
		return l, nil
	}
	return nil, netlink.LinkNotFoundError{}
}
func (f *fakeRouteHandle) LinkList() ([]netlink.Link, error) {
	f.linkListCalls++
	if f.linkListIntrLeft > 0 {
		f.linkListIntrLeft--
		return nil, netlink.ErrDumpInterrupted
	}
	out := make([]netlink.Link, 0, len(f.links))
	for _, l := range f.links {
		out = append(out, l)
	}
	return out, nil
}
func (f *fakeRouteHandle) LinkDel(netlink.Link) error                         { f.mutCalls++; return nil }
func (f *fakeRouteHandle) LinkSetTxQLen(netlink.Link, int) error              { f.mutCalls++; return nil }
func (f *fakeRouteHandle) AddrList(netlink.Link, int) ([]netlink.Addr, error) { return nil, nil }
func (f *fakeRouteHandle) QdiscList(link netlink.Link) ([]netlink.Qdisc, error) {
	if link == nil {
		return slices.Clone(f.qdiscs), nil
	}
	idx := link.Attrs().Index
	var out []netlink.Qdisc
	for _, q := range f.qdiscs {
		if q != nil && q.Attrs() != nil && q.Attrs().LinkIndex == idx {
			out = append(out, q)
		}
	}
	return out, nil
}
func (f *fakeRouteHandle) QdiscReplace(qdisc netlink.Qdisc) error {
	f.mutCalls++
	f.replQdiscs = append(f.replQdiscs, qdisc)
	return nil
}
func (f *fakeRouteHandle) RouteListFiltered(_ int, filter *netlink.Route, mask uint64) ([]netlink.Route, error) {
	f.routeListCalls++
	if f.routeListIntrLeft > 0 {
		f.routeListIntrLeft--
		return nil, netlink.ErrDumpInterrupted
	}
	var out []netlink.Route
	for _, r := range f.routes {
		if mask&netlink.RT_FILTER_TABLE != 0 && filter.Table != unix.RT_TABLE_UNSPEC && r.Table != filter.Table {
			continue
		}
		if mask&netlink.RT_FILTER_OIF != 0 && r.LinkIndex != filter.LinkIndex {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}
func (f *fakeRouteHandle) RouteDel(r *netlink.Route) error {
	f.mutCalls++
	f.delRoutes = append(f.delRoutes, *r)
	return nil
}
func (f *fakeRouteHandle) RouteReplace(r *netlink.Route) error {
	f.mutCalls++
	f.replRoutes = append(f.replRoutes, *r)
	return nil
}
func (f *fakeRouteHandle) RouteGetWithOptions(net.IP, *netlink.RouteGetOptions) ([]netlink.Route, error) {
	return nil, nil
}
func (f *fakeRouteHandle) RuleList(family int) ([]netlink.Rule, error) {
	if family == netlink.FAMILY_ALL {
		return slices.Clone(f.rules), nil
	}
	var out []netlink.Rule
	for _, r := range f.rules {
		if family == netlink.FAMILY_V4 && r.Family == unix.AF_INET {
			out = append(out, r)
		}
	}
	return out, nil
}
func (f *fakeRouteHandle) RuleAdd(r *netlink.Rule) error {
	f.mutCalls++
	f.addedRules = append(f.addedRules, *r)
	return nil
}
func (f *fakeRouteHandle) RuleDel(*netlink.Rule) error                 { f.mutCalls++; return nil }
func (f *fakeRouteHandle) NeighList(int, int) ([]netlink.Neigh, error) { return nil, nil }
func (f *fakeRouteHandle) NeighDel(*netlink.Neigh) error               { f.mutCalls++; return nil }
func (f *fakeRouteHandle) SetSocketTimeout(to time.Duration) error {
	f.timeout = to
	return f.timeoutErr
}
func (f *fakeRouteHandle) Close() { f.closed++ }

type fakeCloser struct{ closed *int }

func (c fakeCloser) Close() error { *c.closed++; return nil }

func TestRouteSession_RealisticDumpGuardsAndLifecycle(t *testing.T) {
	_, ov4, _ := net.ParseCIDR("172.29.0.0/16")
	_, ov6, _ := net.ParseCIDR("fd00:29::/48")
	fh := &fakeRouteHandle{
		links: map[string]netlink.Link{
			"neb1": fakeRouteLink{attrs: netlink.LinkAttrs{Index: 9, Name: "neb1"}},
			"lo":   fakeRouteLink{attrs: netlink.LinkAttrs{Index: 1, Name: "lo"}},
		},
		routes: []netlink.Route{
			{Table: unix.RT_TABLE_MAIN, LinkIndex: 9},
			{Table: unix.RT_TABLE_LOCAL, LinkIndex: 9},
			{Table: unix.RT_TABLE_DEFAULT, LinkIndex: 9},
			{Table: 100, LinkIndex: 9},
			{Table: 188, LinkIndex: 9},
		},
		rules: []netlink.Rule{
			{Family: unix.AF_INET, Priority: 0, Table: unix.RT_TABLE_LOCAL},
			{Family: unix.AF_INET6, Priority: 0, Table: unix.RT_TABLE_LOCAL},
			{Family: unix.AF_INET, Priority: 1500, Dst: ov4, Table: 100},
			{Family: unix.AF_INET6, Priority: 1500, Dst: ov6, Table: 100},
			{Family: unix.AF_INET, Priority: 32766, Table: unix.RT_TABLE_MAIN},
		},
	}

	var openCalls int
	sess, err := openRouteSessionWith(1, netnsOps{
		sameNetNS: func(int) (bool, error) { return true, nil },
	}, func() (routeHandleOps, error) {
		openCalls++
		return fh, nil
	})
	if err != nil {
		t.Fatalf("openRouteSessionWith: %v", err)
	}
	if openCalls != 1 || fh.timeout != defaultRouteHandleTimeout {
		t.Fatalf("openCalls=%d timeout=%v, want (1, %v)", openCalls, fh.timeout, defaultRouteHandleTimeout)
	}

	// Read paths share the single handle.
	idx, err := sess.LinkIndex("neb1")
	if err != nil || idx != 9 {
		t.Fatalf("sess.LinkIndex(neb1) = (%d, %v)", idx, err)
	}
	tables, err := sess.RouteTablesForDev("neb1")
	if err != nil || !slices.Equal(tables, []int{100, 188}) {
		t.Fatalf("sess.RouteTablesForDev = (%v, %v), want [100 188]", tables, err)
	}
	v4Rules, err := sess.RulesV4()
	if err != nil || len(v4Rules) != 3 {
		t.Fatalf("sess.RulesV4 = (%d rules, %v), want 3", len(v4Rules), err)
	}

	// Guard rejections must refuse BEFORE touching the underlying netlink handle.
	mutBefore := fh.mutCalls
	if err := sess.RouteFlushTable(unix.RT_TABLE_MAIN); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("RouteFlushTable(main) = %v", err)
	}
	if err := sess.RouteFlushTable(unix.RT_TABLE_LOCAL); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("RouteFlushTable(local) = %v", err)
	}
	if err := sess.RouteReplaceDefault("lo", net.IPv4(10, 0, 0, 1), 100); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("RouteReplaceDefault(lo) = %v", err)
	}
	if err := sess.RuleDel(Rule{Family: unix.AF_INET, Priority: 32766, Table: unix.RT_TABLE_MAIN}); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("RuleDel(32766) = %v", err)
	}
	if err := sess.RuleAdd(Rule{Family: unix.AF_INET, Priority: 0, Table: unix.RT_TABLE_LOCAL}); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("RuleAdd(0) = %v", err)
	}
	if err := sess.RouteDelHost(net.IPv4(127, 0, 0, 1), unix.RT_TABLE_MAIN); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("RouteDelHost(loopback) = %v", err)
	}
	if err := sess.LinkDel("lo"); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("LinkDel(lo) = %v", err)
	}
	if fh.mutCalls != mutBefore {
		t.Fatalf("guard rejections mutated handle: mutCalls=%d -> %d", mutBefore, fh.mutCalls)
	}

	// Allowed mutations use the open handle; Close is idempotent and subsequent ops fail closed.
	if err := sess.RouteReplaceDefault("neb1", net.IPv4(10, 0, 0, 1), 100); err != nil {
		t.Fatalf("RouteReplaceDefault(neb1, 100): %v", err)
	}
	if err := sess.RouteFlushTable(188); err != nil {
		t.Fatalf("RouteFlushTable(188): %v", err)
	}
	if len(fh.replRoutes) != 1 || len(fh.delRoutes) != 1 {
		t.Fatalf("replRoutes=%d delRoutes=%d, want (1, 1)", len(fh.replRoutes), len(fh.delRoutes))
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_ = sess.Close()
	if fh.closed != 1 {
		t.Fatalf("Close count = %d, want 1", fh.closed)
	}
	if _, err := sess.Routes(); !errors.Is(err, errClosedRouteSession) {
		t.Fatalf("closed session Routes err = %v, want errClosedRouteSession", err)
	}
}

func TestRouteSession_NetnsRestoreAndCleanupOnError(t *testing.T) {
	t.Run("setns enter error unlocks thread and closes fds without opening handle", func(t *testing.T) {
		var locks, unlocks, closedFds, handleOpens int
		ops := netnsOps{
			sameNetNS:  func(int) (bool, error) { return false, nil },
			openSelf:   func() (io.Closer, int, error) { return fakeCloser{&closedFds}, 11, nil },
			openTarget: func(int) (io.Closer, int, error) { return fakeCloser{&closedFds}, 22, nil },
			setns: func(fd, _ int) error {
				if fd == 22 {
					return unix.EPERM
				}
				return nil
			},
			lockThread:   func() { locks++ },
			unlockThread: func() { unlocks++ },
		}
		_, err := openRouteSessionWith(42, ops, func() (routeHandleOps, error) {
			handleOpens++
			return &fakeRouteHandle{}, nil
		})
		if err == nil || !strings.Contains(err.Error(), "setns pid 42") {
			t.Fatalf("expected setns error, got %v", err)
		}
		if locks != 1 || unlocks != 1 || closedFds != 2 || handleOpens != 0 {
			t.Fatalf("locks=%d unlocks=%d closedFds=%d handleOpens=%d", locks, unlocks, closedFds, handleOpens)
		}
	})

	t.Run("handle open error still restores self netns and unlocks thread", func(t *testing.T) {
		var locks, unlocks, closedFds int
		var setnsSeq []int
		ops := netnsOps{
			sameNetNS:  func(int) (bool, error) { return false, nil },
			openSelf:   func() (io.Closer, int, error) { return fakeCloser{&closedFds}, 11, nil },
			openTarget: func(int) (io.Closer, int, error) { return fakeCloser{&closedFds}, 22, nil },
			setns: func(fd, _ int) error {
				setnsSeq = append(setnsSeq, fd)
				return nil
			},
			lockThread:   func() { locks++ },
			unlockThread: func() { unlocks++ },
		}
		_, err := openRouteSessionWith(42, ops, func() (routeHandleOps, error) {
			return nil, errors.New("socket boom")
		})
		if err == nil || !strings.Contains(err.Error(), "socket boom") {
			t.Fatalf("expected socket boom, got %v", err)
		}
		if !slices.Equal(setnsSeq, []int{22, 11}) || locks != 1 || unlocks != 1 || closedFds != 2 {
			t.Fatalf("setnsSeq=%v locks=%d unlocks=%d closedFds=%d", setnsSeq, locks, unlocks, closedFds)
		}
	})

	t.Run("restore netns error quarantines dirty thread and closes handle", func(t *testing.T) {
		var locks, unlocks, closedFds int
		fh := &fakeRouteHandle{}
		ops := netnsOps{
			sameNetNS:  func(int) (bool, error) { return false, nil },
			openSelf:   func() (io.Closer, int, error) { return fakeCloser{&closedFds}, 11, nil },
			openTarget: func(int) (io.Closer, int, error) { return fakeCloser{&closedFds}, 22, nil },
			setns: func(fd, _ int) error {
				if fd == 11 {
					return unix.EIO
				}
				return nil
			},
			lockThread:   func() { locks++ },
			unlockThread: func() { unlocks++ },
		}
		_, err := openRouteSessionWith(42, ops, func() (routeHandleOps, error) {
			return fh, nil
		})
		if err == nil || !strings.Contains(err.Error(), "restore netns") {
			t.Fatalf("expected restore netns error, got %v", err)
		}
		if locks != 1 || unlocks != 0 || fh.closed != 1 || closedFds != 2 {
			t.Fatalf("locks=%d unlocks=%d fh.closed=%d closedFds=%d", locks, unlocks, fh.closed, closedFds)
		}
	})

	t.Run("SetSocketTimeout failure closes handle", func(t *testing.T) {
		fh := &fakeRouteHandle{timeoutErr: errors.New("setsockopt fail")}
		ops := netnsOps{
			sameNetNS: func(int) (bool, error) { return true, nil },
		}
		_, err := openRouteSessionWith(42, ops, func() (routeHandleOps, error) {
			return fh, nil
		})
		if err == nil || !strings.Contains(err.Error(), "socket timeout") || fh.closed != 1 {
			t.Fatalf("err=%v fh.closed=%d", err, fh.closed)
		}
	})

	t.Run("live WithRouteSession on self netns", func(t *testing.T) {
		pid := os.Getpid()
		err := WithRouteSession(pid, func(s *RouteSession) error {
			idx, err := s.LinkIndex("lo")
			if err != nil || idx <= 0 {
				return errors.New("lo missing")
			}
			rules, err := s.RulesV4()
			if err != nil || len(rules) == 0 {
				return errors.New("rules missing")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("WithRouteSession(%d): %v", pid, err)
		}
	})
}

func TestMainHostRouteIfacesFromHandle(t *testing.T) {
	_, ip1, _ := net.ParseCIDR("10.244.1.10/32")
	_, ip2, _ := net.ParseCIDR("10.244.1.11/32")
	_, ip3, _ := net.ParseCIDR("10.244.1.12/32")
	_, cidr24, _ := net.ParseCIDR("10.244.2.0/24")
	_, ip6Host, _ := net.ParseCIDR("fd00::1/128")

	fh := &fakeRouteHandle{
		links: map[string]netlink.Link{
			"eth0":     fakeRouteLink{attrs: netlink.LinkAttrs{Index: 1, Name: "eth0"}},
			"cali1111": fakeRouteLink{attrs: netlink.LinkAttrs{Index: 2, Name: "cali1111"}},
			"cali2222": fakeRouteLink{attrs: netlink.LinkAttrs{Index: 3, Name: "cali2222"}},
		},
		routes: []netlink.Route{
			{Table: unix.RT_TABLE_MAIN, Dst: ip1, LinkIndex: 1},
			{Table: unix.RT_TABLE_MAIN, Dst: ip1, LinkIndex: 2},      // cali* overrides eth0
			{Table: unix.RT_TABLE_MAIN, Dst: ip2, LinkIndex: 3},      // cali* first
			{Table: unix.RT_TABLE_MAIN, Dst: ip2, LinkIndex: 1},      // eth0 must not overwrite cali*
			{Table: unix.RT_TABLE_MAIN, Dst: ip3, LinkIndex: 1},      // non-cali /32 kept if sole match
			{Table: unix.RT_TABLE_MAIN, Dst: cidr24, LinkIndex: 2},   // non-/32 ignored
			{Table: unix.RT_TABLE_MAIN, Dst: ip6Host, LinkIndex: 2},  // IPv6 ignored
			{Table: unix.RT_TABLE_MAIN, Dst: nil, LinkIndex: 2},      // default route ignored
			{Table: unix.RT_TABLE_LOCAL, Dst: ip3, LinkIndex: 2},     // non-main table ignored
			{Table: unix.RT_TABLE_MAIN, Dst: ip3, LinkIndex: 999999}, // unknown ifindex ignored
		},
	}

	got, err := mainHostRouteIfacesFromHandle(fh)
	if err != nil {
		t.Fatalf("mainHostRouteIfacesFromHandle: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("len(got)=%d want 3 (%v)", len(got), got)
	}
	if got["10.244.1.10"] != "cali1111" {
		t.Errorf("10.244.1.10 = %q, want cali1111", got["10.244.1.10"])
	}
	if got["10.244.1.11"] != "cali2222" {
		t.Errorf("10.244.1.11 = %q, want cali2222", got["10.244.1.11"])
	}
	if got["10.244.1.12"] != "eth0" {
		t.Errorf("10.244.1.12 = %q, want eth0", got["10.244.1.12"])
	}
}

func TestMainIPv4RoutesFromHandle(t *testing.T) {
	_, cidr1, _ := net.ParseCIDR("10.244.2.0/26")
	_, cidr2, _ := net.ParseCIDR("10.244.3.5/26") // unmasked host bits
	_, cidrWG, _ := net.ParseCIDR("10.244.4.0/26")
	_, hostLo, _ := net.ParseCIDR("127.0.0.1/32")
	_, ip6, _ := net.ParseCIDR("fd00::/64")

	fh := &fakeRouteHandle{
		links: map[string]netlink.Link{
			"lo":             fakeRouteLink{attrs: netlink.LinkAttrs{Index: 1, Name: "lo"}},
			"wireguard.cali": fakeRouteLink{attrs: netlink.LinkAttrs{Index: 10, Name: "wireguard.cali"}},
			"vxlan.calico":   fakeRouteLink{attrs: netlink.LinkAttrs{Index: 11, Name: "vxlan.calico"}},
			"eth0":           fakeRouteLink{attrs: netlink.LinkAttrs{Index: 2, Name: "eth0"}},
		},
		routes: []netlink.Route{
			{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Dst: cidr1, LinkIndex: 10, Src: net.ParseIP("10.244.1.1").To4(), Protocol: 80},
			{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Dst: cidr2, LinkIndex: 11, Gw: net.ParseIP("10.244.3.0").To4()},
			{Table: 1, Type: unix.RTN_UNICAST, Dst: cidrWG, LinkIndex: 10, Protocol: 80},      // Calico WG policy table 1
			{Table: 1, Type: unix.RTN_UNICAST, Dst: cidrWG, LinkIndex: 2},                     // non-WG dev in custom table excluded
			{Table: 1, Type: unix.RTN_THROW, Dst: cidrWG, LinkIndex: 10},                      // RTN_THROW excluded
			{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_BLACKHOLE, Dst: cidr1, LinkIndex: 10},  // RTN_BLACKHOLE excluded
			{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Dst: hostLo, LinkIndex: 1},    // lo excluded
			{Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_UNICAST, Dst: cidr1, LinkIndex: 2},    // local(255) excluded
			{Table: unix.RT_TABLE_DEFAULT, Type: unix.RTN_UNICAST, Dst: cidr1, LinkIndex: 2},  // default(253) excluded
			{Table: unix.RT_TABLE_UNSPEC, Type: unix.RTN_UNICAST, Dst: cidr1, LinkIndex: 2},   // unspec(0) excluded
			{Table: unix.RT_TABLE_COMPAT, Type: unix.RTN_UNICAST, Dst: cidr1, LinkIndex: 2},   // compat(252) excluded
			{Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_UNICAST, Dst: cidrWG, LinkIndex: 10},  // reserved table even on wireguard.cali excluded
			{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Dst: ip6, LinkIndex: 10},      // IPv6 excluded
			{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Dst: nil, LinkIndex: 2},       // default nil Dst excluded
			{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Dst: cidr1, LinkIndex: 99999}, // unknown ifindex excluded
		},
	}

	got, err := mainIPv4RoutesFromHandle(fh)
	if err != nil {
		t.Fatalf("mainIPv4RoutesFromHandle: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("len(got)=%d want 3 (%+v)", len(got), got)
	}
	if got[0].Dst.String() != "10.244.2.0/26" || got[0].Dev != "wireguard.cali" || got[0].Proto != 80 || got[0].Table != unix.RT_TABLE_MAIN {
		t.Errorf("got[0] = %+v, want 10.244.2.0/26 dev wireguard.cali proto 80 table main", got[0])
	}
	if got[1].Dst.String() != "10.244.3.0/26" || got[1].Dev != "vxlan.calico" || !got[1].Via.Equal(net.ParseIP("10.244.3.0")) || got[1].Table != unix.RT_TABLE_MAIN {
		t.Errorf("got[1] = %+v, want canonical 10.244.3.0/26 dev vxlan.calico via 10.244.3.0 table main", got[1])
	}
	if got[2].Dst.String() != "10.244.4.0/26" || got[2].Dev != "wireguard.cali" || got[2].Table != 1 {
		t.Errorf("got[2] = %+v, want 10.244.4.0/26 dev wireguard.cali table 1", got[2])
	}
}

func TestMainRouteDumpsRetryOnDumpInterrupted(t *testing.T) {
	_, ip1, _ := net.ParseCIDR("10.244.1.10/32")
	_, cidr1, _ := net.ParseCIDR("10.244.2.0/26")

	fh1 := &fakeRouteHandle{
		links:             map[string]netlink.Link{"cali1": fakeRouteLink{attrs: netlink.LinkAttrs{Index: 2, Name: "cali1"}}},
		routes:            []netlink.Route{{Table: unix.RT_TABLE_MAIN, Dst: ip1, LinkIndex: 2}},
		linkListIntrLeft:  1,
		routeListIntrLeft: 2,
	}
	gotIfaces, err := mainHostRouteIfacesFromHandle(fh1)
	if err != nil {
		t.Fatalf("mainHostRouteIfacesFromHandle retry: %v", err)
	}
	if gotIfaces["10.244.1.10"] != "cali1" || fh1.linkListCalls != 2 || fh1.routeListCalls != 3 {
		t.Fatalf("gotIfaces=%v calls=(%d,%d), want cali1 (2,3)", gotIfaces, fh1.linkListCalls, fh1.routeListCalls)
	}

	fh2 := &fakeRouteHandle{
		links:             map[string]netlink.Link{"eth0": fakeRouteLink{attrs: netlink.LinkAttrs{Index: 3, Name: "eth0"}}},
		routes:            []netlink.Route{{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Dst: cidr1, LinkIndex: 3}},
		linkListIntrLeft:  1,
		routeListIntrLeft: 1,
	}
	gotRoutes, err := mainIPv4RoutesFromHandle(fh2)
	if err != nil {
		t.Fatalf("mainIPv4RoutesFromHandle retry: %v", err)
	}
	if len(gotRoutes) != 1 || fh2.linkListCalls != 2 || fh2.routeListCalls != 2 {
		t.Fatalf("gotRoutes=%+v calls=(%d,%d), want 1 route (2,2)", gotRoutes, fh2.linkListCalls, fh2.routeListCalls)
	}
}

func TestSockDiagSendTimeoutAndEINTRRetry(t *testing.T) {
	calls := 0
	if err := retryEINTR(func() error {
		calls++
		if calls < 3 {
			return unix.EINTR
		}
		return nil
	}); err != nil || calls != 3 {
		t.Fatalf("retryEINTR = (%v, calls=%d), want (nil, 3)", err, calls)
	}
	sentinel := errors.New("broken pipe")
	calls = 0
	if err := retryEINTR(func() error {
		calls++
		return sentinel
	}); !errors.Is(err, sentinel) || calls != 1 {
		t.Fatalf("retryEINTR non-EINTR = (%v, calls=%d), want (sentinel, 1)", err, calls)
	}

	fd, err := diagSock()
	if err != nil {
		t.Skipf("diagSock unavailable in this environment: %v", err)
	}
	defer func() { _ = unix.Close(fd) }()
	snd, err := unix.GetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO)
	if err != nil {
		t.Fatalf("GetsockoptTimeval(SO_SNDTIMEO): %v", err)
	}
	if snd.Sec != 5 || snd.Usec != 0 {
		t.Fatalf("SO_SNDTIMEO = %+v, want 5s", snd)
	}
}
