package nethealth

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func cidr4(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

func ipNetHost(ip string) *net.IPNet {
	return cidr4(ip + "/32")
}

// realisticKernelRoutes mimics a real Linux Kubernetes + Cilium +
// Nebula host route dump covering reserved tables (255=local, 254=main,
// 253=default, 252=compat), lo, Cilium host/overlay routes, and Nebula
// tables 100/101.
func realisticKernelRoutes() []netlink.Route {
	return []netlink.Route{
		// table 255 (local) + lo
		{Table: 255, LinkIndex: 1, Dst: cidr4("127.0.0.0/8"), Src: net.ParseIP("127.0.0.1"), Scope: netlink.SCOPE_HOST, Type: unix.RTN_LOCAL},
		{Table: 255, LinkIndex: 1, Dst: ipNetHost("127.0.0.1"), Src: net.ParseIP("127.0.0.1"), Scope: netlink.SCOPE_HOST, Type: unix.RTN_LOCAL},
		{Table: 255, LinkIndex: 2, Dst: ipNetHost("195.201.10.5"), Src: net.ParseIP("195.201.10.5"), Scope: netlink.SCOPE_HOST, Type: unix.RTN_LOCAL},
		// table 254 (main): underlay default + Cilium pod/service routes
		{Table: 254, LinkIndex: 2, Gw: net.ParseIP("195.201.10.1"), Scope: netlink.SCOPE_UNIVERSE},
		{Table: 254, LinkIndex: 2, Dst: cidr4("195.201.10.0/24"), Src: net.ParseIP("195.201.10.5"), Scope: netlink.SCOPE_LINK},
		{Table: 254, LinkIndex: 4, Dst: cidr4("10.244.1.0/24"), Src: net.ParseIP("10.244.1.1"), Scope: netlink.SCOPE_LINK},    // cilium_host
		{Table: 254, LinkIndex: 5, Dst: cidr4("10.244.0.0/16"), Gw: net.ParseIP("10.244.1.1"), Scope: netlink.SCOPE_UNIVERSE}, // cilium_vxlan
		// table 253 (default) + table 252 (compat)
		{Table: 253, LinkIndex: 2, Dst: cidr4("198.51.100.0/24"), Scope: netlink.SCOPE_LINK},
		{Table: 252, LinkIndex: 2, Dst: cidr4("203.0.113.0/24"), Scope: netlink.SCOPE_LINK},
		// Nebula table 100 (pub) and 101 (mark) via neb1 (ifindex 9)
		{Table: 100, LinkIndex: 9, Dst: nil, Src: net.ParseIP("195.201.10.5"), Scope: netlink.SCOPE_LINK},
		{Table: 101, LinkIndex: 9, Dst: nil, Src: net.ParseIP("172.29.0.5"), Scope: netlink.SCOPE_LINK},
	}
}

// realisticKernelRules mimics `ip rule list` on a Kubernetes + Cilium +
// Nebula host with pref 0/1390/1400/1490/1499/1500/32766/32767.
func realisticKernelRules() []netlink.Rule {
	fw := *netlinkx.NewRule()
	fw.Family = unix.AF_INET
	fw.Priority = 1400
	fw.Mark = 0x1000
	fw.Table = unix.RT_TABLE_MAIN

	rules := []netlink.Rule{
		{Priority: 0, Table: 255, Family: unix.AF_INET},               // lookup local
		{Priority: 9, Table: 2004, Family: unix.AF_INET, Mark: 0xf00}, // Cilium proxy rule
		{Priority: 1390, Table: 254, Family: unix.AF_INET, Src: cidr4("10.244.1.0/24")},
		fw,
		nlRule(1490, 101, "172.29.0.0"),
		{Priority: 1500, Table: 100, Family: unix.AF_INET, Dst: ipNetHost("195.201.10.6")},
		{Priority: 1500, Table: 100, Family: unix.AF_INET, Dst: ipNetHost("195.201.10.7")},
		{Priority: 1500, Table: 100, Family: unix.AF_INET, Dst: cidr4("172.29.0.0/24")},
		{Priority: 1500, Table: 100, Family: unix.AF_INET, Dst: ipNetHost("8.8.8.8")},
		{Priority: 32766, Table: 254, Family: unix.AF_INET}, // lookup main
		{Priority: 32767, Table: 253, Family: unix.AF_INET}, // lookup default
	}
	// Fix 1490 dst to /24 (nlRule forces /32).
	rules[4].Dst = cidr4("172.29.0.0/24")
	for _, port := range []int{22, 6443, 8132, 9443, 39901} {
		rules = append(rules, buildDirectTCPBypassRule(port, true), buildDirectTCPBypassRule(port, false))
	}
	return rules
}

func baseNebulaSpec() NebulaRestoreSpec {
	return NebulaRestoreSpec{
		Dev:          "neb1",
		DevIfIndex:   9,
		PubTable:     100,
		MarkTable:    101,
		Overlay:      "nebula",
		PubIP:        "195.201.10.5",
		NodeIP:       "172.29.0.5",
		MarkerBase:   "172.29.0",
		Targets:      []string{"195.201.10.6", "195.201.10.7"},
		ActiveRelays: []string{"8.8.8.8"},
	}
}

func TestComputeNebulaRestorePlan_IdempotentConvergedFixture(t *testing.T) {
	routes := realisticKernelRoutes()
	rules := realisticKernelRules()
	plan := ComputeNebulaRestorePlan(routes, rules, baseNebulaSpec())
	if !plan.IsEmpty() || plan.SkippedReason != "" {
		t.Fatalf("expected empty plan on converged kernel state, got %+v", plan)
	}
}

func TestComputeNebulaRestorePlan_AddsOnlyMissingEntriesAndSparesProtected(t *testing.T) {
	routes := realisticKernelRoutes()
	// Drop table-100 Nebula route (index 9), keeping reserved tables 252..255 & Cilium & table 101 intact.
	routesWithoutPub := slices.Delete(slices.Clone(routes), 9, 10)

	rules := realisticKernelRules()
	// Drop ONLY pref 1500 -> 195.201.10.7 and pref 1499 dport 6443.
	var strippedRules []netlink.Rule
	for _, r := range rules {
		if r.Priority == 1500 && r.Dst != nil && r.Dst.IP.Equal(net.ParseIP("195.201.10.7")) {
			continue
		}
		if r.Priority == 1499 && r.Dport != nil && r.Dport.Start == 6443 {
			continue
		}
		strippedRules = append(strippedRules, r)
	}

	plan := ComputeNebulaRestorePlan(routesWithoutPub, strippedRules, baseNebulaSpec())
	if plan.SkippedReason != "" {
		t.Fatalf("unexpected SkippedReason: %s", plan.SkippedReason)
	}
	if len(plan.RoutesToAdd) != 1 {
		t.Fatalf("RoutesToAdd = %+v, want exactly 1 route", plan.RoutesToAdd)
	}
	gotRt := plan.RoutesToAdd[0]
	if gotRt.Dev != "neb1" || gotRt.Table != 100 || !gotRt.Src.Equal(net.ParseIP("195.201.10.5")) {
		t.Fatalf("unexpected route add: %+v", gotRt)
	}
	if len(plan.RulesToAdd) != 2 {
		t.Fatalf("RulesToAdd = %+v, want exactly 2 missing rules", plan.RulesToAdd)
	}
	// First missing rule must be pref-1499 dport 6443 before pref-1500 target rule.
	if plan.RulesToAdd[0].Priority != 1499 || plan.RulesToAdd[0].Dport == nil || plan.RulesToAdd[0].Dport.Start != 6443 {
		t.Fatalf("first missing rule = %+v, want pref 1499 dport 6443", plan.RulesToAdd[0])
	}
	if plan.RulesToAdd[1].Priority != 1500 || plan.RulesToAdd[1].Table != 100 || !plan.RulesToAdd[1].Dst.IP.Equal(net.ParseIP("195.201.10.7")) {
		t.Fatalf("second missing rule = %+v, want pref 1500 dst 195.201.10.7", plan.RulesToAdd[1])
	}
	for _, ru := range plan.RulesToAdd {
		if netlinkx.IsProtectedKernelRule(ru) {
			t.Fatalf("plan emitted protected kernel rule: %+v", ru)
		}
	}
}

func TestComputeNebulaRestorePlan_Pref1499OrderedBeforePref1500(t *testing.T) {
	// Start with only kernel protected rules + Cilium rules (all Nebula rules wiped).
	baseRules := []netlink.Rule{
		{Priority: 0, Table: 255, Family: unix.AF_INET},
		{Priority: 1390, Table: 254, Family: unix.AF_INET, Src: cidr4("10.244.1.0/24")},
		{Priority: 32766, Table: 254, Family: unix.AF_INET},
		{Priority: 32767, Table: 253, Family: unix.AF_INET},
	}
	spec := baseNebulaSpec()
	spec.DirectTCPPorts = []int{22, 6443}
	plan := ComputeNebulaRestorePlan(nil, baseRules, spec)

	if len(plan.RoutesToAdd) != 2 {
		t.Fatalf("RoutesToAdd=%d want 2", len(plan.RoutesToAdd))
	}
	// Verify 1400 -> 1499s -> 1490 -> 1500s ordering.
	last1499 := -1
	first1500 := len(plan.RulesToAdd)
	has1400, has1490 := false, false
	for i, ru := range plan.RulesToAdd {
		switch ru.Priority {
		case 1400:
			has1400 = true
		case 1499:
			last1499 = i
		case 1490:
			if ru.Table != 101 {
				t.Fatalf("pref 1490 table = %d want 101", ru.Table)
			}
			has1490 = true
		case 1500:
			if i < first1500 {
				first1500 = i
			}
		default:
			t.Fatalf("unexpected priority in plan: %+v", ru)
		}
	}
	if !has1400 || !has1490 || last1499 < 0 || first1500 >= len(plan.RulesToAdd) {
		t.Fatalf("missing expected priority classes: rules=%+v", plan.RulesToAdd)
	}
	if last1499 >= first1500 {
		t.Fatalf("pref 1499 rule (idx %d) emitted after pref 1500 rule (idx %d)", last1499, first1500)
	}
}

func TestComputeNebulaRestorePlan_OverlayTincWarmStandbyOnly(t *testing.T) {
	spec := baseNebulaSpec()
	spec.Overlay = "tinc"
	plan := ComputeNebulaRestorePlan(nil, nil, spec)
	if len(plan.RoutesToAdd) != 2 {
		t.Fatalf("warm-standby routes = %d want 2", len(plan.RoutesToAdd))
	}
	if len(plan.RulesToAdd) != 1 || plan.RulesToAdd[0].Priority != 1400 || plan.RulesToAdd[0].Mark != 0x1000 {
		t.Fatalf("tinc overlay should add only pref 1400 fwmark rule, got %+v", plan.RulesToAdd)
	}
}

func TestComputeNebulaRestorePlan_RefusesReservedTablesAndProtectedValues(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mutFn func(*NebulaRestoreSpec)
	}{
		{"pub=0", func(s *NebulaRestoreSpec) { s.PubTable = 0 }},
		{"pub=252(compat)", func(s *NebulaRestoreSpec) { s.PubTable = 252 }},
		{"pub=253(default)", func(s *NebulaRestoreSpec) { s.PubTable = 253 }},
		{"pub=254(main)", func(s *NebulaRestoreSpec) { s.PubTable = 254 }},
		{"pub=255(local)", func(s *NebulaRestoreSpec) { s.PubTable = 255 }},
		{"mark=254(main)", func(s *NebulaRestoreSpec) { s.MarkTable = 254 }},
		{"mark=255(local)", func(s *NebulaRestoreSpec) { s.MarkTable = 255 }},
		{"pub==mark", func(s *NebulaRestoreSpec) { s.MarkTable = s.PubTable }},
		{"dev=lo", func(s *NebulaRestoreSpec) { s.Dev = "lo" }},
		{"dev=empty", func(s *NebulaRestoreSpec) { s.Dev = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := baseNebulaSpec()
			tc.mutFn(&spec)
			plan := ComputeNebulaRestorePlan(nil, nil, spec)
			if plan.SkippedReason == "" || !plan.IsEmpty() {
				t.Fatalf("expected safety rejection, got %+v", plan)
			}
		})
	}

	// 0.0.0.0 or 127.0.0.1 PubIP must never emit unsafe route.
	spec := baseNebulaSpec()
	spec.PubIP = "0.0.0.0"
	spec.NodeIP = "127.0.0.1"
	spec.Targets = []string{"0.0.0.0/0", "127.0.0.1", "195.201.10.6"}
	plan := ComputeNebulaRestorePlan(nil, nil, spec)
	if len(plan.RoutesToAdd) != 0 {
		t.Fatalf("0.0.0.0/loopback must emit 0 routes, got %+v", plan.RoutesToAdd)
	}
	for _, ru := range plan.RulesToAdd {
		if ru.Priority == 1500 && (ru.Dst.IP.Equal(net.IPv4zero) || ru.Dst.IP.IsLoopback()) {
			t.Fatalf("emitted wildcard/loopback dst rule: %+v", ru)
		}
	}
}

func w7RenderedNebulaUp(pubTable, markTable string) string {
	return `#!/bin/bash
DEV=neb1
PUB=` + pubTable + `
MARK=` + markTable + `
ip route replace default dev $DEV src 195.201.10.5 table $PUB
NODE_IP=$(sed -n 's/.*--node-ip=\([0-9.]*\).*/\1/p' /etc/systemd/system/k0sworker.service 2>/dev/null | head -1)
if [ -z "$NODE_IP" ]; then
  NODE_IP=172.29.0.1
fi
case "$NODE_IP" in
  172.29.0.*)
    ip route replace default dev $DEV src $NODE_IP table $MARK ;;
  *) ip route flush table $MARK 2>/dev/null ;;
esac
if [ "$OVERLAY" = nebula ]; then
  for p in 22 6443 9443; do
    for dir in dport sport; do
      ip rule list pref 1499 | grep -q "ipproto tcp $dir $p " \
        || ip rule add pref 1499 ipproto tcp $dir $p lookup main
    done
  done
  for d in 195.201.10.6 195.201.10.7 172.29.0.0/24; do
    ip rule list | grep -q "to $d lookup $PUB" \
      || ip rule add pref 1500 to "$d" lookup $PUB
  done
  for d in 8.8.8.8 1.1.1.1; do
    if [ "$(cat /var/lib/node-watchdog/egress-state-$d 2>/dev/null)" = relay ]; then
      ip rule list | grep -q "to $d lookup $PUB" \
        || ip rule add pref 1500 to "$d" lookup $PUB
    fi
  done
fi
exit 0
`
}

func setupW7NetlinkRouteGuardEnv(t *testing.T, wd *watchdogconf.Config, scriptContent string) (*env, *[]NebulaRouteAdd, *sync.Mutex) {
	t.Helper()
	e := fixture(t, wd)
	root := filepath.Dir(e.state)
	e.n.cfg.HostRoot = root
	e.n.cfg.sysClassNet = t.TempDir()
	testutil.WriteFile(t, filepath.Join(root, "etc/nebula/interdc/nebula-up.sh"), scriptContent)
	testutil.WriteFile(t, filepath.Join(root, "etc/nebula/interdc/overlay"), "nebula\n")
	testutil.WriteFile(t, filepath.Join(root, "etc/systemd/system/k0sworker.service"),
		"ExecStart=/usr/local/bin/k0s worker --node-ip=172.29.0.5\n")
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-1.1.1.1"), "direct\n")
	e.sd.On("is-active nebula@interdc", "active\n")

	var mu sync.Mutex
	var routeAdds []NebulaRouteAdd
	routes := realisticKernelRoutes()
	e.nlRules = realisticKernelRules()
	e.n.cfg.routesFn = func(int) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(routes), nil
	}
	e.n.cfg.linkIndexFn = func(_ int, dev string) (int, error) {
		if dev == "neb1" {
			return 9, nil
		}
		return 0, nil
	}
	e.n.cfg.routeReplaceDefaultFn = func(_ int, dev string, src net.IP, table int) error {
		mu.Lock()
		defer mu.Unlock()
		routeAdds = append(routeAdds, NebulaRouteAdd{Dev: dev, Src: slices.Clone(src), Table: table})
		return nil
	}
	return e, &routeAdds, &mu
}

func TestRestoreRouteGuard_NetlinkIdempotentNoSelfRetrigger(t *testing.T) {
	t.Setenv(envnames.EnvNetlinkRouteGuard, "true")
	e, routeAdds, mu := setupW7NetlinkRouteGuardEnv(t, &watchdogconf.Config{
		NebulaNet:         "interdc",
		NebulaDev:         "neb1",
		NetlinkRouteGuard: "on",
	}, w7RenderedNebulaUp("100", "101"))

	// Delete ONLY rule pref 1500 -> 195.201.10.6; leave everything else converged.
	var partial []netlink.Rule
	for _, r := range e.nlRules {
		if r.Priority == 1500 && r.Dst != nil && r.Dst.IP.Equal(net.ParseIP("195.201.10.6")) {
			continue
		}
		partial = append(partial, r)
	}
	e.nlRules = partial

	e.n.restoreRouteGuard(context.Background())

	if execCount(e, "nebula-up.sh") != 0 {
		t.Fatalf("netlink mode should not fork nebula-up.sh: cmds=%v", e.host.Cmds())
	}
	mu.Lock()
	gotRoutes := len(*routeAdds)
	mu.Unlock()
	if gotRoutes != 0 {
		t.Fatalf("expected 0 route adds when routes present, got %d", gotRoutes)
	}
	if len(e.nlDeleted) != 0 {
		t.Fatalf("netlink restore must never delete rules (no self-retrigger), deleted=%+v", e.nlDeleted)
	}
	if len(e.nlAdded) != 1 || e.nlAdded[0].Priority != 1500 || !e.nlAdded[0].Dst.IP.Equal(net.ParseIP("195.201.10.6")) {
		t.Fatalf("expected single added rule pref 1500 -> 195.201.10.6, got %+v", e.nlAdded)
	}
	if got := restoredCount(e); got != 1 {
		t.Fatalf("restored metric = %v want 1", got)
	}

	// Simulate kernel now having that restored rule; a second trigger must do ZERO mutations (no retrigger loop).
	e.nlRules = append(e.nlRules, e.nlAdded[0])
	e.nlAdded = nil
	e.n.restoreRouteGuard(context.Background())

	if len(e.nlAdded) != 0 || len(e.nlDeleted) != 0 || execCount(e, "nebula-up.sh") != 0 {
		t.Fatalf("converged re-run mutated kernel state: added=%v deleted=%v cmds=%v", e.nlAdded, e.nlDeleted, e.host.Cmds())
	}
	if got := restoredCount(e); got != 1 {
		t.Fatalf("restored metric incremented on converged no-op: got %v want 1", got)
	}
}

func TestRestoreRouteGuard_NetlinkUsesTopologyVarsDirAndRefusesReservedTables(t *testing.T) {
	varsDir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(varsDir, "defaults.yaml"), `interdc_nebula_enabled: true
interdc_nebula_net: interdc
interdc_nebula_dev: neb1
interdc_nebula_table_pub: 100
interdc_nebula_table_marker: 101
interdc_marker_base: "172.29.0"
nebula_direct_tcp_ports: [22, 6443]
`)
	testutil.WriteFile(t, filepath.Join(varsDir, "cluster.yaml"), "{}\n")
	testutil.WriteFile(t, filepath.Join(varsDir, "interdc_nodes.yaml"), `node-a:
  ip: 195.201.10.5
  site: dc1
  nebula_marker_octet: 5
node-b:
  ip: 195.201.10.9
  site: dc2
  nebula_marker_octet: 9
`)

	e, routeAdds, mu := setupW7NetlinkRouteGuardEnv(t, &watchdogconf.Config{
		NebulaNet:         "interdc",
		NebulaDev:         "neb1",
		NetlinkRouteGuard: "on",
	}, "#!/bin/bash\nexit 0\n") // unrendered script — topology.Load takes priority
	e.n.cfg.VarsDir = varsDir
	e.n.cfg.NodeName = "node-a"
	// Kernel currently has no Nebula table-100 route and no pref-1500 -> 195.201.10.9 rule.
	e.nlRules = []netlink.Rule{{Family: unix.AF_INET, Priority: 0, Table: 255}, {Family: unix.AF_INET, Priority: 32766, Table: 254}}
	e.n.cfg.routesFn = func(int) ([]netlink.Route, error) { return nil, nil }

	e.n.restoreRouteGuard(context.Background())

	if execCount(e, "nebula-up.sh") != 0 {
		t.Fatalf("topology spec should restore via netlink without script exec: %v", e.host.Cmds())
	}
	mu.Lock()
	addedRoutes := slices.Clone(*routeAdds)
	mu.Unlock()
	if len(addedRoutes) != 2 {
		t.Fatalf("expected pub+mark routes from topology, got %+v", addedRoutes)
	}
	foundNodeB := false
	for _, ru := range e.nlAdded {
		if ru.Priority == 1500 && ru.Dst != nil && ru.Dst.IP.Equal(net.ParseIP("195.201.10.9")) {
			foundNodeB = true
		}
	}
	if !foundNodeB {
		t.Fatalf("topology target 195.201.10.9 missing from RulesToAdd: %+v", e.nlAdded)
	}

	// Now verify script with reserved PUB=254 fails closed (refuses netlink AND refuses script fallback).
	eBad, routeAddsBad, muBad := setupW7NetlinkRouteGuardEnv(t, &watchdogconf.Config{
		NebulaNet:         "interdc",
		NebulaDev:         "neb1",
		NetlinkRouteGuard: "on",
	}, w7RenderedNebulaUp("254", "101"))
	eBad.n.restoreRouteGuard(context.Background())

	if execCount(eBad, "nebula-up.sh") != 0 {
		t.Fatalf("reserved table spec fell back to script exec: %v", eBad.host.Cmds())
	}
	muBad.Lock()
	nRoutesBad := len(*routeAddsBad)
	muBad.Unlock()
	if nRoutesBad != 0 || len(eBad.nlAdded) != 0 {
		t.Fatalf("reserved table emitted netlink writes: routes=%d rules=%v", nRoutesBad, eBad.nlAdded)
	}
	if got := promtest.ToFloat64(eBad.n.cycles.WithLabelValues(checkRouteGuard, "restore_error")); got != 1 {
		t.Fatalf("restore_error = %v want 1", got)
	}
}

func TestRestoreRouteGuard_UnresolvedSpecAndCanaryOffFallback(t *testing.T) {
	// Canary ON, unrendered minimal script, no VarsDir -> cleanly falls back to nebula-up.sh.
	e := routeGuardFixture(t)
	e.n.cfg.NetlinkRouteGuard = true
	e.n.restoreRouteGuard(context.Background())
	if execCount(e, "nebula-up.sh") != 1 || restoredCount(e) != 1 {
		t.Fatalf("expected script fallback on unresolved spec: cmds=%v restored=%v", e.host.Cmds(), restoredCount(e))
	}

	// Env true vetoed by WD_NETLINK_ROUTEGUARD=off -> runs script instead of netlinkx.
	eOff, routeAdds, mu := setupW7NetlinkRouteGuardEnv(t, &watchdogconf.Config{
		NebulaNet:         "interdc",
		NebulaDev:         "neb1",
		NetlinkRouteGuard: "off",
	}, w7RenderedNebulaUp("100", "101"))
	eOff.n.cfg.NetlinkRouteGuard = true
	eOff.n.cfg.routesFn = func(int) ([]netlink.Route, error) {
		return nil, errors.New("netlink should not be called when WD_NETLINK_ROUTEGUARD=off")
	}
	eOff.n.restoreRouteGuard(context.Background())
	if execCount(eOff, "nebula-up.sh") != 1 {
		t.Fatalf("WD_NETLINK_ROUTEGUARD=off should run nebula-up.sh, cmds=%v", eOff.host.Cmds())
	}
	mu.Lock()
	nRoutes := len(*routeAdds)
	mu.Unlock()
	if nRoutes != 0 {
		t.Fatalf("unexpected route adds when vetoed: %d", nRoutes)
	}
}

func TestRouteGuardMonitor_NetlinkRestoreZeroSelfRetriggerLoop(t *testing.T) {
	e, routeAdds, mu := setupW7NetlinkRouteGuardEnv(t, &watchdogconf.Config{
		NebulaNet:         "interdc",
		NebulaDev:         "neb1",
		NetlinkRouteGuard: "on",
	}, w7RenderedNebulaUp("100", "101"))

	// Remove 1 rule initially; routeGuard's restore-at-open repairs it cleanly once.
	var partial []netlink.Rule
	for _, r := range e.nlRules {
		if r.Priority == 1500 && r.Dst != nil && r.Dst.IP.Equal(net.ParseIP("8.8.8.8")) {
			continue
		}
		partial = append(partial, r)
	}
	e.nlRules = partial
	// Wire ruleAddFn to mutate our in-test kernel rules view too so repeated passes observe convergence.
	origAdd := e.n.cfg.ruleAddFn
	var rulesMu sync.Mutex
	e.n.cfg.rulesFn = func(int) ([]netlink.Rule, error) {
		rulesMu.Lock()
		defer rulesMu.Unlock()
		return slices.Clone(e.nlRules), nil
	}
	e.n.cfg.ruleAddFn = func(pid int, ru netlinkx.Rule) error {
		if err := origAdd(pid, ru); err != nil {
			return err
		}
		rulesMu.Lock()
		e.nlRules = append(e.nlRules, ru)
		rulesMu.Unlock()
		return nil
	}

	e.n.cfg.routeDebounce = 15 * time.Millisecond
	e.n.cfg.routeMinRestore = 30 * time.Millisecond
	sysdir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(sysdir, "neb1", "ifindex"), "9\n")
	e.n.cfg.sysClassNet = sysdir

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fds[1]) }()
	e.n.cfg.openRouteSocket = func() (int, error) { return fds[0], nil }

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		e.n.routeGuard(ctx)
	})
	// Initial up-front restore repairs the single missing 8.8.8.8 rule once.
	waitForCond(t, 2*time.Second, func() bool { return restoredCount(e) == 1 })

	// Emitting follow-up RTM_NEWRULE / converged DELRULE burst must not mutate state or re-trigger adds/deletes.
	if _, err := unix.Write(fds[1], nlmsg(unix.RTM_NEWRULE)); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Write(fds[1], delRule(unix.AF_INET, rtattrU32(unix.FRA_PRIORITY, 1500))); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	cancel()
	wg.Wait()

	mu.Lock()
	nRoutes := len(*routeAdds)
	mu.Unlock()
	if got := promtest.ToFloat64(prometheus.Collector(e.n.actions.WithLabelValues(checkRouteGuard, "restored"))); got != 1 {
		t.Fatalf("restored = %v want 1 across converged monitor events (routes=%d added=%d)", got, nRoutes, len(e.nlAdded))
	}
	if len(e.nlDeleted) != 0 {
		t.Fatalf("expected 0 deletes (zero self-retriggering), got %+v", e.nlDeleted)
	}
	if len(e.nlAdded) != 1 {
		t.Fatalf("expected exactly 1 rule add across full monitor session, got %d", len(e.nlAdded))
	}
}

func TestResolveFromTopologyBoolStringsFalseNoZero(t *testing.T) {
	for _, falsy := range []string{"false", "no", "0"} {
		t.Run("enabled_"+falsy, func(t *testing.T) {
			varsDir := t.TempDir()
			testutil.WriteFile(t, filepath.Join(varsDir, "defaults.yaml"),
				"interdc_nebula_enabled: \""+falsy+"\"\ninterdc_marker_base: \"172.29.0\"\n")
			testutil.WriteFile(t, filepath.Join(varsDir, "cluster.yaml"), "{}\n")
			testutil.WriteFile(t, filepath.Join(varsDir, "interdc_nodes.yaml"), "node-a:\n  ip: 195.201.10.5\n  site: dc1\n")

			e := fixture(t, nil)
			e.n.cfg.VarsDir = varsDir
			e.n.cfg.NodeName = "node-a"
			if _, ok, err := e.n.resolveFromTopology(&watchdogconf.Config{}); err != nil || ok {
				t.Fatalf("interdc_nebula_enabled=%q got ok=%v err=%v, want ok=false err=nil", falsy, ok, err)
			}
		})

		t.Run("hub_"+falsy, func(t *testing.T) {
			varsDir := t.TempDir()
			testutil.WriteFile(t, filepath.Join(varsDir, "defaults.yaml"),
				"interdc_nebula_enabled: \"true\"\ninterdc_marker_base: \"172.29.0\"\n")
			testutil.WriteFile(t, filepath.Join(varsDir, "cluster.yaml"), "{}\n")
			testutil.WriteFile(t, filepath.Join(varsDir, "interdc_nodes.yaml"),
				"node-a:\n  ip: 195.201.10.5\n  site: dc1\n  hub: \""+falsy+"\"\n")

			e := fixture(t, nil)
			e.n.cfg.VarsDir = varsDir
			e.n.cfg.NodeName = "node-a"
			spec, ok, err := e.n.resolveFromTopology(&watchdogconf.Config{})
			if err != nil || !ok {
				t.Fatalf("resolveFromTopology failed: ok=%v err=%v", ok, err)
			}
			if spec.NodeIP != "" {
				t.Fatalf("hub=%q set NodeIP=%q from hub marker, want empty", falsy, spec.NodeIP)
			}
		})
	}
}

func TestComputeNebulaRestorePlanMixedIPv4IPv6KernelDump(t *testing.T) {
	// Realistic mixed IPv4 + IPv6 kernel dump: reserved kernel tables/rules
	// (0=local:255, 32766=main:254, 32767=default:253) plus IPv6 nebula rules
	// that MUST NOT mask missing IPv4 rules.
	v4Mask := netRuleSliceMark(0x1000)
	dump := []netlink.Rule{
		{Family: unix.AF_INET, Priority: 0, Table: unix.RT_TABLE_LOCAL},
		{Family: unix.AF_INET6, Priority: 0, Table: unix.RT_TABLE_LOCAL},
		{Family: unix.AF_INET6, Priority: 1400, Mark: 0x1000, Mask: v4Mask, Table: unix.RT_TABLE_MAIN},
		{Family: unix.AF_INET6, Priority: 1490, Dst: cidr4("172.29.0.0/24"), Table: 101},
		{Family: unix.AF_INET6, Priority: 1499, IPProto: unix.IPPROTO_TCP, Table: unix.RT_TABLE_MAIN, Dport: &netlink.RulePortRange{Start: 22, End: 22}},
		{Family: unix.AF_INET6, Priority: 1499, IPProto: unix.IPPROTO_TCP, Table: unix.RT_TABLE_MAIN, Sport: &netlink.RulePortRange{Start: 22, End: 22}},
		{Family: unix.AF_INET6, Priority: 1500, Dst: ipNetHost("195.201.10.6"), Table: 100},
		{Family: unix.AF_INET6, Priority: 1500, Dst: ipNetHost("195.201.10.7"), Table: 100},
		{Family: unix.AF_INET6, Priority: 1500, Dst: cidr4("172.29.0.0/24"), Table: 100},
		{Family: unix.AF_INET, Priority: 32766, Table: unix.RT_TABLE_MAIN},
		{Family: unix.AF_INET6, Priority: 32766, Table: unix.RT_TABLE_MAIN},
		{Family: unix.AF_INET, Priority: 32767, Table: unix.RT_TABLE_DEFAULT},
	}

	spec := baseNebulaSpec()
	spec.DirectTCPPorts = []int{22}
	plan := ComputeNebulaRestorePlan(nil, dump, spec)

	var got1400, got1490, got1499, got1500 int
	for _, ru := range plan.RulesToAdd {
		if ru.Family != unix.AF_INET {
			t.Fatalf("planned non-AF_INET rule: %+v", ru)
		}
		if netlinkx.IsProtectedKernelRule(ru) {
			t.Fatalf("planned protected kernel rule: %+v", ru)
		}
		switch ru.Priority {
		case 1400:
			got1400++
		case 1490:
			got1490++
		case 1499:
			got1499++
		case 1500:
			got1500++
		}
	}
	if got1400 != 1 || got1490 != 1 || got1499 != 2 || got1500 != 4 {
		t.Fatalf("planned counts=(1400:%d,1490:%d,1499:%d,1500:%d), want (1,1,2,4); rules=%+v",
			got1400, got1490, got1499, got1500, plan.RulesToAdd)
	}
}

func TestRestoreRouteGuard_UsesSingleRouteSessionAndHandlesSessionOpenError(t *testing.T) {
	e, routeAdds, mu := setupW7NetlinkRouteGuardEnv(t, &watchdogconf.Config{
		NebulaNet:         "interdc",
		NebulaDev:         "neb1",
		NetlinkRouteGuard: "on",
	}, w7RenderedNebulaUp("100", "101"))

	// Remove 1 rule so restore mutates once.
	var partial []netlink.Rule
	for _, r := range e.nlRules {
		if r.Priority == 1500 && r.Dst != nil && r.Dst.IP.Equal(net.ParseIP("195.201.10.6")) {
			continue
		}
		partial = append(partial, r)
	}
	e.nlRules = partial

	var sessionCalls int
	e.n.cfg.routeSessionFn = func(pid int, fn func(routeSession) error) error {
		sessionCalls++
		return fn(cfgRouteSession{cfg: &e.n.cfg})
	}
	e.n.restoreRouteGuard(context.Background())
	if sessionCalls != 1 {
		t.Fatalf("routeSessionFn calls = %d, want 1", sessionCalls)
	}
	mu.Lock()
	nRoutes := len(*routeAdds)
	mu.Unlock()
	if nRoutes != 0 || len(e.nlAdded) != 1 || restoredCount(e) != 1 {
		t.Fatalf("unexpected restore outcome: routes=%d added=%d restored=%v", nRoutes, len(e.nlAdded), restoredCount(e))
	}

	// Session open failure logs cleanly and increments restore_error.
	e.n.cfg.routeSessionFn = func(int, func(routeSession) error) error {
		return errors.New("setns denied")
	}
	e.n.restoreRouteGuard(context.Background())
	if got := promtest.ToFloat64(e.n.cycles.WithLabelValues(checkRouteGuard, "restore_error")); got != 1 {
		t.Fatalf("restore_error = %v want 1", got)
	}
}

func netRuleSliceMark(v uint32) *uint32 { return &v }

func TestParseRenderedNebulaUpScriptAnchoredGrep(t *testing.T) {
	// L-03: parseRenderedNebulaUpScript must support the anchored grep -Eq format.
	anchored := strings.ReplaceAll(
		w7RenderedNebulaUp("100", "101"),
		`ip rule list | grep -q "to $d lookup $PUB"`,
		`ip rule list | grep -Eq "to ${d} lookup ${PUB}($| )"`,
	)
	spec, ok, err := parseRenderedNebulaUpScript(anchored, "nebula", "172.29.0.10", defaultNebulaDirectTCPPorts, func(r []string) []string {
		return r
	})
	if err != nil || !ok {
		t.Fatalf("parseRenderedNebulaUpScript(anchored) = (%v, %v), want (true, nil)", ok, err)
	}
	if len(spec.Targets) == 0 || spec.Targets[0] != "195.201.10.6" {
		t.Fatalf("spec.Targets = %v, want [195.201.10.6 ...]", spec.Targets)
	}
}
