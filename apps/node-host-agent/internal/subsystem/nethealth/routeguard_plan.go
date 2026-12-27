// routeguard_plan.go — pure idempotent planner (ComputeNebulaRestorePlan)
// and desired-state resolution (topology.Load -> rendered nebula-up.sh
// fallback) for the Wave-7 netlinkx route-guard restore port.
package nethealth

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/topology"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

// NebulaRouteAdd describes one missing default IPv4 route inside a
// non-reserved Nebula policy-routing table.
type NebulaRouteAdd struct {
	Dev   string
	Src   net.IP
	Table int
}

// NebulaRestoreSpec captures the desired Nebula dataplane routing state
// mirrored from nebula-up.sh.j2 and group_nebula_routing.go.
type NebulaRestoreSpec struct {
	Dev            string
	DevIfIndex     int // optional (>0 validates route LinkIndex; 0 matches any link > 0)
	PubTable       int
	MarkTable      int
	Overlay        string
	PubIP          string
	NodeIP         string
	MarkerBase     string
	Targets        []string
	ActiveRelays   []string
	PodCIDRRoutes  []string
	DirectTCPPorts []int // nil -> defaultNebulaDirectTCPPorts; empty non-nil -> no 1499 rules
}

// RestorePlan holds ONLY missing Nebula routes and policy rules computed
// from current kernel state. Already-present entries are never deleted
// or re-added, preventing routeGuardMonitor self-retriggering.
type RestorePlan struct {
	RoutesToAdd        []NebulaRouteAdd
	RulesToAdd         []netlinkx.Rule
	PodCIDRRoutesToAdd []*net.IPNet
	WantPodCIDRRoutes  []*net.IPNet
	SkippedReason      string
}

// IsEmpty reports whether no route or rule mutations are needed.
func (p RestorePlan) IsEmpty() bool {
	return len(p.RoutesToAdd) == 0 && len(p.RulesToAdd) == 0 && len(p.PodCIDRRoutesToAdd) == 0
}

// ComputeNebulaRestorePlan computes the idempotent minimal set of
// missing Nebula routes and policy-routing rules against currentRoutes
// and currentRules. Pure: performs no syscalls, no disk I/O, and never
// touches kernel reserved tables, protected rules, lo, or 0.0.0.0.
func ComputeNebulaRestorePlan(currentRoutes []netlink.Route, currentRules []netlink.Rule, desired NebulaRestoreSpec) RestorePlan {
	if desired.Dev == "" || desired.Dev == "lo" {
		return RestorePlan{SkippedReason: fmt.Sprintf("refusing protected or empty interface %q", desired.Dev)}
	}
	if netlinkx.IsReservedRouteTable(desired.PubTable) || netlinkx.IsReservedRouteTable(desired.MarkTable) {
		return RestorePlan{SkippedReason: fmt.Sprintf("refusing reserved route table (pub=%d mark=%d)", desired.PubTable, desired.MarkTable)}
	}
	if desired.PubTable == desired.MarkTable {
		return RestorePlan{SkippedReason: fmt.Sprintf("refusing colliding pub/mark route table %d", desired.PubTable)}
	}

	var plan RestorePlan

	if pubIP := parseUsableIPv4(desired.PubIP); pubIP != nil {
		if !hasDefaultRoute(currentRoutes, desired.PubTable, desired.DevIfIndex, pubIP) {
			plan.RoutesToAdd = append(plan.RoutesToAdd, NebulaRouteAdd{
				Dev:   desired.Dev,
				Src:   pubIP,
				Table: desired.PubTable,
			})
		}
	}

	if desired.MarkerBase != "" && strings.HasPrefix(desired.NodeIP, desired.MarkerBase+".") {
		if nodeIP := parseUsableIPv4(desired.NodeIP); nodeIP != nil {
			if !hasDefaultRoute(currentRoutes, desired.MarkTable, desired.DevIfIndex, nodeIP) {
				plan.RoutesToAdd = append(plan.RoutesToAdd, NebulaRouteAdd{
					Dev:   desired.Dev,
					Src:   nodeIP,
					Table: desired.MarkTable,
				})
			}
		}
	}

	haveRules := netlinkx.FilterIPv4Rules(currentRules)

	// Shared fwmark 0x1000 bypass rule at pref 1400 (matches nebula-up.sh line 26).
	if !hasFwmarkBypassRule(haveRules, routeGuardPrefFwmark, 0x1000, unix.RT_TABLE_MAIN) {
		ru := newIPv4PolicyRule(routeGuardPrefFwmark, unix.RT_TABLE_MAIN)
		ru.Mark = 0x1000
		if !netlinkx.IsProtectedKernelRule(ru) {
			plan.RulesToAdd = append(plan.RulesToAdd, ru)
			haveRules = append(haveRules, ru)
		}
	}

	if desired.Overlay != "nebula" {
		return plan
	}

	// pref-1499 direct-underlay TCP bypasses MUST precede pref-1500 overlay rules.
	ports := desired.DirectTCPPorts
	if ports == nil {
		ports = defaultNebulaDirectTCPPorts
	}
	for _, port := range ports {
		if port <= 0 || port > 65535 {
			continue
		}
		for _, isDport := range []bool{true, false} {
			if hasDirectTCPBypassRule(haveRules, port, isDport) {
				continue
			}
			ru := buildDirectTCPBypassRule(port, isDport)
			if netlinkx.IsProtectedKernelRule(ru) {
				continue
			}
			plan.RulesToAdd = append(plan.RulesToAdd, ru)
			haveRules = append(haveRules, ru)
		}
	}

	var markerCIDR *net.IPNet
	if desired.MarkerBase != "" {
		markerCIDR = parseUsableIPv4CIDR(desired.MarkerBase + ".0/24")
	}

	// pref-1490 marker CIDR -> mark table when node carries marker IP.
	if markerCIDR != nil && desired.MarkerBase != "" && strings.HasPrefix(desired.NodeIP, desired.MarkerBase+".") {
		if !hasDstPolicyRule(haveRules, routeGuardPrefMarker, desired.MarkTable, markerCIDR) {
			ru := newIPv4PolicyRule(routeGuardPrefMarker, desired.MarkTable)
			ru.Dst = markerCIDR
			if !netlinkx.IsProtectedKernelRule(ru) && !netlinkx.IsReservedRouteTable(ru.Table) {
				plan.RulesToAdd = append(plan.RulesToAdd, ru)
				haveRules = append(haveRules, ru)
			}
		}
	}

	// pref-1500 mesh targets + marker/24 + active egress-state relays -> pub table.
	dstInputs := make([]string, 0, len(desired.Targets)+1+len(desired.ActiveRelays))
	dstInputs = append(dstInputs, desired.Targets...)
	if desired.MarkerBase != "" {
		dstInputs = append(dstInputs, desired.MarkerBase+".0/24")
	}
	dstInputs = append(dstInputs, desired.ActiveRelays...)

	for _, raw := range dstInputs {
		dst := parseUsableIPv4CIDR(raw)
		if dst == nil {
			continue
		}
		if hasDstPolicyRule(haveRules, routeGuardPrefPub, desired.PubTable, dst) {
			continue
		}
		ru := newIPv4PolicyRule(routeGuardPrefPub, desired.PubTable)
		ru.Dst = dst
		if netlinkx.IsProtectedKernelRule(ru) || netlinkx.IsReservedRouteTable(ru.Table) {
			continue
		}
		plan.RulesToAdd = append(plan.RulesToAdd, ru)
		haveRules = append(haveRules, ru)
	}

	// T2.3: proto-199 peer pod_cidr routes in RT_TABLE_MAIN out desired.Dev.
	seenPodCIDR := make(map[string]struct{}, len(desired.PodCIDRRoutes))
	for _, raw := range desired.PodCIDRRoutes {
		dst := parseUsableIPv4CIDR(raw)
		if dst == nil {
			continue
		}
		key := dst.String()
		if _, dup := seenPodCIDR[key]; dup {
			continue
		}
		seenPodCIDR[key] = struct{}{}
		plan.WantPodCIDRRoutes = append(plan.WantPodCIDRRoutes, dst)
		if !hasPodCIDRRoute(currentRoutes, desired.DevIfIndex, dst) {
			plan.PodCIDRRoutesToAdd = append(plan.PodCIDRRoutesToAdd, dst)
		}
	}

	return plan
}

func hasPodCIDRRoute(routes []netlink.Route, devIfIdx int, dst *net.IPNet) bool {
	want := dst.String()
	for _, r := range routes {
		if r.Table != unix.RT_TABLE_MAIN || r.Protocol != netlinkx.PodCIDRRouteProto || r.Dst == nil {
			continue
		}
		if r.Dst.String() != want {
			continue
		}
		if devIfIdx > 0 && r.LinkIndex != devIfIdx {
			continue
		}
		return true
	}
	return false
}

func newIPv4PolicyRule(prio, table int) netlinkx.Rule {
	ru := *netlinkx.NewRule()
	ru.Family = unix.AF_INET
	ru.Priority = prio
	ru.Table = table
	return ru
}

func buildDirectTCPBypassRule(port int, dport bool) netlinkx.Rule {
	ru := newIPv4PolicyRule(routeGuardPrefDirect, unix.RT_TABLE_MAIN)
	ru.IPProto = unix.IPPROTO_TCP
	pr := netlinkx.NewRulePortRange(uint16(port), uint16(port))
	if dport {
		ru.Dport = pr
	} else {
		ru.Sport = pr
	}
	return ru
}

func hasDefaultRoute(routes []netlink.Route, table, devIfIdx int, srcIP net.IP) bool {
	if netlinkx.IsReservedRouteTable(table) {
		return false
	}
	for _, r := range routes {
		if r.Table != table || !isDefaultIPv4Route(r) {
			continue
		}
		if r.Src == nil || !r.Src.Equal(srcIP) {
			continue
		}
		if devIfIdx > 0 && r.LinkIndex != devIfIdx {
			continue
		}
		return true
	}
	return false
}

func isDefaultIPv4Route(r netlink.Route) bool {
	if r.Dst == nil {
		return true
	}
	ones, bits := r.Dst.Mask.Size()
	return bits == 32 && ones == 0 && (r.Dst.IP == nil || r.Dst.IP.Equal(net.IPv4zero))
}

func hasFwmarkBypassRule(rules []netlink.Rule, pref int, mark uint32, table int) bool {
	for _, r := range rules {
		if r.Priority == pref && r.Mark == mark && r.Table == table {
			return true
		}
	}
	return false
}

func hasDirectTCPBypassRule(rules []netlink.Rule, port int, wantDport bool) bool {
	for _, r := range rules {
		if r.Priority != routeGuardPrefDirect || r.IPProto != unix.IPPROTO_TCP || r.Table != unix.RT_TABLE_MAIN {
			continue
		}
		if wantDport {
			if r.Sport == nil && r.Dport != nil && int(r.Dport.Start) == port && int(r.Dport.End) == port {
				return true
			}
		} else if r.Dport == nil && r.Sport != nil && int(r.Sport.Start) == port && int(r.Sport.End) == port {
			return true
		}
	}
	return false
}

func hasDstPolicyRule(rules []netlink.Rule, pref, table int, dst *net.IPNet) bool {
	for _, r := range rules {
		if r.Priority == pref && r.Table == table && r.Mark == 0 && r.IPProto == 0 &&
			r.Dport == nil && r.Sport == nil && !r.Invert && r.IifName == "" && r.OifName == "" &&
			sameIPNet(r.Dst, dst) {
			return true
		}
	}
	return false
}

func parseUsableIPv4(raw string) net.IP {
	ip := net.ParseIP(strings.TrimSpace(raw)).To4()
	if ip == nil || ip.Equal(net.IPv4zero) || ip.IsLoopback() {
		return nil
	}
	return ip
}

func parseUsableIPv4CIDR(raw string) *net.IPNet {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if ip, n, err := net.ParseCIDR(raw); err == nil {
		ip4 := ip.To4()
		if ip4 == nil {
			return nil
		}
		ones, bits := n.Mask.Size()
		if bits != 32 || ones == 0 {
			return nil
		}
		netIP := ip4.Mask(n.Mask)
		if netIP.Equal(net.IPv4zero) || netIP.IsLoopback() {
			return nil
		}
		return &net.IPNet{IP: netIP, Mask: n.Mask}
	}
	if ip4 := parseUsableIPv4(raw); ip4 != nil {
		return &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}
	}
	return nil
}

func sameIPNet(a, b *net.IPNet) bool {
	return a != nil && b != nil && a.IP.Equal(b.IP) && bytes.Equal(a.Mask, b.Mask)
}

func parsePolicyTableID(raw string) (int, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	switch s {
	case "", "0", "unspec":
		return 0, fmt.Errorf("reserved/empty route table %q", raw)
	case "252", "compat", "253", "default", "254", "main", "255", "local":
		return 0, fmt.Errorf("reserved kernel route table %q", raw)
	}
	id, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("invalid route table %q: %w", raw, err)
	}
	if netlinkx.IsReservedRouteTable(id) {
		return 0, fmt.Errorf("reserved kernel route table %d", id)
	}
	return id, nil
}

func (n *NetHealth) resolveNebulaRestoreSpec(wd *watchdogconf.Config) (NebulaRestoreSpec, bool, error) {
	if n.cfg.VarsDir != "" {
		if _, err := os.Stat(filepath.Join(n.cfg.VarsDir, "cluster.yaml")); err == nil {
			spec, ok, err := n.resolveFromTopology(wd)
			if ok || err != nil {
				return spec, ok, err
			}
		}
	}
	return n.resolveFromNebulaUpScript(wd)
}

func (n *NetHealth) loadTopologyForRouteGuard() *topology.Topology {
	nodeName := n.cfg.NodeName
	if nodeName == "" {
		if h, err := os.Hostname(); err == nil {
			nodeName = h
		}
	}
	t, err := topology.Load(topology.Config{
		VarsDir:  n.cfg.VarsDir,
		NodeName: nodeName,
		Clock:    n.cfg.Clock,
	})
	if err != nil {
		logger().Debug("route-guard: topology load failed — falling back to nebula-up.sh",
			"varsDir", n.cfg.VarsDir, "error", err)
		return nil
	}
	return t
}

func (n *NetHealth) resolveFromTopology(wd *watchdogconf.Config) (NebulaRestoreSpec, bool, error) {
	t := n.loadTopologyForRouteGuard()
	if t == nil || !t.Found || !t.Vars.BoolDef("interdc_nebula_enabled", false) {
		return NebulaRestoreSpec{}, false, nil
	}

	dev := t.Vars.StrDef("interdc_nebula_dev", "neb1")
	if dev == "" || dev == "lo" {
		return NebulaRestoreSpec{}, true, fmt.Errorf("route-guard: refusing protected interface %q", dev)
	}
	pubID, err := parsePolicyTableID(t.Vars.StrDef("interdc_nebula_table_pub", strconv.Itoa(routeGuardTablePub)))
	if err != nil {
		return NebulaRestoreSpec{}, true, err
	}
	markID, err := parsePolicyTableID(t.Vars.StrDef("interdc_nebula_table_marker", strconv.Itoa(routeGuardTableMark)))
	if err != nil {
		return NebulaRestoreSpec{}, true, err
	}

	var pubIP string
	if t.Node != nil {
		if v, ok := t.Node.Get("ip"); ok {
			pubIP = strings.TrimSpace(jinja.Stringify(v))
		}
	}
	markerBase := strings.TrimSpace(t.Vars.StrDef("interdc_marker_base", "172.29.0"))
	nodeIP := readK0sNodeIP(n.cfg.HostRoot)
	if nodeIP == "" && t.Node != nil {
		if t.Node.BoolDef("hub", false) {
			nodeIP = t.Markers[t.MeshName]
		}
	}

	podCIDRs := make([]string, 0, len(t.PodCIDRRoutes))
	for _, pr := range t.PodCIDRRoutes {
		if s := strings.TrimSpace(pr.Route); s != "" {
			podCIDRs = append(podCIDRs, s)
		}
	}

	return NebulaRestoreSpec{
		Dev:            dev,
		PubTable:       pubID,
		MarkTable:      markID,
		Overlay:        readNebulaOverlay(n.cfg.HostRoot, wd.NebulaNet, wd.OverlayActive),
		PubIP:          pubIP,
		NodeIP:         nodeIP,
		MarkerBase:     markerBase,
		Targets:        slices.Clone(t.Targets),
		ActiveRelays:   n.filterActiveRelays(t.EgressRelays),
		PodCIDRRoutes:  podCIDRs,
		DirectTCPPorts: directTCPPortsFromTopology(t.Vars, n.cfg.NebulaDirectTCPPorts),
	}, true, nil
}

func directTCPPortsFromTopology(vars *topology.Vars, fallback []int) []int {
	if vars == nil {
		return slices.Clone(fallback)
	}
	var out []int
	for _, s := range vars.StrList("nebula_direct_tcp_ports") {
		p, err := strconv.Atoi(strings.TrimSpace(s))
		if err == nil && p > 0 && p <= 65535 {
			out = append(out, p)
		}
	}
	if len(out) > 0 {
		return out
	}
	return slices.Clone(fallback)
}

var (
	reNebulaUpDev         = regexp.MustCompile(`(?m)^DEV=([A-Za-z0-9_.-]+)\s*$`)
	reNebulaUpPub         = regexp.MustCompile(`(?m)^PUB=([A-Za-z0-9_.-]+)\s*$`)
	reNebulaUpMark        = regexp.MustCompile(`(?m)^MARK=([A-Za-z0-9_.-]+)\s*$`)
	reNebulaUpPubRoute    = regexp.MustCompile(`ip route replace default dev \$DEV src ([0-9.]+) table \$PUB`)
	reNebulaUpHubNodeIP   = regexp.MustCompile(`if \[ -z "\$NODE_IP" \]; then\s+NODE_IP=([0-9.]+)`)
	reNebulaUpMarkerBase  = regexp.MustCompile(`case "\$NODE_IP" in\s+([0-9.]+)\.\*\)`)
	reNebulaUpDirectPorts = regexp.MustCompile(`(?m)^\s*for p in ([0-9 ]+); do\s*$`)
	reNebulaUpTargets     = regexp.MustCompile(`(?ms)^\s*for d in ([^;\n]+); do\s+ip rule list \| grep -E?q "to (?:\$d|\$\{d\}) lookup (?:\$PUB|\$\{PUB\})(?:\(\$\| \))?"`)
	reNebulaUpRelays      = regexp.MustCompile(`(?ms)^\s*for d in ([^;\n]*); do\s+if \[ "\$\(cat [^"]*egress-state-\$d`)
	reNebulaUpPodCIDR     = regexp.MustCompile(`(?m)^\s*ip route replace ([0-9./]+) dev \$DEV proto 199\s*$`)
	reK0sNodeIP           = regexp.MustCompile(`--node-ip=([0-9.]+)`)
)

func readScriptText(path string) (string, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

func (n *NetHealth) resolveFromNebulaUpScript(wd *watchdogconf.Config) (NebulaRestoreSpec, bool, error) {
	if wd.NebulaNet == "" {
		return NebulaRestoreSpec{}, false, nil
	}
	raw, ok := readScriptText(filepath.Join(n.cfg.HostRoot, "etc/nebula", wd.NebulaNet, "nebula-up.sh"))
	if !ok {
		return NebulaRestoreSpec{}, false, nil
	}
	spec, parsedOK, err := parseRenderedNebulaUpScript(
		raw,
		readNebulaOverlay(n.cfg.HostRoot, wd.NebulaNet, wd.OverlayActive),
		readK0sNodeIP(n.cfg.HostRoot),
		n.cfg.NebulaDirectTCPPorts,
		n.filterActiveRelays,
	)
	return spec, parsedOK, err
}

// parseRenderedNebulaUpScript extracts a NebulaRestoreSpec from a rendered
// /etc/nebula/<net>/nebula-up.sh (nebula-up.sh.j2). Minimal/unrendered
// scripts return ok=false so callers cleanly fall back to execing the script.
// Explicit reserved tables or dev=lo return an error and must fail closed.
func parseRenderedNebulaUpScript(
	src string,
	overlay string,
	k0sNodeIP string,
	defaultPorts []int,
	filterRelays func([]string) []string,
) (NebulaRestoreSpec, bool, error) {
	devM := reNebulaUpDev.FindStringSubmatch(src)
	pubM := reNebulaUpPub.FindStringSubmatch(src)
	markM := reNebulaUpMark.FindStringSubmatch(src)
	if devM == nil || pubM == nil || markM == nil {
		return NebulaRestoreSpec{}, false, nil
	}

	dev := devM[1]
	if dev == "" || dev == "lo" {
		return NebulaRestoreSpec{}, true, fmt.Errorf("route-guard: refusing protected interface %q in nebula-up.sh", dev)
	}
	pubID, err := parsePolicyTableID(pubM[1])
	if err != nil {
		return NebulaRestoreSpec{}, true, fmt.Errorf("route-guard: nebula-up.sh PUB: %w", err)
	}
	markID, err := parsePolicyTableID(markM[1])
	if err != nil {
		return NebulaRestoreSpec{}, true, fmt.Errorf("route-guard: nebula-up.sh MARK: %w", err)
	}

	pubRouteM := reNebulaUpPubRoute.FindStringSubmatch(src)
	if pubRouteM == nil {
		return NebulaRestoreSpec{}, false, nil
	}
	pubIP := pubRouteM[1]

	var markerBase string
	if mbM := reNebulaUpMarkerBase.FindStringSubmatch(src); mbM != nil {
		markerBase = mbM[1]
	}

	nodeIP := k0sNodeIP
	if nodeIP == "" {
		if hubM := reNebulaUpHubNodeIP.FindStringSubmatch(src); hubM != nil {
			nodeIP = hubM[1]
		}
	}

	var targets []string
	if tM := reNebulaUpTargets.FindStringSubmatch(src); tM != nil {
		markerCIDR := ""
		if markerBase != "" {
			markerCIDR = markerBase + ".0/24"
		}
		for _, tok := range strings.Fields(tM[1]) {
			if tok != markerCIDR {
				targets = append(targets, tok)
			}
		}
	}

	var relays []string
	if rM := reNebulaUpRelays.FindStringSubmatch(src); rM != nil {
		relays = strings.Fields(rM[1])
	}
	var activeRelays []string
	if filterRelays != nil {
		activeRelays = filterRelays(relays)
	}

	ports := slices.Clone(defaultPorts)
	if pM := reNebulaUpDirectPorts.FindStringSubmatch(src); pM != nil {
		var parsed []int
		for _, tok := range strings.Fields(pM[1]) {
			if p, perr := strconv.Atoi(tok); perr == nil && p > 0 && p <= 65535 {
				parsed = append(parsed, p)
			}
		}
		if len(parsed) > 0 {
			ports = parsed
		}
	}

	var podCIDRs []string
	for _, m := range reNebulaUpPodCIDR.FindAllStringSubmatch(src, -1) {
		if len(m) >= 2 && strings.TrimSpace(m[1]) != "" {
			podCIDRs = append(podCIDRs, strings.TrimSpace(m[1]))
		}
	}

	return NebulaRestoreSpec{
		Dev:            dev,
		PubTable:       pubID,
		MarkTable:      markID,
		Overlay:        overlay,
		PubIP:          pubIP,
		NodeIP:         nodeIP,
		MarkerBase:     markerBase,
		Targets:        targets,
		ActiveRelays:   activeRelays,
		PodCIDRRoutes:  podCIDRs,
		DirectTCPPorts: ports,
	}, true, nil
}

func (n *NetHealth) filterActiveRelays(relays []string) []string {
	if len(relays) == 0 {
		return nil
	}
	var active []string
	for _, r := range relays {
		if fsx.ReadTrimmed(filepath.Join(n.cfg.WatchdogStateDir, "egress-state-"+r)) == "relay" {
			active = append(active, r)
		}
	}
	return active
}

func readNebulaOverlay(hostRoot, netName, confOverlay string) string {
	if netName != "" && netName != "." && netName != ".." &&
		!strings.ContainsAny(netName, "/\\\x00") {
		raw, err := os.ReadFile(filepath.Join(hostRoot, "etc/nebula", netName, "overlay"))
		if err == nil {
			if v := strings.TrimSpace(string(raw)); v != "" {
				return v
			}
		}
	}
	if confOverlay != "" {
		return confOverlay
	}
	return "tinc"
}

func readK0sNodeIP(hostRoot string) string {
	raw, err := os.ReadFile(filepath.Join(hostRoot, "etc/systemd/system/k0sworker.service"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ""
	}
	m := reK0sNodeIP.FindSubmatch(raw)
	if m == nil {
		return ""
	}
	return string(m[1])
}
