// group_nebula_routing.go — the nebula overlay routing pass:
// nebulaRouting converges fwmark/MSS/nebnat firewall rules and manages
// policy routing rules and overlay tables via netlinkx (with only
// iptables/nft executed as host commands — zero sh -c or ip CLI forks).
// Split out of group_nebula.go — that file keeps install/config/restart.
package hostconfig

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

func (c *cyc) validateNebulaRoutingVars() (string, string, string, string, string, string, string, int, int, bool) {
	t := c.t
	dev := c.nebDev()
	pub, mark, mb := c.tablePub(), c.tableMark(), c.markerBase()
	pubIP := nodeIPStr(t.Node, "ip") // interdc_nebula_node.ip (public)
	mkIP := t.Markers[t.MeshName]    // registry marker
	nodeIPV := nodeIP(c)             // --node-ip or hub marker

	safe := c.shToken("interdc_nebula_dev", dev) &&
		c.shToken("interdc_nebula_table_pub", pub) &&
		c.shToken("interdc_nebula_table_marker", mark) &&
		c.shMarkerBase("interdc_marker_base", mb) &&
		c.shIPCIDRReq("node public ip", pubIP) &&
		c.shIPCIDRReq("node marker ip", mkIP) &&
		c.shIPCIDR("node ip", nodeIPV) &&
		c.shPort("interdc_nebula_port", port(c))
	for _, tgt := range append(append([]string{}, t.Targets...), t.EgressRelays...) {
		safe = c.shIPCIDR("routing target", tgt) && safe
	}
	if t.PodCIDR != "" {
		safe = c.shIPCIDR("node pod_cidr", t.PodCIDR) && safe
	}
	for _, pr := range t.PodCIDRRoutes {
		safe = c.shIPCIDR("peer pod_cidr", pr.Route) && safe
	}
	for _, e := range t.RelayMap[t.MeshName] {
		safe = c.shIPCIDR("relay ip", e.IP) && safe
	}
	if !safe {
		return "", "", "", "", "", "", "", 0, 0, false
	}

	pubID, pubOK := parseRouteTableID(pub)
	markID, markOK := parseRouteTableID(mark)
	if !pubOK || !markOK {
		c.err("T5b: invalid or reserved policy route table ID — refusing nebula converge",
			"pub", pub, "mark", mark)
		return "", "", "", "", "", "", "", 0, 0, false
	}
	return dev, pub, mark, mb, pubIP, mkIP, nodeIPV, pubID, markID, true
}

func withNebulaNetlinkSession(nl *NebulaNetlink, fn func(*NebulaNetlink)) error {
	if nl != nil && nl.WithSession != nil {
		return nl.WithSession(func(snl *NebulaNetlink) error {
			fn(snl)
			return nil
		})
	}
	fn(nl)
	return nil
}

// nebulaRouting ports the live ip rule/route/nft converge of T5b
// (tasks/interdc_nebula.yaml: mangle fwmark, populate overlay tables,
// flip ip rules to nebula, nebnat SNAT). SNAT/route source is the
// node's PUBLIC ip (interdc_nebula_node.ip); the marker table + the
// marker-daddr snat use the marker (--node-ip / registry marker).
func (c *cyc) nebulaRouting() {
	r := c.r
	dev, pub, mark, mb, pubIP, mkIP, nodeIPV, pubID, markID, ok := c.validateNebulaRoutingVars()
	if !ok {
		return
	}
	_, _ = pub, mark

	hasLiqo := hasLiqoInterface(r.hp("/sys/class/net"))
	var devExists, wgExists bool
	applyMangle := func() {
		// Transport fwmark for Nebula UDP packets.
		nebPort := port(c)
		for _, dir := range []string{"dport", "sport"} {
			for _, chain := range []string{"OUTPUT", "PREROUTING"} {
				c.ensureIptablesMangle(chain, "-p", "udp", "--"+dir, nebPort,
					"-j", "MARK", "--set-mark", "0x1000")
			}
		}
	}

	if err := withNebulaNetlinkSession(r.cfg.NebulaNetlink, func(nl *NebulaNetlink) {
		c.pruneHubHairpins(nl)
		applyMangle()

		var existingRules []netlinkx.Rule
		rulesOK := true
		if nl != nil && nl.Rules != nil {
			list, err := nl.Rules()
			if err != nil {
				rulesOK = false
				logger().Warn("T5b: netlink rule dump failed — skipping policy rule convergence", "error", err)
			} else {
				existingRules = netlinkx.FilterIPv4Rules(list)
			}
		}
		if nl != nil && rulesOK {
			if !hasRuleMatching(existingRules, func(ru netlinkx.Rule) bool { return ru.Mark == 0x1000 }) {
				ru := newIPv4Rule(1400, unix.RT_TABLE_MAIN)
				ru.Mark = 0x1000
				ruleAddBestEffort(nl, ru)
			}
		}

		devExists = linkExists(nl, dev)
		wgExists = linkExists(nl, "cilium_wg0")

		// Populate overlay tables ALWAYS (warm standby even when overlay=tinc).
		if nl != nil && devExists {
			if ip := net.ParseIP(pubIP); ip != nil && nl.RouteReplaceDefault != nil {
				if err := nl.RouteReplaceDefault(dev, ip, pubID); err != nil {
					logger().Warn("T5b: route replace default failed",
						"dev", dev, "src", pubIP, "table", pubID, "error", err)
				}
			}
			if strings.HasPrefix(nodeIPV, mb+".") {
				if ip := net.ParseIP(nodeIPV); ip != nil && nl.RouteReplaceDefault != nil {
					if err := nl.RouteReplaceDefault(dev, ip, markID); err != nil {
						logger().Warn("T5b: route replace default failed",
							"dev", dev, "src", nodeIPV, "table", markID, "error", err)
					}
				}
			} else if nl.RouteFlushTable != nil {
				if err := nl.RouteFlushTable(markID); err != nil {
					logger().Warn("T5b: route flush marker table failed",
						"table", markID, "error", err)
				}
			}
		}

		if nl != nil && nl.RouteSyncOwnedCIDRDev != nil {
			var wantPodDsts []*net.IPNet
			if devExists && c.t.Overlay == "nebula" {
				for _, pr := range c.t.PodCIDRRoutes {
					if dst := parseIPv4Net(pr.Route); dst != nil {
						wantPodDsts = append(wantPodDsts, dst)
					}
				}
			}
			if err := nl.RouteSyncOwnedCIDRDev(wantPodDsts, dev); err != nil {
				logger().Warn("T5b: route sync pod_cidr failed",
					"count", len(wantPodDsts), "dev", dev, "error", err)
			}
		}

		if nl != nil && rulesOK {
			c.convergeNebulaPolicyRules(nl, existingRules, dev, mb, nodeIPV, pubID, markID)
		}
	}); err != nil {
		c.r.noteErr(fmt.Errorf("T5b: netlink route session open: %w", err))
		logger().Warn("T5b: netlink route session open failed — falling back to iptables/nft only", "error", err)
		c.pruneHubHairpins(nil)
		applyMangle()
	}

	// Proactive TCP MSS clamp: double encapsulation (nebula + cilium-wg/liqo)
	// silently blackholes TCP when SYN carries an oversized MSS.
	for _, chain := range []string{"POSTROUTING", "FORWARD"} {
		if devExists {
			c.ensureTCPMSSClamp(chain, dev)
		}
		if wgExists {
			c.ensureTCPMSSClamp(chain, "cilium_wg0")
		}
		if hasLiqo {
			c.ensureTCPMSSClamp(chain, "liqo+")
		}
	}

	c.convergeNebnatNFT(dev, pubIP, mkIP, mb)
}

func (c *cyc) pruneHubHairpins(nl *NebulaNetlink) {
	if !c.t.AmLighthouse {
		return
	}
	meshIPs := map[string]bool{}
	for _, k := range c.t.Nodes.Keys() {
		nv, _ := c.t.Nodes.Get(k)
		if om, ok := nv.(*jinja.OMap); ok {
			if ip := nodeIPStr(om, "ip"); ip != "" {
				meshIPs[ip] = true
			}
		}
	}
	for _, tgt := range c.t.Targets {
		via, ok := c.hairpinVia(nl, tgt)
		if !ok || !meshIPs[via] {
			continue
		}
		logger().Info("T5b/hub: pruning hairpin route via mesh IP", "target", tgt, "via", via)
		var derr error
		if nl != nil && nl.RouteDelHost != nil {
			derr = nl.RouteDelHost(net.ParseIP(tgt), unix.RT_TABLE_MAIN)
		} else {
			_, derr = c.r.run(c.ctx, "ip", "route", "del", tgt+"/32", "table", "main")
		}
		if derr != nil {
			logger().Warn("T5b/hub: hairpin route delete failed", "target", tgt, "error", derr)
		}
	}
}

func (c *cyc) convergeNebulaPolicyRules(nl *NebulaNetlink, rules []netlinkx.Rule, dev, mb, nodeIPV string, pubID, markID int) {
	rules = netlinkx.FilterIPv4Rules(rules)
	mbCIDR := parseIPv4Net(mb + ".0/24")
	if c.t.Overlay != "nebula" {
		// overlay=tinc rollback: drop pref-1500/1490 rules BEFORE pref-1499
		// so no window exists with pref-1500 active and pref-1499 missing.
		for _, ru := range rules {
			if ru.Priority == 1500 && ru.Table == pubID {
				del := newIPv4Rule(1500, pubID)
				del.Dst = ru.Dst
				ruleDelBestEffort(nl, del)
			}
		}
		if mbCIDR != nil {
			del := newIPv4Rule(1490, markID)
			del.Dst = mbCIDR
			ruleDelBestEffort(nl, del)
		}
		for _, p := range c.nebulaDirectTCPPorts() {
			for _, ru := range tcpPortBypassRules(p) {
				ruleDelBestEffort(nl, ru)
			}
		}
		return
	}

	// pref-1499 Direct-Underlay TCP bypass MUST precede pref-1500.
	for _, p := range c.nebulaDirectTCPPorts() {
		for _, spec := range tcpPortBypassRules(p) {
			if !hasRuleMatching(rules, func(ru netlinkx.Rule) bool { return sameTCPRule(ru, spec) }) {
				ruleAddBestEffort(nl, spec)
			}
		}
	}

	var activeRelays []string
	for _, d := range c.t.EgressRelays {
		raw, err := os.ReadFile(c.r.hp("/var/lib/node-watchdog/egress-state-" + d))
		if err == nil && strings.TrimSpace(string(raw)) == "relay" {
			activeRelays = append(activeRelays, d)
		}
	}

	wantDst := make(map[string]bool, len(c.t.Targets)+len(activeRelays)+1)
	for _, d := range append(append([]string{}, c.t.Targets...), activeRelays...) {
		if dst := parseIPv4Net(d); dst != nil {
			wantDst[dst.String()] = true
		}
	}
	if mbCIDR != nil {
		wantDst[mbCIDR.String()] = true
	}

	// Prune stale pref-1500 rules pointing into pubID for targets no longer
	// in wantDst (removed mesh nodes or deactivated relays), mirroring
	// nebula-up.sh.j2.
	for _, ru := range rules {
		if ru.Priority == 1500 && ru.Table == pubID && ru.Dst != nil && !wantDst[ru.Dst.String()] {
			del := newIPv4Rule(1500, pubID)
			del.Dst = ru.Dst
			ruleDelBestEffort(nl, del)
		}
	}

	allTargets := append(append([]string{}, c.t.Targets...), c.t.EgressRelays...)
	allTargets = append(allTargets, mb+".0/24")
	for _, d := range allTargets {
		dst := parseIPv4Net(d)
		if dst == nil {
			continue
		}
		for _, ru := range rules {
			if ru.Priority == 1500 && ru.Table != pubID && !netlinkx.IsReservedRouteTable(ru.Table) && sameIPNet(ru.Dst, dst) {
				del := newIPv4Rule(1500, ru.Table)
				del.Dst = dst
				ruleDelBestEffort(nl, del)
			}
		}
	}

	for _, d := range append(append([]string{}, c.t.Targets...), mb+".0/24") {
		ensureDstRule(nl, rules, 1500, d, pubID)
	}
	for _, d := range activeRelays {
		ensureDstRule(nl, rules, 1500, d, pubID)
	}

	if mbCIDR != nil {
		for _, ru := range rules {
			if ru.Priority == 1490 && ru.Table != markID && !netlinkx.IsReservedRouteTable(ru.Table) && sameIPNet(ru.Dst, mbCIDR) {
				del := newIPv4Rule(1490, ru.Table)
				del.Dst = mbCIDR
				ruleDelBestEffort(nl, del)
			}
		}
		if strings.HasPrefix(nodeIPV, mb+".") {
			ensureDstRule(nl, rules, 1490, mb+".0/24", markID)
		} else {
			del := newIPv4Rule(1490, markID)
			del.Dst = mbCIDR
			ruleDelBestEffort(nl, del)
		}
	}

	if nl.RouteTablesForDev != nil && nl.RouteFlushTable != nil {
		tables, err := nl.RouteTablesForDev(dev)
		if err != nil {
			logger().Warn("T5b: route table dump failed — skipping foreign table flush",
				"dev", dev, "error", err)
		} else {
			for _, tbl := range tables {
				if tbl != pubID && tbl != markID && !netlinkx.IsReservedRouteTable(tbl) {
					if ferr := nl.RouteFlushTable(tbl); ferr != nil {
						logger().Warn("T5b: foreign route table flush failed",
							"dev", dev, "table", tbl, "error", ferr)
					}
				}
			}
		}
	}
}

func (c *cyc) sweepDisabledNebulaNetlink(pub, mark, mb string) {
	nl := c.r.cfg.NebulaNetlink
	if nl == nil {
		return
	}
	pubID, pubOK := parseRouteTableID(pub)
	markID, markOK := parseRouteTableID(mark)
	if !pubOK || !markOK {
		return
	}
	if err := withNebulaNetlinkSession(nl, func(snl *NebulaNetlink) {
		rulesOK := false
		var v4Rules []netlinkx.Rule
		if snl.Rules != nil {
			rules, err := snl.Rules()
			if err != nil {
				logger().Warn("T5b/disable: netlink rule dump failed — skipping pref-1500/1499 rule sweep", "error", err)
			} else {
				rulesOK = true
				v4Rules = netlinkx.FilterIPv4Rules(rules)
				for _, ru := range v4Rules {
					if ru.Priority == 1500 && ru.Table == pubID {
						del := newIPv4Rule(1500, pubID)
						del.Dst = ru.Dst
						ruleDelBestEffort(snl, del)
					}
				}
			}
		}
		if mbCIDR := parseIPv4Net(mb + ".0/24"); mbCIDR != nil {
			del := newIPv4Rule(1490, markID)
			del.Dst = mbCIDR
			ruleDelBestEffort(snl, del)
		}
		// Drop owned pref-1499 Direct-Underlay TCP bypass rules strictly
		// AFTER pref-1500/1490 are removed (and only when the IPv4 rule dump
		// succeeded so we never leave pref-1500 active without pref-1499).
		// Scoped strictly to existing IPv4 rules matching our exact TCP port
		// bypass specs — never touches built-in kernel rules or foreign rules.
		if rulesOK {
			for _, p := range c.nebulaDirectTCPPorts() {
				for _, spec := range tcpPortBypassRules(p) {
					if hasRuleMatching(v4Rules, func(ru netlinkx.Rule) bool { return sameTCPRule(ru, spec) }) {
						ruleDelBestEffort(snl, spec)
					}
				}
			}
		}
		if dev := c.nebDev(); snl.RouteSyncOwnedCIDRDev != nil && dev != "" && dev != "lo" {
			if err := snl.RouteSyncOwnedCIDRDev(nil, dev); err != nil {
				logger().Warn("T5b/disable: route sync pod_cidr cleanup failed", "error", err)
			}
		}
		if snl.RouteFlushTable != nil {
			if err := snl.RouteFlushTable(pubID); err != nil {
				logger().Warn("T5b/disable: route flush pub table failed", "table", pubID, "error", err)
			}
			if err := snl.RouteFlushTable(markID); err != nil {
				logger().Warn("T5b/disable: route flush marker table failed", "table", markID, "error", err)
			}
		}
	}); err != nil {
		logger().Warn("T5b/disable: netlink route session open failed", "error", err)
	}
}

func (c *cyc) ensureIptablesMangle(chain string, matchAndTarget ...string) {
	checkArgs := append([]string{"-w", "5", "-t", "mangle", "-C", chain}, matchAndTarget...)
	if _, err := c.r.run(c.ctx, "iptables", checkArgs...); err != nil {
		addArgs := append([]string{"-w", "5", "-t", "mangle", "-A", chain}, matchAndTarget...)
		if _, aerr := c.r.run(c.ctx, "iptables", addArgs...); aerr != nil {
			logger().Warn("T5b: iptables mangle append failed",
				"chain", chain, "error", aerr)
		}
	}
}

func (c *cyc) ensureTCPMSSClamp(chain, iface string) {
	c.ensureIptablesMangle(chain, "-o", iface, "-p", "tcp",
		"--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
}

func (c *cyc) deleteIptablesMangle(chain string, matchAndTarget ...string) {
	checkArgs := append([]string{"-w", "5", "-t", "mangle", "-C", chain}, matchAndTarget...)
	if _, err := c.r.run(c.ctx, "iptables", checkArgs...); err != nil {
		return // absent (or uncheckable) — nothing to remove
	}
	delArgs := append([]string{"-w", "5", "-t", "mangle", "-D", chain}, matchAndTarget...)
	if _, derr := c.r.run(c.ctx, "iptables", delArgs...); derr != nil {
		logger().Warn("T5b/disable: iptables mangle delete failed",
			"chain", chain, "error", derr)
	}
}

func (c *cyc) deleteTCPMSSClamp(chain, iface string) {
	if iface == "" || iface == "lo" {
		return
	}
	c.deleteIptablesMangle(chain, "-o", iface, "-p", "tcp",
		"--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
}

// sweepDisabledNebulaTCPMSS removes TCPMSS clamps strictly for the Nebula
// device dev; it never deletes cilium_wg0 or liqo+ clamps owned outside Nebula
// (especially on non-Nebula clusters where !t.Found).
func (c *cyc) sweepDisabledNebulaTCPMSS(dev string) {
	if dev == "" || dev == "lo" {
		return
	}
	for _, chain := range []string{"POSTROUTING", "FORWARD"} {
		c.deleteTCPMSSClamp(chain, dev)
	}
}

const nebnatNFTPath = "/etc/nebula-nebnat.nft"

func (c *cyc) convergeNebnatNFT(dev, pubIP, mkIP, mb string) {
	r, ctx := c.r, c.ctx
	relays := c.t.RelayMap[c.t.MeshName]
	if len(relays) > 0 {
		if err := r.sysctlWriter().Write(ctx, "/proc/sys/net/ipv4/ip_forward", "1"); err != nil {
			logger().Warn("T5b: failed to enable ip_forward for nebula relays", "error", err)
		}
	}
	if _, err := r.run(ctx, "nft", "add", "table", "ip", "nebnat"); err != nil {
		logger().Warn("T5b: nft add table ip nebnat failed", "error", err)
		return
	}
	if _, err := r.run(ctx, "nft", "add", "chain", "ip", "nebnat", "post",
		"{ type nat hook postrouting priority srcnat - 11; }"); err != nil {
		logger().Warn("T5b: nft add chain ip nebnat post failed", "error", err)
		return
	}
	out, err := r.run(ctx, "nft", "-a", "list", "chain", "ip", "nebnat", "post")
	if err != nil {
		logger().Warn("T5b: nft list nebnat post failed — skipping nebnat converge", "error", err)
		return
	}

	relayIPs := make([]string, 0, len(relays))
	for _, e := range relays {
		relayIPs = append(relayIPs, e.IP)
	}
	want := desiredNebnatRules(dev, pubIP, mkIP, mb, relayIPs, c.t.PodCIDR)
	got := parseNebnatChainRules(out)
	if slices.Equal(got, want) {
		return
	}

	ruleset := renderNebnatRuleset(want)
	if _, ok := c.checkedDeploy(nebnatNFTPath, []byte(ruleset), 0o644,
		"T5b: nebnat ruleset failed nft -c — nebnat not applied", "nft", "-c", "-f"); !ok {
		return
	}
	if _, err := r.run(ctx, "nft", "-f", nebnatNFTPath); err != nil {
		logger().Warn("T5b: nft apply nebnat ruleset failed", "path", nebnatNFTPath, "error", err)
	}
}

func desiredNebnatRules(dev, pubIP, mkIP, mb string, relayIPs []string, selfPodCIDR ...string) []string {
	rules := make([]string, 0, 4+2*len(relayIPs))
	// Relay saddr bypasses and marker/pod_cidr saddr return run BEFORE SNAT rules.
	for _, ip := range relayIPs {
		rules = append(rules, fmt.Sprintf(`oifname %q ip saddr %s return`, dev, ip))
	}
	rules = append(rules, fmt.Sprintf(`oifname %q ip saddr %s.0/24 return`, dev, mb))
	for _, pc := range selfPodCIDR {
		if pc != "" {
			rules = append(rules, fmt.Sprintf(`oifname %q ip saddr %s return`, dev, pc))
		}
	}
	// Marker subnet daddr SNAT precedes catch-all oifname SNAT so marker traffic keeps mkIP.
	rules = append(rules, fmt.Sprintf(`oifname %q ip daddr %s.0/24 snat to %s`, dev, mb, mkIP))
	rules = append(rules, fmt.Sprintf(`oifname %q snat to %s`, dev, pubIP))
	for _, ip := range relayIPs {
		rules = append(rules, fmt.Sprintf(`oifname != %q ip daddr %s snat to %s`, dev, ip, pubIP))
	}
	return rules
}

func parseNebnatChainRules(out string) []string {
	var rules []string
	for line := range strings.SplitSeq(out, "\n") {
		beforeComment, _, _ := strings.Cut(line, "#")
		clean := strings.Join(strings.Fields(beforeComment), " ")
		if clean == "" || clean == "{" || clean == "}" {
			continue
		}
		if strings.HasPrefix(clean, "table ") ||
			strings.HasPrefix(clean, "chain ") ||
			strings.HasPrefix(clean, "type ") {
			continue
		}
		rules = append(rules, clean)
	}
	return rules
}

func renderNebnatRuleset(rules []string) string {
	var b strings.Builder
	b.WriteString("# Managed by hostconfig — Nebula SNAT rules (table ip nebnat)\n")
	b.WriteString("table ip nebnat {\n")
	b.WriteString("\tchain post {\n")
	b.WriteString("\t\ttype nat hook postrouting priority srcnat - 11; policy accept;\n")
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	b.WriteString("flush chain ip nebnat post\n")
	b.WriteString("table ip nebnat {\n")
	b.WriteString("\tchain post {\n")
	b.WriteString("\t\ttype nat hook postrouting priority srcnat - 11; policy accept;\n")
	for _, ru := range rules {
		b.WriteString("\t\t")
		b.WriteString(ru)
		b.WriteString("\n")
	}
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String()
}

func hasLiqoInterface(sysClassNet string) bool {
	entries, err := os.ReadDir(sysClassNet)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "liqo") {
			return true
		}
	}
	return false
}

func linkExists(nl *NebulaNetlink, name string) bool {
	if nl == nil || nl.LinkExists == nil {
		return false
	}
	ok, err := nl.LinkExists(name)
	return err == nil && ok
}

func parseRouteTableID(s string) (int, bool) {
	v, err := strconv.Atoi(s)
	return v, err == nil && !netlinkx.IsReservedRouteTable(v)
}

func newIPv4Rule(prio, table int) netlinkx.Rule {
	ru := *netlinkx.NewRule()
	ru.Family = unix.AF_INET
	ru.Priority = prio
	ru.Table = table
	return ru
}

func tcpPortBypassRules(portStr string) []netlinkx.Rule {
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil
	}
	u16 := uint16(p)
	d := newIPv4Rule(1499, unix.RT_TABLE_MAIN)
	d.IPProto = unix.IPPROTO_TCP
	d.Dport = netlinkx.NewRulePortRange(u16, u16)
	s := newIPv4Rule(1499, unix.RT_TABLE_MAIN)
	s.IPProto = unix.IPPROTO_TCP
	s.Sport = netlinkx.NewRulePortRange(u16, u16)
	return []netlinkx.Rule{d, s}
}

func ensureDstRule(nl *NebulaNetlink, existing []netlinkx.Rule, prio int, cidrOrIP string, table int) {
	dst := parseIPv4Net(cidrOrIP)
	if dst == nil {
		return
	}
	if hasRuleMatching(existing, func(ru netlinkx.Rule) bool {
		return ru.Table == table && sameIPNet(ru.Dst, dst) && (prio == 0 || ru.Priority == prio)
	}) {
		return
	}
	ru := newIPv4Rule(prio, table)
	ru.Dst = dst
	ruleAddBestEffort(nl, ru)
}

func ruleAddBestEffort(nl *NebulaNetlink, ru netlinkx.Rule) {
	if nl != nil && nl.RuleAdd != nil {
		if err := nl.RuleAdd(ru); err != nil {
			logger().Warn("T5b: netlink rule add failed",
				"pref", ru.Priority, "table", ru.Table, "error", err)
		}
	}
}

func ruleDelBestEffort(nl *NebulaNetlink, ru netlinkx.Rule) {
	if nl != nil && nl.RuleDel != nil {
		if err := nl.RuleDel(ru); err != nil {
			logger().Warn("T5b: netlink rule del failed",
				"pref", ru.Priority, "table", ru.Table, "error", err)
		}
	}
}

func hasRuleMatching(rules []netlinkx.Rule, pred func(netlinkx.Rule) bool) bool {
	for _, ru := range rules {
		if pred(ru) {
			return true
		}
	}
	return false
}

func sameTCPRule(a, b netlinkx.Rule) bool {
	if a.Family != b.Family || a.Priority != b.Priority || a.Table != b.Table || a.IPProto != b.IPProto {
		return false
	}
	samePort := func(x, y *netlinkx.RulePortRange) bool {
		if x == nil || y == nil {
			return x == nil && y == nil
		}
		return x.Start == y.Start && x.End == y.End
	}
	return samePort(a.Dport, b.Dport) && samePort(a.Sport, b.Sport)
}

func parseIPv4Net(s string) *net.IPNet {
	if _, n, err := net.ParseCIDR(s); err == nil {
		return n
	}
	if ip := net.ParseIP(s).To4(); ip != nil {
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}
	}
	return nil
}

func sameIPNet(a, b *net.IPNet) bool {
	return a != nil && b != nil && a.IP.Equal(b.IP) && bytes.Equal(a.Mask, b.Mask)
}

func port(c *cyc) string {
	return c.t.Vars.StrDef("interdc_nebula_port", "45670")
}

var k0sNodeIPRe = regexp.MustCompile(`--node-ip=([0-9.]+)`)

// nodeIP: --node-ip from k0sworker unit, else marker for hubs.
func nodeIP(c *cyc) string {
	b, _ := os.ReadFile(c.r.hp("/etc/systemd/system/k0sworker.service"))
	if m := k0sNodeIPRe.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return c.t.Markers[c.t.MeshName]
}

// hairpinVia resolves the gateway IP for tgt with mark 0x1000 via
// netlink first (when wired) and falls back to `ip -o route get`.
func (c *cyc) hairpinVia(nl *NebulaNetlink, tgt string) (string, bool) {
	fn := c.r.cfg.RouteGetViaFn
	if nl != nil && nl.RouteGetVia != nil {
		fn = nl.RouteGetVia
	}
	if fn != nil {
		if dst := net.ParseIP(tgt); dst != nil {
			gw, err := fn(dst, 0x1000)
			if err == nil {
				if gw == nil {
					return "", false
				}
				return gw.String(), true
			}
			logger().Debug("T5b/hub: netlink route get failed — falling back to ip CLI",
				"target", tgt, "error", err)
		}
	}
	out, err := c.r.run(c.ctx, "ip", "-o", "route", "get", tgt, "mark", "0x1000")
	if err != nil {
		logger().Debug("T5b/hub: hairpin probe failed — skipping target",
			"target", tgt, "error", err)
		return "", false
	}
	m := hairpinViaRe.FindStringSubmatch(out)
	if m == nil {
		return "", false
	}
	return m[1], true
}
