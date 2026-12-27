// ipv6_blackhole.go — Wave 3 (#12) dual-stack / IPv6 egress & ICMPv6
// Packet-Too-Big (Type 2) / NDP (Types 133-136) drop audit.
// Strictly observe-only: never modifies host firewall rules.
package nethealth

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultIPv6AuditInterval = 5 * time.Minute
	ipv6ReasonPTBDrop        = "icmpv6_ptb_drop"
	ipv6ReasonNDPDrop        = "icmpv6_ndp_drop"
	ipv6ReasonEgressProbe    = "egress_probe_fail"
)

// hasGlobalIPv6FromProc reads Linux /proc/<pid>/net/if_inet6 and reports
// whether any interface carries a scope-global (0x00) non-loopback IPv6 address.
// Each line has format: <32-hex-addr> <ifidx> <plen> <scope> <flags> <ifname>.
func hasGlobalIPv6FromProc(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		if fields[5] == "lo" {
			continue
		}
		scope, err := strconv.ParseUint(fields[3], 16, 8)
		if err != nil || scope != 0x00 {
			continue // 0x00 == RT_SCOPE_UNIVERSE (global); skip link-local 0x20 / host 0x10
		}
		return true
	}
	return false
}

// analyzeIPv6FirewallRules inspects `nft list ruleset` and/or `ip6tables-save`
// output for chains that explicitly drop/reject ICMPv6 Type 2 (Packet Too Big)
// or NDP Types 133-136 without a prior explicit accept rule in the same chain.
// Pure helper for deterministic realistic-fixture unit tests.
func analyzeIPv6FirewallRules(nftOut, ip6tablesOut string) (ptbDropped, ndpDropped bool) {
	if nftOut != "" {
		p, d := analyzeNFTIPv6Rules(nftOut)
		ptbDropped = ptbDropped || p
		ndpDropped = ndpDropped || d
	}
	if ip6tablesOut != "" {
		p, d := analyzeIP6TablesRules(ip6tablesOut)
		ptbDropped = ptbDropped || p
		ndpDropped = ndpDropped || d
	}
	return ptbDropped, ndpDropped
}

func analyzeNFTIPv6Rules(ruleset string) (ptbDropped, ndpDropped bool) {
	inIPv6Table := false
	inChain := false
	chainAcceptPTB := false
	chainAcceptNDP := false
	chainDropAllICMPv6 := false

	flushChain := func() {
		if inChain && chainDropAllICMPv6 {
			if !chainAcceptPTB {
				ptbDropped = true
			}
			if !chainAcceptNDP {
				ndpDropped = true
			}
		}
		inChain = false
		chainAcceptPTB = false
		chainAcceptNDP = false
		chainDropAllICMPv6 = false
	}

	for raw := range strings.SplitSeq(ruleset, "\n") {
		line := strings.TrimSpace(raw)
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "table ") {
			flushChain()
			fields := strings.Fields(lower)
			inIPv6Table = len(fields) >= 2 && (fields[1] == "ip6" || fields[1] == "inet")
			continue
		}
		if !inIPv6Table {
			continue
		}
		if strings.HasPrefix(lower, "chain ") {
			flushChain()
			inChain = true
			continue
		}
		if line == "}" && inChain {
			flushChain()
			continue
		}
		if !inChain {
			continue
		}
		if !strings.Contains(lower, "icmpv6") && !strings.Contains(lower, "ip6 nexthdr ipv6-icmp") {
			continue
		}
		isAccept := strings.Contains(lower, " accept")
		isDrop := strings.Contains(lower, " drop") || strings.Contains(lower, " reject")
		mentionsPTB := strings.Contains(lower, "packet-too-big") ||
			strings.Contains(lower, "icmpv6 type 2") ||
			strings.Contains(lower, "{ 2,") || strings.Contains(lower, ", 2,") || strings.Contains(lower, ", 2 }")
		mentionsNDP := strings.Contains(lower, "nd-router-") ||
			strings.Contains(lower, "nd-neighbor-") ||
			strings.Contains(lower, "133-136") ||
			strings.Contains(lower, "133") || strings.Contains(lower, "134") ||
			strings.Contains(lower, "135") || strings.Contains(lower, "136")
		isBlanketICMPv6 := !strings.Contains(lower, "icmpv6 type") &&
			(strings.Contains(lower, "ip6 nexthdr ipv6-icmp") || strings.Contains(lower, "meta l4proto ipv6-icmp"))

		if isAccept {
			if isBlanketICMPv6 || mentionsPTB {
				chainAcceptPTB = true
			}
			if isBlanketICMPv6 || mentionsNDP {
				chainAcceptNDP = true
			}
		}
		if isDrop {
			if mentionsPTB && !chainAcceptPTB {
				ptbDropped = true
			}
			if mentionsNDP && !chainAcceptNDP {
				ndpDropped = true
			}
			if isBlanketICMPv6 {
				chainDropAllICMPv6 = true
			}
		}
	}
	flushChain()
	return ptbDropped, ndpDropped
}

func analyzeIP6TablesRules(saveOut string) (ptbDropped, ndpDropped bool) {
	acceptedPTB := map[string]bool{}
	acceptedNDP := map[string]bool{}

	for raw := range strings.SplitSeq(saveOut, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "-A ") {
			continue
		}
		lower := strings.ToLower(line)
		if !strings.Contains(lower, "icmpv6") && !strings.Contains(lower, "ipv6-icmp") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		chain := fields[1]
		isAccept := strings.Contains(lower, " -j accept")
		isDrop := strings.Contains(lower, " -j drop") || strings.Contains(lower, " -j reject")
		hasType := strings.Contains(lower, "--icmpv6-type")
		mentionsPTB := strings.Contains(lower, "--icmpv6-type 2") || strings.Contains(lower, "packet-too-big")
		mentionsNDP := strings.Contains(lower, "--icmpv6-type 133") ||
			strings.Contains(lower, "--icmpv6-type 134") ||
			strings.Contains(lower, "--icmpv6-type 135") ||
			strings.Contains(lower, "--icmpv6-type 136") ||
			strings.Contains(lower, "router-solicitation") ||
			strings.Contains(lower, "router-advertisement") ||
			strings.Contains(lower, "neighbour-solicitation") ||
			strings.Contains(lower, "neighbour-advertisement") ||
			strings.Contains(lower, "neighbor-solicitation") ||
			strings.Contains(lower, "neighbor-advertisement")

		if isAccept {
			if !hasType || mentionsPTB {
				acceptedPTB[chain] = true
			}
			if !hasType || mentionsNDP {
				acceptedNDP[chain] = true
			}
		}
		if isDrop {
			if (!hasType || mentionsPTB) && !acceptedPTB[chain] {
				ptbDropped = true
			}
			if (!hasType || mentionsNDP) && !acceptedNDP[chain] {
				ndpDropped = true
			}
		}
	}
	return ptbDropped, ndpDropped
}

func (n *NetHealth) hasGlobalIPv6() bool {
	if n.cfg.hasGlobalIPv6Fn != nil {
		return n.cfg.hasGlobalIPv6Fn()
	}
	return hasGlobalIPv6FromProc(n.cfg.ifInet6File)
}

func (n *NetHealth) checkIPv6Blackhole(ctx context.Context) {
	if !n.hasGlobalIPv6() {
		n.ipv6Blackhole.WithLabelValues(ipv6ReasonPTBDrop).Set(0)
		n.ipv6Blackhole.WithLabelValues(ipv6ReasonNDPDrop).Set(0)
		n.ipv6Blackhole.WithLabelValues(ipv6ReasonEgressProbe).Set(0)
		n.cycles.WithLabelValues(checkIPv6Blackhole, "ok").Inc()
		return
	}

	now := n.cfg.Clock.Now()
	if !n.ipv6LastAudit.IsZero() && now.Sub(n.ipv6LastAudit) < n.cfg.ipv6AuditInterval {
		n.cycles.WithLabelValues(checkIPv6Blackhole, "ok").Inc()
		return
	}
	n.ipv6LastAudit = now

	nftOut, _ := n.cfg.runHostCmd(ctx, []string{"nft", "list", "ruleset"})
	ip6Out, _ := n.cfg.runHostCmd(ctx, []string{"ip6tables-save"})
	ptbDropped, ndpDropped := analyzeIPv6FirewallRules(nftOut, ip6Out)

	egressFail := false
	if spec := strings.TrimSpace(n.cfg.ipv6ProbeTarget); spec != "" {
		v4Target, v6Target, ok := strings.Cut(spec, ",")
		if ok {
			v4Host, v4Port, err4 := net.SplitHostPort(strings.TrimSpace(v4Target))
			v6Host, v6Port, err6 := net.SplitHostPort(strings.TrimSpace(v6Target))
			if err4 == nil && err6 == nil {
				v4OK := n.cfg.tcpProbe(ctx, v4Host, v4Port, 3*time.Second) == nil
				v6OK := n.cfg.tcpProbe(ctx, v6Host, v6Port, 3*time.Second) == nil
				if v4OK && !v6OK {
					egressFail = true
				}
			}
		}
	}

	setBoolGauge := func(reason string, bad bool) {
		if bad {
			n.ipv6Blackhole.WithLabelValues(reason).Set(1)
		} else {
			n.ipv6Blackhole.WithLabelValues(reason).Set(0)
		}
	}
	setBoolGauge(ipv6ReasonPTBDrop, ptbDropped)
	setBoolGauge(ipv6ReasonNDPDrop, ndpDropped)
	setBoolGauge(ipv6ReasonEgressProbe, egressFail)

	if ptbDropped || ndpDropped || egressFail {
		logger().Warn("ipv6-blackhole: dual-stack IPv6 path hazard detected (observe-only)",
			"event", "IPv6PathBlackholeDetected",
			"ptb_dropped", ptbDropped,
			"ndp_dropped", ndpDropped,
			"egress_probe_fail", egressFail)
		n.state.AppendLogWarn(fmt.Sprintf(
			"ipv6-blackhole: IPv6PathBlackholeDetected ptb_dropped=%t ndp_dropped=%t egress_fail=%t",
			ptbDropped, ndpDropped, egressFail))
	}
	n.cycles.WithLabelValues(checkIPv6Blackhole, "ok").Inc()
}
