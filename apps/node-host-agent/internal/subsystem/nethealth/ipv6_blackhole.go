// ipv6_blackhole.go — Wave 3 (#12) dual-stack / IPv6 egress & ICMPv6
// Packet-Too-Big (Type 2) / NDP (Types 133-136) drop audit.
// Strictly observe-only: never modifies host firewall rules.
package nethealth

import (
	"context"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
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

var (
	reNFTComment    = regexp.MustCompile(`\bcomment\s+"[^"]*"`)
	reNFTCounter    = regexp.MustCompile(`\bcounter(?:\s+packets\s+\d+\s+bytes\s+\d+)?\b`)
	reNFTRejectWith = regexp.MustCompile(`\breject\s+with\b.*`)
)

const (
	icmpv6MaskPTB uint8 = 1 << iota // Type 2 (Packet Too Big)
	icmpv6MaskRS                    // Type 133 (Router Solicitation)
	icmpv6MaskRA                    // Type 134 (Router Advertisement)
	icmpv6MaskNS                    // Type 135 (Neighbor Solicitation)
	icmpv6MaskNA                    // Type 136 (Neighbor Advertisement)

	icmpv6MaskNDP = icmpv6MaskRS | icmpv6MaskRA | icmpv6MaskNS | icmpv6MaskNA
	icmpv6MaskAll = icmpv6MaskPTB | icmpv6MaskNDP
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

func stripNFTNoise(lower string) string {
	cleaned := reNFTComment.ReplaceAllString(lower, " ")
	if idx := strings.IndexByte(cleaned, '#'); idx >= 0 {
		cleaned = cleaned[:idx]
	}
	return reNFTCounter.ReplaceAllString(cleaned, " ")
}

// extractNFTICMPv6Types extracts the type tokens from an `icmpv6 type ...`
// match expression in a cleaned lowercase nft rule. Returns (tokens, hasType, negated).
func extractNFTICMPv6Types(cleaned string) (tokens []string, hasType bool, negated bool) {
	const needle = "icmpv6 type "
	idx := strings.Index(cleaned, needle)
	if idx < 0 {
		return nil, false, false
	}
	rest := strings.TrimSpace(cleaned[idx+len(needle):])
	if strings.HasPrefix(rest, "!=") {
		negated = true
		rest = strings.TrimSpace(rest[2:])
	}
	if strings.HasPrefix(rest, "{") {
		end := strings.IndexByte(rest, '}')
		if end < 0 {
			return nil, true, negated
		}
		inside := rest[1:end]
		for tok := range strings.FieldsFuncSeq(inside, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		}) {
			if tok != "" {
				tokens = append(tokens, tok)
			}
		}
		return tokens, true, negated
	}
	fields := strings.Fields(rest)
	if len(fields) > 0 {
		tokens = []string{strings.TrimRight(fields[0], ",;")}
	}
	return tokens, true, negated
}

func icmpv6TokenMask(tok string) uint8 {
	switch tok {
	case "packet-too-big", "2":
		return icmpv6MaskPTB
	case "nd-router-solicit", "router-solicitation", "133":
		return icmpv6MaskRS
	case "nd-router-advert", "router-advertisement", "134":
		return icmpv6MaskRA
	case "nd-neighbor-solicit", "neighbour-solicitation", "neighbor-solicitation", "135":
		return icmpv6MaskNS
	case "nd-neighbor-advert", "neighbour-advertisement", "neighbor-advertisement", "136":
		return icmpv6MaskNA
	}
	loStr, hiStr, ok := strings.Cut(tok, "-")
	if !ok {
		return 0
	}
	lo, err1 := strconv.Atoi(loStr)
	hi, err2 := strconv.Atoi(hiStr)
	if err1 != nil || err2 != nil || lo > hi {
		return 0
	}
	var m uint8
	if lo <= 2 && 2 <= hi {
		m |= icmpv6MaskPTB
	}
	if lo <= 133 && 133 <= hi {
		m |= icmpv6MaskRS
	}
	if lo <= 134 && 134 <= hi {
		m |= icmpv6MaskRA
	}
	if lo <= 135 && 135 <= hi {
		m |= icmpv6MaskNS
	}
	if lo <= 136 && 136 <= hi {
		m |= icmpv6MaskNA
	}
	return m
}

func isScopedNFTRule(words []string) bool {
	for _, w := range words {
		switch w {
		case "iif", "iifname", "iiftype", "oif", "oifname", "oiftype", "saddr", "daddr":
			return true
		}
	}
	return false
}

func analyzeNFTIPv6Rules(ruleset string) (ptbDropped, ndpDropped bool) {
	inIPv6Table := false
	inChain := false
	chainBraceDepth := 0
	var chainAcceptMask uint8

	resetChain := func() {
		inChain = false
		chainBraceDepth = 0
		chainAcceptMask = 0
	}

	for raw := range strings.SplitSeq(ruleset, "\n") {
		line := strings.TrimSpace(raw)
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "table ") {
			resetChain()
			fields := strings.Fields(lower)
			inIPv6Table = len(fields) >= 2 && (fields[1] == "ip6" || fields[1] == "inet")
			continue
		}
		if !inIPv6Table {
			continue
		}
		cleaned := stripNFTNoise(lower)
		if strings.HasPrefix(lower, "chain ") {
			resetChain()
			openB := strings.Count(cleaned, "{")
			closeB := strings.Count(cleaned, "}")
			if openB > 0 {
				chainBraceDepth = openB - closeB
				inChain = chainBraceDepth > 0
			} else {
				inChain = true
				chainBraceDepth = 1
			}
			continue
		}
		if !inChain {
			continue
		}
		braceDelta := strings.Count(cleaned, "{") - strings.Count(cleaned, "}")
		if line == "}" {
			chainBraceDepth += braceDelta
			if chainBraceDepth <= 0 {
				resetChain()
			}
			continue
		}
		deferReset := false
		if braceDelta != 0 {
			chainBraceDepth += braceDelta
			if chainBraceDepth <= 0 {
				deferReset = true
			}
		}
		words := strings.Fields(cleaned)
		isAccept := slices.Contains(words, "accept")
		isDrop := slices.Contains(words, "drop") || slices.Contains(words, "reject")
		if !isAccept && !isDrop {
			if deferReset {
				resetChain()
			}
			continue
		}

		// Strip `reject with ...` action arguments before parsing match expressions
		// so `reject with icmpv6 type admin-prohibited` never poisons type matching.
		matchExpr := reNFTRejectWith.ReplaceAllString(cleaned, " ")
		if !strings.Contains(matchExpr, "icmpv6") && !strings.Contains(matchExpr, "ipv6-icmp") {
			if deferReset {
				resetChain()
			}
			continue
		}
		matchWords := strings.Fields(matchExpr)

		typeTokens, hasType, negated := extractNFTICMPv6Types(matchExpr)
		var ruleMask uint8
		if hasType {
			var matched uint8
			for _, tok := range typeTokens {
				matched |= icmpv6TokenMask(tok)
			}
			if negated {
				ruleMask = icmpv6MaskAll &^ matched
			} else {
				ruleMask = matched
			}
		} else if strings.Contains(matchExpr, "ip6 nexthdr ipv6-icmp") || strings.Contains(matchExpr, "meta l4proto ipv6-icmp") {
			ruleMask = icmpv6MaskAll
		}

		if ruleMask != 0 {
			if isAccept && !isScopedNFTRule(matchWords) {
				chainAcceptMask |= ruleMask
			}
			if isDrop {
				uncovered := ruleMask &^ chainAcceptMask
				if uncovered&icmpv6MaskPTB != 0 {
					ptbDropped = true
				}
				if uncovered&icmpv6MaskNDP != 0 {
					ndpDropped = true
				}
			}
		}
		if deferReset {
			resetChain()
		}
	}
	return ptbDropped, ndpDropped
}

func analyzeIP6TablesRules(saveOut string) (ptbDropped, ndpDropped bool) {
	acceptedMask := map[string]uint8{}
	table := "filter"

	for raw := range strings.SplitSeq(saveOut, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "*") {
			if t := strings.ToLower(strings.TrimSpace(line[1:])); t != "" {
				table = t
			}
			continue
		}
		if !strings.HasPrefix(line, "-A ") {
			continue
		}
		cleaned := stripNFTNoise(strings.ToLower(line))
		fields := strings.Fields(cleaned)
		if len(fields) < 2 {
			continue
		}
		chainKey := table + ":" + fields[1]
		isAccept := false
		isDrop := false
		isICMPv6Proto := false
		scoped := false
		hasType := false
		var ruleMask uint8
		for i := 0; i < len(fields); i++ {
			switch fields[i] {
			case "-p", "--protocol":
				negated := i > 0 && fields[i-1] == "!"
				valIdx := i + 1
				if valIdx < len(fields) && fields[valIdx] == "!" {
					negated = true
					valIdx++
				}
				if valIdx < len(fields) {
					if !negated && (fields[valIdx] == "ipv6-icmp" || fields[valIdx] == "icmpv6") {
						isICMPv6Proto = true
					}
					i = valIdx
				}
			case "-i", "--in-interface", "-o", "--out-interface", "-s", "--source", "--src", "-d", "--destination", "--dst":
				scoped = true
			case "-j", "--jump":
				if i+1 < len(fields) {
					switch fields[i+1] {
					case "accept":
						isAccept = true
					case "drop", "reject":
						isDrop = true
					}
					i++
				}
			case "--icmpv6-type":
				negated := i > 0 && fields[i-1] == "!"
				valIdx := i + 1
				if valIdx < len(fields) && fields[valIdx] == "!" {
					negated = true
					valIdx++
				}
				if valIdx < len(fields) {
					hasType = true
					typ, _, _ := strings.Cut(fields[valIdx], "/")
					matched := icmpv6TokenMask(typ)
					if negated {
						ruleMask = icmpv6MaskAll &^ matched
					} else {
						ruleMask = matched
					}
					i = valIdx
				}
			}
		}

		if !isICMPv6Proto {
			continue
		}
		if !hasType {
			ruleMask = icmpv6MaskAll
		}
		if ruleMask == 0 {
			continue
		}
		if isAccept && !scoped {
			acceptedMask[chainKey] |= ruleMask
		}
		if isDrop {
			uncovered := ruleMask &^ acceptedMask[chainKey]
			if uncovered&icmpv6MaskPTB != 0 {
				ptbDropped = true
			}
			if uncovered&icmpv6MaskNDP != 0 {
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

	nftOut, nftErr := n.cfg.runMountCmd(ctx, []string{"nft", "list", "ruleset"})
	ip6Out, ip6Err := n.cfg.runMountCmd(ctx, []string{"ip6tables-save"})
	if nftErr != nil {
		nftOut = ""
	}
	if ip6Err != nil {
		ip6Out = ""
	}
	firewallOK := nftErr == nil || ip6Err == nil
	var ptbDropped, ndpDropped bool
	if firewallOK {
		ptbDropped, ndpDropped = analyzeIPv6FirewallRules(nftOut, ip6Out)
	} else {
		logger().Warn("ipv6-blackhole: both nft and ip6tables-save failed — preserving previous firewall gauges",
			"nft_err", nftErr,
			"ip6tables_err", ip6Err)
	}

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
	if firewallOK {
		setBoolGauge(ipv6ReasonPTBDrop, ptbDropped)
		setBoolGauge(ipv6ReasonNDPDrop, ndpDropped)
	}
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
	if !firewallOK {
		n.cycles.WithLabelValues(checkIPv6Blackhole, "abort").Inc()
		return
	}
	n.cycles.WithLabelValues(checkIPv6Blackhole, "ok").Inc()
}
