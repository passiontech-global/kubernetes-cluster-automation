// orphan_kube_proxy_parse.go — pure parsers and surgical cleanup command
// builders for orphan kube-proxy iptables/nftables/IPVS artifacts.
//
// Invariants:
//   - NEVER flush or delete built-in chains (PREROUTING/INPUT/OUTPUT/POSTROUTING)
//     or Cilium/Nebula/NodeLocalDNS chains or tables.
//   - Remove ONLY exact -j KUBE-* jump rules from non-KUBE-* chains, flush
//     and delete ONLY custom KUBE-* chains in *nat, and delete ONLY nftables
//     tables literally named `ip kube-proxy` or `ip6 kube-proxy`.
package nethealth

import (
	"slices"
	"strings"
)

// IPTablesJumpRule records one exact rule in a non-KUBE-* chain jumping
// into a KUBE-* chain so cleanup can execute `iptables -t nat -D <chain> <args...>`.
type IPTablesJumpRule struct {
	Chain      string
	Target     string
	DeleteArgs []string
}

// IPTablesKubeProxyPlan captures orphan kube-proxy state found in `iptables-save -t nat`.
type IPTablesKubeProxyPlan struct {
	Detected     bool // true iff KUBE-SERVICES or KUBE-NODEPORTS has >=1 rule
	JumpDeletes  []IPTablesJumpRule
	CustomChains []string
}

// NFTKubeProxyTable captures an orphan nftables kube-proxy table (`ip kube-proxy` or `ip6 kube-proxy`).
type NFTKubeProxyTable struct {
	Family string // "ip" or "ip6"
	Name   string // "kube-proxy"
}

// ParseOrphanKubeProxyIPTablesNAT inspects `iptables-save -t nat` output.
// It detects non-empty KUBE-SERVICES or KUBE-NODEPORTS chains and plans surgical
// deletion ONLY of jumps to KUBE-* targets and KUBE-* custom chains inside *nat.
func ParseOrphanKubeProxyIPTablesNAT(dump string) IPTablesKubeProxyPlan {
	var plan IPTablesKubeProxyPlan
	chainsSeen := map[string]bool{}
	inNat := false
	hasNatHeader := false

	for raw := range strings.SplitSeq(dump, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "*") {
			hasNatHeader = true
			inNat = line == "*nat"
			continue
		}
		if line == "COMMIT" {
			inNat = false
			continue
		}
		// Tolerate callers passing single-table rules without explicit *nat header,
		// while rejecting other *filter/*mangle/*raw tables when headers appear.
		if hasNatHeader && !inNat {
			continue
		}

		if strings.HasPrefix(line, ":") {
			fields := strings.Fields(line[1:])
			if len(fields) > 0 && isSafeKubeProxyChain(fields[0]) {
				chainsSeen[fields[0]] = true
			}
			continue
		}

		args := splitIPTablesArgs(line)
		if len(args) < 3 || args[0] != "-A" {
			continue
		}
		chain := args[1]
		rest := args[2:]

		if chain == "KUBE-SERVICES" || chain == "KUBE-NODEPORTS" {
			plan.Detected = true
		}
		if isSafeKubeProxyChain(chain) {
			chainsSeen[chain] = true
			continue
		}

		if target := extractJumpTarget(rest); isSafeKubeProxyChain(target) {
			plan.JumpDeletes = append(plan.JumpDeletes, IPTablesJumpRule{
				Chain:      chain,
				Target:     target,
				DeleteArgs: rest,
			})
			chainsSeen[target] = true
		}
	}

	if !plan.Detected {
		return IPTablesKubeProxyPlan{}
	}
	for ch := range chainsSeen {
		if isSafeKubeProxyChain(ch) {
			plan.CustomChains = append(plan.CustomChains, ch)
		}
	}
	slices.Sort(plan.CustomChains)
	return plan
}

// CleanupCommands renders the surgical argv sequence:
//  1. Remove exact -D <parent> ... -j KUBE-* jump rules from PREROUTING/OUTPUT/POSTROUTING.
//  2. Flush ONLY custom KUBE-* chains.
//  3. Delete ONLY custom KUBE-* chains.
func (p IPTablesKubeProxyPlan) CleanupCommands() [][]string {
	if !p.Detected {
		return nil
	}
	var cmds [][]string
	for _, j := range p.JumpDeletes {
		if j.Chain == "" || !isSafeKubeProxyChain(j.Target) || len(j.DeleteArgs) == 0 {
			continue
		}
		argv := make([]string, 0, 7+len(j.DeleteArgs))
		argv = append(argv, "iptables", "-w", "5", "-t", "nat", "-D", j.Chain)
		argv = append(argv, j.DeleteArgs...)
		cmds = append(cmds, argv)
	}
	for _, ch := range p.CustomChains {
		if !isSafeKubeProxyChain(ch) {
			continue
		}
		cmds = append(cmds, []string{"iptables", "-w", "5", "-t", "nat", "-F", ch})
	}
	for _, ch := range p.CustomChains {
		if !isSafeKubeProxyChain(ch) {
			continue
		}
		cmds = append(cmds, []string{"iptables", "-w", "5", "-t", "nat", "-X", ch})
	}
	return cmds
}

func isSafeKubeProxyChain(name string) bool {
	if !strings.HasPrefix(name, "KUBE-") {
		return false
	}
	switch name {
	case "PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING":
		return false
	}
	return !strings.ContainsAny(name, " \t\r\n")
}

func extractJumpTarget(args []string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-j" || args[i] == "--jump" {
			return args[i+1]
		}
	}
	return ""
}

// splitIPTablesArgs tokenizes an iptables-save rule line preserving quoted
// arguments (such as `--comment "kubernetes service portals"`) as single tokens.
func splitIPTablesArgs(line string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	hasToken := false
	escaped := false

	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			hasToken = true
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			hasToken = true
			continue
		}
		if !inQuote && (c == ' ' || c == '\t') {
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
			continue
		}
		cur.WriteByte(c)
		hasToken = true
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args
}

// ParseOrphanKubeProxyNFTTables parses `nft list tables` output and returns ONLY
// exact `table ip kube-proxy` / `table ip6 kube-proxy` matches.
func ParseOrphanKubeProxyNFTTables(out string) []NFTKubeProxyTable {
	var tables []NFTKubeProxyTable
	seen := map[string]bool{}
	for raw := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(raw))
		if len(fields) < 3 || fields[0] != "table" {
			continue
		}
		family, name := fields[1], fields[2]
		if (family != "ip" && family != "ip6") || name != "kube-proxy" {
			continue
		}
		key := family + "/" + name
		if seen[key] {
			continue
		}
		seen[key] = true
		tables = append(tables, NFTKubeProxyTable{Family: family, Name: name})
	}
	return tables
}
