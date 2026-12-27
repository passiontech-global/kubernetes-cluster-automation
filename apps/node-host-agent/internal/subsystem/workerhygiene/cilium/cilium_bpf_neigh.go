// cilium_bpf_neigh.go — W17-P1-5 L1 host neighbor table guard for Cilium
// nodes: upstream Cilium has no `cilium-dbg bpf neigh` subcommand, so this
// check inspects the authoritative host kernel neighbor table directly via
// `netlink.NeighList` (zero container execs, strictly excluding `lo`,
// `NTF_SELF`, loopback, unspecified, and link-local entries) to surface
// persistent `NUD_FAILED` nexthop entries in observe-only mode.
//
// Preserves CheckCiliumBPFNeigh name, dispatch ordering, metric surface,
// and exported helpers without 2m broken-CLI fork spam.
package cilium

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	bpfNeighObserveStreak  = 2
	bpfNeighEventCooldown  = 30 * time.Minute
	bpfNeighSuspectCadence = 15 * time.Minute
	bpfNeighEventReason    = "CiliumBPFNeighStaleMAC"
)

// BPFNeighEntry represents one parsed neighbor table entry.
type BPFNeighEntry struct {
	IP  netip.Addr
	MAC string
}

// CiliumBPFNeighCheck observes persistent kernel NUD_FAILED neighbor entries
// on Cilium worker nodes via netlink (observe-only; does not invoke the
// nonexistent `cilium-dbg bpf neigh` CLI).
type CiliumBPFNeighCheck struct {
	d       *wdeps.Deps
	streaks map[netip.Addr]int
}

// Name returns the check label / WD_SIG key.
func (c *CiliumBPFNeighCheck) Name() string { return wdeps.CheckCiliumBPFNeigh }

// Run executes one cilium-bpf-neigh check cycle.
func (c *CiliumBPFNeighCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCiliumBPFNeigh) {
		return
	}
	if ctx.Err() != nil {
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "abort")
		return
	}
	c.d.State.PruneExpiredBudgets("last-cilium-bpf-neigh-event-", bpfNeighEventCooldown)
	c.d.State.PruneExpiredBudgets("last-suspect-cilium-bpf-neigh-", bpfNeighSuspectCadence)

	tasks, reachable := ciliumAgentTasks(c.d, e)
	if !reachable {
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "abort")
		return
	}
	if len(tasks) == 0 {
		clear(c.streaks)
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "ok")
		return
	}
	if c.d.Cfg.Seams.Host.HostNeighListFn == nil {
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "abort")
		return
	}

	kernelNeighs, ifaceByIdx, err := c.d.Cfg.Seams.Host.HostNeighListFn(1)
	if err != nil {
		c.d.State.SuspectLog(wdeps.CheckCiliumBPFNeigh+"-netlink-err",
			fmt.Sprintf("suspect: cilium-bpf-neigh netlink.NeighList failed: %v", err),
			bpfNeighSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "abort")
		return
	}

	failed := KernelFailedNeighbors(kernelNeighs, ifaceByIdx)
	if c.streaks == nil {
		c.streaks = make(map[netip.Addr]int)
	}
	failedNow := make(map[netip.Addr]string, len(failed))
	var observeList []netip.Addr
	for _, fn := range failed {
		failedNow[fn.IP] = fn.Iface
		c.streaks[fn.IP]++
		if c.streaks[fn.IP] >= bpfNeighObserveStreak {
			observeList = append(observeList, fn.IP)
		}
	}
	for ip := range c.streaks {
		if _, ok := failedNow[ip]; !ok {
			delete(c.streaks, ip)
		}
	}

	if len(failedNow) == 0 {
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "ok")
		return
	}
	if len(observeList) == 0 {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: cilium-bpf-neigh NUD_FAILED on %d neighbor(s) (1/%d)",
			len(failedNow), bpfNeighObserveStreak))
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "ok")
		return
	}

	now := c.d.Cfg.Seams.Host.Clock.Now()
	for _, ip := range observeList {
		msg := fmt.Sprintf("Kernel neighbor NUD_FAILED for %s on %s (streak=%d)",
			ip, failedNow[ip], c.streaks[ip])
		c.d.State.SuspectLog(wdeps.CheckCiliumBPFNeigh+"-"+ip.String(), "suspect: "+msg, bpfNeighSuspectCadence)
		c.d.Actions.WithLabelValues(wdeps.CheckCiliumBPFNeigh, "detect").Inc()
		if c.d.Cfg.Client != nil {
			budgetKey := "last-cilium-bpf-neigh-event-" + sanitizeBudgetToken(ip.String())
			if c.d.State.RateTrySpend(budgetKey, bpfNeighEventCooldown) {
				_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
					Name:      fmt.Sprintf("%s.cilium-bpf-neigh.%s.%x", c.d.Cfg.NodeName, sanitizeEventToken(ip.String()), now.UnixNano()),
					Namespace: c.d.Cfg.Host.EventNamespace,
					Reason:    bpfNeighEventReason,
					Note:      msg,
					When:      now,
					Regarding: corev1.ObjectReference{
						APIVersion: "v1",
						Kind:       "Node",
						Name:       c.d.Cfg.NodeName,
					},
					Owner: "node " + c.d.Cfg.NodeName,
				})
			}
		}
	}

	c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "ok")
}

// KernelFailedNeighbor describes one non-loopback neighbor stuck in NUD_FAILED.
type KernelFailedNeighbor struct {
	IP    netip.Addr
	Iface string
}

// KernelFailedNeighbors extracts sorted non-loopback, non-link-local, non-self
// neighbor entries in NUD_FAILED state (ignoring nil/unknown interface maps and
// `lo`, and skipping any IP that also has an authoritative NUD_REACHABLE entry).
func KernelFailedNeighbors(neighs []netlink.Neigh, ifaceByIdx map[int]string) []KernelFailedNeighbor {
	if ifaceByIdx == nil {
		return nil
	}
	reachable := KernelReachableMACs(neighs, ifaceByIdx)
	seen := make(map[netip.Addr]bool)
	var out []KernelFailedNeighbor
	for i := range neighs {
		n := &neighs[i]
		if n.LinkIndex <= 0 {
			continue
		}
		ifaceName, ok := ifaceByIdx[n.LinkIndex]
		if !ok || ifaceName == "lo" {
			continue
		}
		if n.Flags&netlink.NTF_SELF != 0 {
			continue
		}
		if n.State&netlink.NUD_FAILED == 0 {
			continue
		}
		addr, ok := netip.AddrFromSlice(n.IP)
		if !ok || !addr.IsValid() {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() ||
			addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			continue
		}
		if _, isReachable := reachable[addr]; isReachable {
			continue
		}
		if seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, KernelFailedNeighbor{IP: addr, Iface: ifaceName})
	}
	slices.SortFunc(out, func(a, b KernelFailedNeighbor) int { return a.IP.Compare(b.IP) })
	return out
}

// BPFNeighMismatch describes one nexthop IP whose Cilium eBPF neighbor MAC
// disagrees with the kernel's NUD_REACHABLE neighbor table.
type BPFNeighMismatch struct {
	IP        netip.Addr
	BPFMAC    string
	KernelMAC string
}

// ParseCiliumBPFNeighList parses `cilium-dbg bpf neigh list` table output.
func ParseCiliumBPFNeighList(out string) ([]BPFNeighEntry, bool) {
	var entries []BPFNeighEntry
	sawStructure := false
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		upper0 := strings.ToUpper(fields[0])
		if upper0 == "IP" {
			sawStructure = true
			continue
		}
		ipStr := fields[0]
		if zoneIdx := strings.IndexByte(ipStr, '%'); zoneIdx >= 0 {
			ipStr = ipStr[:zoneIdx]
		}
		addr, err := netip.ParseAddr(ipStr)
		if err != nil || !addr.IsValid() {
			continue
		}
		addr = addr.Unmap()
		sawStructure = true
		if addr.IsLoopback() || addr.IsUnspecified() ||
			addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			continue
		}

		mac, merr := net.ParseMAC(fields[1])
		if merr != nil || isZeroMAC(mac) {
			continue
		}
		entries = append(entries, BPFNeighEntry{
			IP:  addr,
			MAC: strings.ToLower(mac.String()),
		})
	}
	return entries, sawStructure
}

// KernelReachableMACs extracts authoritative NUD_REACHABLE neighbor MACs from
// netlink.Neigh entries, strictly ignoring nil/unknown interface maps, `lo`,
// invalid link indexes, self entries, non-NUD_REACHABLE entries, loopback/
// unspecified/link-local IPs, multi-NIC conflicting MACs, and zero MACs.
func KernelReachableMACs(neighs []netlink.Neigh, ifaceByIdx map[int]string) map[netip.Addr]string {
	out := make(map[netip.Addr]string)
	if ifaceByIdx == nil {
		return out
	}
	ambiguous := make(map[netip.Addr]bool)
	for i := range neighs {
		n := &neighs[i]
		if n.LinkIndex <= 0 {
			continue
		}
		ifaceName, ok := ifaceByIdx[n.LinkIndex]
		if !ok || ifaceName == "lo" {
			continue
		}
		if n.Flags&netlink.NTF_SELF != 0 {
			continue
		}
		if n.State&netlink.NUD_REACHABLE == 0 {
			continue
		}
		addr, ok := netip.AddrFromSlice(n.IP)
		if !ok || !addr.IsValid() {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() ||
			addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			continue
		}
		if len(n.HardwareAddr) == 0 || isZeroMAC(n.HardwareAddr) {
			continue
		}
		mac := strings.ToLower(n.HardwareAddr.String())
		if ambiguous[addr] {
			continue
		}
		if prev, exists := out[addr]; exists && prev != mac {
			delete(out, addr)
			ambiguous[addr] = true
			continue
		}
		out[addr] = mac
	}
	return out
}

// DiffBPFNeighAgainstKernel returns sorted mismatches where Cilium's eBPF
// neighbor table holds a MAC different from the kernel NUD_REACHABLE MAC.
func DiffBPFNeighAgainstKernel(bpfEntries []BPFNeighEntry, kernelMACs map[netip.Addr]string) []BPFNeighMismatch {
	var out []BPFNeighMismatch
	seen := make(map[netip.Addr]bool)
	for _, entry := range bpfEntries {
		if entry.IP.IsLinkLocalUnicast() || entry.IP.IsLinkLocalMulticast() {
			continue
		}
		if seen[entry.IP] {
			continue
		}
		seen[entry.IP] = true
		kmac, ok := kernelMACs[entry.IP]
		if !ok || kmac == "" || entry.MAC == kmac {
			continue
		}
		out = append(out, BPFNeighMismatch{
			IP:        entry.IP,
			BPFMAC:    entry.MAC,
			KernelMAC: kmac,
		})
	}
	slices.SortFunc(out, func(a, b BPFNeighMismatch) int { return a.IP.Compare(b.IP) })
	return out
}

func isZeroMAC(hw net.HardwareAddr) bool {
	if len(hw) == 0 {
		return true
	}
	for _, b := range hw {
		if b != 0 {
			return false
		}
	}
	return true
}

func sanitizeBudgetToken(s string) string {
	return strings.NewReplacer(":", "_", "/", "_", ".", "_").Replace(s)
}

// sanitizeEventToken converts an IP/token into an RFC-1123-safe label segment
// (lowercase alphanumeric + single hyphens, no leading/trailing hyphens) so
// Kubernetes apiservers never reject Event metadata.name with HTTP 422.
func sanitizeEventToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	b.Grow(len(s))
	prevDash := false
	for i := range len(s) {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			b.WriteByte(ch)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "unknown"
	}
	return res
}
