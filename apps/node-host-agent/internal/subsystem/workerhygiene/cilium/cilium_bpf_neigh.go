// cilium_bpf_neigh.go — W17-P1-5 L1 stale eBPF neighbor MAC blackhole guard:
// parses `cilium-dbg bpf neigh list` nexthop MAC entries and diffs them against
// authoritative kernel `netlink.NeighList` entries (NUD_REACHABLE only, strictly
// excluding `lo`, invalid/zero MACs, and reserved/non-normal entries).
//
// Tracks MAC mismatches across cycles:
//   - >=2 consecutive cycles: observe + emit Warning Event + detect metric.
//   - >=3 consecutive cycles: issue targeted `cilium-dbg bpf neigh delete <ip>`
//     gated by Gated(), CycleHoldLocalAction(), per-IP cooldown, and dry-run.
package cilium

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	bpfNeighObserveStreak  = 2
	bpfNeighDeleteStreak   = 3
	bpfNeighDeleteCooldown = 30 * time.Minute
	bpfNeighEventCooldown  = 30 * time.Minute
	bpfNeighSuspectCadence = 15 * time.Minute
	bpfNeighEventReason    = "CiliumBPFNeighStaleMAC"
	bpfNeighMaxDeleteCycle = 5
)

// BPFNeighEntry represents one parsed row from `cilium-dbg bpf neigh list`.
type BPFNeighEntry struct {
	IP  netip.Addr
	MAC string
}

// CiliumBPFNeighCheck detects and remediates stale MAC addresses in Cilium's
// eBPF neighbor map compared against kernel NUD_REACHABLE neighbors.
type CiliumBPFNeighCheck struct {
	d       *wdeps.Deps
	seq     atomic.Uint64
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

	containerID := resolveCiliumContainerID(e, c.d.Cfg.NodeName, tasks)
	if containerID == "" {
		c.d.State.SuspectLog(wdeps.CheckCiliumBPFNeigh+"-nocontainer",
			"suspect: cilium-bpf-neigh failed closed — running cilium-agent containerID not found",
			bpfNeighSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "abort")
		return
	}
	if c.d.Cfg.Seams.Ctr.ExecOut == nil || c.d.Cfg.Seams.Host.HostNeighListFn == nil {
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "abort")
		return
	}

	now := c.d.Cfg.Seams.Host.Clock.Now()
	execID := fmt.Sprintf("nha-bpf-neigh-%d-%d", now.UnixNano(), c.seq.Add(1))
	out, err := c.d.Cfg.Seams.Ctr.ExecOut(ctx,
		"k0s", "ctr", "-n", "k8s.io", "tasks", "exec", "--exec-id", execID, containerID,
		"cilium-dbg", "bpf", "neigh", "list")
	if err != nil {
		c.d.State.SuspectLog(wdeps.CheckCiliumBPFNeigh+"-exec-err",
			fmt.Sprintf("suspect: cilium-bpf-neigh exec failed: %v", err),
			bpfNeighSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "abort")
		return
	}

	bpfEntries, parsedOK := ParseCiliumBPFNeighList(out)
	if !parsedOK {
		c.d.State.SuspectLog(wdeps.CheckCiliumBPFNeigh+"-parse-err",
			"suspect: cilium-bpf-neigh unparseable `cilium-dbg bpf neigh list` output — failing closed",
			bpfNeighSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "abort")
		return
	}
	if len(bpfEntries) == 0 {
		clear(c.streaks)
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "ok")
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

	kernelMACs := KernelReachableMACs(kernelNeighs, ifaceByIdx)
	mismatches := DiffBPFNeighAgainstKernel(bpfEntries, kernelMACs)

	if c.streaks == nil {
		c.streaks = make(map[netip.Addr]int)
	}
	mismatchNow := make(map[netip.Addr]BPFNeighMismatch, len(mismatches))
	var observeList, deleteList []BPFNeighMismatch
	for _, m := range mismatches {
		mismatchNow[m.IP] = m
		c.streaks[m.IP]++
		if c.streaks[m.IP] >= bpfNeighObserveStreak {
			observeList = append(observeList, m)
		}
		if c.streaks[m.IP] >= bpfNeighDeleteStreak {
			deleteList = append(deleteList, m)
		}
	}
	for ip := range c.streaks {
		if _, ok := mismatchNow[ip]; !ok {
			delete(c.streaks, ip)
		}
	}

	if len(mismatchNow) == 0 {
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "ok")
		return
	}
	if len(observeList) == 0 {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: cilium-bpf-neigh MAC mismatch on %d nexthop(s) (1/%d)",
			len(mismatchNow), bpfNeighObserveStreak))
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "ok")
		return
	}

	for _, m := range observeList {
		msg := fmt.Sprintf("Cilium BPF neighbor stale MAC for %s: bpf=%s kernel=%s (streak=%d)",
			m.IP, m.BPFMAC, m.KernelMAC, c.streaks[m.IP])
		c.d.State.SuspectLog(wdeps.CheckCiliumBPFNeigh+"-"+m.IP.String(), "suspect: "+msg, bpfNeighSuspectCadence)
		c.d.Actions.WithLabelValues(wdeps.CheckCiliumBPFNeigh, "detect").Inc()
		if c.d.Cfg.Client != nil {
			budgetKey := "last-cilium-bpf-neigh-event-" + sanitizeBudgetToken(m.IP.String())
			if c.d.State.RateTrySpend(budgetKey, bpfNeighEventCooldown) {
				_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
					Name:      fmt.Sprintf("%s.cilium-bpf-neigh.%s.%x", c.d.Cfg.NodeName, sanitizeBudgetToken(m.IP.String()), now.UnixNano()),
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

	if len(deleteList) == 0 {
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "ok")
		return
	}

	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.SuspectLog(wdeps.CheckCiliumBPFNeigh+"-hold",
			"suspect: cilium-bpf-neigh delete held — cluster maintenance in progress",
			bpfNeighSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "ok")
		return
	}

	if c.d.Cfg.Cilium.BPFNeighDryRun {
		for _, m := range deleteList {
			c.d.State.AppendLog(fmt.Sprintf(
				"DRY-RUN: would delete stale Cilium BPF neighbor %s (bpf=%s != kernel=%s, streak=%d)",
				m.IP, m.BPFMAC, m.KernelMAC, c.streaks[m.IP]))
			c.d.Actions.WithLabelValues(wdeps.CheckCiliumBPFNeigh, "dryrun_delete").Inc()
		}
		c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "ok")
		return
	}

	deleted := 0
	for _, m := range deleteList {
		if deleted >= bpfNeighMaxDeleteCycle {
			break
		}
		if ctx.Err() != nil {
			c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "abort")
			return
		}
		budgetKey := "last-cilium-bpf-neigh-" + sanitizeBudgetToken(m.IP.String())
		if !c.d.State.RateOK(budgetKey, bpfNeighDeleteCooldown) {
			c.d.State.SuspectLog(wdeps.CheckCiliumBPFNeigh+"-cooldown-"+m.IP.String(),
				fmt.Sprintf("suspect: cilium-bpf-neigh delete %s skipped — cooldown active", m.IP),
				bpfNeighSuspectCadence)
			continue
		}
		delExecID := fmt.Sprintf("nha-bpf-neigh-del-%d-%d", now.UnixNano(), c.seq.Add(1))
		err := c.d.Cfg.Seams.Ctr.TasksExec(ctx, delExecID, containerID,
			"cilium-dbg", "bpf", "neigh", "delete", m.IP.String())
		c.d.State.RateSpend(budgetKey)
		if err != nil {
			c.d.State.AppendLogWarn(fmt.Sprintf(
				"suspect: cilium-bpf-neigh delete %s failed: %v", m.IP, err))
			c.d.Actions.WithLabelValues(wdeps.CheckCiliumBPFNeigh, "delete_error").Inc()
			continue
		}
		deleted++
		delete(c.streaks, m.IP)
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: cilium-bpf-neigh deleted stale BPF neighbor %s (bpf=%s != kernel=%s)",
			m.IP, m.BPFMAC, m.KernelMAC))
		c.d.Actions.WithLabelValues(wdeps.CheckCiliumBPFNeigh, "bpf_neigh_delete").Inc()
	}

	c.d.CycleResult(wdeps.CheckCiliumBPFNeigh, "ok")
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
