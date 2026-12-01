package nethealth

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	// Conntrack pressure hysteresis: the latch arms above 0.90 of
	// the table used and only clears below 0.80 — a hovering
	// counter must not flap the state file every cycle.
	conntrackEnterRatio = 0.90
	conntrackExitRatio  = 0.80
	// conntrackDropSpike is the per-cycle delta of
	// insert_failed+drop+early_drop that counts as a conntrack
	// refuse spike (conntrack-port-pressure): a table refusing NEW flow insertions
	// at this rate pins NATed UDP tuples (the A+AAAA DNS race
	// class) — the remedy is evicting stale UDP entries.
	conntrackDropSpike = 50
	// conntrackInsertSpike is the per-cycle insert_failed-only
	// delta that triggers the surgical UNREPLIED udp flush — a much
	// smaller bar than the blunt all-UDP flush because refused
	// inserts are the earliest conntrack-pressure signal and the
	// unreplied-only delete leaves ASSURED flows (Nebula,
	// WireGuard, live DNS exchanges) untouched.
	conntrackInsertSpike = 5
)

// --- Check: conntrack-guard (H2) ---

// checkConntrack — H2: nf_conntrack table pressure. Once the table
// fills, the NAT path drops NEW connections silently (nf_conntrack:
// table full, dropping packet) — a classic gray failure: established
// flows keep working while everything new blackholes. The latch arms
// above 0.90 used and only clears below 0.80 so a hovering counter
// can't flap it. Missing /proc entries mean the module isn't loaded
// → no table to pressure, drop any stale latch.
func (n *NetHealth) checkConntrack(ctx context.Context) {
	usedStr := fsx.ReadTrimmed(n.cfg.ConntrackCountFile)
	maxStr := fsx.ReadTrimmed(n.cfg.ConntrackMaxFile)
	if usedStr == "" || maxStr == "" {
		n.stateExit(latchdefs.LatchConntrackPressure)
		n.cycles.WithLabelValues(checkCT, "gated").Inc()
		return
	}
	used, errU := strconv.ParseFloat(usedStr, 64)
	max, errM := strconv.ParseFloat(maxStr, 64)
	if errU != nil || errM != nil || max <= 0 {
		n.state.SuspectLog("conntrack-parse", fmt.Sprintf(
			"conntrack-guard: unparseable conntrack values count=%q max=%q — cycle aborted",
			usedStr, maxStr), suspectLogCadence)
		n.cycles.WithLabelValues(checkCT, "abort").Inc()
		return
	}
	ratio := used / max
	if n.state.Exists(latchdefs.LatchConntrackPressure) {
		if ratio < conntrackExitRatio {
			n.state.AppendLog(fmt.Sprintf(
				"conntrack-pressure cleared (used=%.0f max=%.0f ratio=%.2f)",
				used, max, ratio))
			n.stateExit(latchdefs.LatchConntrackPressure)
		} else {
			n.state.Enter(latchdefs.LatchConntrackPressure,
				fmt.Sprintf("used=%.0f max=%.0f ratio=%.2f", used, max, ratio))
		}
	} else if ratio > conntrackEnterRatio {
		n.state.AppendLog(fmt.Sprintf(
			"suspect: conntrack-pressure used=%.0f max=%.0f ratio=%.2f > %.2f",
			used, max, ratio, conntrackEnterRatio))
		n.state.Enter(latchdefs.LatchConntrackPressure,
			fmt.Sprintf("used=%.0f max=%.0f ratio=%.2f", used, max, ratio))
	}
	// Past the enter ratio the table is refusing headroom — flush
	// the orphaned UNREPLIED udp entries immediately (surgical:
	// ASSURED tunnels and established flows survive), budgeted so
	// sustained pressure can't re-run conntrack -D every cycle.
	if ratio > conntrackEnterRatio {
		n.flushUnrepliedUDPConntrack(ctx, checkCT)
	}
	n.checkConntrackDropSpike(ctx)
	n.checkDeadPodUDPConntrackDNAT(ctx)
	n.cycles.WithLabelValues(checkCT, "ok").Inc()
}

// --- conntrack-port-pressure: conntrack insert_failed/drop spike → stale-UDP flush ---

// checkConntrackDropSpike — conntrack-port-pressure: the fill-ratio gauge above only
// sees a nearly-FULL table; insert_failed/drop climb while the table
// still has headroom when stale UDP tuples collide with new
// insertions (the A+AAAA source-port race) or the table evicts live
// flows under churn (early_drop). A per-cycle delta over
// conntrackDropSpike flushes the whole UDP conntrack set — the same
// best-effort contract as the :53 flush (a missing binary or denied
// delete logs and moves on, the cycle verdict is unaffected). The
// first read only seeds the baseline so an agent restart can't
// mistake the cumulative counters for a fresh spike. ONE file read
// per cycle: the combined sum and the insert_failed delta come off
// the same procfs.ReadConntrackStat parse (the twin conntrackStatSum
// calls used to read the file twice).
func (n *NetHealth) checkConntrackDropSpike(ctx context.Context) {
	st, ok := procfs.ReadConntrackStat(n.cfg.ConntrackStatFile)
	if !ok || !(st.HasInsertFailed || st.HasDrop || st.HasEarlyDrop) {
		n.ctStatSeen = false
		n.ctInsertSeen = false
		return
	}
	// insert_failed alone — the surgical UNREPLIED flush triggers on
	// a much smaller per-cycle delta (>5) than the blunt all-UDP
	// flush (>50): refused inserts are the earliest pressure signal,
	// and the unreplied-only delete spares ASSURED flows.
	if st.HasInsertFailed {
		ins := st.InsertFailed
		if n.ctInsertSeen && ins > n.ctInsertPrev &&
			ins-n.ctInsertPrev > conntrackInsertSpike {
			n.state.SuspectLog(checkCT, fmt.Sprintf(
				"suspect: conntrack insert_failed +%d in one cycle (> %d) — flushing unreplied udp conntrack entries",
				ins-n.ctInsertPrev, conntrackInsertSpike), suspectLogCadence)
			n.flushUnrepliedUDPConntrack(ctx, checkCT)
		}
		n.ctInsertPrev, n.ctInsertSeen = ins, true
	} else {
		n.ctInsertSeen = false
	}
	// The pressure columns the header carried sum into the combined
	// delta (missing columns contribute nothing — same as the
	// per-key sum it replaced).
	sum := st.InsertFailed + st.Drop + st.EarlyDrop
	prev, seen := n.ctStatPrev, n.ctStatSeen
	n.ctStatPrev, n.ctStatSeen = sum, true
	if !seen || sum <= prev || sum-prev <= conntrackDropSpike {
		return
	}
	n.state.SuspectLog(checkCT, fmt.Sprintf(
		"suspect: conntrack insert_failed+drop spiked +%d in one cycle (> %d) — flushing stale UDP conntrack entries (budget last-conntrack-flush)",
		sum-prev, conntrackDropSpike), suspectLogCadence)
	n.flushStaleUDPConntrackAll(ctx, checkCT)
}

// conntrackFlushCooldown — one conntrack -D per window: the flush is
// a blunt instrument (every live UDP flow re-tracks on its next
// packet; WireGuard/Nebula re-handshake; CoreDNS clients see a
// one-off reply loss), so a sustained insert_failed spike or a burst
// of DNS-path transitions must not re-run it every cycle.
const conntrackFlushCooldown = 15 * time.Minute

// flushStaleUDPConntrackAll drops EVERY udp conntrack entry — the
// coarse remedy for an insert_failed/drop spike, where the wedged
// tuples aren't limited to DNS (:53). Deleting the set forces the
// kernel to re-track live UDP flows on their next packet and drops
// the stale NAT tuples the inserts were colliding with. Same
// best-effort contract as flushStaleUDPConntrack: runHostCmd seam,
// a missing conntrack binary logs and moves on.
func (n *NetHealth) flushStaleUDPConntrackAll(ctx context.Context, check string) {
	if n.holdEmergencyHeal(ctx) {
		n.state.SuspectLog(check,
			"suspect: conntrack udp flush held during cluster maintenance", suspectLogCadence)
		return
	}
	if !n.state.RateTrySpend("last-conntrack-flush", conntrackFlushCooldown) {
		logger().Debug("conntrack udp flush skipped — cooldown (last-conntrack-flush <" +
			conntrackFlushCooldown.String() + ")")
		return
	}
	// runHostCmd (nsenter -t 1 -n) runs the container-shipped
	// conntrack-tools binary directly against the host network
	// namespace's netfilter conntrack table over NETLINK_NETFILTER.
	out, err := n.cfg.runHostCmd(ctx,
		[]string{"conntrack", "-D", "-p", "udp"})
	if err != nil {
		n.state.AppendLog(fmt.Sprintf("conntrack udp flush skipped: %v (%s)",
			err, trimRunErr(out)))
		return
	}
	n.actions.WithLabelValues(check, "flush_udp").Inc()
	n.state.AppendLog("ACTION: flushed all stale udp conntrack entries")
}

// flushPeerNebulaConntrack drops stale udp/<nebula-port> conntrack
// entries bound to specific peer underlay IPs — B3: after a peer
// becomes isolated (state-nebula-isolated) or its egress path just
// switched (overlay-egress direct↔relay), conntrack entries learned
// on the dead path pin the tunnel until expiry. Deleting only the
// affected peers' entries forces an immediate Nebula re-handshake on
// the new path without touching healthy peers' flows.
// Best-effort like flushStaleUDPConntrack — a missing conntrack
// binary or a denied delete logs and moves on, never fails a cycle.
// check attributes the flush to the calling check (conntrack-guard
// is only the table-pressure probe).
func sanitizeConntrackPeerKey(peer string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '-' {
			return r
		}
		return '_'
	}, peer)
}

func (n *NetHealth) flushPeerNebulaConntrack(ctx context.Context, check string, peers ...string) {
	n.state.PruneExpiredBudgets("last-conntrack-nebula-peer-", 2*conntrackFlushCooldown)
	if n.holdEmergencyHeal(ctx) {
		n.state.SuspectLog(check,
			"suspect: conntrack nebula-peer flush held during cluster maintenance", suspectLogCadence)
		return
	}
	port := n.cfg.Watchdog.NebulaPort
	if port <= 0 {
		port = 45670
	}
	dport := strconv.Itoa(port)
	seen := map[string]bool{}
	for _, p := range peers {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		if !n.state.RateTrySpend("last-conntrack-nebula-peer-"+sanitizeConntrackPeerKey(p), conntrackFlushCooldown) {
			continue
		}
		// Both tuple directions must go: `-d <peer>` evicts flows WE
		// initiated toward the peer; `-s <peer>` evicts peer-initiated
		// flows (orig src=peer -> our IP:<port>) whose surviving reply
		// direction would otherwise keep our outbound packets pinned
		// on the dead path. Same runHostCmd seam as
		// flushStaleUDPConntrack — container-shipped conntrack binary
		// operating on the host netns conntrack table; each delete is
		// independently best-effort (no-match is a fine "failure").
		for _, sel := range [][]string{{"-d", p}, {"-s", p}} {
			args := append([]string{"conntrack", "-D", "-p", "udp",
				"--dport", dport}, sel...)
			out, err := n.cfg.runHostCmd(ctx, args)
			if err != nil {
				n.state.AppendLog(fmt.Sprintf("conntrack nebula-peer flush %s skipped: %v (%s) [%s]",
					p, err, trimRunErr(out), sel[0]))
				continue
			}
			n.actions.WithLabelValues(check, "flush_peer").Inc()
		}
		n.state.AppendLog(fmt.Sprintf(
			"ACTION: flushed stale udp/%d conntrack entries for peer %s", port, p))
	}
}

// flushStaleUDPConntrack drops stale udp/53 conntrack entries after
// a DNS-path transition (dns-fallback pins written, coredns-stub or
// nebula@ just restarted). NATed DNS replies bound to a now-dead
// endpoint's conntrack entry keep blackholing lookups until the
// entry expires — deleting them makes the fix effective immediately.
// Best-effort only: a missing conntrack binary or a denied delete
// logs and moves on, it never fails the cycle. check attributes the
// flush to the calling check.
func (n *NetHealth) flushStaleUDPConntrack(ctx context.Context, check string) {
	if n.holdEmergencyHeal(ctx) {
		logger().Debug("conntrack udp/53 flush skipped — maintenance hold")
		return
	}
	if !n.state.RateTrySpend("last-conntrack-dns-flush", conntrackFlushCooldown) {
		logger().Debug("conntrack udp/53 flush skipped — cooldown (last-conntrack-dns-flush <" +
			conntrackFlushCooldown.String() + ")")
		return
	}
	// runHostCmd (nsenter -t 1 -n) runs the container-shipped
	// conntrack-tools binary directly against the host network
	// namespace's netfilter conntrack table.
	out, err := n.cfg.runHostCmd(ctx,
		[]string{"conntrack", "-D", "-p", "udp", "--dport", "53"})
	if err != nil {
		n.state.AppendLog(fmt.Sprintf("conntrack udp/53 flush skipped: %v (%s)",
			err, trimRunErr(out)))
		return
	}
	n.actions.WithLabelValues(check, "flush").Inc()
	n.state.AppendLog("ACTION: flushed stale udp/53 conntrack entries")
}

// flushUnrepliedUDPConntrack drops only UNREPLIED udp conntrack
// entries — :53 first, then every unreplied UDP flow. UNREPLIED is
// the kernel's "no reply packet ever seen" state: exactly the orphan
// DNS/UDP tuples a filling or churning table accumulates, while
// ASSURED entries (established Nebula/WireGuard tunnels, live DNS
// exchanges) are a different conntrack state and survive untouched.
// Same best-effort runHostCmd seam and budget shape as the blunt
// flushes — a missing binary or denied delete logs and moves on,
// never fails the cycle. The budget is its own
// (last-conntrack-unreplied-flush): the surgical flush must not be
// starved by, or starve, the blunt last-conntrack-flush window.
func (n *NetHealth) flushUnrepliedUDPConntrack(ctx context.Context, check string) {
	if !n.state.RateTrySpend("last-conntrack-unreplied-flush", conntrackFlushCooldown) {
		logger().Debug("conntrack unreplied udp flush skipped — cooldown (last-conntrack-unreplied-flush <" +
			conntrackFlushCooldown.String() + ")")
		return
	}
	// runHostCmd (nsenter -t 1 -n) runs the container-shipped
	// conntrack-tools binary directly against the host network
	// namespace's netfilter conntrack table.
	flushed := false
	for _, args := range [][]string{
		{"conntrack", "-D", "-p", "udp", "--dport", "53", "-u", "UNREPLIED"},
		{"conntrack", "-D", "-p", "udp", "-u", "UNREPLIED"},
	} {
		out, err := n.cfg.runHostCmd(ctx, args)
		if err != nil {
			n.state.AppendLog(fmt.Sprintf("conntrack unreplied udp flush skipped: %v (%s)",
				err, trimRunErr(out)))
			continue
		}
		flushed = true
		n.actions.WithLabelValues(check, "flush_unreplied").Inc()
	}
	if flushed {
		n.state.AppendLog("ACTION: flushed unreplied udp conntrack entries")
	}
}

const (
	deadPodConntrackConfirmCycles = 2
	deadPodConntrackMaxPerCycle   = 10
	deadPodKnownIPTTL             = 24 * time.Hour
)

// checkDeadPodUDPConntrackDNAT — Wave-9 #1B: opt-in targeted flush for UDP
// conntrack DNAT entries whose reply-src matches a confirmed dead pod IP across
// >= 2 consecutive cycles. Runs `conntrack -D -p udp --reply-src <dead-ip>`
// with per-cycle cap, per-IP cooldown, and holdEmergencyHeal(ctx); never
// flushes the whole table.
func (n *NetHealth) checkDeadPodUDPConntrackDNAT(ctx context.Context) {
	n.state.PruneExpiredBudgets("last-conntrack-dead-pod-", 2*conntrackFlushCooldown)
	if !n.cfg.ConntrackDeadPodUDPFlush || n.cfg.Client == nil {
		return
	}
	dnatTargets, ok := n.readUDPConntrackDNATTargets(ctx)
	if !ok {
		return
	}
	if len(dnatTargets) == 0 {
		n.deadPodDNATStreak = nil
		return
	}
	deadIPs, ok := n.confirmedDeadPodIPs(ctx, dnatTargets)
	if !ok {
		// Fail closed on apiserver query errors or empty cluster census.
		return
	}

	next := make(map[string]int, len(deadIPs))
	var ready []string
	for ip := range deadIPs {
		streak := n.deadPodDNATStreak[ip] + 1
		next[ip] = streak
		if streak >= deadPodConntrackConfirmCycles {
			ready = append(ready, ip)
		}
	}
	n.deadPodDNATStreak = next
	if len(ready) == 0 {
		return
	}
	slices.Sort(ready)

	if n.holdEmergencyHeal(ctx) {
		n.state.SuspectLog(checkCT+"-dead-pod-hold",
			"suspect: dead-pod udp conntrack DNAT flush held during cluster maintenance",
			suspectLogCadence)
		return
	}

	flushed := 0
	for _, ip := range ready {
		if flushed >= deadPodConntrackMaxPerCycle {
			n.state.SuspectLog(checkCT+"-dead-pod-cap", fmt.Sprintf(
				"suspect: dead-pod udp conntrack flush capped at %d per cycle (%d pending)",
				deadPodConntrackMaxPerCycle, len(ready)-flushed), suspectLogCadence)
			break
		}
		budgetKey := "last-conntrack-dead-pod-" + sanitizeConntrackPeerKey(ip)
		if !n.state.RateTrySpend(budgetKey, conntrackFlushCooldown) {
			continue
		}
		args := []string{"conntrack", "-D", "-p", "udp", "--reply-src", ip}
		if addr, perr := netip.ParseAddr(ip); perr == nil && addr.Is6() {
			args = []string{"conntrack", "-D", "-f", "ipv6", "-p", "udp", "--reply-src", ip}
		}
		out, err := n.cfg.runHostCmd(ctx, args)
		if err != nil {
			n.state.AppendLog(fmt.Sprintf("conntrack dead-pod udp flush %s skipped: %v (%s)",
				ip, err, trimRunErr(out)))
			continue
		}
		flushed++
		n.actions.WithLabelValues(checkCT, "flush_dead_pod").Inc()
		n.state.AppendLog(
			"ACTION: flushed dead-pod udp conntrack DNAT entries for " + ip)
	}
}

func (n *NetHealth) readUDPConntrackDNATTargets(ctx context.Context) (map[string]bool, bool) {
	targets := make(map[string]bool)
	if n.cfg.ConntrackTableFile != "" {
		f, err := os.Open(n.cfg.ConntrackTableFile)
		if err == nil {
			defer func() { _ = f.Close() }()
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 8*1024), 64*1024)
			hasAny := false
			for sc.Scan() {
				hasAny = true
				if replySrc, ok := parseUDPConntrackDNATLine(sc.Text()); ok {
					targets[replySrc] = true
				}
			}
			if sc.Err() != nil {
				return nil, false
			}
			if hasAny {
				return targets, true
			}
		} else if !os.IsNotExist(err) {
			return nil, false
		}
	}
	out, err := n.cfg.runHostCmd(ctx, []string{"conntrack", "-L", "-p", "udp"})
	if err != nil {
		return nil, false
	}
	for line := range strings.SplitSeq(out, "\n") {
		if replySrc, ok := parseUDPConntrackDNATLine(line); ok {
			targets[replySrc] = true
		}
	}
	return targets, true
}

// parseUDPConntrackDNATLine extracts the DNAT backend IP (replySrc) from a
// /proc/net/nf_conntrack or `conntrack -L -p udp` row when replySrc != origDst.
func parseUDPConntrackDNATLine(line string) (string, bool) {
	f := strings.Fields(line)
	if len(f) < 6 {
		return "", false
	}
	isUDP := f[0] == "udp" || (len(f) > 2 && f[2] == "udp")
	if !isUDP {
		return "", false
	}
	var origDst, replySrc string
	var dstCount, srcCount int
	for _, tok := range f {
		if v, ok := strings.CutPrefix(tok, "src="); ok {
			srcCount++
			if srcCount == 2 {
				replySrc = v
			}
		} else if v, ok := strings.CutPrefix(tok, "dst="); ok {
			dstCount++
			if dstCount == 1 {
				origDst = v
			}
		}
		if srcCount >= 2 && dstCount >= 2 {
			break
		}
	}
	if origDst == "" || replySrc == "" {
		return "", false
	}
	origAddr, errO := netip.ParseAddr(origDst)
	replyAddr, errR := netip.ParseAddr(replySrc)
	if errO != nil || errR != nil || replyAddr == origAddr {
		return "", false
	}
	return replyAddr.String(), true
}

func canonicalIP(raw string) (string, netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", netip.Addr{}, false
	}
	return addr.String(), addr, true
}

const deadPodListPageLimit = 500

func (n *NetHealth) confirmedDeadPodIPs(ctx context.Context, candidates map[string]bool) (map[string]bool, bool) {
	livePodIPs := make(map[string]bool)
	terminalPodIPs := make(map[string]bool)
	var nonHostPodIPs []string

	// Use ResourceVersion="0" (apiserver watch-cache read) with Limit/Continue
	// pagination to avoid cluster-wide quorum reads and large single-page
	// PodList memory spikes in the 512Mi DaemonSet.
	opts := metav1.ListOptions{ResourceVersion: "0", Limit: deadPodListPageLimit}
	for {
		podList, err := n.cfg.Client.CoreV1().Pods("").List(ctx, opts)
		if err != nil {
			return nil, false
		}
		for i := range podList.Items {
			p := &podList.Items[i]
			isTerminal := p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed
			recordPodIP := func(raw string) {
				ip, _, ok := canonicalIP(raw)
				if !ok {
					return
				}
				if !p.Spec.HostNetwork {
					nonHostPodIPs = append(nonHostPodIPs, ip)
				}
				if isTerminal {
					terminalPodIPs[ip] = true
				} else {
					livePodIPs[ip] = true
				}
			}
			recordPodIP(p.Status.PodIP)
			for _, pip := range p.Status.PodIPs {
				recordPodIP(pip.IP)
			}
		}
		if podList.Continue == "" {
			break
		}
		opts.Continue = podList.Continue
		opts.ResourceVersion = ""
	}
	nodeList, err := n.cfg.Client.CoreV1().Nodes().List(ctx, metav1.ListOptions{ResourceVersion: "0"})
	if err != nil {
		return nil, false
	}
	sliceList, err := n.cfg.Client.DiscoveryV1().EndpointSlices("").List(ctx, metav1.ListOptions{ResourceVersion: "0"})
	if err != nil {
		return nil, false
	}

	now := n.cfg.Clock.Now()
	if n.knownPodIPs == nil {
		n.knownPodIPs = make(map[string]time.Time)
	}
	for ip, seenAt := range n.knownPodIPs {
		if now.Sub(seenAt) > deadPodKnownIPTTL {
			delete(n.knownPodIPs, ip)
		}
	}
	for _, ip := range nonHostPodIPs {
		n.knownPodIPs[ip] = now
	}

	liveEndpointIPs := make(map[string]bool)
	for i := range sliceList.Items {
		for _, ep := range sliceList.Items[i].Endpoints {
			for _, raw := range ep.Addresses {
				if ip, _, ok := canonicalIP(raw); ok {
					liveEndpointIPs[ip] = true
				}
			}
		}
	}

	nodeIPs := make(map[string]bool)
	var podCIDRs []netip.Prefix
	for i := range nodeList.Items {
		nd := &nodeList.Items[i]
		for _, a := range nd.Status.Addresses {
			if ip, _, ok := canonicalIP(a.Address); ok {
				nodeIPs[ip] = true
			}
		}
		if pfx, perr := netip.ParsePrefix(strings.TrimSpace(nd.Spec.PodCIDR)); perr == nil {
			podCIDRs = append(podCIDRs, pfx)
		}
		for _, c := range nd.Spec.PodCIDRs {
			if pfx, perr := netip.ParsePrefix(strings.TrimSpace(c)); perr == nil {
				podCIDRs = append(podCIDRs, pfx)
			}
		}
	}
	for _, c := range n.cfg.ConntrackPodCIDRs {
		if pfx, perr := netip.ParsePrefix(strings.TrimSpace(c)); perr == nil {
			podCIDRs = append(podCIDRs, pfx)
		}
	}

	if len(livePodIPs) == 0 && len(terminalPodIPs) == 0 && len(podCIDRs) == 0 && len(n.knownPodIPs) == 0 {
		return nil, false
	}

	inPodCIDR := func(addr netip.Addr) bool {
		for _, pfx := range podCIDRs {
			if pfx.Contains(addr) {
				return true
			}
		}
		return false
	}

	dead := make(map[string]bool)
	for raw := range candidates {
		ip, addr, ok := canonicalIP(raw)
		if !ok || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		if livePodIPs[ip] || liveEndpointIPs[ip] || nodeIPs[ip] {
			continue
		}
		_, knownPod := n.knownPodIPs[ip]
		if !terminalPodIPs[ip] && !knownPod && !inPodCIDR(addr) {
			continue
		}
		dead[ip] = true
	}
	return dead, true
}
