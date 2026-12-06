// conntrack_dead_pod.go — Wave-9 #1B dead-pod UDP conntrack DNAT flush and
// paginated, 403-resilient Kubernetes cluster IP census split out of conntrack.go.
package nethealth

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
)

const (
	deadPodConntrackConfirmCycles = 2
	deadPodConntrackMaxPerCycle   = 10
	deadPodKnownIPTTL             = 24 * time.Hour
	deadPodListPageLimit          = 500
	deadPodForbiddenBackoff       = 15 * time.Minute
)

// checkDeadPodUDPConntrackDNAT — Wave-9 #1B: default-on (opt-out with "false")
// targeted flush for UDP conntrack DNAT entries whose reply-src matches a
// confirmed dead pod IP across >= 2 consecutive cycles. Runs `conntrack -D -p
// udp --reply-src <dead-ip>` with per-cycle cap, per-IP cooldown, and
// holdEmergencyHeal(ctx); never flushes the whole table.
func (n *NetHealth) deadPodConntrackActive() bool {
	return n.cfg.ConntrackDeadPodUDPFlush && (n.cfg.Client != nil || n.cfg.Census != nil)
}

func (n *NetHealth) checkDeadPodUDPConntrackDNAT(ctx context.Context) {
	n.state.PruneExpiredBudgets("last-conntrack-dead-pod-", 2*conntrackFlushCooldown)
	if !n.deadPodConntrackActive() {
		return
	}
	var (
		dnatTargets map[string]bool
		nlFlows     []netlinkx.ConntrackFlow
		ok          bool
	)
	useNetlink := n.netlinkConntrackEnabled()
	if useNetlink {
		flows, err := n.listConntrack(1, netlinkx.ConntrackFilter{
			Proto:    unix.IPPROTO_UDP,
			DNATOnly: true,
		})
		if err != nil {
			n.state.SuspectLog(checkCT+"-dead-pod-netlink",
				fmt.Sprintf("suspect: netlink conntrack dump failed: %v", err), suspectLogCadence)
			return
		}
		nlFlows = flows
		dnatTargets = ExtractUDPConntrackDNATTargets(flows)
		ok = true
	} else {
		dnatTargets, ok = n.readUDPConntrackDNATTargets(ctx)
	}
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
		if useNetlink {
			matches := SelectDeadPodUDPFlows(nlFlows, []string{ip})
			deleted, derr := n.deleteSelectedConntrack(1, matches)
			if derr != nil {
				n.state.AppendLog(fmt.Sprintf("conntrack dead-pod udp flush %s skipped: %v (netlink)",
					ip, derr))
				continue
			}
			if deleted == 0 {
				continue
			}
			flushed++
			n.actions.WithLabelValues(checkCT, "flush_dead_pod").Inc()
			n.state.AppendLog(
				"ACTION: flushed dead-pod udp conntrack DNAT entries for " + ip)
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

func (n *NetHealth) recordDeadPodCensusErr(resource string, err error) {
	if apierrors.IsForbidden(err) {
		n.deadPodForbiddenUntil = n.cfg.Clock.Now().Add(deadPodForbiddenBackoff)
		logger().Info("conntrack dead-pod census forbidden; backing off",
			"resource", resource, "backoff", deadPodForbiddenBackoff, "error", err)
		return
	}
	logger().Debug("conntrack dead-pod census list failed",
		"resource", resource, "error", err)
}

type deadPodClusterCensus struct {
	livePodIPs      map[string]bool
	terminalPodIPs  map[string]bool
	liveEndpointIPs map[string]bool
	nodeIPs         map[string]bool
	nonHostPodIPs   []string
	podCIDRs        []netip.Prefix
}

func (n *NetHealth) loadDeadPodCensus(ctx context.Context) (deadPodClusterCensus, bool) {
	if n.cfg.Census != nil {
		return n.loadDeadPodCensusFromReflector(ctx)
	}
	return n.loadDeadPodCensusFromClient(ctx)
}

func (n *NetHealth) loadDeadPodCensusFromReflector(ctx context.Context) (deadPodClusterCensus, bool) {
	pods, ok := n.cfg.Census.Pods(ctx)
	if !ok {
		return deadPodClusterCensus{}, false
	}
	nodes, ok := n.cfg.Census.Nodes(ctx)
	if !ok {
		return deadPodClusterCensus{}, false
	}
	slicesList, ok := n.cfg.Census.EndpointSlices(ctx)
	if !ok {
		return deadPodClusterCensus{}, false
	}

	c := deadPodClusterCensus{
		livePodIPs:      make(map[string]bool),
		terminalPodIPs:  make(map[string]bool),
		liveEndpointIPs: make(map[string]bool),
		nodeIPs:         make(map[string]bool),
	}
	for i := range pods {
		p := &pods[i]
		isTerminal := p.Phase == corev1.PodSucceeded || p.Phase == corev1.PodFailed
		recordPodIP := func(raw string) {
			ip, _, ok := canonicalIP(raw)
			if !ok {
				return
			}
			if !p.HostNetwork {
				c.nonHostPodIPs = append(c.nonHostPodIPs, ip)
			}
			if isTerminal {
				c.terminalPodIPs[ip] = true
			} else {
				c.livePodIPs[ip] = true
			}
		}
		recordPodIP(p.PodIP)
		for _, pip := range p.PodIPs {
			recordPodIP(pip)
		}
	}
	for i := range nodes {
		nd := &nodes[i]
		for _, a := range nd.Addresses {
			if ip, _, ok := canonicalIP(a); ok {
				c.nodeIPs[ip] = true
			}
		}
		if pfx, perr := netip.ParsePrefix(strings.TrimSpace(nd.PodCIDR)); perr == nil {
			c.podCIDRs = append(c.podCIDRs, pfx)
		}
		for _, cidr := range nd.PodCIDRs {
			if pfx, perr := netip.ParsePrefix(strings.TrimSpace(cidr)); perr == nil {
				c.podCIDRs = append(c.podCIDRs, pfx)
			}
		}
	}
	for i := range slicesList {
		for _, ep := range slicesList[i].Endpoints {
			for _, raw := range ep.Addresses {
				if ip, _, ok := canonicalIP(raw); ok {
					c.liveEndpointIPs[ip] = true
				}
			}
		}
	}
	return c, true
}

func (n *NetHealth) loadDeadPodCensusFromClient(ctx context.Context) (deadPodClusterCensus, bool) {
	now := n.cfg.Clock.Now()
	if !n.deadPodForbiddenUntil.IsZero() && now.Before(n.deadPodForbiddenUntil) &&
		n.deadPodForbiddenUntil.Sub(now) <= deadPodForbiddenBackoff {
		return deadPodClusterCensus{}, false
	}
	if n.cfg.Client == nil {
		return deadPodClusterCensus{}, false
	}

	c := deadPodClusterCensus{
		livePodIPs:      make(map[string]bool),
		terminalPodIPs:  make(map[string]bool),
		liveEndpointIPs: make(map[string]bool),
		nodeIPs:         make(map[string]bool),
	}

	// Use ResourceVersion="0" (apiserver watch-cache read) with Limit/Continue
	// pagination across Pods, Nodes, and EndpointSlices to avoid quorum reads
	// and large single-page list memory spikes in the 512Mi DaemonSet.
	podOpts := metav1.ListOptions{ResourceVersion: "0", Limit: deadPodListPageLimit}
	for {
		podList, err := n.cfg.Client.CoreV1().Pods("").List(ctx, podOpts)
		if err != nil {
			n.recordDeadPodCensusErr("pods", err)
			return deadPodClusterCensus{}, false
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
					c.nonHostPodIPs = append(c.nonHostPodIPs, ip)
				}
				if isTerminal {
					c.terminalPodIPs[ip] = true
				} else {
					c.livePodIPs[ip] = true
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
		podOpts.Continue = podList.Continue
		podOpts.ResourceVersion = ""
	}

	nodeOpts := metav1.ListOptions{ResourceVersion: "0", Limit: deadPodListPageLimit}
	for {
		nodeList, err := n.cfg.Client.CoreV1().Nodes().List(ctx, nodeOpts)
		if err != nil {
			n.recordDeadPodCensusErr("nodes", err)
			return deadPodClusterCensus{}, false
		}
		for i := range nodeList.Items {
			nd := &nodeList.Items[i]
			for _, a := range nd.Status.Addresses {
				if ip, _, ok := canonicalIP(a.Address); ok {
					c.nodeIPs[ip] = true
				}
			}
			if pfx, perr := netip.ParsePrefix(strings.TrimSpace(nd.Spec.PodCIDR)); perr == nil {
				c.podCIDRs = append(c.podCIDRs, pfx)
			}
			for _, cidr := range nd.Spec.PodCIDRs {
				if pfx, perr := netip.ParsePrefix(strings.TrimSpace(cidr)); perr == nil {
					c.podCIDRs = append(c.podCIDRs, pfx)
				}
			}
		}
		if nodeList.Continue == "" {
			break
		}
		nodeOpts.Continue = nodeList.Continue
		nodeOpts.ResourceVersion = ""
	}

	sliceOpts := metav1.ListOptions{ResourceVersion: "0", Limit: deadPodListPageLimit}
	for {
		sliceList, err := n.cfg.Client.DiscoveryV1().EndpointSlices("").List(ctx, sliceOpts)
		if err != nil {
			n.recordDeadPodCensusErr("endpointslices", err)
			return deadPodClusterCensus{}, false
		}
		for i := range sliceList.Items {
			for _, ep := range sliceList.Items[i].Endpoints {
				for _, raw := range ep.Addresses {
					if ip, _, ok := canonicalIP(raw); ok {
						c.liveEndpointIPs[ip] = true
					}
				}
			}
		}
		if sliceList.Continue == "" {
			break
		}
		sliceOpts.Continue = sliceList.Continue
		sliceOpts.ResourceVersion = ""
	}
	return c, true
}

func (n *NetHealth) confirmedDeadPodIPs(ctx context.Context, candidates map[string]bool) (map[string]bool, bool) {
	census, ok := n.loadDeadPodCensus(ctx)
	if !ok {
		return nil, false
	}
	now := n.cfg.Clock.Now()
	livePodIPs := census.livePodIPs
	terminalPodIPs := census.terminalPodIPs
	liveEndpointIPs := census.liveEndpointIPs
	nodeIPs := census.nodeIPs
	nonHostPodIPs := census.nonHostPodIPs
	podCIDRs := census.podCIDRs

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
