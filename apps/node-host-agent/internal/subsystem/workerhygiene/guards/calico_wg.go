// calico_wg.go — wireguard.cali zombie peer detector and cross-node pod-CIDR
// route stall guard for Calico dataplanes. Both read kernel state through
// netlinkx seams, confirm sustained 3-sweep loss on Ready Kubernetes peer nodes,
// emit Prometheus gauges + latches, and remediate via tryRestartCalicoPod (which
// holds the cluster-wide concurrency=1 Lease lock and is exempt from LatchNodeOverloaded).
package guards

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	calicoWGInterface            = "wireguard.cali"
	calicoWGZombieConsecNeeded   = 3
	calicoWGZombieHandshakeStale = 10 * time.Minute
	calicoWGZombieZeroFlowMin    = 5 * time.Minute

	calicoCrossNodeConsecNeeded = 3

	calicoRouteKindLocalHost     = "local_host"
	calicoRouteKindCrossNodeCIDR = "cross_node_cidr"
)

type calicoWGPeerSample struct {
	lastTx        uint64
	lastRx        uint64
	consec        int
	zeroFlowSince time.Time
}

type calicoPeerNode struct {
	name             string
	internalIP       string
	wgPubKey         string
	vxlanTunnelIP    net.IP
	ipipTunnelIP     net.IP
	podCIDRs         []net.IPNet
	matchedWGAllowed []net.IPNet
}

func wgEndpointIP(endpoint string) string {
	if endpoint == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return ""
	}
	return ip.String()
}

func cidrContains(outer, inner net.IPNet) bool {
	oOnes, oBits := outer.Mask.Size()
	iOnes, iBits := inner.Mask.Size()
	if oBits != iBits || oOnes > iOnes {
		return false
	}
	return outer.Contains(inner.IP)
}

func cidrOverlapsNonDefault(a, b net.IPNet) bool {
	aOnes, aBits := a.Mask.Size()
	bOnes, bBits := b.Mask.Size()
	if aBits != 32 || bBits != 32 || aOnes <= 0 || bOnes <= 0 {
		return false
	}
	return cidrContains(a, b) || cidrContains(b, a)
}

func matchWGPeerToNode(wg netlinkx.WGPeer, peers []calicoPeerNode) int {
	if wg.PublicKey != "" {
		for i := range peers {
			if peers[i].wgPubKey != "" && peers[i].wgPubKey == wg.PublicKey {
				return i
			}
		}
	}
	if epIP := wgEndpointIP(wg.Endpoint); epIP != "" {
		for i := range peers {
			if peers[i].internalIP != "" && peers[i].internalIP == epIP {
				return i
			}
		}
	}
	matchedIdx := -1
	for i := range peers {
		for _, nodeCIDR := range peers[i].podCIDRs {
			matched := false
			for _, allowed := range wg.AllowedIPs {
				if cidrOverlapsNonDefault(nodeCIDR, allowed) {
					matched = true
					break
				}
			}
			if matched {
				if matchedIdx != -1 && matchedIdx != i {
					return -1 // ambiguous match across nodes
				}
				matchedIdx = i
				break
			}
		}
	}
	return matchedIdx
}

func isCalicoTunnelDev(dev string) bool {
	return dev == calicoWGInterface ||
		dev == "vxlan.calico" ||
		strings.HasPrefix(dev, "tunl") ||
		strings.HasPrefix(dev, "vxlan") ||
		strings.HasPrefix(dev, "wireguard")
}

func setCalicoRouteStallActive(d *wdeps.Deps, node, kind string, v float64) {
	if d == nil || d.CalicoRouteStallActive == nil || node == "" {
		return
	}
	d.CalicoRouteStallActive.WithLabelValues(node, kind).Set(v)
}

func (c *CalicoCheck) setWGPeerGauge(myNode, peerNode string, v float64) {
	if c.d == nil || c.d.CalicoWGPeerStalled == nil || myNode == "" || peerNode == "" {
		return
	}
	if c.stalledWGPeers == nil {
		c.stalledWGPeers = make(map[string]struct{})
	}
	c.stalledWGPeers[peerNode] = struct{}{}
	c.d.CalicoWGPeerStalled.WithLabelValues(myNode, peerNode).Set(v)
}

func (c *CalicoCheck) clearWGPeerState(myNode string) {
	for peerNode := range c.stalledWGPeers {
		if c.d != nil && c.d.CalicoWGPeerStalled != nil && myNode != "" {
			c.d.CalicoWGPeerStalled.WithLabelValues(myNode, peerNode).Set(0)
		}
		delete(c.stalledWGPeers, peerNode)
	}
	clear(c.wgSamples)
}

func censusNodeInternalIP(n kubeutil.CensusNode) string {
	for _, addr := range n.InternalIPs {
		if trimmed := strings.TrimSpace(addr); trimmed != "" {
			return trimmed
		}
	}
	if raw := strings.TrimSpace(n.Annotations["projectcalico.org/IPv4Address"]); raw != "" {
		ipStr, _, _ := strings.Cut(raw, "/")
		if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil && ip.To4() != nil {
			return ip.To4().String()
		}
	}
	return ""
}

func censusNodeIPv4PodCIDRs(n kubeutil.CensusNode) []net.IPNet {
	raw := n.PodCIDRs
	if len(raw) == 0 && strings.TrimSpace(n.PodCIDR) != "" {
		raw = []string{n.PodCIDR}
	}
	var out []net.IPNet
	seen := make(map[string]struct{}, len(raw))
	for _, s := range raw {
		ip, cidr, err := net.ParseCIDR(strings.TrimSpace(s))
		if err != nil || cidr == nil || ip.To4() == nil {
			continue
		}
		ones, bits := cidr.Mask.Size()
		if bits != 32 || ones <= 0 {
			continue
		}
		norm := net.IPNet{IP: ip.To4().Mask(cidr.Mask), Mask: cidr.Mask}
		key := norm.String()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, norm)
	}
	return out
}

// checkCalicoWGAndRoutes runs both the wireguard.cali zombie peer detector and
// the cross-node pod-CIDR route stall detector, sharing one cluster Nodes read.
func (c *CalicoCheck) checkCalicoWGAndRoutes(ctx context.Context, e *wdeps.CycleEnv, felix *corev1.Pod) {
	myNode := c.localNodeName(felix)
	if (c.d.Cfg.Client == nil && c.d.Cfg.Census == nil) || myNode == "" {
		c.clearWGPeerState(myNode)
		c.crossNodeRouteFails = 0
		setCalicoRouteStallActive(c.d, myNode, calicoRouteKindCrossNodeCIDR, 0)
		c.d.State.Exit(latchdefs.LatchCalicoWireGuardStalled, nil)
		c.d.State.Exit(latchdefs.LatchCalicoCrossNodeRouteMissing, nil)
		return
	}

	var censusNodes []kubeutil.CensusNode
	if c.d.Cfg.Census != nil {
		var ok bool
		censusNodes, ok = c.d.Cfg.Census.Nodes(ctx)
		if !ok {
			// Census unsynced/unhealthy — preserve existing streaks/latches (inconclusive).
			return
		}
	} else {
		nodes, err := c.d.Cfg.Client.CoreV1().Nodes().List(ctx, metav1.ListOptions{ResourceVersion: "0"})
		if err != nil {
			// Transient API failure — preserve existing streaks/latches (inconclusive).
			return
		}
		censusNodes = make([]kubeutil.CensusNode, len(nodes.Items))
		for i := range nodes.Items {
			censusNodes[i] = kubeutil.ProjectNode(&nodes.Items[i])
		}
	}

	peers := make([]calicoPeerNode, 0, len(censusNodes))
	for i := range censusNodes {
		n := censusNodes[i]
		if n.Name == myNode || n.Deleting || !n.NodeReady {
			continue
		}
		peers = append(peers, calicoPeerNode{
			name:          n.Name,
			internalIP:    censusNodeInternalIP(n),
			wgPubKey:      strings.TrimSpace(n.Annotations["projectcalico.org/WireguardPublicKey"]),
			vxlanTunnelIP: net.ParseIP(strings.TrimSpace(n.Annotations["projectcalico.org/IPv4VXLANTunnelAddr"])).To4(),
			ipipTunnelIP:  net.ParseIP(strings.TrimSpace(n.Annotations["projectcalico.org/IPv4IPIPTunnelAddr"])).To4(),
			podCIDRs:      censusNodeIPv4PodCIDRs(n),
		})
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].name < peers[j].name })

	c.checkCalicoWireGuardZombies(ctx, e, felix, myNode, peers)
	c.checkCalicoCrossNodeRoutes(ctx, e, felix, myNode, peers)
}

func (c *CalicoCheck) checkCalicoWireGuardZombies(ctx context.Context, e *wdeps.CycleEnv, felix *corev1.Pod, myNode string, peers []calicoPeerNode) {
	if _, err := os.Stat(filepath.Join(c.d.Cfg.SysClassNet, calicoWGInterface)); err != nil {
		if os.IsNotExist(err) {
			c.clearWGPeerState(myNode)
			c.d.State.Exit(latchdefs.LatchCalicoWireGuardStalled, nil)
		}
		return
	}
	if c.d.Cfg.Seams.Host.CalicoWGPeersFn == nil {
		return
	}
	wgPeers, err := c.d.Cfg.Seams.Host.CalicoWGPeersFn(1, calicoWGInterface)
	if err != nil {
		if errors.Is(err, unix.ENODEV) || errors.Is(err, os.ErrNotExist) {
			c.clearWGPeerState(myNode)
			c.d.State.Exit(latchdefs.LatchCalicoWireGuardStalled, nil)
		}
		// Any other read error is inconclusive — preserve streaks.
		return
	}

	if c.wgSamples == nil {
		c.wgSamples = make(map[string]*calicoWGPeerSample)
	}
	now := c.d.Cfg.Seams.Host.Clock.Now()
	seenPeers := make(map[string]struct{}, len(peers))
	var stalled []string

	for _, wgp := range wgPeers {
		idx := matchWGPeerToNode(wgp, peers)
		if idx < 0 {
			continue
		}
		peerName := peers[idx].name
		seenPeers[peerName] = struct{}{}

		// Record subnet AllowedIPs matched to this peer for cross-node route check.
		for _, aip := range wgp.AllowedIPs {
			ones, bits := aip.Mask.Size()
			if bits == 32 && ones > 0 && ones < 32 {
				peers[idx].matchedWGAllowed = append(peers[idx].matchedWGAllowed, aip)
			}
		}

		s := c.wgSamples[peerName]
		if s == nil || wgp.TxBytes < s.lastTx || wgp.RxBytes < s.lastRx {
			// Baseline cycle or kernel counter reset after wireguard.cali recreate.
			c.wgSamples[peerName] = &calicoWGPeerSample{
				lastTx: wgp.TxBytes,
				lastRx: wgp.RxBytes,
			}
			c.setWGPeerGauge(myNode, peerName, 0)
			continue
		}

		txDelta := wgp.TxBytes - s.lastTx
		rxDelta := wgp.RxBytes - s.lastRx
		s.lastTx = wgp.TxBytes
		s.lastRx = wgp.RxBytes

		oneWay := txDelta > 0 && rxDelta == 0
		if !oneWay {
			s.consec = 0
			s.zeroFlowSince = time.Time{}
			c.setWGPeerGauge(myNode, peerName, 0)
			continue
		}

		handshakeStale := false
		if !wgp.LastHandshake.IsZero() {
			s.zeroFlowSince = time.Time{}
			handshakeStale = now.Sub(wgp.LastHandshake) > calicoWGZombieHandshakeStale
		} else {
			if s.zeroFlowSince.IsZero() {
				s.zeroFlowSince = now
			}
			handshakeStale = now.Sub(s.zeroFlowSince) >= calicoWGZombieZeroFlowMin
		}

		if handshakeStale {
			s.consec++
		} else {
			s.consec = 0
		}

		if s.consec >= calicoWGZombieConsecNeeded {
			c.setWGPeerGauge(myNode, peerName, 1)
			stalled = append(stalled, fmt.Sprintf("%s(tx+=%d)", peerName, txDelta))
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: calico-hygiene wireguard.cali zombie peer=%s consec=%d/%d tx+=%d rx+=0",
				peerName, s.consec, calicoWGZombieConsecNeeded, txDelta))
		} else {
			c.setWGPeerGauge(myNode, peerName, 0)
			if handshakeStale {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: calico-hygiene wireguard.cali one-way peer=%s (%d/%d) tx+=%d rx+=0",
					peerName, s.consec, calicoWGZombieConsecNeeded, txDelta))
			}
		}
	}

	// Prune vanished or non-Ready peers cleanly so stale gauge series disappear.
	for oldPeer := range c.wgSamples {
		if _, ok := seenPeers[oldPeer]; !ok {
			delete(c.wgSamples, oldPeer)
		}
	}
	for oldPeer := range c.stalledWGPeers {
		if _, ok := seenPeers[oldPeer]; !ok {
			if c.d.CalicoWGPeerStalled != nil && myNode != "" {
				c.d.CalicoWGPeerStalled.DeleteLabelValues(myNode, oldPeer)
			}
			delete(c.stalledWGPeers, oldPeer)
		}
	}

	if len(stalled) == 0 {
		c.d.State.Exit(latchdefs.LatchCalicoWireGuardStalled, nil)
		return
	}

	detail := strings.Join(stalled, ",")
	c.d.State.Enter(latchdefs.LatchCalicoWireGuardStalled, detail)
	if c.tryRestartCalicoPod(ctx, e, felix, calicoRestartOpts{
		kindLabel:           "wireguard-zombie-peer",
		actionCounterLabel:  "pod_delete",
		actionReason:        "wireguard.cali zombie peer(s): " + detail,
		allowOverloadedNode: true,
	}) {
		clear(c.wgSamples)
	}
}

func peerExpectedCrossNodeTargets(p calicoPeerNode) (cidrs []net.IPNet, tunnelIPs []net.IP) {
	if len(p.matchedWGAllowed) > 0 {
		return p.matchedWGAllowed, nil
	}
	// If Calico IPAM tunnel endpoint sits outside Node.Spec.PodCIDR, match the
	// Calico IPAM block containing that tunnel address instead of an unused CCM PodCIDR.
	hasMismatchTunnel := false
	for _, tip := range []net.IP{p.vxlanTunnelIP, p.ipipTunnelIP} {
		if tip == nil {
			continue
		}
		coveredByPodCIDR := false
		for _, c := range p.podCIDRs {
			if c.Contains(tip) {
				coveredByPodCIDR = true
				break
			}
		}
		if !coveredByPodCIDR {
			hasMismatchTunnel = true
			tunnelIPs = append(tunnelIPs, tip)
		}
	}
	if hasMismatchTunnel {
		return nil, tunnelIPs
	}
	return p.podCIDRs, nil
}

func routeMatchesPeerNode(r netlinkx.MainRoute, peerIP net.IP) bool {
	ones, bits := r.Dst.Mask.Size()
	if bits != 32 || ones <= 0 {
		return false
	}
	if isCalicoTunnelDev(r.Dev) {
		return true
	}
	return peerIP != nil && r.Via != nil && r.Via.Equal(peerIP)
}

func hasWGRouteForCIDR(routes []netlinkx.MainRoute, want net.IPNet) bool {
	for _, r := range routes {
		if r.Dev != calicoWGInterface {
			continue
		}
		ones, bits := r.Dst.Mask.Size()
		if bits != 32 || ones <= 0 {
			continue
		}
		if cidrOverlapsNonDefault(r.Dst, want) {
			return true
		}
	}
	return false
}

func hasRouteForCIDR(routes []netlinkx.MainRoute, want net.IPNet, peerIP net.IP) bool {
	for _, r := range routes {
		if !routeMatchesPeerNode(r, peerIP) {
			continue
		}
		if cidrOverlapsNonDefault(r.Dst, want) {
			return true
		}
	}
	return false
}

func hasRouteForTunnelIP(routes []netlinkx.MainRoute, tip, peerIP net.IP) bool {
	for _, r := range routes {
		if !routeMatchesPeerNode(r, peerIP) {
			continue
		}
		if r.Dst.Contains(tip) {
			return true
		}
	}
	return false
}

func (c *CalicoCheck) checkCalicoCrossNodeRoutes(ctx context.Context, e *wdeps.CycleEnv, felix *corev1.Pod, myNode string, peers []calicoPeerNode) {
	if len(peers) == 0 {
		c.crossNodeRouteFails = 0
		setCalicoRouteStallActive(c.d, myNode, calicoRouteKindCrossNodeCIDR, 0)
		c.d.State.Exit(latchdefs.LatchCalicoCrossNodeRouteMissing, nil)
		return
	}
	if c.d.Cfg.Seams.Host.CalicoMainRoutesFn == nil {
		return
	}
	mainRoutes, err := c.d.Cfg.Seams.Host.CalicoMainRoutesFn(1)
	if err != nil {
		// Inconclusive netlink route read — preserve streak.
		return
	}

	checkedAny := false
	var missing []string
	for _, p := range peers {
		if len(p.matchedWGAllowed) > 0 {
			checkedAny = true
			for _, want := range p.matchedWGAllowed {
				if !hasWGRouteForCIDR(mainRoutes, want) {
					missing = append(missing, fmt.Sprintf("%s=%s", p.name, want.String()))
				}
			}
			continue
		}
		cidrs, tunnelIPs := peerExpectedCrossNodeTargets(p)
		if len(cidrs) == 0 && len(tunnelIPs) == 0 {
			continue
		}
		checkedAny = true
		peerIP := net.ParseIP(p.internalIP).To4()
		for _, want := range cidrs {
			if !hasRouteForCIDR(mainRoutes, want, peerIP) {
				missing = append(missing, fmt.Sprintf("%s=%s", p.name, want.String()))
			}
		}
		for _, tip := range tunnelIPs {
			if !hasRouteForTunnelIP(mainRoutes, tip, peerIP) {
				missing = append(missing, fmt.Sprintf("%s=tunnel:%s", p.name, tip.String()))
			}
		}
	}

	if !checkedAny || len(missing) == 0 {
		c.crossNodeRouteFails = 0
		setCalicoRouteStallActive(c.d, myNode, calicoRouteKindCrossNodeCIDR, 0)
		c.d.State.Exit(latchdefs.LatchCalicoCrossNodeRouteMissing, nil)
		return
	}

	sample := strings.Join(missing[:min(3, len(missing))], ",")
	if subframe.Pending(calicoCrossNodeConsecNeeded, &c.crossNodeRouteFails, fmt.Sprintf(
		"suspect: calico-hygiene missing cross-node pod-CIDR route(s) (count=%d sample=%s)",
		len(missing), sample), c.d.State.AppendLog) {
		setCalicoRouteStallActive(c.d, myNode, calicoRouteKindCrossNodeCIDR, 0)
		return
	}

	setCalicoRouteStallActive(c.d, myNode, calicoRouteKindCrossNodeCIDR, 1)
	c.d.State.Enter(latchdefs.LatchCalicoCrossNodeRouteMissing, sample)
	if c.tryRestartCalicoPod(ctx, e, felix, calicoRestartOpts{
		kindLabel:           "cross-node-route",
		actionCounterLabel:  "route_stall_pod_delete",
		actionReason:        fmt.Sprintf("missing cross-node pod-CIDR routes (%d missing, sample=%s)", len(missing), sample),
		allowOverloadedNode: true,
	}) {
		c.crossNodeRouteFails = 0
	}
}
