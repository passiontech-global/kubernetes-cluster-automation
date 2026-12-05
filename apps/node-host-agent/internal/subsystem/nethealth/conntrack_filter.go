// conntrack_filter.go — pure tuple filters/selectors separating
// conntrack entry matching from netlink syscalls for Wave-7 canary ports.
package nethealth

import (
	"net"
	"net/netip"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
)

// PressureFlowFilter describes a pure match predicate for conntrack
// pressure and stale-flow evictions (all-UDP, UDP/53, UNREPLIED UDP,
// or peer-scoped Nebula UDP/<port>).
type PressureFlowFilter struct {
	Proto         uint8
	DstPort       uint16
	PeerIPs       []net.IP
	UnrepliedOnly bool
}

// SelectPressureFlows returns the subset of flows matching f.
// Pure: performs no syscalls and never mutates the input slice.
// Non-matching protocols (e.g. TCP/ICMP), wrong ports, and
// ASSURED/SEEN_REPLY flows (when UnrepliedOnly is true) are excluded.
func SelectPressureFlows(flows []netlinkx.ConntrackFlow, f PressureFlowFilter) []netlinkx.ConntrackFlow {
	proto := f.Proto
	if proto == 0 {
		proto = unix.IPPROTO_UDP
	}

	var peerSet map[netip.Addr]struct{}
	if len(f.PeerIPs) > 0 {
		peerSet = make(map[netip.Addr]struct{}, len(f.PeerIPs))
		for _, ip := range f.PeerIPs {
			if a, ok := canonicalNetIP(ip); ok {
				peerSet[a] = struct{}{}
			}
		}
		if len(peerSet) == 0 {
			return nil
		}
	}

	var out []netlinkx.ConntrackFlow
	for _, flow := range flows {
		if flow.Forward.Protocol != proto {
			continue
		}
		if f.DstPort > 0 && flow.Forward.DstPort != f.DstPort {
			continue
		}
		if f.UnrepliedOnly && !flow.IsUnreplied() {
			continue
		}
		if peerSet != nil && !flowMatchesPeerSet(flow, peerSet) {
			continue
		}
		out = append(out, flow)
	}
	return out
}

// ExtractUDPConntrackDNATTargets returns the canonical IP strings of all
// UDP DNAT backend endpoints (replySrc != origDst) present in flows.
func ExtractUDPConntrackDNATTargets(flows []netlinkx.ConntrackFlow) map[string]bool {
	targets := make(map[string]bool)
	for _, flow := range flows {
		if replySrc, ok := udpDNATReplySrc(flow); ok {
			targets[replySrc.String()] = true
		}
	}
	return targets
}

// SelectDeadPodUDPFlows selects UDP conntrack DNAT flows whose reply
// source IP belongs to deadIPs (and differs from origDst, leaving pure
// SNAT/direct/live-pod/non-UDP flows untouched).
// Pure: performs no syscalls.
func SelectDeadPodUDPFlows(flows []netlinkx.ConntrackFlow, deadIPs []string) []netlinkx.ConntrackFlow {
	if len(deadIPs) == 0 {
		return nil
	}
	deadSet := make(map[netip.Addr]struct{}, len(deadIPs))
	for _, raw := range deadIPs {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		deadSet[addr.Unmap()] = struct{}{}
	}
	if len(deadSet) == 0 {
		return nil
	}

	var out []netlinkx.ConntrackFlow
	for _, flow := range flows {
		replySrc, ok := udpDNATReplySrc(flow)
		if !ok {
			continue
		}
		if _, dead := deadSet[replySrc]; !dead {
			continue
		}
		out = append(out, flow)
	}
	return out
}

func udpDNATReplySrc(flow netlinkx.ConntrackFlow) (netip.Addr, bool) {
	if flow.Forward.Protocol != unix.IPPROTO_UDP {
		return netip.Addr{}, false
	}
	origDst, okDst := canonicalNetIP(flow.Forward.DstIP)
	replySrc, okRep := canonicalNetIP(flow.Reverse.SrcIP)
	if !okDst || !okRep || replySrc == origDst {
		return netip.Addr{}, false
	}
	return replySrc, true
}

func flowMatchesPeerSet(flow netlinkx.ConntrackFlow, peers map[netip.Addr]struct{}) bool {
	if a, ok := canonicalNetIP(flow.Forward.DstIP); ok {
		if _, match := peers[a]; match {
			return true
		}
	}
	if a, ok := canonicalNetIP(flow.Forward.SrcIP); ok {
		if _, match := peers[a]; match {
			return true
		}
	}
	return false
}

func canonicalNetIP(ip net.IP) (netip.Addr, bool) {
	if len(ip) == 0 {
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}
