// cni_pmtu.go — Wave 15 P2-2: Generic cross-node CNI overlay PMTUD
// blackhole guard (non-Nebula, strictly detect-only).
//
// Presence-gated: active ONLY when Nebula is absent and at least one generic
// CNI tunnel interface exists (cilium_vxlan, cilium_geneve, cilium_wg0,
// tunl0, vxlan.calico, flannel.1). Combines static tunnel/veth MTU vs
// uplink-MTU-minus-encap checks with a rate-limited (1 per 5m) DF-flagged
// ICMP probe rotating across peer nodes, distinguishing path blackholes from
// ambient peer unreachability (>=50% unreachable skips) and requiring 3
// consecutive failures across >=2 distinct peers before flagging.
package nethealth

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	defaultCNIPMTUProbeInterval = 5 * time.Minute
	defaultCNIPMTUConsecFails   = 3
	cniPMTUBlackholeEventReason = "CNIMTUBlackhole"
)

// cniTunnelOverheads maps well-known CNI overlay tunnel device names to their
// encapsulation header overhead in bytes.
var cniTunnelOverheads = map[string]int{
	"cilium_vxlan":  50,
	"vxlan.calico":  50,
	"flannel.1":     50,
	"cilium_geneve": 50,
	"cilium_wg0":    60,
	"tunl0":         20,
}

type cniPMTUState struct {
	lastProbeAt time.Time
	lastWarnAt  time.Time
	peerIdx     int
	consecFails int
	failedPeers map[string]struct{}
	blackholed  bool
}

type cniTunnelDev struct {
	name     string
	mtu      int
	overhead int
}

func (n *NetHealth) ensureCNIPMTUState() *cniPMTUState {
	if n.cniPMTU == nil {
		n.cniPMTU = &cniPMTUState{
			failedPeers: map[string]struct{}{},
		}
	}
	return n.cniPMTU
}

func (n *NetHealth) resetCNIPMTU() {
	if n.cniPMTU != nil {
		n.cniPMTU.consecFails = 0
		n.cniPMTU.failedPeers = map[string]struct{}{}
		n.cniPMTU.blackholed = false
	}
	if n.cniPMTUBlackhole != nil {
		n.cniPMTUBlackhole.Set(0)
	}
}

func (n *NetHealth) checkCNIPMTUGuard(ctx context.Context) {
	if n.cfg.CNIPMTUGuardMode == envx.ModeOff {
		n.resetCNIPMTU()
		n.cycles.WithLabelValues(checkCNIPMTU, "disabled").Inc()
		return
	}

	sysClassNet := n.cfg.sysClassNet
	if sysClassNet == "" {
		sysClassNet = defaultSysClassNet
	}
	hasNeb, tunnels := scanCNIOverlayIfaces(sysClassNet)
	if hasNeb || len(tunnels) == 0 {
		n.resetCNIPMTU()
		n.cycles.WithLabelValues(checkCNIPMTU, "gated").Inc()
		return
	}

	st := n.ensureCNIPMTUState()
	staticIssues := n.checkCNIStaticMTUs(sysClassNet, tunnels)

	now := n.cfg.Clock.Now()
	interval := n.cfg.CNIPMTUProbeInterval
	if interval <= 0 {
		interval = defaultCNIPMTUProbeInterval
	}
	if st.lastProbeAt.IsZero() || now.Sub(st.lastProbeAt) >= interval {
		n.runCNIPMTUDFProbe(ctx, st, tunnels, now)
	}

	activeBlackhole := len(staticIssues) > 0 || st.blackholed
	if n.cniPMTUBlackhole != nil {
		if activeBlackhole {
			n.cniPMTUBlackhole.Set(1)
		} else {
			n.cniPMTUBlackhole.Set(0)
		}
	}

	if len(staticIssues) > 0 {
		detail := fmt.Sprintf("%s: static MTU mismatch: %s (detect-only)",
			cniPMTUBlackholeEventReason, strings.Join(staticIssues, "; "))
		n.emitCNIPMTUWarning(ctx, detail)
	}
	n.cycles.WithLabelValues(checkCNIPMTU, "ok").Inc()
}

func scanCNIOverlayIfaces(sysClassNet string) (hasNebula bool, tunnels []cniTunnelDev) {
	ents, err := os.ReadDir(sysClassNet)
	if err != nil {
		return false, nil
	}
	for _, e := range ents {
		name := e.Name()
		if isNebulaIfaceName(name) {
			return true, nil
		}
		overhead, ok := cniTunnelOverheads[name]
		if !ok {
			continue
		}
		mtu := readIfaceMTU(sysClassNet, name)
		tunnels = append(tunnels, cniTunnelDev{
			name:     name,
			mtu:      mtu,
			overhead: overhead,
		})
	}
	sort.Slice(tunnels, func(i, j int) bool { return tunnels[i].name < tunnels[j].name })
	return false, tunnels
}

func isNebulaIfaceName(name string) bool {
	if strings.HasPrefix(name, "nebula") {
		return true
	}
	if strings.HasPrefix(name, "neb") && len(name) > 3 {
		for _, r := range name[3:] {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	return false
}

func readIfaceMTU(sysClassNet, name string) int {
	data, err := os.ReadFile(filepath.Join(sysClassNet, name, "mtu"))
	if err != nil {
		return 0
	}
	mtu, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || mtu <= 0 {
		return 0
	}
	return mtu
}

func (n *NetHealth) checkCNIStaticMTUs(sysClassNet string, tunnels []cniTunnelDev) []string {
	uplink := defaultRouteUplink(n.cfg.RouteFile)
	if uplink == "" {
		return nil
	}
	uplinkMTU := readIfaceMTU(sysClassNet, uplink)
	if uplinkMTU <= 0 {
		return nil
	}

	var issues []string
	maxAllowedPodMTU := uplinkMTU
	for _, t := range tunnels {
		limit := uplinkMTU - t.overhead
		if limit > 0 && limit < maxAllowedPodMTU {
			maxAllowedPodMTU = limit
		}
		if t.mtu > 0 && limit > 0 && t.mtu > limit {
			issues = append(issues, fmt.Sprintf("%s mtu=%d > %s(%d)-encap(%d)=%d",
				t.name, t.mtu, uplink, uplinkMTU, t.overhead, limit))
		}
	}

	ents, err := os.ReadDir(sysClassNet)
	if err != nil {
		return issues
	}
	var badVeths []string
	for _, e := range ents {
		name := e.Name()
		if !isPodVethName(name) {
			continue
		}
		mtu := readIfaceMTU(sysClassNet, name)
		if mtu > 0 && maxAllowedPodMTU > 0 && mtu > maxAllowedPodMTU {
			badVeths = append(badVeths, fmt.Sprintf("%s=%d", name, mtu))
			if len(badVeths) >= 5 {
				break
			}
		}
	}
	if len(badVeths) > 0 {
		issues = append(issues, fmt.Sprintf("pod_veths(%s) > max_allowed=%d",
			strings.Join(badVeths, ","), maxAllowedPodMTU))
	}
	return issues
}

func isPodVethName(name string) bool {
	if name == "lxc_health" {
		return false
	}
	return strings.HasPrefix(name, "lxc") ||
		strings.HasPrefix(name, "cali") ||
		strings.HasPrefix(name, "veth")
}

func defaultRouteUplink(routeFile string) string {
	if routeFile == "" {
		return ""
	}
	data, err := os.ReadFile(routeFile)
	if err != nil {
		return ""
	}
	bestMetric := int(^uint(0) >> 1)
	bestIface := ""
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		// Iface Destination Gateway Flags RefCnt Use Metric ...
		if len(f) < 7 || f[0] == "Iface" || f[1] != "00000000" {
			continue
		}
		iface := f[0]
		if iface == "lo" || isNebulaIfaceName(iface) {
			continue
		}
		if _, ok := cniTunnelOverheads[iface]; ok {
			continue
		}
		metric, err := strconv.Atoi(f[6])
		if err != nil {
			metric = 0
		}
		if bestIface == "" || metric < bestMetric {
			bestMetric = metric
			bestIface = iface
		}
	}
	return bestIface
}

func (n *NetHealth) runCNIPMTUDFProbe(ctx context.Context, st *cniPMTUState, tunnels []cniTunnelDev, now time.Time) {
	peers := n.cniPMTUPeerIPs(ctx)
	if len(peers) == 0 {
		return
	}
	st.lastProbeAt = now
	target := peers[st.peerIdx%len(peers)]
	st.peerIdx = (st.peerIdx + 1) % len(peers)

	probeSize := cniDFPayloadSize(tunnels, target)
	_, err := n.cfg.runHostCmd(ctx, []string{
		"ping", "-c", "1", "-W", "2", "-M", "do", "-s", strconv.Itoa(probeSize), target,
	})
	if err == nil {
		st.consecFails = 0
		st.failedPeers = map[string]struct{}{}
		st.blackholed = false
		return
	}

	// Distinguish a true DF PMTU blackhole from ambient peer/network
	// unreachability: if >=50% of sampled peers fail small pings, skip.
	checked := min(len(peers), 4)
	unreachable := 0
	targetReachable := false
	for i := range checked {
		p := peers[i]
		if i == 0 {
			p = target
		} else if p == target {
			p = peers[0]
		}
		ok, _ := n.cfg.ping(ctx, p, 1, 2, false)
		if p == target {
			targetReachable = ok
		}
		if !ok {
			unreachable++
		}
	}
	if checked > 0 && unreachable*2 >= checked {
		logger().Info("cni-pmtu-guard: skipping DF failure because >=50% peers unreachable",
			"unreachable", unreachable, "checked", checked)
		return
	}
	if !targetReachable {
		return
	}

	st.consecFails++
	st.failedPeers[target] = struct{}{}
	need := n.cfg.CNIPMTUConsecFails
	if need <= 0 {
		need = defaultCNIPMTUConsecFails
	}
	if st.consecFails >= need && len(st.failedPeers) >= 2 {
		st.blackholed = true
		peerList := make([]string, 0, len(st.failedPeers))
		for p := range st.failedPeers {
			peerList = append(peerList, p)
		}
		sort.Strings(peerList)
		detail := fmt.Sprintf("%s: DF ping size=%d failed %d consecutive probes across %d peers (%s) (detect-only)",
			cniPMTUBlackholeEventReason, probeSize, st.consecFails, len(peerList), strings.Join(peerList, ","))
		n.emitCNIPMTUWarning(ctx, detail)
	}
}

func cniDFPayloadSize(tunnels []cniTunnelDev, target string) int {
	overhead := 28 // 20B IPv4 + 8B ICMP
	if addr, err := netip.ParseAddr(target); err == nil && addr.Is6() {
		overhead = 48 // 40B IPv6 + 8B ICMPv6
	}
	minMTU := 0
	for _, t := range tunnels {
		if t.mtu > 0 && (minMTU == 0 || t.mtu < minMTU) {
			minMTU = t.mtu
		}
	}
	if minMTU <= 0 {
		return max(1400-overhead, 0)
	}
	payload := max(minMTU-overhead, 0)
	maxPayload := 9000 - overhead
	if payload > maxPayload {
		payload = maxPayload
	}
	return payload
}

func (n *NetHealth) cniPMTUPeerIPs(ctx context.Context) []string {
	if n.cfg.CNIPMTUPeersFn != nil {
		return n.cfg.CNIPMTUPeersFn(ctx)
	}
	var peers []string
	seen := map[string]bool{}
	add := func(name, ip string) {
		if n.cfg.NodeName != "" && name == n.cfg.NodeName {
			return
		}
		if net.ParseIP(ip) == nil || seen[ip] {
			return
		}
		seen[ip] = true
		peers = append(peers, ip)
	}
	if n.cfg.Census != nil {
		if nodes, ok := n.cfg.Census.Nodes(ctx); ok {
			for _, nd := range nodes {
				for _, a := range nd.InternalIPs {
					add(nd.Name, a)
				}
			}
		}
	} else if n.cfg.Client != nil {
		nodeOpts := metav1.ListOptions{ResourceVersion: "0", Limit: 500}
		for {
			nl, err := n.cfg.Client.CoreV1().Nodes().List(ctx, nodeOpts)
			if err != nil {
				logger().Warn("cni-pmtu: list nodes failed — peer scan incomplete",
					"error", err)
				break
			}
			for i := range nl.Items {
				nd := &nl.Items[i]
				for _, a := range nd.Status.Addresses {
					if a.Type == corev1.NodeInternalIP {
						add(nd.Name, a.Address)
					}
				}
			}
			if nl.Continue == "" {
				break
			}
			nodeOpts.Continue = nl.Continue
			nodeOpts.ResourceVersion = ""
		}
	}
	sort.Strings(peers)
	return peers
}

func (n *NetHealth) emitCNIPMTUWarning(ctx context.Context, detail string) {
	st := n.ensureCNIPMTUState()
	now := n.cfg.Clock.Now()
	if !st.lastWarnAt.IsZero() && now.Sub(st.lastWarnAt) < suspectLogCadence {
		return
	}
	st.lastWarnAt = now
	n.state.AppendLogWarn(detail)
	logger().Warn(detail)
	if n.cfg.Client != nil && n.cfg.NodeName != "" {
		ev := &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{
				Name:      fmt.Sprintf("cni-pmtu-guard.%s.%d", n.cfg.NodeName, now.UnixNano()),
				Namespace: "default",
			},
			InvolvedObject: corev1.ObjectReference{
				Kind: "Node",
				Name: n.cfg.NodeName,
			},
			Reason:         cniPMTUBlackholeEventReason,
			Message:        detail,
			Type:           corev1.EventTypeWarning,
			FirstTimestamp: metav1.NewTime(now),
			LastTimestamp:  metav1.NewTime(now),
			Count:          1,
			Source:         corev1.EventSource{Component: "node-host-agent"},
		}
		if _, err := n.cfg.Client.CoreV1().Events("default").Create(ctx, ev, metav1.CreateOptions{}); err != nil {
			logger().Warn("cni-pmtu: create warning event failed",
				"node", n.cfg.NodeName, "error", err)
		}
	}
}
