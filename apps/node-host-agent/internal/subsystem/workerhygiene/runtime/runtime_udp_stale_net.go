// runtime_udp_stale_net.go — netns representative resolution, PodCIDR/Cilium-IP
// resolution, and TTL-cached EndpointSlice listing for UDPStaleCheck.
// Split out of runtime_udp_stale.go.
package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// pausePIDs returns the PIDs of LIVE pause (sandbox infra) tasks from
// the once-per-cycle containerd task map — i.e. only K8s pod netns.
// The old code used every host PID (or PidsOnce), which swept host and
// Concourse container netns and could destroy unrelated sockets.
func (c *UDPStaleCheck) pausePIDs(e *wdeps.CycleEnv) ([]int, bool) {
	tasks, complete := c.d.CycleTasks(e)
	if !complete {
		return nil, false
	}
	seen := map[int]bool{}
	var pids []int
	for _, ts := range tasks {
		for _, t := range ts {
			if !t.Live || t.PID <= 0 || (t.Name != "pause" && t.Name != "POD") {
				continue
			}
			if seen[t.PID] {
				continue
			}
			seen[t.PID] = true
			pids = append(pids, t.PID)
		}
	}
	return pids, true
}

func (c *UDPStaleCheck) podNetnsReps(pids []int) ([]udpNetnsRep, bool) {
	hostLink, err := os.Readlink(c.d.Proc.File(1, "ns", "net"))
	if err != nil || hostLink == "" {
		// Fail closed: without PID 1's netns link we cannot distinguish host-netns
		// pause/infra processes from isolated pod netns (risk of host SOCK_DESTROY).
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: udp-stale-socket host netns readlink %s failed: %v — fail closed",
			c.d.Proc.File(1, "ns", "net"), err))
		return nil, true
	}
	seen := map[string]bool{hostLink: true}
	var reps []udpNetnsRep
	readErr := false
	for _, pid := range pids {
		if pid == 1 {
			continue
		}
		link, err := os.Readlink(c.d.Proc.File(pid, "ns", "net"))
		if err != nil {
			if !procfs.IsGone(err) {
				readErr = true
			}
			continue
		}
		if seen[link] {
			continue
		}
		seen[link] = true
		reps = append(reps, udpNetnsRep{pid: pid, link: link})
	}
	return reps, readErr
}

// resolvePodCIDRs merges every Node's PodCIDR/PodCIDRs (one cached
// watch LIST at RV=0) and records the cilium-health AND cilium-host IPs
// advertised on node annotations so they can be subtracted from kill
// candidates. The annotation read is NEVER skipped by a
// UDPStalePodCIDRs override: overriding the CIDR list must not expose
// cilium-host as a dead backend.
func (c *UDPStaleCheck) resolvePodCIDRs(ctx context.Context) []*net.IPNet {
	raw := strings.TrimSpace(c.d.Cfg.Wave3.UDPStalePodCIDRs)
	// Base.Clock may be nil (the live clock is Seams.Host.Clock) —
	// always read the armed seam, never the promoted fallback.
	now := c.d.Cfg.Seams.Host.Clock.Now()

	var nets []*net.IPNet
	if raw != "" {
		// Operator override supplies the CIDRs, but NOT the exempt IPs.
		for part := range strings.SplitSeq(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if _, ipNet, err := net.ParseCIDR(part); err == nil {
				nets = append(nets, ipNet)
			}
		}
	} else if len(c.cachedCIDR) > 0 && now.Sub(c.cidrCachedAt) < udpPodCIDRCacheTTL {
		nets = c.cachedCIDR
	}

	refreshHealth := c.healthCachedAt.IsZero() || now.Sub(c.healthCachedAt) >= udpPodCIDRCacheTTL
	refreshCIDRs := raw == "" && !(len(c.cachedCIDR) > 0 && now.Sub(c.cidrCachedAt) < udpPodCIDRCacheTTL)
	if refreshHealth || refreshCIDRs {
		if cNodes, ok := c.loadNodes(ctx); ok {
			seen := map[string]bool{}
			health := map[string]bool{}
			var nodeNets []*net.IPNet
			for i := range cNodes {
				node := &cNodes[i]
				for _, anno := range []string{ciliumIPv4HealthAnno, ciliumIPv6HealthAnno,
					ciliumIPv4HostAnno, ciliumIPv6HostAnno} {
					if s := canonicalIP(node.Annotations[anno]); s != "" {
						health[s] = true
					}
				}
				rawCIDRs := node.PodCIDRs
				if len(rawCIDRs) == 0 && node.PodCIDR != "" {
					rawCIDRs = []string{node.PodCIDR}
				}
				for _, cidr := range rawCIDRs {
					cidr = strings.TrimSpace(cidr)
					if cidr == "" || seen[cidr] {
						continue
					}
					if _, ipNet, err := net.ParseCIDR(cidr); err == nil {
						seen[cidr] = true
						nodeNets = append(nodeNets, ipNet)
					}
				}
			}
			// Keep the annotation set even under a CIDR override —
			// the health/host IPs are exempt on EVERY port.
			c.cachedHealth = health
			c.healthCachedAt = now
			if raw == "" && len(nodeNets) > 0 {
				c.cachedCIDR = nodeNets
				c.cidrCachedAt = now
				nets = nodeNets
			}
		}
	}
	if raw == "" && len(nets) == 0 {
		nets = c.cachedCIDR // keep the last good view on a failed LIST
	}
	return nets
}

func ipInAnyCIDR(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func canonicalIP(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ""
	}
	return ip.String()
}

type udpSlicePort struct {
	port     int32
	protocol corev1.Protocol
}

type udpSliceEndpoint struct {
	addresses []string
	serving   *bool
	ready     *bool
}

type udpSliceView struct {
	ports     []udpSlicePort
	endpoints []udpSliceEndpoint
}

func (c *UDPStaleCheck) loadNodes(ctx context.Context) ([]kubeutil.CensusNode, bool) {
	if c.d.Cfg.Census != nil {
		if nodes, ok := c.d.Cfg.Census.Nodes(ctx); ok {
			return nodes, true
		}
	}
	if c.d.Cfg.Client == nil {
		return nil, false
	}
	nodes, err := c.d.Cfg.Client.CoreV1().Nodes().List(ctx, metav1.ListOptions{ResourceVersion: "0"})
	if err != nil {
		return nil, false
	}
	out := make([]kubeutil.CensusNode, len(nodes.Items))
	for i := range nodes.Items {
		n := &nodes.Items[i]
		out[i] = kubeutil.CensusNode{
			Name:        n.Name,
			PodCIDR:     n.Spec.PodCIDR,
			PodCIDRs:    n.Spec.PodCIDRs,
			Annotations: n.Annotations,
		}
	}
	return out, true
}

func (c *UDPStaleCheck) censusEndpointSliceViews(ctx context.Context) ([]udpSliceView, bool) {
	if c.d.Cfg.Census == nil {
		return nil, false
	}
	slices, ok := c.d.Cfg.Census.EndpointSlices(ctx)
	if !ok {
		return nil, false
	}
	views := make([]udpSliceView, len(slices))
	for i := range slices {
		sl := &slices[i]
		var ports []udpSlicePort
		for _, p := range sl.Ports {
			if p.Port == nil || p.Protocol == nil {
				continue
			}
			ports = append(ports, udpSlicePort{port: *p.Port, protocol: *p.Protocol})
		}
		eps := make([]udpSliceEndpoint, len(sl.Endpoints))
		for j, ep := range sl.Endpoints {
			eps[j] = udpSliceEndpoint{
				addresses: ep.Addresses,
				serving:   ep.Serving,
				ready:     ep.Ready,
			}
		}
		views[i] = udpSliceView{ports: ports, endpoints: eps}
	}
	return views, true
}

func (c *UDPStaleCheck) listEndpointSliceViews(ctx context.Context) ([]udpSliceView, error) {
	if views, ok := c.censusEndpointSliceViews(ctx); ok {
		return views, nil
	}
	now := c.d.Cfg.Seams.Host.Clock.Now()
	if c.cachedSlices != nil && now.Sub(c.slicesCachedAt) < udpEndpointSliceCacheTTL {
		return c.cachedSlices, nil
	}
	if c.d.Cfg.Client == nil {
		return nil, errors.New("udp-stale: k8s client nil")
	}
	listOpts := metav1.ListOptions{ResourceVersion: "0"}
	sliceList, err := c.d.Cfg.Client.DiscoveryV1().EndpointSlices("").List(ctx, listOpts)
	if err != nil {
		return nil, err
	}
	views := make([]udpSliceView, len(sliceList.Items))
	for i := range sliceList.Items {
		sl := &sliceList.Items[i]
		var ports []udpSlicePort
		for _, p := range sl.Ports {
			if p.Port == nil || p.Protocol == nil {
				continue
			}
			ports = append(ports, udpSlicePort{port: *p.Port, protocol: *p.Protocol})
		}
		eps := make([]udpSliceEndpoint, len(sl.Endpoints))
		for j, ep := range sl.Endpoints {
			eps[j] = udpSliceEndpoint{
				addresses: ep.Addresses,
				serving:   ep.Conditions.Serving,
				ready:     ep.Conditions.Ready,
			}
		}
		views[i] = udpSliceView{ports: ports, endpoints: eps}
	}
	c.cachedSlices = views
	c.slicesCachedAt = now
	return views, nil
}

func (c *UDPStaleCheck) collectUDPSlices(
	slices []udpSliceView,
	localPodIPs map[string]bool,
	backfillLocal bool,
) (map[uint16]map[string]bool, map[string]bool) {
	udpPorts := make(map[uint16]map[string]bool)
	sliceEndpoints := map[string]bool{}
	for i := range slices {
		sl := &slices[i]
		hasUDPPort := false
		for _, p := range sl.ports {
			if p.port > 0 && p.port <= 65535 && p.protocol == corev1.ProtocolUDP {
				hasUDPPort = true
				break
			}
		}
		if !hasUDPPort {
			continue
		}
		liveByAddr := map[string]bool{}
		for _, ep := range sl.endpoints {
			serving := ep.serving != nil && *ep.serving
			if ep.serving == nil && (ep.ready == nil || *ep.ready) {
				serving = true
			}
			for _, addr := range ep.addresses {
				if s := canonicalIP(addr); s != "" {
					if _, seen := liveByAddr[s]; !seen || serving {
						liveByAddr[s] = serving
					}
				}
			}
		}
		for _, p := range sl.ports {
			if p.port <= 0 || p.port > 65535 || p.protocol != corev1.ProtocolUDP {
				continue
			}
			port := uint16(p.port)
			active := udpPorts[port]
			if active == nil {
				active = map[string]bool{}
				udpPorts[port] = active
			}
			for s, serving := range liveByAddr {
				epKey := ipPort{ip: s, port: port}.key()
				c.everSeenUDP.Add(epKey)
				sliceEndpoints[epKey] = true
				if serving {
					active[s] = true
				}
			}
			if backfillLocal {
				for ip := range localPodIPs {
					epKey := ipPort{ip: ip, port: port}.key()
					c.everSeenUDP.Add(epKey)
					sliceEndpoints[epKey] = true
				}
			}
		}
	}
	return udpPorts, sliceEndpoints
}
