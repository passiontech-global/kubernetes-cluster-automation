// ipvs.go — shared kernel IPVS and link-safety inspection helpers reused
// across hostmetrics (k8s 1.35 readiness) and nethealth (orphan kube-proxy
// conflict detection & cleanup).
package netlinkx

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/vishvananda/netlink"
)

const ipvsScanMaxBytes = 256 << 10

// IsProtectedLink reports whether a link name is kernel-critical or
// host-dataplane infrastructure (empty name, loopback, Cilium interfaces,
// or Nebula overlay tunnels) that LinkDel must never delete.
func IsProtectedLink(name string) bool {
	return name == "" ||
		name == "lo" ||
		name == "lxc_health" ||
		strings.HasPrefix(name, "cilium_") ||
		strings.HasPrefix(name, "neb")
}

// IPVSLinkOperActive reports whether <sysClassNet>/<linkName>/operstate
// exists with a non-down operstate (dummy interfaces typically report
// "unknown" when brought UP and "down" only after link-down).
func IPVSLinkOperActive(sysClassNet, linkName string) bool {
	if sysClassNet == "" || linkName == "" {
		return false
	}
	data, err := os.ReadFile(filepath.Join(sysClassNet, linkName, "operstate"))
	if err != nil {
		return false
	}
	state := strings.ToLower(strings.TrimSpace(string(data)))
	return state != "" && state != "down"
}

// HasActiveIPVSServices inspects /proc/net/ip_vs (or /proc/1/net/ip_vs)
// for active IPVS virtual service rows (TCP, UDP, FWM, SCTP).
func HasActiveIPVSServices(ipvsFile string) bool {
	if ipvsFile == "" {
		return false
	}
	f, err := os.Open(ipvsFile)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(io.LimitReader(f, ipvsScanMaxBytes))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		switch fields[0] {
		case "TCP", "UDP", "SCTP", "FWM":
			return true
		}
	}
	return false
}

// HasAssignedIPs reports whether addrs contains at least one assigned
// non-loopback, non-link-local, non-unspecified IP address (such as VIPs
// programmed onto kube-ipvs0).
func HasAssignedIPs(addrs []netlink.Addr) bool {
	for _, a := range addrs {
		if a.IPNet == nil || a.IPNet.IP == nil {
			continue
		}
		ip := a.IPNet.IP
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		return true
	}
	return false
}
