// cni_reclaim.go — W10-6 systemd-networkd CNI interface reclaim guard.
//
// Detects systemd-networkd reload/reexec events accompanied by carrier
// or IP loss on cilium_host / cilium_net, raises state-cni-interface-reclaimed
// (CNIInterfaceReclaimed NodeCondition), and performs rate-limited
// cilium-agent recovery (respecting nodecoord maintenance holds and the
// shared last-cilium-restart budget).
package nethealth

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
)

const (
	networkdUnit           = "systemd-networkd.service"
	networkdReloadWindow   = 10 * time.Minute
	networkdBootStartGrace = 2 * time.Minute
	ciliumRestartBudget    = "last-cilium-restart"
	ciliumAgentComm        = "cilium-agent"
	ciliumHostIface        = "cilium_host"
	ciliumNetIface         = "cilium_net"
)

func (n *NetHealth) checkCNIInterfaceReclaimed(ctx context.Context) {
	sysClassNet := n.cfg.sysClassNet
	if sysClassNet == "" {
		sysClassNet = defaultSysClassNet
	}
	hostExists, hostAbort := statIfaceExists(filepath.Join(sysClassNet, ciliumHostIface))
	if hostAbort != nil {
		n.state.SuspectLog("cni-reclaim-sysfs",
			fmt.Sprintf("cni-interface-reclaimed: stat %s/%s failed: %v", sysClassNet, ciliumHostIface, hostAbort),
			suspectLogCadence)
		n.cycles.WithLabelValues(checkCNIReclaim, "abort").Inc()
		return
	}
	netExists, netAbort := statIfaceExists(filepath.Join(sysClassNet, ciliumNetIface))
	if netAbort != nil {
		n.state.SuspectLog("cni-reclaim-sysfs",
			fmt.Sprintf("cni-interface-reclaimed: stat %s/%s failed: %v", sysClassNet, ciliumNetIface, netAbort),
			suspectLogCadence)
		n.cycles.WithLabelValues(checkCNIReclaim, "abort").Inc()
		return
	}
	if !hostExists && !netExists {
		n.ciliumNetHadRoutableIP = false
		n.stateExit(latchdefs.LatchCNIInterfaceReclaimed)
		n.cycles.WithLabelValues(checkCNIReclaim, "gated").Inc()
		return
	}

	linkAddrsFn := n.cfg.linkAddrsFn
	if linkAddrsFn == nil {
		linkAddrsFn = netlinkx.LinkAddrs
	}

	var drops []string
	if hostExists {
		reason, abort := inspectCNILink(sysClassNet, ciliumHostIface, linkAddrsFn, n.cfg.readFileFn, true, nil)
		if abort != nil {
			n.state.SuspectLog("cni-reclaim-netlink",
				fmt.Sprintf("cni-interface-reclaimed: %s probe failed: %v", ciliumHostIface, abort),
				suspectLogCadence)
			n.cycles.WithLabelValues(checkCNIReclaim, "abort").Inc()
			return
		}
		if reason != "" {
			drops = append(drops, reason)
		}
	}
	if netExists {
		reason, abort := inspectCNILink(sysClassNet, ciliumNetIface, linkAddrsFn, n.cfg.readFileFn, false, &n.ciliumNetHadRoutableIP)
		if abort != nil {
			n.state.SuspectLog("cni-reclaim-netlink",
				fmt.Sprintf("cni-interface-reclaimed: %s probe failed: %v", ciliumNetIface, abort),
				suspectLogCadence)
			n.cycles.WithLabelValues(checkCNIReclaim, "abort").Inc()
			return
		}
		if reason != "" {
			drops = append(drops, reason)
		}
	}

	if len(drops) == 0 {
		// Healthy: record current networkd MainPID baseline (if available)
		// and clear any held latch.
		if n.cfg.Systemd != nil {
			if pid, err := n.cfg.Systemd.MainPID(ctx, networkdUnit); err == nil && pid > 0 {
				n.networkdPrevPID = pid
			}
		}
		n.stateExit(latchdefs.LatchCNIInterfaceReclaimed)
		n.cycles.WithLabelValues(checkCNIReclaim, "ok").Inc()
		return
	}

	reloaded := n.detectNetworkdReload(ctx)
	held := n.state.Exists(latchdefs.LatchCNIInterfaceReclaimed)
	if !reloaded && !held {
		n.cycles.WithLabelValues(checkCNIReclaim, "ok").Inc()
		return
	}

	evidence := strings.Join(drops, "; ")
	if reloaded {
		evidence += "; systemd-networkd reload/reexec"
	}
	n.state.Enter(latchdefs.LatchCNIInterfaceReclaimed, evidence)

	if n.holdEmergencyHeal(ctx) {
		n.state.SuspectLog("cni-reclaim-held",
			fmt.Sprintf("suspect: cni-interface-reclaimed (%s) — cilium-agent restart held by maintenance window, skip", evidence),
			suspectLogCadence)
		n.cycles.WithLabelValues(checkCNIReclaim, "ok").Inc()
		return
	}
	if !n.state.RateTrySpend(ciliumRestartBudget, n.cfg.MinRestart) {
		n.state.SuspectLog("cni-reclaim-cooldown",
			fmt.Sprintf("suspect: cni-interface-reclaimed (%s) — cilium-agent restart cooldown (<%s), skip", evidence, n.cfg.MinRestart),
			suspectLogCadence)
		n.cycles.WithLabelValues(checkCNIReclaim, "ok").Inc()
		return
	}

	n.stampLocalRemediation(ctx)
	n.recoverCiliumAgent(evidence)
	n.cycles.WithLabelValues(checkCNIReclaim, "ok").Inc()
}

func findVerifiedCiliumAgentPID(pfs procfs.FS) int {
	pids, err := pfs.PIDs()
	if err != nil {
		return 0
	}
	slices.Sort(pids)
	hostNetNS, hasHostNetNS := readNetNS(pfs, 1)
	for _, pid := range pids {
		st, ok := pfs.Stat(pid)
		if !ok || !st.HasComm || st.Comm != ciliumAgentComm {
			continue
		}
		if len(st.Fields) > 0 && (st.Fields[0] == "Z" || st.Fields[0] == "X" || st.Fields[0] == "x") {
			continue
		}
		ruid, euid, err := pfs.StatusUIDs(pid)
		if err != nil || ruid != 0 || euid != 0 {
			continue
		}
		if !isValidCiliumCgroup(pfs.File(pid, "cgroup")) {
			continue
		}
		if !isValidCiliumExe(pfs.File(pid, "exe")) {
			continue
		}
		if hasHostNetNS {
			if pidNetNS, ok := readNetNS(pfs, pid); !ok || pidNetNS != hostNetNS {
				continue
			}
		}
		return pid
	}
	return 0
}

func isValidCiliumCgroup(cgroupPath string) bool {
	data, err := os.ReadFile(cgroupPath)
	if err != nil {
		return false
	}
	cg := strings.TrimSpace(string(data))
	if cg == "" || strings.Contains(cg, "user.slice") {
		return false
	}
	return strings.Contains(cg, "kubepods") ||
		strings.Contains(cg, "system.slice") ||
		strings.Contains(cg, "k0sworker") ||
		strings.Contains(cg, "k0scontroller")
}

func isValidCiliumExe(exePath string) bool {
	target, err := os.Readlink(exePath)
	if err != nil {
		return false
	}
	target = strings.TrimSuffix(target, " (deleted)")
	switch target {
	case "/usr/bin/cilium-agent",
		"/usr/local/bin/cilium-agent",
		"/bin/cilium-agent",
		"/usr/sbin/cilium-agent",
		"/sbin/cilium-agent":
		return true
	default:
		return false
	}
}

func readNetNS(pfs procfs.FS, pid int) (string, bool) {
	link, err := os.Readlink(pfs.File(pid, "ns", "net"))
	if err != nil || link == "" {
		return "", false
	}
	return link, true
}

func (n *NetHealth) recoverCiliumAgent(evidence string) {
	procRoot := n.cfg.procRoot
	if procRoot == "" {
		procRoot = defaultProcRoot
	}
	killFn := n.cfg.killFn
	if killFn == nil {
		killFn = syscall.Kill
	}
	pfs := procfs.New(procRoot)
	pid := findVerifiedCiliumAgentPID(pfs)
	if pid <= 0 {
		n.state.AppendLog(fmt.Sprintf(
			"suspect: cni-interface-reclaimed (%s) — no verified live cilium-agent pid to kill", evidence))
		return
	}
	comm, startTime, ok := pfs.Identity(pid)
	if !ok {
		n.state.AppendLog(fmt.Sprintf(
			"suspect: cni-interface-reclaimed (%s) — cilium-agent pid=%d identity unreadable", evidence, pid))
		return
	}
	if err := pfs.KillPIDVerified(killFn, pid, syscall.SIGKILL, comm, startTime); err != nil {
		n.state.AppendLog(fmt.Sprintf(
			"suspect: cni-interface-reclaimed (%s) — kill cilium-agent pid=%d failed: %v", evidence, pid, err))
		return
	}
	n.state.AppendLog(fmt.Sprintf(
		"%s container - cni-interface-reclaimed (%s) (kubelet will restart)",
		latchdefs.ActionCiliumAgentKill, evidence))
	n.actions.WithLabelValues(checkCNIReclaim, "sigkill").Inc()
}

func (n *NetHealth) detectNetworkdReload(ctx context.Context) bool {
	up, upErr := procfs.UptimeSeconds(n.cfg.UptimeFile)
	if upErr == nil && up <= networkdReloadWindow.Seconds() {
		return false
	}
	if n.cfg.Systemd != nil {
		if pid, err := n.cfg.Systemd.MainPID(ctx, networkdUnit); err == nil && pid > 0 {
			prev := n.networkdPrevPID
			n.networkdPrevPID = pid
			if prev != 0 && pid != prev {
				return true
			}
		}
		if age, err := n.cfg.Systemd.ActiveAge(ctx, networkdUnit); err == nil && age >= 0 && age <= networkdReloadWindow {
			if upErr != nil {
				return true
			}
			upDur := time.Duration(up * float64(time.Second))
			if upDur-age > networkdBootStartGrace {
				return true
			}
		}
	}
	if n.cfg.journalExecFn != nil {
		lookback := networkdReloadWindow
		if upErr == nil {
			upDur := time.Duration(up * float64(time.Second))
			if upDur > networkdBootStartGrace && upDur-networkdBootStartGrace < lookback {
				lookback = upDur - networkdBootStartGrace
			}
		}
		since := n.cfg.Clock.Now().Add(-lookback).Format("2006-01-02 15:04:05")
		out, err := n.cfg.journalExecFn(ctx, "-u", networkdUnit, "--since", since, "--no-pager", "-o", "cat")
		if err == nil && hasNetworkdReloadEvidence(out) {
			return true
		}
	}
	return false
}

func hasNetworkdReloadEvidence(out string) bool {
	for line := range strings.SplitSeq(out, "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if l == "" {
			continue
		}
		if strings.Contains(l, "reloading") ||
			strings.Contains(l, "reloaded") ||
			strings.Contains(l, "re-executing") ||
			strings.Contains(l, "reexecuting") ||
			strings.Contains(l, "enumeration completed") ||
			strings.Contains(l, "started network configuration") {
			return true
		}
		if (strings.Contains(l, ciliumHostIface) || strings.Contains(l, ciliumNetIface)) &&
			(strings.Contains(l, "lost carrier") ||
				strings.Contains(l, "unmanaged") ||
				strings.Contains(l, "reconfiguring") ||
				strings.Contains(l, "configuring") ||
				strings.Contains(l, "removed") ||
				strings.Contains(l, "link down")) {
			return true
		}
	}
	return false
}

func statIfaceExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

func inspectCNILink(
	sysClassNet, iface string,
	linkAddrsFn func(int, string) ([]netlink.Addr, error),
	readFileFn func(string) ([]byte, error),
	requireRoutableIP bool,
	prevHadIP *bool,
) (string, error) {
	if readFileFn == nil {
		readFileFn = os.ReadFile
	}
	var issues []string
	carrierPath := filepath.Join(sysClassNet, iface, "carrier")
	if b, err := readFileFn(carrierPath); err == nil {
		val := strings.TrimSpace(string(b))
		if val != "1" {
			issues = append(issues, fmt.Sprintf("%s carrier=%s", iface, val))
		}
	} else {
		// Linux sysfs returns EINVAL (not ENOENT) when reading carrier on an
		// administratively DOWN (!IFF_UP) link, so fall back to operstate on
		// any carrier read error.
		opPath := filepath.Join(sysClassNet, iface, "operstate")
		if ob, oerr := readFileFn(opPath); oerr == nil {
			op := strings.TrimSpace(string(ob))
			if op == "down" {
				issues = append(issues, fmt.Sprintf("%s operstate=%s", iface, op))
			}
		}
	}

	addrs, err := linkAddrsFn(1, iface)
	if err != nil {
		if isMissingLinkErr(err) {
			issues = append(issues, iface+" link missing")
		} else {
			return "", err
		}
	} else {
		hasIP := hasRoutableAddr(addrs)
		if requireRoutableIP && !hasIP {
			issues = append(issues, iface+" missing routable IP")
		}
		if prevHadIP != nil {
			if hasIP {
				*prevHadIP = true
			} else if *prevHadIP {
				issues = append(issues, iface+" lost routable IP")
			}
		}
	}

	return strings.Join(issues, ", "), nil
}

func hasRoutableAddr(addrs []netlink.Addr) bool {
	for _, a := range addrs {
		if a.IPNet == nil {
			continue
		}
		ip := a.IPNet.IP
		if ip == nil || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsLoopback() {
			continue
		}
		return true
	}
	return false
}
