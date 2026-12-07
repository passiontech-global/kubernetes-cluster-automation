// orphan_kube_proxy.go — P1-2 Orphan kube-proxy vs Cilium KPR conflict
// guard and fail-closed opt-in remediation.
//
// Detection (always ON, zero host mutations):
//   - Gates cleanly on nodes without Cilium KPR=true (e.g. non-Cilium or KPR disabled).
//   - Confirms zero running kube-proxy processes via /proc (and zero kube-proxy
//     pods on NodeName when Kubernetes pod listing succeeds).
//   - Inspects:
//     (a) iptables-save -t nat for non-empty KUBE-SERVICES / KUBE-NODEPORTS
//     (b) nft list tables for `ip kube-proxy` / `ip6 kube-proxy`
//     (c) kube-ipvs0 assigned VIPs / active IPVS services via shared netlinkx helper
//   - Exports node_host_agent_orphan_kube_proxy_artifacts{kind="iptables|nftables|ipvs"}
//     and latches LatchCNIDataplaneConflict -> CNIDataplaneConflict NodeCondition.
//
// Opt-in remediation (DEFAULT OFF; WD_SIG_ORPHAN_KUBEPROXY_CLEANUP=on or
// NODE_HOST_AGENT_ORPHAN_KUBEPROXY_CLEANUP=true):
//   - Only executes after 3 consecutive confirmation cycles,
//   - Cilium pod Ready >= 10m with KPR=true and zero kube-proxy pods on node
//     explicitly confirmed via Census/Client (fail-closed if API unavailable),
//   - Respects maintenance hold (HoldLocalAction / HoldEmergencyHeal),
//   - Enforces max 1 cleanup attempt per boot,
//   - Writes an atomic iptables-save backup under /var/lib/node-watchdog/backups/
//     BEFORE performing surgical KUBE-* rule deletion, `nft delete table ...`, or
//     `netlinkx.LinkDel("kube-ipvs0")`.
package nethealth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	orphanKubeProxySigName       = "orphan-kubeproxy-cleanup"
	orphanKubeProxyConfirmCycles = 3
	orphanKubeProxyCiliumMinAge  = 10 * time.Minute
	orphanKubeProxyBootMarker    = "orphan-kubeproxy-cleanup-boot"
)

var artifactKinds = []string{"iptables", "nftables", "ipvs"}

func (n *NetHealth) setOrphanArtifactMetrics(ipt, nft, ipvs bool) {
	vals := map[string]float64{
		"iptables": boolToFloat(ipt),
		"nftables": boolToFloat(nft),
		"ipvs":     boolToFloat(ipvs),
	}
	for _, kind := range artifactKinds {
		n.orphanKubeProxyArtifacts.WithLabelValues(kind).Set(vals[kind])
	}
}

func boolToFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func (n *NetHealth) checkOrphanKubeProxy(ctx context.Context) {
	if ctx.Err() != nil {
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "abort").Inc()
		return
	}
	if n.hasKubeProxyProcess() {
		n.clearOrphanKubeProxyState()
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "ok").Inc()
		return
	}

	kprEnabled, kprKnown := n.probeCiliumKPR(ctx)
	if !kprKnown {
		if !n.hasCiliumDatapath() {
			n.clearOrphanKubeProxyState()
			n.cycles.WithLabelValues(checkOrphanKubeProxy, "gated").Inc()
			return
		}
		n.state.SuspectLog("orphan-kubeproxy-kpr",
			"suspect: orphan-kube-proxy Cilium KPR config unreadable — inconclusive",
			suspectLogCadence)
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "abort").Inc()
		return
	}
	if !kprEnabled {
		n.clearOrphanKubeProxyState()
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "gated").Inc()
		return
	}

	podVerdict := n.checkNodePods(ctx)
	if podVerdict.ok && podVerdict.kubeProxyPods > 0 {
		n.clearOrphanKubeProxyState()
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "ok").Inc()
		return
	}

	if n.cfg.runMountCmd == nil {
		n.state.SuspectLog("orphan-kubeproxy-exec",
			"suspect: orphan-kube-proxy runMountCmd seam is nil",
			suspectLogCadence)
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "abort").Inc()
		return
	}

	iptDump, iptErr := n.cfg.runMountCmd(ctx, []string{"iptables-save", "-t", "nat"})
	nftOut, nftErr := n.cfg.runMountCmd(ctx, []string{"nft", "list", "tables"})

	var iptPlan IPTablesKubeProxyPlan
	if iptErr == nil {
		iptPlan = ParseOrphanKubeProxyIPTablesNAT(iptDump)
	}
	var nftTables []NFTKubeProxyTable
	if nftErr == nil {
		nftTables = ParseOrphanKubeProxyNFTTables(nftOut)
	}
	if iptErr != nil && !isCmdNotFound(iptDump, iptErr) && nftErr != nil && !isCmdNotFound(nftOut, nftErr) {
		n.state.SuspectLog("orphan-kubeproxy-probe",
			fmt.Sprintf("suspect: orphan-kube-proxy dataplane probe failed: iptables=%v nft=%v", iptErr, nftErr),
			suspectLogCadence)
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "abort").Inc()
		return
	}

	ipvsFound, ipvsLinkPresent := n.detectOrphanIPVS()

	n.setOrphanArtifactMetrics(iptPlan.Detected, len(nftTables) > 0, ipvsFound)

	var kinds []string
	if iptPlan.Detected {
		kinds = append(kinds, "iptables")
	}
	if len(nftTables) > 0 {
		kinds = append(kinds, "nftables")
	}
	if ipvsFound {
		kinds = append(kinds, "ipvs")
	}
	if len(kinds) == 0 {
		n.orphanKPRCycles = 0
		n.stateExit(latchdefs.LatchCNIDataplaneConflict)
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "ok").Inc()
		return
	}

	n.orphanKPRCycles++
	detail := "kinds=" + strings.Join(kinds, ",")
	n.state.Enter(latchdefs.LatchCNIDataplaneConflict, detail)
	n.state.SuspectLog(latchdefs.LatchCNIDataplaneConflict,
		fmt.Sprintf("suspect: cni-dataplane-conflict orphan kube-proxy %s (%d/%d)",
			detail, n.orphanKPRCycles, orphanKubeProxyConfirmCycles),
		suspectLogCadence)

	if !n.cleanupOptInEnabled() {
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "ok").Inc()
		return
	}

	if n.orphanKPRCycles < orphanKubeProxyConfirmCycles {
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "ok").Inc()
		return
	}
	if !podVerdict.ok {
		n.state.SuspectLog(latchdefs.LatchCNIDataplaneConflict+"-api",
			"suspect: orphan-kube-proxy cleanup blocked (fail-closed: Kubernetes API/census unavailable)",
			suspectLogCadence)
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "ok").Inc()
		return
	}
	if !podVerdict.ciliumReady10m {
		n.state.SuspectLog(latchdefs.LatchCNIDataplaneConflict+"-cilium-age",
			"suspect: orphan-kube-proxy cleanup waiting for Cilium pod Ready >= 10m",
			suspectLogCadence)
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "ok").Inc()
		return
	}
	if n.holdLocalOrEmergency(ctx) {
		n.state.SuspectLog(latchdefs.LatchCNIDataplaneConflict+"-hold",
			"suspect: orphan-kube-proxy cleanup held by maintenance window",
			suspectLogCadence)
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "ok").Inc()
		return
	}
	if n.bootCleanupAlreadyAttempted() {
		n.state.SuspectLog(latchdefs.LatchCNIDataplaneConflict+"-boot-cap",
			"suspect: orphan-kube-proxy cleanup max 1 attempt per boot reached — skipping",
			suspectLogCadence)
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "ok").Inc()
		return
	}

	if err := n.executeOrphanKubeProxyCleanup(ctx, iptPlan, iptDump, nftTables, ipvsFound && ipvsLinkPresent); err != nil {
		n.state.AppendLog(fmt.Sprintf("suspect: orphan-kube-proxy cleanup error: %v", err))
		n.cycles.WithLabelValues(checkOrphanKubeProxy, "abort").Inc()
		return
	}
	n.cycles.WithLabelValues(checkOrphanKubeProxy, "ok").Inc()
}

func (n *NetHealth) clearOrphanKubeProxyState() {
	n.orphanKPRCycles = 0
	n.setOrphanArtifactMetrics(false, false, false)
	n.stateExit(latchdefs.LatchCNIDataplaneConflict)
}

func (n *NetHealth) cleanupOptInEnabled() bool {
	return n.cfg.Watchdog.OptInActive(
		orphanKubeProxySigName,
		n.cfg.orphanKubeProxyCleanupEnabled,
	)
}

func (n *NetHealth) holdLocalOrEmergency(ctx context.Context) bool {
	if n.cfg.Coord == nil {
		return false
	}
	return n.cfg.Coord.HoldLocalAction(ctx) || n.cfg.Coord.HoldEmergencyHeal(ctx)
}

func (n *NetHealth) hasCiliumDatapath() bool {
	if n.cfg.sysClassNet != "" {
		if _, err := os.Stat(filepath.Join(n.cfg.sysClassNet, ciliumHostIface)); err == nil {
			return true
		}
	}
	if n.cfg.ciliumSocket != "" {
		if _, err := os.Stat(n.cfg.ciliumSocket); err == nil {
			return true
		}
	}
	return false
}

func (n *NetHealth) hasKubeProxyProcess() bool {
	if n.cfg.procRoot == "" {
		return false
	}
	pfs := procfs.New(n.cfg.procRoot)
	pids, err := pfs.PIDs()
	if err != nil {
		return false
	}
	for _, pid := range pids {
		st, ok := pfs.Stat(pid)
		if ok && st.HasComm && st.Comm == "kube-proxy" {
			return true
		}
		if argv := pfs.Cmdline(pid); len(argv) > 0 && filepath.Base(argv[0]) == "kube-proxy" {
			return true
		}
	}
	return false
}

func (n *NetHealth) probeCiliumKPR(ctx context.Context) (enabled, known bool) {
	if n.cfg.ciliumSocket != "" && n.cfg.unixGet != nil {
		if _, err := os.Stat(n.cfg.ciliumSocket); err == nil {
			if body, gerr := n.cfg.unixGet(ctx, n.cfg.ciliumSocket, "/v1/config"); gerr == nil {
				if en, k := procfs.CiliumKPREnabled(body); k {
					return en, true
				}
			}
		}
	}
	if n.cfg.ciliumRuntimeConfig != "" {
		if data, err := os.ReadFile(n.cfg.ciliumRuntimeConfig); err == nil {
			if en, k := procfs.CiliumKPREnabled(data); k {
				return en, true
			}
		}
	}
	return false, false
}

type orphanPodVerdict struct {
	ok             bool
	kubeProxyPods  int
	ciliumReady10m bool
}

func (n *NetHealth) checkNodePods(ctx context.Context) orphanPodVerdict {
	if n.cfg.NodeName == "" {
		return orphanPodVerdict{}
	}
	now := n.cfg.Clock.Now()
	var pods []kubeutil.CensusPod
	switch {
	case n.cfg.Census != nil:
		list, ok := n.cfg.Census.Pods(ctx)
		if !ok {
			return orphanPodVerdict{}
		}
		pods = list
	case n.cfg.Client != nil:
		list, err := n.cfg.Client.CoreV1().Pods("").List(ctx, metav1.ListOptions{
			FieldSelector: "spec.nodeName=" + n.cfg.NodeName,
		})
		if err != nil {
			return orphanPodVerdict{}
		}
		for i := range list.Items {
			p := &list.Items[i]
			var ready bool
			var readySince time.Time
			for _, cond := range p.Status.Conditions {
				if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
					ready = true
					readySince = cond.LastTransitionTime.Time
					break
				}
			}
			pods = append(pods, kubeutil.CensusPod{
				Namespace:  p.Namespace,
				Name:       p.Name,
				NodeName:   p.Spec.NodeName,
				K8sApp:     p.Labels["k8s-app"],
				Phase:      p.Status.Phase,
				Ready:      ready,
				ReadySince: readySince,
			})
		}
	default:
		return orphanPodVerdict{}
	}

	v := orphanPodVerdict{ok: true}
	for _, p := range pods {
		if p.NodeName != n.cfg.NodeName {
			continue
		}
		if p.K8sApp == "kube-proxy" || strings.HasPrefix(p.Name, "kube-proxy") {
			if p.Phase != corev1.PodSucceeded && p.Phase != corev1.PodFailed {
				v.kubeProxyPods++
			}
		}
		isCiliumPod := p.K8sApp == "cilium" ||
			(strings.HasPrefix(p.Name, "cilium-") &&
				!strings.HasPrefix(p.Name, "cilium-operator") &&
				!strings.HasPrefix(p.Name, "cilium-envoy"))
		if isCiliumPod && p.Ready && !p.ReadySince.IsZero() && now.Sub(p.ReadySince) >= orphanKubeProxyCiliumMinAge {
			v.ciliumReady10m = true
		}
	}
	return v
}

func (n *NetHealth) detectOrphanIPVS() (found, linkExists bool) {
	if n.cfg.linkAddrsFn != nil {
		addrs, err := n.cfg.linkAddrsFn(1, "kube-ipvs0")
		if err == nil {
			linkExists = true
			if netlinkx.HasAssignedIPs(addrs) {
				found = true
			}
			if netlinkx.IPVSLinkOperActive(n.cfg.sysClassNet, "kube-ipvs0") &&
				netlinkx.HasActiveIPVSServices(n.cfg.ipvsFile) {
				found = true
			}
		}
	}
	if !found && netlinkx.IPVSLinkOperActive(n.cfg.sysClassNet, "kube-ipvs0") &&
		netlinkx.HasActiveIPVSServices(n.cfg.ipvsFile) {
		found = true
	}
	return found, linkExists
}

func (n *NetHealth) bootMarkerPath() string {
	if n.cfg.WatchdogStateDir == "" {
		return ""
	}
	return filepath.Join(n.cfg.WatchdogStateDir, orphanKubeProxyBootMarker)
}

func currentBootToken(procRoot string) string {
	if id := procfs.BootID(procRoot); id != "" {
		return id
	}
	return "boot"
}

func (n *NetHealth) bootCleanupAlreadyAttempted() bool {
	p := n.bootMarkerPath()
	if p == "" {
		return false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == currentBootToken(n.cfg.procRoot)
}

func (n *NetHealth) executeOrphanKubeProxyCleanup(
	ctx context.Context,
	iptPlan IPTablesKubeProxyPlan,
	iptNATDump string,
	nftTables []NFTKubeProxyTable,
	deleteIPVSLink bool,
) error {
	backupDir := n.cfg.orphanKubeProxyBackupDir
	if backupDir == "" {
		return errors.New("orphanKubeProxyBackupDir is empty — refusing unbacked dataplane mutation")
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return fmt.Errorf("create backup dir %s: %w", backupDir, err)
	}
	backupPayload, fullErr := n.cfg.runMountCmd(ctx, []string{"iptables-save"})
	if fullErr != nil || strings.TrimSpace(backupPayload) == "" {
		backupPayload = iptNATDump
	}
	backupPath := filepath.Join(backupDir, fmt.Sprintf("iptables-save-%d.rules", n.cfg.Clock.Now().Unix()))
	if err := fsx.WriteFileAtomicWith(backupPath, []byte(backupPayload), fsx.AtomicOpts{Mode: 0o600}); err != nil {
		return fmt.Errorf("write atomic backup %s: %w", backupPath, err)
	}

	var removed []string
	var errs []string
	lockContention := false
	if iptPlan.Detected {
		for _, argv := range iptPlan.CleanupCommands() {
			if out, err := n.cfg.runMountCmd(ctx, argv); err != nil {
				if isXtablesLockErr(out, err) {
					lockContention = true
				}
				errs = append(errs, fmt.Sprintf("%s: %v (%s)", strings.Join(argv, " "), err, strings.TrimSpace(out)))
			}
		}
		removed = append(removed, "iptables")
	}
	for _, tbl := range nftTables {
		argv := []string{"nft", "delete", "table", tbl.Family, tbl.Name}
		if out, err := n.cfg.runMountCmd(ctx, argv); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v (%s)", strings.Join(argv, " "), err, strings.TrimSpace(out)))
		} else {
			removed = append(removed, "nftables:"+tbl.Family+"/"+tbl.Name)
		}
	}
	if deleteIPVSLink && n.cfg.linkDelFn != nil {
		if err := n.cfg.linkDelFn(1, "kube-ipvs0"); err != nil {
			errs = append(errs, fmt.Sprintf("linkdel kube-ipvs0: %v", err))
		} else {
			removed = append(removed, "ipvs:kube-ipvs0")
		}
	}

	// Stamp the per-boot marker after execution, skipping on transient
	// xtables.lock contention so a temporary lock failure doesn't lock out
	// cleanup until next reboot (M-06).
	if !lockContention {
		if marker := n.bootMarkerPath(); marker != "" {
			if err := fsx.WriteFileAtomicWith(marker, []byte(currentBootToken(n.cfg.procRoot)+"\n"), fsx.AtomicOpts{Mode: 0o644}); err != nil {
				return fmt.Errorf("write per-boot attempt marker %s: %w", marker, err)
			}
		}
	}

	n.stampLocalRemediation(ctx)
	n.actions.WithLabelValues(checkOrphanKubeProxy, "cleanup").Inc()
	n.state.AppendLog(fmt.Sprintf("ACTION: orphan-kube-proxy cleanup backup=%s removed=%s",
		backupPath, strings.Join(removed, ",")))
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func isCmdNotFound(out string, err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error() + " " + out)
	return strings.Contains(msg, "not found") ||
		strings.Contains(msg, "no such file") ||
		strings.Contains(msg, "executable file not found")
}

func isXtablesLockErr(out string, err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error() + " " + out)
	return strings.Contains(msg, "xtables lock") ||
		strings.Contains(msg, "another app is currently holding") ||
		strings.Contains(msg, "exit status 4")
}
