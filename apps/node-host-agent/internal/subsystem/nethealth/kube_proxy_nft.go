// kube_proxy_nft.go — Wave 3 (#11) kube-proxy nftables mode table-wipe guard.
// Detects when firewalld or ufw is active on a node running kube-proxy in
// nftables mode and `table ip kube-proxy` has been wiped for >=2 consecutive
// cycles. Observe-only by default; opt-in single-node kube-proxy pod bounce
// behind NODE_HOST_AGENT_KUBE_PROXY_NFT_BOUNCE=true with UIDDeleteOptions,
// 30m rate limit, and multi-node abort guard.
package nethealth

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
)

const (
	kubeProxyNFTConsecMissing  = 2
	kubeProxyNFTBounceCooldown = 30 * time.Minute
	fileRateKubeProxyNFTBounce = "last-kube-proxy-nft-bounce"
)

// detectKubeProxyNFTablesMode inspects /proc/*/cmdline to determine whether a
// kube-proxy process is actively running in nftables mode on this host.
func detectKubeProxyNFTablesMode(procRoot string) bool {
	if procRoot == "" {
		procRoot = defaultProcRoot
	}
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return false
	}
	for _, ent := range ents {
		if !ent.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(ent.Name()); err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procRoot, ent.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		parts := bytes.Split(raw, []byte{0})
		var args []string
		isKubeProxy := false
		for _, p := range parts {
			if len(p) == 0 {
				continue
			}
			s := string(p)
			args = append(args, s)
			if filepath.Base(s) == "kube-proxy" {
				isKubeProxy = true
			}
		}
		if !isKubeProxy {
			continue
		}
		if kubeProxyArgsUseNFTables(args) {
			return true
		}
	}
	return false
}

func kubeProxyArgsUseNFTables(args []string) bool {
	for i, a := range args {
		if strings.HasPrefix(a, "--proxy-mode=") {
			return strings.EqualFold(strings.TrimPrefix(a, "--proxy-mode="), "nftables")
		}
		if a == "--proxy-mode" && i+1 < len(args) {
			return strings.EqualFold(args[i+1], "nftables")
		}
	}
	return false
}

// hasKubeProxyNFTTable returns true when `nft list tables` output contains a
// `table ip kube-proxy` or `table ip6 kube-proxy` table.
func hasKubeProxyNFTTable(nftTablesOut string) bool {
	for line := range strings.SplitSeq(nftTablesOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "table" &&
			(fields[1] == "ip" || fields[1] == "ip6" || fields[1] == "inet") &&
			fields[2] == "kube-proxy" {
			return true
		}
	}
	return false
}

func (n *NetHealth) kubeProxyNFTActive() bool {
	if n.cfg.kubeProxyNFTActiveFn != nil {
		return n.cfg.kubeProxyNFTActiveFn()
	}
	return detectKubeProxyNFTablesMode(n.cfg.procRoot)
}

func (n *NetHealth) hostFirewallActive(ctx context.Context) (string, bool) {
	if n.cfg.Systemd == nil {
		return "", false
	}
	for _, unit := range []string{"firewalld.service", "ufw.service"} {
		active, err := n.cfg.Systemd.Active(ctx, unit)
		if err == nil && active {
			return unit, true
		}
	}
	return "", false
}

func (n *NetHealth) checkKubeProxyNFT(ctx context.Context) {
	if !n.kubeProxyNFTActive() {
		n.kubeProxyNFTMissingFails = 0
		n.kubeProxyNFTTableMissing.Set(0)
		n.cycles.WithLabelValues(checkKubeProxyNFT, "ok").Inc()
		return
	}
	fwUnit, fwActive := n.hostFirewallActive(ctx)
	if !fwActive {
		n.kubeProxyNFTMissingFails = 0
		n.kubeProxyNFTTableMissing.Set(0)
		n.cycles.WithLabelValues(checkKubeProxyNFT, "ok").Inc()
		return
	}
	out, err := n.cfg.runHostCmd(ctx, []string{"nft", "list", "tables"})
	if err != nil {
		n.cycles.WithLabelValues(checkKubeProxyNFT, "abort").Inc()
		return
	}
	if hasKubeProxyNFTTable(out) {
		n.kubeProxyNFTMissingFails = 0
		n.kubeProxyNFTTableMissing.Set(0)
		n.cycles.WithLabelValues(checkKubeProxyNFT, "ok").Inc()
		return
	}

	n.kubeProxyNFTMissingFails++
	if n.kubeProxyNFTMissingFails < kubeProxyNFTConsecMissing {
		n.cycles.WithLabelValues(checkKubeProxyNFT, "ok").Inc()
		return
	}
	n.kubeProxyNFTTableMissing.Set(1)
	logger().Warn("kube-proxy-nftables: table ip kube-proxy missing while host firewall active",
		"event", "KubeProxyNFTTableMissing",
		"firewall_unit", fwUnit,
		"consecutive_cycles", n.kubeProxyNFTMissingFails,
		"bounce_enabled", n.cfg.kubeProxyNFTBounceEnabled)
	n.state.AppendLogWarn(fmt.Sprintf(
		"kube-proxy-nftables: table ip kube-proxy missing alongside %s (cycles=%d, bounce=%t)",
		fwUnit, n.kubeProxyNFTMissingFails, n.cfg.kubeProxyNFTBounceEnabled))

	if !n.cfg.kubeProxyNFTBounceEnabled {
		n.cycles.WithLabelValues(checkKubeProxyNFT, "ok").Inc()
		return
	}
	if n.cfg.Client == nil || n.cfg.NodeName == "" {
		n.cycles.WithLabelValues(checkKubeProxyNFT, "ok").Inc()
		return
	}
	if n.cfg.Coord != nil && (n.cfg.Coord.HoldLocalAction(ctx) || n.cfg.Coord.HoldEmergencyHeal(ctx)) {
		n.cycles.WithLabelValues(checkKubeProxyNFT, "ok").Inc()
		return
	}
	if !n.state.RateOK(fileRateKubeProxyNFTBounce, kubeProxyNFTBounceCooldown) {
		n.cycles.WithLabelValues(checkKubeProxyNFT, "ok").Inc()
		return
	}
	n.bounceLocalKubeProxyPod(ctx, fwUnit)
	n.cycles.WithLabelValues(checkKubeProxyNFT, "ok").Inc()
}

func (n *NetHealth) bounceLocalKubeProxyPod(ctx context.Context, fwUnit string) {
	listCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	pods, err := n.cfg.Client.CoreV1().Pods("kube-system").List(listCtx, metav1.ListOptions{
		LabelSelector: "k8s-app=kube-proxy",
	})
	if err != nil {
		logger().Warn("kube-proxy-nftables: list kube-proxy pods failed — skipping bounce", "error", err)
		return
	}
	unreadyNodes := 0
	var localPod *corev1.Pod
	for i := range pods.Items {
		p := &pods.Items[i]
		if !podIsReady(p) {
			unreadyNodes++
		}
		if p.Spec.NodeName == n.cfg.NodeName && p.DeletionTimestamp == nil {
			localPod = p
		}
	}
	// Blast-radius guard: abort if >=2 kube-proxy pods cluster-wide are already unready.
	if unreadyNodes >= 2 {
		logger().Warn("kube-proxy-nftables: aborting bounce — multiple kube-proxy pods unready",
			"unready_count", unreadyNodes)
		return
	}
	if localPod == nil {
		return
	}
	if !n.state.RateTrySpend(fileRateKubeProxyNFTBounce, kubeProxyNFTBounceCooldown) {
		return
	}
	delCtx, dcancel := context.WithTimeout(ctx, 10*time.Second)
	defer dcancel()
	if err := n.cfg.Client.CoreV1().Pods(localPod.Namespace).Delete(
		delCtx, localPod.Name, kubeutil.UIDDeleteOptions(localPod.UID, metav1.DeletePropagationBackground)); err != nil {
		logger().Warn("kube-proxy-nftables: bounce delete failed",
			"pod", localPod.Name, "error", err)
		return
	}
	n.actions.WithLabelValues(checkKubeProxyNFT, "restart").Inc()
	n.state.AppendLog(fmt.Sprintf(
		"ACTION: kube-proxy-nftables bounced pod %s/%s after table ip kube-proxy wipe (%s)",
		localPod.Namespace, localPod.Name, fwUnit))
}

func podIsReady(p *corev1.Pod) bool {
	if p == nil || p.Status.Phase != corev1.PodRunning {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}
