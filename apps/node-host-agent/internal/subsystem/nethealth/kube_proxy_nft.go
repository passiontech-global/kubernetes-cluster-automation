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
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
)

const (
	kubeProxyNFTConsecMissing  = 2
	kubeProxyNFTBounceCooldown = 30 * time.Minute
	fileRateKubeProxyNFTBounce = "last-kube-proxy-nft-bounce"
)

// detectKubeProxyNFTablesMode inspects /proc/*/cmdline (and any referenced
// --config KubeProxyConfiguration YAML) to determine whether a kube-proxy
// process is actively running in nftables mode on this host.
func detectKubeProxyNFTablesMode(procRoot string) bool {
	return detectKubeProxyNFTablesModeWithHostRoot(procRoot, "")
}

func detectKubeProxyNFTablesModeWithHostRoot(procRoot, hostRoot string) bool {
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
		pid := ent.Name()
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procRoot, pid, "cmdline"))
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
		readCfg := func(cfgPath string) ([]byte, error) {
			return readKubeProxyConfigFile(procRoot, hostRoot, pid, cfgPath)
		}
		if kubeProxyArgsUseNFTables(args, readCfg) {
			return true
		}
	}
	return false
}

func readKubeProxyConfigFile(procRoot, hostRoot, pid, cfgPath string) ([]byte, error) {
	const maxKubeProxyConfigBytes = 1 << 20
	if cfgPath == "" || strings.ContainsRune(cfgPath, 0) || !filepath.IsAbs(cfgPath) {
		return nil, os.ErrInvalid
	}
	for _, seg := range strings.Split(filepath.ToSlash(cfgPath), "/") {
		if seg == ".." {
			return nil, fmt.Errorf("kube-proxy config path %q contains traversal segment", cfgPath)
		}
	}
	// Open directly under /proc/<pid>/root via os.OpenRoot instead of
	// procfs.JoinConfinedHostPath: on Linux readlink("/proc/<pid>/root") is "/",
	// so filepath.EvalSymlinks collapses the container mount-ns magic link back
	// to the agent's own "/" and misses pod-mounted ConfigMap files.
	if b, err := readKubeProxyConfigFromProcRoot(procRoot, pid, cfgPath, maxKubeProxyConfigBytes); err == nil {
		return b, nil
	} else {
		var roots []string
		if hostRoot != "" && hostRoot != "/" {
			roots = append(roots, hostRoot)
		}
		roots = append(roots, "/")
		lastErr := err
		for _, root := range roots {
			resolved, jerr := procfs.JoinResolveConfinedHostPath(root, cfgPath)
			if jerr != nil {
				lastErr = jerr
				continue
			}
			b, rerr := procfs.ReadRegularBounded(resolved, maxKubeProxyConfigBytes)
			if rerr == nil {
				return b, nil
			}
			lastErr = rerr
		}
		return nil, lastErr
	}
}

func readKubeProxyConfigFromProcRoot(procRoot, pid, cfgPath string, maxBytes int64) ([]byte, error) {
	if cfgPath == "" || strings.ContainsRune(cfgPath, 0) || !filepath.IsAbs(cfgPath) {
		return nil, os.ErrInvalid
	}
	for _, seg := range strings.Split(filepath.ToSlash(cfgPath), "/") {
		if seg == ".." {
			return nil, fmt.Errorf("kube-proxy config path %q contains traversal segment", cfgPath)
		}
	}
	rel := strings.TrimPrefix(filepath.Clean(cfgPath), "/")
	if rel == "" || rel == "." || rel == ".." {
		return nil, os.ErrInvalid
	}
	r, err := os.OpenRoot(filepath.Join(procRoot, pid, "root"))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()

	f, err := r.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("kube-proxy config is not a regular file")
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("kube-proxy config exceeds %d bytes", maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("kube-proxy config exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func kubeProxyArgsUseNFTables(args []string, readConfig func(string) ([]byte, error)) bool {
	var configPath string
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, "--proxy-mode="); ok {
			return strings.EqualFold(strings.TrimSpace(v), "nftables")
		}
		if a == "--proxy-mode" && i+1 < len(args) {
			return strings.EqualFold(strings.TrimSpace(args[i+1]), "nftables")
		}
		if v, ok := strings.CutPrefix(a, "--config="); ok {
			configPath = strings.TrimSpace(v)
		} else if a == "--config" && i+1 < len(args) {
			configPath = strings.TrimSpace(args[i+1])
		}
	}
	if configPath == "" || readConfig == nil {
		return false
	}
	raw, err := readConfig(configPath)
	if err != nil {
		return false
	}
	return kubeProxyConfigUsesNFTables(raw)
}

func kubeProxyConfigUsesNFTables(raw []byte) bool {
	var cfg struct {
		Mode string `yaml:"mode"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(cfg.Mode), "nftables")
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
	return detectKubeProxyNFTablesModeWithHostRoot(n.cfg.procRoot, n.cfg.HostRoot)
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
	out, err := n.cfg.runMountCmd(ctx, []string{"nft", "list", "tables"})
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
