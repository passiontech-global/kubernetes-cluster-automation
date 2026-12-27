// group_logind.go — Wave 3 (#4) opt-in systemd-logind InhibitDelayMaxSec
// drop-in convergence so kubelet GracefulNodeShutdown can acquire a
// shutdown inhibitor lock instead of racing systemd-logind's 5s default.
// Never restarts systemd-logind automatically during active sessions.
package hostconfig

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	logindInhibitDropInPath     = "/etc/systemd/logind.conf.d/50-node-host-agent-inhibit.conf"
	defaultLogindInhibitMinSec  = 150
	logindInhibitGraceMarginSec = 30
)

var (
	reKubeletShutdownGrace = regexp.MustCompile(`(?m)^\s*shutdownGracePeriod\s*:\s*["']?([^"'\s#]+)["']?\s*(?:#.*)?$`)
)

// kubeletShutdownGraceSec reads kubelet's configured shutdownGracePeriod
// from common k0s/kubelet config paths under HostRoot. Returns 0 when absent.
func (c *cyc) kubeletShutdownGraceSec() int {
	candidates := append(append([]string(nil), t7KubeletCfgCandidates...),
		"/var/lib/kubelet/config.yaml",
		"/etc/kubernetes/kubelet-config.yaml",
	)
	for _, rel := range candidates {
		raw, err := os.ReadFile(c.r.hp(rel))
		if err != nil {
			continue
		}
		if secs := parseShutdownGracePeriodSeconds(string(raw)); secs > 0 {
			return secs
		}
	}
	return 0
}

func parseShutdownGracePeriodSeconds(yamlText string) int {
	m := reKubeletShutdownGrace.FindStringSubmatch(yamlText)
	if len(m) < 2 {
		return 0
	}
	d, err := time.ParseDuration(strings.ToLower(strings.TrimSpace(m[1])))
	if err != nil || d <= 0 {
		return 0
	}
	return int(d.Seconds())
}

// convergeLogindInhibit writes /etc/systemd/logind.conf.d/50-node-host-agent-inhibit.conf
// with InhibitDelayMaxSec >= shutdownGracePeriod + 30s when opted in via
// NODE_HOST_AGENT_LOGIND_INHIBIT_ENABLED=true. Never restarts systemd-logind.
func (c *cyc) convergeLogindInhibit() {
	r := c.r
	if !r.cfg.LogindInhibitEnabled {
		return
	}
	targetSec := r.cfg.LogindInhibitDelaySec
	if targetSec <= 0 {
		targetSec = defaultLogindInhibitMinSec
	}
	if kubeGrace := c.kubeletShutdownGraceSec(); kubeGrace > 0 {
		if want := kubeGrace + logindInhibitGraceMarginSec; want > targetSec {
			targetSec = want
		}
	}

	var dropIn strings.Builder
	dropIn.WriteString(managedDropInPrefix)
	dropIn.WriteString("\n[Login]\n")
	dropIn.WriteString(fmt.Sprintf("InhibitDelayMaxSec=%d\n", targetSec))

	_ = r.ensureDir(filepath.Dir(logindInhibitDropInPath), 0o755)
	changed, err := r.writeManaged(logindInhibitDropInPath, []byte(dropIn.String()), 0o644)
	if err != nil {
		c.err("logind-inhibit: write drop-in failed", "path", logindInhibitDropInPath, "error", err)
		return
	}
	if changed {
		logger().Info("logind-inhibit: converged drop-in (systemd-logind not auto-restarted)",
			"path", logindInhibitDropInPath, "inhibit_delay_max_sec", targetSec)
	}
}
