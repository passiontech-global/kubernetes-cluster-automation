// host_resolv_loop.go — Wave 3 P3 #14 (global #20) observe-only host
// /etc/resolv.conf 127.0.0.53 correlation when kubelet resolvConf is unset
// (wdeps.CheckHostResolvLoop).
//
// Flags nodes where host /etc/resolv.conf contains the systemd-resolved stub
// `nameserver 127.0.0.53` while kubelet has neither `resolvConf:` configured
// in its kubelet-config YAML nor `--resolv-conf=` pointing away from
// `/etc/resolv.conf`, which causes CoreDNS pods on the node to enter
// `FATAL plugin/loop` CrashLoopBackOff. Strictly observe-only.
package pods

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const hostResolvLoopEventCooldown = 1 * time.Hour

var kubeletResolvConfYAMLRe = regexp.MustCompile(`(?m)^\s*resolvConf\s*:\s*["']?([^"'\s#]+)["']?`)

// HostResolvLoopCheck correlates host /etc/resolv.conf 127.0.0.53 with an
// unset kubelet resolvConf setting. Strictly observe-only.
type HostResolvLoopCheck struct{ d *wdeps.Deps }

// NewHostResolvLoop builds the Wave 3 host resolv.conf 127.0.0.53 loop-risk check.
func NewHostResolvLoop(d *wdeps.Deps) *HostResolvLoopCheck {
	return &HostResolvLoopCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *HostResolvLoopCheck) Name() string { return wdeps.CheckHostResolvLoop }

// Run executes one observe-only host resolv.conf 127.0.0.53 correlation check.
func (c *HostResolvLoopCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckHostResolvLoop) {
		return
	}
	hostNS, _, hostErr := nameserverSetErr(c.d.Cfg.HostResolvConf)
	if hostErr != nil {
		if os.IsNotExist(hostErr) {
			if c.d.HostResolvLoopRisk != nil {
				c.d.HostResolvLoopRisk.Set(0)
			}
			c.d.CycleResult(wdeps.CheckHostResolvLoop, "ok")
			return
		}
		c.d.CycleResult(wdeps.CheckHostResolvLoop, "abort")
		return
	}
	hasStub := slices.Contains(hostNS, systemdStubNS)
	if !hasStub {
		if c.d.HostResolvLoopRisk != nil {
			c.d.HostResolvLoopRisk.Set(0)
		}
		c.d.CycleResult(wdeps.CheckHostResolvLoop, "ok")
		return
	}

	kubeletResolv := c.effectiveKubeletResolvConf(e)
	if kubeletResolv != "" && kubeletResolv != "/etc/resolv.conf" {
		if c.d.HostResolvLoopRisk != nil {
			c.d.HostResolvLoopRisk.Set(0)
		}
		c.d.CycleResult(wdeps.CheckHostResolvLoop, "ok")
		return
	}

	if c.d.HostResolvLoopRisk != nil {
		c.d.HostResolvLoopRisk.Set(1)
	}
	msg := fmt.Sprintf("host %s contains systemd-resolved stub %s while kubelet resolvConf is unset (%q) — CoreDNS plugin/loop CrashLoopBackOff risk",
		c.d.Cfg.HostResolvConf, systemdStubNS, kubeletResolv)
	c.d.State.SuspectLog(wdeps.CheckHostResolvLoop, "suspect: "+msg, hostResolvLoopEventCooldown)
	c.d.Actions.WithLabelValues(wdeps.CheckHostResolvLoop, "detect").Inc()

	now := c.d.Cfg.Seams.Host.Clock.Now()
	if c.d.Cfg.Client != nil && c.d.Cfg.NodeName != "" &&
		c.d.State.RateTrySpend("last-host-resolv-loop-event", hostResolvLoopEventCooldown) {
		_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
			Name:      fmt.Sprintf("%s.host-resolv-loop.%x", c.d.Cfg.NodeName, now.UnixNano()),
			Namespace: c.d.Cfg.Host.EventNamespace,
			Reason:    "CoreDNSLoopRiskHostResolvStub",
			Note:      msg,
			When:      now,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       c.d.Cfg.NodeName,
			},
			Owner: "node " + c.d.Cfg.NodeName,
		})
	}
	c.d.CycleResult(wdeps.CheckHostResolvLoop, "ok")
}

func (c *HostResolvLoopCheck) effectiveKubeletResolvConf(e *wdeps.CycleEnv) string {
	// 1. Check kubelet config YAML (KubeletConfigPath).
	if p := c.d.Cfg.Kubelet.KubeletConfigPath; p != "" {
		if b, err := os.ReadFile(p); err == nil { // #nosec G304 -- configured kubelet config path
			if m := kubeletResolvConfYAMLRe.FindSubmatch(b); len(m) >= 2 {
				val := strings.TrimSpace(string(m[1]))
				if val != "" && val != `""` && val != `''` {
					return val
				}
			}
		}
	}
	// 2. Check live kubelet process cmdline for --resolv-conf=<path>.
	pids, ok := c.d.CyclePIDs(e)
	if !ok {
		return ""
	}
	for _, pid := range pids {
		st, sok := c.d.Proc.Stat(pid)
		if !sok || !st.HasComm || st.Comm != "kubelet" {
			continue
		}
		argv := c.d.Proc.CmdlineIfUnblocked(pid, st, true)
		for i := 0; i < len(argv); i++ {
			if val, found := strings.CutPrefix(argv[i], "--resolv-conf="); found {
				return strings.TrimSpace(val)
			}
			if argv[i] == "--resolv-conf" && i+1 < len(argv) {
				return strings.TrimSpace(argv[i+1])
			}
		}
	}
	return ""
}
