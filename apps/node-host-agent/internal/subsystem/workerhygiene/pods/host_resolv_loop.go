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

var kubeletResolvConfYAMLRe = regexp.MustCompile(`(?m)^\s*resolvConf\s*:\s*([^\s#]+)`)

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

	kubeletResolv, explicitEmpty := c.effectiveKubeletResolvConf(e)
	if explicitEmpty || (kubeletResolv != "" && kubeletResolv != "/etc/resolv.conf") {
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

func (c *HostResolvLoopCheck) effectiveKubeletResolvConf(e *wdeps.CycleEnv) (path string, explicitEmpty bool) {
	// 1. Check live kubelet process cmdline for --resolv-conf=<path> FIRST
	// (CLI flag overrides kubelet config YAML in kubelet). Explicit
	// --resolv-conf="" disables host resolv.conf inheritance and is safe.
	info := c.d.InspectKubeletCmdline(e)
	if info.HasResolvConf {
		return info.ResolvConf, info.ResolvConf == ""
	}
	// 2. Check kubelet config YAML (explicit KubeletConfigPath or auto-discovered
	// --config= / standard k0s candidates).
	for _, p := range c.d.KubeletConfigCandidates(e) {
		b, err := os.ReadFile(p) // #nosec G304 -- configured/discovered host kubelet config path
		if err != nil {
			continue
		}
		if m := kubeletResolvConfYAMLRe.FindSubmatch(b); len(m) >= 2 {
			val := strings.TrimSpace(string(m[1]))
			if val == `""` || val == `''` {
				return "", true
			}
			if val != "" {
				return strings.Trim(val, `"'`), false
			}
		}
		return "", false
	}
	return "", false
}
