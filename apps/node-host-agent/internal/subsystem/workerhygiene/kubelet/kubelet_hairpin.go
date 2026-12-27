// kubelet_hairpin.go — Wave 3 P3 #13 (global #18) observe-only bridge
// brport/hairpin_mode sysfs guard (wdeps.CheckKubeletHairpin).
//
// Walks <SysClassNet>/*/brport/hairpin_mode (excluding lo and non-bridge
// interfaces) to detect bridge veth ports with hairpin_mode == 0, which
// causes self-calling pods on bridge CNIs to hang on SYN. Strictly observe-only.
package kubelet

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const hairpinEventCooldown = 1 * time.Hour

// HairpinCheck observes bridge ports under /sys/class/net/*/brport/hairpin_mode
// with hairpin_mode disabled (0). Strictly observe-only.
type HairpinCheck struct{ d *wdeps.Deps }

// NewHairpin builds the Wave 3 bridge brport/hairpin_mode check.
func NewHairpin(d *wdeps.Deps) *HairpinCheck { return &HairpinCheck{d: d} }

// Name returns the check label / WD_SIG key.
func (c *HairpinCheck) Name() string { return wdeps.CheckKubeletHairpin }

// Run executes one observe-only brport/hairpin_mode sysfs scan.
func (c *HairpinCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckKubeletHairpin) {
		return
	}
	sysNet := c.d.Cfg.SysClassNet
	if sysNet == "" {
		c.d.CycleResult(wdeps.CheckKubeletHairpin, "ok")
		return
	}
	ents, err := os.ReadDir(sysNet)
	if err != nil {
		if os.IsNotExist(err) {
			c.d.CycleResult(wdeps.CheckKubeletHairpin, "ok")
			return
		}
		c.d.CycleResult(wdeps.CheckKubeletHairpin, "abort")
		return
	}

	var disabled []string
	for _, ent := range ents {
		name := ent.Name()
		if name == "" || name == "lo" {
			continue
		}
		bridge := bridgeMasterName(sysNet, name)
		if !isCNIBridge(bridge) {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(sysNet, name, "brport", "hairpin_mode")) // #nosec G304 -- sysfs path under SysClassNet
		if rerr != nil {
			continue // not a bridge port
		}
		if strings.TrimSpace(string(raw)) == "0" {
			disabled = append(disabled, name)
		}
	}
	slices.Sort(disabled)

	if c.d.BridgeHairpinDisabledPorts != nil {
		c.d.BridgeHairpinDisabledPorts.Set(float64(len(disabled)))
	}
	if len(disabled) == 0 {
		c.d.CycleResult(wdeps.CheckKubeletHairpin, "ok")
		return
	}

	sample := disabled
	if len(sample) > 5 {
		sample = sample[:5]
	}
	msg := fmt.Sprintf("%d bridge port(s) have brport/hairpin_mode=0 (sample: %s) — pod self-service hairpin NAT traffic may hang",
		len(disabled), strings.Join(sample, ", "))
	c.d.State.SuspectLog(wdeps.CheckKubeletHairpin, "suspect: "+msg, hairpinEventCooldown)
	logger().Warn(msg)
	c.d.Actions.WithLabelValues(wdeps.CheckKubeletHairpin, "detect").Inc()

	now := c.d.Cfg.Seams.Host.Clock.Now()
	if c.d.Cfg.Client != nil && c.d.Cfg.NodeName != "" &&
		c.d.State.RateTrySpend("last-bridge-hairpin-event", hairpinEventCooldown) {
		_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
			Name:      fmt.Sprintf("%s.bridge-hairpin.%x", c.d.Cfg.NodeName, now.UnixNano()),
			Namespace: c.d.Cfg.Host.EventNamespace,
			Reason:    "ServiceHairpinModeDisabled",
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
	c.d.CycleResult(wdeps.CheckKubeletHairpin, "ok")
}

// bridgeMasterName resolves the parent bridge name of a sysfs bridge port via
// /sys/class/net/<port>/brport/bridge (falling back to /sys/class/net/<port>/master).
func bridgeMasterName(sysNet, port string) string {
	for _, rel := range []string{filepath.Join("brport", "bridge"), "master"} {
		if target, err := os.Readlink(filepath.Join(sysNet, port, rel)); err == nil {
			base := filepath.Base(target)
			if base != "" && base != "." && base != "/" {
				return base
			}
		}
	}
	return ""
}

// isCNIBridge filters brport/hairpin_mode checks to Kubernetes CNI bridges so
// host/VM/Docker bridges (br0, virbr0, docker0) never false-alert.
func isCNIBridge(bridge string) bool {
	return bridge == "cni0" ||
		bridge == "cbr0" ||
		strings.HasPrefix(bridge, "flannel") ||
		strings.HasPrefix(bridge, "lx")
}
