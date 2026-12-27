package hostconfig

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	defaultNICRingRxMin = 2048
	nicRingUnitPath     = "/etc/systemd/system/node-host-agent-nic-ring.service"
	nicRingUnitName     = "node-host-agent-nic-ring.service"
)

var virtualRingSkipPrefixes = []string{
	"cilium_", "lxc", "cali", "veth", "nebula", "neb", "wg",
	"docker", "cni", "virbr", "flannel", "tailscale", "br-", "tun", "tap",
}

func isVirtualNICForRing(name string) bool {
	if name == "" || name == "lo" {
		return true
	}
	for _, p := range virtualRingSkipPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// parseEthtoolRingSizes parses `ethtool -g <iface>` output into
// pre-set maximum RX and current hardware RX ring counts.
func parseEthtoolRingSizes(out string) (presetMaxRX, curRX int, hasPreset, hasCur bool) {
	section := ""
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "Pre-set maximums"):
			section = "preset"
			continue
		case strings.HasPrefix(line, "Current hardware settings"):
			section = "current"
			continue
		}
		k, v, found := strings.Cut(line, ":")
		if !found || !strings.EqualFold(strings.TrimSpace(k), "RX") {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n <= 0 {
			continue
		}
		switch section {
		case "preset":
			presetMaxRX, hasPreset = n, true
		case "current":
			curRX, hasCur = n, true
		}
	}
	return presetMaxRX, curRX, hasPreset, hasCur
}

type nicRingTarget struct {
	iface  string
	curRX  int
	target int
	hasCur bool
}

// convergeNICRing manages an opt-in boot-time-only systemd oneshot service that
// raises physical NIC RX ring buffers via `ethtool -G`. Physical NIC selection
// strictly skips lo and CNI/virtual interfaces and requires /sys/class/net/<if>/device.
// Live `ethtool -G` is NEVER executed while k0sworker or running pods are active.
func (c *cyc) convergeNICRing() {
	r, ctx := c.r, c.ctx
	if !r.cfg.NICRingTuneEnabled {
		return
	}
	netRoot := r.hp("/sys/class/net")
	ents, err := os.ReadDir(netRoot)
	if err != nil {
		return
	}
	wantMin := r.cfg.NICRingRxMin
	if wantMin <= 0 {
		wantMin = defaultNICRingRxMin
	}

	ifaces := make([]string, 0, len(ents))
	for _, ent := range ents {
		name := ent.Name()
		if isVirtualNICForRing(name) {
			continue
		}
		if _, err := os.Stat(filepath.Join(netRoot, name, "device")); err != nil {
			continue
		}
		ifaces = append(ifaces, name)
	}
	sort.Strings(ifaces)
	if len(ifaces) == 0 {
		return
	}

	targets := make([]nicRingTarget, 0, len(ifaces))
	for _, iface := range ifaces {
		out, err := r.run(ctx, "ethtool", "-g", iface)
		if err != nil {
			continue
		}
		presetMax, curRX, hasPreset, hasCur := parseEthtoolRingSizes(out)
		if !hasPreset && !hasCur {
			continue
		}
		target := wantMin
		if hasCur && curRX > target {
			target = curRX
		}
		if hasPreset && presetMax > 0 && target > presetMax {
			target = presetMax
		}
		targets = append(targets, nicRingTarget{
			iface:  iface,
			curRX:  curRX,
			target: target,
			hasCur: hasCur,
		})
	}
	if len(targets) == 0 {
		return
	}

	var unit strings.Builder
	unit.WriteString(managedDropInPrefix)
	unit.WriteString("\n[Unit]\n")
	unit.WriteString("Description=Configure physical NIC RX ring buffers before workloads start\n")
	unit.WriteString("After=network-pre.target\n")
	unit.WriteString("Before=network-online.target containerd.service k0sworker.service\n\n")
	unit.WriteString("[Service]\n")
	unit.WriteString("Type=oneshot\n")
	unit.WriteString("RemainAfterExit=yes\n")
	for _, t := range targets {
		unit.WriteString(fmt.Sprintf("ExecStart=-/usr/sbin/ethtool -G %s rx %d\n", t.iface, t.target))
	}
	unit.WriteString("\n[Install]\n")
	unit.WriteString("WantedBy=multi-user.target\n")

	_ = r.ensureDir(filepath.Dir(nicRingUnitPath), 0o755)
	changed, err := r.writeManaged(nicRingUnitPath, []byte(unit.String()), 0o644)
	if err != nil {
		c.err("nic-ring: write unit failed", "path", nicRingUnitPath, "error", err)
		return
	}
	if changed {
		r.daemonReload(ctx)
	}
	r.enableService(ctx, nicRingUnitName)

	// Guard: NEVER live-flap a NIC when k0sworker/containerd or pods exist.
	if c.nicHasActiveWorkload() {
		logger().Info("nic-ring: live ethtool -G skipped while k0sworker/pods are active (boot unit converged)",
			"unit", nicRingUnitName)
		return
	}
	for _, t := range targets {
		if t.hasCur && t.curRX >= t.target {
			continue
		}
		if _, err := r.run(ctx, "ethtool", "-G", t.iface, "rx", strconv.Itoa(t.target)); err != nil {
			logger().Warn("nic-ring: live ethtool -G failed", "iface", t.iface, "target", t.target, "error", err)
		}
	}
}

func (c *cyc) nicHasActiveWorkload() bool {
	r, ctx := c.r, c.ctx
	if r.isActive(ctx, "k0sworker") || r.isActive(ctx, "k0scontroller") || r.isActive(ctx, "containerd") {
		return true
	}
	for _, podsDir := range []string{"/var/lib/kubelet/pods", "/var/lib/k0s/kubelet/pods"} {
		if ents, err := os.ReadDir(r.hp(podsDir)); err == nil && len(ents) > 0 {
			return true
		}
	}
	if r.fileExists("/run/containerd/containerd.sock") || r.fileExists("/run/k0s/containerd.sock") {
		return true
	}
	return false
}
