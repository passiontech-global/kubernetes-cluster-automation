// rdma_fabric.go — 12B.1 InfiniBand/RDMA HCA fabric degradation detector
// (RDMAFabricDegraded).
//
// Strictly presence-gated: if /sys/class/infiniband is absent or empty,
// immediately no-ops with zero further sysfs reads. Reads pure-Go sysfs
// /sys/class/infiniband/*/ports/*/{state,phys_state,rate} and
// counters/{symbol_error,port_xmit_discards,link_downed}. Sustained
// degradation >= 5m latches state-rdma-fabric-degraded; recovery clears
// with hysteresis after 2 consecutive clean ticks.
package kernelfail

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

const (
	rdmaDegradedWindow    = 5 * time.Minute
	rdmaClearTicks        = 2
	rdmaSymbolErrorSurge  = uint64(100)
	rdmaXmitDiscardsSurge = uint64(100)
	rdmaNetdevIFFUp       = uint64(0x1)
)

type rdmaPortCounters struct {
	symbolError  uint64
	hasSymbol    bool
	xmitDiscards uint64
	hasDiscards  bool
	linkDowned   uint64
	hasLinkDown  bool
}

type rdmaState struct {
	maxRateGbps   map[string]float64
	prevCounters  map[string]rdmaPortCounters
	everActive    map[string]bool
	degradedSince time.Time
	cleanTicks    int
}

func (r *Runner) updateRDMAFabric() {
	ibDir := r.deps.SysInfiniBandDir
	if ibDir == "" {
		return
	}
	ents, err := os.ReadDir(ibDir)
	if err != nil || len(ents) == 0 {
		// Presence gate: absent or empty /sys/class/infiniband -> immediate no-op
		// and symmetric latch exit when hardware is absent.
		r.rdma.degradedSince = time.Time{}
		r.rdma.cleanTicks = 0
		if (err == nil || os.IsNotExist(err)) && r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchRDMAFabricDegraded, nil)
		}
		return
	}

	if r.rdma.maxRateGbps == nil {
		r.rdma.maxRateGbps = map[string]float64{}
	}
	if r.rdma.prevCounters == nil {
		r.rdma.prevCounters = map[string]rdmaPortCounters{}
	}
	if r.rdma.everActive == nil {
		r.rdma.everActive = map[string]bool{}
	}

	now := time.Now()
	if r.deps.Clock != nil {
		now = r.deps.Clock.Now()
	}

	portsScanned := 0
	var issues []string
	seenPorts := map[string]bool{}

	for _, e := range ents {
		if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			continue
		}
		hca := e.Name()
		portsDir := filepath.Join(ibDir, hca, "ports")
		portEnts, perr := os.ReadDir(portsDir)
		if perr != nil {
			continue
		}
		activeOnHCA := 0
		var unseenDown []string
		for _, pe := range portEnts {
			if !pe.IsDir() && pe.Type()&os.ModeSymlink == 0 {
				continue
			}
			portID := hca + "/" + pe.Name()
			portPath := filepath.Join(portsDir, pe.Name())
			seenPorts[portID] = true
			portsScanned++

			active, downCandidate, issue := r.evalRDMAPort(portID, portPath)
			if active {
				activeOnHCA++
			}
			if issue != "" {
				issues = append(issues, issue)
			} else if downCandidate != "" {
				unseenDown = append(unseenDown, downCandidate)
			}
		}
		// An unused/uncabled secondary port (1: DOWN / 2: Polling, never
		// observed ACTIVE, no link_downed delta, no IFF_UP netdev) is normal
		// when another port on the HCA is active. Only escalate unseen-down
		// ports when the HCA has zero active ports at all.
		if activeOnHCA == 0 && len(unseenDown) > 0 {
			issues = append(issues, unseenDown...)
		}
	}

	for id := range r.rdma.maxRateGbps {
		if !seenPorts[id] {
			delete(r.rdma.maxRateGbps, id)
		}
	}
	for id := range r.rdma.prevCounters {
		if !seenPorts[id] {
			delete(r.rdma.prevCounters, id)
		}
	}
	for id := range r.rdma.everActive {
		if !seenPorts[id] {
			delete(r.rdma.everActive, id)
		}
	}

	if portsScanned == 0 {
		r.rdma.degradedSince = time.Time{}
		r.rdma.cleanTicks = 0
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchRDMAFabricDegraded, nil)
		}
		return
	}

	latchName := latchdefs.LatchFilePrefix + latchdefs.LatchRDMAFabricDegraded
	latchPath := r.statePath(latchName)

	if len(issues) > 0 {
		r.rdma.cleanTicks = 0
		if r.rdma.degradedSince.IsZero() || now.Before(r.rdma.degradedSince) {
			r.rdma.degradedSince = now
		}
		if now.Sub(r.rdma.degradedSince) >= rdmaDegradedWindow {
			r.ensureStateLatch(latchPath, latchName, strings.Join(issues, "; "))
		} else {
			r.touchHeldLatch(latchdefs.LatchRDMAFabricDegraded)
		}
		return
	}

	r.rdma.degradedSince = time.Time{}
	r.rdma.cleanTicks++
	if r.rdma.cleanTicks >= rdmaClearTicks {
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchRDMAFabricDegraded, nil)
		}
		r.rdma.cleanTicks = 0
	} else {
		r.touchHeldLatch(latchdefs.LatchRDMAFabricDegraded)
	}
}

func (r *Runner) evalRDMAPort(portID, portPath string) (active bool, unseenDown, issue string) {
	physState := readTrimmedSysfs(filepath.Join(portPath, "phys_state"))
	if isRDMAPhysDisabled(physState) {
		return false, "", ""
	}
	state := readTrimmedSysfs(filepath.Join(portPath, "state"))
	portDown := (state != "" && !isRDMAPortActive(state)) || (physState != "" && !isRDMAPhysLinkUp(physState))
	portActive := !portDown && (state != "" || physState != "")
	if portActive {
		r.rdma.everActive[portID] = true
	}

	cur := readRDMACounters(filepath.Join(portPath, "counters"))
	prev, hasPrev := r.rdma.prevCounters[portID]
	r.rdma.prevCounters[portID] = cur
	var linkDownDelta uint64
	if hasPrev && cur.hasLinkDown && prev.hasLinkDown {
		linkDownDelta = counterDelta(cur.linkDowned, prev.linkDowned)
		if linkDownDelta > 0 {
			// A link_downed increment proves the port was physically linked/cabled
			// even if it went down between ticks; keep monitoring it across the 5m window.
			r.rdma.everActive[portID] = true
		}
	}

	if portDown {
		downMsg := fmt.Sprintf("%s phys_state=%q", portID, physState)
		if state != "" && !isRDMAPortActive(state) {
			downMsg = fmt.Sprintf("%s state=%q phys=%q", portID, state, physState)
		}
		if r.rdma.everActive[portID] || linkDownDelta > 0 || r.rdmaPortNetdevAdminUp(portPath) {
			return false, "", downMsg
		}
		return false, downMsg, ""
	}

	if rateStr := readTrimmedSysfs(filepath.Join(portPath, "rate")); rateStr != "" {
		if gbps, ok := parseRDMARateGbps(rateStr); ok && gbps > 0 {
			prevMax := r.rdma.maxRateGbps[portID]
			if gbps > prevMax {
				r.rdma.maxRateGbps[portID] = gbps
			} else if prevMax > 0 && gbps < prevMax*0.75 {
				return portActive, "", fmt.Sprintf("%s rate_drop=%.1fGbps<%.1fGbps", portID, gbps, prevMax)
			}
		}
	}

	if !hasPrev {
		return portActive, "", ""
	}
	if linkDownDelta > 0 {
		return portActive, "", fmt.Sprintf("%s link_downed=+%d", portID, linkDownDelta)
	}
	if cur.hasSymbol && prev.hasSymbol && counterDelta(cur.symbolError, prev.symbolError) >= rdmaSymbolErrorSurge {
		return portActive, "", fmt.Sprintf("%s symbol_error=+%d", portID, counterDelta(cur.symbolError, prev.symbolError))
	}
	if cur.hasDiscards && prev.hasDiscards && counterDelta(cur.xmitDiscards, prev.xmitDiscards) >= rdmaXmitDiscardsSurge {
		return portActive, "", fmt.Sprintf("%s port_xmit_discards=+%d", portID, counterDelta(cur.xmitDiscards, prev.xmitDiscards))
	}
	return portActive, "", ""
}

func (r *Runner) rdmaPortNetdevAdminUp(portPath string) bool {
	netDir := r.deps.SysClassNetDir
	if netDir == "" {
		hostRoot := r.deps.HostRoot
		if hostRoot == "" {
			hostRoot = "/"
		}
		netDir = filepath.Join(hostRoot, "sys", "class", "net")
	}
	ndevsDir := filepath.Join(portPath, "gid_attrs", "ndevs")
	ents, err := os.ReadDir(ndevsDir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		iface := readTrimmedSysfs(filepath.Join(ndevsDir, e.Name()))
		if iface == "" || strings.EqualFold(iface, "invalid") {
			continue
		}
		flagsStr := readTrimmedSysfs(filepath.Join(netDir, iface, "flags"))
		if flagsStr == "" {
			continue
		}
		flags, perr := strconv.ParseUint(flagsStr, 0, 32)
		if perr == nil && flags&rdmaNetdevIFFUp != 0 {
			return true
		}
	}
	return false
}

func readTrimmedSysfs(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func isRDMAPortActive(state string) bool {
	return strings.HasPrefix(state, "4:") || strings.EqualFold(state, "ACTIVE") || strings.Contains(strings.ToUpper(state), "ACTIVE")
}

func isRDMAPhysDisabled(phys string) bool {
	return strings.HasPrefix(phys, "3:") || strings.Contains(strings.ToLower(phys), "disabled")
}

func isRDMAPhysLinkUp(phys string) bool {
	return strings.HasPrefix(phys, "5:") || strings.Contains(strings.ToLower(phys), "linkup")
}

func parseRDMARateGbps(rate string) (float64, bool) {
	f := strings.Fields(rate)
	if len(f) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func readRDMACounters(dir string) rdmaPortCounters {
	var c rdmaPortCounters
	if v, ok := readUintSysfsFile(filepath.Join(dir, "symbol_error")); ok {
		c.symbolError, c.hasSymbol = v, true
	}
	if v, ok := readUintSysfsFile(filepath.Join(dir, "port_xmit_discards")); ok {
		c.xmitDiscards, c.hasDiscards = v, true
	}
	if v, ok := readUintSysfsFile(filepath.Join(dir, "link_downed")); ok {
		c.linkDowned, c.hasLinkDown = v, true
	}
	return c
}
