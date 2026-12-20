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
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
)

const (
	rdmaDegradedWindow    = 5 * time.Minute
	rdmaClearTicks        = 2
	rdmaSymbolErrorSurge  = uint64(100)
	rdmaXmitDiscardsSurge = uint64(100)
	rdmaNetdevIFFUp       = uint64(0x1)
	// Wave 19 (#9): RoCEv2 ECN/CNP & IEEE 802.1Qbb PFC pause-storm thresholds.
	rdmaECNCNPSurge       = uint64(1000)
	rdmaPFCPauseSurge     = uint64(100)
	rdmaCongestionConfirm = 2
	rdmaPFCPromFile       = "node-agent-rdma-pfc.prom"
)

type rdmaPortCounters struct {
	symbolError  uint64
	hasSymbol    bool
	xmitDiscards uint64
	hasDiscards  bool
	linkDowned   uint64
	hasLinkDown  bool
	xmitData     uint64
	hasXmitData  bool
	// RoCEv2 hw_counters (sysfs /sys/class/infiniband/*/ports/*/hw_counters/*)
	rpCNPHandled uint64
	hasRPCNP     bool
	npCNPSent    uint64
	hasNPCNP     bool
	ecnMarked    uint64
	hasECN       bool
	// IEEE 802.1Qbb PFC pause frames summed from associated netdev ethtool -S.
	pfcPauseTotal uint64
	hasPFCPause   bool
	pfcIface      string
	at            time.Time
}

type rdmaPFCPromSample struct {
	portID         string
	iface          string
	hasCNPDelta    bool
	cnpDelta       uint64
	hasECNDelta    bool
	ecnDelta       uint64
	hasPFCDelta    bool
	pfcDelta       uint64
	pfcStormActive bool
}

type rdmaState struct {
	maxRateGbps     map[string]float64
	prevCounters    map[string]rdmaPortCounters
	everActive      map[string]bool
	pfcStormStreak  map[string]int
	ecnCNPStreak    map[string]int
	ethtoolNegUntil map[string]time.Time
	degradedSince   time.Time
	cleanTicks      int
}

func (r *Runner) updateRDMAFabric() {
	r.updateRDMAFabricCtx(context.Background())
}

func (r *Runner) updateRDMAFabricCtx(ctx context.Context) {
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
		if err == nil || os.IsNotExist(err) {
			r.clearRDMAPFCProm()
			if r.deps.Store != nil {
				r.deps.Store.Exit(latchdefs.LatchRDMAFabricDegraded, nil)
			}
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
	if r.rdma.pfcStormStreak == nil {
		r.rdma.pfcStormStreak = map[string]int{}
	}
	if r.rdma.ecnCNPStreak == nil {
		r.rdma.ecnCNPStreak = map[string]int{}
	}
	if r.rdma.ethtoolNegUntil == nil {
		r.rdma.ethtoolNegUntil = map[string]time.Time{}
	}

	now := time.Now()
	if r.deps.Clock != nil {
		now = r.deps.Clock.Now()
	}

	portsScanned := 0
	var issues []string
	var pfcSamples []rdmaPFCPromSample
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

			active, downCandidate, issue, pfcSample := r.evalRDMAPort(ctx, now, portID, portPath)
			if pfcSample != nil {
				pfcSamples = append(pfcSamples, *pfcSample)
			}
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
	for id := range r.rdma.pfcStormStreak {
		if !seenPorts[id] {
			delete(r.rdma.pfcStormStreak, id)
		}
	}
	for id := range r.rdma.ecnCNPStreak {
		if !seenPorts[id] {
			delete(r.rdma.ecnCNPStreak, id)
		}
	}
	if len(pfcSamples) > 0 {
		r.writeRDMAPFCProm(pfcSamples)
	} else {
		r.clearRDMAPFCProm()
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

func (r *Runner) evalRDMAPort(ctx context.Context, now time.Time, portID, portPath string) (active bool, unseenDown, issue string, pfcSample *rdmaPFCPromSample) {
	physState := readTrimmedSysfs(filepath.Join(portPath, "phys_state"))
	if isRDMAPhysDisabled(physState) {
		return false, "", "", nil
	}
	state := readTrimmedSysfs(filepath.Join(portPath, "state"))
	portDown := (state != "" && !isRDMAPortActive(state)) || (physState != "" && !isRDMAPhysLinkUp(physState))
	portActive := !portDown && (state != "" || physState != "")
	if portActive {
		r.rdma.everActive[portID] = true
	}

	cur := readRDMACounters(filepath.Join(portPath, "counters"), filepath.Join(portPath, "hw_counters"))
	cur.at = now
	if portActive {
		if iface, pauseTotal, ok := r.readRDMAPFCPauseCounters(ctx, now, portPath); ok {
			cur.pfcIface = iface
			cur.pfcPauseTotal = pauseTotal
			cur.hasPFCPause = true
		}
	}
	prev, hasPrev := r.rdma.prevCounters[portID]
	r.rdma.prevCounters[portID] = cur
	// Backward clock-jump clamp: reset streaks and treat this tick as a fresh
	// baseline so wall-clock adjustments cannot fabricate congestion surges.
	if hasPrev && !prev.at.IsZero() && now.Before(prev.at) {
		r.rdma.pfcStormStreak[portID] = 0
		r.rdma.ecnCNPStreak[portID] = 0
		hasPrev = false
	}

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
		r.rdma.pfcStormStreak[portID] = 0
		r.rdma.ecnCNPStreak[portID] = 0
		downMsg := fmt.Sprintf("%s phys_state=%q", portID, physState)
		if state != "" && !isRDMAPortActive(state) {
			downMsg = fmt.Sprintf("%s state=%q phys=%q", portID, state, physState)
		}
		if r.rdma.everActive[portID] || linkDownDelta > 0 || r.rdmaPortNetdevAdminUp(portPath) {
			return false, "", downMsg, nil
		}
		return false, downMsg, "", nil
	}

	if rateStr := readTrimmedSysfs(filepath.Join(portPath, "rate")); rateStr != "" {
		if gbps, ok := parseRDMARateGbps(rateStr); ok && gbps > 0 {
			prevMax := r.rdma.maxRateGbps[portID]
			if gbps > prevMax {
				r.rdma.maxRateGbps[portID] = gbps
			} else if prevMax > 0 && gbps < prevMax*0.75 {
				return portActive, "", fmt.Sprintf("%s rate_drop=%.1fGbps<%.1fGbps", portID, gbps, prevMax), nil
			}
		}
	}

	if !hasPrev {
		return portActive, "", "", nil
	}
	if linkDownDelta > 0 {
		return portActive, "", fmt.Sprintf("%s link_downed=+%d", portID, linkDownDelta), nil
	}
	if cur.hasSymbol && prev.hasSymbol && counterDelta(cur.symbolError, prev.symbolError) >= rdmaSymbolErrorSurge {
		return portActive, "", fmt.Sprintf("%s symbol_error=+%d", portID, counterDelta(cur.symbolError, prev.symbolError)), nil
	}
	if cur.hasDiscards && prev.hasDiscards && counterDelta(cur.xmitDiscards, prev.xmitDiscards) >= rdmaXmitDiscardsSurge {
		return portActive, "", fmt.Sprintf("%s port_xmit_discards=+%d", portID, counterDelta(cur.xmitDiscards, prev.xmitDiscards)), nil
	}

	// Wave 19 (#9): RoCEv2 ECN/CNP congestion & IEEE 802.1Qbb PFC pause-storm evaluation.
	var sample rdmaPFCPromSample
	sample.portID = portID
	sample.iface = cur.pfcIface
	hasSample := false

	var cnpDelta, ecnDelta uint64
	ecnCNPSurge := false
	if cur.hasRPCNP && prev.hasRPCNP {
		d := counterDelta(cur.rpCNPHandled, prev.rpCNPHandled)
		cnpDelta = d
		sample.hasCNPDelta, sample.cnpDelta, hasSample = true, d, true
		if d >= rdmaECNCNPSurge {
			ecnCNPSurge = true
		}
	}
	if cur.hasNPCNP && prev.hasNPCNP {
		d := counterDelta(cur.npCNPSent, prev.npCNPSent)
		if d > cnpDelta {
			cnpDelta = d
		}
		if d >= rdmaECNCNPSurge {
			ecnCNPSurge = true
		}
	}
	if cur.hasECN && prev.hasECN {
		ecnDelta = counterDelta(cur.ecnMarked, prev.ecnMarked)
		sample.hasECNDelta, sample.ecnDelta, hasSample = true, ecnDelta, true
		if ecnDelta >= rdmaECNCNPSurge {
			ecnCNPSurge = true
		}
	}
	if ecnCNPSurge {
		r.rdma.ecnCNPStreak[portID]++
	} else {
		r.rdma.ecnCNPStreak[portID] = 0
	}

	var pfcDelta uint64
	pfcStorm := false
	if cur.hasPFCPause && prev.hasPFCPause && cur.pfcIface == prev.pfcIface {
		pfcDelta = counterDelta(cur.pfcPauseTotal, prev.pfcPauseTotal)
		sample.hasPFCDelta, sample.pfcDelta, hasSample = true, pfcDelta, true
		xmitFlat := cur.hasXmitData && prev.hasXmitData && counterDelta(cur.xmitData, prev.xmitData) == 0
		if pfcDelta >= rdmaPFCPauseSurge && xmitFlat {
			r.rdma.pfcStormStreak[portID]++
			if r.rdma.pfcStormStreak[portID] >= rdmaCongestionConfirm {
				pfcStorm = true
				sample.pfcStormActive = true
			}
		} else {
			r.rdma.pfcStormStreak[portID] = 0
		}
	} else {
		r.rdma.pfcStormStreak[portID] = 0
	}

	var outSample *rdmaPFCPromSample
	if hasSample {
		outSample = &sample
	}
	if pfcStorm {
		return portActive, "", fmt.Sprintf("%s pfc_pause_storm iface=%s pause=+%d xmit_data=+0 (%dx)",
			portID, cur.pfcIface, pfcDelta, r.rdma.pfcStormStreak[portID]), outSample
	}
	if r.rdma.ecnCNPStreak[portID] >= rdmaCongestionConfirm {
		return portActive, "", fmt.Sprintf("%s roce_ecn_cnp_storm cnp=+%d ecn=+%d (%dx)",
			portID, cnpDelta, ecnDelta, r.rdma.ecnCNPStreak[portID]), outSample
	}
	return portActive, "", "", outSample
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

func readRDMACounters(dir, hwDir string) rdmaPortCounters {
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
	if v, ok := readUintSysfsFile(filepath.Join(dir, "port_xmit_data")); ok {
		c.xmitData, c.hasXmitData = v, true
	}
	if hwDir != "" {
		if v, ok := readUintSysfsFile(filepath.Join(hwDir, "rp_cnp_handled")); ok {
			c.rpCNPHandled, c.hasRPCNP = v, true
		}
		if v, ok := readUintSysfsFile(filepath.Join(hwDir, "np_cnp_sent")); ok {
			c.npCNPSent, c.hasNPCNP = v, true
		}
		if v, ok := readUintSysfsFile(filepath.Join(hwDir, "np_ecn_marked_roce_packets")); ok {
			c.ecnMarked, c.hasECN = v, true
		}
	}
	return c
}

// rdmaPortNetdev resolves the first valid Linux netdev name associated with an
// InfiniBand/RoCE port from <portPath>/gid_attrs/ndevs/*.
func rdmaPortNetdev(portPath string) string {
	ndevsDir := filepath.Join(portPath, "gid_attrs", "ndevs")
	ents, err := os.ReadDir(ndevsDir)
	if err != nil {
		return ""
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	for _, name := range names {
		iface := readTrimmedSysfs(filepath.Join(ndevsDir, name))
		if iface != "" && !strings.EqualFold(iface, "invalid") {
			return iface
		}
	}
	return ""
}

// readRDMAPFCPauseCounters reads IEEE 802.1Qbb PFC pause-frame counters
// (rx_prio*_pause / tx_prio*_pause / rx_pause* / tx_pause*) from the RDMA
// port's associated netdev via `ethtool -S <iface>`. Negative-caches missing
// or unsupported ethtool responses for ethtoolNegCacheTTL so non-PFC hosts
// degrade cleanly with zero spam.
func (r *Runner) readRDMAPFCPauseCounters(ctx context.Context, now time.Time, portPath string) (string, uint64, bool) {
	if r.deps.RunHostCmd == nil {
		return "", 0, false
	}
	iface := rdmaPortNetdev(portPath)
	if iface == "" {
		return "", 0, false
	}
	if until, ok := r.rdma.ethtoolNegUntil[iface]; ok && now.Before(until) {
		return "", 0, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ectx, cancel := context.WithTimeout(ctx, ethtoolRingTelemetryTimeout)
	out, err := r.deps.RunHostCmd(ectx, "ethtool", "-S", iface)
	cancel()
	if err != nil {
		outcome := classifyEthtoolErr(out, err)
		if outcome == ethtoolOutcomeMissing || outcome == ethtoolOutcomeUnsupported {
			r.rdma.ethtoolNegUntil[iface] = now.Add(ethtoolNegCacheTTL)
		}
		return "", 0, false
	}
	total, found := parseEthtoolPFCPauseStats(out)
	if !found {
		r.rdma.ethtoolNegUntil[iface] = now.Add(ethtoolNegCacheTTL)
		return "", 0, false
	}
	return iface, total, true
}

func parseEthtoolPFCPauseStats(out string) (uint64, bool) {
	var total uint64
	found := false
	for line := range strings.SplitSeq(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		if !isPFCPauseCounterKey(key) {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		if err != nil {
			continue
		}
		total += n
		found = true
	}
	return total, found
}

func isPFCPauseCounterKey(key string) bool {
	if strings.HasPrefix(key, "rx_prio") && strings.HasSuffix(key, "_pause") {
		return true
	}
	if strings.HasPrefix(key, "tx_prio") && strings.HasSuffix(key, "_pause") {
		return true
	}
	return key == "rx_pause_ctrl_phy" || key == "tx_pause_ctrl_phy" ||
		key == "rx_pause_frames" || key == "tx_pause_frames"
}

func (r *Runner) clearRDMAPFCProm() {
	if r.deps.TextfileDir == "" && r.deps.HostRoot == "" {
		return
	}
	_ = os.Remove(filepath.Join(r.textfileDir(), rdmaPFCPromFile))
}

func (r *Runner) writeRDMAPFCProm(samples []rdmaPFCPromSample) {
	if r.deps.TextfileDir == "" && r.deps.HostRoot == "" {
		return
	}
	sorted := slices.Clone(samples)
	slices.SortFunc(sorted, func(a, b rdmaPFCPromSample) int {
		return strings.Compare(a.portID, b.portID)
	})
	var b promfile.Builder
	// Emit each metric family contiguously (HELP + TYPE followed by all port
	// samples for that family) so multi-HCA nodes satisfy OpenMetrics /
	// node_exporter textfile-collector parsing rules.
	for _, s := range sorted {
		if !s.hasCNPDelta {
			continue
		}
		pLbl := `port="` + promfile.EscapeLabelValue(s.portID) + `"`
		b.GaugeLabels("node_host_agent_rdma_roce_cnp_handled_delta",
			"Per-tick delta of RoCEv2 hw_counters/rp_cnp_handled on an active RDMA port.",
			pLbl, float64(s.cnpDelta))
	}
	for _, s := range sorted {
		if !s.hasECNDelta {
			continue
		}
		pLbl := `port="` + promfile.EscapeLabelValue(s.portID) + `"`
		b.GaugeLabels("node_host_agent_rdma_roce_ecn_marked_delta",
			"Per-tick delta of RoCEv2 hw_counters/np_ecn_marked_roce_packets on an active RDMA port.",
			pLbl, float64(s.ecnDelta))
	}
	for _, s := range sorted {
		if !s.hasPFCDelta {
			continue
		}
		lbl := `port="` + promfile.EscapeLabelValue(s.portID) + `",iface="` + promfile.EscapeLabelValue(s.iface) + `"`
		b.GaugeLabels("node_host_agent_rdma_pfc_pause_delta",
			"Per-tick delta of IEEE 802.1Qbb PFC pause frames from netdev ethtool -S.",
			lbl, float64(s.pfcDelta))
	}
	for _, s := range sorted {
		pLbl := `port="` + promfile.EscapeLabelValue(s.portID) + `"`
		stormVal := 0.0
		if s.pfcStormActive {
			stormVal = 1
		}
		b.GaugeLabels("node_host_agent_rdma_pfc_pause_storm",
			"1 when IEEE 802.1Qbb PFC pause frames surge with zero port_xmit_data progress across >=2 ticks.",
			pLbl, stormVal)
	}
	_ = promfile.WriteLogged(r.textfileDir(), rdmaPFCPromFile, []byte(b.String()), nil)
}
