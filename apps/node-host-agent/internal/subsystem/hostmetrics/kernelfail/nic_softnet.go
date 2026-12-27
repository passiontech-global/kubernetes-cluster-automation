// nic_softnet.go — NIC ring-drop telemetry, per-CPU /proc/net/softnet_stat
// skew, /proc/interrupts primary-NIC IRQ pinning, /proc/stat per-CPU softirq %,
// throttled/cached `ethtool -l` RSS single-queue collapse, and per-CPU
// ksoftirqd/N saturation detection (strictly observe-only; never hot-rewrites
// `ethtool -L`).
package kernelfail

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	nicHealthPromName           = "node-agent-nic-health.prom"
	nicRingDropThreshold        = 10
	defaultSoftnetDropSurge     = 100
	defaultSoftnetSqueezeSurge  = 200
	softnetClearFloor           = 10
	ethtoolRingTelemetryTimeout = 2 * time.Second
	ethtoolNegCacheTTL          = 10 * time.Minute

	// Wave 3 P2 #5 (global #9) NIC IRQ/softnet skew thresholds (observe-only).
	nicSkewMinCPUs              = 4
	nicIRQSkewWarnRatio         = 0.70
	nicIRQSkewMinDelta          = 100
	nicSoftnetSkewMinDelta      = 10
	nicKsoftirqdWarnRatio       = 0.85
	nicSkewConfirmTicks         = 3
	nicSkewWarnCooldown         = 10 * time.Minute
	ethtoolChannelsPollInterval = 10 * time.Minute
	ksoftirqdPIDRefreshInterval = 10 * time.Minute
	linuxClkTck                 = 100.0
)

// NICSkewSnapshot is the read-only per-CPU NIC IRQ/softnet/ksoftirqd/RSS
// posture snapshot exposed to hostmetrics' Prometheus collector.
type NICSkewSnapshot struct {
	Sampled           bool
	Iface             string
	NumCPUs           int
	IRQSkewReadable   bool
	IRQSkewRatio      float64
	IRQHotCPU         int
	SoftnetSkewReady  bool
	SoftnetSkewRatio  float64
	SoftnetHotCPU     int
	SoftirqReadable   bool
	MaxSoftirqRatio   float64
	MaxSoftirqCPU     int
	ChannelsReadable  bool
	RSSQueueCollapsed bool
	CurCombinedChans  int
	MaxCombinedChans  int
	KsoftirqdReadable bool
	KsoftirqdMaxRatio float64
	KsoftirqdHotCPU   int
	SkewStreak        int
	KsoftirqdStreak   int
}

type ksoftirqdProc struct {
	pid       string
	startTime uint64
}

type nicSkewState struct {
	mu                       sync.Mutex
	latest                   NICSkewSnapshot
	prevIface                string
	prevIRQPerCPU            []uint64
	prevIRQOK                bool
	prevSoftnetDrop          []uint64
	prevSoftnetSqueeze       []uint64
	prevSoftnetOK            bool
	prevStatSoftirq          []uint64
	prevStatTotal            []uint64
	prevStatOK               bool
	ksoftirqdPIDs            map[int]ksoftirqdProc
	ksoftirqdPIDsAt          time.Time
	prevKsoftirqdTicks       map[int]uint64
	prevKsoftirqdAt          time.Time
	channelsLastAt           time.Time
	channelsLastIface        string
	channelsUnsupportedIface string
	channelsUnsupportedUntil time.Time
	channelsReadable         bool
	channelsCollapsed        bool
	channelsCurCombined      int
	channelsMaxCombined      int
	skewStreak               int
	prevSkewHotCPU           int
	hasPrevSkewHotCPU        bool
	ksoftirqdStreak          int
	lastSkewWarnAt           time.Time
	lastKsoftirqdWarnAt      time.Time
	lastCollapseWarnedIface  string
}

// LatestNICSkew returns the most recent NICSkewSnapshot recorded by the
// latch ticker (safe for concurrent Prometheus scrapes).
func (r *Runner) LatestNICSkew() NICSkewSnapshot {
	r.nicSkew.mu.Lock()
	defer r.nicSkew.mu.Unlock()
	return r.nicSkew.latest
}

// readSoftnetStatPerCPU parses /proc/net/softnet_stat returning per-CPU
// dropped (col 1) and time_squeeze (col 2) hex counters.
func readSoftnetStatPerCPU(procRoot string) (dropped, timeSqueeze []uint64, ok bool) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	candidates := []string{
		filepath.Join(procRoot, "net", "softnet_stat"),
		filepath.Join(procRoot, "1", "net", "softnet_stat"),
	}
	var data []byte
	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err == nil {
			data = b
			break
		}
	}
	if len(data) == 0 {
		return nil, nil, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		d, err1 := strconv.ParseUint(fields[1], 16, 64)
		s, err2 := strconv.ParseUint(fields[2], 16, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		dropped = append(dropped, d)
		timeSqueeze = append(timeSqueeze, s)
	}
	return dropped, timeSqueeze, len(dropped) > 0
}

// readSoftnetStat parses /proc/net/softnet_stat (sum across per-CPU lines):
// col 1 (0-indexed) is dropped, col 2 is time_squeeze, both in hexadecimal.
func readSoftnetStat(procRoot string) (dropped, timeSqueeze uint64, ok bool) {
	dPerCPU, sPerCPU, ok := readSoftnetStatPerCPU(procRoot)
	if !ok {
		return 0, 0, false
	}
	for i := range dPerCPU {
		dropped += dPerCPU[i]
		timeSqueeze += sPerCPU[i]
	}
	return dropped, timeSqueeze, true
}

func nicPCISlot(sysClassNetDir, iface string) string {
	ids := nicDeviceIDs(sysClassNetDir, iface)
	if len(ids) == 0 {
		return ""
	}
	return ids[0]
}

// nicDeviceIDs resolves /sys/class/net/<iface>/device to matching IRQ action
// identifiers: PCI BDF (e.g. "0000:03:00.0") and, on KVM virtio_net VMs,
// both the virtio bus device ("virtio0") and its parent PCI BDF when present.
func nicDeviceIDs(sysClassNetDir, iface string) []string {
	if sysClassNetDir == "" || iface == "" {
		return nil
	}
	devLink := filepath.Join(sysClassNetDir, iface, "device")
	target, err := os.Readlink(devLink)
	if err != nil {
		return nil
	}
	base := filepath.Base(target)
	var ids []string
	if strings.Count(base, ":") >= 2 || strings.HasPrefix(base, "virtio") {
		ids = append(ids, base)
	}
	if strings.HasPrefix(base, "virtio") {
		parent := filepath.Base(filepath.Dir(target))
		if strings.Count(parent, ":") >= 2 {
			ids = append(ids, parent)
		} else if resolved, rerr := filepath.EvalSymlinks(devLink); rerr == nil {
			rp := filepath.Base(filepath.Dir(resolved))
			if strings.Count(rp, ":") >= 2 {
				ids = append(ids, rp)
			}
		}
	}
	return ids
}

// parseProcInterruptsForIDs parses /proc/interrupts for primary physical NIC
// IRQ distribution across CPUs. Matches IRQ action names carrying iface
// (exact or iface-/iface:/iface_ queue suffix), its PCI BDF slot, or virtio ID.
func parseProcInterruptsForIDs(data, iface string, devIDs []string) (perCPU []uint64, numCPUs int, ok bool) {
	if iface == "" {
		return nil, 0, false
	}
	lines := strings.Split(data, "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if numCPUs == 0 {
			if strings.HasPrefix(fields[0], "CPU") {
				for _, f := range fields {
					if strings.HasPrefix(f, "CPU") {
						numCPUs++
					}
				}
				if numCPUs > 0 {
					perCPU = make([]uint64, numCPUs)
				}
			}
			continue
		}
		if len(fields) <= numCPUs+1 || !strings.HasSuffix(fields[0], ":") {
			continue
		}
		// Numeric IRQ lines carry <irq>: <c0> ... <cN-1> <type...> <actions...>.
		actionFields := fields[1+numCPUs:]
		if !irqActionMatchesNIC(actionFields, iface, devIDs) {
			continue
		}
		parsedRow := true
		rowCounts := make([]uint64, numCPUs)
		for i := range numCPUs {
			v, err := strconv.ParseUint(fields[1+i], 10, 64)
			if err != nil {
				parsedRow = false
				break
			}
			rowCounts[i] = v
		}
		if !parsedRow {
			continue
		}
		for i := range numCPUs {
			perCPU[i] += rowCounts[i]
		}
		ok = true
	}
	return perCPU, numCPUs, ok
}

func irqTokenHasPrefixBoundary(tok, prefix string) bool {
	return tok == prefix ||
		strings.HasPrefix(tok, prefix+"-") ||
		strings.HasPrefix(tok, prefix+":") ||
		strings.HasPrefix(tok, prefix+"_") ||
		strings.HasPrefix(tok, prefix+".")
}

func irqActionMatchesNIC(actionFields []string, iface string, devIDs []string) bool {
	for _, raw := range actionFields {
		for tok := range strings.SplitSeq(raw, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if irqTokenHasPrefixBoundary(tok, iface) {
				return true
			}
			for _, id := range devIDs {
				if id == "" {
					continue
				}
				if strings.HasPrefix(id, "virtio") {
					if irqTokenHasPrefixBoundary(tok, id) {
						return true
					}
				} else if strings.Contains(tok, id) {
					return true
				}
			}
		}
	}
	return false
}

// parseProcStatPerCPUSoftirq extracts per-CPU softirq and total jiffies from
// /proc/stat lines matching cpu0, cpu1, ...
func parseProcStatPerCPUSoftirq(data string) (softirq, total []uint64, ok bool) {
	for line := range strings.SplitSeq(data, "\n") {
		if !strings.HasPrefix(line, "cpu") || strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		idxStr := strings.TrimPrefix(fields[0], "cpu")
		idx, err := strconv.Atoi(idxStr)
		if err != nil || idx < 0 || idx > 4096 {
			continue
		}
		var sum, si uint64
		valid := true
		// Cap at fields[1:min(len(fields),9)] (user..steal): guest (col 9) and
		// guest_nice (col 10) are already included in user and nice by the Linux kernel.
		end := min(len(fields), 9)
		for i := 1; i < end; i++ {
			v, perr := strconv.ParseUint(fields[i], 10, 64)
			if perr != nil {
				valid = false
				break
			}
			sum += v
			if i == 7 { // 0=cpuN, 1=user..6=irq, 7=softirq
				si = v
			}
		}
		if !valid {
			continue
		}
		for len(softirq) <= idx {
			softirq = append(softirq, 0)
			total = append(total, 0)
		}
		softirq[idx] = si
		total[idx] = sum
		ok = true
	}
	return softirq, total, ok
}

// parseEthtoolChannels parses `ethtool -l <iface>` output, returning
// (curCombined, maxCombined, curRX, maxRX, collapsed, ok).
func parseEthtoolChannels(out string) (curCombined, maxCombined, curRX, maxRX int, collapsed, ok bool) {
	section := ""
	for line := range strings.SplitSeq(out, "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "pre-set maximums"):
			section = "max"
			continue
		case strings.HasPrefix(lower, "current hardware settings"):
			section = "cur"
			continue
		}
		if section == "" {
			continue
		}
		k, v, found := strings.Cut(trimmed, ":")
		if !found {
			continue
		}
		val, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || val < 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "combined":
			if section == "max" {
				maxCombined = val
			} else {
				curCombined = val
			}
			ok = true
		case "rx":
			if section == "max" {
				maxRX = val
			} else {
				curRX = val
			}
			ok = true
		}
	}
	if !ok {
		return 0, 0, 0, 0, false, false
	}
	if maxCombined > 1 && curCombined == 1 {
		collapsed = true
	} else if maxCombined <= 0 && maxRX > 1 && curRX == 1 {
		collapsed = true
	}
	return curCombined, maxCombined, curRX, maxRX, collapsed, true
}

func readEthtoolChannels(ctx context.Context, runHostCmd func(context.Context, ...string) (string, error), iface string) (curCombined, maxCombined int, collapsed bool, outcome ethtoolProbeOutcome) {
	if runHostCmd == nil || iface == "" {
		return 0, 0, false, ethtoolOutcomeSkipped
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ectx, cancel := context.WithTimeout(ctx, ethtoolRingTelemetryTimeout)
	out, err := runHostCmd(ectx, "ethtool", "-l", iface)
	cancel()
	if err != nil {
		return 0, 0, false, classifyEthtoolErr(out, err)
	}
	curC, maxC, curR, maxR, coll, ok := parseEthtoolChannels(out)
	if !ok {
		return 0, 0, false, ethtoolOutcomeUnsupported
	}
	if maxC <= 0 && maxR > 0 {
		return curR, maxR, coll, ethtoolOutcomeOK
	}
	return curC, maxC, coll, ethtoolOutcomeOK
}

func parseKsoftirqdStat(data []byte) (cpu int, ticks, startTime uint64, ok bool) {
	closeIdx := bytes.LastIndexByte(data, ')')
	openIdx := bytes.IndexByte(data, '(')
	if openIdx < 0 || closeIdx <= openIdx || closeIdx+2 >= len(data) {
		return 0, 0, 0, false
	}
	comm := string(data[openIdx+1 : closeIdx])
	rest, found := strings.CutPrefix(comm, "ksoftirqd/")
	if !found || rest == "" {
		return 0, 0, 0, false
	}
	cpuIdx, err := strconv.Atoi(rest)
	if err != nil || cpuIdx < 0 {
		return 0, 0, 0, false
	}
	fields := bytes.Fields(data[closeIdx+2:])
	if len(fields) < 20 {
		return 0, 0, 0, false
	}
	utime, errU := strconv.ParseUint(string(fields[11]), 10, 64)
	stime, errS := strconv.ParseUint(string(fields[12]), 10, 64)
	start, errT := strconv.ParseUint(string(fields[19]), 10, 64)
	if errU != nil || errS != nil || errT != nil {
		return 0, 0, 0, false
	}
	return cpuIdx, utime + stime, start, true
}

// readKsoftirqdTicks reads utime+stime ticks for all ksoftirqd/<N> kernel
// threads, caching discovered PIDs so routine 30s ticks only read O(numCPUs)
// stat files instead of walking all of /proc. rediscovered is true whenever
// the full /proc scan ran (initial discovery, forced refresh, or cache miss).
func readKsoftirqdTicks(procRoot string, cached map[int]ksoftirqdProc, forceDiscover bool) (ticks map[int]uint64, nextCached map[int]ksoftirqdProc, rediscovered, ok bool) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	if !forceDiscover && len(cached) > 0 {
		ticks = make(map[int]uint64, len(cached))
		allValid := true
		for cpu, kp := range cached {
			data, err := os.ReadFile(filepath.Join(procRoot, kp.pid, "stat"))
			if err != nil {
				allValid = false
				break
			}
			gotCPU, t, st, parsed := parseKsoftirqdStat(data)
			if !parsed || gotCPU != cpu || st != kp.startTime {
				allValid = false
				break
			}
			ticks[cpu] = t
		}
		if allValid {
			return ticks, cached, false, true
		}
	}

	d, err := os.Open(procRoot)
	if err != nil {
		return nil, nil, false, false
	}
	names, rerr := d.Readdirnames(-1)
	_ = d.Close()
	if rerr != nil {
		return nil, nil, false, false
	}
	ticks = make(map[int]uint64)
	nextCached = make(map[int]ksoftirqdProc)
	for _, name := range names {
		if name == "" || name[0] < '0' || name[0] > '9' {
			continue
		}
		allDigits := true
		for i := range len(name) {
			if name[i] < '0' || name[i] > '9' {
				allDigits = false
				break
			}
		}
		if !allDigits {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(procRoot, name, "stat"))
		if rerr != nil {
			continue
		}
		cpu, t, st, parsed := parseKsoftirqdStat(data)
		if !parsed {
			continue
		}
		ticks[cpu] = t
		nextCached[cpu] = ksoftirqdProc{pid: name, startTime: st}
	}
	return ticks, nextCached, true, len(ticks) > 0
}

func maxShareOfDeltas(cur, prev []uint64) (ratio float64, hotCPU int, totalDelta uint64) {
	n := min(len(cur), len(prev))
	var maxD uint64
	for i := range n {
		d := counterDelta(cur[i], prev[i])
		totalDelta += d
		if d > maxD {
			maxD = d
			hotCPU = i
		}
	}
	if totalDelta == 0 {
		return 0, 0, 0
	}
	return float64(maxD) / float64(totalDelta), hotCPU, totalDelta
}

func (r *Runner) updateNICSkewCtx(
	ctx context.Context,
	now time.Time,
	iface string,
	statsOutcome ethtoolProbeOutcome,
	snDropPerCPU, snSqueezePerCPU []uint64,
	snOK bool,
) NICSkewSnapshot {
	procRoot := r.deps.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}

	// Perform all file/exec reads outside r.nicSkew.mu so scrapes reading
	// LatestNICSkew() never block on I/O or ethtool subprocesses.
	devIDs := nicDeviceIDs(r.deps.SysClassNetDir, iface)
	var irqPerCPU []uint64
	var numCPUs int
	var irqOK bool
	if rawInt, err := os.ReadFile(filepath.Join(procRoot, "interrupts")); err == nil {
		irqPerCPU, numCPUs, irqOK = parseProcInterruptsForIDs(string(rawInt), iface, devIDs)
	}

	var statSoftirq, statTotal []uint64
	var statOK bool
	if rawStat, err := os.ReadFile(filepath.Join(procRoot, "stat")); err == nil {
		statSoftirq, statTotal, statOK = parseProcStatPerCPUSoftirq(string(rawStat))
		if numCPUs == 0 && len(statTotal) > 0 {
			numCPUs = len(statTotal)
		}
	}
	if numCPUs == 0 && snOK {
		numCPUs = len(snDropPerCPU)
	}

	r.nicSkew.mu.Lock()
	if r.nicSkew.prevIface != iface {
		r.nicSkew.prevIface = iface
		r.nicSkew.prevIRQPerCPU = nil
		r.nicSkew.prevIRQOK = false
		r.nicSkew.skewStreak = 0
		r.nicSkew.hasPrevSkewHotCPU = false
		r.nicSkew.channelsLastAt = time.Time{}
		r.nicSkew.channelsLastIface = ""
		r.nicSkew.channelsReadable = false
		r.nicSkew.channelsCollapsed = false
	}
	cachedPIDs := make(map[int]ksoftirqdProc, len(r.nicSkew.ksoftirqdPIDs))
	for k, v := range r.nicSkew.ksoftirqdPIDs {
		cachedPIDs[k] = v
	}
	needPIDDiscover := r.nicSkew.ksoftirqdPIDsAt.IsZero() || now.Sub(r.nicSkew.ksoftirqdPIDsAt) >= ksoftirqdPIDRefreshInterval
	// Gate `ethtool -l` ONLY on binary availability (ethtoolMissing), NOT on
	// `ethtool -S` unsupported cache — drivers like virtio_net may support `-l`
	// channels while omitting `-S` ring-drop stats.
	ethtoolReady := (ctx == nil || ctx.Err() == nil) &&
		statsOutcome != ethtoolOutcomeMissing &&
		!(!r.nic.ethtoolMissingUntil.IsZero() && now.Before(r.nic.ethtoolMissingUntil))
	needChannelsProbe := ethtoolReady &&
		(r.nicSkew.channelsLastIface != iface || r.nicSkew.channelsLastAt.IsZero() || now.Sub(r.nicSkew.channelsLastAt) >= ethtoolChannelsPollInterval) &&
		!(r.nicSkew.channelsUnsupportedIface == iface && !r.nicSkew.channelsUnsupportedUntil.IsZero() && now.Before(r.nicSkew.channelsUnsupportedUntil))
	r.nicSkew.mu.Unlock()

	ksoftTicks, nextPIDs, ksoftRediscovered, ksoftOK := readKsoftirqdTicks(procRoot, cachedPIDs, needPIDDiscover)

	var chCur, chMax int
	var chCollapsed bool
	var chOutcome ethtoolProbeOutcome
	if needChannelsProbe {
		chCur, chMax, chCollapsed, chOutcome = readEthtoolChannels(ctx, r.deps.RunHostCmd, iface)
	}

	r.nicSkew.mu.Lock()
	defer r.nicSkew.mu.Unlock()

	snap := NICSkewSnapshot{
		Iface:   iface,
		NumCPUs: numCPUs,
	}

	// 1. /proc/interrupts primary NIC IRQ delta skew.
	if irqOK && len(irqPerCPU) > 0 {
		if r.nicSkew.prevIRQOK && len(r.nicSkew.prevIRQPerCPU) == len(irqPerCPU) {
			ratio, hotCPU, totalDelta := maxShareOfDeltas(irqPerCPU, r.nicSkew.prevIRQPerCPU)
			snap.IRQSkewReadable = true
			if totalDelta >= nicIRQSkewMinDelta {
				snap.IRQSkewRatio = ratio
				snap.IRQHotCPU = hotCPU
			}
		}
		r.nicSkew.prevIRQPerCPU = irqPerCPU
		r.nicSkew.prevIRQOK = true
	}

	// 2. Per-CPU /proc/net/softnet_stat dropped + time_squeeze skew.
	// Compute counterDelta independently for dropped and time_squeeze before
	// summing so independent 32-bit wraps cannot corrupt the per-CPU delta.
	if snOK && len(snDropPerCPU) > 0 {
		if r.nicSkew.prevSoftnetOK && len(r.nicSkew.prevSoftnetDrop) == len(snDropPerCPU) {
			var maxD, totalDelta uint64
			var hotCPU int
			for i := range snDropPerCPU {
				d := counterDelta(snDropPerCPU[i], r.nicSkew.prevSoftnetDrop[i]) +
					counterDelta(snSqueezePerCPU[i], r.nicSkew.prevSoftnetSqueeze[i])
				totalDelta += d
				if d > maxD {
					maxD = d
					hotCPU = i
				}
			}
			snap.SoftnetSkewReady = true
			if totalDelta >= nicSoftnetSkewMinDelta {
				snap.SoftnetSkewRatio = float64(maxD) / float64(totalDelta)
				snap.SoftnetHotCPU = hotCPU
			}
		}
		r.nicSkew.prevSoftnetDrop = snDropPerCPU
		r.nicSkew.prevSoftnetSqueeze = snSqueezePerCPU
		r.nicSkew.prevSoftnetOK = true
	}

	// 3. Per-CPU /proc/stat softirq %.
	if statOK && len(statTotal) > 0 {
		if r.nicSkew.prevStatOK && len(r.nicSkew.prevStatTotal) == len(statTotal) {
			var maxRatio float64
			var hotCPU int
			var anyValid bool
			for i := range statTotal {
				dTot := counterDelta(statTotal[i], r.nicSkew.prevStatTotal[i])
				if dTot == 0 {
					continue
				}
				dSI := counterDelta(statSoftirq[i], r.nicSkew.prevStatSoftirq[i])
				if dSI > dTot {
					dSI = dTot
				}
				ratio := float64(dSI) / float64(dTot)
				if !anyValid || ratio > maxRatio {
					maxRatio = ratio
					hotCPU = i
					anyValid = true
				}
			}
			if anyValid {
				snap.SoftirqReadable = true
				snap.MaxSoftirqRatio = maxRatio
				snap.MaxSoftirqCPU = hotCPU
			}
		}
		r.nicSkew.prevStatSoftirq = statSoftirq
		r.nicSkew.prevStatTotal = statTotal
		r.nicSkew.prevStatOK = true
	}

	// 4. Throttled/cached `ethtool -l` single-queue collapse.
	switch chOutcome {
	case ethtoolOutcomeOK:
		r.nicSkew.channelsLastAt = now
		r.nicSkew.channelsLastIface = iface
		r.nicSkew.channelsReadable = true
		r.nicSkew.channelsCollapsed = chCollapsed
		r.nicSkew.channelsCurCombined = chCur
		r.nicSkew.channelsMaxCombined = chMax
	case ethtoolOutcomeUnsupported:
		r.nicSkew.channelsUnsupportedIface = iface
		r.nicSkew.channelsUnsupportedUntil = now.Add(ethtoolNegCacheTTL)
		r.nicSkew.channelsReadable = false
	case ethtoolOutcomeMissing:
		r.nic.ethtoolMissingUntil = now.Add(ethtoolNegCacheTTL)
		r.nicSkew.channelsReadable = false
	}
	if r.nicSkew.channelsReadable && r.nicSkew.channelsLastIface == iface {
		snap.ChannelsReadable = true
		snap.RSSQueueCollapsed = r.nicSkew.channelsCollapsed
		snap.CurCombinedChans = r.nicSkew.channelsCurCombined
		snap.MaxCombinedChans = r.nicSkew.channelsMaxCombined
		if snap.RSSQueueCollapsed && r.nicSkew.lastCollapseWarnedIface != iface {
			r.nicSkew.lastCollapseWarnedIface = iface
			logger().Warn("hostmetrics: NIC RSS queue collapsed to single channel (observe-only)",
				"iface", iface, "currentChannels", snap.CurCombinedChans, "maxChannels", snap.MaxCombinedChans)
		} else if !snap.RSSQueueCollapsed && r.nicSkew.lastCollapseWarnedIface == iface {
			r.nicSkew.lastCollapseWarnedIface = ""
		}
	}

	// 5. ksoftirqd/N per-core CPU utilization.
	if ksoftOK {
		if needPIDDiscover || ksoftRediscovered || len(r.nicSkew.ksoftirqdPIDs) == 0 {
			r.nicSkew.ksoftirqdPIDs = nextPIDs
			r.nicSkew.ksoftirqdPIDsAt = now
		}
		if !r.nicSkew.prevKsoftirqdAt.IsZero() && now.After(r.nicSkew.prevKsoftirqdAt) {
			dt := now.Sub(r.nicSkew.prevKsoftirqdAt).Seconds()
			if dt > 0 {
				var maxRatio float64
				var hotCPU int
				var anyValid bool
				for cpu, curT := range ksoftTicks {
					prevT, seen := r.nicSkew.prevKsoftirqdTicks[cpu]
					if !seen {
						continue
					}
					dTicks := counterDelta(curT, prevT)
					ratio := float64(dTicks) / (dt * linuxClkTck)
					if ratio > 1.0 {
						ratio = 1.0
					}
					if !anyValid || ratio > maxRatio {
						maxRatio = ratio
						hotCPU = cpu
						anyValid = true
					}
				}
				if anyValid {
					snap.KsoftirqdReadable = true
					snap.KsoftirqdMaxRatio = maxRatio
					snap.KsoftirqdHotCPU = hotCPU
				}
			}
		}
		r.nicSkew.prevKsoftirqdTicks = ksoftTicks
		r.nicSkew.prevKsoftirqdAt = now
	}

	// 6. Persistence streaks & observe-only warning logs.
	// Keep IRQSkewRatio gauge unconditional, but require corroborated network
	// pressure (softnet drops/squeezes, softirq > 50%, or ksoftirqd > 80%)
	// before accumulating IRQ-skew warning streaks so quiet multi-core nodes
	// with >100 IRQs/30s on one core do not spam WARN logs every 10m.
	irqSkewed := snap.IRQSkewReadable && snap.IRQSkewRatio > nicIRQSkewWarnRatio
	softnetSkewed := snap.SoftnetSkewReady && snap.SoftnetSkewRatio > nicIRQSkewWarnRatio
	irqSkewPressure := softnetSkewed ||
		(snap.SoftirqReadable && snap.MaxSoftirqRatio > 0.50) ||
		(snap.KsoftirqdReadable && snap.KsoftirqdMaxRatio > 0.80)
	if numCPUs >= nicSkewMinCPUs && (softnetSkewed || (irqSkewed && irqSkewPressure)) {
		curHotCPU := snap.SoftnetHotCPU
		if irqSkewed {
			curHotCPU = snap.IRQHotCPU
		}
		if r.nicSkew.hasPrevSkewHotCPU && r.nicSkew.prevSkewHotCPU != curHotCPU {
			r.nicSkew.skewStreak = 1
		} else {
			r.nicSkew.skewStreak++
		}
		r.nicSkew.prevSkewHotCPU = curHotCPU
		r.nicSkew.hasPrevSkewHotCPU = true
	} else {
		r.nicSkew.skewStreak = 0
		r.nicSkew.hasPrevSkewHotCPU = false
	}
	snap.SkewStreak = r.nicSkew.skewStreak

	if snap.KsoftirqdReadable && snap.KsoftirqdMaxRatio > nicKsoftirqdWarnRatio {
		r.nicSkew.ksoftirqdStreak++
	} else {
		r.nicSkew.ksoftirqdStreak = 0
	}
	snap.KsoftirqdStreak = r.nicSkew.ksoftirqdStreak

	if snap.SkewStreak >= nicSkewConfirmTicks &&
		(r.nicSkew.lastSkewWarnAt.IsZero() || now.Sub(r.nicSkew.lastSkewWarnAt) >= nicSkewWarnCooldown) {
		r.nicSkew.lastSkewWarnAt = now
		logger().Warn("hostmetrics: NIC IRQ/softnet single-CPU pinning detected (observe-only)",
			"iface", iface,
			"cpus", numCPUs,
			"irqSkewRatio", snap.IRQSkewRatio,
			"irqHotCPU", snap.IRQHotCPU,
			"softnetSkewRatio", snap.SoftnetSkewRatio,
			"maxSoftirqRatio", snap.MaxSoftirqRatio,
			"ksoftirqdMaxRatio", snap.KsoftirqdMaxRatio,
			"rssQueueCollapsed", snap.RSSQueueCollapsed,
			"streak", snap.SkewStreak)
	}
	if snap.KsoftirqdStreak >= nicSkewConfirmTicks &&
		(r.nicSkew.lastKsoftirqdWarnAt.IsZero() || now.Sub(r.nicSkew.lastKsoftirqdWarnAt) >= nicSkewWarnCooldown) {
		r.nicSkew.lastKsoftirqdWarnAt = now
		logger().Warn("hostmetrics: ksoftirqd single-core CPU saturation detected (observe-only)",
			"cpu", snap.KsoftirqdHotCPU,
			"ratio", snap.KsoftirqdMaxRatio,
			"streak", snap.KsoftirqdStreak)
	}

	snap.Sampled = snap.IRQSkewReadable || snap.SoftnetSkewReady || snap.SoftirqReadable ||
		snap.ChannelsReadable || snap.KsoftirqdReadable
	r.nicSkew.latest = snap
	return snap
}

type nicRingSource uint8

const (
	nicRingSourceNone nicRingSource = iota
	nicRingSourceSysfs
	nicRingSourceEthtool
)

type ethtoolProbeOutcome uint8

const (
	ethtoolOutcomeSkipped ethtoolProbeOutcome = iota
	ethtoolOutcomeOK
	ethtoolOutcomeMissing
	ethtoolOutcomeUnsupported
	ethtoolOutcomeTransientErr
)

func classifyEthtoolErr(out string, err error) ethtoolProbeOutcome {
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
		return ethtoolOutcomeMissing
	}
	if errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOTSUP) {
		return ethtoolOutcomeUnsupported
	}
	combined := strings.ToLower(out + " " + err.Error())
	if strings.Contains(combined, "executable file not found") ||
		strings.Contains(combined, "ethtool: not found") ||
		strings.Contains(combined, "failed to execute ethtool: no such file") ||
		strings.Contains(combined, "no such file or directory") {
		return ethtoolOutcomeMissing
	}
	if strings.Contains(combined, "no stats available") ||
		strings.Contains(combined, "operation not supported") ||
		strings.Contains(combined, "not supported") {
		return ethtoolOutcomeUnsupported
	}
	return ethtoolOutcomeTransientErr
}

// readNICRingDrops reads rx_missed_errors and rx_no_buffer_count via `ethtool -S <iface>`
// with a fallback to sysfs statistics/rx_missed_errors when present.
func readNICRingDrops(ctx context.Context, runHostCmd func(context.Context, ...string) (string, error), sysClassNetDir, iface string) (rxMissed, rxNoBuf uint64, src nicRingSource, outcome ethtoolProbeOutcome) {
	if ctx == nil {
		ctx = context.Background()
	}
	if runHostCmd != nil && iface != "" {
		ectx, cancel := context.WithTimeout(ctx, ethtoolRingTelemetryTimeout)
		out, err := runHostCmd(ectx, "ethtool", "-S", iface)
		cancel()
		if err == nil {
			var sawKey bool
			for _, line := range strings.Split(out, "\n") {
				k, v, found := strings.Cut(line, ":")
				if !found {
					continue
				}
				val, perr := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
				if perr != nil {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "rx_missed_errors":
					rxMissed = val
					sawKey = true
				case "rx_no_buffer_count":
					rxNoBuf = val
					sawKey = true
				}
			}
			if sawKey {
				return rxMissed, rxNoBuf, nicRingSourceEthtool, ethtoolOutcomeOK
			}
			outcome = ethtoolOutcomeUnsupported
		} else {
			outcome = classifyEthtoolErr(out, err)
		}
	}
	if sysClassNetDir == "" {
		sysClassNetDir = defaultSysClassNetDir
	}
	if v, ok := fsx.ReadUintFile(filepath.Join(sysClassNetDir, iface, "statistics", "rx_missed_errors")); ok {
		return v, 0, nicRingSourceSysfs, outcome
	}
	return 0, 0, nicRingSourceNone, outcome
}

func (r *Runner) writeNICTelemetryProm(
	iface string,
	ringOK bool, rxMissed, rxNoBuf, ringDelta uint64, hasRingDelta bool,
	softnetDroppedDelta, softnetSqueezeDelta uint64, hasSoftnetDelta bool,
) {
	if r.deps.TextfileDir == "" && r.deps.HostRoot == "" {
		return
	}
	if !ringOK && !hasSoftnetDelta {
		return
	}
	var b promfile.Builder
	lbl := promfile.EscapeLabelValue(iface)
	ifaceLabel := `iface="` + lbl + `"`
	if ringOK {
		b.GaugeLabels("node_host_agent_nic_rx_missed_errors",
			"NIC rx_missed_errors counter from ethtool -S or sysfs.", ifaceLabel, float64(rxMissed))
		b.GaugeLabels("node_host_agent_nic_rx_no_buffer_count",
			"NIC rx_no_buffer_count counter from ethtool -S.", ifaceLabel, float64(rxNoBuf))
		if hasRingDelta {
			b.GaugeLabels("node_host_agent_nic_ring_drops_delta",
				"Per-tick NIC RX ring drop delta (rx_missed_errors + rx_no_buffer_count).", ifaceLabel, float64(ringDelta))
		}
	}
	if hasSoftnetDelta {
		b.Gauge("node_host_agent_nic_softnet_dropped_delta",
			"Aggregate per-CPU /proc/net/softnet_stat dropped packet delta.", float64(softnetDroppedDelta))
		b.Gauge("node_host_agent_nic_softnet_time_squeeze_delta",
			"Aggregate per-CPU /proc/net/softnet_stat time_squeeze delta.", float64(softnetSqueezeDelta))
	}
	// NIC IRQ skew, RSS queue collapse, and ksoftirqd saturation metrics are
	// emitted exclusively by hostmetrics/collect_nic_skew.go (both :9115/metrics
	// and standalone node-watchdog.prom) so node_exporter's textfile collector
	// never sees duplicate metric families across .prom files.
	_ = promfile.WriteLogged(r.textfileDir(), nicHealthPromName, []byte(b.String()),
		func(dir, _ string, err error) {
			logger().Warn("hostmetrics: nic telemetry textfile install failed", "dir", dir, "error", err)
		})
}
