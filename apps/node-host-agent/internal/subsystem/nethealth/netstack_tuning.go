// netstack_tuning.go — runtime RPS/RFS steering for under-queued NICs and
// WireGuard CNI overlay fq qdisc / txqueuelen convergence.
package nethealth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
)

const (
	wireguardMinTxQueueLen = 4096
	defaultRPSSockFlowEnts = 32768
	minRPSFlowCnt          = 1024
	maxCPUMaskIndex        = 4095
)

var virtualIfacePrefixes = []string{
	"cilium_",
	"lxc",
	"cali",
	"veth",
	"nebula",
	"neb",
	"wg",
	"wireguard",
	"vxlan",
	"docker",
	"cni",
	"virbr",
	"flannel",
	"tailscale",
	"br-",
	"tun",
	"tap",
	"nodelocaldns",
	"kube-ipvs",
	"dummy",
	"bond",
}

func (n *NetHealth) readFileFn() func(string) ([]byte, error) {
	if n.cfg.readFileFn != nil {
		return n.cfg.readFileFn
	}
	return os.ReadFile
}

func (n *NetHealth) checkNetstackTuning(ctx context.Context) {
	if ctx.Err() != nil {
		n.cycles.WithLabelValues(checkNetstackTuning, "abort").Inc()
		return
	}
	sysClassNet := n.cfg.sysClassNet
	if sysClassNet == "" {
		n.cycles.WithLabelValues(checkNetstackTuning, "gated").Inc()
		return
	}
	entries, err := os.ReadDir(sysClassNet)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			n.cycles.WithLabelValues(checkNetstackTuning, "gated").Inc()
		} else {
			n.state.SuspectLog("netstack-tuning-sysfs",
				fmt.Sprintf("suspect: netstack-tuning read %s failed: %v", sysClassNet, err),
				suspectLogCadence)
			n.cycles.WithLabelValues(checkNetstackTuning, "abort").Inc()
		}
		return
	}

	readFn := n.readFileFn()
	var (
		numCPUs   int
		wantWords []uint32
		wantMask  string
		rpsReady  bool
	)
	if n.cfg.sysCPUOnline != "" {
		if cpus, w, mask, cerr := loadOnlineCPUMask(n.cfg.sysCPUOnline, readFn); cerr == nil {
			numCPUs = len(cpus)
			wantWords = w
			wantMask = mask
			rpsReady = numCPUs > 1
		} else if !errors.Is(cerr, os.ErrNotExist) {
			n.state.SuspectLog("netstack-tuning-cpu-online",
				fmt.Sprintf("suspect: netstack-tuning failed parsing %s: %v", n.cfg.sysCPUOnline, cerr),
				suspectLogCadence)
		}
	}

	for _, entry := range entries {
		name := entry.Name()
		ifaceDir := filepath.Join(sysClassNet, name)
		isWG := isWireGuardOverlayIface(name)
		isPhys := !isWG && isPhysicalNIC(ifaceDir, name)
		if !isWG && !isPhys {
			continue
		}
		if isWG {
			n.tuneWireGuardOverlay(ctx, ifaceDir, name, readFn)
		}
		if rpsReady {
			n.tuneInterfaceRPS(ctx, ifaceDir, name, numCPUs, wantWords, wantMask, readFn)
		}
	}
	n.cycles.WithLabelValues(checkNetstackTuning, "ok").Inc()
}

func (n *NetHealth) tuneWireGuardOverlay(ctx context.Context, ifaceDir, dev string, readFn func(string) ([]byte, error)) {
	if n.cfg.rootQdiscTypeFn != nil && n.cfg.ensureRootQdiscFqFn != nil {
		qtype, err := n.cfg.rootQdiscTypeFn(1, dev)
		if err != nil {
			if !isLinkMissingErr(err) {
				n.state.SuspectLog("netstack-tuning-qdisc-read-"+dev,
					fmt.Sprintf("suspect: netstack-tuning qdisc read failed dev=%s: %v", dev, err),
					suspectLogCadence)
			}
		} else if qtype == "" || qtype == "noqueue" {
			if n.holdEmergencyHeal(ctx) {
				return
			}
			changed, err := n.cfg.ensureRootQdiscFqFn(1, dev)
			if err != nil {
				if !isLinkMissingErr(err) {
					n.state.SuspectLog("netstack-tuning-qdisc-"+dev,
						fmt.Sprintf("suspect: netstack-tuning fq qdisc failed dev=%s: %v", dev, err),
						suspectLogCadence)
				}
			} else if changed {
				n.actions.WithLabelValues(checkNetstackTuning, "wg_qdisc_fq").Inc()
				n.state.AppendLog(fmt.Sprintf("ACTION: netstack-tuning attached root fq qdisc dev=%s prev=%q", dev, qtype))
			}
		}
	}

	if n.cfg.linkSetTxQLenFn == nil {
		return
	}
	raw, err := readFn(filepath.Join(ifaceDir, "tx_queue_len"))
	if err != nil {
		return
	}
	cur, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || cur < 0 || cur >= wireguardMinTxQueueLen {
		return
	}
	if n.holdEmergencyHeal(ctx) {
		return
	}
	if err := n.cfg.linkSetTxQLenFn(1, dev, wireguardMinTxQueueLen); err != nil {
		if !isLinkMissingErr(err) {
			n.state.SuspectLog("netstack-tuning-txqlen-"+dev,
				fmt.Sprintf("suspect: netstack-tuning txqueuelen failed dev=%s %d->%d: %v",
					dev, cur, wireguardMinTxQueueLen, err),
				suspectLogCadence)
		}
		return
	}
	n.actions.WithLabelValues(checkNetstackTuning, "wg_txqueuelen").Inc()
	n.state.AppendLog(fmt.Sprintf("ACTION: netstack-tuning raised txqueuelen dev=%s %d->%d",
		dev, cur, wireguardMinTxQueueLen))
}

func (n *NetHealth) tuneInterfaceRPS(
	ctx context.Context,
	ifaceDir, dev string,
	numCPUs int,
	wantWords []uint32,
	wantMask string,
	readFn func(string) ([]byte, error),
) {
	if n.cfg.writeSysfsFn == nil {
		return
	}
	rxQueues, err := findRXQueues(ifaceDir)
	if err != nil || len(rxQueues) == 0 || len(rxQueues) >= numCPUs {
		return
	}
	wantFlowCnt := computeRFSFlowCnt(len(rxQueues))
	wantFlowStr := strconv.Itoa(wantFlowCnt)

	var rpsUpdated, rfsUpdated int
	for _, q := range rxQueues {
		rpsPath := filepath.Join(ifaceDir, "queues", q, "rps_cpus")
		if raw, err := readFn(rpsPath); err == nil && !cpuMaskEqual(string(raw), wantWords) {
			if n.holdEmergencyHeal(ctx) {
				return
			}
			if werr := n.cfg.writeSysfsFn(ctx, rpsPath, wantMask); werr != nil {
				if !errors.Is(werr, os.ErrNotExist) {
					n.state.SuspectLog("netstack-tuning-rps-"+dev,
						fmt.Sprintf("suspect: netstack-tuning rps_cpus write failed dev=%s queue=%s: %v", dev, q, werr),
						suspectLogCadence)
				}
			} else {
				rpsUpdated++
			}
		}

		flowPath := filepath.Join(ifaceDir, "queues", q, "rps_flow_cnt")
		if raw, err := readFn(flowPath); err == nil {
			if cur, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && cur < wantFlowCnt {
				if n.holdEmergencyHeal(ctx) {
					return
				}
				if werr := n.cfg.writeSysfsFn(ctx, flowPath, wantFlowStr); werr != nil {
					if !errors.Is(werr, os.ErrNotExist) {
						n.state.SuspectLog("netstack-tuning-rfs-"+dev,
							fmt.Sprintf("suspect: netstack-tuning rps_flow_cnt write failed dev=%s queue=%s: %v", dev, q, werr),
							suspectLogCadence)
					}
				} else {
					rfsUpdated++
				}
			}
		}
	}

	if rpsUpdated > 0 {
		n.actions.WithLabelValues(checkNetstackTuning, "rps").Inc()
		n.state.AppendLog(fmt.Sprintf("ACTION: netstack-tuning enabled RPS dev=%s queues=%d/%d rps_cpus=%s",
			dev, rpsUpdated, len(rxQueues), wantMask))
	}
	if rfsUpdated > 0 {
		n.actions.WithLabelValues(checkNetstackTuning, "rfs").Inc()
		n.state.AppendLog(fmt.Sprintf("ACTION: netstack-tuning enabled RFS dev=%s queues=%d/%d rps_flow_cnt=%s",
			dev, rfsUpdated, len(rxQueues), wantFlowStr))
	}
}

func isWireGuardOverlayIface(name string) bool {
	return name == "wireguard.cali" || name == "wg-v6.cali" || name == "cilium_wg0"
}

func isPhysicalNIC(ifaceDir, name string) bool {
	if name == "" || name == "lo" || strings.Contains(name, ".") {
		return false
	}
	for _, prefix := range virtualIfacePrefixes {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	_, err := os.Lstat(filepath.Join(ifaceDir, "device"))
	return err == nil
}

func findRXQueues(ifaceDir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(ifaceDir, "queues"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	type rxQueue struct {
		name string
		idx  int
	}
	var queues []rxQueue
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, "rx-") {
			continue
		}
		idx, err := strconv.Atoi(strings.TrimPrefix(name, "rx-"))
		if err != nil || idx < 0 {
			continue
		}
		queues = append(queues, rxQueue{name: name, idx: idx})
	}
	slices.SortFunc(queues, func(a, b rxQueue) int {
		if a.idx != b.idx {
			return a.idx - b.idx
		}
		return strings.Compare(a.name, b.name)
	})
	out := make([]string, len(queues))
	for i, q := range queues {
		out[i] = q.name
	}
	return out, nil
}

func computeRFSFlowCnt(rxQueueCount int) int {
	if rxQueueCount <= 0 {
		return 0
	}
	target := defaultRPSSockFlowEnts / rxQueueCount
	pow2 := 1
	for pow2*2 <= target {
		pow2 *= 2
	}
	if pow2 < minRPSFlowCnt {
		return minRPSFlowCnt
	}
	return pow2
}

func loadOnlineCPUMask(path string, readFn func(string) ([]byte, error)) ([]int, []uint32, string, error) {
	raw, err := readFn(path)
	if err != nil {
		return nil, nil, "", err
	}
	cpus, err := parseCPUList(string(raw))
	if err != nil {
		return nil, nil, "", err
	}
	words, err := cpuWordsFromList(cpus)
	if err != nil {
		return nil, nil, "", err
	}
	return cpus, words, formatCPUMaskWords(words), nil
}

func parseCPUList(raw string) ([]int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty CPU list")
	}
	seen := make(map[int]struct{})
	for part := range strings.SplitSeq(trimmed, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty range in CPU list %q", trimmed)
		}
		if loStr, hiStr, ok := strings.Cut(part, "-"); ok {
			lo, err := strconv.Atoi(strings.TrimSpace(loStr))
			if err != nil || lo < 0 || lo > maxCPUMaskIndex {
				return nil, fmt.Errorf("invalid CPU range start in %q", part)
			}
			hi, err := strconv.Atoi(strings.TrimSpace(hiStr))
			if err != nil || hi < lo || hi > maxCPUMaskIndex {
				return nil, fmt.Errorf("invalid CPU range end in %q", part)
			}
			for cpu := lo; cpu <= hi; cpu++ {
				seen[cpu] = struct{}{}
			}
			continue
		}
		cpu, err := strconv.Atoi(part)
		if err != nil || cpu < 0 || cpu > maxCPUMaskIndex {
			return nil, fmt.Errorf("invalid CPU index %q", part)
		}
		seen[cpu] = struct{}{}
	}
	cpus := make([]int, 0, len(seen))
	for cpu := range seen {
		cpus = append(cpus, cpu)
	}
	slices.Sort(cpus)
	return cpus, nil
}

func cpuWordsFromList(cpus []int) ([]uint32, error) {
	if len(cpus) == 0 {
		return nil, errors.New("empty CPU list")
	}
	maxCPU := cpus[len(cpus)-1]
	if maxCPU < 0 || maxCPU > maxCPUMaskIndex {
		return nil, fmt.Errorf("CPU index %d out of bounds", maxCPU)
	}
	words := make([]uint32, maxCPU/32+1)
	for _, cpu := range cpus {
		if cpu < 0 || cpu > maxCPUMaskIndex {
			return nil, fmt.Errorf("CPU index %d out of bounds", cpu)
		}
		words[cpu/32] |= uint32(1) << (cpu % 32)
	}
	return trimHighZeroWords(words), nil
}

func formatCPUMaskWords(words []uint32) string {
	trimmed := trimHighZeroWords(words)
	if len(trimmed) == 0 {
		return "0"
	}
	parts := make([]string, 0, len(trimmed))
	for i := len(trimmed) - 1; i >= 0; i-- {
		if i == len(trimmed)-1 {
			parts = append(parts, strconv.FormatUint(uint64(trimmed[i]), 16))
		} else {
			parts = append(parts, fmt.Sprintf("%08x", trimmed[i]))
		}
	}
	return strings.Join(parts, ",")
}

func parseCPUMask(raw string) ([]uint32, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty CPU mask")
	}
	chunks := strings.Split(trimmed, ",")
	words := make([]uint32, len(chunks))
	for i, chunk := range chunks {
		c := strings.TrimSpace(chunk)
		if c == "" {
			return nil, fmt.Errorf("empty word in CPU mask %q", trimmed)
		}
		v, err := strconv.ParseUint(c, 16, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid hex word %q in CPU mask: %w", c, err)
		}
		words[len(chunks)-1-i] = uint32(v)
	}
	return trimHighZeroWords(words), nil
}

func trimHighZeroWords(words []uint32) []uint32 {
	end := len(words)
	for end > 0 && words[end-1] == 0 {
		end--
	}
	return words[:end]
}

func cpuMaskEqual(raw string, wantWords []uint32) bool {
	gotWords, err := parseCPUMask(raw)
	if err != nil {
		return false
	}
	return slices.Equal(gotWords, wantWords)
}

func isLinkMissingErr(err error) bool {
	var lnf netlink.LinkNotFoundError
	return errors.As(err, &lnf) || errors.Is(err, os.ErrNotExist)
}
