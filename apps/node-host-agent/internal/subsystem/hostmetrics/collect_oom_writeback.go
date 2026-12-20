// collect_oom_writeback.go — Wave 19 (#6) observe-only worker daemon
// oom_score_adj drift and Linux /proc/meminfo Dirty/Writeback + vm.dirty_*
// posture metrics.
package hostmetrics

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
)

const (
	// 30 GiB cutoff matches real 32 GiB servers (~30.5-31.4 GiB usable MemTotal
	// after BIOS/crashkernel reservations).
	writebackPostureMinMemBytes = uint64(30) << 30
	writebackPostureDirtyRatio  = uint64(15)
)

var (
	descDaemonOOMScoreAdj = prometheus.NewDesc(
		"node_host_agent_daemon_oom_score_adj",
		"Worst (highest) /proc/<pid>/oom_score_adj observed for critical node daemons (k0sworker, kubelet, containerd, cilium-agent, node-host-agent).",
		[]string{"node", "comm"}, nil)
	descMeminfoDirtyBytes = prometheus.NewDesc(
		"node_host_agent_meminfo_dirty_bytes",
		"Kernel dirty page-cache bytes from /proc/meminfo (Dirty).",
		[]string{"node"}, nil)
	descMeminfoWritebackBytes = prometheus.NewDesc(
		"node_host_agent_meminfo_writeback_bytes",
		"Kernel pages actively under writeback in bytes from /proc/meminfo (Writeback).",
		[]string{"node"}, nil)
	descWritebackPostureDrift = prometheus.NewDesc(
		"node_host_agent_writeback_posture_drift",
		"1 when MemTotal >= 32GiB with vm.dirty_bytes == 0 and vm.dirty_ratio >= 15 (unbounded writeback stall risk); 0 when bounded.",
		[]string{"node"}, nil)
)

// matchOOMWatchedDaemon maps a scanned process to its canonical daemon comm
// label for Wave 19 (#6) OOM protection observation.
func matchOOMWatchedDaemon(ps procScan) string {
	switch ps.comm {
	case "kubelet":
		return "kubelet"
	case "containerd":
		return "containerd"
	case "cilium-agent":
		return "cilium-agent"
	case "node-host-agent":
		return "node-host-agent"
	case "k0s":
		argv := strings.Split(strings.TrimRight(ps.cmdline, "\x00"), "\x00")
		if len(argv) > 1 && argv[1] == "worker" {
			return "k0sworker"
		}
	case "agent":
		argv := strings.Split(strings.TrimRight(ps.cmdline, "\x00"), "\x00")
		if len(argv) > 0 && filepath.Base(argv[0]) == "node-host-agent" {
			return "node-host-agent"
		}
	}
	return ""
}

// collectDaemonOOMScores returns the worst (highest) oom_score_adj per watched
// daemon from an already-captured proc snapshot.
func collectDaemonOOMScores(procs map[string]procScan) map[string]int {
	if len(procs) == 0 {
		return nil
	}
	scores := make(map[string]int, 5)
	for _, ps := range procs {
		if !ps.oomScoreAdjOK {
			continue
		}
		comm := matchOOMWatchedDaemon(ps)
		if comm == "" {
			continue
		}
		if cur, ok := scores[comm]; !ok || ps.oomScoreAdj > cur {
			scores[comm] = ps.oomScoreAdj
		}
	}
	return scores
}

func readProcUint64(path string) (uint64, bool) {
	b, err := os.ReadFile(path) // #nosec G304 -- procfs path rooted under configured ProcRoot
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// collectDaemonOOMWriteback emits Wave 19 (#6) observe-only daemon
// oom_score_adj and /proc/meminfo Dirty/Writeback + posture drift gauges.
func (c *Collector) collectDaemonOOMWriteback(ch chan<- prometheus.Metric, sc scrapeCtx) {
	if sc.procsOK {
		scores := collectDaemonOOMScores(sc.procs)
		comms := make([]string, 0, len(scores))
		for comm := range scores {
			comms = append(comms, comm)
		}
		slices.Sort(comms)
		for _, comm := range comms {
			emitConstMetric(ch, descDaemonOOMScoreAdj,
				prometheus.GaugeValue, float64(scores[comm]), c.cfg.NodeName, comm)
		}
	}

	if c.cfg.ProcRoot == "" {
		return
	}
	mi, err := procfs.ReadMeminfo(filepath.Join(c.cfg.ProcRoot, "meminfo"))
	if err != nil {
		return
	}
	if mi.HasDirty {
		emitConstMetric(ch, descMeminfoDirtyBytes,
			prometheus.GaugeValue, float64(mi.DirtyKB*1024), c.cfg.NodeName)
	}
	if mi.HasWriteback {
		emitConstMetric(ch, descMeminfoWritebackBytes,
			prometheus.GaugeValue, float64(mi.WritebackKB*1024), c.cfg.NodeName)
	}
	if mi.HasMemTotal {
		dirtyBytes, okB := readProcUint64(filepath.Join(c.cfg.ProcRoot, "sys", "vm", "dirty_bytes"))
		dirtyRatio, okR := readProcUint64(filepath.Join(c.cfg.ProcRoot, "sys", "vm", "dirty_ratio"))
		if okB && okR {
			drift := 0.0
			if mi.MemTotalKB*1024 >= writebackPostureMinMemBytes &&
				dirtyBytes == 0 && dirtyRatio >= writebackPostureDirtyRatio {
				drift = 1
			}
			emitConstMetric(ch, descWritebackPostureDrift,
				prometheus.GaugeValue, drift, c.cfg.NodeName)
		}
	}
}
