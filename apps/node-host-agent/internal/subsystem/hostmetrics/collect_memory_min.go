// collect_memory_min.go — Wave 3 P2 #6 (global #14) observe-only audit of
// cgroup v2 `memory.min` across kubepods.slice vs host MemTotal.
//
// Overcommitted memory.min (>80% of MemTotal) starves kswapd and freezes
// system.slice daemons. To avoid double-counting across nested QoS/pod/container
// cgroups, each cgroup subtree contributes max(own memory.min, sum(children)).
package hostmetrics

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	defaultMemMinScanInterval    = 60 * time.Second
	memoryMinOvercommitThreshold = 0.80
	maxMemMinWalkDirs            = 8192
)

var (
	descKubepodsMemoryMinBytes = prometheus.NewDesc(
		"node_host_agent_cgroup_kubepods_memory_min_bytes",
		"Effective node-wide sum of cgroup v2 memory.min across kubepods.slice in bytes (observe-only).",
		[]string{"node"}, nil)
	descKubepodsMemoryMinRatio = prometheus.NewDesc(
		"node_host_agent_cgroup_kubepods_memory_min_ratio",
		"Ratio of kubepods.slice effective memory.min bytes to host MemTotal (observe-only).",
		[]string{"node"}, nil)
	descKubepodsMemoryMinOvercommit = prometheus.NewDesc(
		"node_host_agent_cgroup_kubepods_memory_min_overcommit",
		"1 when kubepods.slice effective memory.min exceeds 80% of host MemTotal, else 0 (observe-only).",
		[]string{"node"}, nil)
)

type memoryMinSnapshot struct {
	ok            bool
	memoryMinByte uint64
	memTotalByte  uint64
	ratio         float64
	overcommit    bool
}

type memoryMinCache struct {
	mu     sync.Mutex
	at     time.Time
	snap   memoryMinSnapshot
	warned bool
}

func readCgroupMemoryMin(dir string, memTotalBytes uint64) (uint64, bool) {
	b, err := os.ReadFile(filepath.Join(dir, "memory.min"))
	if err != nil {
		return 0, false
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return 0, false
	}
	if s == "max" {
		return memTotalBytes, true
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// walkKubepodsMemoryMin recursively computes the effective cgroup v2 memory.min
// under dir matching Linux kernel clamping semantics: each cgroup's effective
// protection is bounded by parentCap (`effCap = min(ownMin, parentCap)`), and
// the sum of children's effective memory.min is clamped to `min(childSum, effCap)`.
func walkKubepodsMemoryMin(dir string, parentCap, memTotalBytes uint64, budget *int) (bytes uint64, readable bool) {
	if *budget <= 0 {
		return 0, false
	}
	*budget--

	ownMin, ownOK := readCgroupMemoryMin(dir, memTotalBytes)
	effCap := parentCap
	if ownOK {
		effCap = min(ownMin, parentCap)
		if effCap == 0 {
			return 0, true
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !ownOK {
			return 0, false
		}
		return effCap, true
	}
	var childSum uint64
	var anyChildOK bool
	for _, e := range entries {
		if *budget <= 0 {
			break
		}
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		cMin, cOK := walkKubepodsMemoryMin(filepath.Join(dir, e.Name()), effCap, memTotalBytes, budget)
		if cOK {
			anyChildOK = true
			if ^uint64(0)-childSum < cMin {
				childSum = ^uint64(0)
			} else {
				childSum += cMin
			}
		}
	}
	if !ownOK && !anyChildOK {
		return 0, false
	}
	if !anyChildOK {
		return effCap, true
	}
	return min(childSum, effCap), true
}

func (c *Collector) refreshMemoryMinSnapshot() memoryMinSnapshot {
	now := c.cfg.Clock.Now()
	c.memMin.mu.Lock()
	if c.cfg.collectCacheTTL >= 0 && !c.memMin.at.IsZero() {
		if age := now.Sub(c.memMin.at); age >= 0 && age < defaultMemMinScanInterval {
			snap := c.memMin.snap
			c.memMin.mu.Unlock()
			c.memMinCached.Store(&snap)
			return snap
		}
	}
	c.memMin.mu.Unlock()

	snap := c.scanKubepodsMemoryMin()

	c.memMin.mu.Lock()
	c.memMin.at = now
	c.memMin.snap = snap
	wasWarned := c.memMin.warned
	if snap.ok && snap.overcommit {
		c.memMin.warned = true
	} else if snap.ok && !snap.overcommit {
		c.memMin.warned = false
	}
	c.memMin.mu.Unlock()

	if snap.ok && snap.overcommit && !wasWarned {
		logger().Warn("hostmetrics: cgroup v2 kubepods.slice memory.min overcommit detected (observe-only)",
			"memoryMinBytes", snap.memoryMinByte,
			"memTotalBytes", snap.memTotalByte,
			"ratio", snap.ratio,
			"threshold", memoryMinOvercommitThreshold)
	} else if snap.ok && !snap.overcommit && wasWarned {
		logger().Info("hostmetrics: cgroup v2 kubepods.slice memory.min overcommit cleared",
			"memoryMinBytes", snap.memoryMinByte,
			"memTotalBytes", snap.memTotalByte,
			"ratio", snap.ratio)
	}

	c.memMinCached.Store(&snap)
	return snap
}

func (c *Collector) scanKubepodsMemoryMin() memoryMinSnapshot {
	memTotal, ok := readMemTotalBytes(c.cfg.MeminfoFile)
	if !ok || memTotal == 0 {
		return memoryMinSnapshot{}
	}
	kubepodsDir := filepath.Join(c.cfg.CgroupRoot, "kubepods.slice")
	if fi, err := os.Stat(kubepodsDir); err != nil || !fi.IsDir() {
		return memoryMinSnapshot{}
	}
	budget := maxMemMinWalkDirs
	sumBytes, readable := walkKubepodsMemoryMin(kubepodsDir, memTotal, memTotal, &budget)
	if !readable {
		return memoryMinSnapshot{}
	}
	ratio := float64(sumBytes) / float64(memTotal)
	return memoryMinSnapshot{
		ok:            true,
		memoryMinByte: sumBytes,
		memTotalByte:  memTotal,
		ratio:         ratio,
		overcommit:    ratio > memoryMinOvercommitThreshold,
	}
}

func (c *Collector) cachedMemoryMinSnapshot() memoryMinSnapshot {
	if snap := c.memMinCached.Load(); snap != nil {
		return *snap
	}
	return memoryMinSnapshot{}
}

func (c *Collector) collectCgroupMemoryMin(ch chan<- prometheus.Metric, sc scrapeCtx) {
	if !sc.memMin.ok {
		return
	}
	emitConstMetric(ch, descKubepodsMemoryMinBytes,
		prometheus.GaugeValue, float64(sc.memMin.memoryMinByte), c.cfg.NodeName)
	emitConstMetric(ch, descKubepodsMemoryMinRatio,
		prometheus.GaugeValue, sc.memMin.ratio, c.cfg.NodeName)
	ov := 0.0
	if sc.memMin.overcommit {
		ov = 1.0
	}
	emitConstMetric(ch, descKubepodsMemoryMinOvercommit,
		prometheus.GaugeValue, ov, c.cfg.NodeName)
}
