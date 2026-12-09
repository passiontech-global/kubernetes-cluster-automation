// collect_ebpf.go — ebpf-inventory eBPF program/map inventory: unique
// prog_id/map_id across /proc/<pid>/fdinfo/* plus pinned objects
// under the bpffs mount — zero forks, the leak-audit counters a
// cilium/eBPF map leak grows against. The fd walk itself lives in
// collect_fdlinks.go, shared singleflighted with the inotify census.
package hostmetrics

import (
	"context"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hostmetrics/kernelfail"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

const (
	// defaultEBPFScanInterval caches the fdinfo sweep — a full
	// /proc/*/fdinfo walk per scrape is too heavy (inotify parity).
	defaultEBPFScanInterval = 60 * time.Second
	defaultBpffsDir         = "/sys/fs/bpf"
)

var (
	descEBPFProgs = prometheus.NewDesc(
		"node_host_agent_ebpf_programs_count",
		"Unique eBPF prog_id referenced by /proc/<pid>/fdinfo.",
		[]string{"node"}, nil)
	descEBPFMaps = prometheus.NewDesc(
		"node_host_agent_ebpf_maps_count",
		"Unique eBPF map_id referenced by /proc/<pid>/fdinfo plus objects pinned in bpffs (a pin bpffs refuses to open counts once — the leak-audit signal).",
		[]string{"node"}, nil)
	descEBPFJITAllocBytes = prometheus.NewDesc(
		"node_host_agent_ebpf_jit_alloc_bytes",
		"Sum of bpf_jit_alloc_exec allocations from /proc/vmallocinfo in bytes.",
		[]string{"node"}, nil)
	descEBPFJITLimitBytes = prometheus.NewDesc(
		"node_host_agent_ebpf_jit_limit_bytes",
		"Kernel net.core.bpf_jit_limit sysctl ceiling in bytes.",
		[]string{"node"}, nil)
)

// ebpfSnapshotAt returns the eBPF half of the shared procfs.FDCache
// snapshot plus the cached bpffs pin count, re-walking at most once per
// EBPFScanInterval. Unresolved pins fold into the maps count — the
// leak-audit headline (a cilium map-pin leak grows that series even
// when bpffs refuses the opens an id harvest would need). A missing or
// partial proc walk (!snap.ProcOK || snap.Partial) returns scanned=false
// even when bpffsOK is true so neither collectEBPF emits bogus zero
// gauges nor kernelfail/updateEBPFPressure falsely resets ebpfStreak or
// clears LatchEBPFPressure. at is snap.At (the proc snapshot's stamp):
// a latch ticker running faster than the sweep must not count the same
// snapshot as fresh evidence N times (Wave-5 P0 — a 30s ticker
// re-reading a 60s cache latched after 3 ticks instead of 3 real scans).
func (c *Collector) ebpfSnapshotAt() (progs, maps int, scanned bool, at time.Time) {
	snap := c.fdCache().Snapshot(c.cfg.EBPFScanInterval)
	if snap == nil || !snap.ProcOK || snap.Partial {
		return 0, 0, false, time.Time{}
	}
	pins, _ := c.bpffsPins(c.cfg.EBPFScanInterval)
	return len(snap.BPFProgs), len(snap.BPFMaps) + pins,
		true, snap.At
}

// ebpfSnapshot is the metric-side wrapper — the collector emits every
// scrape and does not care about the stamp; only the latch consumer
// uses ebpfSnapshotAt.
func (c *Collector) ebpfSnapshot() (progs, maps int, scanned bool) {
	progs, maps, scanned, _ = c.ebpfSnapshotAt()
	return progs, maps, scanned
}

type vmallocSnapshot struct {
	at    time.Time
	alloc uint64
	ok    bool
	err   error
}

type ebpfJITCache struct {
	mu   sync.Mutex
	snap vmallocSnapshot
	sf   ledger.Singleflight[vmallocSnapshot]
}

// ebpfVMallocAlloc returns the cached bpf_jit_alloc_exec sum from
// /proc/vmallocinfo, refreshing at most once per EBPFScanInterval via
// singleflight so scrapes and kernelfail share one vmap scan.
func (c *Collector) ebpfVMallocAlloc(interval time.Duration) (uint64, bool, time.Time, error) {
	if c.cfg.ProcRoot == "" {
		return 0, false, time.Time{}, nil
	}
	now := c.cfg.Clock.Now()
	c.ebpf.mu.Lock()
	if !c.ebpf.snap.at.IsZero() && interval > 0 {
		if age := now.Sub(c.ebpf.snap.at); age >= 0 && age < interval {
			s := c.ebpf.snap
			c.ebpf.mu.Unlock()
			return s.alloc, s.ok, s.at, s.err
		}
	}
	c.ebpf.mu.Unlock()

	snap, err := c.ebpf.sf.Do(context.Background(), func(context.Context) (vmallocSnapshot, error) {
		c.ebpf.mu.Lock()
		if !c.ebpf.snap.at.IsZero() && interval > 0 {
			if age := c.cfg.Clock.Now().Sub(c.ebpf.snap.at); age >= 0 && age < interval {
				s := c.ebpf.snap
				c.ebpf.mu.Unlock()
				return s, nil
			}
		}
		c.ebpf.mu.Unlock()

		alloc, ok, rerr := kernelfail.SumVMallocBPFExecStatus(c.cfg.ProcRoot)
		s := vmallocSnapshot{
			at:    c.cfg.Clock.Now(),
			alloc: alloc,
			ok:    ok,
			err:   rerr,
		}
		c.ebpf.mu.Lock()
		c.ebpf.snap = s
		c.ebpf.mu.Unlock()
		return s, nil
	})
	if err != nil {
		return 0, false, time.Time{}, err
	}
	return snap.alloc, snap.ok, snap.at, snap.err
}

// ebpfJITUsage reads bpf_jit_alloc_exec allocations from /proc/vmallocinfo
// (60s singleflight cached) and the /proc/sys/net/core/bpf_jit_limit ceiling
// under ProcRoot, returning the snapshot timestamp and any read error.
func (c *Collector) ebpfJITUsage() (allocBytes, limitBytes uint64, ok bool, scanAt time.Time, err error) {
	limit, lok, lerr := kernelfail.ReadBPFJITLimitStatus(c.cfg.ProcRoot)
	if !lok {
		return 0, 0, false, time.Time{}, lerr
	}
	alloc, aok, scanAt, aerr := c.ebpfVMallocAlloc(c.cfg.EBPFScanInterval)
	if !aok {
		return 0, 0, false, scanAt, aerr
	}
	return alloc, limit, true, scanAt, nil
}

type ebpfSnapshotData struct {
	progs    int
	maps     int
	scanned  bool
	jitAlloc uint64
	jitLimit uint64
	jitOK    bool
}

func (c *Collector) refreshEBPFSnapshot() ebpfSnapshotData {
	progs, maps, scanned := c.ebpfSnapshot()
	alloc, limit, jitOK, _, _ := c.ebpfJITUsage()
	d := ebpfSnapshotData{
		progs:    progs,
		maps:     maps,
		scanned:  scanned,
		jitAlloc: alloc,
		jitLimit: limit,
		jitOK:    jitOK,
	}
	c.ebpfCached.Store(&d)
	return d
}

func (c *Collector) cachedEBPFSnapshot() ebpfSnapshotData {
	snap := c.ebpfCached.Load()
	if snap == nil {
		return ebpfSnapshotData{}
	}
	return *snap
}

// collectEBPF emits the unique-id counts — 0 is real data (a node
// whose cilium datapath failed to load carries no programs), so the
// series emits whenever either source scanned — plus optional JIT
// allocation/limit gauges when vmallocinfo + bpf_jit_limit are readable.
func (c *Collector) collectEBPF(ch chan<- prometheus.Metric, sc scrapeCtx) {
	if sc.ebpf.scanned {
		emitConstMetric(ch, descEBPFProgs,
			prometheus.GaugeValue, float64(sc.ebpf.progs), c.cfg.NodeName)
		emitConstMetric(ch, descEBPFMaps,
			prometheus.GaugeValue, float64(sc.ebpf.maps), c.cfg.NodeName)
	}
	if sc.ebpf.jitOK {
		emitConstMetric(ch, descEBPFJITAllocBytes,
			prometheus.GaugeValue, float64(sc.ebpf.jitAlloc), c.cfg.NodeName)
		emitConstMetric(ch, descEBPFJITLimitBytes,
			prometheus.GaugeValue, float64(sc.ebpf.jitLimit), c.cfg.NodeName)
	}
}
