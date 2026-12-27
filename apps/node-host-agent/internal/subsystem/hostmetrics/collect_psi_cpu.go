// collect_psi_cpu.go — PSI pressure signals and the cpu-delivered
// probe: the cpu some avg60 gauge + state-node-overloaded latch
// (the runner's overload signal), the psi-swap-thrash memory/io some+full
// avg60 gauges + vmstat swap-thrash counters, and the busy-loop
// hypervisor-steal canary. Split out of hostmetrics.go.
package hostmetrics

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

const (
	defaultPSIFile       = "/proc/pressure/cpu"
	defaultPSIMemoryFile = "/proc/pressure/memory"
	defaultPSIIOFile     = "/proc/pressure/io"
	defaultVMStatFile    = "/proc/vmstat"
	// psiOverloadedOn/Off are the node-overloaded hysteresis — the
	// runner's load15>4*ncpu test replaced by PSI some avg60 (actual
	// stall evidence, not raw load): enter the latch at >=40%,
	// release below 25%.
	psiOverloadedOn  = 40.0
	psiOverloadedOff = 25.0
	// cpuDeliveredTarget is the fixed busy-loop work (~0.3 cpu-s —
	// ~0.1% of a 5m cycle on a healthy node, ~6s wall at 95% steal).
	cpuDeliveredTarget    = 0.3
	cpuDeliveredMaxWall   = 15 * time.Second
	defaultCPUDeliveredIn = 5 * time.Minute
)

// --- PSI overload (runner's node-overloaded) ---

// psiAvg60 parses the "some avg60=" field of /proc/pressure/cpu.
// ok=false on a missing/malformed file — the latch is left untouched
// (inconclusive, like the other file-based signals).
func (c *Collector) psiAvg60() (float64, bool) {
	data, err := os.ReadFile(c.cfg.PSIFile)
	if err != nil {
		return 0, false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "some" {
			continue
		}
		for _, kv := range f[1:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || k != "avg60" {
				continue
			}
			x, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return 0, false
			}
			return x, true
		}
	}
	return 0, false
}

// updateOverloadLatch drives state-node-overloaded with hysteresis:
// >=psiOverloadedOn enters, <psiOverloadedOff exits, between the
// thresholds the current state persists. Written only on transition —
// the file content is when the condition STARTED. Enter/Exit carry
// the STATE-ENTER/STATE-EXIT lines nodereporter's NodeOverloaded
// event rule consumes.
func (c *Collector) updateOverloadLatch(avg60 float64) {
	switch {
	case avg60 >= psiOverloadedOn:
		c.state.Enter(latchdefs.LatchNodeOverloaded,
			fmt.Sprintf("psi cpu some avg60=%.1f >= %.1f",
				avg60, psiOverloadedOn))
	case avg60 < psiOverloadedOff:
		c.state.Exit(latchdefs.LatchNodeOverloaded, nil)
	}
}

// descPSI is the node-overloaded signal's metric half — the same
// avg60 the latch hysteresis above acts on.
var descPSI = prometheus.NewDesc(
	"node_watchdog_psi_cpu_some_avg60",
	"PSI cpu some avg60 — share of time runnable tasks stalled (runner's overload signal).",
	nil, nil)

// collectPSI emits the avg60 gauge only when PSI parsed — the same
// value scrapeCtx carries from the latch hysteresis read above.
func (c *Collector) collectPSI(ch chan<- prometheus.Metric, sc scrapeCtx) {
	if !sc.psiOK {
		return
	}
	ch <- prometheus.MustNewConstMetric(descPSI,
		prometheus.GaugeValue, sc.avg60)
}

// --- cpu-delivered probe (lib.sh measure_cpu_delivered) ---

var (
	descCPURatio = prometheus.NewDesc(
		"node_cpu_delivered_ratio",
		"Share of 1 vCPU actually delivered by the hypervisor — busy-loop probe (~0.3 cpu-s, 1.0 = no steal).",
		nil, nil)
	descCPUWall = prometheus.NewDesc(
		"node_cpu_delivered_probe_wall_seconds",
		"Wall-clock the cpu-delivered probe ran — abnormal growth = the probe itself stalled.",
		nil, nil)
)

// cpuDeliveredProbe is the busy-loop probe's bookkeeping — one
// slice of what used to be the Collector's shared mu-guarded
// fields. The probe itself runs in a goroutine: a scrape re-arms it
// and serves the last result — a scrape must never block up to ~6s
// on steal measurement. The mutex is private; the probe shares no
// state with the other domains.
type cpuDeliveredProbe struct {
	mu      sync.Mutex
	running bool
	stopped bool
	cancel  context.CancelFunc
	last    time.Time
	ratio   float64
	wall    float64
	ok      bool
	sink    uint64 // busy-loop sink, mu-guarded
}

// rearm reports whether a fresh probe should start: false while stopped,
// while one is in flight, or while interval hasn't elapsed since the last
// completion. A true return marks the probe running and returns a cancellable
// context — the caller MUST call complete when the measurement finishes.
func (p *cpuDeliveredProbe) rearm(now time.Time,
	interval time.Duration) (context.Context, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped || p.running || (!p.last.IsZero() && func() bool {
		age := now.Sub(p.last)
		return age >= 0 && age < interval
	}()) {
		return nil, false
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.running = true
	p.cancel = cancel
	return ctx, true
}

// stop cancels any in-flight busy-loop probe and prevents new ones from
// launching after subsystem shutdown.
func (p *cpuDeliveredProbe) stop() {
	p.mu.Lock()
	p.stopped = true
	cancel := p.cancel
	p.cancel = nil
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// complete parks a finished probe's result — a failed measurement
// (ok=false) leaves the last good result served.
func (p *cpuDeliveredProbe) complete(now time.Time, ratio, wall float64,
	ok bool) {
	p.mu.Lock()
	p.running = false
	cancel := p.cancel
	p.cancel = nil
	p.last = now
	if ok {
		p.ratio, p.wall, p.ok = ratio, wall, true
	}
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// stopCPUProbe interrupts any in-flight LockOSThread busy-loop probe on shutdown.
func (c *Collector) stopCPUProbe() {
	c.cpu.stop()
}

// setSink records the busy-loop's checksum sink — kept mu-guarded
// so the compiler can't prove the loop dead.
func (p *cpuDeliveredProbe) setSink(sink uint64) {
	p.mu.Lock()
	p.sink = sink
	p.mu.Unlock()
}

// result returns the last completed measurement — ok=false before
// the first one finishes.
func (p *cpuDeliveredProbe) result() (ratio, wall float64, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ratio, p.wall, p.ok
}

// maybeMeasureCPU re-arms the busy-loop probe every
// CPUDeliveredInterval. The probe itself runs in a goroutine so a
// scrape never blocks on wall-clock steal; the gauges serve the last
// completed measurement.
func (c *Collector) maybeMeasureCPU() {
	ctx, ok := c.cpu.rearm(c.cfg.Clock.Now(), c.cfg.CPUDeliveredInterval)
	if !ok {
		return
	}
	go func() {
		var ratio, wall float64
		var measured bool
		defer func() {
			c.cpu.complete(c.cfg.Clock.Now(), ratio, wall, measured)
		}()
		ratio, wall, measured = c.measureCPUCtx(ctx)
		if !measured && ctx.Err() == nil {
			logger().Warn("hostmetrics: cpu-delivered probe did not " +
				"complete — serving previous result",
			)
		}
	}()
}

// measureCPU burns a fixed ~0.3 cpu-s on a LOCKED thread and returns
// ratio = cpu_target / wall (capped 1.0 — jiffies overshoot can make
// wall slightly under target). RUSAGE_THREAD isolates the probe from
// other goroutines' CPU — the shell measured the whole-process
// jiffies; a locked thread is the closest Go equivalent.
func (c *Collector) measureCPU() (ratio, wall float64, ok bool) {
	return c.measureCPUCtx(context.Background())
}

func (c *Collector) measureCPUCtx(ctx context.Context) (ratio, wall float64, ok bool) {
	if c.cfg.cpuMeasure != nil {
		return c.cfg.cpuMeasure()
	}
	if ctx != nil && ctx.Err() != nil {
		return 0, 0, false
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var ru0, ru1 unix.Rusage
	if unix.Getrusage(unix.RUSAGE_THREAD, &ru0) != nil {
		return 0, 0, false
	}
	cpuAt := func(r *unix.Rusage) float64 {
		return float64(r.Utime.Sec) + float64(r.Utime.Usec)/1e6 +
			float64(r.Stime.Sec) + float64(r.Stime.Usec)/1e6
	}
	wall0 := time.Now()
	var sink uint64
	for i := uint64(0); ; i++ {
		sink += i // any real work — jiffie-counted CPU
		if i%65536 == 0 {
			if ctx != nil && ctx.Err() != nil {
				return 0, 0, false
			}
			if unix.Getrusage(unix.RUSAGE_THREAD, &ru1) != nil {
				return 0, 0, false
			}
			if cpuAt(&ru1)-cpuAt(&ru0) >= cpuDeliveredTarget {
				break
			}
			if time.Since(wall0) > cpuDeliveredMaxWall {
				return 0, 0, false // probe itself stalled — no metric
			}
		}
	}
	c.cpu.setSink(sink)
	wall = time.Since(wall0).Seconds()
	if wall <= 0 {
		return 0, 0, false
	}
	ratio = cpuDeliveredTarget / wall
	if ratio > 1 {
		ratio = 1
	}
	return ratio, wall, true
}

// collectCPUDelivered emits the last completed probe — absent before
// the first measurement (shell: no cpu-delivered file → no metric,
// never a fake 0).
func (c *Collector) collectCPUDelivered(ch chan<- prometheus.Metric) {
	ratio, wall, ok := c.cpu.result()
	if !ok {
		return
	}
	ch <- prometheus.MustNewConstMetric(descCPURatio,
		prometheus.GaugeValue, ratio)
	ch <- prometheus.MustNewConstMetric(descCPUWall,
		prometheus.GaugeValue, wall)
}

// --- psi-swap-thrash: PSI memory/IO pressure + vmstat swap-thrash counters ---

// The memory/io PSI descs carry the node label so a federated store
// can attribute them back to the agent host — same convention as the
// other gray-failure telemetry.
var (
	descPSIMemSome = prometheus.NewDesc(
		"node_host_agent_psi_memory_some_avg60",
		"PSI memory some avg60 — share of time any task stalled on memory reclaim.",
		[]string{"node"}, nil)
	descPSIMemFull = prometheus.NewDesc(
		"node_host_agent_psi_memory_full_avg60",
		"PSI memory full avg60 — share of time ALL non-idle tasks stalled on memory reclaim (thrashing).",
		[]string{"node"}, nil)
	descPSIIOSome = prometheus.NewDesc(
		"node_host_agent_psi_io_some_avg60",
		"PSI io some avg60 — share of time any task stalled on block IO.",
		[]string{"node"}, nil)
	descPSIIOFull = prometheus.NewDesc(
		"node_host_agent_psi_io_full_avg60",
		"PSI io full avg60 — share of time ALL non-idle tasks stalled on block IO (disk saturation).",
		[]string{"node"}, nil)
	descPSWPIn = prometheus.NewDesc(
		"node_host_agent_vmstat_pswpin_total",
		"/proc/vmstat pswpin — cumulative pages swapped in (swap thrash evidence).",
		[]string{"node"}, nil)
	descPSWPOut = prometheus.NewDesc(
		"node_host_agent_vmstat_pswpout_total",
		"/proc/vmstat pswpout — cumulative pages swapped out (swap thrash evidence).",
		[]string{"node"}, nil)
)

// psiAvg60Full parses BOTH avg60 values of a PSI file — the "some"
// line (any-task stalled) and the "full" line (all-tasks stalled).
// A missing/unreadable file or a missing field reports that side as
// unparsed — PSI may be compiled out of the kernel and emitting a
// fake 0 would hide that.
func psiAvg60Full(path string) (some, full float64, someOK, fullOK bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, false, false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || (f[0] != "some" && f[0] != "full") {
			continue
		}
		for _, kv := range f[1:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || k != "avg60" {
				continue
			}
			x, err := strconv.ParseFloat(v, 64)
			if err != nil {
				continue
			}
			if f[0] == "some" {
				some, someOK = x, true
			} else {
				full, fullOK = x, true
			}
		}
	}
	return some, full, someOK, fullOK
}

// vmstatCounters extracts the named cumulative counters from
// /proc/vmstat — "key value" per line (pswpin/pswpout for psi-swap-thrash).
// Missing keys are simply absent from the map.
func vmstatCounters(path string, keys ...string) map[string]uint64 {
	want := make(map[string]bool, len(keys))
	for _, k := range keys {
		want[k] = true
	}
	out := map[string]uint64{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || !want[f[0]] {
			continue
		}
		if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
			out[f[0]] = v
		}
	}
	return out
}

// collectMemoryIO emits the PSI memory/io some+full avg60 gauges and
// the vmstat pswpin/pswpout counters — each only when its own source
// parses (a kernel without PSI or a missing vmstat yields absent
// series, never a fake 0 — same emission rule as conntrack).
func (c *Collector) collectMemoryIO(ch chan<- prometheus.Metric) {
	if some, full, someOK, fullOK := psiAvg60Full(c.cfg.PSIMemoryFile); someOK || fullOK {
		if someOK {
			ch <- prometheus.MustNewConstMetric(descPSIMemSome,
				prometheus.GaugeValue, some, c.cfg.NodeName)
		}
		if fullOK {
			ch <- prometheus.MustNewConstMetric(descPSIMemFull,
				prometheus.GaugeValue, full, c.cfg.NodeName)
		}
	}
	if some, full, someOK, fullOK := psiAvg60Full(c.cfg.PSIIOFile); someOK || fullOK {
		if someOK {
			ch <- prometheus.MustNewConstMetric(descPSIIOSome,
				prometheus.GaugeValue, some, c.cfg.NodeName)
		}
		if fullOK {
			ch <- prometheus.MustNewConstMetric(descPSIIOFull,
				prometheus.GaugeValue, full, c.cfg.NodeName)
		}
	}
	vm := vmstatCounters(c.cfg.VMStatFile, "pswpin", "pswpout")
	for _, k := range []struct {
		key  string
		desc *prometheus.Desc
	}{
		{"pswpin", descPSWPIn},
		{"pswpout", descPSWPOut},
	} {
		if v, ok := vm[k.key]; ok {
			ch <- prometheus.MustNewConstMetric(k.desc,
				prometheus.CounterValue, float64(v), c.cfg.NodeName)
		}
	}
}
