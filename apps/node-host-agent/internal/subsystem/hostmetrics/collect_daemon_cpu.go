// collect_daemon_cpu.go — W17-P2-9 observe-only per-daemon CPU ratio
// collector (Pinterest cAdvisor pattern).
//
// Background refresh (Latches.refreshLatches) derives per-daemon delta CPU
// ticks (utime+stime / USER_HZ / dt) for {kubelet, containerd, cilium-agent,
// node-host-agent} from the already-captured /proc/<pid>/stat sweep and
// publishes an immutable snapshot via atomic.Pointer.
//
// Collect() reads ONLY that lock-free atomic snapshot and never walks /proc
// under snapMu. Sustained >1.0 core (>100% of 1 CPU core) for >=10m without
// pod-start bursts logs a rate-limited warning.
package hostmetrics

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	procUserHZ                   = 100.0
	systemDaemonCPUWarnThreshold = 1.0 // >100% of 1 CPU core
	systemDaemonCPUSustainWindow = 10 * time.Minute
	systemDaemonCPUWarnCooldown  = 30 * time.Minute
	podStartBurstShimDelta       = 2
	podStartBurstProcDelta       = 5
)

var systemDaemonNames = []string{
	"kubelet",
	"containerd",
	"cilium-agent",
	"node-host-agent",
}

var descSystemDaemonCPURatio = prometheus.NewDesc(
	"node_agent_system_daemon_cpu_ratio",
	"CPU utilization ratio in cores (1.0 = 100% of 1 CPU core) for key node system daemons computed in background refresh.",
	[]string{"daemon"}, nil)

type daemonCPUSample struct {
	startTime uint64
	ticks     uint64
}

type daemonCPUSnapshot struct {
	ratios map[string]float64
}

type daemonCPUState struct {
	mu            sync.Mutex
	hasPrev       bool
	prevAt        time.Time
	prevPIDs      map[string]daemonCPUSample
	prevShimCount int
	prevProcCount int
	overSince     map[string]time.Time
	lastWarnAt    map[string]time.Time
}

func matchSystemDaemonCPU(ps procScan) string {
	switch ps.comm {
	case "kubelet":
		return "kubelet"
	case "containerd":
		return "containerd"
	case "cilium-agent":
		return "cilium-agent"
	case "node-host-agent":
		return "node-host-agent"
	case "agent":
		argv := strings.Split(strings.TrimRight(ps.cmdline, "\x00"), "\x00")
		if len(argv) > 0 && filepath.Base(argv[0]) == "node-host-agent" {
			return "node-host-agent"
		}
	}
	return ""
}

// refreshSystemDaemonCPU updates per-daemon CPU ratios and sustained-high-CPU
// warnings from an already-scanned /proc snapshot, then publishes an immutable
// snapshot into c.daemonCPUCached. Must NEVER be called while holding snapMu.
func (c *Collector) refreshSystemDaemonCPU(procs map[string]procScan, ok bool) {
	if !ok || procs == nil {
		return
	}
	now := c.cfg.Clock.Now()
	if snap := c.procCached.Load(); snap != nil && !snap.at.IsZero() {
		now = snap.at
	}

	c.daemonCPU.mu.Lock()
	defer c.daemonCPU.mu.Unlock()

	// Skip re-evaluating an unchanged 60s-cached /proc snapshot on intermediate
	// 30s latch ticks; otherwise deltaTicks==0 forces ratio=0 and wipes overSince
	// every alternate tick so the 10m sustained-CPU window can never fire.
	if c.daemonCPU.hasPrev && now.Equal(c.daemonCPU.prevAt) {
		return
	}

	nextPIDs := make(map[string]daemonCPUSample, 8)
	deltaTicks := make(map[string]uint64, len(systemDaemonNames))
	seenDaemon := make(map[string]bool, len(systemDaemonNames))

	runcCount := 0
	shimCount := 0
	for pid, ps := range procs {
		switch {
		case ps.comm == "runc":
			runcCount++
		case strings.HasPrefix(ps.comm, "containerd-shim"):
			shimCount++
		}
		daemon := matchSystemDaemonCPU(ps)
		if daemon == "" || !ps.cpuOK {
			continue
		}
		seenDaemon[daemon] = true
		nextPIDs[pid] = daemonCPUSample{
			startTime: ps.startTime,
			ticks:     ps.cpuTicks,
		}
		if c.daemonCPU.hasPrev {
			if prev, exists := c.daemonCPU.prevPIDs[pid]; exists &&
				prev.startTime == ps.startTime && ps.cpuTicks >= prev.ticks {
				deltaTicks[daemon] += ps.cpuTicks - prev.ticks
			}
		}
	}

	dt := 0.0
	if c.daemonCPU.hasPrev {
		dt = now.Sub(c.daemonCPU.prevAt).Seconds()
	}

	burst := runcCount > 0 ||
		(c.daemonCPU.hasPrev && (shimCount-c.daemonCPU.prevShimCount) >= podStartBurstShimDelta) ||
		(c.daemonCPU.hasPrev && (len(procs)-c.daemonCPU.prevProcCount) >= podStartBurstProcDelta)

	ratios := make(map[string]float64, len(systemDaemonNames))
	if dt > 0 {
		if c.daemonCPU.overSince == nil {
			c.daemonCPU.overSince = make(map[string]time.Time, len(systemDaemonNames))
		}
		if c.daemonCPU.lastWarnAt == nil {
			c.daemonCPU.lastWarnAt = make(map[string]time.Time, len(systemDaemonNames))
		}
		for _, daemon := range systemDaemonNames {
			if !seenDaemon[daemon] {
				delete(c.daemonCPU.overSince, daemon)
				continue
			}
			ratio := (float64(deltaTicks[daemon]) / procUserHZ) / dt
			ratios[daemon] = ratio

			if ratio <= systemDaemonCPUWarnThreshold || burst {
				delete(c.daemonCPU.overSince, daemon)
				continue
			}
			since := c.daemonCPU.overSince[daemon]
			if since.IsZero() {
				c.daemonCPU.overSince[daemon] = now
				continue
			}
			sustained := now.Sub(since)
			if sustained < systemDaemonCPUSustainWindow {
				continue
			}
			lastWarn := c.daemonCPU.lastWarnAt[daemon]
			if lastWarn.IsZero() || now.Sub(lastWarn) >= systemDaemonCPUWarnCooldown {
				c.daemonCPU.lastWarnAt[daemon] = now
				logger().Warn("hostmetrics: system daemon sustained >100% single-core CPU without pod-start bursts",
					"daemon", daemon,
					"cpu_ratio", ratio,
					"sustained", sustained.Round(time.Second).String())
				if c.state != nil {
					c.state.SuspectLog("system-daemon-cpu-"+daemon,
						fmt.Sprintf("suspect: system daemon %s cpu_ratio=%.2f (>%.2f core) sustained for %s without pod-start bursts",
							daemon, ratio, systemDaemonCPUWarnThreshold, sustained.Round(time.Second)),
						systemDaemonCPUWarnCooldown)
				}
			}
		}
	}

	c.daemonCPU.hasPrev = true
	c.daemonCPU.prevAt = now
	c.daemonCPU.prevPIDs = nextPIDs
	c.daemonCPU.prevShimCount = shimCount
	c.daemonCPU.prevProcCount = len(procs)

	if len(ratios) > 0 {
		c.daemonCPUCached.Store(&daemonCPUSnapshot{ratios: ratios})
	}
}

// collectSystemDaemonCPU reads only the lock-free background-refreshed snapshot.
// Never walks /proc synchronously inside Collect() under snapMu.
func (c *Collector) collectSystemDaemonCPU(ch chan<- prometheus.Metric) {
	snap := c.daemonCPUCached.Load()
	if snap == nil {
		return
	}
	for _, daemon := range systemDaemonNames {
		if ratio, ok := snap.ratios[daemon]; ok {
			ch <- prometheus.MustNewConstMetric(descSystemDaemonCPURatio, prometheus.GaugeValue, ratio, daemon)
		}
	}
}
