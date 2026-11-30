// collect_thermal.go — Wave-9 #16A: CPU thermal throttling and frequency-pinning
// Prometheus metrics domain, reading cached latch-tick snapshots when fresh or
// scanning sysfs read-only on direct scrapes.
package hostmetrics

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hostmetrics/kernelfail"
)

var (
	descCPUAvgFreqRatio = prometheus.NewDesc(
		"node_host_agent_cpu_freq_ratio",
		"Average scaling_cur_freq / cpuinfo_max_freq across online CPUs.",
		[]string{"node"}, nil)
	descCPUMinFreqRatio = prometheus.NewDesc(
		"node_host_agent_cpu_min_freq_ratio",
		"Minimum scaling_cur_freq / cpuinfo_max_freq across online CPUs.",
		[]string{"node"}, nil)
	descCPUThermalThrottleEvents = prometheus.NewDesc(
		"node_host_agent_cpu_thermal_throttle_events_total",
		"Sum of sysfs thermal_throttle/*_throttle_count across CPUs.",
		[]string{"node"}, nil)
)

func (c *Collector) collectThermal(ch chan<- prometheus.Metric) {
	var snap kernelfail.ThermalSnapshot
	if c.kf != nil && c.cfg.collectCacheTTL >= 0 {
		s := c.kf.LatestThermal()
		age := c.cfg.Clock.Now().Sub(s.At)
		if s.Sampled && age >= 0 && age < 2*c.cfg.LatchInterval {
			snap = s
		}
	}
	if !snap.Sampled {
		snap = kernelfail.ReadThermalStats(c.cfg.SysCPUDir)
	}
	if snap.FreqReadable {
		ch <- prometheus.MustNewConstMetric(descCPUAvgFreqRatio,
			prometheus.GaugeValue, snap.AvgFreqRatio, c.cfg.NodeName)
		ch <- prometheus.MustNewConstMetric(descCPUMinFreqRatio,
			prometheus.GaugeValue, snap.MinFreqRatio, c.cfg.NodeName)
	}
	if snap.ThrottleReadable {
		ch <- prometheus.MustNewConstMetric(descCPUThermalThrottleEvents,
			prometheus.CounterValue, float64(snap.ThrottleTotal), c.cfg.NodeName)
	}
}
