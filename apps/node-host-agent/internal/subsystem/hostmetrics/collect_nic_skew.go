// collect_nic_skew.go — Wave 3 P2 #5 (global #9) Prometheus exposition for
// primary physical NIC per-CPU IRQ skew, softnet skew, per-CPU softirq %,
// RSS single-queue collapse (`ethtool -l`), and ksoftirqd/N saturation
// (observe-only, reusing kernelfail.Runner.LatestNICSkew with zero scrape I/O).
package hostmetrics

import (
	"github.com/prometheus/client_golang/prometheus"
)

var (
	descNICIRQCPUSkewRatio = prometheus.NewDesc(
		"node_host_agent_nic_irq_cpu_skew_ratio",
		"Max single-CPU share of primary physical NIC IRQ deltas from /proc/interrupts (observe-only).",
		[]string{"node", "iface"}, nil)
	descNICSoftnetCPUSkewRatio = prometheus.NewDesc(
		"node_host_agent_nic_softnet_cpu_skew_ratio",
		"Max single-CPU share of /proc/net/softnet_stat dropped+time_squeeze deltas (observe-only).",
		[]string{"node"}, nil)
	descNICCPUSoftirqMaxRatio = prometheus.NewDesc(
		"node_host_agent_nic_cpu_softirq_max_ratio",
		"Max per-CPU softirq fraction from /proc/stat (observe-only).",
		[]string{"node"}, nil)
	descNICRSSQueueCollapsed = prometheus.NewDesc(
		"node_host_agent_nic_rss_queue_collapsed",
		"1 when ethtool -l reports a multi-queue primary NIC collapsed to 1 active channel (observe-only).",
		[]string{"node", "iface"}, nil)
	descKsoftirqdCPUMaxRatio = prometheus.NewDesc(
		"node_host_agent_ksoftirqd_cpu_max_ratio",
		"Highest single-core ksoftirqd/N CPU utilization ratio (0..1; observe-only).",
		[]string{"node"}, nil)
)

func (c *Collector) collectNICSkew(ch chan<- prometheus.Metric) {
	if c.kf == nil {
		return
	}
	snap := c.kf.LatestNICSkew()
	if !snap.Sampled {
		return
	}
	if snap.IRQSkewReadable && snap.Iface != "" {
		emitConstMetric(ch, descNICIRQCPUSkewRatio,
			prometheus.GaugeValue, snap.IRQSkewRatio, c.cfg.NodeName, snap.Iface)
	}
	if snap.SoftnetSkewReady {
		emitConstMetric(ch, descNICSoftnetCPUSkewRatio,
			prometheus.GaugeValue, snap.SoftnetSkewRatio, c.cfg.NodeName)
	}
	if snap.SoftirqReadable {
		emitConstMetric(ch, descNICCPUSoftirqMaxRatio,
			prometheus.GaugeValue, snap.MaxSoftirqRatio, c.cfg.NodeName)
	}
	if snap.ChannelsReadable && snap.Iface != "" {
		v := 0.0
		if snap.RSSQueueCollapsed {
			v = 1.0
		}
		emitConstMetric(ch, descNICRSSQueueCollapsed,
			prometheus.GaugeValue, v, c.cfg.NodeName, snap.Iface)
	}
	if snap.KsoftirqdReadable {
		emitConstMetric(ch, descKsoftirqdCPUMaxRatio,
			prometheus.GaugeValue, snap.KsoftirqdMaxRatio, c.cfg.NodeName)
	}
}
