// collect_thinpool.go — W10-11b: LVM thin-pool and ZFS pool capacity
// Prometheus metrics domain, reading the cached 2-minute kernelfail snapshot.
package hostmetrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

const thinPoolCacheWindow = 5 * time.Minute

var (
	descThinPoolDataPercent = prometheus.NewDesc(
		"node_host_agent_storage_thinpool_data_percent",
		"LVM thin-pool data utilization percentage (0-100).",
		[]string{"node", "pool"}, nil)
	descThinPoolMetadataPercent = prometheus.NewDesc(
		"node_host_agent_storage_thinpool_metadata_percent",
		"LVM thin-pool metadata utilization percentage (0-100).",
		[]string{"node", "pool"}, nil)
	descZFSPoolCapacityPercent = prometheus.NewDesc(
		"node_host_agent_zfs_pool_capacity_percent",
		"ZFS zpool capacity utilization percentage (0-100).",
		[]string{"node", "pool"}, nil)
)

func (c *Collector) collectThinPool(ch chan<- prometheus.Metric) {
	if c.kf == nil {
		return
	}
	snap := c.kf.LatestThinPool()
	if !snap.Sampled {
		return
	}
	window := max(2*c.cfg.LatchInterval, thinPoolCacheWindow)
	age := c.cfg.Clock.Now().Sub(snap.At)
	if age < 0 || age >= window {
		return
	}
	for _, p := range snap.LVMPools {
		pool := p.VG + "/" + p.LV
		ch <- prometheus.MustNewConstMetric(descThinPoolDataPercent,
			prometheus.GaugeValue, p.DataPercent, c.cfg.NodeName, pool)
		ch <- prometheus.MustNewConstMetric(descThinPoolMetadataPercent,
			prometheus.GaugeValue, p.MetadataPercent, c.cfg.NodeName, pool)
	}
	for _, p := range snap.ZFSPools {
		ch <- prometheus.MustNewConstMetric(descZFSPoolCapacityPercent,
			prometheus.GaugeValue, p.CapacityPercent, c.cfg.NodeName, p.Name)
	}
}
