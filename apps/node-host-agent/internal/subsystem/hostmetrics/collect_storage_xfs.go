// collect_storage_xfs.go — P2-1 XFS free-space fragmentation early warning
// Prometheus gauge, reading the cached 30m kernelfail snapshot.
// Emits node_host_agent_xfs_free_fragmentation_ratio{node,mount} only while
// fragmentation >= 85% and free space < 35% are confirmed across 2 consecutive
// 30m samples, and omits recovered mounts immediately (pruned cleanly).
package hostmetrics

import "github.com/prometheus/client_golang/prometheus"

var descXFSFragRatio = prometheus.NewDesc(
	"node_host_agent_xfs_free_fragmentation_ratio",
	"Fraction of XFS free blocks in extent buckets <8 blocks when >=85% fragmented and <35% free across 2 consecutive 30m samples.",
	[]string{"node", "mount"}, nil)

func (c *Collector) collectXFSFragmentation(ch chan<- prometheus.Metric) {
	if c.kf == nil {
		return
	}
	stats := c.kf.LatestXFSFragmentation()
	if len(stats) == 0 {
		return
	}
	seen := make(map[string]bool, len(stats))
	for _, s := range stats {
		mount := sanitizeMetricLabel(s.Mount)
		if seen[mount] {
			continue
		}
		seen[mount] = true
		emitConstMetric(ch,
			descXFSFragRatio, prometheus.GaugeValue, s.TinyExtentRatio,
			c.cfg.NodeName, mount)
	}
}
