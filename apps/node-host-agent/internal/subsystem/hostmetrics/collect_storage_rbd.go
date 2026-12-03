// collect_storage_rbd.go — P1-3 host-agent storage half Prometheus gauge for
// orphaned kernel /sys/bus/rbd/devices/* entries (detect-only).
package hostmetrics

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

var descOrphanRBDDevices = prometheus.NewDesc(
	"node_host_agent_orphan_rbd_devices",
	"Mapped /sys/bus/rbd/devices/* entries unmounted and unreferenced >=30m (detect-only).",
	[]string{"node"}, nil)

func (c *Collector) collectOrphanRBD(ch chan<- prometheus.Metric) {
	if c.cfg.OrphanRBDMode == envx.ModeOff || c.kf == nil {
		return
	}
	snap := c.kf.LatestOrphanRBD()
	if !snap.Sampled || !snap.Present {
		return
	}
	ch <- prometheus.MustNewConstMetric(descOrphanRBDDevices,
		prometheus.GaugeValue, float64(snap.Count), c.cfg.NodeName)
}
