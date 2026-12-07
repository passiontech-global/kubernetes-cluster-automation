// collect_storage_csi.go — P1-5 isolated CSI PVC read-only volume collector.
// Emits node_host_agent_csi_volume_readonly{node,pod_uid,pv} = 1 only for
// isolated 1..2 CSI PVC RO mounts confirmed >= 2 cycles while host rootfs and
// kubelet dir stay rw; recovered series are immediately omitted (pruned).
package hostmetrics

import "github.com/prometheus/client_golang/prometheus"

var descCSIVolumeReadonly = prometheus.NewDesc(
	"node_host_agent_csi_volume_readonly",
	"Isolated pod-scoped CSI PVC mount observed read-only for >=2 consecutive cycles while host rootfs and kubelet dir remain rw.",
	[]string{"node", "pod_uid", "pv"}, nil)

func (c *Collector) collectReadonlyCSIVolumes(ch chan<- prometheus.Metric) {
	if c.kf == nil {
		return
	}
	vols := c.kf.LatestReadonlyCSIVolumes()
	if len(vols) == 0 {
		return
	}
	seen := make(map[string]bool, len(vols))
	for _, v := range vols {
		podUID := sanitizeMetricLabel(v.PodUID)
		pv := sanitizeMetricLabel(v.PV)
		key := podUID + "\x00" + pv
		if seen[key] {
			continue
		}
		seen[key] = true
		emitConstMetric(ch,
			descCSIVolumeReadonly, prometheus.GaugeValue, 1,
			c.cfg.NodeName, podUID, pv)
	}
}
