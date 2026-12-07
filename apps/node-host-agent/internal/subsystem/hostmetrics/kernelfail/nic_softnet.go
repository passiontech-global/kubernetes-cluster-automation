package kernelfail

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	nicHealthPromName           = "node-agent-nic-health.prom"
	nicRingDropThreshold        = 10
	defaultSoftnetDropSurge     = 100
	defaultSoftnetSqueezeSurge  = 200
	softnetClearFloor           = 10
	ethtoolRingTelemetryTimeout = 2 * time.Second
)

// readSoftnetStat parses /proc/net/softnet_stat (sum across per-CPU lines):
// col 1 (0-indexed) is dropped, col 2 is time_squeeze, both in hexadecimal.
func readSoftnetStat(procRoot string) (dropped, timeSqueeze uint64, ok bool) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	candidates := []string{
		filepath.Join(procRoot, "net", "softnet_stat"),
		filepath.Join(procRoot, "1", "net", "softnet_stat"),
	}
	var data []byte
	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err == nil {
			data = b
			break
		}
	}
	if len(data) == 0 {
		return 0, 0, false
	}
	var parsedAny bool
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		d, err1 := strconv.ParseUint(fields[1], 16, 64)
		s, err2 := strconv.ParseUint(fields[2], 16, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		dropped += d
		timeSqueeze += s
		parsedAny = true
	}
	return dropped, timeSqueeze, parsedAny
}

type nicRingSource uint8

const (
	nicRingSourceNone nicRingSource = iota
	nicRingSourceSysfs
	nicRingSourceEthtool
)

// readNICRingDrops reads rx_missed_errors and rx_no_buffer_count via `ethtool -S <iface>`
// with a fallback to sysfs statistics/rx_missed_errors when present.
func readNICRingDrops(runHostCmd func(context.Context, ...string) (string, error), sysClassNetDir, iface string) (rxMissed, rxNoBuf uint64, src nicRingSource) {
	if runHostCmd != nil && iface != "" {
		ctx, cancel := context.WithTimeout(context.Background(), ethtoolRingTelemetryTimeout)
		out, err := runHostCmd(ctx, "ethtool", "-S", iface)
		cancel()
		if err == nil {
			var sawKey bool
			for _, line := range strings.Split(out, "\n") {
				k, v, found := strings.Cut(line, ":")
				if !found {
					continue
				}
				val, perr := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
				if perr != nil {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "rx_missed_errors":
					rxMissed = val
					sawKey = true
				case "rx_no_buffer_count":
					rxNoBuf = val
					sawKey = true
				}
			}
			if sawKey {
				return rxMissed, rxNoBuf, nicRingSourceEthtool
			}
		}
	}
	if sysClassNetDir == "" {
		sysClassNetDir = defaultSysClassNetDir
	}
	if v, ok := fsx.ReadUintFile(filepath.Join(sysClassNetDir, iface, "statistics", "rx_missed_errors")); ok {
		return v, 0, nicRingSourceSysfs
	}
	return 0, 0, nicRingSourceNone
}

func (r *Runner) writeNICTelemetryProm(
	iface string,
	ringOK bool, rxMissed, rxNoBuf, ringDelta uint64, hasRingDelta bool,
	softnetDroppedDelta, softnetSqueezeDelta uint64, hasSoftnetDelta bool,
) {
	if r.deps.TextfileDir == "" && r.deps.HostRoot == "" {
		return
	}
	if !ringOK && !hasSoftnetDelta {
		return
	}
	var b promfile.Builder
	lbl := promfile.EscapeLabelValue(iface)
	ifaceLabel := `iface="` + lbl + `"`
	if ringOK {
		b.GaugeLabels("node_host_agent_nic_rx_missed_errors",
			"NIC rx_missed_errors counter from ethtool -S or sysfs.", ifaceLabel, float64(rxMissed))
		b.GaugeLabels("node_host_agent_nic_rx_no_buffer_count",
			"NIC rx_no_buffer_count counter from ethtool -S.", ifaceLabel, float64(rxNoBuf))
		if hasRingDelta {
			b.GaugeLabels("node_host_agent_nic_ring_drops_delta",
				"Per-tick NIC RX ring drop delta (rx_missed_errors + rx_no_buffer_count).", ifaceLabel, float64(ringDelta))
		}
	}
	if hasSoftnetDelta {
		b.Gauge("node_host_agent_nic_softnet_dropped_delta",
			"Aggregate per-CPU /proc/net/softnet_stat dropped packet delta.", float64(softnetDroppedDelta))
		b.Gauge("node_host_agent_nic_softnet_time_squeeze_delta",
			"Aggregate per-CPU /proc/net/softnet_stat time_squeeze delta.", float64(softnetSqueezeDelta))
	}
	_ = promfile.WriteLogged(r.textfileDir(), nicHealthPromName, []byte(b.String()),
		func(dir, _ string, err error) {
			logger().Warn("hostmetrics: nic telemetry textfile install failed", "dir", dir, "error", err)
		})
}
