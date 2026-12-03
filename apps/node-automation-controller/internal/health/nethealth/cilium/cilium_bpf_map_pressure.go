// cilium_bpf_map_pressure.go — the cilium-bpf-map-pressure check
// (cilium-bpf-map-pressure): Prometheus max by (node, map_name)
// (cilium_bpf_map_pressure) above the fill threshold means a BPF
// map is approaching max_entries — a full map blackholes the
// traffic class it serves (conntrack full = all new flows
// dropped).
package cilium

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const ciliumBPFMapPressureDefault = 0.85

// NewCiliumBPFMapPressureCheck builds the cilium-bpf-map-pressure check.
func NewCiliumBPFMapPressureCheck(d *probefw.Deps) probefw.Check {
	threshold := envx.GetenvFloat("CILIUM_BPF_MAP_PRESSURE_THRESHOLD", ciliumBPFMapPressureDefault)
	if threshold <= 0 {
		threshold = ciliumBPFMapPressureDefault
	}
	thresholdStr := strconv.FormatFloat(threshold, 'f', -1, 64)
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameCiliumBPFMapPressure,
		Gauge:     ciliumBPFMapPressureGauge,
		WhyPrefix: fmt.Sprintf("cilium_bpf_map_pressure>%s: ", thresholdStr),
		Run: func(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
			return runCiliumBPFMapPressure(ctx, sc, thresholdStr)
		},
	})
}

const (
	CheckNameCiliumBPFMapPressure = "cilium-bpf-map-pressure"
)

var (
	// cilium-bpf-map-pressure — Cilium BPF map fill ratio per node/map.
	ciliumBPFMapPressureGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cilium_bpf_map_pressure",
		Help: "Cilium BPF map fill ratio (used/max) per node and map_name — cilium-bpf-map-pressure.",
	}, []string{"node", "map_name"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		ciliumBPFMapPressureGauge)
}

// checkCiliumBPFMapPressure queries Prometheus for BPF maps whose fill
// ratio exceeds the threshold — a map at max_entries drops the traffic
// class it serves silently (full conntrack = every new flow refused).
// Prometheus-unreachable is inconclusive (http-content-check already
// owns Prometheus liveness) — the check passes with a WARN, never a
// false FAIL.
func runCiliumBPFMapPressure(ctx context.Context, sc *probefw.SweepContext, thresholdStr string) probefw.Result {
	if !ciliumClusterPresent(ctx, sc.Deps) {
		return sc.Finish()
	}
	query := `max by (node, map_name) (cilium_bpf_map_pressure) > ` + thresholdStr
	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{Name: "bpf_map_pressure", Query: query}},
	})
	if sw.Skipped() {
		epErr := sw.Err
		if epErr == nil {
			epErr = errors.New("prometheus unconfigured")
		}
		sc.Log.Info("WARN: cilium bpf map pressure endpoint unavailable — check inconclusive",
			"error", epErr)
		sc.Report.InfraErr(fmt.Errorf("cilium bpf map pressure endpoint: %w", epErr))
		for k, lv := range sc.Last() {
			sc.Report.Carry(k, lv)
		}
		return sc.Finish()
	}
	if !sw.OK() {
		sc.Log.Info("WARN: cilium bpf map pressure query failed — check inconclusive",
			"error", sw.Err)
		// Inconclusive, not clean: carry the held series AND report
		// the infra error — Pass:true here would claim healthy while
		// a red gauge stays live.
		sc.Report.InfraErr(fmt.Errorf("cilium bpf map pressure query: %w", sw.Err))
		for k, lv := range sc.Last() {
			sc.Report.Carry(k, lv)
		}
	} else {
		for _, s := range sw.At(0).Samples {
			node := s.Node()
			if node == "" {
				node = s.Label("instance")
			}
			mapName := s.Metric["map_name"]
			if node == "" || mapName == "" {
				continue
			}
			sc.Set(s.Value, node+"/"+mapName, node, mapName)
			sc.Report.Find(fmt.Sprintf("%s/%s=%.2f", node, mapName, s.Value))
		}
	}
	return sc.Finish()
}
