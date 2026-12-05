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
	"math"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	ciliumBPFMapPressureDefault = 0.85

	// Cilium Service ID uint16 65,535 ceiling (cilium#38727): warn at >=75%
	// (49,150 frontends) and critically escalate at >=90% (58,980 frontends).
	ciliumServiceIDLimit         = int(math.MaxUint16) // 65,535
	ciliumServiceIDWarnCount     = 49150
	ciliumServiceIDCriticalCount = 58980
	ciliumServiceIDEventReason   = "CiliumServiceIDPressure"
)

// NewCiliumBPFMapPressureCheck builds the cilium-bpf-map-pressure check.
func NewCiliumBPFMapPressureCheck(d *probefw.Deps) probefw.Check {
	threshold := envx.GetenvFloat("CILIUM_BPF_MAP_PRESSURE_THRESHOLD", ciliumBPFMapPressureDefault)
	if threshold <= 0 {
		threshold = ciliumBPFMapPressureDefault
	}
	thresholdStr := strconv.FormatFloat(threshold, 'f', -1, 64)
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameCiliumBPFMapPressure,
		Gauge:         ciliumBPFMapPressureGauge,
		WhyPrefix:     fmt.Sprintf("cilium_bpf_map_pressure>%s: ", thresholdStr),
		EventCooldown: 30 * time.Minute,
		EventMaxSweep: 20,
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

	// node_automation_cilium_service_id_pressure — fraction of Cilium's uint16
	// 65,535 Service ID limit consumed by cluster-wide active Service frontends
	// (cilium#38727).
	ciliumServiceIDPressureGauge = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_automation_cilium_service_id_pressure",
		Help: "Fraction of Cilium's uint16 65,535 Service ID limit consumed by active cluster Service frontends.",
	})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		ciliumBPFMapPressureGauge,
		ciliumServiceIDPressureGauge,
	)
}

// checkCiliumBPFMapPressure queries Prometheus for BPF maps whose fill
// ratio exceeds the threshold — a map at max_entries drops the traffic
// class it serves silently (full conntrack = every new flow refused).
// Prometheus-unreachable is inconclusive (http-content-check already
// owns Prometheus liveness) — the check passes with a WARN, never a
// false FAIL.
func runCiliumBPFMapPressure(ctx context.Context, sc *probefw.SweepContext, thresholdStr string) probefw.Result {
	if !ciliumClusterPresent(ctx, sc.Deps) {
		ciliumServiceIDPressureGauge.Set(0)
		return sc.Finish()
	}
	checkCiliumServiceIDPressure(ctx, sc)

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

func checkCiliumServiceIDPressure(ctx context.Context, sc *probefw.SweepContext) {
	svcs, err := sc.Deps.AllServices(ctx)
	if err != nil {
		sc.Report.InfraErr(fmt.Errorf("list services for service ID pressure: %w", err))
		return
	}
	frontends := ciliumServiceFrontendCount(svcs)
	ratio := float64(frontends) / float64(ciliumServiceIDLimit)
	ciliumServiceIDPressureGauge.Set(ratio)

	if frontends < ciliumServiceIDWarnCount {
		return
	}

	severity := "warning"
	thresholdDesc := fmt.Sprintf("warning >=%d (75%%)", ciliumServiceIDWarnCount)
	if frontends >= ciliumServiceIDCriticalCount {
		severity = "critical"
		thresholdDesc = fmt.Sprintf("critical >=%d (90%%)", ciliumServiceIDCriticalCount)
	}
	detail := fmt.Sprintf("cilium_service_id_pressure=%d/%d (%.1f%%, %s)",
		frontends, ciliumServiceIDLimit, ratio*100, thresholdDesc)
	sc.Report.Find(detail)

	if sc.Events != nil && !sc.Events.Capped() {
		sc.Events.Emit(ctx, "cilium.service-id."+severity, k8sevents.WarningEvent{
			Namespace: "kube-system",
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Namespace",
				Name:       "kube-system",
			},
			Reason: ciliumServiceIDEventReason,
			Note: fmt.Sprintf("Cluster-wide Cilium Service frontend count %d/%d (%.1f%%) hits %s of uint16 65,535 limit (cilium#38727)",
				frontends, ciliumServiceIDLimit, ratio*100, thresholdDesc),
		})
	}

	if frontends >= ciliumServiceIDCriticalCount {
		heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameCiliumBPFMapPressure,
			Severity:          "critical",
			GuardrailReason:   "cilium_service_id_ceiling_critical",
			TargetKind:        "Cluster",
			TargetName:        "cilium-services",
			EvidenceSummary:   detail,
			ManualRunbookHint: "Prune unused Services/ServicePorts or ExternalIPs/LoadBalancer ingresses immediately; exceeding 65,535 Service IDs overflows Cilium uint16 BPF service map IDs (cilium#38727).",
		})
	}
}

func ciliumServiceFrontendCount(svcs []corev1.Service) int {
	total := 0
	for i := range svcs {
		svc := &svcs[i]
		if svc.DeletionTimestamp != nil || svc.Spec.Type == corev1.ServiceTypeExternalName {
			continue
		}
		ports := len(svc.Spec.Ports)
		if ports == 0 {
			continue
		}

		clusterIPs := 0
		if len(svc.Spec.ClusterIPs) > 0 {
			for _, ip := range svc.Spec.ClusterIPs {
				if ip != "" && ip != corev1.ClusterIPNone {
					clusterIPs++
				}
			}
		} else if svc.Spec.ClusterIP != "" && svc.Spec.ClusterIP != corev1.ClusterIPNone {
			clusterIPs = 1
		}

		extIPs := len(svc.Spec.ExternalIPs)
		nodePorts := 0
		for _, p := range svc.Spec.Ports {
			if p.NodePort > 0 {
				nodePorts++
			}
		}
		if nodePorts == 0 && svc.Spec.Type == corev1.ServiceTypeNodePort {
			nodePorts = ports
		}

		lbIngresses := 0
		for _, ing := range svc.Status.LoadBalancer.Ingress {
			if ing.IP != "" || ing.Hostname != "" {
				lbIngresses++
			}
		}

		total += (clusterIPs+extIPs+lbIngresses)*ports + nodePorts
	}
	return total
}
