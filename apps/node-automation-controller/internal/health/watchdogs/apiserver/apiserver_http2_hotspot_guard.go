// apiserver_http2_hotspot_guard.go — Wave 3 P1 #1 health check
// "apiserver-http2-hotspot-guard": observe-only PromQL skew detector comparing
// request rate and long-running watch/stream counts across Ready kube-apiserver
// backends. Long-lived HTTP/2 client connections pinned to a single backend
// after apiserver rolling restarts or L4 LB stickiness create >3:1 traffic
// hotspots; sustained >=15m skew emits node_automation_apiserver_http2_hotspot_skew
// and Warning Event APIServerHTTP2HotspotSkew.
package apiserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

const (
	// CheckNameAPIServerHTTP2HotspotGuard is the registry check name for
	// apiserver-http2-hotspot-guard.
	CheckNameAPIServerHTTP2HotspotGuard = "apiserver-http2-hotspot-guard"

	apiserverHTTP2ReqRateQuery       = `sum by (instance)(rate(apiserver_request_total[5m]))`
	apiserverHTTP2LongRunningQuery   = `sum by (instance)(apiserver_longrunning_requests)`
	apiserverHTTP2SkewRatioThreshold = 3.0
	apiserverHTTP2HotspotMinAge      = 15 * time.Minute
	apiserverHTTP2ReqRateFloor       = 1.0
	apiserverHTTP2LongRunningFloor   = 10.0
	apiserverHTTP2EventCooldown      = 30 * time.Minute
	apiserverHTTP2MaxEventsSweep     = 10
	apiserverHTTP2EventReason        = "APIServerHTTP2HotspotSkew"
	apiserverHTTP2EventNamespace     = "kube-system"
	apiserverHTTP2SignalRequestRate  = "request_rate"
	apiserverHTTP2SignalLongRunning  = "longrunning_requests"
)

var apiserverHTTP2HotspotSkewGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_apiserver_http2_hotspot_skew",
	Help: "Max/min skew ratio (>3.0) across Ready kube-apiserver backends sustained >=15m — observe-only apiserver-http2-hotspot-guard.",
}, []string{"signal", "hot_instance"})

func init() {
	ctrlmetrics.Registry.MustRegister(apiserverHTTP2HotspotSkewGauge)
}

type apiserverHTTP2HotspotGuardCheck struct {
	*probefw.ManagedCheck
}

// ShedTier classifies apiserver-http2-hotspot-guard as an observe-only posture check.
func (*apiserverHTTP2HotspotGuardCheck) ShedTier() probefw.ShedTier {
	return probefw.Tier2Posture
}

// NewAPIServerHTTP2HotspotGuard constructs the observe-only
// apiserver-http2-hotspot-guard check.
func NewAPIServerHTTP2HotspotGuard(d *probefw.Deps) probefw.Check {
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:            CheckNameAPIServerHTTP2HotspotGuard,
		Gauge:           apiserverHTTP2HotspotSkewGauge,
		WhyPrefix:       "apiserver HTTP/2 hotspot skew: ",
		JoinSep:         "; ",
		EventCooldown:   apiserverHTTP2EventCooldown,
		EventMaxSweep:   apiserverHTTP2MaxEventsSweep,
		FirstSeenMinAge: apiserverHTTP2HotspotMinAge,
		Run:             runAPIServerHTTP2HotspotGuard,
	})
	return &apiserverHTTP2HotspotGuardCheck{ManagedCheck: mc}
}

func runAPIServerHTTP2HotspotGuard(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	topo := sc.Deps.ClusterTopology(ctx)
	if topo.IsHostedControlPlane() {
		runAPIServer, gateErr := sc.Deps.ShouldRunAPIServerPromQL(ctx)
		if !runAPIServer {
			if errors.Is(gateErr, probefw.ErrNoPromEndpoint) {
				sc.Log.V(1).Info("apiserver-http2-hotspot-guard skipped: prometheus unconfigured")
				return sc.CarryFinish("prometheus unconfigured")
			}
			if gateErr != nil {
				sc.Log.V(1).Info("apiserver-http2-hotspot-guard skipped: prometheus unavailable", "error", gateErr)
				return sc.CarryInfraFinish("prometheus unavailable", gateErr)
			}
			sc.Log.V(1).Info("apiserver-http2-hotspot-guard skipped: hosted control plane without apiserver metrics")
			return sc.Finish()
		}
	}

	sw := sc.PromSweepManaged(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: apiserverHTTP2SignalRequestRate, Query: apiserverHTTP2ReqRateQuery, Optional: true},
			{Name: apiserverHTTP2SignalLongRunning, Query: apiserverHTTP2LongRunningQuery, Optional: true},
		},
	})
	if !sw.OK() {
		return sc.Finish()
	}

	readyIPs := readyAPIServerBackendIPs(ctx, sc.Deps)

	type signalSpec struct {
		name  string
		floor float64
		idx   int
	}
	signals := []signalSpec{
		{name: apiserverHTTP2SignalRequestRate, floor: apiserverHTTP2ReqRateFloor, idx: 0},
		{name: apiserverHTTP2SignalLongRunning, floor: apiserverHTTP2LongRunningFloor, idx: 1},
	}

	for _, sig := range signals {
		qRes := sw.At(sig.idx)
		if qRes.Err != nil {
			sc.CarryLedgerWhere("apiserver http2 hotspot query error", func(_ string, lv []string) bool {
				return len(lv) >= 1 && lv[0] == sig.name
			})
			sc.TrackFirstSeen(sig.name)
			continue
		}
		skewed, ratio, hotInst, coldInst, maxVal, minVal := evaluateBackendSkew(qRes.Samples, readyIPs, sig.floor)
		if !skewed {
			continue
		}
		sc.TrackFirstSeen(sig.name)
		if !probefw.Persisted(sc.Check.FirstSeen(), sig.name, sc.Now, apiserverHTTP2HotspotMinAge, sc.Log) {
			continue
		}
		detail := fmt.Sprintf("%s skew %.2fx (>%.1fx for >=%s): hot=%s (%.2f) vs cold=%s (%.2f)",
			sig.name, ratio, apiserverHTTP2SkewRatioThreshold, apiserverHTTP2HotspotMinAge,
			hotInst, maxVal, coldInst, minVal)
		key := sig.name + "/" + hotInst
		sc.Set(ratio, key, sig.name, hotInst)
		sc.Report.Find(detail)
		sc.Events.Emit(ctx, "apiserver-http2-hotspot/"+sig.name, k8sevents.WarningEvent{
			Namespace: apiserverHTTP2EventNamespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Namespace",
				Name:       apiserverHTTP2EventNamespace,
			},
			Reason: apiserverHTTP2EventReason,
			Note:   detail,
		})
	}

	return sc.Finish()
}

func readyAPIServerBackendIPs(ctx context.Context, d *probefw.Deps) map[string]bool {
	if d == nil || d.CS == nil {
		return nil
	}
	ready := map[string]bool{}
	if slices, err := d.EndpointSlicesForService(ctx, "default", "kubernetes"); err == nil {
		for i := range slices {
			for _, ep := range slices[i].Endpoints {
				if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
					continue
				}
				for _, addr := range ep.Addresses {
					if addr != "" {
						ready[addr] = true
					}
				}
			}
		}
	}
	if len(ready) > 0 {
		return ready
	}
	if pods, err := d.PodsIn(ctx, "kube-system"); err == nil {
		for _, p := range pods {
			if p.DeletionTimestamp != nil || p.Status.PodIP == "" || !kube.PodReadyCond(p) {
				continue
			}
			if p.Labels["component"] == "kube-apiserver" || strings.HasPrefix(p.Name, "kube-apiserver") {
				ready[p.Status.PodIP] = true
			}
		}
	}
	if len(ready) == 0 {
		return nil
	}
	return ready
}

type backendSample struct {
	instance string
	value    float64
}

func evaluateBackendSkew(samples []promq.Sample, readyIPs map[string]bool, floor float64) (
	skewed bool, ratio float64, hotInst, coldInst string, maxVal, minVal float64,
) {
	byInst := map[string]float64{}
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < 0 {
			continue
		}
		inst := s.Label("instance", "pod", "endpoint")
		if inst == "" {
			continue
		}
		if len(readyIPs) > 0 && !readyIPs[instanceHost(inst)] {
			continue
		}
		byInst[inst] += s.Value
	}
	if len(byInst) < 2 {
		return false, 0, "", "", 0, 0
	}
	list := make([]backendSample, 0, len(byInst))
	for inst, val := range byInst {
		list = append(list, backendSample{instance: inst, value: val})
	}
	slices.SortFunc(list, func(a, b backendSample) int {
		if c := cmp.Compare(a.value, b.value); c != 0 {
			return c
		}
		return cmp.Compare(a.instance, b.instance)
	})
	cold := list[0]
	hot := list[len(list)-1]
	if hot.value < floor {
		return false, 0, "", "", 0, 0
	}
	if cold.value <= 0 {
		ratio = math.Max(hot.value, apiserverHTTP2SkewRatioThreshold+0.01)
		return true, ratio, hot.instance, cold.instance, hot.value, cold.value
	}
	ratio = hot.value / cold.value
	if ratio <= apiserverHTTP2SkewRatioThreshold {
		return false, 0, "", "", 0, 0
	}
	return true, ratio, hot.instance, cold.instance, hot.value, cold.value
}

func instanceHost(instance string) string {
	if h, _, err := net.SplitHostPort(instance); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(instance, "[]")
}
