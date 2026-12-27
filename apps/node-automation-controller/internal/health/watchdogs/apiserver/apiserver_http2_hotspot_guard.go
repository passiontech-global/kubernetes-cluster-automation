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

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
		// Preserve FirstSeenLedger across transient Prometheus outages so the
		// 15m persistence timer is not reset on a brief scrape/Prom flap.
		sc.TrackFirstSeen(apiserverHTTP2SignalRequestRate)
		sc.TrackFirstSeen(apiserverHTTP2SignalLongRunning)
		return sc.Finish()
	}

	readyBackends := readyAPIServerBackends(ctx, sc.Deps)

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
		skewed, ratio, hotInst, coldInst, maxVal, minVal := evaluateBackendSkew(qRes.Samples, readyBackends, sig.floor)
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
		heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameAPIServerHTTP2HotspotGuard,
			Severity:          "warning",
			GuardrailReason:   "apiserver_http2_hotspot_skew_" + sig.name,
			TargetKind:        "Namespace",
			TargetNamespace:   apiserverHTTP2EventNamespace,
			TargetName:        hotInst,
			EvidenceSummary:   detail,
			ManualRunbookHint: "Inspect kube-apiserver L4 LB stickiness or long-lived HTTP/2 client connections pinned to the hot backend; recycle stuck clients or enable apiserver --goaway-chance.",
		})
	}

	return sc.Finish()
}

type readyAPIServerBackend struct {
	canonical string
	aliases   map[string]bool
}

func readyAPIServerBackends(ctx context.Context, d *probefw.Deps) []readyAPIServerBackend {
	if d == nil || d.CS == nil {
		return nil
	}
	byCanonical := map[string]*readyAPIServerBackend{}
	addBackend := func(canonical string, aliases ...string) {
		if canonical == "" {
			return
		}
		b := byCanonical[canonical]
		if b == nil {
			b = &readyAPIServerBackend{
				canonical: canonical,
				aliases:   map[string]bool{canonical: true},
			}
			byCanonical[canonical] = b
		}
		for _, a := range aliases {
			if a != "" {
				b.aliases[a] = true
			}
		}
	}

	if epSlices, err := d.EndpointSlicesForService(ctx, "default", "kubernetes"); err == nil {
		for i := range epSlices {
			for _, ep := range epSlices[i].Endpoints {
				if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
					continue
				}
				var nodeName, targetName string
				if ep.NodeName != nil {
					nodeName = *ep.NodeName
				}
				if ep.TargetRef != nil {
					targetName = ep.TargetRef.Name
				}
				var firstAddr string
				for _, addr := range ep.Addresses {
					if addr != "" {
						firstAddr = addr
						break
					}
				}
				// Key by physical backend (pod/node identity first, falling back
				// to firstAddr) and fold all ep.Addresses (IPv4 + IPv6 on
				// dual-stack clusters) into that backend's aliases so an
				// unscraped IP family is never seeded as a phantom 0-RPS backend.
				canonical := cmp.Or(targetName, nodeName, firstAddr)
				if canonical == "" {
					continue
				}
				aliases := make([]string, 0, len(ep.Addresses)+2)
				aliases = append(aliases, nodeName, targetName)
				for _, addr := range ep.Addresses {
					if addr != "" {
						aliases = append(aliases, addr)
					}
				}
				addBackend(canonical, aliases...)
			}
		}
	}
	fromEndpointSlices := len(byCanonical) > 0
	if pods, err := d.PodsIn(ctx, "kube-system"); err == nil {
		for _, p := range pods {
			if p.DeletionTimestamp != nil || !kube.PodReadyCond(p) {
				continue
			}
			if p.Labels["component"] != "kube-apiserver" && !strings.HasPrefix(p.Name, "kube-apiserver") {
				continue
			}
			canonical := cmp.Or(p.Name, p.Spec.NodeName, p.Status.PodIP)
			if canonical == "" {
				continue
			}
			// Collect ALL existing EndpointSlice backends matching this pod
			// (Name, NodeName, PodIP, or any PodIPs entry). On dual-stack
			// clusters Kubernetes emits separate IPv4 and IPv6 EndpointSlices
			// for default/kubernetes without TargetRef/NodeName, so both IP
			// families initially create separate byCanonical entries; merging
			// every matching key into a deterministic primary eliminates
			// phantom 0-RPS backends when Prometheus scrapes only one family.
			matchesPod := func(b *readyAPIServerBackend) bool {
				if b.canonical == p.Name || b.aliases[p.Name] {
					return true
				}
				if p.Spec.NodeName != "" && (b.canonical == p.Spec.NodeName || b.aliases[p.Spec.NodeName]) {
					return true
				}
				if p.Status.PodIP != "" && b.aliases[p.Status.PodIP] {
					return true
				}
				for _, pip := range p.Status.PodIPs {
					if pip.IP != "" && b.aliases[pip.IP] {
						return true
					}
				}
				return false
			}
			var matchedKeys []string
			for k, b := range byCanonical {
				if matchesPod(b) {
					matchedKeys = append(matchedKeys, k)
				}
			}
			if len(matchedKeys) > 0 {
				slices.Sort(matchedKeys)
				primary := byCanonical[matchedKeys[0]]
				for _, dupKey := range matchedKeys[1:] {
					dup := byCanonical[dupKey]
					for alias := range dup.aliases {
						primary.aliases[alias] = true
					}
					delete(byCanonical, dupKey)
				}
				primary.aliases[p.Name] = true
				if p.Status.PodIP != "" {
					primary.aliases[p.Status.PodIP] = true
				}
				if p.Spec.NodeName != "" {
					primary.aliases[p.Spec.NodeName] = true
				}
				for _, pip := range p.Status.PodIPs {
					if pip.IP != "" {
						primary.aliases[pip.IP] = true
					}
				}
			} else if !fromEndpointSlices {
				aliases := make([]string, 0, len(p.Status.PodIPs)+3)
				aliases = append(aliases, p.Status.PodIP, p.Name, p.Spec.NodeName)
				for _, pip := range p.Status.PodIPs {
					if pip.IP != "" {
						aliases = append(aliases, pip.IP)
					}
				}
				addBackend(canonical, aliases...)
			}
		}
	}
	if len(byCanonical) == 0 {
		return nil
	}
	out := make([]readyAPIServerBackend, 0, len(byCanonical))
	for _, b := range byCanonical {
		out = append(out, *b)
	}
	slices.SortFunc(out, func(a, b readyAPIServerBackend) int {
		return cmp.Compare(a.canonical, b.canonical)
	})
	return out
}

type backendSample struct {
	instance string
	value    float64
}

func evaluateBackendSkew(samples []promq.Sample, readyBackends []readyAPIServerBackend, floor float64) (
	skewed bool, ratio float64, hotInst, coldInst string, maxVal, minVal float64,
) {
	allByInst := map[string]float64{}
	filteredByInst := map[string]float64{}
	matchedBackendIdx := map[int]bool{}

	matchBackend := func(host string) int {
		for i := range readyBackends {
			if readyBackends[i].aliases[host] {
				return i
			}
		}
		return -1
	}

	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < 0 {
			continue
		}
		inst := s.Label("instance", "pod", "endpoint")
		if inst == "" {
			continue
		}
		allByInst[inst] += s.Value
		if len(readyBackends) > 0 {
			host := instanceHost(inst)
			idx := matchBackend(host)
			if idx < 0 {
				if podLbl := s.Label("pod"); podLbl != "" {
					idx = matchBackend(podLbl)
				}
			}
			if idx >= 0 {
				filteredByInst[inst] += s.Value
				matchedBackendIdx[idx] = true
			}
		}
	}

	byInst := allByInst
	if len(readyBackends) > 0 && len(filteredByInst) > 0 {
		byInst = filteredByInst
		// Seed missing Ready backends as 0 so 100%-vs-0% single-backend HTTP/2
		// pinning is still detected when idle backends emit no series.
		for i := range readyBackends {
			if !matchedBackendIdx[i] {
				byInst[readyBackends[i].canonical] = 0
			}
		}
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
