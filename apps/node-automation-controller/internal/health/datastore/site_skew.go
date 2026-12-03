// site_skew.go — the stateful-split-brain(ii) cross-DC site-skew signature of
// the stateful-masterless-services check: after maintenance on the
// main site every stateful master can stay pinned to the standby
// site — reads/writes then pay the inter-DC tunnel RTT forever.
// Two triggers raise node_automation_stateful_master_site_skew: a
// master whose Ready endpoint lives in the standby zone while the
// STS still serves Ready replicas in the main zone (trigger A), or
// >=80% of all evaluated stateful masters standby-pinned (trigger
// B). Split out of stateful_masterless_services.go — see that file
// for the check and its Run.
package datastore

import (
	"context"
	"fmt"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// stateful-split-brain — primary-site skew: the two DC zones this cluster
	// spans. After maintenance on the main site every stateful
	// master can stay pinned to the standby site — reads/writes
	// then pay the inter-DC tunnel RTT forever.
	statefulMainSiteZone    = "datahub"
	statefulStandbySiteZone = "lanit"
	// statefulSiteSkewMaxPinned: at or above this share of all
	// evaluated stateful masters pinned to the standby zone the
	// pinning is a cluster-level skew event, not one operator's
	// election outcome.
	statefulSiteSkewMaxPinned = 0.8
)

var (
	// stateful-split-brain — the cross-DC pinning signal: 1 while a stateful
	// master's Ready endpoint lives in the standby zone (lanit)
	// while the STS also serves Ready replicas in the main zone
	// (datahub) — or while >=80% of all stateful masters are pinned
	// to the standby zone.
	statefulMasterSiteSkewGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_stateful_master_site_skew",
		Help: "1 while a stateful master's Ready endpoint is pinned to the standby topology zone while the main zone serves Ready replicas (or >=80% of all stateful masters are standby-pinned).",
	}, []string{"namespace", "service", "statefulset", "zone"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		statefulMasterSiteSkewGauge)
}

// siteSkewWatch is the stateful-split-brain(ii) cross-DC skew signature's
// watchdog state (serial sweep — unguarded):
//   - emitted: the emitted-gauge ledger for
//     statefulMasterSiteSkewGauge — a skew that resolves loses its
//     series via DeleteLabelValues.
type siteSkewWatch struct {
	emitted state.GaugeLedger[string]
}

// siteSkewSweep is one sweep of the skew signature — the census
// joins, the multi-zone gate and the per-candidate pin bookkeeping,
// all scoped to a single Run; only the emitted ledger (back on the
// watch) crosses sweeps.
type siteSkewSweep struct {
	watch *siteSkewWatch
	rep   probefw.SweepReport // this signature's flagged tuples
	// censusOK is false when begin() could not read the node/pod
	// placement joins. close() must then CARRY the held gauge series
	// instead of reconciling against an empty sweep — a transient
	// LIST failure is "can't tell", never "skew resolved".
	censusOK  bool
	infraErr  error
	multiZone bool
	nodeZone  map[string]string        // node name → topology zone
	podNode   map[string]string        // "ns/pod" → node name
	podsByNS  map[string][]*corev1.Pod // namespace → pods (for O(ns_pods) zone checks)
	stsSel    map[string]labels.Selector
	// Trigger-B bookkeeping:
	//   - totalMasters: candidates with a live master to place.
	//   - lanitPinned: candidate key → label tuple, for masters
	//     whose every resolved endpoint lives in the standby zone.
	//   - emittedSkew: keys already flagged this sweep (dedup A vs
	//     B triggers).
	totalMasters int
	lanitPinned  map[string][]string
	emittedSkew  map[string]bool
}

// begin arms the skew sweep: the memoized node→zone and pod→node
// placement joins (the skew gate + the nodeName/targetRef
// resolution paths). Same full-truth posture — either read failing
// skips the skew eval entirely, never a false pin.
func (w *siteSkewWatch) begin(ctx context.Context, log logr.Logger,
	d *probefw.Deps) *siteSkewSweep {

	s := &siteSkewSweep{
		watch:       w,
		lanitPinned: map[string][]string{},
		emittedSkew: map[string]bool{},
	}
	nodeZone, nerr := d.NodeZones(ctx)
	podNode, perr := d.PodNodes(ctx)
	if nerr != nil || perr != nil {
		// Tolerated: the skew signatures go dark this sweep, the
		// masterless/multimaster ones are unaffected. The skew
		// report records an Infra error and close() keeps every
		// held series — an API flap must not read as skew recovery.
		log.Info("WARN: node/pod census failed — site-skew evaluation skipped",
			"nodeErr", fmt.Sprint(nerr), "podErr", fmt.Sprint(perr))
		if nerr != nil {
			s.infraErr = fmt.Errorf("site skew node zones: %w", nerr)
		} else {
			s.infraErr = fmt.Errorf("site skew pod nodes: %w", perr)
		}
		return s
	}
	nodes, nerr := d.AllNodes(ctx)
	podItems, perr := d.AllPods(ctx)
	if nerr != nil || perr != nil {
		log.Info("WARN: node/pod census failed — site-skew evaluation skipped",
			"nodeErr", fmt.Sprint(nerr), "podErr", fmt.Sprint(perr))
		if nerr != nil {
			s.infraErr = fmt.Errorf("site skew nodes: %w", nerr)
		} else {
			s.infraErr = fmt.Errorf("site skew pods: %w", perr)
		}
		return s
	}
	s.censusOK = true
	s.nodeZone = nodeZone
	s.podNode = podNode
	zoneWorkers := map[string]bool{} // zones with >=1 Ready schedulable worker
	for i := range nodes {
		if kube.NodeReady(&nodes[i]) && !nodes[i].Spec.Unschedulable &&
			!kube.IsControlPlane(&nodes[i]) &&
			!kube.HasRemediationOrOutOfServiceTaint(&nodes[i]) {
			// A node under remediation/out-of-service is not
			// serving its zone — counting it as a live worker
			// would keep the multi-zone gate open on a dead site
			// and let a real skew read as healthy.
			if z := nodeZone[nodes[i].Name]; z != "" {
				zoneWorkers[z] = true
			}
		}
	}
	s.podsByNS = make(map[string][]*corev1.Pod)
	for i := range podItems {
		p := &podItems[i]
		if p.DeletionTimestamp == nil && kube.PodReadyCond(p) {
			s.podsByNS[p.Namespace] = append(s.podsByNS[p.Namespace], p)
		}
	}
	s.stsSel = map[string]labels.Selector{}
	// The skew signatures only mean something on a multi-zone
	// cluster where BOTH sites have live workers — a single-zone
	// cluster or a dead site can't skew.
	s.multiZone = zoneWorkers[statefulMainSiteZone] &&
		zoneWorkers[statefulStandbySiteZone]
	return s
}

// evalMaster runs the trigger-A pin accounting for one candidate —
// only meaningful on a multi-zone cluster with a live master to
// place — and records the standby pin for the trigger-B ratio.
func (s *siteSkewSweep) evalMaster(c masterSvc, key string,
	eps []kube.ReadyEndpoint) {
	// stateful-split-brain(ii) — cross-DC pin accounting: only meaningful on
	// a multi-zone cluster with a live master to place.
	if !s.multiZone || len(eps) == 0 {
		return
	}
	s.totalMasters++
	zones := map[string]bool{}
	resolved := 0
	for _, e := range eps {
		z := endpointZone(e, s.podNode, s.nodeZone)
		if z == "" {
			continue
		}
		resolved++
		zones[z] = true
	}
	if zones[statefulStandbySiteZone] {
		// Trigger A: the master lives in the standby zone
		// while the workload still serves Ready replicas in the
		// main zone — reads/writes pay the inter-DC RTT.
		if s.candidateReadyInZone(c, statefulMainSiteZone) {
			s.rep.Flag(statefulMasterSiteSkewGauge,
				key+"/"+statefulStandbySiteZone,
				[]string{c.ns, c.svc, c.workloadName(),
					statefulStandbySiteZone})
			// The finding rides THIS sweep's report — parking it
			// on the zero-endpoints report would render a healthy
			// standby-pinned master under the "0 ready endpoints"
			// verdict prefix.
			s.rep.Find(key + "(site_skew " + statefulStandbySiteZone +
				" while datahub replicas ready)")
			s.emittedSkew[key] = true
		}
	}
	// "Pinned to lanit" = every resolved endpoint lives in
	// the standby zone (an unresolved endpoint can't
	// disprove the pin).
	if resolved > 0 && zones[statefulStandbySiteZone] &&
		!zones[statefulMainSiteZone] {
		s.lanitPinned[key] = []string{c.ns, c.svc, c.workloadName(),
			statefulStandbySiteZone}
	}
}

// close runs trigger B — the cluster-wide pin ratio — then
// reconciles the emitted-gauge ledger. On a failed census it carries
// every held tuple forward instead: nothing was evaluated, so no
// series may be pruned on this sweep's empty evidence.
func (s *siteSkewSweep) close() {
	if !s.censusOK {
		for k, lv := range s.watch.emitted.Last() {
			s.rep.Carry(k, lv)
		}
		s.rep.InfraErr(s.infraErr)
		s.rep.Close(&s.watch.emitted,
			statefulMasterSiteSkewGauge.DeleteLabelValues)
		return
	}
	// stateful-split-brain(ii) trigger B — the pin is cluster-wide when >=80% of
	// evaluated stateful masters live in the standby zone (every
	// resolved endpoint lanit, none datahub). Flag every pinned
	// master not already caught by trigger A.
	if s.multiZone && s.totalMasters > 0 &&
		float64(len(s.lanitPinned))/float64(s.totalMasters) >= statefulSiteSkewMaxPinned {
		for key, lv := range s.lanitPinned {
			if s.emittedSkew[key] {
				continue
			}
			s.rep.Flag(statefulMasterSiteSkewGauge,
				key+"/"+statefulStandbySiteZone, lv)
			s.rep.Find(fmt.Sprintf("%s(site_skew >=%d%% masters pinned to %s)",
				key, int(statefulSiteSkewMaxPinned*100), statefulStandbySiteZone))
		}
	}
	s.rep.Close(&s.watch.emitted, statefulMasterSiteSkewGauge.DeleteLabelValues)
}

// endpointZone resolves the topology zone a Ready endpoint lives in:
// the slice's own zone field first (the endpointslice controller
// copies the node's zone label — custom producers may not fill it),
// then the endpoint's nodeName through the node census, then the
// targetRef pod's spec.nodeName — the fallback chain the spec calls
// for. "" means unresolvable: an unresolvable endpoint can neither
// confirm nor disprove a pin. The endpoint detail arrives as the
// shared kube.ReadyEndpoint — the same fields the check's retired
// private struct carried.
func endpointZone(e kube.ReadyEndpoint, podNode, nodeZone map[string]string) string {
	if e.Zone != "" {
		return e.Zone
	}
	if e.Node != "" {
		return nodeZone[e.Node]
	}
	if e.PodKey != "" {
		return nodeZone[podNode[e.PodKey]]
	}
	return ""
}

func (s *siteSkewSweep) candidateSelector(c masterSvc) (labels.Selector, bool) {
	if c.sts != nil {
		cacheKey := "sts/" + c.ns + "/" + c.sts.Name
		if sel, ok := s.stsSel[cacheKey]; ok {
			return sel, sel != nil
		}
		sel, err := metav1.LabelSelectorAsSelector(c.sts.Spec.Selector)
		if err != nil {
			s.stsSel[cacheKey] = nil
			return nil, false
		}
		s.stsSel[cacheKey] = sel
		return sel, true
	}
	return labels.SelectorFromSet(labels.Set{cnpgClusterLabel: c.cnpg}), true
}

func (s *siteSkewSweep) candidateReadyInZone(c masterSvc, zone string) bool {
	sel, ok := s.candidateSelector(c)
	if !ok {
		return false
	}
	for _, pod := range s.podsByNS[c.ns] {
		if !sel.Matches(labels.Set(pod.Labels)) {
			continue
		}
		if s.nodeZone[s.podNode[pod.Namespace+"/"+pod.Name]] == zone {
			return true
		}
	}
	return false
}

// workloadReadyInZone reports whether the candidate's workload has
// at least one Ready pod on a node labeled with the given topology
// zone — the "the workload still serves the main site" half of
// trigger A. A StatefulSet matches through its selector; a CNPG
// Cluster (no StatefulSet) matches on its cnpg.io/cluster label.
func workloadReadyInZone(c masterSvc,
	pods []corev1.Pod, podNode, nodeZone map[string]string, zone string) bool {

	var sel labels.Selector
	if c.sts != nil {
		s, err := metav1.LabelSelectorAsSelector(c.sts.Spec.Selector)
		if err != nil {
			return false
		}
		sel = s
	} else {
		sel = labels.SelectorFromSet(labels.Set{cnpgClusterLabel: c.cnpg})
	}
	for i := range pods {
		pod := &pods[i]
		if pod.Namespace != c.ns ||
			!sel.Matches(labels.Set(pod.Labels)) ||
			pod.DeletionTimestamp != nil ||
			!kube.PodReadyCond(pod) {
			continue
		}
		if nodeZone[podNode[pod.Namespace+"/"+pod.Name]] == zone {
			return true
		}
	}
	return false
}
