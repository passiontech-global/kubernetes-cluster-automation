// zone_gray_failure_guard.go — health check "zone-gray-failure-guard":
// multi-AZ / site gray-failure correlator and guarded zone shedding.
//
// Evaluates worker nodes grouped by topology.kubernetes.io/zone (fallback
// failure-domain.beta.kubernetes.io/zone) across >=2 distinct zones for:
//   - degraded node conditions (Ready!=True, DiskPressure, MemoryPressure,
//     PIDPressure, NetworkUnavailable, DiskSlowIO, ReadonlyFilesystem,
//     NebulaSlowpath, CoreDNSUpstreamDegraded), OR
//   - high ratio of NotReady/CrashLoop pods on that node, PLUS
//   - optional best-effort PromQL per-node error correlation via PromEndpointCtx.
//
// Classifies a zone as gray-degraded when >=50% of its workers are degraded
// simultaneously while >=2 healthy zones (<20% degraded) exist, sustained for
// >=NODE_AUTOMATION_ZONE_GRAY_HOLD_DURATION (default 10m). Always emits
// ZoneGrayFailureDetected Warning Events and Prometheus gauges (default-on).
//
// Default-on shedding (NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED, default true; opt-out with "false"): applies temporary
// passiontech.dev/zone-gray-failure=true:PreferNoSchedule taint to worker nodes
// ONLY in the degraded zone under hard safety caps (>=3 zones, >=2 healthy
// zones remaining, max 1 zone shed at any time, heal.AllowedV + fleet Budget).
// Auto-untaints once a tainted zone remains healthy (<20% degraded) for
// >=NODE_AUTOMATION_ZONE_GRAY_RECOVER_DURATION (default 15m), even when shedding
// is disabled.
package hang

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// CheckNameZoneGrayFailureGuard is the registry check name for multi-AZ gray-failure detection & guarded zone shedding.
	CheckNameZoneGrayFailureGuard = "zone-gray-failure-guard"

	zoneGrayDefaultHoldDuration    = 10 * time.Minute
	zoneGrayDefaultRecoverDuration = 15 * time.Minute
	zoneGrayShedCooldown           = 15 * time.Minute
	zoneGrayEventCooldown          = 30 * time.Minute
	zoneGrayEventReason            = "ZoneGrayFailureDetected"
	zoneGrayTaintKey               = kube.TaintZoneGrayFailure
	zoneGrayTaintValue             = "true"

	zoneGrayDegradedRatioThreshold = 0.50
	zoneGrayHealthyRatioThreshold  = 0.20
	zoneGrayMinZonesForAlert       = 3
	zoneGrayMinZonesForShed        = 3
	zoneGrayMinHealthyZones        = 2
	zoneGrayPromQuery              = `sum by (node) (rate(node_network_receive_errs_total{device!~"veth.*|cilium.*|nebula.*|lxc.*|docker.*|br-.*|cali.*|lo"}[5m]) + rate(node_network_transmit_errs_total{device!~"veth.*|cilium.*|nebula.*|lxc.*|docker.*|br-.*|cali.*|lo"}[5m]))`
	zoneGrayPromQueryTimeout       = 2 * time.Second
	zoneGrayPromNetErrMinRate      = 1.0
	zoneGrayCondHeartbeatMaxAge    = 10 * time.Minute

	stickyZoneImbalanceHoldDuration  = 30 * time.Minute
	stickyZoneImbalanceMinReplicas   = int32(3)
	stickyZoneImbalanceMinZones      = 2
	stickyZoneImbalanceRatio         = 0.85
	stickyZoneImbalanceEventCooldown = 6 * time.Hour
	stickyZoneImbalanceEventReason   = "StickyZoneImbalance"
)

var (
	zoneGrayFailureGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_zone_gray_failure",
		Help: "1 while an availability zone exhibits sustained multi-worker gray failure with >=2 healthy zones remaining.",
	}, []string{"zone"})

	zoneGrayShedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_zone_gray_shed",
		Help: "1 while worker nodes in an availability zone carry the passiontech.dev/zone-gray-failure PreferNoSchedule taint.",
	}, []string{"zone"})

	stickyZoneImbalanceGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_sticky_zone_imbalance",
		Help: "1 while a Deployment (replicas>=3) has >=85% of Ready pods pinned in 1 zone after all zones stay healthy >=30m.",
	}, []string{"namespace", "deployment", "zone"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		zoneGrayFailureGauge,
		zoneGrayShedGauge,
		stickyZoneImbalanceGauge,
	)
}

var zoneGrayKubeletDegradedCondTypes = []corev1.NodeConditionType{
	corev1.NodeDiskPressure,
	corev1.NodeMemoryPressure,
	corev1.NodePIDPressure,
	corev1.NodeNetworkUnavailable,
}

var zoneGrayAgentDegradedCondTypes = []corev1.NodeConditionType{
	corev1.NodeConditionType(nodecond.DiskSlowIO),
	corev1.NodeConditionType(nodecond.ReadonlyFilesystem),
	corev1.NodeConditionType(nodecond.NebulaSlowpath),
	corev1.NodeConditionType("NebulaSlowPath"),
	corev1.NodeConditionType("CoreDNSUpstreamDegraded"),
}

type zoneGrayFailureGuardCheck struct {
	holdDuration    time.Duration
	recoverDuration time.Duration
	shedEnabled     bool

	recoverSince        state.FirstSeenLedger
	allHealthySince     state.FirstSeenLedger
	shedEmitted         state.GaugeLedger[string]
	stickyEmitted       state.GaugeLedger[string]
	stickyEventCooldown state.CooldownSet
	recoveryPacer       *heal.RecoveryPacer
}

func resolveZoneGrayOpts() (hold, recoverDur time.Duration, shedEnabled bool) {
	hold = envx.GetenvDuration("NODE_AUTOMATION_ZONE_GRAY_HOLD_DURATION", zoneGrayDefaultHoldDuration)
	if hold <= 0 {
		hold = zoneGrayDefaultHoldDuration
	}
	recoverDur = envx.GetenvDuration("NODE_AUTOMATION_ZONE_GRAY_RECOVER_DURATION", zoneGrayDefaultRecoverDuration)
	if recoverDur <= 0 {
		recoverDur = zoneGrayDefaultRecoverDuration
	}
	return hold, recoverDur, envx.Gate("NODE_AUTOMATION_ZONE_GRAY_SHED_ENABLED", true)
}

// NewZoneGrayFailureGuardCheck constructs the zone-gray-failure-guard check.
func NewZoneGrayFailureGuardCheck(d *probefw.Deps) probefw.Check {
	hold, recoverDur, shedEnabled := resolveZoneGrayOpts()
	c := &zoneGrayFailureGuardCheck{
		holdDuration:    hold,
		recoverDuration: recoverDur,
		shedEnabled:     shedEnabled,
		recoveryPacer: heal.NewRecoveryPacer(heal.RecoveryPacerConfig{
			Clock: func() time.Time {
				if d != nil {
					return d.Now.Now()
				}
				return time.Now()
			},
			StormCheck: heal.ActiveStormSignals,
		}),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:            CheckNameZoneGrayFailureGuard,
		Gauge:           zoneGrayFailureGauge,
		Delete:          zoneGrayFailureGauge.DeleteLabelValues,
		WhyPrefix:       "zone gray failure detected: ",
		EventCooldown:   zoneGrayEventCooldown,
		FirstSeenMinAge: hold,
		Run:             c.run,
	})
}

type zoneGrayZoneBucket struct {
	zone            string
	workers         []*corev1.Node
	degradedWorkers []*corev1.Node
	taintedWorkers  []*corev1.Node
	ratio           float64
}

func (c *zoneGrayFailureGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	now := sc.Now
	c.stickyEventCooldown.PruneExpired(now, stickyZoneImbalanceEventCooldown)

	var shedRep, stickyRep probefw.SweepReport

	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			shedRep.CarryLedgerTo(&c.shedEmitted, "node list forbidden (403)", nil, nil)
			stickyRep.CarryLedgerTo(&c.stickyEmitted, "node list forbidden (403)", &sc.Report, nil)
			shedRep.Close(&c.shedEmitted, zoneGrayShedGauge.DeleteLabelValues)
			stickyRep.Close(&c.stickyEmitted, stickyZoneImbalanceGauge.DeleteLabelValues)
			return sc.CarryFinish("node list forbidden (403)")
		}
		return probefw.Result{Infra: fmt.Errorf("list nodes: %w", err)}
	}

	distinctZones := map[string]bool{}
	workerZoneMap := map[string]*zoneGrayZoneBucket{}
	for i := range nodes {
		n := &nodes[i]
		z := zoneGrayNodeZone(n)
		if z == "" {
			continue
		}
		distinctZones[z] = true
		if zoneGrayIsControlPlane(n) {
			continue
		}
		b := workerZoneMap[z]
		if b == nil {
			b = &zoneGrayZoneBucket{zone: z}
			workerZoneMap[z] = b
		}
		b.workers = append(b.workers, n)
		if kube.HasTaint(n.Spec.Taints, zoneGrayTaintKey) {
			b.taintedWorkers = append(b.taintedWorkers, n)
		}
	}

	if len(distinctZones) < stickyZoneImbalanceMinZones || len(workerZoneMap) < stickyZoneImbalanceMinZones {
		c.recoverSince.Prune(func(string) bool { return false })
		c.allHealthySince.Forget("all_zones_healthy")
		shedRep.Close(&c.shedEmitted, zoneGrayShedGauge.DeleteLabelValues)
		stickyRep.Close(&c.stickyEmitted, stickyZoneImbalanceGauge.DeleteLabelValues)
		return sc.Finish()
	}

	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			shedRep.CarryLedgerTo(&c.shedEmitted, "pod list forbidden (403)", nil, nil)
			stickyRep.CarryLedgerTo(&c.stickyEmitted, "pod list forbidden (403)", &sc.Report, nil)
			shedRep.Close(&c.shedEmitted, zoneGrayShedGauge.DeleteLabelValues)
			stickyRep.Close(&c.stickyEmitted, stickyZoneImbalanceGauge.DeleteLabelValues)
			return sc.CarryFinish("pod list forbidden (403)")
		}
		return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
	}
	unhealthyPodsByNode := zoneGrayPodHealthByNode(pods)
	promErrNodes := c.zoneGrayPromNodeErrors(ctx, sc.Deps, log)

	zoneNames := make([]string, 0, len(workerZoneMap))
	for z, b := range workerZoneMap {
		zoneNames = append(zoneNames, z)
		for _, w := range b.workers {
			if zoneGrayWorkerDegraded(w, unhealthyPodsByNode[w.Name], promErrNodes[w.Name], now) {
				b.degradedWorkers = append(b.degradedWorkers, w)
			}
		}
		if len(b.workers) > 0 {
			b.ratio = float64(len(b.degradedWorkers)) / float64(len(b.workers))
		}
	}
	slices.Sort(zoneNames)

	healthyZones := 0
	taintedZones := map[string]bool{}
	for _, z := range zoneNames {
		b := workerZoneMap[z]
		if b.ratio < zoneGrayHealthyRatioThreshold {
			healthyZones++
		}
		if len(b.taintedWorkers) > 0 {
			taintedZones[z] = true
		}
	}

	liveRecover := map[string]bool{}
	var confirmedGrayZones []*zoneGrayZoneBucket

	for _, z := range zoneNames {
		b := workerZoneMap[z]
		if len(workerZoneMap) >= zoneGrayMinZonesForAlert && b.ratio >= zoneGrayDegradedRatioThreshold && healthyZones >= zoneGrayMinHealthyZones {
			if sc.Persisted(z, c.holdDuration) {
				confirmedGrayZones = append(confirmedGrayZones, b)
				sc.Emit(z, []string{z},
					fmt.Sprintf("%s (%d/%d workers degraded)", z, len(b.degradedWorkers), len(b.workers)))
				c.zoneGrayEmitEvent(ctx, sc, b)
			}
		}

		if len(b.taintedWorkers) > 0 {
			if b.ratio < zoneGrayHealthyRatioThreshold {
				liveRecover[z] = true
				if probefw.Persisted(&c.recoverSince, z, now, c.recoverDuration, log) {
					if c.zoneGrayUntaintZoneWithNodes(ctx, sc.Deps, log, b, nodes) {
						delete(taintedZones, z)
						liveRecover[z] = false
					}
				}
			}
			if taintedZones[z] {
				shedRep.Flag(zoneGrayShedGauge, z, []string{z})
			}
		}
	}

	c.recoverSince.Prune(func(k string) bool { return liveRecover[k] })

	if c.shedEnabled && len(confirmedGrayZones) > 0 && len(distinctZones) >= zoneGrayMinZonesForShed {
		for _, b := range confirmedGrayZones {
			healthyRemaining := healthyZones
			if b.ratio < zoneGrayHealthyRatioThreshold {
				healthyRemaining--
			}
			if healthyRemaining < zoneGrayMinHealthyZones {
				continue
			}
			// Hard safety cap: MAX 1 zone shed at any time.
			otherTainted := false
			for tz := range taintedZones {
				if tz != b.zone {
					otherTainted = true
					break
				}
			}
			if otherTainted {
				log.Info("SKIP: zone gray-failure shed blocked by max-1-zone cap",
					"zone", b.zone, "alreadyShedZones", len(taintedZones))
				continue
			}

			if c.zoneGrayShedZone(ctx, sc.Deps, log, now, b) {
				taintedZones[b.zone] = true
				shedRep.Flag(zoneGrayShedGauge, b.zone, []string{b.zone})
			}
		}
	}

	if len(zoneNames) >= stickyZoneImbalanceMinZones && healthyZones == len(zoneNames) {
		if probefw.Persisted(&c.allHealthySince, "all_zones_healthy", now, stickyZoneImbalanceHoldDuration, log) {
			c.scanStickyZoneImbalance(ctx, sc.Deps, log, now, nodes, pods, &sc.Report, &stickyRep)
		}
	} else {
		c.allHealthySince.Forget("all_zones_healthy")
	}

	stickyRep.Close(&c.stickyEmitted, stickyZoneImbalanceGauge.DeleteLabelValues)
	shedRep.Close(&c.shedEmitted, zoneGrayShedGauge.DeleteLabelValues)
	return sc.Finish()
}

func zoneGrayIsControlPlane(n *corev1.Node) bool {
	return kube.IsControlPlane(n) ||
		kube.HasTaint(n.Spec.Taints, "node-role.kubernetes.io/control-plane") ||
		kube.HasTaint(n.Spec.Taints, "node-role.kubernetes.io/master")
}

func zoneGrayNodeZone(n *corev1.Node) string {
	if z := n.Labels[corev1.LabelTopologyZone]; z != "" {
		return z
	}
	return n.Labels[corev1.LabelFailureDomainBetaZone]
}

type zoneGrayNodePods struct {
	total              int
	unhealthy          int
	unhealthyWorkloads map[string]bool
}

func zoneGrayPodWorkloadKey(pod *corev1.Pod) string {
	if kind, name := probefw.ResolvePodWorkloadOwner(pod, nil); kind != "" && name != "" {
		return pod.Namespace + "/" + kind + "/" + name
	}
	return pod.Namespace + "/Pod/" + pod.Name
}

func zoneGrayPodHealthByNode(pods []corev1.Pod) map[string]zoneGrayNodePods {
	out := map[string]zoneGrayNodePods{}
	for i := range pods {
		pod := &pods[i]
		if pod.Spec.NodeName == "" || pod.DeletionTimestamp != nil ||
			pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		np := out[pod.Spec.NodeName]
		np.total++
		if !probefw.PodRunningReady(pod) || zoneGrayPodCrashLoop(pod) {
			np.unhealthy++
			if np.unhealthyWorkloads == nil {
				np.unhealthyWorkloads = map[string]bool{}
			}
			np.unhealthyWorkloads[zoneGrayPodWorkloadKey(pod)] = true
		}
		out[pod.Spec.NodeName] = np
	}
	return out
}

func zoneGrayPodCrashLoop(pod *corev1.Pod) bool {
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
			return true
		}
	}
	for _, cs := range pod.Status.InitContainerStatuses {
		if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
			return true
		}
	}
	return false
}

func zoneGrayWorkerDegraded(n *corev1.Node, np zoneGrayNodePods, promErr bool, now time.Time) bool {
	if !kube.NodeReady(n) {
		return true
	}
	for _, ct := range zoneGrayKubeletDegradedCondTypes {
		if c := kube.NodeCondition(n, ct); c != nil && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	for _, ct := range zoneGrayAgentDegradedCondTypes {
		if c := kube.NodeCondition(n, ct); c != nil && c.Status == corev1.ConditionTrue &&
			kube.CondHeartbeatLive(c, zoneGrayCondHeartbeatMaxAge, now) {
			return true
		}
	}
	if np.total >= 2 && np.unhealthy >= 2 && len(np.unhealthyWorkloads) >= 2 && float64(np.unhealthy)/float64(np.total) >= 0.50 {
		return true
	}
	return promErr
}

func (c *zoneGrayFailureGuardCheck) zoneGrayPromNodeErrors(ctx context.Context, d *probefw.Deps, log logr.Logger) map[string]bool {
	qctx, cancel := context.WithTimeout(ctx, zoneGrayPromQueryTimeout)
	defer cancel()
	sw := probefw.PromSweep(qctx, d, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{Name: "zone_gray", Query: zoneGrayPromQuery}},
	})
	if sw.Skipped() {
		return nil
	}
	if !sw.OK() {
		log.V(1).Info("zone-gray-failure PromQL node error query unavailable — continuing without Prom signal",
			"error", sw.Err)
		return nil
	}
	samples := sw.At(0).Samples
	if len(samples) == 0 {
		return nil
	}
	out := map[string]bool{}
	for _, s := range samples {
		nodeName := s.Node()
		if nodeName == "" || math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < zoneGrayPromNetErrMinRate {
			continue
		}
		out[nodeName] = true
	}
	return out
}

func (c *zoneGrayFailureGuardCheck) zoneGrayShedZone(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	b *zoneGrayZoneBucket,
) bool {
	var untainted []*corev1.Node
	for _, w := range b.workers {
		if zoneGrayIsControlPlane(w) {
			continue
		}
		if !kube.HasTaint(w.Spec.Taints, zoneGrayTaintKey) {
			untainted = append(untainted, w)
		}
	}
	if len(untainted) == 0 {
		return false
	}

	slices.SortFunc(untainted, func(a, b *corev1.Node) int {
		return cmp.Compare(a.Name, b.Name)
	})

	healKey := probefw.SelfHealKey(CheckNameZoneGrayFailureGuard, "shed/"+b.zone)
	proceed, unverifiable, gateDisruptionRecorded := d.HealAllowedTracked(ctx, log, heal.GateOpts{Action: "taint-zone-gray-failure", Heals: &d.Heals, Key: healKey, Cooldown: zoneGrayShedCooldown, Now: now})
	if unverifiable {
		d.IncError(ctx)
		return false
	}
	if !proceed {
		return false
	}
	pol := heal.ResolvePolicy(ctx, d.Policy)
	// Return the single zone-gate cordon hit so the per-worker loop below
	// charges exactly one DisruptionKindNodeCordon hit per worker node via
	// heal.PatchObject (and refunds each non-executed worker symmetrically).
	if gateDisruptionRecorded {
		pol.RefundGlobalDisruptionBudget(heal.DisruptionKindNodeCordon, now)
	}

	ctx = heal.WithModuleIfUnset(ctx, CheckNameZoneGrayFailureGuard)
	patched := 0
	attempted := false
	for _, w := range untainted {
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:             d.CS,
			Obj:            w,
			Action:         "taint-zone-gray-failure",
			Now:            now,
			DisruptionKind: heal.DisruptionKindNodeCordon,
			Policy:         d.Policy,
		}, func(pctx context.Context) error {
			return kube.TaintNode(pctx, d.CS, w.Name, zoneGrayTaintKey, zoneGrayTaintValue,
				corev1.TaintEffectPreferNoSchedule)
		})
		if err != nil {
			if !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
				attempted = true
				d.IncError(ctx)
				log.Error(err, "zone gray-failure taint failed", "zone", b.zone, "node", w.Name)
			}
			continue
		}
		if !executed {
			continue
		}
		attempted = true
		patched++
	}
	if !attempted {
		pol.RefundFleetBudget(ctx, now)
	}
	if patched == 0 {
		return false
	}
	d.Heals.Stamp(healKey, now)
	d.InvalidateNodes(ctx)
	log.Info("TAINT: zone gray-failure shed applied PreferNoSchedule to zone workers",
		"zone", b.zone, "degraded", len(b.degradedWorkers), "totalWorkers", len(b.workers))
	return true
}

func (c *zoneGrayFailureGuardCheck) pacer(d *probefw.Deps) *heal.RecoveryPacer {
	if c.recoveryPacer == nil {
		c.recoveryPacer = heal.NewRecoveryPacer(heal.RecoveryPacerConfig{
			Clock: func() time.Time {
				if d != nil {
					return d.Now.Now()
				}
				return time.Now()
			},
			StormCheck: heal.ActiveStormSignals,
		})
	}
	return c.recoveryPacer
}

func (c *zoneGrayFailureGuardCheck) zoneGrayUntaintZone(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	b *zoneGrayZoneBucket,
) bool {
	return c.zoneGrayUntaintZoneWithNodes(ctx, d, log, b, nil)
}

func (c *zoneGrayFailureGuardCheck) zoneGrayUntaintZoneWithNodes(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	b *zoneGrayZoneBucket,
	nodes []corev1.Node,
) bool {
	if len(b.taintedWorkers) == 0 {
		return true
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameZoneGrayFailureGuard)
	now := d.Now()
	proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{
		Scope:              heal.ScopeClusterWideOnly,
		SkipBudget:         true,
		SkipPartitionGuard: true,
		Key:                probefw.SelfHealKey(CheckNameZoneGrayFailureGuard, "untaint/"+b.zone),
		Now:                now,
	})
	if unverifiable {
		d.IncError(ctx)
		log.Info("WARN: maintenance verdict unverifiable — zone gray-failure untaint deferred",
			"zone", b.zone)
		return false
	}
	if !proceed {
		log.Info("DEFER: zone gray-failure untaint deferred by maintenance hold",
			"zone", b.zone)
		return false
	}
	eligible := make([]string, 0, len(b.taintedWorkers))
	byName := make(map[string]*corev1.Node, len(b.taintedWorkers))
	for _, w := range b.taintedWorkers {
		if zoneGrayIsControlPlane(w) {
			continue
		}
		eligible = append(eligible, w.Name)
		byName[w.Name] = w
	}
	if len(eligible) == 0 {
		return true
	}
	if len(nodes) == 0 && d != nil {
		if listed, lerr := d.AllNodes(ctx); lerr == nil {
			nodes = listed
		}
	}
	workerFleet, readySchedulable := heal.FleetCapacityFromNodes(nodes)
	if workerFleet == 0 {
		workerFleet = len(eligible)
		readySchedulable = len(eligible)
	}
	paceRes := c.pacer(d).Plan(ctx, log, heal.RecoveryPaceInput{
		Eligible:         eligible,
		WorkerFleet:      workerFleet,
		ReadySchedulable: readySchedulable,
	})

	allUntainted := len(paceRes.Deferred) == 0
	untaintedAny := false
	for _, name := range paceRes.Allowed {
		w := byName[name]
		if w == nil {
			continue
		}
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     d.CS,
			Obj:    w,
			Action: "untaint-zone-gray-failure",
			Now:    now,
			Policy: d.Policy,
		}, func(pctx context.Context) error {
			return kube.UntaintNode(pctx, d.CS, w.Name, zoneGrayTaintKey)
		})
		if err != nil {
			allUntainted = false
			if apierrors.IsForbidden(err) {
				log.Info("SKIP: zone gray-failure untaint forbidden (403)", "zone", b.zone, "node", w.Name, "error", err)
			} else {
				d.IncError(ctx)
				log.Error(err, "zone gray-failure untaint failed", "zone", b.zone, "node", w.Name)
			}
			continue
		}
		if !executed {
			allUntainted = false
			continue
		}
		untaintedAny = true
	}
	if untaintedAny {
		d.InvalidateNodes(ctx)
	}
	if allUntainted {
		d.Heals.Forget(probefw.SelfHealKey(CheckNameZoneGrayFailureGuard, "shed/"+b.zone))
		log.Info("UNTAINT: zone gray-failure recovered — removed PreferNoSchedule from zone workers",
			"zone", b.zone)
	}
	return allUntainted
}

func (c *zoneGrayFailureGuardCheck) zoneGrayEmitEvent(
	ctx context.Context,
	sc *probefw.SweepContext,
	b *zoneGrayZoneBucket,
) {
	cooldownKey := "zonegray." + b.zone
	var ref corev1.ObjectReference
	if len(b.degradedWorkers) > 0 {
		ref = corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Node",
			Name:       b.degradedWorkers[0].Name,
			UID:        b.degradedWorkers[0].UID,
		}
	} else if len(b.workers) > 0 {
		ref = corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Node",
			Name:       b.workers[0].Name,
			UID:        b.workers[0].UID,
		}
	}
	names := make([]string, 0, len(b.degradedWorkers))
	for _, w := range b.degradedWorkers {
		names = append(names, w.Name)
	}
	slices.Sort(names)
	note := fmt.Sprintf("Zone %s exhibits sustained gray failure (%d/%d workers degraded: %s)",
		b.zone, len(b.degradedWorkers), len(b.workers), strings.Join(names, ", "))
	sc.Events.Emit(ctx, cooldownKey, k8sevents.WarningEvent{
		Namespace:         "default",
		Regarding:         ref,
		Reason:            zoneGrayEventReason,
		Note:              note,
		ReportingInstance: sc.Deps.Name,
	})
}

func (c *zoneGrayFailureGuardCheck) scanStickyZoneImbalance(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	nodes []corev1.Node,
	pods []corev1.Pod,
	rep *probefw.SweepReport,
	stickyRep *probefw.SweepReport,
) {
	deploys, err := d.AllDeployments(ctx)
	if err != nil {
		stickyRep.CarryLedgerTo(&c.stickyEmitted, "deployment list error", rep, nil)
		if !apierrors.IsForbidden(err) {
			rep.InfraErr(fmt.Errorf("list deployments for sticky zone imbalance: %w", err))
		}
		return
	}

	var rsOwners map[string]metav1.OwnerReference
	if rss, rsErr := d.AllReplicaSets(ctx); rsErr == nil {
		rsOwners = probefw.IndexReplicaSetOwners(rss)
	}

	nodeZone := make(map[string]string, len(nodes))
	for i := range nodes {
		if z := zoneGrayNodeZone(&nodes[i]); z != "" {
			nodeZone[nodes[i].Name] = z
		}
	}

	depTotalReady := map[string]int{}
	depZoneReady := map[string]map[string]int{}
	for i := range pods {
		pod := &pods[i]
		if pod.Spec.NodeName == "" || !probefw.PodRunningReady(pod) {
			continue
		}
		z := nodeZone[pod.Spec.NodeName]
		if z == "" {
			continue
		}
		kind, depName := probefw.ResolvePodWorkloadOwner(pod, rsOwners)
		if kind != "Deployment" || depName == "" {
			continue
		}
		depKey := pod.Namespace + "/" + depName
		depTotalReady[depKey]++
		zm := depZoneReady[depKey]
		if zm == nil {
			zm = map[string]int{}
			depZoneReady[depKey] = zm
		}
		zm[z]++
	}

	for i := range deploys {
		dep := &deploys[i]
		if dep.DeletionTimestamp != nil {
			continue
		}
		replicas := int32(1)
		if dep.Spec.Replicas != nil {
			replicas = *dep.Spec.Replicas
		}
		if replicas < stickyZoneImbalanceMinReplicas {
			continue
		}
		depKey := dep.Namespace + "/" + dep.Name
		total := depTotalReady[depKey]
		if total < int(stickyZoneImbalanceMinReplicas) {
			continue
		}
		var topZone string
		var topCount int
		for z, cnt := range depZoneReady[depKey] {
			if cnt > topCount || (cnt == topCount && z < topZone) {
				topZone = z
				topCount = cnt
			}
		}
		if topZone == "" || float64(topCount)/float64(total) < stickyZoneImbalanceRatio {
			continue
		}
		gaugeKey := dep.Namespace + "/" + dep.Name + "/" + topZone
		stickyRep.Flag(stickyZoneImbalanceGauge, gaugeKey, []string{dep.Namespace, dep.Name, topZone})
		rep.Find(fmt.Sprintf("sticky zone imbalance %s/%s (%d/%d Ready pods in %s)",
			dep.Namespace, dep.Name, topCount, total, topZone))
		probefw.EmitWarningDeduped(ctx, d.CS, log, &c.stickyEventCooldown,
			"sticky."+dep.Namespace+"."+dep.Name, stickyZoneImbalanceEventCooldown, now,
			k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("sticky-zone."+dep.Name, gaugeKey, now),
				Namespace: dep.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "apps/v1",
					Kind:       "Deployment",
					Namespace:  dep.Namespace,
					Name:       dep.Name,
					UID:        dep.UID,
				},
				Reason: stickyZoneImbalanceEventReason,
				Note: fmt.Sprintf("Deployment %s/%s has %d/%d Ready pods (%.0f%%) pinned in zone %s despite all zones healthy >=%s",
					dep.Namespace, dep.Name, topCount, total, 100*float64(topCount)/float64(total), topZone, stickyZoneImbalanceHoldDuration),
				ReportingInstance: d.Name,
			})
	}
}
