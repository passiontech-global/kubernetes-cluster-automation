// pvc_auto_expand.go — health check "pvc-auto-expand": queries Prometheus
// for Bound PVCs with <15% free space sustained >=10m, always emits a
// PVCLowFreeSpace Warning Event + finding, and (when opt-in enabled via
// NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED=true or per-PVC annotation
// passiontech.dev/pvc-auto-expand="true") safely expands
// spec.resources.requests.storage by +25% (min +1Gi), capped at 2x baseline
// (or passiontech.dev/pvc-auto-expand-max), with 6h per-PVC cooldown and
// runaway fill-rate pause protection.
package pvc

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNamePVCAutoExpand is the registry check name for pvc-auto-expand.
	CheckNamePVCAutoExpand = "pvc-auto-expand"

	pvcAutoExpandQuery              = `kubelet_volume_stats_available_bytes / kubelet_volume_stats_capacity_bytes < 0.20`
	pvcAutoExpandMinFreeRatio       = 0.15
	pvcAutoExpandWALMinFreeRatio    = 0.20
	pvcInodeExpandQuery             = `kubelet_volume_stats_inodes_free / kubelet_volume_stats_inodes < 0.10`
	pvcInodeUsedQuery               = `kubelet_volume_stats_inodes_used / kubelet_volume_stats_inodes > 0.85`
	pvcInodesTotalQuery             = `kubelet_volume_stats_inodes`
	pvcInodeMinFreeRatio            = 0.10
	pvcInodeUsedMinRatio            = 0.85
	pvcInodeStagnationMinGrowth     = 1.05
	pvcBurnRateQuery                = `predict_linear(kubelet_volume_stats_available_bytes[6h], 4*3600) < 0`
	pvcCephPoolHeadroomQuery        = `((ceph_pool_avail_bytes / ceph_pool_total_bytes) or (ceph_pool_max_avail / (ceph_pool_max_avail + ceph_pool_bytes_used))) * on(pool_id) group_left(name) ceph_pool_metadata`
	pvcCephPoolRawHeadroomQuery     = `(ceph_pool_avail_bytes / ceph_pool_total_bytes) or (ceph_pool_max_avail / (ceph_pool_max_avail + ceph_pool_bytes_used))`
	pvcCephOSDNearfullQuery         = `((ceph_osd_stat_bytes_used / (ceph_osd_stat_bytes > 0)) >= 0.85) or (ceph_osd_utilization >= 0.85)`
	pvcCephPGStormQuery             = `(ceph_pg_peering > 0) or (ceph_pg_backfilling > 0)`
	pvcOpenEBSPoolHeadroomQuery     = `openebs_pool_free_size / openebs_pool_size`
	pvcPoolMinFreeRatio             = 0.20
	pvcAutoExpandMinDuration        = 10 * time.Minute
	pvcAutoExpandCooldown           = 6 * time.Hour
	pvcAutoExpandEventCooldown      = 30 * time.Minute
	pvcAutoExpandRunawayWindow      = 24 * time.Hour
	pvcAutoExpandRunawayMax         = 2
	pvcAutoExpandMaxExpandsPerSweep = 5
	pvcAutoExpandOneMiB             = int64(1024 * 1024)
	pvcAutoExpandOneGiB             = int64(1024 * 1024 * 1024)
	pvcAutoExpandDefaultCapMult     = int64(2)

	annoPVCAutoExpand         = "passiontech.dev/pvc-auto-expand"
	annoPVCAutoExpandBaseline = "passiontech.dev/pvc-auto-expand-baseline"
	annoPVCAutoExpandMax      = "passiontech.dev/pvc-auto-expand-max"

	pvcLowFreeEventReason         = "PVCLowFreeSpace"
	pvcLowInodesEventReason       = "PVCLowFreeInodes"
	pvcBurnRateEventReason        = "PVCBurnRateHigh"
	pvcPoolHeadroomVetoReason     = "PVCPoolHeadroomLow"
	pvcAutoExpandRunawayReason    = "PVCAutoExpandRunawayPaused"
	pvcAutoExpandCapReason        = "PVCAutoExpandCapReached"
	pvcInodeStagnationEventReason = "PVCInodeExpansionIneffective"
	pvcInodeStagnationReasonLabel = "ext4_inode_stagnation"
	pvcInodeStagnationSettleDelay = 5 * time.Minute
	pvcInodeStagnationMinSweeps   = 2
)

var (
	pvcLowFreeSpaceGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pvc_low_free_space",
		Help: "1 while a PVC has <15% free space sustained for >=10m.",
	}, []string{"namespace", "pvc"})

	pvcLowFreeInodesGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pvc_low_free_inodes",
		Help: "1 while a PVC has <10% free inodes or >85% used inodes sustained for >=10m.",
	}, []string{"namespace", "pvc"})

	pvcBurnRateGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pvc_burn_rate_breach",
		Help: "1 while predict_linear(kubelet_volume_stats_available_bytes[6h], 4*3600) < 0 sustained for >=10m.",
	}, []string{"namespace", "pvc"})

	pvcInodeStagnationGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pvc_inode_stagnation",
		Help: "1 while an inode-triggered PVC expansion completed without growing ext4 inodes (>=5%) or relieving <10% free inodes; further auto-expansions are vetoed.",
	}, []string{"namespace", "pvc", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(pvcLowFreeSpaceGauge, pvcLowFreeInodesGauge, pvcBurnRateGauge, pvcInodeStagnationGauge)
}

type pvcExpandRecord struct {
	windowStart time.Time
	count       int
	paused      bool
}

type pvcInodeExpandBaseline struct {
	uid              types.UID
	preCapacityBytes int64
	preInodesTotal   float64
	expandedAt       time.Time
	resizeSettledAt  time.Time
	stagnateSweeps   int
	stagnated        bool
	escalated        bool
}

type pvcAutoExpandBreach struct {
	ns        string
	name      string
	freeRatio float64
}

type pvcAutoExpandCheck struct {
	*probefw.Deps

	healEnabled bool

	firstSeen           state.FirstSeenLedger
	inodeFirstSeen      state.FirstSeenLedger
	burnFirstSeen       state.FirstSeenLedger
	inodeEmitted        state.GaugeLedger[string]
	burnEmitted         state.GaugeLedger[string]
	inodeStagEmitted    state.GaugeLedger[string]
	expandHistory       map[string]*pvcExpandRecord
	inodeExpandBaseline map[string]*pvcInodeExpandBaseline
}

// NewPVCAutoExpandCheck constructs the pvc-auto-expand check, resolving
// NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED once at construction.
func NewPVCAutoExpandCheck(d *probefw.Deps) probefw.Check {
	c := &pvcAutoExpandCheck{
		Deps:                d,
		healEnabled:         envx.Gate("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", false),
		expandHistory:       map[string]*pvcExpandRecord{},
		inodeExpandBaseline: map[string]*pvcInodeExpandBaseline{},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNamePVCAutoExpand,
		Gauge:     pvcLowFreeSpaceGauge,
		WhyPrefix: "pvc low free space: ",
		Run:       c.run,
	})
}

func (c *pvcAutoExpandCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	c.Deps = sc.Deps
	log := sc.Log
	now := sc.Now
	sc.Check.EventCooldown().PruneExpired(now, pvcAutoExpandEventCooldown)

	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "bytes", Query: pvcAutoExpandQuery, Optional: true},
			{Name: "inodes", Query: pvcInodeExpandQuery, Optional: true},
			{Name: "inodes_used", Query: pvcInodeUsedQuery, Optional: true},
			{Name: "burn_rate", Query: pvcBurnRateQuery, Optional: true},
			{Name: "inodes_total", Query: pvcInodesTotalQuery, Optional: true},
		},
	})
	if sw.Skipped() {
		if sw.Degraded() {
			err := sw.Err
			if err == nil {
				err = errors.New("prometheus circuit open")
			}
			log.V(1).Info("pvc-auto-expand degraded: prometheus unavailable", "error", err)
			return c.carryForwardResult(sc, err)
		}
		log.V(1).Info("pvc-auto-expand skipped: prometheus unconfigured")
		return c.carryForwardResult(sc, nil)
	}

	bytesSamples, bytesErr := sw.At(0).Samples, sw.At(0).Err
	inodeSamples, inodeErr := sw.At(1).Samples, sw.At(1).Err
	inodesUsedSamples, inodesUsedErr := sw.At(2).Samples, sw.At(2).Err
	burnSamples, burnErr := sw.At(3).Samples, sw.At(3).Err
	inodesTotalSamples, inodesTotalErr := sw.At(4).Samples, sw.At(4).Err
	effectiveInodeErr := inodeErr
	if effectiveInodeErr != nil && inodesUsedErr == nil {
		effectiveInodeErr = nil
	}

	if bytesErr != nil && effectiveInodeErr != nil && inodesUsedErr != nil && burnErr != nil {
		err := errors.Join(bytesErr, inodeErr, inodesUsedErr, burnErr)
		log.V(1).Info("pvc-auto-expand skipped: prometheus queries unavailable",
			"bytesError", bytesErr, "inodesError", inodeErr)
		return c.carryForwardResult(sc, err)
	}

	var rawBytesBreaches, inodeBreaches, burnBreaches map[string]pvcAutoExpandBreach
	if bytesErr == nil {
		rawBytesBreaches = parsePVCAutoExpandBreaches(bytesSamples, pvcAutoExpandWALMinFreeRatio)
	}
	if inodeErr == nil {
		inodeBreaches = parsePVCAutoExpandBreaches(inodeSamples, pvcInodeMinFreeRatio)
	}
	if inodesUsedErr == nil {
		usedBreaches := parsePVCAutoExpandUsedBreaches(inodesUsedSamples, pvcInodeUsedMinRatio)
		inodeBreaches = mergePVCBreaches(inodeBreaches, usedBreaches)
	}
	if burnErr == nil {
		burnBreaches = parsePVCBurnRateBreaches(burnSamples)
	}
	var inodesTotalByPVC map[string]float64
	if inodesTotalErr == nil {
		inodesTotalByPVC = parsePVCInodesTotal(inodesTotalSamples)
	}

	var inodeRep, burnRep, inodeStagRep probefw.SweepReport
	if bytesErr == nil && len(rawBytesBreaches) == 0 {
		c.firstSeen.Prune(func(string) bool { return false })
	}
	if effectiveInodeErr == nil && len(inodeBreaches) == 0 {
		c.inodeFirstSeen.Prune(func(string) bool { return false })
	}
	if burnErr == nil && len(burnBreaches) == 0 {
		c.burnFirstSeen.Prune(func(string) bool { return false })
	}
	if len(rawBytesBreaches) == 0 && len(inodeBreaches) == 0 && len(burnBreaches) == 0 && len(c.inodeExpandBaseline) == 0 {
		if bytesErr == nil && effectiveInodeErr == nil && burnErr == nil {
			c.pruneExpandHistory(ctx, now, nil, inodeBreaches)
		}
		if bytesErr != nil {
			log.V(1).Info("pvc-auto-expand bytes query unavailable", "error", bytesErr)
			sc.CarryAsInfra("prometheus bytes unavailable", fmt.Errorf("pvc bytes PromQL: %w", bytesErr))
		}
		if effectiveInodeErr != nil {
			log.V(1).Info("pvc-auto-expand inodes query unavailable", "error", effectiveInodeErr)
			sc.Report.InfraErr(fmt.Errorf("pvc inodes PromQL: %w", effectiveInodeErr))
			inodeRep.CarryLedgerTo(&c.inodeEmitted, "prometheus inodes unavailable", &sc.Report, nil)
		}
		if burnErr != nil {
			log.V(1).Info("pvc-auto-expand burn-rate query unavailable", "error", burnErr)
			sc.Report.InfraErr(fmt.Errorf("pvc burn-rate PromQL: %w", burnErr))
			burnRep.CarryLedgerTo(&c.burnEmitted, "prometheus burn-rate unavailable", &sc.Report, nil)
		}
		inodeRep.Close(&c.inodeEmitted, pvcLowFreeInodesGauge.DeleteLabelValues)
		burnRep.Close(&c.burnEmitted, pvcBurnRateGauge.DeleteLabelValues)
		inodeStagRep.Close(&c.inodeStagEmitted, pvcInodeStagnationGauge.DeleteLabelValues)
		return sc.Finish()
	}

	pvcs, err := c.AllPVCs(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("PVC list skipped (403)", "error", err)
			return c.carryForwardResult(sc, nil)
		}
		return probefw.Result{Infra: fmt.Errorf("list pvcs: %w", err)}
	}
	pvcByKey := make(map[string]*corev1.PersistentVolumeClaim, len(pvcs))
	for i := range pvcs {
		p := &pvcs[i]
		pvcByKey[p.Namespace+"/"+p.Name] = p
	}

	bytesBreaches := filterPVCByteBreaches(rawBytesBreaches, pvcByKey)
	// Reset runaway tracking for recovered/absent/expired PVCs (including paused ones)
	// only when both Prometheus queries succeeded so transient query errors do not
	// wipe runaway pause history (M15).
	if bytesErr == nil && effectiveInodeErr == nil && burnErr == nil {
		c.pruneExpandHistory(ctx, now, bytesBreaches, mergePVCBreaches(inodeBreaches, burnBreaches))
	}
	if bytesErr == nil && len(bytesBreaches) == 0 {
		c.firstSeen.Prune(func(string) bool { return false })
	}

	if len(c.inodeExpandBaseline) > 0 {
		c.evaluateInodeStagnation(ctx, sc, pvcByKey, inodeBreaches, inodesTotalByPVC, effectiveInodeErr == nil, &inodeStagRep, now)
	}

	expandSeen := map[string]bool{}
	inodeTriggered := map[string]bool{}
	nonInodeTriggered := map[string]bool{}
	var expandCandidates []*corev1.PersistentVolumeClaim
	addCandidate := func(pvc *corev1.PersistentVolumeClaim, kind pvcBreachKind) {
		k := pvc.Namespace + "/" + pvc.Name
		if kind == pvcBreachInodes {
			inodeTriggered[k] = true
		} else {
			nonInodeTriggered[k] = true
		}
		if expandSeen[k] {
			return
		}
		expandSeen[k] = true
		expandCandidates = append(expandCandidates, pvc)
	}

	if bytesErr != nil {
		log.V(1).Info("pvc-auto-expand bytes query unavailable", "error", bytesErr)
		sc.CarryAsInfra("prometheus bytes unavailable", fmt.Errorf("pvc bytes PromQL: %w", bytesErr))
	} else {
		c.processBreachSet(ctx, sc, bytesBreaches, pvcByKey, &c.firstSeen,
			pvcLowFreeSpaceGauge, &sc.Report, &sc.Report, addCandidate, pvcBreachSpace)
	}

	if effectiveInodeErr != nil {
		log.V(1).Info("pvc-auto-expand inodes query unavailable", "error", effectiveInodeErr)
		sc.Report.InfraErr(fmt.Errorf("pvc inodes PromQL: %w", effectiveInodeErr))
		inodeRep.CarryLedgerTo(&c.inodeEmitted, "prometheus inodes unavailable", &sc.Report, nil)
	} else {
		c.processBreachSet(ctx, sc, inodeBreaches, pvcByKey, &c.inodeFirstSeen,
			pvcLowFreeInodesGauge, &inodeRep, &sc.Report, addCandidate, pvcBreachInodes)
	}

	if burnErr != nil {
		log.V(1).Info("pvc-auto-expand burn-rate query unavailable", "error", burnErr)
		sc.Report.InfraErr(fmt.Errorf("pvc burn-rate PromQL: %w", burnErr))
		burnRep.CarryLedgerTo(&c.burnEmitted, "prometheus burn-rate unavailable", &sc.Report, nil)
	} else {
		c.processBreachSet(ctx, sc, burnBreaches, pvcByKey, &c.burnFirstSeen,
			pvcBurnRateGauge, &burnRep, &sc.Report, addCandidate, pvcBreachBurnRate)
	}

	if len(expandCandidates) > 0 {
		c.expandCandidates(ctx, sc, expandCandidates, inodeTriggered, nonInodeTriggered, inodesTotalByPVC, now)
	}

	inodeRep.Close(&c.inodeEmitted, pvcLowFreeInodesGauge.DeleteLabelValues)
	burnRep.Close(&c.burnEmitted, pvcBurnRateGauge.DeleteLabelValues)
	inodeStagRep.Close(&c.inodeStagEmitted, pvcInodeStagnationGauge.DeleteLabelValues)
	return sc.Finish()
}

func parsePVCInodesTotal(samples []promq.Sample) map[string]float64 {
	if len(samples) == 0 {
		return nil
	}
	out := make(map[string]float64, len(samples))
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
			continue
		}
		ns := s.Label("namespace", "exported_namespace")
		name := s.Label("persistentvolumeclaim", "pvc")
		if ns == "" || name == "" {
			continue
		}
		k := ns + "/" + name
		if prev, ok := out[k]; !ok || s.Value < prev {
			out[k] = s.Value
		}
	}
	return out
}

func (c *pvcAutoExpandCheck) evaluateInodeStagnation(
	ctx context.Context,
	sc *probefw.SweepContext,
	pvcByKey map[string]*corev1.PersistentVolumeClaim,
	inodeBreaches map[string]pvcAutoExpandBreach,
	inodesTotalByPVC map[string]float64,
	inodeQueryOK bool,
	stagRep *probefw.SweepReport,
	now time.Time,
) {
	keys := make([]string, 0, len(c.inodeExpandBaseline))
	for k := range c.inodeExpandBaseline {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	pol := heal.ResolvePolicy(ctx, c.Policy)
	for _, key := range keys {
		base := c.inodeExpandBaseline[key]
		pvc := pvcByKey[key]
		if pvc == nil || pvc.DeletionTimestamp != nil || (base.uid != "" && pvc.UID != base.uid) {
			delete(c.inodeExpandBaseline, key)
			continue
		}
		curInodes, hasCurInodes := inodesTotalByPVC[key]
		// Clear stagnation tracking once inode pressure resolves (e.g. files pruned)
		// or total inodes grew by >=5% (delayed kubelet/Prometheus stats caught up).
		if inodeQueryOK {
			_, stillInodeBreach := inodeBreaches[key]
			inodesGrew := base.preInodesTotal > 0 && hasCurInodes && curInodes >= base.preInodesTotal*pvcInodeStagnationMinGrowth
			if !stillInodeBreach || inodesGrew {
				delete(c.inodeExpandBaseline, key)
				continue
			}
		}
		if !base.stagnated {
			if pvcHasActiveResizeCondition(pvc) {
				continue
			}
			_, curCap, sizeOK := pvcCurrentStorage(pvc)
			if !sizeOK || curCap.Value() <= base.preCapacityBytes {
				continue
			}
			// Record when capacity growth was first observed and wait for the
			// post-resize settle window (5m) before counting stagnation sweeps
			// so kubelet/Prometheus volume stats lag never causes a false latch.
			if base.resizeSettledAt.IsZero() {
				base.resizeSettledAt = now
			}
			if now.Sub(base.resizeSettledAt) < pvcInodeStagnationSettleDelay ||
				now.Sub(base.expandedAt) < pvcInodeStagnationSettleDelay {
				continue
			}
			// Expansion settled (status.capacity grew >= 5m ago): inspect post-expansion
			// inode growth and free-inode ratio across >= 2 sweeps before latching.
			lowInodeGrowth := base.preInodesTotal > 0 && hasCurInodes && curInodes < base.preInodesTotal*pvcInodeStagnationMinGrowth
			stillLowFree := false
			if inodeQueryOK {
				if b, ok := inodeBreaches[key]; ok && b.freeRatio < pvcInodeMinFreeRatio {
					stillLowFree = true
				}
			}
			if lowInodeGrowth || stillLowFree {
				base.stagnateSweeps++
				if base.stagnateSweeps < pvcInodeStagnationMinSweeps {
					continue
				}
				base.stagnated = true
			} else if inodeQueryOK && (base.preInodesTotal == 0 || hasCurInodes) {
				// Expansion succeeded in growing inodes and relieving inode pressure.
				delete(c.inodeExpandBaseline, key)
				continue
			} else {
				continue
			}
		}

		// Stagnated: emit gauge, finding, PVCInodeExpansionIneffective Warning Event,
		// and a single deduped Escalate per stagnation latch.
		_, curCap, _ := pvcCurrentStorage(pvc)
		msg := fmt.Sprintf("PVC %s classified as %s: capacity grew %dB -> %dB after inode-triggered expansion yet inodes stagnated (pre=%.0f cur=%.0f); vetoing further inode-triggered auto-expansions",
			key, pvcInodeStagnationReasonLabel, base.preCapacityBytes, curCap.Value(), base.preInodesTotal, curInodes)
		stagRep.Flag(pvcInodeStagnationGauge, key+"/"+pvcInodeStagnationReasonLabel,
			[]string{pvc.Namespace, pvc.Name, pvcInodeStagnationReasonLabel})
		sc.Report.Find(msg)
		c.emitPausedEvent(ctx, sc, pvc, pvcInodeStagnationEventReason, msg, now)
		if !base.escalated {
			base.escalated = true
			pol.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNamePVCAutoExpand,
				Severity:          "warning",
				GuardrailReason:   pvcInodeStagnationReasonLabel,
				TargetKind:        "PersistentVolumeClaim",
				TargetNamespace:   pvc.Namespace,
				TargetName:        pvc.Name,
				EvidenceSummary:   msg,
				ManualRunbookHint: fmt.Sprintf("PVC %s/%s likely uses ext4 with fixed/small bytes-per-inode ratio; further storage expansion will not relieve inode exhaustion — migrate data to a volume formatted with higher inode density (mkfs.ext4 -i / xfs) or prune small files.", pvc.Namespace, pvc.Name),
			})
		}
	}
}

func parsePVCAutoExpandBreaches(samples []promq.Sample, threshold float64) map[string]pvcAutoExpandBreach {
	breachMap := map[string]pvcAutoExpandBreach{}
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) ||
			s.Value < 0 || s.Value >= threshold {
			continue
		}
		ns := s.Label("namespace", "exported_namespace")
		name := s.Label("persistentvolumeclaim", "pvc")
		if ns == "" || name == "" {
			continue
		}
		key := ns + "/" + name
		if prev, ok := breachMap[key]; !ok || s.Value < prev.freeRatio {
			breachMap[key] = pvcAutoExpandBreach{
				ns:        ns,
				name:      name,
				freeRatio: s.Value,
			}
		}
	}
	return breachMap
}

func parsePVCAutoExpandUsedBreaches(samples []promq.Sample, minUsedRatio float64) map[string]pvcAutoExpandBreach {
	breachMap := map[string]pvcAutoExpandBreach{}
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) ||
			s.Value <= minUsedRatio || s.Value > 1.0 {
			continue
		}
		ns := s.Label("namespace", "exported_namespace")
		name := s.Label("persistentvolumeclaim", "pvc")
		if ns == "" || name == "" {
			continue
		}
		freeRatio := 1.0 - s.Value
		key := ns + "/" + name
		if prev, ok := breachMap[key]; !ok || freeRatio < prev.freeRatio {
			breachMap[key] = pvcAutoExpandBreach{
				ns:        ns,
				name:      name,
				freeRatio: freeRatio,
			}
		}
	}
	return breachMap
}

func parsePVCBurnRateBreaches(samples []promq.Sample) map[string]pvcAutoExpandBreach {
	breachMap := map[string]pvcAutoExpandBreach{}
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value >= 0 {
			continue
		}
		ns := s.Label("namespace", "exported_namespace")
		name := s.Label("persistentvolumeclaim", "pvc")
		if ns == "" || name == "" {
			continue
		}
		key := ns + "/" + name
		if prev, ok := breachMap[key]; !ok || s.Value < prev.freeRatio {
			breachMap[key] = pvcAutoExpandBreach{
				ns:        ns,
				name:      name,
				freeRatio: s.Value,
			}
		}
	}
	return breachMap
}

func mergePVCBreaches(a, b map[string]pvcAutoExpandBreach) map[string]pvcAutoExpandBreach {
	if len(b) == 0 {
		return a
	}
	out := make(map[string]pvcAutoExpandBreach, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		if prev, ok := out[k]; !ok || v.freeRatio < prev.freeRatio {
			out[k] = v
		}
	}
	return out
}

type pvcBreachKind uint8

const (
	pvcBreachSpace pvcBreachKind = iota
	pvcBreachInodes
	pvcBreachBurnRate
)

func (c *pvcAutoExpandCheck) processBreachSet(
	ctx context.Context,
	sc *probefw.SweepContext,
	breachMap map[string]pvcAutoExpandBreach,
	pvcByKey map[string]*corev1.PersistentVolumeClaim,
	ledger *state.FirstSeenLedger,
	gauge *prometheus.GaugeVec,
	rep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	addCandidate func(*corev1.PersistentVolumeClaim, pvcBreachKind),
	kind pvcBreachKind,
) {
	log := sc.Log
	now := sc.Now
	keys := make([]string, 0, len(breachMap))
	for k := range breachMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	liveFirstSeen := map[string]bool{}
	for _, key := range keys {
		b := breachMap[key]
		pvc := pvcByKey[key]
		if pvc == nil || pvc.DeletionTimestamp != nil || pvc.Status.Phase != corev1.ClaimBound {
			continue
		}
		liveFirstSeen[key] = true
		if !probefw.Persisted(ledger, key, now, pvcAutoExpandMinDuration, log) {
			continue
		}

		rep.Flag(gauge, key, []string{b.ns, b.name})
		switch kind {
		case pvcBreachInodes:
			summaryRep.Find(fmt.Sprintf("%s (inodes_free=%.1f%%)", key, b.freeRatio*100))
			c.emitLowInodesEvent(ctx, sc, pvc, b, now)
		case pvcBreachBurnRate:
			summaryRep.Find(fmt.Sprintf("%s (burn_rate_4h=%.0fB)", key, b.freeRatio))
			c.emitBurnRateEvent(ctx, sc, pvc, b, now)
		default:
			summaryRep.Find(fmt.Sprintf("%s (free=%.1f%%)", key, b.freeRatio*100))
			c.emitLowFreeEvent(ctx, sc, pvc, b, now)
		}
		if c.isAutoExpandEligible(ctx, pvc) {
			addCandidate(pvc, kind)
		}
	}
	ledger.Prune(func(k string) bool { return liveFirstSeen[k] })
}

func (c *pvcAutoExpandCheck) carryForwardResult(sc *probefw.SweepContext, infraErr error) probefw.Result {
	var inodeRep, burnRep, inodeStagRep probefw.SweepReport
	if infraErr != nil {
		sc.CarryAsInfra("prometheus/pvc unavailable", infraErr)
	} else {
		sc.CarryLedger("prometheus/pvc unavailable")
	}
	inodeRep.CarryLedgerTo(&c.inodeEmitted, "prometheus/pvc unavailable", &sc.Report, nil)
	burnRep.CarryLedgerTo(&c.burnEmitted, "prometheus/pvc unavailable", &sc.Report, nil)
	inodeStagRep.CarryLedgerTo(&c.inodeStagEmitted, "prometheus/pvc unavailable", &sc.Report, nil)
	inodeRep.Close(&c.inodeEmitted, pvcLowFreeInodesGauge.DeleteLabelValues)
	burnRep.Close(&c.burnEmitted, pvcBurnRateGauge.DeleteLabelValues)
	inodeStagRep.Close(&c.inodeStagEmitted, pvcInodeStagnationGauge.DeleteLabelValues)
	return sc.Finish()
}

func (c *pvcAutoExpandCheck) isAutoExpandEligible(ctx context.Context, pvc *corev1.PersistentVolumeClaim) bool {
	val := strings.TrimSpace(kube.EffectiveAnno(ctx, pvc, annoPVCAutoExpand))
	if strings.EqualFold(val, "false") {
		return false
	}
	if strings.EqualFold(val, "true") {
		return true
	}
	return c.healEnabled
}

func filterPVCByteBreaches(raw map[string]pvcAutoExpandBreach, pvcByKey map[string]*corev1.PersistentVolumeClaim) map[string]pvcAutoExpandBreach {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]pvcAutoExpandBreach, len(raw))
	for k, b := range raw {
		pvc := pvcByKey[k]
		if pvc == nil {
			continue
		}
		limit := pvcAutoExpandMinFreeRatio
		if pvcIsPostgresWAL(pvc) {
			limit = pvcAutoExpandWALMinFreeRatio
		}
		if b.freeRatio < limit {
			out[k] = b
		}
	}
	return out
}

func pvcIsPostgresWAL(pvc *corev1.PersistentVolumeClaim) bool {
	if pvc == nil {
		return false
	}
	if strings.EqualFold(pvc.Labels["cnpg.io/pvcRole"], "PG_WAL") ||
		strings.EqualFold(pvc.Labels["k8s.enterprisedb.io/pvcRole"], "PG_WAL") ||
		strings.EqualFold(pvc.Labels["role"], "pg_wal") {
		return true
	}
	hasPGCluster := pvc.Labels["cnpg.io/cluster"] != "" ||
		pvc.Labels["postgresql.cnpg.io/cluster"] != "" ||
		pvc.Labels["postgres-operator.crunchydata.com/cluster"] != "" ||
		pvc.Labels["pgv2.percona.com/cluster"] != "" ||
		pvc.Labels["everest.percona.com/cluster"] != ""
	lowerName := strings.ToLower(pvc.Name)
	if hasPGCluster && (strings.HasSuffix(lowerName, "-wal") ||
		strings.Contains(lowerName, "-wal-") ||
		strings.Contains(lowerName, "pg-wal") ||
		strings.Contains(lowerName, "pg_wal") ||
		strings.Contains(lowerName, "pgwal")) {
		return true
	}
	return strings.HasSuffix(lowerName, "-pg-wal") ||
		strings.HasSuffix(lowerName, "-pgwal") ||
		strings.HasSuffix(lowerName, "-wal")
}

func (c *pvcAutoExpandCheck) emitLowFreeEvent(
	ctx context.Context,
	sc *probefw.SweepContext,
	pvc *corev1.PersistentVolumeClaim,
	b pvcAutoExpandBreach,
	now time.Time,
) {
	thresholdPct := pvcAutoExpandMinFreeRatio * 100
	if pvcIsPostgresWAL(pvc) {
		thresholdPct = pvcAutoExpandWALMinFreeRatio * 100
	}
	cdKey := "lowspace." + b.ns + "." + b.name
	note := fmt.Sprintf("PVC %s/%s has %.1f%% free space (<%.0f%%) sustained >=%s",
		b.ns, b.name, b.freeRatio*100, thresholdPct, pvcAutoExpandMinDuration)
	probefw.EmitWarningDeduped(ctx, c.CS, sc.Log, sc.Check.EventCooldown(), cdKey, pvcAutoExpandEventCooldown, now, k8sevents.WarningEvent{
		Namespace: b.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "PersistentVolumeClaim",
			Namespace:  b.ns,
			Name:       b.name,
			UID:        pvc.UID,
		},
		Reason:            pvcLowFreeEventReason,
		Note:              note,
		ReportingInstance: c.Name,
	})
}

func (c *pvcAutoExpandCheck) emitLowInodesEvent(
	ctx context.Context,
	sc *probefw.SweepContext,
	pvc *corev1.PersistentVolumeClaim,
	b pvcAutoExpandBreach,
	now time.Time,
) {
	cdKey := "lowinodes." + b.ns + "." + b.name
	note := fmt.Sprintf("PVC %s/%s has %.1f%% free inodes (<10%%) sustained >=%s",
		b.ns, b.name, b.freeRatio*100, pvcAutoExpandMinDuration)
	probefw.EmitWarningDeduped(ctx, c.CS, sc.Log, sc.Check.EventCooldown(), cdKey, pvcAutoExpandEventCooldown, now, k8sevents.WarningEvent{
		Namespace: b.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "PersistentVolumeClaim",
			Namespace:  b.ns,
			Name:       b.name,
			UID:        pvc.UID,
		},
		Reason:            pvcLowInodesEventReason,
		Note:              note,
		ReportingInstance: c.Name,
	})
}

func (c *pvcAutoExpandCheck) emitBurnRateEvent(
	ctx context.Context,
	sc *probefw.SweepContext,
	pvc *corev1.PersistentVolumeClaim,
	b pvcAutoExpandBreach,
	now time.Time,
) {
	cdKey := "burnrate." + b.ns + "." + b.name
	note := fmt.Sprintf("PVC %s/%s predict_linear 4h projected available bytes < 0 (%.0fB) sustained >=%s",
		b.ns, b.name, b.freeRatio, pvcAutoExpandMinDuration)
	probefw.EmitWarningDeduped(ctx, c.CS, sc.Log, sc.Check.EventCooldown(), cdKey, pvcAutoExpandEventCooldown, now, k8sevents.WarningEvent{
		Namespace: b.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "PersistentVolumeClaim",
			Namespace:  b.ns,
			Name:       b.name,
			UID:        pvc.UID,
		},
		Reason:            pvcBurnRateEventReason,
		Note:              note,
		ReportingInstance: c.Name,
	})
}

func (c *pvcAutoExpandCheck) emitPausedEvent(
	ctx context.Context,
	sc *probefw.SweepContext,
	pvc *corev1.PersistentVolumeClaim,
	reason string,
	note string,
	now time.Time,
) {
	cdKey := "pvc-expand-pause." + reason + "." + pvc.Namespace + "." + pvc.Name
	probefw.EmitWarningDeduped(ctx, c.CS, sc.Log, sc.Check.EventCooldown(), cdKey, pvcAutoExpandEventCooldown, now, k8sevents.WarningEvent{
		Namespace: pvc.Namespace,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "PersistentVolumeClaim",
			Namespace:  pvc.Namespace,
			Name:       pvc.Name,
			UID:        pvc.UID,
		},
		Reason:            reason,
		Note:              note,
		ReportingInstance: c.Name,
	})
}
