// distributed_csi_lock_guard_ceph.go — W10-11a Rook-Ceph CephCluster health
// observation (CR status.ceph.health == HEALTH_ERR or sustained HEALTH_WARN >=15m,
// plus PromQL ceph_pg_inactive > 0, ceph_osd_utilization > 0.85, and hung CephFS
// MDS clients). Observe-only, clean no-op when CRD/metrics are absent.
// Split out of distributed_csi_lock_guard.go.
package pvc

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

const (
	distCSICephWarnMinAge  = 15 * time.Minute
	distCSICephOSDUtilMax  = 0.85
	distCSICephEventReason = "CephClusterDegraded"

	distCSICephReasonHealthErr             = "health_err"
	distCSICephReasonHealthWarn            = "health_warn"
	distCSICephReasonPGInactive            = "pg_inactive"
	distCSICephReasonOSDNearfull           = "osd_nearfull"
	distCSICephReasonMDSHungClients        = "mds_hung_clients"
	distCSICephReasonMonClockSkew          = "mon_clock_skew"
	distCSICephReasonOSDSlowOps            = "osd_slow_ops"
	distCSICephReasonPGAutoscalerWarn      = "pg_autoscaler_warn"
	distCSICephReasonBlueStoreError        = "bluestore_error"
	distCSICephReasonOSDFlapping           = "osd_flapping"
	distCSICephReasonPGAutoscalerThrash    = "pg_autoscaler_oscillation"
	distCSICephReasonOSDReadLatencyHigh    = "osd_read_latency_high"
	distCSICephReasonPGPeeringBackfill     = "pg_peering_backfill_churn"
	distCSICephReasonMDSTrimLag            = "mds_trim_lag"
	distCSICephOSDFlapMinChanges           = 3.0
	distCSICephPGAutoOscillationMinChanges = 3.0
	distCSICephPGAutoOscillationSweeps     = 3
	distCSICephOSDReadLatencyMaxSeconds    = 0.1
	distCSICephPGChurnMinAge               = 30 * time.Minute
	distCSICephMDSStraysThreshold          = 100000.0
)

var distCSIGVRCephCluster = schema.GroupVersionResource{
	Group:    "ceph.rook.io",
	Version:  "v1",
	Resource: "cephclusters",
}

type cephDegradedFinding struct {
	ns      string
	cluster string
	reason  string
	detail  string
}

func (c *distCSILockGuardCheck) scanCephClusterHealth(
	ctx context.Context,
	sc *probefw.SweepContext,
	pods []corev1.Pod,
	liveFirstSeen map[string]bool,
) bool {
	log := sc.Log
	now := sc.Now
	rep := &sc.Report
	var cephRep probefw.SweepReport
	findings := make(map[string]cephDegradedFinding)
	clusterRefs := make(map[string]corev1.ObjectReference)
	var defaultNS, defaultCluster string

	crScanFailed := false
	hasCephCR := false
	if c.Dyn != nil {
		clusters, err := c.SafeAllUnstructured(ctx, distCSIGVRCephCluster)
		switch {
		case err == nil:
			hasCephCR = len(clusters) > 0
			if len(clusters) == 1 {
				defaultNS = clusters[0].GetNamespace()
				defaultCluster = clusters[0].GetName()
			}
			for i := range clusters {
				cr := &clusters[i]
				if cr.GetDeletionTimestamp() != nil {
					continue
				}
				ns, name := cr.GetNamespace(), cr.GetName()
				clusterRefs[ns+"/"+name] = corev1.ObjectReference{
					APIVersion: distCSIGVRCephCluster.GroupVersion().String(),
					Kind:       "CephCluster",
					Namespace:  ns,
					Name:       name,
					UID:        cr.GetUID(),
				}
				health, _ := k8smeta.NestedString(cr.Object, "status", "ceph", "health")
				switch strings.ToUpper(strings.TrimSpace(health)) {
				case "HEALTH_ERR":
					addCephFinding(findings, ns, name, distCSICephReasonHealthErr,
						fmt.Sprintf("CephCluster %s/%s status.ceph.health=HEALTH_ERR", ns, name))
				case "HEALTH_WARN":
					fsKey := "ceph-warn/" + ns + "/" + name
					liveFirstSeen[fsKey] = true
					if probefw.Persisted(&c.firstSeen, fsKey, now, distCSICephWarnMinAge, log) {
						addCephFinding(findings, ns, name, distCSICephReasonHealthWarn,
							fmt.Sprintf("CephCluster %s/%s status.ceph.health=HEALTH_WARN sustained >=%s",
								ns, name, distCSICephWarnMinAge))
					}
				}
				if hasCephHungMDSDetail(cr.Object) {
					addCephFinding(findings, ns, name, distCSICephReasonMDSHungClients,
						fmt.Sprintf("CephCluster %s/%s reports hung/slow CephFS MDS client health detail", ns, name))
				}
				if hasCephMDSTrimDetail(cr.Object) {
					addCephFinding(findings, ns, name, distCSICephReasonMDSTrimLag,
						fmt.Sprintf("CephCluster %s/%s reports CephFS MDS_TRIM health detail", ns, name))
				}
				for _, r := range cephDeepHealthDetailReasons(cr.Object) {
					addCephFinding(findings, ns, name, r,
						fmt.Sprintf("CephCluster %s/%s status.ceph.details reports %s", ns, name, r))
				}
			}
		case kube.IsCRDAbsent(err) || apierrors.IsForbidden(err):
			// Clean no-op when Rook-Ceph CRD is absent.
		default:
			crScanFailed = true
			rep.InfraErr(fmt.Errorf("list cephclusters: %w", err))
		}
	}

	hasCeph := hasCephCR || crScanFailed || distCSIHasCephPods(pods) || c.hasCephStorageClass(ctx)
	if !hasCeph {
		cephRep.Close(&c.emittedCeph, distCSICephClusterDegradedGauge.DeleteLabelValues)
		return crScanFailed
	}

	sw := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: distCSICephReasonPGInactive, Query: `ceph_pg_inactive > 0`, Optional: true},
			{Name: distCSICephReasonOSDNearfull, Query: `ceph_osd_utilization > 0.85`, Optional: true},
			{Name: distCSICephReasonMDSHungClients, Query: `ceph_mds_slow_requests > 0 or ceph_mds_client_hung > 0 or ceph_health_detail{name=~"MDS_CLIENT.*|MDS_SLOW_REQUEST.*"} > 0`, Optional: true},
			{Name: "ceph_deep_health_detail", Query: `ceph_health_detail{name=~"MON_CLOCK_SKEW|OSD_SLOW_OPS|PG_AUTOSCALER.*|BLUESTORE_.*"} > 0`, Optional: true},
			{Name: distCSICephReasonOSDFlapping, Query: `changes(ceph_osd_up[15m]) >= 3`, Optional: true},
			{Name: distCSICephReasonPGAutoscalerThrash, Query: `changes(ceph_pool_pg_num[1h]) >= 3`, Optional: true},
			{Name: distCSICephReasonOSDReadLatencyHigh, Query: `(rate(ceph_osd_op_r_latency_sum[5m]) / (rate(ceph_osd_op_r_latency_count[5m]) > 0)) > 0.1`, Optional: true},
			{Name: "ceph_osd_stat_nearfull", Query: `(ceph_osd_stat_bytes_used / (ceph_osd_stat_bytes > 0)) >= 0.85`, Optional: true},
			{Name: distCSICephReasonPGPeeringBackfill, Query: `(ceph_pg_peering > 0) or (ceph_pg_backfilling > 0) or (changes(ceph_pg_total[30m]) >= 3)`, Optional: true},
			{Name: distCSICephReasonMDSTrimLag, Query: `(ceph_mds_cache_num_strays > 100000) or (ceph_health_detail{name=~"MDS_TRIM.*"} > 0)`, Optional: true},
		},
	})
	var promPGDegraded, promOSDDegraded, promMDSDegraded bool
	var promDetailDegraded, promFlapDegraded, promPGAutoDegraded, promLatDegraded bool
	var promPGChurnDegraded, promMDSTrimDegraded bool
	hotOSDByCluster := map[string]string{}
	if sw.Skipped() {
		if sw.Degraded() {
			err := sw.Err
			if err == nil {
				err = errors.New("prometheus circuit open")
			}
			rep.InfraErr(err)
			promPGDegraded = true
			promOSDDegraded = true
			promMDSDegraded = true
			promDetailDegraded = true
			promFlapDegraded = true
			promPGAutoDegraded = true
			promLatDegraded = true
			promPGChurnDegraded = true
			promMDSTrimDegraded = true
			log.V(1).Info("Ceph PromQL degraded — carrying active Ceph gauges", "error", err)
		} else {
			log.V(1).Info("Ceph PromQL skipped — prometheus unconfigured")
		}
	} else {
		promPGDegraded = collectCephPromSamples(log, rep, sw.At(0),
			func(s promq.Sample) bool { return s.Value > 0 },
			defaultNS, defaultCluster, distCSICephReasonPGInactive,
			func(ns, cluster string, v float64) string {
				return fmt.Sprintf("CephCluster %s/%s has %.0f inactive PGs", ns, cluster, v)
			}, findings)

		promOSDDegraded = collectCephOSDNearfullSamples(log, rep, sw.At(1), sw.At(7), defaultNS, defaultCluster, findings, hotOSDByCluster)

		promMDSDegraded = collectCephPromSamples(log, rep, sw.At(2),
			func(s promq.Sample) bool { return s.Value > 0 },
			defaultNS, defaultCluster, distCSICephReasonMDSHungClients,
			func(ns, cluster string, v float64) string {
				return fmt.Sprintf("CephCluster %s/%s has hung/slow CephFS MDS clients (value=%.0f)", ns, cluster, v)
			}, findings)

		promDetailDegraded = collectCephHealthDetailPromSamples(log, rep, sw.At(3), defaultNS, defaultCluster, findings)

		promFlapDegraded = collectCephPromSamples(log, rep, sw.At(4),
			func(s promq.Sample) bool { return s.Value >= distCSICephOSDFlapMinChanges },
			defaultNS, defaultCluster, distCSICephReasonOSDFlapping,
			func(ns, cluster string, v float64) string {
				return fmt.Sprintf("CephCluster %s/%s OSD flapping (%.0f state changes in 15m)", ns, cluster, v)
			}, findings)

		promPGAutoDegraded = c.collectCephPGAutoscalerOscillation(log, rep, sw.At(5), defaultNS, defaultCluster, findings)

		promLatDegraded = collectCephPromSamples(log, rep, sw.At(6),
			func(s promq.Sample) bool { return s.Value > distCSICephOSDReadLatencyMaxSeconds },
			defaultNS, defaultCluster, distCSICephReasonOSDReadLatencyHigh,
			func(ns, cluster string, v float64) string {
				return fmt.Sprintf("CephCluster %s/%s OSD read latency %.3fs (>0.1s)", ns, cluster, v)
			}, findings)

		promPGChurnDegraded = c.collectCephPGPeeringBackfillChurn(log, rep, sw.At(8), defaultNS, defaultCluster, now, liveFirstSeen, findings)

		promMDSTrimDegraded = collectCephPromSamples(log, rep, sw.At(9),
			func(s promq.Sample) bool {
				if strings.HasPrefix(strings.ToUpper(s.Label("name")), "MDS_TRIM") {
					return s.Value > 0
				}
				return s.Value > distCSICephMDSStraysThreshold || s.Value > 0
			},
			defaultNS, defaultCluster, distCSICephReasonMDSTrimLag,
			func(ns, cluster string, v float64) string {
				return fmt.Sprintf("CephCluster %s/%s CephFS MDS trim lag (strays/detail=%.0f)", ns, cluster, v)
			}, findings)
	}

	keys := make([]string, 0, len(findings))
	for k := range findings {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, k := range keys {
		f := findings[k]
		cephRep.Flag(distCSICephClusterDegradedGauge, k, []string{f.ns, f.cluster, f.reason})
		rep.Find(f.detail)

		eventNS := f.ns
		if eventNS == "" || eventNS == "-" {
			eventNS = "kube-system"
		}
		ref, ok := clusterRefs[f.ns+"/"+f.cluster]
		if !ok {
			ref = corev1.ObjectReference{
				APIVersion: distCSIGVRCephCluster.GroupVersion().String(),
				Kind:       "CephCluster",
				Namespace:  eventNS,
				Name:       cmp.Or(f.cluster, "ceph"),
			}
		}
		cdKey := "distcsi.ceph." + f.ns + "." + f.cluster + "." + f.reason
		probefw.EmitWarningDeduped(ctx, c.CS, log, sc.Check.EventCooldown(), cdKey, distCSIEventCooldown, now, k8sevents.WarningEvent{
			Namespace:         eventNS,
			Regarding:         ref,
			Reason:            distCSICephEventReason,
			Note:              f.detail,
			ReportingInstance: cmp.Or(c.Name, CheckNameDistributedCSILockGuard),
		})
		switch f.reason {
		case distCSICephReasonOSDNearfull, distCSICephReasonPGPeeringBackfill, distCSICephReasonPGAutoscalerThrash, distCSICephReasonMDSTrimLag:
			hint := "Observe-only Rook-Ceph storage health guard; inspect Ceph cluster status, OSD balance/reweight, PG autoscaler, or CephFS MDS trim queue."
			if f.reason == distCSICephReasonOSDNearfull {
				if osdID := hotOSDByCluster[f.ns+"/"+f.cluster]; osdID != "" {
					hint = fmt.Sprintf("Hot OSD %s >=85%% utilization; run `ceph osd df`, check balancer/CRUSH weights, or add OSD capacity before nearfull/backfillfull locks writes.", osdID)
				}
			}
			heal.ResolvePolicy(ctx, c.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameDistributedCSILockGuard,
				Severity:          "warning",
				GuardrailReason:   "ceph_" + f.reason,
				TargetKind:        "CephCluster",
				TargetNamespace:   f.ns,
				TargetName:        f.cluster,
				EvidenceSummary:   f.detail,
				ManualRunbookHint: hint,
			})
		}
	}

	if crScanFailed || promPGDegraded || promOSDDegraded || promMDSDegraded ||
		promDetailDegraded || promFlapDegraded || promPGAutoDegraded || promLatDegraded ||
		promPGChurnDegraded || promMDSTrimDegraded {
		cephRep.CarryLedgerTo(&c.emittedCeph, "ceph telemetry unavailable", rep, func(key string, lv []string) bool {
			if _, fresh := findings[key]; fresh || len(lv) < 3 {
				return false
			}
			switch lv[2] {
			case distCSICephReasonHealthErr, distCSICephReasonHealthWarn:
				return crScanFailed
			case distCSICephReasonPGInactive:
				return promPGDegraded
			case distCSICephReasonOSDNearfull:
				return promOSDDegraded
			case distCSICephReasonMDSHungClients:
				return crScanFailed || promMDSDegraded
			case distCSICephReasonMDSTrimLag:
				return crScanFailed || promMDSTrimDegraded
			case distCSICephReasonMonClockSkew, distCSICephReasonOSDSlowOps,
				distCSICephReasonPGAutoscalerWarn, distCSICephReasonBlueStoreError:
				return crScanFailed || promDetailDegraded
			case distCSICephReasonOSDFlapping:
				return promFlapDegraded
			case distCSICephReasonPGAutoscalerThrash:
				return promPGAutoDegraded
			case distCSICephReasonPGPeeringBackfill:
				return promPGChurnDegraded
			case distCSICephReasonOSDReadLatencyHigh:
				return promLatDegraded
			default:
				return false
			}
		})
	}

	cephRep.Close(&c.emittedCeph, distCSICephClusterDegradedGauge.DeleteLabelValues)
	return crScanFailed || promPGChurnDegraded
}

func addCephFinding(findings map[string]cephDegradedFinding, ns, cluster, reason, detail string) {
	k := ns + "/" + cluster + "/" + reason
	if _, exists := findings[k]; !exists {
		findings[k] = cephDegradedFinding{ns: ns, cluster: cluster, reason: reason, detail: detail}
	}
}

func hasCephHungMDSDetail(obj map[string]any) bool {
	details, found := k8smeta.NestedMap(obj, "status", "ceph", "details")
	if !found {
		return false
	}
	for code := range details {
		upper := strings.ToUpper(code)
		if strings.HasPrefix(upper, "MDS_CLIENT") ||
			strings.HasPrefix(upper, "MDS_SLOW_REQUEST") ||
			strings.HasPrefix(upper, "MDS_HEALTH_CLIENT") {
			return true
		}
	}
	return false
}

func cephDeepHealthDetailReason(code string) string {
	upper := strings.ToUpper(strings.TrimSpace(code))
	switch {
	case upper == "MON_CLOCK_SKEW":
		return distCSICephReasonMonClockSkew
	case upper == "OSD_SLOW_OPS":
		return distCSICephReasonOSDSlowOps
	case strings.HasPrefix(upper, "PG_AUTOSCALER"):
		return distCSICephReasonPGAutoscalerWarn
	case strings.HasPrefix(upper, "BLUESTORE_"):
		return distCSICephReasonBlueStoreError
	default:
		return ""
	}
}

func cephDeepHealthDetailReasons(obj map[string]any) []string {
	details, found := k8smeta.NestedMap(obj, "status", "ceph", "details")
	if !found {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for code := range details {
		if r := cephDeepHealthDetailReason(code); r != "" && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out
}

func hasCephMDSTrimDetail(obj map[string]any) bool {
	details, found := k8smeta.NestedMap(obj, "status", "ceph", "details")
	if !found {
		return false
	}
	for code := range details {
		if strings.HasPrefix(strings.ToUpper(code), "MDS_TRIM") {
			return true
		}
	}
	return false
}

func collectCephOSDNearfullSamples(
	log logr.Logger,
	rep *probefw.SweepReport,
	utilRes probefw.PromQueryResult,
	statRes probefw.PromQueryResult,
	defaultNS, defaultCluster string,
	findings map[string]cephDegradedFinding,
	hotOSDByCluster map[string]string,
) bool {
	degraded := false
	if utilRes.Err != nil {
		rep.InfraErr(fmt.Errorf("ceph %s PromQL: %w", distCSICephReasonOSDNearfull, utilRes.Err))
		log.Info("WARN: Ceph OSD utilization PromQL query failed — signal inconclusive", "error", utilRes.Err)
		degraded = true
	}
	if statRes.Err != nil {
		rep.InfraErr(fmt.Errorf("ceph osd_stat_nearfull PromQL: %w", statRes.Err))
		log.Info("WARN: Ceph per-OSD stat nearfull PromQL query failed — signal inconclusive", "error", statRes.Err)
		degraded = true
	}
	type hotOSD struct {
		ns, cluster string
		osdID       string
		val         float64
	}
	maxByCluster := make(map[string]hotOSD)
	ingest := func(samples []promq.Sample, inclusive bool) {
		for _, s := range samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
				continue
			}
			if inclusive {
				if s.Value < distCSICephOSDUtilMax {
					continue
				}
			} else if s.Value <= distCSICephOSDUtilMax {
				continue
			}
			ns := cmp.Or(s.Namespace(), defaultNS, "rook-ceph")
			cluster := cmp.Or(s.Label("ceph_cluster", "rook_cluster", "cluster"), defaultCluster, "rook-ceph")
			osdID := s.Label("ceph_daemon", "osd", "osd_id", "daemon")
			k := ns + "/" + cluster
			if cur, ok := maxByCluster[k]; !ok || s.Value > cur.val || (s.Value == cur.val && cur.osdID == "" && osdID != "") {
				maxByCluster[k] = hotOSD{ns: ns, cluster: cluster, osdID: osdID, val: s.Value}
			}
		}
	}
	if utilRes.Err == nil {
		ingest(utilRes.Samples, false)
	}
	if statRes.Err == nil {
		ingest(statRes.Samples, true)
	}
	for k, entry := range maxByCluster {
		if entry.osdID != "" {
			hotOSDByCluster[k] = entry.osdID
			addCephFinding(findings, entry.ns, entry.cluster, distCSICephReasonOSDNearfull,
				fmt.Sprintf("CephCluster %s/%s hot OSD %s nearfull utilization %.1f%% (>=85%%)",
					entry.ns, entry.cluster, entry.osdID, entry.val*100))
		} else {
			addCephFinding(findings, entry.ns, entry.cluster, distCSICephReasonOSDNearfull,
				fmt.Sprintf("CephCluster %s/%s OSD utilization %.1f%% (>=85%%)",
					entry.ns, entry.cluster, entry.val*100))
		}
	}
	return degraded
}

func (c *distCSILockGuardCheck) collectCephPGPeeringBackfillChurn(
	log logr.Logger,
	rep *probefw.SweepReport,
	res probefw.PromQueryResult,
	defaultNS, defaultCluster string,
	now time.Time,
	liveFirstSeen map[string]bool,
	findings map[string]cephDegradedFinding,
) bool {
	if res.Err != nil {
		rep.InfraErr(fmt.Errorf("ceph %s PromQL: %w", distCSICephReasonPGPeeringBackfill, res.Err))
		log.Info("WARN: Ceph PG peering/backfill PromQL query failed — signal inconclusive", "error", res.Err)
		return true
	}
	active := map[string]struct {
		ns, cluster string
		val         float64
	}{}
	for _, s := range res.Samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
			continue
		}
		ns := cmp.Or(s.Namespace(), defaultNS, "rook-ceph")
		cluster := cmp.Or(s.Label("ceph_cluster", "rook_cluster", "cluster"), defaultCluster, "rook-ceph")
		k := ns + "/" + cluster
		if cur, ok := active[k]; !ok || s.Value > cur.val {
			active[k] = struct {
				ns, cluster string
				val         float64
			}{ns: ns, cluster: cluster, val: s.Value}
		}
	}
	for k, entry := range active {
		fsKey := "ceph-pg-churn/" + k
		liveFirstSeen[fsKey] = true
		if probefw.Persisted(&c.firstSeen, fsKey, now, distCSICephPGChurnMinAge, log) {
			addCephFinding(findings, entry.ns, entry.cluster, distCSICephReasonPGPeeringBackfill,
				fmt.Sprintf("CephCluster %s/%s PG peering/backfill/pg_total churn sustained >=%s (value=%.0f)",
					entry.ns, entry.cluster, distCSICephPGChurnMinAge, entry.val))
		}
	}
	return false
}

func collectCephHealthDetailPromSamples(
	log logr.Logger,
	rep *probefw.SweepReport,
	res probefw.PromQueryResult,
	defaultNS, defaultCluster string,
	findings map[string]cephDegradedFinding,
) bool {
	if res.Err != nil {
		rep.InfraErr(fmt.Errorf("ceph deep_health_detail PromQL: %w", res.Err))
		log.Info("WARN: Ceph health_detail PromQL query failed — signal inconclusive", "error", res.Err)
		return true
	}
	for _, s := range res.Samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
			continue
		}
		code := s.Label("name")
		reason := cephDeepHealthDetailReason(code)
		if reason == "" {
			continue
		}
		ns := cmp.Or(s.Namespace(), defaultNS, "rook-ceph")
		cluster := cmp.Or(s.Label("ceph_cluster", "rook_cluster", "cluster"), defaultCluster, "rook-ceph")
		addCephFinding(findings, ns, cluster, reason,
			fmt.Sprintf("CephCluster %s/%s health_detail %s active", ns, cluster, code))
	}
	return false
}

func (c *distCSILockGuardCheck) collectCephPGAutoscalerOscillation(
	log logr.Logger,
	rep *probefw.SweepReport,
	res probefw.PromQueryResult,
	defaultNS, defaultCluster string,
	findings map[string]cephDegradedFinding,
) bool {
	if res.Err != nil {
		rep.InfraErr(fmt.Errorf("ceph pg_autoscaler_oscillation PromQL: %w", res.Err))
		log.Info("WARN: Ceph PG autoscaler PromQL query failed — signal inconclusive", "error", res.Err)
		return true
	}
	if c.cephPGAutoStreak == nil {
		c.cephPGAutoStreak = make(map[string]int)
	}
	active := make(map[string]bool)
	for _, s := range res.Samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < distCSICephPGAutoOscillationMinChanges {
			continue
		}
		ns := cmp.Or(s.Namespace(), defaultNS, "rook-ceph")
		cluster := cmp.Or(s.Label("ceph_cluster", "rook_cluster", "cluster"), defaultCluster, "rook-ceph")
		k := ns + "/" + cluster
		if active[k] {
			continue
		}
		active[k] = true
		c.cephPGAutoStreak[k]++
		if c.cephPGAutoStreak[k] >= distCSICephPGAutoOscillationSweeps {
			addCephFinding(findings, ns, cluster, distCSICephReasonPGAutoscalerThrash,
				fmt.Sprintf("CephCluster %s/%s PG autoscaler oscillating across %d consecutive sweeps (changes(ceph_pool_pg_num[1h])=%.0f)",
					ns, cluster, c.cephPGAutoStreak[k], s.Value))
		}
	}
	for k := range c.cephPGAutoStreak {
		if !active[k] {
			delete(c.cephPGAutoStreak, k)
		}
	}
	return false
}

func collectCephPromSamples(
	log logr.Logger,
	rep *probefw.SweepReport,
	res probefw.PromQueryResult,
	match func(promq.Sample) bool,
	defaultNS, defaultCluster, reason string,
	detailFn func(ns, cluster string, val float64) string,
	findings map[string]cephDegradedFinding,
) bool {
	if res.Err != nil {
		rep.InfraErr(fmt.Errorf("ceph %s PromQL: %w", reason, res.Err))
		log.Info("WARN: Ceph PromQL query failed — signal inconclusive",
			"reason", reason, "error", res.Err)
		return true
	}
	maxByCluster := make(map[string]struct {
		ns, cluster string
		val         float64
	})
	for _, s := range res.Samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || !match(s) {
			continue
		}
		ns := cmp.Or(s.Namespace(), defaultNS, "rook-ceph")
		cluster := cmp.Or(s.Label("ceph_cluster", "rook_cluster", "cluster"), defaultCluster, "rook-ceph")
		k := ns + "/" + cluster
		if cur, ok := maxByCluster[k]; !ok || s.Value > cur.val {
			maxByCluster[k] = struct {
				ns, cluster string
				val         float64
			}{ns: ns, cluster: cluster, val: s.Value}
		}
	}
	for _, entry := range maxByCluster {
		addCephFinding(findings, entry.ns, entry.cluster, reason, detailFn(entry.ns, entry.cluster, entry.val))
	}
	return false
}

func distCSIHasCephPods(pods []corev1.Pod) bool {
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		if p.Namespace == "rook-ceph" || p.Namespace == "ceph-csi" {
			return true
		}
		low := strings.ToLower(p.Name)
		if strings.HasPrefix(low, "rook-ceph-") ||
			strings.HasPrefix(low, "csi-rbdplugin") ||
			strings.HasPrefix(low, "csi-cephfsplugin") {
			return true
		}
	}
	return false
}

func (c *distCSILockGuardCheck) hasCephStorageClass(ctx context.Context) bool {
	scs, err := c.AllStorageClasses(ctx)
	if err != nil {
		return false
	}
	for i := range scs {
		prov := strings.ToLower(scs[i].Provisioner)
		if strings.Contains(prov, "ceph") || strings.Contains(prov, "rbd.csi") {
			return true
		}
	}
	return false
}
