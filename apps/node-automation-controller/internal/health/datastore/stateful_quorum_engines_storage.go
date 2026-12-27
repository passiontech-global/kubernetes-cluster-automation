// stateful_quorum_engines_storage.go — Rook-Ceph, Longhorn volume quorum
// evaluators, Autopilot warning, and advisory ConfigMap sync for P07.
package datastore

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func evalCephClusterQuorum(
	ctx context.Context,
	d *probefw.Deps,
	include func(ns string, labels, annos map[string]string) bool,
) ([]statefulClusterStatus, error) {
	items, err := listEngineCRs(ctx, d, statefulQuorumGVRCephCluster)
	if err != nil {
		return nil, err
	}
	var out []statefulClusterStatus
	var promSatReasons map[string][]string
	knownClusters := map[string]bool{}
	nsCount := map[string]int{}
	for i := range items {
		cr := &items[i]
		if cr.GetDeletionTimestamp() != nil {
			continue
		}
		knownClusters[cr.GetNamespace()+"/"+cr.GetName()] = true
		nsCount[cr.GetNamespace()]++
	}
	if len(knownClusters) > 0 {
		promSatReasons = evalCephPromSaturation(ctx, d, knownClusters)
	}
	for i := range items {
		cr := &items[i]
		if cr.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := cr.GetNamespace(), cr.GetName()
		annos := kube.EffectiveAnnos(ctx, cr)
		if !include(ns, cr.GetLabels(), annos) {
			continue
		}

		var reasons []string
		health, _ := k8smeta.NestedString(cr.Object, "status", "ceph", "health")
		upperHealth := strings.ToUpper(strings.TrimSpace(health))
		switch upperHealth {
		case "HEALTH_ERR":
			reasons = append(reasons, "HEALTH_ERR")
		case "HEALTH_WARN":
			if cephHasDegradedDetails(cr.Object) {
				reasons = append(reasons, "HEALTH_WARN_degraded")
			}
		}
		phase, _ := k8smeta.NestedString(cr.Object, "status", "phase")
		if phase != "" && !strings.EqualFold(phase, "Ready") {
			reasons = append(reasons, "phase="+phase)
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Ready"); ok && strings.EqualFold(c.Status, "False") {
			reasons = append(reasons, "Ready=False")
		}
		if c, ok := k8smeta.ConditionOf(cr.Object, "Progressing"); ok && strings.EqualFold(c.Status, "True") {
			reasons = append(reasons, "Progressing=True")
		}
		reasons = append(reasons, promSatReasons[ns+"/"+name]...)
		if nsCount[ns] == 1 {
			reasons = append(reasons, promSatReasons[ns+"/*"]...)
		}
		if len(knownClusters) == 1 {
			reasons = append(reasons, promSatReasons["*/*"]...)
		}

		out = append(out, statefulClusterStatus{
			engine:    "rook-ceph",
			namespace: ns,
			cluster:   name,
			safe:      len(reasons) == 0,
			reason:    strings.Join(reasons, "+"),
		})
	}
	return out, nil
}

func evalCephPromSaturation(ctx context.Context, d *probefw.Deps, knownClusters map[string]bool) map[string][]string {
	sw := probefw.PromSweep(ctx, d, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "ceph_detail", Query: `ceph_health_detail{name=~"MON_CLOCK_SKEW|OSD_SLOW_OPS|OSD_NEARFULL|OSD_FULL|PG_AUTOSCALER.*|BLUESTORE_.*|MDS_TRIM.*"} > 0`, Optional: true},
			{Name: "ceph_osd_flap", Query: `changes(ceph_osd_up[15m]) >= 3`, Optional: true},
			{Name: "ceph_osd_latency", Query: `(rate(ceph_osd_op_r_latency_sum[5m]) / (rate(ceph_osd_op_r_latency_count[5m]) > 0)) > 0.1`, Optional: true},
			{Name: "ceph_osd_nearfull", Query: `((ceph_osd_stat_bytes_used / (ceph_osd_stat_bytes > 0)) >= 0.85) or (ceph_osd_utilization >= 0.85)`, Optional: true},
			{Name: "ceph_pg_churn", Query: `(ceph_pg_peering > 0) or (ceph_pg_backfilling > 0)`, Optional: true},
			{Name: "ceph_mds_trim", Query: `(ceph_mds_cache_num_strays > 100000) or (ceph_health_detail{name=~"MDS_TRIM.*"} > 0)`, Optional: true},
		},
	})
	if sw.Skipped() {
		return nil
	}
	out := map[string][]string{}
	add := func(ns, cephCluster, rawCluster, reason string) {
		// Prefer explicit Ceph cluster labels over bare `cluster` (which
		// Prometheus/VictoriaMetrics commonly stamps with the K8s cluster name,
		// breaking ns/cluster lookups against the CephCluster CR name).
		cluster := cephCluster
		if cluster == "" && rawCluster != "" && ns != "" && knownClusters[ns+"/"+rawCluster] {
			cluster = rawCluster
		}
		key := "*/*"
		switch {
		case ns != "" && cluster != "":
			key = ns + "/" + cluster
		case ns != "":
			key = ns + "/*"
		}
		if !slices.Contains(out[key], reason) {
			out[key] = append(out[key], reason)
		}
	}
	if res := sw.At(0); res.Err == nil {
		for _, s := range res.Samples {
			if !math.IsNaN(s.Value) && !math.IsInf(s.Value, 0) && s.Value > 0 {
				add(s.Namespace(), s.Label("ceph_cluster", "rook_cluster"), s.Label("cluster"), "ceph_detail="+cmp.Or(s.Label("name"), "saturated"))
			}
		}
	}
	if res := sw.At(1); res.Err == nil {
		for _, s := range res.Samples {
			if !math.IsNaN(s.Value) && !math.IsInf(s.Value, 0) && s.Value >= 3 {
				add(s.Namespace(), s.Label("ceph_cluster", "rook_cluster"), s.Label("cluster"), "osd_flapping")
			}
		}
	}
	if res := sw.At(2); res.Err == nil {
		for _, s := range res.Samples {
			if !math.IsNaN(s.Value) && !math.IsInf(s.Value, 0) && s.Value > 0.1 {
				add(s.Namespace(), s.Label("ceph_cluster", "rook_cluster"), s.Label("cluster"), "osd_read_latency_high")
			}
		}
	}
	if res := sw.At(3); res.Err == nil {
		for _, s := range res.Samples {
			if !math.IsNaN(s.Value) && !math.IsInf(s.Value, 0) && s.Value >= 0.85 {
				reason := "osd_nearfull"
				if osdID := s.Label("ceph_daemon", "osd", "osd_id", "daemon"); osdID != "" {
					reason = "osd_nearfull(" + osdID + ")"
				}
				add(s.Namespace(), s.Label("ceph_cluster", "rook_cluster"), s.Label("cluster"), reason)
			}
		}
	}
	if res := sw.At(4); res.Err == nil {
		for _, s := range res.Samples {
			if !math.IsNaN(s.Value) && !math.IsInf(s.Value, 0) && s.Value > 0 {
				add(s.Namespace(), s.Label("ceph_cluster", "rook_cluster"), s.Label("cluster"), "pg_peering_backfill_storm")
			}
		}
	}
	if res := sw.At(5); res.Err == nil {
		for _, s := range res.Samples {
			if !math.IsNaN(s.Value) && !math.IsInf(s.Value, 0) && s.Value > 0 {
				add(s.Namespace(), s.Label("ceph_cluster", "rook_cluster"), s.Label("cluster"), "mds_trim_lag")
			}
		}
	}
	return out
}

func cephHasDegradedDetails(obj map[string]any) bool {
	details, ok := k8smeta.NestedMap(obj, "status", "ceph", "details")
	if !ok {
		return false
	}
	for code := range details {
		u := strings.ToUpper(code)
		if strings.Contains(u, "DEGRADED") ||
			strings.Contains(u, "RECOVER") ||
			strings.Contains(u, "BACKFILL") ||
			strings.Contains(u, "PG_AVAILABILITY") ||
			strings.Contains(u, "PG_NOT_") ||
			strings.HasPrefix(u, "OSD_DOWN") ||
			strings.HasPrefix(u, "OSD_OUT") ||
			strings.HasPrefix(u, "OSD_SLOW_OPS") ||
			strings.HasPrefix(u, "OSD_NEARFULL") ||
			strings.HasPrefix(u, "OSD_FULL") ||
			strings.HasPrefix(u, "MON_DOWN") ||
			u == "MON_CLOCK_SKEW" ||
			strings.HasPrefix(u, "PG_AUTOSCALER") ||
			strings.HasPrefix(u, "BLUESTORE_") ||
			strings.HasPrefix(u, "MDS_") {
			return true
		}
	}
	return false
}

func evalLonghornVolumeQuorum(
	ctx context.Context,
	d *probefw.Deps,
	pods []corev1.Pod,
	now time.Time,
	include func(ns string, labels, annos map[string]string) bool,
) ([]statefulClusterStatus, error) {
	items, err := listEngineCRs(ctx, d, k8smeta.GVRLonghornVolume)
	if err != nil {
		return nil, err
	}
	var out []statefulClusterStatus
	for i := range items {
		v := &items[i]
		if v.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := v.GetNamespace(), v.GetName()
		annos := kube.EffectiveAnnos(ctx, v)
		if !include(ns, v.GetLabels(), annos) {
			continue
		}
		robustness, _ := k8smeta.NestedString(v.Object, "status", "robustness")
		rLower := strings.ToLower(strings.TrimSpace(robustness))
		safe := rLower != "degraded" && rLower != "faulted"
		reason := ""
		if !safe {
			reason = "robustness=" + rLower
		}
		out = append(out, statefulClusterStatus{
			engine:    "longhorn",
			namespace: ns,
			cluster:   name,
			safe:      safe,
			reason:    reason,
		})
	}
	// Wave 19 #8: Longhorn instance-manager recent OOMKilled drain veto.
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		if p.Namespace != "longhorn-system" && p.Labels["longhorn.io/component"] != "instance-manager" {
			continue
		}
		if !strings.HasPrefix(p.Name, "instance-manager-") && p.Labels["longhorn.io/component"] != "instance-manager" {
			continue
		}
		if !include(p.Namespace, p.Labels, p.Annotations) {
			continue
		}
		if longhornPodRecentOOM(p, now, 30*time.Minute) {
			out = append(out, statefulClusterStatus{
				engine:    "longhorn",
				namespace: p.Namespace,
				cluster:   p.Name,
				safe:      false,
				reason:    "instance_manager_oom",
			})
		}
	}
	return out, nil
}

func longhornPodRecentOOM(p *corev1.Pod, now time.Time, window time.Duration) bool {
	for _, cs := range p.Status.ContainerStatuses {
		if cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
			t := cs.State.Terminated.FinishedAt.Time
			if t.IsZero() || now.Sub(t) <= window {
				return true
			}
		}
		if cs.LastTerminationState.Terminated != nil && cs.LastTerminationState.Terminated.Reason == "OOMKilled" {
			t := cs.LastTerminationState.Terminated.FinishedAt.Time
			if t.IsZero() || now.Sub(t) <= window {
				return true
			}
		}
	}
	return false
}

func warnActiveAutopilotDuringDegradedQuorum(
	ctx context.Context,
	sc *probefw.SweepContext,
	reasons []string,
	now time.Time,
) {
	plans, err := listEngineCRs(ctx, sc.Deps, k8smeta.AutopilotPlanGVR)
	if err != nil || len(plans) == 0 {
		return
	}
	for i := range plans {
		pl := &plans[i]
		stateVal, _ := k8smeta.NestedString(pl.Object, "status", "state")
		if stateVal == "Schedulable" || stateVal == "Completed" {
			continue
		}
		note := fmt.Sprintf("k0s Autopilot Plan %s active (%s) while stateful quorum is unsafe: %s",
			pl.GetName(), stateVal, strings.Join(reasons, ", "))
		sc.Log.Info("WARN: active k0s Autopilot Plan during degraded stateful quorum",
			"plan", pl.GetName(), "state", stateVal, "reasons", reasons)
		if sc.Events != nil && sc.Deps.CS != nil {
			sc.Events.Emit(ctx, "autopilot-quorum/"+pl.GetName(), k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("stateful-quorum-autopilot-"+pl.GetName(), pl.GetName(), now),
				Namespace: metav1.NamespaceDefault,
				Reason:    statefulQuorumEventReason,
				Note:      note,
				Regarding: corev1.ObjectReference{
					APIVersion: k8smeta.AutopilotPlanGVR.GroupVersion().String(),
					Kind:       "Plan",
					Name:       pl.GetName(),
					UID:        pl.GetUID(),
				},
				ReportingInstance: sc.Check.CheckName(),
			})
		}
	}
}

func updateAdvisoryQuorumConfigMap(
	ctx context.Context,
	sc *probefw.SweepContext,
	safe bool,
	reasons []string,
	clusterCount int,
	now time.Time,
) {
	if sc.Deps.CS == nil {
		return
	}
	safeStr := "true"
	if !safe {
		safeStr = "false"
	}
	reasonsStr := strings.Join(reasons, "\n")
	desiredData := map[string]string{
		"safe":         safeStr,
		"reasons":      reasonsStr,
		"clusterCount": strconv.Itoa(clusterCount),
		"updatedAt":    now.UTC().Format(time.RFC3339),
	}

	existing, err := sc.Deps.CS.CoreV1().ConfigMaps(statefulQuorumConfigMapNS).Get(
		ctx, statefulQuorumConfigMapName, metav1.GetOptions{})
	if err != nil {
		switch {
		case apierrors.IsForbidden(err):
			sc.Log.Info("WARN: advisory ConfigMap read forbidden (403) — keeping metric verdict",
				"configmap", statefulQuorumConfigMapNS+"/"+statefulQuorumConfigMapName, "error", err)
			return
		case apierrors.IsNotFound(err):
			cm := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: statefulQuorumConfigMapNS,
					Name:      statefulQuorumConfigMapName,
				},
				Data: desiredData,
			}
			_, cerr := heal.CreateObject(ctx, heal.MutationOpts{
				CS:     sc.Deps.CS,
				Obj:    cm,
				Action: "create-stateful-quorum-configmap",
				Now:    now,
				Policy: sc.Deps.Policy,
			}, func(cctx context.Context) error {
				_, e := sc.Deps.CS.CoreV1().ConfigMaps(statefulQuorumConfigMapNS).Create(cctx, cm, metav1.CreateOptions{})
				return e
			})
			if cerr != nil {
				logAdvisoryConfigMapErr(sc.Log, "create", cerr)
			}
			return
		default:
			logAdvisoryConfigMapErr(sc.Log, "get", err)
			return
		}
	}

	if existing.Data["safe"] == safeStr &&
		existing.Data["reasons"] == reasonsStr &&
		existing.Data["clusterCount"] == desiredData["clusterCount"] {
		return
	}

	patchPayload, perr := json.Marshal(map[string]any{
		"data": desiredData,
	})
	if perr != nil {
		return
	}
	_, merr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     sc.Deps.CS,
		Obj:    existing,
		Action: "patch-stateful-quorum-configmap",
		Now:    now,
		Policy: sc.Deps.Policy,
	}, func(pctx context.Context) error {
		_, e := sc.Deps.CS.CoreV1().ConfigMaps(statefulQuorumConfigMapNS).Patch(
			pctx, statefulQuorumConfigMapName, types.MergePatchType, patchPayload, metav1.PatchOptions{})
		return e
	})
	if merr != nil {
		logAdvisoryConfigMapErr(sc.Log, "patch", merr)
	}
}

func logAdvisoryConfigMapErr(log logr.Logger, op string, err error) {
	if apierrors.IsForbidden(err) {
		log.Info("WARN: advisory ConfigMap "+op+" forbidden (403) — keeping metric verdict",
			"configmap", statefulQuorumConfigMapNS+"/"+statefulQuorumConfigMapName, "error", err)
		return
	}
	log.Info("WARN: advisory ConfigMap "+op+" failed (best-effort) — keeping metric verdict",
		"configmap", statefulQuorumConfigMapNS+"/"+statefulQuorumConfigMapName, "error", err)
}
