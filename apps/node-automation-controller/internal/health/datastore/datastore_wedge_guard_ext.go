// datastore_wedge_guard_ext.go — Wave 12B.3 presence-gated Redis/Valkey
// MISCONF (bgsave/aof failure) and ClickHouse Keeper/Readonly-Table
// (ReadonlyReplica / RejectedInserts) detectors inside datastore-wedge-guard.
//
// Strictly presence-gated: PromQL queries only run when matching Redis/Valkey
// or ClickHouse Pods/Services exist in the cluster. Detect-only: emits
// node_automation_datastore_wedge with distinct reasons (bgsave_misconf,
// readonly_replica, rejected_inserts) and cooldown-deduped Warning Events
// (DatastoreRedisBgsaveMisconf, DatastoreClickHouseReadonly).
//
// SYMBOL HYGIENE: every package-private symbol uses the dsWedge* prefix.
package datastore

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	dsWedgeRedisMisconfQuery = `(redis_rdb_last_bgsave_status == 0) or (valkey_rdb_last_bgsave_status == 0) or (redis_aof_last_bgrewrite_status == 0) or (valkey_aof_last_bgrewrite_status == 0)`
	dsWedgeClickHouseQuery   = `(ClickHouseMetrics_ReadonlyReplica > 0) or (rate(ClickHouseProfileEvents_RejectedInserts[5m]) > 0)`

	dsWedgeReasonBgsaveMisconf   = "bgsave_misconf"
	dsWedgeReasonReadonlyReplica = "readonly_replica"
	dsWedgeReasonRejectedInserts = "rejected_inserts"

	dsWedgeEventRedisMisconf       = "DatastoreRedisBgsaveMisconf"
	dsWedgeEventClickHouseReadonly = "DatastoreClickHouseReadonly"
)

func (c *dsWedgeGuardCheck) discoverRedisAndClickHouse(
	ctx context.Context,
	rep *probefw.SweepReport,
) (bool, bool) {
	svcs, svcErr := c.AllServices(ctx)
	pods, podErr := c.AllPods(ctx)

	hasRedis := false
	hasClickHouse := false
	if svcErr == nil {
		for i := range svcs {
			svc := &svcs[i]
			if svc.DeletionTimestamp != nil {
				continue
			}
			if dsWedgeMatchesWorkload(svc.Name, svc.Labels, nil, "redis", "valkey") {
				hasRedis = true
			}
			if dsWedgeMatchesWorkload(svc.Name, svc.Labels, nil, "clickhouse") ||
				svc.Labels["clickhouse.altinity.com/chi"] != "" {
				hasClickHouse = true
			}
		}
	} else if !apierrors.IsForbidden(svcErr) {
		rep.InfraErr(fmt.Errorf("list services: %w", svcErr))
	}

	if podErr == nil {
		for i := range pods {
			pod := &pods[i]
			if pod.DeletionTimestamp != nil {
				continue
			}
			if dsWedgeMatchesWorkload(pod.Name, pod.Labels, pod.Spec.Containers, "redis", "valkey") {
				hasRedis = true
			}
			if dsWedgeMatchesWorkload(pod.Name, pod.Labels, pod.Spec.Containers, "clickhouse") ||
				pod.Labels["clickhouse.altinity.com/chi"] != "" {
				hasClickHouse = true
			}
		}
	} else if !apierrors.IsForbidden(podErr) {
		rep.InfraErr(fmt.Errorf("list pods: %w", podErr))
	}

	if svcErr != nil || podErr != nil {
		carryRedis := !hasRedis
		carryCH := !hasClickHouse
		if carryRedis || carryCH {
			rep.CarryLedgerWhere(&c.emitted, "datastore presence list failed", func(_ string, lv []string) bool {
				return len(lv) > 3 && ((carryRedis && lv[0] == "valkey" && lv[3] == dsWedgeReasonBgsaveMisconf) ||
					(carryCH && lv[0] == "clickhouse"))
			})
		}
	}

	return hasRedis, hasClickHouse
}

func (c *dsWedgeGuardCheck) evalRedisPersistenceAndClickHouse(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	rep *probefw.SweepReport,
	hasRedis bool,
	hasClickHouse bool,
	sw probefw.PromSweepResult,
) {
	if sw.Skipped() || sw.Err != nil {
		rep.CarryLedgerWhere(&c.emitted, "prometheus unavailable", func(_ string, lv []string) bool {
			return len(lv) > 3 && ((hasRedis && lv[0] == "valkey" && lv[3] == dsWedgeReasonBgsaveMisconf) ||
				(hasClickHouse && lv[0] == "clickhouse"))
		})
		if sw.Err != nil && !sw.Unconfigured {
			rep.InfraErr(sw.Err)
		}
		return
	}

	if hasRedis {
		res, ok := sw.ByName("redis")
		if !ok && res.Err == nil {
			res.Err = errors.New("missing prometheus result redis")
		}
		c.recordRedisBgsaveMisconf(ctx, log, now, res, rep)
	}
	if hasClickHouse {
		res, ok := sw.ByName("clickhouse")
		if !ok && res.Err == nil {
			res.Err = errors.New("missing prometheus result clickhouse")
		}
		c.recordClickHouseReadonly(ctx, log, now, res, rep)
	}
}

func (c *dsWedgeGuardCheck) recordRedisBgsaveMisconf(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	res probefw.PromQueryResult,
	rep *probefw.SweepReport,
) {
	if res.Err != nil {
		log.Info("WARN: redis/valkey misconf prom query failed — signal skipped", "error", res.Err)
		rep.InfraErr(res.Err)
		rep.CarryLedgerWhere(&c.emitted, "prometheus redis/valkey misconf query failed", func(_ string, lv []string) bool {
			return len(lv) > 3 && lv[0] == "valkey" && lv[3] == dsWedgeReasonBgsaveMisconf
		})
		return
	}
	seen := map[string]bool{}
	for _, s := range res.Samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value != 0 {
			continue
		}
		ns := cmp.Or(s.Namespace(), "default")
		target := cmp.Or(s.Label("cluster", "service"), s.Pod(), s.Label("instance"), "valkey")
		metricName := s.Metric["__name__"]

		key := "valkey/" + ns + "/" + target + "/" + dsWedgeReasonBgsaveMisconf
		if seen[key] {
			continue
		}
		seen[key] = true
		rep.Emit(dsWedgeGauge, key,
			[]string{"valkey", ns, target, dsWedgeReasonBgsaveMisconf},
			fmt.Sprintf("Redis/Valkey %s/%s %s (%s=0)", ns, target, dsWedgeReasonBgsaveMisconf, cmp.Or(metricName, "bgsave/aof")))
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown,
			"dswedge.redis.misconf."+ns+"."+target, dsWedgeEventCooldown, now, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       ns,
				},
				Reason:            dsWedgeEventRedisMisconf,
				Note:              fmt.Sprintf("Redis/Valkey %s/%s persistence snapshot/AOF failed (%s=0; risk of MISCONF write refusal)", ns, target, cmp.Or(metricName, "bgsave/aof")),
				ReportingInstance: cmp.Or(c.Name, CheckNameDatastoreWedgeGuard),
				Now:               now,
			})
	}
}

func (c *dsWedgeGuardCheck) recordClickHouseReadonly(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	res probefw.PromQueryResult,
	rep *probefw.SweepReport,
) {
	if res.Err != nil {
		log.Info("WARN: clickhouse prom query failed — signal skipped", "error", res.Err)
		rep.InfraErr(res.Err)
		rep.CarryLedgerWhere(&c.emitted, "prometheus clickhouse query failed", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == "clickhouse"
		})
		return
	}
	seen := map[string]bool{}
	for _, s := range res.Samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
			continue
		}
		reason := dsWedgeReasonRejectedInserts
		if strings.Contains(s.Metric["__name__"], "ReadonlyReplica") {
			reason = dsWedgeReasonReadonlyReplica
		}
		ns := cmp.Or(s.Namespace(), "default")
		target := cmp.Or(s.Label("cluster", "chi", "service"), s.Pod(), s.Label("instance"), "clickhouse")

		key := "clickhouse/" + ns + "/" + target + "/" + reason
		if seen[key] {
			continue
		}
		seen[key] = true
		rep.Emit(dsWedgeGauge, key,
			[]string{"clickhouse", ns, target, reason},
			fmt.Sprintf("ClickHouse %s/%s %s (%.2g)", ns, target, reason, s.Value))
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown,
			"dswedge.clickhouse."+ns+"."+target+"."+reason, dsWedgeEventCooldown, now, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       ns,
				},
				Reason:            dsWedgeEventClickHouseReadonly,
				Note:              fmt.Sprintf("ClickHouse %s/%s reports %s (value=%.2g; Keeper/ZooKeeper readonly-table wedge)", ns, target, reason, s.Value),
				ReportingInstance: cmp.Or(c.Name, CheckNameDatastoreWedgeGuard),
				Now:               now,
			})
	}
}

func dsWedgeMatchesWorkload(name string, labels map[string]string, ctrs []corev1.Container, tokens ...string) bool {
	containsAny := func(s string) bool {
		low := strings.ToLower(s)
		for _, tok := range tokens {
			if strings.Contains(low, tok) {
				return true
			}
		}
		return false
	}
	if containsAny(name) {
		return true
	}
	for _, k := range []string{
		"app.kubernetes.io/name",
		"app",
		"app.kubernetes.io/part-of",
		"app.kubernetes.io/component",
		"app.kubernetes.io/instance",
	} {
		if containsAny(labels[k]) {
			return true
		}
	}
	for i := range ctrs {
		if containsAny(ctrs[i].Name) || containsAny(ctrs[i].Image) {
			return true
		}
	}
	return false
}

func (c *dsWedgeGuardCheck) detectKafkaAndValkeyPresence(ctx context.Context) (hasKafka, hasValkey bool, podErr, svcErr error) {
	pods, podErr := c.AllPods(ctx)
	if podErr == nil {
		for i := range pods {
			p := &pods[i]
			if p.DeletionTimestamp != nil {
				continue
			}
			if !hasKafka && dsWedgeMatchesWorkload(p.Name, p.Labels, p.Spec.Containers, "kafka", "strimzi") {
				hasKafka = true
			}
			if !hasValkey && dsWedgeMatchesWorkload(p.Name, p.Labels, p.Spec.Containers, "redis", "valkey") {
				hasValkey = true
			}
			if hasKafka && hasValkey {
				return true, true, nil, nil
			}
		}
	}
	svcs, svcErr := c.AllServices(ctx)
	if svcErr == nil {
		for i := range svcs {
			svc := &svcs[i]
			if svc.DeletionTimestamp != nil {
				continue
			}
			if !hasKafka && dsWedgeMatchesWorkload(svc.Name, svc.Labels, nil, "kafka", "strimzi") {
				hasKafka = true
			}
			if !hasValkey && dsWedgeMatchesWorkload(svc.Name, svc.Labels, nil, "redis", "valkey") {
				hasValkey = true
			}
			if hasKafka && hasValkey {
				return true, true, podErr, nil
			}
		}
	}
	return hasKafka, hasValkey, podErr, svcErr
}

func (c *dsWedgeGuardCheck) recordValkeyResult(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	res probefw.PromQueryResult,
	reason string,
	rep *probefw.SweepReport,
) {
	if res.Err != nil {
		log.Info("WARN: valkey prom query failed — signal skipped", "reason", reason, "error", res.Err)
		rep.InfraErr(res.Err)
		rep.CarryLedgerWhere(&c.emitted, "prometheus valkey query failed", func(_ string, lv []string) bool {
			return len(lv) > 3 && lv[0] == "valkey" && lv[3] == reason
		})
		return
	}
	seen := map[string]bool{}
	for _, s := range res.Samples {
		if math.IsNaN(s.Value) || s.Value <= 0 {
			continue
		}
		ns := cmp.Or(s.Namespace(), "default")
		target := cmp.Or(s.Label("cluster", "service"), s.Pod(), "valkey")
		key := "valkey/" + ns + "/" + target + "/" + reason
		if seen[key] {
			continue
		}
		seen[key] = true
		rep.Emit(dsWedgeGauge, key,
			[]string{"valkey", ns, target, reason},
			fmt.Sprintf("Valkey/Redis %s/%s %s (%.0f)", ns, target, reason, s.Value))
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, "dswedge.valkey."+ns+"."+target+"."+reason, dsWedgeEventCooldown, now, k8sevents.WarningEvent{
			Namespace: metav1.NamespaceDefault,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Namespace",
				Name:       ns,
			},
			Reason:            dsWedgeEventValkeyWedged,
			Note:              fmt.Sprintf("Valkey/Redis Cluster %s/%s wedged (%s=%.0f)", ns, target, reason, s.Value),
			ReportingInstance: cmp.Or(c.Name, CheckNameDatastoreWedgeGuard),
			Now:               now,
		})
	}
}
