// etcd_cluster_health_guard.go — health check "etcd-cluster-health-guard"
// (W10-9): observe-only PromQL guard detecting etcd cluster health
// degradation without mounting etcd client certificates in the controller:
//  1. DB quota pressure: etcd_mvcc_db_total_size_in_bytes /
//     etcd_server_quota_backend_bytes (>=60% warn, >=80% critical).
//  2. DB fragmentation: (total - in_use) / total > 50% when total > 100MiB.
//  3. WAL fsync tail latency: p99 etcd_disk_wal_fsync_duration_seconds > 100ms.
//  4. Leader instability: increase(etcd_server_leader_changes_seen_total[15m]) >= 3.
//  5. Stuck learner member: etcd_server_is_learner == 1 sustained >= 15m.
//
// Emits node_automation_etcd_cluster_issue{cluster,member,reason} and
// cooldown-deduped Warning Events (EtcdClusterIssue). Clean no-op when
// Prometheus is absent or when no etcd metrics exist (e.g. Kine clusters).
package apiserver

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
	"golang.org/x/sync/errgroup"
	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

const (
	// CheckNameEtcdClusterHealthGuard is the registry check name for etcd-cluster-health-guard.
	CheckNameEtcdClusterHealthGuard = "etcd-cluster-health-guard"

	etcdQuotaWarnRatio           = 0.60
	etcdQuotaCritRatio           = 0.80
	etcdFragRatioThreshold       = 0.50
	etcdFragMinDBBytes           = 100.0 * 1024 * 1024 // 100 MiB
	etcdWALFsyncP99ThresholdSecs = 0.100               // 100ms
	etcdLeaderChangesThreshold   = 3.0
	etcdLearnerMinAge            = 15 * time.Minute
	etcdEventCooldown            = 30 * time.Minute
	etcdMaxEventsSweep           = 20
	etcdEventReason              = "EtcdClusterIssue"
	etcdEventNamespace           = "kube-system"

	etcdReasonDBQuotaWarn  = "db_quota_warn"
	etcdReasonDBQuotaCrit  = "db_quota_critical"
	etcdReasonDBFragHigh   = "db_fragmentation_high"
	etcdReasonWALFsyncSlow = "wal_fsync_slow"
	etcdReasonLeaderChurn  = "leader_churn"
	etcdReasonLearnerStuck = "learner_stuck"
	etcdDBTotalSizeQuery   = `etcd_mvcc_db_total_size_in_bytes`
	etcdDBInUseSizeQuery   = `etcd_mvcc_db_total_size_in_use_in_bytes`
	etcdQuotaBackendQuery  = `etcd_server_quota_backend_bytes`
	etcdWALFsyncP99Query   = `histogram_quantile(0.99, sum by (le, cluster, etcd_cluster, member, etcd_member, instance, job, namespace) (rate(etcd_disk_wal_fsync_duration_seconds_bucket[5m])))`
	etcdLeaderChanges15mQ  = `sum by (cluster, etcd_cluster, member, etcd_member, instance, job, namespace) (increase(etcd_server_leader_changes_seen_total[15m]))`
	etcdIsLearnerQuery     = `etcd_server_is_learner`
)

var etcdClusterIssueGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_etcd_cluster_issue",
	Help: "1 while an etcd cluster member exhibits quota pressure, high fragmentation, slow WAL fsync, leader churn, or a stuck learner — etcd-cluster-health-guard.",
}, []string{"cluster", "member", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(etcdClusterIssueGauge)
}

type etcdClusterHealthGuardCheck struct {
	*probefw.Deps

	learnerSeen   state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewEtcdClusterHealthGuardCheck constructs the etcd-cluster-health-guard check.
func NewEtcdClusterHealthGuardCheck(d *probefw.Deps) probefw.Check {
	return &etcdClusterHealthGuardCheck{Deps: d}
}

type etcdMemberDBStats struct {
	cluster string
	member  string
	total   float64
	hasTot  bool
	inUse   float64
	hasUse  bool
	quota   float64
	hasQ    bool
}

type etcdIssueFinding struct {
	cluster string
	member  string
	reason  string
	detail  string
}

func (c *etcdClusterHealthGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, etcdEventCooldown)

	if _, err := c.PromEndpointCtx(ctx); err != nil {
		log.V(1).Info("etcd-cluster-health-guard skipped: prometheus endpoint unavailable", "error", err)
		if isPromCircuitOpen(err) {
			return c.carryForwardResult(err)
		}
		return c.carryForwardResult(nil)
	}

	var (
		totSamples, useSamples, quotaSamples []promq.Sample
		walSamples, leaderSamples, lrSamples []promq.Sample
		totErr, useErr, quotaErr             error
		walErr, leaderErr, lrErr             error
	)
	var eg errgroup.Group
	eg.SetLimit(6)
	eg.Go(func() error {
		totSamples, totErr = c.PromQuery(ctx, etcdDBTotalSizeQuery)
		return nil
	})
	eg.Go(func() error {
		useSamples, useErr = c.PromQuery(ctx, etcdDBInUseSizeQuery)
		return nil
	})
	eg.Go(func() error {
		quotaSamples, quotaErr = c.PromQuery(ctx, etcdQuotaBackendQuery)
		return nil
	})
	eg.Go(func() error {
		walSamples, walErr = c.PromQuery(ctx, etcdWALFsyncP99Query)
		return nil
	})
	eg.Go(func() error {
		leaderSamples, leaderErr = c.PromQuery(ctx, etcdLeaderChanges15mQ)
		return nil
	})
	eg.Go(func() error {
		lrSamples, lrErr = c.PromQuery(ctx, etcdIsLearnerQuery)
		return nil
	})
	_ = eg.Wait()

	if qerr := cmp.Or(totErr, useErr, quotaErr, walErr, leaderErr, lrErr); qerr != nil {
		log.V(1).Info("etcd-cluster-health-guard skipped: prometheus query unavailable",
			"totErr", totErr, "useErr", useErr, "quotaErr", quotaErr,
			"walErr", walErr, "leaderErr", leaderErr, "lrErr", lrErr)
		return c.carryForwardResult(qerr)
	}

	var findings []etcdIssueFinding
	seenFinding := map[string]bool{}
	addFinding := func(cluster, member, reason, detail string) {
		k := cluster + "/" + member + "/" + reason
		if seenFinding[k] {
			return
		}
		seenFinding[k] = true
		findings = append(findings, etcdIssueFinding{
			cluster: cluster,
			member:  member,
			reason:  reason,
			detail:  detail,
		})
	}

	dbStats := map[string]*etcdMemberDBStats{}
	getDB := func(s promq.Sample) *etcdMemberDBStats {
		cluster, member := extractEtcdIdentity(s)
		k := cluster + "/" + member
		st := dbStats[k]
		if st == nil {
			st = &etcdMemberDBStats{cluster: cluster, member: member}
			dbStats[k] = st
		}
		return st
	}
	for _, s := range totSamples {
		st := getDB(s)
		st.total = s.Value
		st.hasTot = true
	}
	for _, s := range useSamples {
		st := getDB(s)
		st.inUse = s.Value
		st.hasUse = true
	}
	for _, s := range quotaSamples {
		st := getDB(s)
		st.quota = s.Value
		st.hasQ = true
	}
	for _, st := range dbStats {
		if st.hasTot && st.hasQ && st.quota > 0 {
			ratio := st.total / st.quota
			switch {
			case ratio >= etcdQuotaCritRatio:
				addFinding(st.cluster, st.member, etcdReasonDBQuotaCrit,
					fmt.Sprintf("etcd db size %.1f%% of backend quota (>=80%%)", ratio*100))
			case ratio >= etcdQuotaWarnRatio:
				addFinding(st.cluster, st.member, etcdReasonDBQuotaWarn,
					fmt.Sprintf("etcd db size %.1f%% of backend quota (>=60%%)", ratio*100))
			}
		}
		if st.hasTot && st.hasUse && st.total > etcdFragMinDBBytes {
			fragRatio := (st.total - st.inUse) / st.total
			if fragRatio > etcdFragRatioThreshold {
				addFinding(st.cluster, st.member, etcdReasonDBFragHigh,
					fmt.Sprintf("etcd db fragmentation %.1f%% (>50%%, total=%.0fMiB)", fragRatio*100, st.total/(1024*1024)))
			}
		}
	}

	for _, s := range walSamples {
		if s.Value > etcdWALFsyncP99ThresholdSecs {
			cluster, member := extractEtcdIdentity(s)
			addFinding(cluster, member, etcdReasonWALFsyncSlow,
				fmt.Sprintf("etcd WAL fsync p99 %.1fms (>100ms)", s.Value*1000))
		}
	}

	for _, s := range leaderSamples {
		if s.Value >= etcdLeaderChangesThreshold {
			cluster, member := extractEtcdIdentity(s)
			addFinding(cluster, member, etcdReasonLeaderChurn,
				fmt.Sprintf("etcd leader changes %.0f in 15m (>=3)", s.Value))
		}
	}

	liveLearners := map[string]bool{}
	for _, s := range lrSamples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || !(s.Value >= 1) {
			continue
		}
		cluster, member := extractEtcdIdentity(s)
		k := cluster + "/" + member
		liveLearners[k] = true
		if probefw.Persisted(&c.learnerSeen, k, now, etcdLearnerMinAge, log) {
			addFinding(cluster, member, etcdReasonLearnerStuck,
				fmt.Sprintf("etcd member stuck as learner >=%s", etcdLearnerMinAge))
		}
	}
	c.learnerSeen.Prune(func(k string) bool { return liveLearners[k] })

	slices.SortFunc(findings, func(a, b etcdIssueFinding) int {
		if x := cmp.Compare(a.cluster, b.cluster); x != 0 {
			return x
		}
		if x := cmp.Compare(a.member, b.member); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})

	var rep probefw.SweepReport
	for _, f := range findings {
		tupleKey := f.cluster + "/" + f.member + "/" + f.reason
		rep.Emit(etcdClusterIssueGauge, tupleKey,
			[]string{f.cluster, f.member, f.reason},
			fmt.Sprintf("%s/%s (%s: %s)", f.cluster, f.member, f.reason, f.detail))
	}

	c.emitEvents(ctx, log, now, findings)

	return rep.Result(&c.emitted, etcdClusterIssueGauge.DeleteLabelValues,
		"etcd cluster issue: ", ", ")
}

func (c *etcdClusterHealthGuardCheck) carryForwardResult(err error) probefw.Result {
	var rep probefw.SweepReport
	rep.CarryAsInfra(&c.emitted, "prometheus unavailable", err)
	return rep.Result(&c.emitted, etcdClusterIssueGauge.DeleteLabelValues,
		"etcd cluster issue: ", ", ")
}

func isPromCircuitOpen(err error) bool {
	return err != nil && strings.Contains(err.Error(), "prometheus circuit open")
}

func extractEtcdIdentity(s promq.Sample) (cluster, member string) {
	cluster = cmp.Or(s.Label("etcd_cluster", "cluster", "namespace", "job"), "default")
	member = cmp.Or(s.Label("member", "etcd_member", "instance", "node", "endpoint"), "unknown")
	return cluster, member
}

func (c *etcdClusterHealthGuardCheck) emitEvents(ctx context.Context, log logr.Logger, now time.Time, findings []etcdIssueFinding) {
	emitted := 0
	for _, f := range findings {
		if emitted >= etcdMaxEventsSweep {
			log.Info("SKIP rest: etcd-cluster-health-guard event cap reached",
				"cap", etcdMaxEventsSweep)
			break
		}
		cooldownKey := "etcd." + f.cluster + "." + f.member + "." + f.reason
		note := fmt.Sprintf("etcd cluster %q member %q %s: %s",
			f.cluster, f.member, f.reason, f.detail)
		if probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cooldownKey, etcdEventCooldown, now, kube.WarningEvent{
			Namespace: etcdEventNamespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Namespace",
				Name:       etcdEventNamespace,
			},
			Reason:            etcdEventReason,
			Note:              note,
			ReportingInstance: cmp.Or(c.Name, CheckNameEtcdClusterHealthGuard),
		}) {
			emitted++
		}
	}
}
