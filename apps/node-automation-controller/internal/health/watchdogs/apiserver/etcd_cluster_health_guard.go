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

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// CheckNameEtcdClusterHealthGuard is the registry check name for etcd-cluster-health-guard.
	CheckNameEtcdClusterHealthGuard = "etcd-cluster-health-guard"

	etcdMetricsAbsentTTL             = 30 * time.Minute
	etcdQuotaWarnRatio               = 0.60
	etcdQuotaCritRatio               = 0.80
	etcdFragRatioThreshold           = 0.50
	etcdFragMinDBBytes               = 100.0 * 1024 * 1024 // 100 MiB
	etcdBoltDBFragEarlyMinDBBytes    = 512.0 * 1024 * 1024 // 512 MiB
	etcdMVCCCompactionStallCycles    = 3
	etcdWALFsyncP99ThresholdSecs     = 0.100 // 100ms
	etcdLeaderChangesThreshold       = 3.0
	etcdLearnerMinAge                = 15 * time.Minute
	etcdMVCCCompactionMinStallAge    = 15 * time.Minute
	etcdEventCooldown                = 30 * time.Minute
	etcdMaxEventsSweep               = 20
	etcdEventReason                  = "EtcdClusterIssue"
	etcdBoltDBFragWarnEventReason    = "EtcdBoltDBFragmentationWarning"
	etcdMVCCCompactionLagEventReason = "EtcdMVCCCompactionLag"
	etcdEventNamespace               = "kube-system"

	etcdReasonDBQuotaWarn     = "db_quota_warn"
	etcdReasonDBQuotaCrit     = "db_quota_critical"
	etcdReasonDBFragHigh      = "db_fragmentation_high"
	etcdReasonWALFsyncSlow    = "wal_fsync_slow"
	etcdReasonLeaderChurn     = "leader_churn"
	etcdReasonLearnerStuck    = "learner_stuck"
	etcdReasonCorrupt         = "corrupt"
	etcdReasonNoLeader        = "no_leader"
	etcdReasonQuorumLost      = "quorum_lost"
	etcdCPFreezeLeaderReason  = "etcd_no_leader"
	etcdCPFreezeQuorumReason  = "etcd_quorum_lost"
	etcdCPFreezeCorruptReason = "etcd_corrupt"
	etcdCPFreezeTTL           = 15 * time.Minute
	etcdDBTotalSizeQuery      = `etcd_mvcc_db_total_size_in_bytes`
	etcdDBInUseSizeQuery      = `etcd_mvcc_db_total_size_in_use_in_bytes`
	etcdQuotaBackendQuery     = `etcd_server_quota_backend_bytes`
	etcdWALFsyncP99Query      = `histogram_quantile(0.99, sum by (le, cluster, etcd_cluster, member, etcd_member, instance, job, namespace) (rate(etcd_disk_wal_fsync_duration_seconds_bucket[5m])))`
	etcdLeaderChanges15mQ     = `sum by (cluster, etcd_cluster, member, etcd_member, instance, job, namespace) (increase(etcd_server_leader_changes_seen_total[15m]))`
	etcdIsLearnerQuery        = `etcd_server_is_learner`
	etcdCorruptAlarmQuery     = `etcd_server_has_alarm{alarm="CORRUPT"}`
	etcdHasLeaderZeroQuery    = `etcd_server_has_leader == 0`
	etcdUpSumQuery            = `sum(up{job=~".*etcd.*"})`
	etcdTargetCountQuery      = `count(up{job=~".*etcd.*"})`
	etcdMVCCCompactionKeysQ   = `etcd_debugging_mvcc_db_compaction_keys_total`
)

var (
	etcdClusterIssueGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_etcd_cluster_issue",
		Help: "1 while an etcd cluster member exhibits quota pressure, high fragmentation, slow WAL fsync, leader churn, or a stuck learner — etcd-cluster-health-guard.",
	}, []string{"cluster", "member", "reason"})

	etcdBoltDBFragWarnGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_etcd_boltdb_fragmentation_warning",
		Help: "1 while an etcd member exhibits early BoltDB fragmentation (>50% fragmented and db_size > 512MiB) — observe-only.",
	}, []string{"cluster", "member"})

	etcdMVCCCompactionLagGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_etcd_mvcc_compaction_lag",
		Help: "1 while etcd_debugging_mvcc_db_compaction_keys_total stalls unchanged across >=3 consecutive cycles — observe-only.",
	}, []string{"cluster", "member"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		etcdClusterIssueGauge,
		etcdBoltDBFragWarnGauge,
		etcdMVCCCompactionLagGauge,
	)
}

type etcdCompactionTrack struct {
	lastKeys       float64
	firstSeen      time.Time
	initialDBBytes float64
	hasDBBytes     bool
	stallCycles    int
}

type etcdClusterHealthGuardCheck struct {
	*probefw.Deps

	learnerSeen        state.FirstSeenLedger
	etcdAbsentAt       time.Time
	etcdAbsentEndpoint string

	boltDBFragWarnEmitted state.GaugeLedger[string]
	mvccCompactionEmitted state.GaugeLedger[string]
	compactionTrack       map[string]*etcdCompactionTrack
}

// NewEtcdClusterHealthGuardCheck constructs the etcd-cluster-health-guard check.
func NewEtcdClusterHealthGuardCheck(d *probefw.Deps) probefw.Check {
	c := &etcdClusterHealthGuardCheck{Deps: d}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameEtcdClusterHealthGuard,
		Gauge:         etcdClusterIssueGauge,
		WhyPrefix:     "etcd cluster issue: ",
		JoinSep:       ", ",
		EventCooldown: etcdEventCooldown,
		EventMaxSweep: etcdMaxEventsSweep,
		Run:           c.run,
	})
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

func (c *etcdClusterHealthGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	log := sc.Log
	now := sc.Now
	em := sc.Events

	if c.ClusterTopology(ctx).IsHostedControlPlane() {
		c.learnerSeen.Clear()
		clear(c.compactionTrack)
		c.etcdAbsentAt = time.Time{}
		var emptyFrag, emptyCompact probefw.SweepReport
		emptyFrag.Close(&c.boltDBFragWarnEmitted, etcdBoltDBFragWarnGauge.DeleteLabelValues)
		emptyCompact.Close(&c.mvccCompactionEmitted, etcdMVCCCompactionLagGauge.DeleteLabelValues)
		return sc.Finish()
	}

	var boltDBFragWarnRep, mvccCompactionRep probefw.SweepReport
	closeSideReports := func() {
		boltDBFragWarnRep.Close(&c.boltDBFragWarnEmitted, etcdBoltDBFragWarnGauge.DeleteLabelValues)
		mvccCompactionRep.Close(&c.mvccCompactionEmitted, etcdMVCCCompactionLagGauge.DeleteLabelValues)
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

	endp, endpErr := c.PromEndpointCtx(ctx)
	kineSkip := endpErr == nil &&
		c.etcdAbsentEndpoint == endp &&
		!c.etcdAbsentAt.IsZero() &&
		now.Sub(c.etcdAbsentAt) < etcdMetricsAbsentTTL &&
		len(sc.Last()) == 0 &&
		!c.hasEtcdPods(ctx)

	nodes, nodesErr := c.AllNodes(ctx)
	cpNodes := 0
	if nodesErr == nil {
		for i := range nodes {
			if kube.IsControlPlane(&nodes[i]) && !kube.IsVirtualNode(&nodes[i]) {
				cpNodes++
			}
		}
	}

	policy := heal.ResolvePolicy(ctx, c.Policy)
	promDegraded := false
	corruptFound := false
	corruptQueryClean := kineSkip

	if !kineSkip {
		sw := sc.PromSweepManaged(ctx, probefw.PromSweepOpts{
			Queries: []probefw.PromSweepQuery{
				{Name: "db_total", Query: etcdDBTotalSizeQuery},
				{Name: "db_in_use", Query: etcdDBInUseSizeQuery},
				{Name: "quota", Query: etcdQuotaBackendQuery},
				{Name: "wal_p99", Query: etcdWALFsyncP99Query},
				{Name: "leader_changes", Query: etcdLeaderChanges15mQ},
				{Name: "is_learner", Query: etcdIsLearnerQuery},
				{Name: "corrupt_alarm", Query: etcdCorruptAlarmQuery, Optional: true},
			},
		})
		promDegraded = sw.Degraded()
		if !sw.OK() {
			c.etcdAbsentAt = time.Time{}
			boltDBFragWarnRep.CarryLedger(&c.boltDBFragWarnEmitted, CheckNameEtcdClusterHealthGuard)
			mvccCompactionRep.CarryLedger(&c.mvccCompactionEmitted, CheckNameEtcdClusterHealthGuard)
			log.V(1).Info("etcd-cluster-health-guard skipped: prometheus unavailable", "error", sw.Err, "degraded", promDegraded)
		} else {
			totSamples := sw.At(0).Samples
			useSamples := sw.At(1).Samples
			quotaSamples := sw.At(2).Samples
			walSamples := sw.At(3).Samples
			leaderSamples := sw.At(4).Samples
			lrSamples := sw.At(5).Samples
			corruptSamples := sw.At(6).Samples

			hasAnySamples := len(totSamples)+len(useSamples)+len(quotaSamples)+
				len(walSamples)+len(leaderSamples)+len(lrSamples)+len(corruptSamples) > 0
			allClean := true
			for i := range 7 {
				if sw.At(i).Err != nil {
					allClean = false
					break
				}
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
						if st.total > etcdBoltDBFragEarlyMinDBBytes {
							warnKey := st.cluster + "/" + st.member
							boltDBFragWarnRep.Flag(etcdBoltDBFragWarnGauge, warnKey, []string{st.cluster, st.member})
							em.Emit(ctx, "etcd.boltdb.frag."+warnKey, k8sevents.WarningEvent{
								Namespace: etcdEventNamespace,
								Regarding: corev1.ObjectReference{
									APIVersion: "v1",
									Kind:       "Namespace",
									Name:       etcdEventNamespace,
								},
								Reason: etcdBoltDBFragWarnEventReason,
								Note: fmt.Sprintf("etcd cluster %q member %q early BoltDB fragmentation warning: %.1f%% fragmented (db_size=%.0fMiB > 512MiB, in_use=%.0fMiB)",
									st.cluster, st.member, fragRatio*100, st.total/(1024*1024), st.inUse/(1024*1024)),
							})
						}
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
					detail := fmt.Sprintf("etcd leader changes %.0f in 15m (>=3)", s.Value)
					addFinding(cluster, member, etcdReasonLeaderChurn, detail)
					policy.Escalate(ctx, heal.EscalationEvent{
						SourceModule:      CheckNameEtcdClusterHealthGuard,
						Severity:          "error",
						GuardrailReason:   etcdReasonLeaderChurn,
						TargetKind:        "EtcdMember",
						TargetName:        cluster + "/" + member,
						EvidenceSummary:   detail,
						ManualRunbookHint: "Inspect etcd peer network latency, disk WAL fsync latency, and CPU throttling on control-plane nodes",
					})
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
					detail := fmt.Sprintf("etcd member stuck as learner >=%s", etcdLearnerMinAge)
					addFinding(cluster, member, etcdReasonLearnerStuck, detail)
					policy.Escalate(ctx, heal.EscalationEvent{
						SourceModule:      CheckNameEtcdClusterHealthGuard,
						Severity:          "error",
						GuardrailReason:   etcdReasonLearnerStuck,
						TargetKind:        "EtcdMember",
						TargetName:        k,
						EvidenceSummary:   detail,
						ManualRunbookHint: "Check etcd learner promotion logs and snapshot transfer health; promote or remove wedged learner",
					})
				}
			}
			c.learnerSeen.Prune(func(k string) bool { return liveLearners[k] })

			corruptQueryClean = sw.At(6).Err == nil
			for _, s := range corruptSamples {
				if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || !(s.Value >= 1) {
					continue
				}
				corruptFound = true
				cluster, member := extractEtcdIdentity(s)
				detail := "etcd member reports CORRUPT alarm"
				addFinding(cluster, member, etcdReasonCorrupt, detail)
				policy.Escalate(ctx, heal.EscalationEvent{
					SourceModule:      CheckNameEtcdClusterHealthGuard,
					Severity:          "critical",
					GuardrailReason:   etcdReasonCorrupt,
					TargetKind:        "EtcdMember",
					TargetName:        cluster + "/" + member,
					EvidenceSummary:   detail,
					ManualRunbookHint: "DO NOT restart blindly: verify healthy peer hash/revision and restore/re-add corrupted etcd member from snapshot",
				})
			}

			etcdPresent := hasAnySamples || cpNodes > 0 || c.hasEtcdPods(ctx)
			if hasAnySamples {
				c.etcdAbsentAt = time.Time{}
			} else if allClean && endpErr == nil && !etcdPresent {
				c.etcdAbsentAt = now
				c.etcdAbsentEndpoint = endp
			}

			if etcdPresent {
				swQuorum := sc.PromSweepManaged(ctx, probefw.PromSweepOpts{
					Queries: []probefw.PromSweepQuery{
						{Name: "has_leader_zero", Query: etcdHasLeaderZeroQuery, Optional: true},
						{Name: "etcd_up_sum", Query: etcdUpSumQuery, Optional: true},
						{Name: "etcd_target_count", Query: etcdTargetCountQuery, Optional: true},
						{Name: "mvcc_compaction_keys", Query: etcdMVCCCompactionKeysQ, Optional: true},
					},
					CarryPred: func(_ string, lv []string) bool {
						return len(lv) >= 3 && (lv[2] == etcdReasonNoLeader || lv[2] == etcdReasonQuorumLost)
					},
				})
				if swQuorum.Degraded() {
					promDegraded = true
				}
				if !swQuorum.OK() {
					mvccCompactionRep.CarryLedger(&c.mvccCompactionEmitted, CheckNameEtcdClusterHealthGuard)
				}
				if swQuorum.OK() {
					compQ := swQuorum.At(3)
					if compQ.Err != nil {
						mvccCompactionRep.CarryLedger(&c.mvccCompactionEmitted, CheckNameEtcdClusterHealthGuard)
					} else {
						c.observeMVCCCompactionLag(ctx, sc, em, compQ.Samples, dbStats, &mvccCompactionRep, now)
					}
					noLeaderQ := swQuorum.At(0)
					upQ := swQuorum.At(1)
					if noLeaderQ.Err == nil {
						leaderLost := false
						for _, s := range noLeaderQ.Samples {
							if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value != 0 {
								continue
							}
							leaderLost = true
							cluster, member := extractEtcdIdentity(s)
							detail := "etcd member reports etcd_server_has_leader == 0"
							addFinding(cluster, member, etcdReasonNoLeader, detail)
							policy.Escalate(ctx, heal.EscalationEvent{
								SourceModule:      CheckNameEtcdClusterHealthGuard,
								Severity:          "critical",
								GuardrailReason:   etcdReasonNoLeader,
								TargetKind:        "EtcdMember",
								TargetName:        cluster + "/" + member,
								EvidenceSummary:   detail,
								ManualRunbookHint: "Inspect etcd quorum, peer :2380 connectivity, and WAL disk fsync before restarting members",
							})
						}
						if leaderLost {
							policy.TripControlPlane(etcdCPFreezeLeaderReason, etcdCPFreezeTTL, now)
						} else if !promDegraded {
							policy.ClearControlPlane(etcdCPFreezeLeaderReason, now)
						}
					}
					if upQ.Err == nil && len(upQ.Samples) > 0 {
						var upCount float64
						validUp := false
						for _, s := range upQ.Samples {
							if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
								continue
							}
							upCount += s.Value
							validUp = true
						}
						if validUp {
							configuredTargets := 0
							if targetQ := swQuorum.At(2); targetQ.Err == nil && len(targetQ.Samples) > 0 {
								for _, s := range targetQ.Samples {
									if !math.IsNaN(s.Value) && !math.IsInf(s.Value, 0) && s.Value > 0 {
										configuredTargets += int(math.Round(s.Value))
									}
								}
							}
							expectedMembers := max(cpNodes, max(configuredTargets, len(dbStats)))
							quorum := expectedMembers/2 + 1
							if upCount == 0 || (expectedMembers >= 1 && upCount < float64(quorum)) {
								detail := fmt.Sprintf("etcd up targets %.0f below quorum %d (expected=%d)", upCount, quorum, expectedMembers)
								addFinding("etcd", "cluster", etcdReasonQuorumLost, detail)
								policy.Escalate(ctx, heal.EscalationEvent{
									SourceModule:      CheckNameEtcdClusterHealthGuard,
									Severity:          "critical",
									GuardrailReason:   etcdReasonQuorumLost,
									TargetKind:        "EtcdCluster",
									TargetName:        "etcd",
									EvidenceSummary:   detail,
									ManualRunbookHint: "Verify control-plane nodes and etcd member endpoints; restore quorum before draining or fencing workloads",
								})
								policy.TripControlPlane(etcdCPFreezeQuorumReason, etcdCPFreezeTTL, now)
							} else if !promDegraded {
								policy.ClearControlPlane(etcdCPFreezeQuorumReason, now)
							}
						}
					}
				}
			}
		}
	}
	// NodeCondition checks continue to run even when Kine-only PromQL or Prometheus is unavailable.
	if nodesErr == nil {
		for i := range nodes {
			n := &nodes[i]
			for _, cond := range n.Status.Conditions {
				if string(cond.Type) == nodecond.EtcdQuorumDegraded && cond.Status == corev1.ConditionTrue {
					if containsCorrupt(cond.Reason, cond.Message) {
						corruptFound = true
						detail := fmt.Sprintf("control-plane node %s reports %s CORRUPT (%s)", n.Name, nodecond.EtcdQuorumDegraded, cond.Message)
						addFinding("k0s", n.Name, etcdReasonCorrupt, detail)
						policy.Escalate(ctx, heal.EscalationEvent{
							SourceModule:      CheckNameEtcdClusterHealthGuard,
							Severity:          "critical",
							GuardrailReason:   etcdReasonCorrupt,
							TargetKind:        "Node",
							TargetName:        n.Name,
							EvidenceSummary:   detail,
							ManualRunbookHint: "Verify etcd alarm list and restore corrupted member before quorum is lost",
						})
					}
				}
			}
		}
	}
	if corruptFound {
		policy.TripControlPlane(etcdCPFreezeCorruptReason, etcdCPFreezeTTL, now)
	} else if !promDegraded && corruptQueryClean && nodesErr == nil {
		policy.ClearControlPlane(etcdCPFreezeCorruptReason, now)
	}

	slices.SortFunc(findings, func(a, b etcdIssueFinding) int {
		if x := cmp.Compare(a.cluster, b.cluster); x != 0 {
			return x
		}
		if x := cmp.Compare(a.member, b.member); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})

	for _, f := range findings {
		tupleKey := f.cluster + "/" + f.member + "/" + f.reason
		sc.Emit(tupleKey,
			[]string{f.cluster, f.member, f.reason},
			fmt.Sprintf("%s/%s (%s: %s)", f.cluster, f.member, f.reason, f.detail))
	}

	c.emitEvents(ctx, em, findings)
	closeSideReports()

	return sc.Finish()
}

func (c *etcdClusterHealthGuardCheck) observeMVCCCompactionLag(
	ctx context.Context,
	sc *probefw.SweepContext,
	em *k8sevents.EventEmitter,
	samples []promq.Sample,
	dbStats map[string]*etcdMemberDBStats,
	rep *probefw.SweepReport,
	now time.Time,
) {
	if c.compactionTrack == nil {
		c.compactionTrack = map[string]*etcdCompactionTrack{}
	}
	live := make(map[string]bool, len(samples))
	for _, s := range samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		cluster, member := extractEtcdIdentity(s)
		key := cluster + "/" + member
		live[key] = true
		var curDBBytes float64
		var curHasDB bool
		if st := dbStats[key]; st != nil && st.hasTot && !math.IsNaN(st.total) && !math.IsInf(st.total, 0) {
			curDBBytes = st.total
			curHasDB = true
		}
		tr := c.compactionTrack[key]
		if tr == nil || s.Value != tr.lastKeys {
			c.compactionTrack[key] = &etcdCompactionTrack{
				lastKeys:       s.Value,
				firstSeen:      now,
				initialDBBytes: curDBBytes,
				hasDBBytes:     curHasDB,
				stallCycles:    1,
			}
			continue
		}
		if !tr.hasDBBytes && curHasDB {
			tr.initialDBBytes = curDBBytes
			tr.hasDBBytes = true
		}
		tr.stallCycles++
		stalledFor := now.Sub(tr.firstSeen)
		dbGrew := tr.hasDBBytes && curHasDB && curDBBytes > tr.initialDBBytes
		if tr.stallCycles >= etcdMVCCCompactionStallCycles &&
			stalledFor >= etcdMVCCCompactionMinStallAge &&
			dbGrew {
			msg := fmt.Sprintf("etcd cluster %q member %q MVCC compaction lag warning: etcd_debugging_mvcc_db_compaction_keys_total stalled at %.0f for %s (%d cycles) while DB grew %.0fB -> %.0fB",
				cluster, member, s.Value, stalledFor.Truncate(time.Second), tr.stallCycles, tr.initialDBBytes, curDBBytes)
			rep.Flag(etcdMVCCCompactionLagGauge, key, []string{cluster, member})
			sc.Report.Find(msg)
			em.Emit(ctx, "etcd.mvcc.compaction."+key, k8sevents.WarningEvent{
				Namespace: etcdEventNamespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       etcdEventNamespace,
				},
				Reason: etcdMVCCCompactionLagEventReason,
				Note:   msg,
			})
		}
	}
	for k := range c.compactionTrack {
		if !live[k] {
			delete(c.compactionTrack, k)
		}
	}
}

func extractEtcdIdentity(s promq.Sample) (cluster, member string) {
	cluster = cmp.Or(s.Label("etcd_cluster", "cluster", "namespace", "job"), "default")
	member = cmp.Or(s.Label("member", "etcd_member", "instance", "node", "endpoint"), "unknown")
	return cluster, member
}

func containsCorrupt(parts ...string) bool {
	for _, s := range parts {
		if strings.Contains(strings.ToUpper(s), "CORRUPT") {
			return true
		}
	}
	return false
}

func (c *etcdClusterHealthGuardCheck) emitEvents(ctx context.Context, em *k8sevents.EventEmitter, findings []etcdIssueFinding) {
	for _, f := range findings {
		if em.Capped() {
			break
		}
		cooldownKey := "etcd." + f.cluster + "." + f.member + "." + f.reason
		note := fmt.Sprintf("etcd cluster %q member %q %s: %s",
			f.cluster, f.member, f.reason, f.detail)
		em.Emit(ctx, cooldownKey, k8sevents.WarningEvent{
			Namespace: metav1.NamespaceDefault,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Namespace",
				Name:       etcdEventNamespace,
			},
			Reason: etcdEventReason,
			Note:   note,
		})
	}
}

func (c *etcdClusterHealthGuardCheck) hasEtcdPods(ctx context.Context) bool {
	if c.CS == nil {
		return false
	}
	pods, err := c.AllPods(ctx)
	if err != nil {
		return true
	}
	for i := range pods {
		p := &pods[i]
		if strings.Contains(strings.ToLower(p.Name), "etcd") ||
			strings.EqualFold(p.Labels["component"], "etcd") ||
			strings.EqualFold(p.Labels["app"], "etcd") ||
			strings.EqualFold(p.Labels["app.kubernetes.io/name"], "etcd") {
			return true
		}
	}
	return false
}
