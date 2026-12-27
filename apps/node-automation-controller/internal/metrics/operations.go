// operations.go — series emitted by the periodic sweep / janitor /
// node-ops modules outside internal/{apiserver,health,integration}:
// pdb-deadlock-watchdog, failed-jobs-janitor, volumeattachment-
// cleaner, zombie-sidecar-reaper, orphan-endpointslice-cleaner,
// cronjob-catchup, statefulset-ondelete-roller (system),
// cf-tunnel-proxy-watchdog (system) and the volume-attachment
// finalizer sweep. Var order and comments follow the original
// metrics.go layout.
package metrics

import (
	"strconv"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// ---------------------------------------------------------------------------
// Self-healing / gray-failure defense metrics (Quick-Wins + C1-C6).
// Exported so the module packages under internal/<domain>/ drive the
// vectors directly.
// ---------------------------------------------------------------------------

// PDBDrainBlocked marks (1) PodDisruptionBudgets blocking drains
// (C2). reason is impossible_policy | cordoned_node_blocked |
// prolonged_zero_disruptions.
var PDBDrainBlocked = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_pdb_drain_blocked",
	Help: "1 while the PDB reports expectedPods>0 and disruptionsAllowed==0 past its reason threshold.",
}, []string{"namespace", "pdb", "reason"})

// StuckTerminatingResources marks (1) Namespaces / PVCs stuck
// Terminating past the audit threshold (C3).
var StuckTerminatingResources = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_stuck_terminating_resources",
	Help: "1 while the resource has had a DeletionTimestamp past the stuck threshold.",
}, []string{"kind", "namespace", "name"})

// VolumeAttachmentsCleanedTotal counts orphaned VolumeAttachments
// deleted by the volumeattachment-cleaner (C4). reason is
// missing_node | out_of_service_node.
var VolumeAttachmentsCleanedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_volumeattachments_cleaned_total",
	Help: "Orphaned VolumeAttachments reaped, by detection reason.",
}, []string{"reason"})

// ---------------------------------------------------------------------------
// Operations metrics — cluster-health check series.
// ---------------------------------------------------------------------------

// ZombieSidecarPodsReapedTotal counts Job Pods reaped because the
// linkerd sidecar kept them Running after the app exited (B2).
var ZombieSidecarPodsReapedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_zombie_sidecar_pods_reaped_total",
	Help: "Job Pods reaped while a lingering sidecar kept them Running after the app terminated.",
}, []string{"namespace"})

// OrphanEndpointSlicesCleanedTotal counts EndpointSlices deleted after
// their parent Service disappeared (orphan-endpointslice-cleaner, C4).
var OrphanEndpointSlicesCleanedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_orphan_endpointslices_cleaned_total",
	Help: "Orphaned EndpointSlices reaped after their Service no longer exists.",
}, []string{"namespace"})

// StatefulSetOnDeletePodsRolledTotal counts Pods deleted by the opt-in
// OnDelete rolling helper (statefulset-ondelete-roller, C2).
var StatefulSetOnDeletePodsRolledTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_statefulset_ondelete_pods_rolled_total",
	Help: "StatefulSet Pods deleted one-at-a-time to complete an OnDelete update.",
}, []string{"namespace", "statefulset"})

// ---------------------------------------------------------------------------
// Self-healing metrics (operator-workqueue-watchdog/cronjob-catchup/stateful-masterless-services/rabbitmq-suspended-listener).
// ---------------------------------------------------------------------------

// CronJobTooManyMissedStarts marks (1) CronJobs that accumulated
// more than 100 missed start times — the point where the controller
// permanently stops scheduling them until startingDeadlineSeconds is
// set (cronjob-catchup auto-unfreezer, cronjob-catchup).
var CronJobTooManyMissedStarts = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_cronjob_too_many_missed_starts",
	Help: "1 while the CronJob has more than 100 missed start times (controller stops scheduling it).",
}, []string{"namespace", "cronjob"})

// ---------------------------------------------------------------------------
// Health metrics (cp-freeze-heal/velero-bsl-audit/node-hang-precordon/issuer-serial-watch/mesh-net-guards/va-stuck-terminating).
// ---------------------------------------------------------------------------

// VolumeAttachmentFinalizersRemovedTotal counts wedged VolumeAttachment
// finalizers stripped after the attach-detach cleanup provably died
// (node gone, or out-of-service with zero non-DaemonSet pods) — va-stuck-terminating.
var VolumeAttachmentFinalizersRemovedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_volumeattachment_finalizers_removed_total",
	Help: "Stuck VolumeAttachment finalizers stripped to free the volume, by node. A series is deleted once its node leaves the sweep census — the counter restarts from 0 if the node returns.",
}, []string{"node"})

// ---------------------------------------------------------------------------
// Later self-healing metrics grouped by owning module (kine-bloat-guard/backup-posture-audit/
// externalsecret-storm-guard/cloudflared-wedge-heal/velero-inflight-audit/namespace-terminating-wedged).
// ---------------------------------------------------------------------------

// CFTunnelWedgePodsDeletedTotal counts cloudflared connector pods
// deleted by the cf-tunnel proxy watchdog wedge healer (cloudflared-wedge-heal).
// reason is fatal_logs (wedged log signature) or all_unready_oldest
// (readyCount==0 deadlock — oldest stale-unready pod deleted once per
// cooldown). Labels: pod namespace + reason.
var CFTunnelWedgePodsDeletedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_cftunnel_wedge_pods_deleted_total",
	Help: "Wedged cloudflared connector pods deleted, by namespace and reason.",
}, []string{"namespace", "reason"})

// HealBudgetExhaustedTotal counts heal grants denied by the global
// heal budget (internal/platform/heal — consulted inside
// heal.AllowedV so every heal-gated module shares the aggregate
// ceiling). A sustained rate means a fleet-wide signature is
// churning heals faster than the budget allows.
var HealBudgetExhaustedTotal = prometheus.NewCounter(prometheus.CounterOpts{
	Name: "node_automation_heal_budget_exhausted_total",
	Help: "Heal grants denied by the global heal budget (aggregate blast-radius cap).",
})

// HealGitOpsConflictTotal counts desired-state heal patches SKIPPED
// by the SSA ping-pong defense (internal/platform/heal
// FluxPatchGate): the same object re-patched past the loop threshold
// inside the window while a Flux GitOps manager (helm-controller /
// kustomize-controller) owns fields on it — the Heal-Revert Loop
// shape, where the heal and Flux keep overwriting each other through
// Kine. manager is the Flux manager recorded on the object. A
// sustained rate is a drift the heal path keeps fighting — fix the
// source in Git (alert GitOpsAutoHealConflict keys on this counter).
var HealGitOpsConflictTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_heal_gitops_conflict_total",
	Help: "Heal patches skipped as Flux Heal-Revert-Loop conflicts (SSA ping-pong), by Flux manager.",
}, []string{"manager"})

// StatefulSetOnDeleteDragonflyUnsyncedSkipped counts OnDelete rolls
// deferred by the statefulset-ondelete-roller's dragonfly cold-start
// gate: a member pod reads master_link_status == 0 (mid-FULL-SYNC —
// Ready=True only proves the port answers), so the next member is
// NOT taken down. A sustained rate is a Dragonfly set stuck syncing
// (or a replica wedged mid-full-sync) — rolling would stampede the
// master behind it.
var StatefulSetOnDeleteDragonflyUnsyncedSkipped = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_statefulset_ondelete_dragonfly_unsynced_skipped_total",
	Help: "OnDelete rolls deferred for a dragonfly replica with master_link_status down, by namespace and statefulset.",
}, []string{"namespace", "statefulset"})

// HealTargetCircuitBrokenTotal counts per-target heal circuit-breaker
// open transitions (internal/platform/heal — consulted by the node
// cordon/taint patch actions of kubelet-liveness-reaper,
// partition-pod-evictor and cpu-steal-taint-sync). An open means the
// same (module,node) was already remediated 3 times inside the 3h
// window without converging; further remediation defers until the
// window expires or the target reports healthy. A sustained rate is
// a node stuck in a remediation loop — look at the module+node pair.
//
// Series hygiene: a target's series is DELETED when the breaker drops
// the target's history (window expiry or RecordTargetHealthy) — the
// counter restarts from 0 on the target's next episode. rate()/
// increase() see the reset natively; presence-based or absolute
// threshold alerts must not assume process-lifetime monotonicity.
var HealTargetCircuitBrokenTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_heal_target_circuit_broken_total",
	Help: "Per-target heal circuit-breaker open transitions (non-convergent remediation), by module and target. A series is deleted when the breaker drops the target's history (window expiry or recovery) — the counter restarts from 0 on the next episode.",
}, []string{"module", "target"})

// ---------------------------------------------------------------------------
// Dead-node-sweeper operations metrics (the branch-(b) split-brain
// gate).
// ---------------------------------------------------------------------------

// DeadNodeUnfencedStatefulSkipped marks (1) a confirmed-dead node the
// sweeper REFUSED to fence: branch (b) — no medik8s SNR CR —
// while the node still holds an RWO VolumeAttachment or a StatefulSet
// pod, so the out-of-service taint would risk a split-brain on its
// volumes. Cleared when the node is eventually fenced or recovers.
var DeadNodeUnfencedStatefulSkipped = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_dead_node_unfenced_stateful_skipped",
	Help: "1 while the dead node holds stateful volumes/pods without a medik8s SNR CR — fencing skipped (fail closed against split-brain).",
}, []string{"node"})

// DeadNodeFencedWithoutSNRTotal counts out-of-service fences the
// sweeper applied WITHOUT a medik8s SNR CR backing them (branch (b):
// Ready=Unknown>30m + dead kubelet) — has_volumes records
// whether the node held RWO volumes/StatefulSet pods at decision time
// (those fences carried the DEAD_NODE_SWEEPER_FENCE_UNFENCED_STATEFUL
// override). A sustained rate means the sweeper is deciding node death
// on its own evidence — watch it against the SNR controller.
var DeadNodeFencedWithoutSNRTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_dead_node_fenced_without_snr_total",
	Help: "Out-of-service fences applied without a medik8s SNR CR, by node and whether it held stateful volumes/pods.",
}, []string{"node", "has_volumes"})

// LeaderLeasePreemptionsTotal counts fast dead-leader lease
// preemptions (internal/platform/leaderelect — the
// NeedLeaderElection=false sweep that shortens the controller's own
// leader-election LeaseDuration to 1s when the holder pod is
// deleted/terminating/not-running, its container restarted, or its
// node is NotReady/tainted-dead). The reason label carries which
// dead-holder evidence fired (pod_missing / pod_terminating /
// pod_not_running / container_restarted / node_not_ready /
// node_unreachable). A sustained rate means the active/passive HA
// pair is failing over on dead-node evidence repeatedly — check
// whether the leader's node is flapping rather than truly dead.
var LeaderLeasePreemptionsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_leader_lease_preemptions_total",
	Help: "Leader-election LeaseDuration shortenings applied after the holder proved dead, by holder-dead evidence.",
}, []string{"reason"})

// DryRunActionsTotal counts self-healing mutations suppressed by
// NODE_AUTOMATION_DRY_RUN_MODULES or passiontech.dev/self-heal
// ("audit" / "disabled"), by module and action.
var DryRunActionsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_dry_run_actions_total",
	Help: "Self-healing mutations suppressed by dry-run module allowlist or passiontech.dev/self-heal annotation, by module and action.",
}, []string{"module", "action"})

// PDBUnhealthyPolicyPatchedTotal counts PDBs patched to
// unhealthyPodEvictionPolicy=AlwaysAllow (pdb-deadlock-watchdog).
var PDBUnhealthyPolicyPatchedTotal = prometheus.NewCounter(prometheus.CounterOpts{
	Name: "node_automation_pdb_unhealthy_policy_patched_total",
	Help: "PDBs patched to unhealthyPodEvictionPolicy=AlwaysAllow by the cordoned-block relief — pdb-deadlock-watchdog.",
})

// PDBOverlapping marks (1) pairs/groups of PDBs selecting the same
// non-terminal Pod in a namespace (pdb-deadlock-watchdog).
var PDBOverlapping = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_pdb_overlapping",
	Help: "1 while two or more PodDisruptionBudgets select the same non-terminal Pod in a namespace — pdb-deadlock-watchdog.",
}, []string{"namespace", "pdbs"})

// OrphanedRunsCancelledTotal is retired (Tekton/Shipwright controllers were
// removed from the fleet) and retained as a registered no-op counter solely
// for opscontract.json append-only Prometheus metric-family compatibility.
var OrphanedRunsCancelledTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_orphaned_runs_cancelled_total",
	Help: "Active Tekton PipelineRuns/TaskRuns and Shipwright BuildRuns cancelled after losing all active backing pods >=20m.",
}, []string{"kind", "namespace"})

// SucceededJobsCollectedTotal counts Complete Jobs without
// ttlSecondsAfterFinished older than 7d deleted by failed-jobs-janitor.
var SucceededJobsCollectedTotal = prometheus.NewCounter(prometheus.CounterOpts{
	Name: "node_automation_succeeded_jobs_collected_total",
	Help: "Total Complete Jobs without ttlSecondsAfterFinished older than 7d deleted by failed-jobs-janitor.",
})

// HealPartitionGuardFrozen marks (1) when the centralized cluster
// partition guard (internal/platform/heal) has frozen destructive heals
// cluster-wide due to correlated worker NotReady or NodeCondition transitions.
var HealPartitionGuardFrozen = prometheus.NewGauge(prometheus.GaugeOpts{
	Name: "node_automation_heal_partition_guard_frozen",
	Help: "1 while the centralized platform/heal cluster partition guard freezes destructive heals cluster-wide.",
})

// HealPartitionGuardTripsTotal counts centralized cluster partition
// guard freeze trips, by trigger reason.
var HealPartitionGuardTripsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_heal_partition_guard_trips_total",
	Help: "Centralized platform/heal cluster partition guard freeze trips, by trigger reason.",
}, []string{"reason"})

// EscalationDroppedTotal counts non-blocking guardrail escalations dropped
// by cooldown suppression, bounded queue saturation, or HTTP delivery failure.
var EscalationDroppedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_escalation_dropped_total",
	Help: "Total non-blocking guardrail escalations dropped by reason.",
}, []string{"reason"})

// ClusterTopologyInfo marks (1) the active detected or overridden
// 2D k0smotron cluster topology pair (cp_hosting, k0smotron_mgmt).
var ClusterTopologyInfo = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_cluster_topology_info",
	Help: "1 for the active cluster control-plane topology (cp_hosting, k0smotron_mgmt).",
}, []string{"cp_hosting", "k0smotron_mgmt"})

// GlobalDisruptionBudgetExhausted marks (1) while the unified fleet-wide
// rolling 15m remediation disruption budget is tripped (observe-only by
// default; fails closed when NODE_AUTOMATION_GLOBAL_DISRUPTION_BUDGET_ENFORCE_ENABLED=true).
var GlobalDisruptionBudgetExhausted = prometheus.NewGauge(prometheus.GaugeOpts{
	Name: "node_automation_global_disruption_budget_exhausted",
	Help: "1 while the unified fleet-wide remediation disruption budget is in cool-off.",
})

// CrossControllerOscillationTotal counts detected managedFields revert wars
// where an external controller (Flux/ArgoCD/Karpenter/Descheduler) reverted an
// object shortly after node-automation-controller mutated it.
var CrossControllerOscillationTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_cross_controller_oscillation_total",
	Help: "Total detected cross-controller managedFields revert wars, by external manager.",
}, []string{"manager"})

var (
	clusterTopologyMu     sync.Mutex
	clusterTopologyActive bool
	clusterTopologyLastCP string
	clusterTopologyLastMg string
)

// ObserveClusterTopology exports 1 on the active (cp_hosting, k0smotron_mgmt)
// label pair and removes any previously observed stale pair on transition.
func ObserveClusterTopology(cpHosting string, k0smotronMgmt bool) {
	mgmtLabel := strconv.FormatBool(k0smotronMgmt)
	clusterTopologyMu.Lock()
	defer clusterTopologyMu.Unlock()
	if clusterTopologyActive && (clusterTopologyLastCP != cpHosting || clusterTopologyLastMg != mgmtLabel) {
		ClusterTopologyInfo.DeleteLabelValues(clusterTopologyLastCP, clusterTopologyLastMg)
	}
	ClusterTopologyInfo.WithLabelValues(cpHosting, mgmtLabel).Set(1)
	clusterTopologyActive = true
	clusterTopologyLastCP = cpHosting
	clusterTopologyLastMg = mgmtLabel
}

// operationsCollectors lists every vector declared in this file, in
// declaration order; the single init() below registers the table, so
// registration order stays byte-stable and adding a metric touches
// only this file.
var operationsCollectors = []prometheus.Collector{
	PDBDrainBlocked, StuckTerminatingResources,
	VolumeAttachmentsCleanedTotal,
	ZombieSidecarPodsReapedTotal, OrphanEndpointSlicesCleanedTotal,
	StatefulSetOnDeletePodsRolledTotal,
	CronJobTooManyMissedStarts,
	VolumeAttachmentFinalizersRemovedTotal,
	CFTunnelWedgePodsDeletedTotal, HealBudgetExhaustedTotal,
	HealGitOpsConflictTotal, HealTargetCircuitBrokenTotal,
	StatefulSetOnDeleteDragonflyUnsyncedSkipped,
	DeadNodeUnfencedStatefulSkipped, DeadNodeFencedWithoutSNRTotal,
	LeaderLeasePreemptionsTotal,
	DryRunActionsTotal,
	PDBUnhealthyPolicyPatchedTotal, PDBOverlapping,
	OrphanedRunsCancelledTotal, SucceededJobsCollectedTotal,
	HealPartitionGuardFrozen, HealPartitionGuardTripsTotal,
	EscalationDroppedTotal,
	ClusterTopologyInfo,
	GlobalDisruptionBudgetExhausted, CrossControllerOscillationTotal,
}

func init() {
	for _, c := range operationsCollectors {
		ctrlmetrics.Registry.MustRegister(c)
	}
}
