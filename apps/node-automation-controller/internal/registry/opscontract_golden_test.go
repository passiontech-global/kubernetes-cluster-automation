// opscontract_golden_test.go — golden pins for the byte-stable ops
// contract: the module registry table (Name/Group in table order —
// row order IS the boot order and the health-sweep order), the
// Prometheus metric family names (metric names are scraped by live
// PrometheusRules; a rename silently breaks alerts), and the
// annotation/label/taint key consts (annos.go). Any drift — a
// renamed row, a re-grouped module, an inserted/reordered row, a
// renamed metric, a changed key value — fails here and may only
// ship with a conscious golden update in this file.
package registry

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// goldenRegistryRows is a frozen copy of the registry table in
// registry.go, in order. Row order is contract twice over: it is the
// boot order AND, inside the health section, the cluster-health
// sweep order (the historical kuberhealthy sequence). Group is the
// blast-radius set the -modules @-entries select on.
var goldenRegistryRows = []struct{ Name, Group string }{
	{"konnectivity-patcher", "system"},
	{"fluent-bit-config-roller", "system"},
	{"coredns-stale-watchdog", "system"},
	{"coredns-patcher", "system"},
	{"metrics-server-patcher", "system"},
	{"cf-tunnel-proxy-watchdog", "system"},
	{"statefulset-ondelete-roller", "system"},
	{"calico-controllers-patcher", "system"},
	{"cilium-taint-reaper", "node"},
	{"descheduler-storm-gate", "node"},
	{"node-labeler", "node"},
	{"kubelet-liveness-reaper", "node"},
	{"partition-pod-evictor", "node"},
	{"dead-node-sweeper", "node"},
	{"csr-watcher", "node"},
	{"pdb-deadlock-watchdog", "node"},
	{"admission-webhook-guard", "apiserver"},
	{"apiserver-endpoint-guard", "apiserver"},
	{"apiservice-guard", "apiserver"},
	{"failed-jobs-janitor", "janitors"},
	{"evicted-pod-janitor", "janitors"},
	{"cronjob-catchup", "janitors"},
	{"concourse-workdir-janitor", "janitors"},
	{"volumeattachment-cleaner", "janitors"},
	{"zombie-sidecar-reaper", "janitors"},
	{"orphan-endpointslice-cleaner", "janitors"},
	{"helmrelease-unlocker", "integration"},
	{"externalsecret-nudge", "integration"},
	{"certmanager-reaper", "integration"},
	{"cilium-identity-auditor", "integration"},
	{"cert-drift-auditor", "integration"},
	{"velero-backup-auditor", "integration"},
	{"dns-status-internal", "health"},
	{"http-content-check", "health"},
	{"pod-restarts", "health"},
	{"pod-status-check", "health"},
	{"resource-quota-check", "health"},
	{"kcm-workqueue-watchdog", "health"},
	{"operator-workqueue-watchdog", "health"},
	{"stateful-masterless-services", "health"},
	{"rabbitmq-suspended-listener", "health"},
	{"localpv-stranded-pods", "health"},
	{"olm-subscription-health", "health"},
	{"scheduler-watchdog", "health"},
	{"mesh-controlplane-watchdog", "health"},
	{"node-hang-precordon", "health"},
	{"linkerd-endpoint-sync", "health"},
	{"scylla-cluster-health", "health"},
	{"flux-helmrelease-retries", "health"},
	{"percona-cluster-quorum", "health"},
	{"cilium-bpf-map-pressure", "health"},
	{"linkerd-protocol-detection-stall", "health"},
	{"coredns-upstream", "health"},
	{"cilium-node-ipam-exhaustion", "health"},
	{"namespace-terminating-wedged", "health"},
	{"argocd-app-stuck", "health"},
	{"kargo-promotion-health", "health"},
	{"rabbitmq-quorum-health", "health"},
	{"dragonfly-replica-sync-storm", "health"},
	{"image-pull-storm", "health"},
	{"api-object-sprawl-report-gc", "health"},
	{"cpu-steal-taint-sync", "health"},
	{"cilium-missing-endpoint", "health"},
	{"linkerd-h2-stream-guard", "health"},
	{"cloudflared-tunnel-health", "health"},
	{"liqo-tunnel-health", "health"},
	{"konnectivity-tunnel-health", "health"},
	{"postgres-wal-archive-guard", "health"},
	{"scylla-compaction-schema-guard", "health"},
	{"nats-jetstream-health", "health"},
	{"keda-scaledobject-guard", "health"},
	{"gateway-route-health", "health"},
	{"controller-lease-guard", "health"},
	{"pvc-resize-stall-guard", "health"},
	{"endpointslice-zone-starvation", "health"},
	{"linkerd-outlier-guard", "health"},
	{"node-condition-sweeper", "health"},
	{"onepassword-connect-sync-probe", "health"},
	{"linkerd-sidecar-oom-guard", "health"},
	{"cilium-datapath-map-guard", "health"},
	{"cilium-l2-lease-guard", "health"},
	{"observability-pipeline-guard", "health"},
	{"apiserver-relist-storm-breaker", "health"},
	{"flux-kustomization-health", "health"},
	{"workload-scale-flapping", "health"},
	{"imagepull-secret-auditor", "health"},
	{"cluster-health-probes", "health"},
	// argocd-agent-spin — argocd-agent spin healer.
	{"argocd-agent-spin", "health"},
	// apiserver-node-reachability — apiserver-dark node detector +
	// webhook-backend evacuee.
	{"apiserver-node-reachability", "health"},
	// apf-selfheal-shield — APF PriorityLevelConfiguration/FlowSchema
	// converge check.
	{"apf-selfheal-shield", "health"},
	// The three L3 workload/drain unstickers — appended last.
	{"statefulset-rollout-unstick", "health"},
	{"daemonset-rollout-wedge", "health"},
	{"cronjob-forbid-zombie", "health"},
	// The six self-healing wave-2 checks — appended after the
	// existing roster per the plan.
	{"apiserver-write-storm-breaker", "health"},
	{"critical-daemonset-starvation", "health"},
	{"coredns-forward-saturation", "health"},
	{"hpa-scaling-guard", "health"},
	{"deployment-rollout-wedge", "health"},
	{"subpath-config-drift", "health"},
	// Self-healing wave-3 checks — appended at end.
	{"service-selector-blackhole", "health"},
	{"topology-spread-zone-deadlock", "health"},
	// Wave 4A checks — appended at end.
	{"admission-security-guard", "health"},
	// Wave 4B checks — appended at end.
	{"cilium-policy-bgp-guard", "health"},
	{"service-traffic-policy-guard", "health"},
	{"pvc-lifecycle-guard", "health"},
	{"workload-admission-block-guard", "health"},
	// Wave 4C checks — appended at end.
	{"gitops-mass-prune-guard", "health"},
	{"image-resilience-auditor", "health"},
	// Wave 5 checks — appended at end.
	{"volumesnapshot-lifecycle-guard", "health"},
	{"dra-claim-wedge-guard", "health"},
	{"pod-resize-wedge-guard", "health"},
	{"ingress-nginx-retirement-guard", "health"},
	{"workload-connection-skew-guard", "health"},
	// Wave 6 checks — appended at end.
	{"pvc-auto-expand", "health"},
	{"oom-inplace-resize-guard", "health"},
	{"netpol-egress-lockout-guard", "health"},
	{"service-cidr-exhaustion-guard", "health"},
	{"root-ca-drift-guard", "health"},
	{"kms-secret-canary-guard", "health"},
	{"crd-stored-versions-guard", "health"},
	{"autoscaler-quota-posture-guard", "health"},
	{"zone-gray-failure-guard", "health"},
	{"init-container-wedge-guard", "health"},
	// Wave 7 standalone checks — appended at end.
	{"readiness-gate-wedge-guard", "health"},
	{"scheduling-gate-wedge-guard", "health"},
	{"workload-dangling-refs-guard", "health"},
	{"service-lb-lifecycle-guard", "health"},
	{"apiserver-admission-token-guard", "health"},
	{"k8s-upgrade-gang-guard", "health"},
	{"cluster-hygiene-guard", "health"},
	// Wave 8 standalone checks — appended at end.
	{"csi-stale-volume-inuse-guard", "health"},
	{"autoscaler-runaway-breaker", "health"},
	{"pod-terminating-sigkill-guard", "health"},
	{"service-endpoints-hygiene-guard", "health"},
	{"env-secret-config-drift", "health"},
	{"cronjob-allow-runaway-guard", "health"},
	{"apiserver-event-churn-guard", "health"},
	{"kyverno-updaterequest-guard", "health"},
	// Wave 9 standalone checks — appended at end.
	{"kms-secret-migrator", "health"},
	{"liveness-probe-cascade-guard", "health"},
	{"cpu-cfs-throttle-guard", "health"},
	{"autoscaler-nodeclaim-guard", "health"},
	{"externaldns-health-guard", "health"},
	{"argo-rollouts-guard", "health"},
	{"flux-image-automation-guard", "health"},
	{"distributed-csi-lock-guard", "health"},
	{"datastore-wedge-guard", "health"},
	// Wave 10 standalone checks — appended at end.
	{"apf-quarantine-breaker", "health"},
	{"k8s-version-skew-api-guard", "health"},
	{"native-sidecar-health-guard", "health"},
	{"workload-graceful-shutdown-auditor", "health"},
	{"kube-proxy-sync-guard", "health"},
	{"etcd-cluster-health-guard", "health"},
	{"mounted-secret-reload-guard", "health"},
	// Wave 11 standalone checks — appended at end.
	{"multicluster-mesh-trust-guard", "health"},
	{"crossplane-resilience-guard", "health"},
	{"gpu-fleet-straggler-guard", "health"},
	// Wave 12 standalone checks — appended at end.
	{"ssa-field-manager-war-guard", "health"},
	{"sa-token-cert-lifecycle-guard", "health"},
	{"ai-training-gang-guard", "health"},
	{"istio-ambient-envoy-guard", "health"},
	{"volsync-dr-rpo-guard", "health"},
	{"spot-termination-coord-guard", "health"},
	// Wave 13 standalone checks — appended at end.
	{"cilium-egress-gateway-guard", "health"},
	{"vip-bgp-speaker-guard", "health"},
	{"scheduler-preemption-storm-guard", "health"},
	{"otel-collector-pipeline-guard", "health"},
	{"ai-inference-lws-guard", "health"},
	{"vault-secrets-sync-guard", "health"},
	{"kubevirt-vmi-migration-guard", "health"},
	// Wave 14B standalone checks — appended at end.
	{"inference-pool-epp-guard", "health"},
	{"kafka-connect-rebalance-guard", "health"},
	{"workflow-compute-guard", "health"},
	{"cloud-workload-identity-guard", "health"},
	{"cloud-cni-nat-guard", "health"},
}

// goldenMetricFamilies is the frozen set of metric family names the
// fleet exposes on :9115/metrics — every vector declared in
// internal/metrics plus the per-check private gauges registered in
// check files' init() calls (see internal/metrics/core.go). Compiled
// statically (sourced from the literal metric Name: opts across
// internal/) because a Vec family only appears in a Gather() once it
// holds at least one series, so a live gather is incomplete by
// construction; the live check below still guards against surprise
// runtime families and against registration nondeterminism.
var goldenMetricFamilies = []string{
	"node_automation_analysisrun_stuck",
	"node_automation_api_object_count",
	"node_automation_apiserver_jwks_kid_skew",
	"node_automation_apiserver_quarantined",
	"node_automation_apiserver_relist_storm",
	"node_automation_apiserver_rv_gap",
	"node_automation_apiservice_unavailable",
	"node_automation_apiservice_unblock_heals_total",
	"node_automation_argocd_app_stuck",
	"node_automation_cftunnel_gateway_sync_error",
	"node_automation_cftunnel_wedge_pods_deleted_total",
	"node_automation_cilium_active_identities",
	"node_automation_cilium_bpf_map_pressure",
	"node_automation_cilium_datapath_degraded",
	"node_automation_cilium_identities_collected_total",
	"node_automation_cilium_ipam_free_ratio",
	"node_automation_cilium_l2_stale_lease",
	"node_automation_cilium_linkerd_socklb_conflict",
	"node_automation_cilium_missing_cep_pods",
	"node_automation_cloudflared_endpoint_bounced_total",
	"node_automation_cloudflared_tunnel_degraded",
	"node_automation_cnpg_cluster_unhealthy",
	"node_automation_controller_lease_thrashing",
	"node_automation_controller_lease_unhealthy",
	"node_automation_controlplane_pod_heals_total",
	"node_automation_coredns_upstream_failing",
	"node_automation_crd_conversion_webhook_unhealthy",
	"node_automation_cronjob_too_many_missed_starts",
	"node_automation_db_backup_unhealthy",
	"node_automation_dead_node_fenced_without_snr_total",
	"node_automation_dead_node_unfenced_stateful_skipped",
	"node_automation_dragonfly_masterless_pod_heals_total",
	"node_automation_dragonfly_replica_sync_storm",
	"node_automation_ephemeral_reports_deleted_total",
	"node_automation_ephemeral_reports_orphaned",
	"node_automation_externalsecret_empty_key",
	"node_automation_externalsecret_storm_suppressed",
	"node_automation_flux_kustomization_stuck",
	"node_automation_flux_source_reconciles_triggered_total",
	"node_automation_gateway_route_unhealthy",
	"node_automation_gateway_route_zero_endpoints",
	"node_automation_heal_budget_exhausted_total",
	"node_automation_heal_gitops_conflict_total",
	"node_automation_heal_target_circuit_broken_total",
	"node_automation_helm_hook_jobs_cleaned_total",
	"node_automation_helm_release_secrets_excess",
	"node_automation_helm_release_secrets_pruned_total",
	"node_automation_helm_secrets_pruned_total",
	"node_automation_helm_stall_unwedges_total",
	"node_automation_image_pull_backoff",
	"node_automation_imagepull_secret_unhealthy",
	"node_automation_kargo_promotion_stuck",
	"node_automation_kargo_warehouse_unhealthy",
	"node_automation_kcm_workqueue_frozen",
	"node_automation_keda_scaledobject_unhealthy",
	"node_automation_kine_large_object_bytes",
	"node_automation_konnectivity_agent_half_open",
	"node_automation_leader_lease_preemptions_total",
	"node_automation_linkerd_endpoint_desync",
	"node_automation_linkerd_gitops_opaque_drift",
	"node_automation_linkerd_h2_stream_stalled",
	"node_automation_linkerd_init_deadlock_pods",
	"node_automation_linkerd_opaque_port_missing",
	"node_automation_linkerd_outbound_balancer_wedged",
	"node_automation_linkerd_outlier_pods",
	"node_automation_linkerd_proxy_identity_stalled",
	"node_automation_linkerd_proxy_oomkilled",
	"node_automation_linkerd_sidecar_oom",
	"node_automation_linkerd_trust_anchor_skew",
	"node_automation_liqo_endpoint_changed_total",
	"node_automation_liqo_peer_unhealthy",
	"node_automation_localpv_ephemeral_heals_total",
	"node_automation_localpv_stranded_pods",
	"node_automation_localpv_stranded_stateful_pod",
	"node_automation_namespace_terminating_wedged",
	"node_automation_nats_jetstream_unhealthy",
	"node_automation_node_condition_sweeps_total",
	"node_automation_node_cpu_steal_tainted",
	"node_automation_node_hang_cordons_total",
	"node_automation_node_hang_uncordons_total",
	"node_automation_observability_pipeline_degraded",
	"node_automation_olm_operator_heals_total",
	"node_automation_olm_unhealthy_resources",
	"node_automation_onepassword_connect_sync_unhealthy",
	"node_automation_operator_workqueue_frozen",
	"node_automation_operator_workqueue_heals_total",
	"node_automation_orphan_endpointslices_cleaned_total",
	"node_automation_pdb_drain_blocked",
	"node_automation_percona_cluster_degraded",
	"node_automation_postgres_inactive_slot_wal_bloat",
	"node_automation_postgres_wal_archive_unhealthy",
	"node_automation_pvc_provisioner_heals_total",
	"node_automation_pvc_provisioning_stalled",
	"node_automation_pvc_resize_stalled",
	"node_automation_rabbitmq_quorum_unhealthy",
	"node_automation_rabbitmq_suspended_heals_total",
	"node_automation_reconcile_errors_total",
	"node_automation_registry_pull_outage",
	"node_automation_replicated_secret_drift",
	"node_automation_scheduler_frozen",
	"node_automation_scheduler_preemption_storm",
	"node_automation_scylla_compaction_backlog",
	"node_automation_scylla_overload_stall",
	"node_automation_scylla_schema_split",
	"node_automation_scylla_shard_imbalance",
	"node_automation_scylla_unhealthy",
	"node_automation_service_topology_zone_starved",
	"node_automation_stateful_master_site_skew",
	"node_automation_stateful_service_multiple_masters",
	"node_automation_stateful_service_zero_endpoints",
	"node_automation_statefulset_ondelete_dragonfly_unsynced_skipped_total",
	"node_automation_statefulset_ondelete_pods_rolled_total",
	"node_automation_stuck_terminating_resources",
	"node_automation_tls_secret_days_to_expiry",
	"node_automation_trust_bundle_days_to_expiry",
	"node_automation_unmeshed_pods",
	"node_automation_unmeshed_pods_recreated_total",
	"node_automation_velero_backup_empty_or_errored",
	"node_automation_velero_backup_stuck",
	"node_automation_velero_bsl_unavailable",
	"node_automation_velero_data_movement_wedged",
	"node_automation_velero_podvolumebackup_wedged",
	"node_automation_velero_podvolumerestore_wedged",
	"node_automation_velero_repo_unhealthy",
	"node_automation_velero_schedule_paused",
	"node_automation_velero_wedged_objects_cleaned_total",
	"node_automation_volumeattachment_finalizers_removed_total",
	"node_automation_volumeattachments_cleaned_total",
	"node_automation_webhook_ca_bundle_days_to_expiry",
	"node_automation_webhook_ca_bundle_mismatch",
	"node_automation_webhook_circuit_breaker_trips_total",
	// bootwebhooks — medik8s boot fail-open enforcement (not alphabetical, new row).
	"node_automation_boot_webhook_failopen_total",
	"node_automation_webhook_circuit_broken",
	"node_automation_webhook_heartbeat_resource_exposed",
	"node_automation_webhook_missing_critical_ns_exclusion",
	"node_automation_workload_scale_flapping",
	"node_automation_zombie_sidecar_pods_reaped_total",
	// argocd-agent-spin — argocd-agent spin gauge.
	"node_automation_argocd_agent_spin",
	// apiserver-node-reachability — apiserver-dark node gauge.
	"node_automation_apiserver_node_dark",
	// apf-selfheal-shield — APF shield degraded gauge.
	"node_automation_apf_shield_degraded",
	// L3 unstickers — rollout-wedge gauges + PDB relief counter.
	"node_automation_statefulset_rollout_wedged",
	"node_automation_daemonset_rollout_wedged",
	"node_automation_cronjob_forbid_stalled",
	"node_automation_pdb_unhealthy_policy_patched_total",
	"shell_operator_hook_run_errors_total",
	// Self-healing wave-2 — the six new check gauges (appended, not
	// alphabetical, same convention as the rows above).
	"node_automation_apiserver_write_storm",
	"node_automation_critical_daemonset_starvation",
	"node_automation_coredns_forward_saturation",
	"node_automation_hpa_scaling_unhealthy",
	"node_automation_deployment_rollout_wedge",
	"node_automation_subpath_config_drift",
	// Self-healing wave-3 metrics.
	"node_automation_webhook_admission_degraded",
	"node_automation_webhook_excessive_timeout",
	"node_automation_tls_live_socket_drift",
	"node_automation_service_blackhole",
	"node_automation_topology_zone_deadlock",
	// Wave 4A metrics.
	"node_automation_cel_policy_circuit_broken",
	"node_automation_cel_policy_critical_ns_exposed",
	"node_automation_cel_policy_actions_total",
	"node_automation_prometheus_head_series",
	"node_automation_prometheus_cardinality_culprit",
	"node_automation_admission_webhook_exposed",
	"node_automation_anonymous_rbac_binding",
	// Wave 4B metrics.
	"node_automation_cilium_policy_error",
	"node_automation_cilium_bgp_peer_down",
	"node_automation_service_traffic_policy_degraded",
	"node_automation_endpointslice_terminating_stuck",
	"node_automation_workload_missing_prestop",
	"node_automation_pvc_pending_deadlock",
	"node_automation_pod_fsgroup_stall",
	"node_automation_pv_released_stale",
	"node_automation_volumesnapshot_failed",
	"node_automation_workload_admission_blocked",
	// Wave 4C metrics.
	"node_automation_api_object_sprawl_count",
	"node_automation_sprawl_history_deleted_total",
	"node_automation_coredns_nxdomain_ratio",
	"node_automation_gitops_mass_prune_alert",
	"node_automation_gitops_mass_prune_suspends_total",
	"node_automation_workload_image_resilience_risk",
	// Wave 5 metrics.
	"node_automation_pod_resize_wedged",
	"node_automation_ingress_nginx_retirement_detected",
	"node_automation_volumesnapshot_stuck",
	"node_automation_imagepull_missing_secret",
	"node_automation_dra_claim_wedged",
	"node_automation_dra_claim_heals_total",
	"node_automation_velero_restore_stuck",
	"node_automation_orphan_scrape_crd_count",
	"node_automation_workload_connection_skew",
	// Wave 6 metrics.
	"node_automation_pvc_low_free_space",
	"node_automation_oom_inplace_resize_burst",
	"node_automation_netpol_egress_lockout",
	"node_automation_service_cidr_exhaustion",
	"node_automation_root_ca_drift",
	"node_automation_kms_secret_canary_unhealthy",
	"node_automation_crd_stored_versions_drift",
	"node_automation_vpa_hpa_conflict",
	"node_automation_quota_without_limitrange",
	"node_automation_system_priorityclass_abuse",
	"node_automation_zone_gray_failure",
	"node_automation_zone_gray_shed",
	"node_automation_pdb_overlapping",
	"node_automation_init_container_wedged",
	// Wave 7 standalone check metrics.
	"node_automation_pod_readiness_gate_wedged",
	"node_automation_pod_scheduling_gate_wedged",
	"node_automation_workload_dangling_ref",
	"node_automation_service_lb_lifecycle_stuck",
	"node_automation_apiserver_admission_token_anomaly",
	"node_automation_k8s_upgrade_gang_issue",
	"node_automation_cluster_hygiene_issue",
	// Wave 7 extension metrics.
	"node_automation_daemonset_rollout_deadlock",
	"node_automation_rwo_rollingupdate_deadlock",
	"node_automation_csinode_volume_pressure",
	"node_automation_storageclass_default_anomaly",
	"node_automation_gateway_route_conflict",
	"node_automation_gitops_applicationset_unhealthy",
	"node_automation_hpa_max_replicas_saturated",
	"node_automation_certmanager_issuer_unhealthy",
	// Wave 8 metrics (standalone + extension metrics).
	"node_automation_apiserver_cluster_events_total",
	"node_automation_apiserver_event_flooder",
	"node_automation_apiserver_write_churn_rps",
	"node_automation_autoscaler_runaway",
	"node_automation_cel_policy_binding_dangling",
	"node_automation_cel_policy_expression_error",
	"node_automation_cert_drift_cainjector_bounces_total",
	"node_automation_certmanager_acme_solvers_collected_total",
	"node_automation_cronjob_allow_runaway",
	"node_automation_csi_stale_volume_inuse",
	"node_automation_deployment_antiaffinity_wedge",
	"node_automation_env_secret_config_drift",
	"node_automation_headless_service_missing_publish_not_ready",
	"node_automation_image_pull_recovery_deletes_total",
	"node_automation_kyverno_updaterequests_stuck",
	"node_automation_lb_ippool_exhausted",
	"node_automation_lb_ippool_warning",
	"node_automation_pod_non_oom_sigkill",
	"node_automation_pod_terminating_stuck",
	"node_automation_pvc_low_free_inodes",
	"node_automation_pvc_orphan_sts",
	"node_automation_service_endpoints_over_capacity",
	"node_automation_service_lb_vip_conflict",
	"node_automation_succeeded_jobs_collected_total",
	"node_automation_dry_run_actions_total",
	"node_automation_cnpg_standby_reseeds_total",
	"node_automation_nebula_cert_rotator_triggers_total",
	"node_automation_orphaned_runs_cancelled_total",
	"node_automation_observability_ring_stale_peers",
	"node_automation_observability_ring_peers_forgotten_total",
	"node_automation_vmagent_queue_evictions_total",
	"node_automation_cftunnel_gateway_sync_heals_total",
	// Wave 9 standalone check metrics.
	"node_automation_kms_secret_migration_progress",
	"node_automation_kms_secrets_unmigrated",
	"node_automation_liveness_probe_cascade",
	"node_automation_cpu_cfs_throttled",
	"node_automation_autoscaler_nodeclaim_stuck",
	"node_automation_externaldns_unhealthy",
	"node_automation_argo_rollout_unhealthy",
	"node_automation_flux_image_automation_unhealthy",
	"node_automation_distributed_csi_lock_wedged",
	"node_automation_datastore_wedge",
	// Wave 9 extension + thermal metrics.
	"node_automation_webhook_posture_risk",
	"node_automation_psa_drift_violations",
	"node_automation_unbounded_emptydir",
	"node_automation_image_pull_ratelimit",
	"node_automation_eso_store_ratelimited",
	"node_automation_externalsecret_short_refresh_interval",
	"node_automation_cpu_thermal_tainted",
	// Wave 10 standalone + extension check metrics.
	"node_automation_apf_quarantine_storm",
	"node_automation_apf_quarantine_active",
	"node_automation_etcd_cluster_issue",
	"node_automation_k8s_version_skew",
	"node_automation_helm_removed_api",
	"node_automation_mounted_secret_drift",
	"node_automation_native_sidecar_unhealthy",
	"node_automation_workload_graceful_shutdown_hazard",
	"node_automation_kube_proxy_sync_degraded",
	"node_automation_kube_proxy_nft_comment_risk",
	"node_automation_preemption_loop_active",
	"node_automation_postgres_xid_pressure",
	"node_automation_postgres_idle_in_tx_long",
	"node_automation_karpenter_nodepool_limit_saturated",
	"node_automation_karpenter_consolidation_thrash",
	"node_automation_ceph_cluster_degraded",
	// Wave 11 standalone check metrics.
	"node_automation_clustermesh_degraded",
	"node_automation_mesh_trust_bundle_unhealthy",
	"node_automation_crossplane_mass_delete_detected",
	"node_automation_crossplane_provider_degraded",
	"node_automation_gpu_straggler_node",
	"node_automation_gpu_zombie_workload",
	// Wave 12 standalone + extension check metrics.
	"node_automation_ghost_ephemeral_storage_risk",
	"node_automation_pvc_volume_attributes_modify_stuck",
	"node_automation_capi_paused_forgotten",
	"node_automation_cloud_network_quota_exhausted",
	"node_automation_ssa_field_manager_war",
	"node_automation_sa_token_cert_issue",
	"node_automation_ai_training_gang_stall",
	"node_automation_istio_envoy_issue",
	"node_automation_volsync_dr_issue",
	"node_automation_spot_termination_active",
	// Wave 13 standalone + extension check metrics.
	"node_automation_cilium_egress_gateway_degraded",
	"node_automation_vip_speaker_degraded",
	"node_automation_scheduler_preemption_storm_guard",
	"node_automation_otel_collector_degraded",
	"node_automation_ai_inference_degraded",
	"node_automation_vault_secrets_degraded",
	"node_automation_kubevirt_migration_degraded",
	"node_automation_pvc_populator_missing",
	"node_automation_csi_storage_capacity_issue",
	"node_automation_karpenter_nodeclass_drift",
	// Wave 14A.2 sibling extension metrics.
	"node_automation_dra_resourceslice_stale",
	"node_automation_capi_control_degraded",
	"node_automation_storage_version_migration_stalled",
	"node_automation_pv_zone_affinity_stranded",
	"node_automation_job_tracking_wedge",
	// Wave 14B.1 standalone check metrics.
	"node_automation_inference_pool_degraded",
	"node_automation_kafka_connect_degraded",
	"node_automation_workflow_compute_degraded",
	// Wave 14B.2 standalone check metrics.
	"node_automation_cloud_workload_identity_degraded",
	"node_automation_cloud_cni_nat_degraded",
}

// goldenAnnoKeys freezes every exported annotation/label/taint key
// const in internal/platform/kube/annos.go. Values are the ops
// contract — external-owned keys (fluent-bit, kured, flux, kargo)
// must never change at all; internal-owned renames read as "never
// stamped" to persistence.
var goldenAnnoKeys = []struct{ Key, Value string }{
	{"AnnoLastHelmUnlock", "passiontech.dev/last-helm-unlock"},
	{"AnnoLastHelmStallUnwedge", "passiontech.dev/last-helm-stall-unwedge"},
	{"AnnoLastImmutableJobHeal", "passiontech.dev/last-immutable-job-heal"},
	{"AnnoLastSourceNudge", "passiontech.dev/last-source-nudge"},
	{"AnnoLastESNudge", "passiontech.dev/last-es-nudge"},
	{"AnnoLastOperatorHeal", "passiontech.dev/last-operator-heal"},
	{"AnnoLastDragonflyOperatorHeal", "passiontech.dev/last-dragonfly-operator-heal"},
	{"AnnoLastDragonflyPodHeal", "passiontech.dev/last-dragonfly-pod-heal"},
	{"AnnoACMEOrderResets", "passiontech.dev/acme-order-resets"},
	{"AnnoStartingDeadlinePatched", "passiontech.dev/starting-deadline-patched"},
	{"AnnoEphemeralLocalPV", "passiontech.dev/ephemeral-localpv"},
	{"AnnoPreCordonedBy", "passiontech.dev/precordoned-by"},
	{"AnnoAutoRollOnDelete", "passiontech.dev/auto-roll-ondelete"},
	{"AnnoEvictOnPartition", "passiontech.dev/evict-on-partition"},
	{"AnnoQuarantinedEndpoints", "passiontech.dev/quarantined-endpoints"},
	{"AnnoCircuitBrokenWebhooks", "passiontech.dev/circuit-broken-webhooks"},
	{"AnnoLastCoreDNSRestart", "passiontech.dev/last-coredns-restart"},
	{"AnnoCatchup", "passiontech.dev/catchup"},
	{"LabelMissedCatchup", "passiontech.dev/missed-catchup"},
	{"AnnoCronJobMaxActiveDuration", "passiontech.dev/max-active-duration"},
	{"AnnoConcourseBaselineNodeFSGiB", "passiontech.dev/baseline-nodefs-gib"},
	{"AnnoWatchdogForceResync", "passiontech.dev/force-resync"},
	{"AnnoStormGateHold", "passiontech.dev/storm-gate-hold"},
	{"AnnoStormGateDecision", "passiontech.dev/storm-gate-decision"},
	{"AnnoFirstSeenKSMWedge", "passiontech.dev/first-seen-ksm-wedge"},
	{"AnnoFirstSeenCPUStealClear", "passiontech.dev/first-seen-cpu-steal-clear"},
	{"AnnoFirstSeenKedaScaledObject", "passiontech.dev/first-seen-keda-scaledobject"},
	{"AnnoFirstSeenRabbitQuorum", "passiontech.dev/first-seen-rabbitmq-quorum"},
	{"AnnoFirstSeenRabbitSuspended", "passiontech.dev/first-seen-rabbitmq-suspended"},
	{"AnnoFirstSeenDragonflyLinkStorm", "passiontech.dev/first-seen-dragonfly-linkstorm"},
	{"AnnoFirstSeenOLMUnhealthy", "passiontech.dev/first-seen-olm-unhealthy"},
	{"AnnoFirstSeenStatefulMasterless", "passiontech.dev/first-seen-stateful-masterless"},
	{"AnnoFirstSeenOperatorWorkqueue", "passiontech.dev/first-seen-operator-workqueue"},
	{"AnnoFirstSeenLinkerdEndpointSync", "passiontech.dev/first-seen-linkerd-endpoint-sync"},
	{"AnnoFirstSeenArgoCDAppStuck", "passiontech.dev/first-seen-argocd-app-stuck"},
	{"AnnoFirstSeenStormGateHold", "passiontech.dev/first-seen-storm-gate-hold"},
	{"AnnoFirstSeenNHCPause", "passiontech.dev/first-seen-nhc-pause"},
	{"AnnoLastLinkerdOpaquePatch", "passiontech.dev/last-linkerd-opaque-patch"},
	{"AnnoLastKargoRefresh", "passiontech.dev/last-kargo-refresh"},
	{"AnnoAllowEmptySecretKey", "passiontech.dev/allow-empty-secret-key"},
	{"AnnoRolledConfigHash", "passiontech.dev/rolled-config-hash"},
	{"TaintKubeletUnresponsive", "passiontech.dev/kubelet-unresponsive"},
	{"TaintNetworkPartitioned", "passiontech.dev/network-partitioned"},
	{"TaintCPUSteal", "passiontech.dev/cpu-steal"},
	{"TaintApiserverUnreachable", "passiontech.dev/apiserver-unreachable"},
	{"AnnoFluentConfigHash", "fluent.io/config-hash"},
	{"TaintKuredNodeReboot", "weave.works/kured-node-reboot"},
	{"AnnoFluxRequestedAt", "reconcile.fluxcd.io/requestedAt"},
	{"AnnoFluxResetAt", "reconcile.fluxcd.io/resetAt"},
	{"AnnoFluxForceAt", "reconcile.fluxcd.io/forceAt"},
	{"AnnoKargoRefresh", "kargo.akuity.io/refresh"},
	{"AnnoLastLinkerdIssuerRollout", "passiontech.dev/last-linkerd-issuer-rollout"},
	{"AnnoLastLinkerdEndpointSyncHeal", "passiontech.dev/last-linkerd-endpoint-sync-heal"},
	{"AnnoLastOLMOperatorHeal", "passiontech.dev/last-olm-operator-heal"},
	{"AnnoLastLocalPVProvisionerHeal", "passiontech.dev/last-localpv-provisioner-heal"},
	{"TaintNodeHangPreCordon", "passiontech.dev/node-hang-precordon"},
	{"AnnoVolumeSelectedNode", "volume.kubernetes.io/selected-node"},
	{"AnnoRelistStormSuspend", "passiontech.dev/relist-storm-suspend"},
	{"AnnoRelistStormSuspendedBy", "passiontech.dev/relist-storm-suspended-by"},
	// Self-healing wave-2 stamps.
	{"AnnoWriteStormSuspendedBy", "passiontech.dev/write-storm-suspended-by"},
	{"AnnoWriteStormExempt", "passiontech.dev/write-storm-exempt"},
	{"AnnoCoreDNSBoostUntil", "passiontech.dev/coredns-boost-until"},
	{"AnnoCoreDNSBoostBase", "passiontech.dev/coredns-boost-base"},
	{"AnnoLastHPAHeal", "passiontech.dev/last-hpa-heal"},
	{"AnnoLastDeploymentUnstick", "passiontech.dev/last-deployment-unstick"},
	{"AnnoSubPathReloadOptOut", "passiontech.dev/subpath-reload-opt-out"},
	{"AnnoLastSubPathReload", "passiontech.dev/last-subpath-reload"},
	{"AnnoFirstSeenHPA", "passiontech.dev/first-seen-hpa-scaling"},
	// Self-healing wave-3 stamps.
	{"AnnoWebhookNeverFailOpen", "passiontech.dev/webhook-never-fail-open"},
	{"AnnoLastCertDriftRollout", "passiontech.dev/last-cert-drift-rollout"},
	{"AnnoCertDriftReloadOptOut", "passiontech.dev/cert-drift-reload-opt-out"},
	{"AnnoCertDriftReloadOptIn", "passiontech.dev/cert-drift-reload-opt-in"},
	{"AnnoTopologyRelaxedBy", "passiontech.dev/topology-relaxed-by"},
	{"AnnoTopologyRelaxOptOut", "passiontech.dev/topology-relax-opt-out"},
	{"AnnoTopologyRelaxOptIn", "passiontech.dev/topology-relax-opt-in"},
	// Wave 4 stamps.
	{"AnnoCircuitBrokenCELPolicy", "passiontech.dev/circuit-broken-cel-policy"},
	{"AnnoMassPruneGuard", "passiontech.dev/mass-prune-guard"},
	{"AnnoMassPruneExpected", "passiontech.dev/mass-prune-expected"},
	{"AnnoMassPruneSuspendedBy", "passiontech.dev/mass-prune-suspended-by"},
	{"AnnoMutableImageExempt", "passiontech.dev/mutable-image-exempt"},
	{"AnnoLastVeleroBackupRetry", "passiontech.dev/last-velero-backup-retry"},
	{"LabelVeleroRetryOf", "passiontech.dev/retry-of"},
	{"AnnoSelfHeal", "passiontech.dev/self-heal"},
	{"AnnoLastCNPGReseed", "passiontech.dev/last-cnpg-reseed"},
	{"AnnoLastNebulaRotatorTrigger", "passiontech.dev/last-nebula-rotator-trigger"},
	// Wave 9 stamps.
	{"AnnoKMSKeyGeneration", "passiontech.dev/kms-key-generation"},
	{"AnnoLivenessCascadeHold", "passiontech.dev/liveness-cascade-hold"},
	{"AnnoLivenessCascadePausedBy", "passiontech.dev/liveness-cascade-paused-by"},
	{"AnnoLivenessCascadeBreakOptIn", "passiontech.dev/liveness-cascade-break"},
	{"AnnoCPUCFSResizeOptIn", "passiontech.dev/cpu-cfs-resize"},
	{"AnnoCPUCFSResizeOrigLimit", "passiontech.dev/cpu-cfs-resize-orig-limit"},
	{"AnnoFluxImageAutoBreakOptIn", "passiontech.dev/flux-image-auto-break"},
	{"AnnoFluxImageAutoSuspendedBy", "passiontech.dev/flux-image-auto-suspended-by"},
	{"AnnoLastFluxImageRepoNudge", "passiontech.dev/last-flux-imagerepo-nudge"},
	// Wave 14B.2 taints.
	{"TaintAWSCNIIPAMExhausted", "passiontech.dev/aws-cni-ipam-exhausted"},
}

func TestGoldenRegistryRows(t *testing.T) {
	if len(Modules) != len(goldenRegistryRows) {
		t.Fatalf("registry row count drifted: live=%d golden=%d (add/remove/reorder needs a conscious golden update)", len(Modules), len(goldenRegistryRows))
	}
	for i, want := range goldenRegistryRows {
		got := Modules[i]
		if got.Name != want.Name || got.Group != want.Group {
			t.Errorf("registry row %d drifted: live={%s %s} golden={%s %s} — row order IS the boot/sweep contract", i, got.Name, got.Group, want.Name, want.Group)
		}
	}
}

func gatherFamilies(t *testing.T) []string {
	t.Helper()
	mfs, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		t.Fatalf("gather metrics registry: %v", err)
	}
	out := make([]string, 0, len(mfs))
	for _, mf := range mfs {
		out = append(out, mf.GetName())
	}
	slices.Sort(out)
	return out
}

func TestGoldenMetricFamilies(t *testing.T) {
	// Stability: two consecutive gathers of the live registry must
	// agree — init()-time registration is deterministic, so a
	// mismatch means nondeterministic registration crept in.
	first := gatherFamilies(t)
	second := gatherFamilies(t)
	if len(first) != len(second) {
		t.Fatalf("metric registry unstable across consecutive gathers: first=%d second=%d", len(first), len(second))
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("metric registry unstable across consecutive gathers: first[%d]=%s second[%d]=%s", i, first[i], i, second[i])
		}
	}
	// Every fleet family visible at runtime must be a pinned golden
	// name — a live family absent from the golden is undeclared drift
	// (a new metric shipped without a conscious golden update). The
	// registry also carries controller-runtime's own go/process/
	// certwatcher families; those are not part of this ops contract
	// and are skipped here.
	golden := map[string]bool{}
	for _, n := range goldenMetricFamilies {
		golden[n] = true
	}
	for _, n := range first {
		if !strings.HasPrefix(n, "node_automation_") && !strings.HasPrefix(n, "shell_operator_") {
			continue
		}
		if !golden[n] {
			t.Errorf("live metric family %q is not pinned in goldenMetricFamilies (empty-vec families are invisible to Gather, so the golden is the full static list)", n)
		}
	}
	// The golden list must match the source declarations exactly —
	// both directions — even for Vecs that hold no series in this
	// binary and are invisible to Gather: without the source walk a
	// renamed or deleted Name: opt would leave the stale golden
	// green forever (mirrors internal/envdoc's source coverage).
	declared := goldenMetricNamesFromSource(t)
	for name, path := range declared {
		if !golden[name] {
			t.Errorf("%s declares metric %q not pinned in goldenMetricFamilies — update the golden consciously", path, name)
		}
	}
	for _, n := range goldenMetricFamilies {
		if _, ok := declared[n]; !ok {
			t.Errorf("goldenMetricFamilies pins %q but no source declares it (renamed or deleted metric — update the golden consciously)", n)
		}
	}
	// A total registration regression must not pass vacuously.
	if len(first) == 0 {
		t.Fatal("live metric registry gathered zero families after importing internal/registry")
	}
}

// goldenMetricNamesFromSource collects every metric Name literal the
// non-test sources declare, keyed by declaring file, so the golden
// covers families that hold no series at gather time. Walks the
// package parent (internal/) — the only tree that declares metrics.
func goldenMetricNamesFromSource(t *testing.T) map[string]string {
	t.Helper()
	re := regexp.MustCompile(`Name:\s+"((?:node_automation|shell_operator)_[^"]+)"`)
	found := map[string]string{}
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range re.FindAllSubmatch(src, -1) {
			name := string(m[1])
			if _, dup := found[name]; !dup {
				found[name] = path
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("metric source walk failed: %v", err)
	}
	return found
}

func TestGoldenAnnoKeys(t *testing.T) {
	seen := make(map[string]bool, len(goldenAnnoKeys))
	for _, want := range goldenAnnoKeys {
		seen[want.Key] = true
		if got := annoKeyFor(t, want.Key); got != want.Value {
			t.Errorf("anno key %s drifted: live=%q golden=%q — external-contract values must never change", want.Key, got, want.Value)
		}
	}
	// Verify every exported string const in internal/platform/kube/annos.go
	// is pinned in goldenAnnoKeys so new keys cannot silently bypass coverage.
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join("..", "platform", "kube", "annos.go"), nil, 0)
	if err != nil {
		t.Fatalf("parse annos.go: %v", err)
	}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for _, ident := range vs.Names {
				if ident.IsExported() && !seen[ident.Name] {
					t.Errorf("exported const %s in internal/platform/kube/annos.go is missing from goldenAnnoKeys", ident.Name)
				}
			}
		}
	}
}

// annoKeyFor resolves a golden key name against the real consts via
// a generated switch, so a renamed or deleted const fails the test
// loudly instead of compiling to an empty string.
func annoKeyFor(t *testing.T, name string) string {
	t.Helper()
	switch name {
	case "AnnoLastHelmUnlock":
		return kube.AnnoLastHelmUnlock
	case "AnnoLastHelmStallUnwedge":
		return kube.AnnoLastHelmStallUnwedge
	case "AnnoLastImmutableJobHeal":
		return kube.AnnoLastImmutableJobHeal
	case "AnnoLastSourceNudge":
		return kube.AnnoLastSourceNudge
	case "AnnoLastESNudge":
		return kube.AnnoLastESNudge
	case "AnnoLastOperatorHeal":
		return kube.AnnoLastOperatorHeal
	case "AnnoLastDragonflyOperatorHeal":
		return kube.AnnoLastDragonflyOperatorHeal
	case "AnnoLastDragonflyPodHeal":
		return kube.AnnoLastDragonflyPodHeal
	case "AnnoACMEOrderResets":
		return kube.AnnoACMEOrderResets
	case "AnnoStartingDeadlinePatched":
		return kube.AnnoStartingDeadlinePatched
	case "AnnoEphemeralLocalPV":
		return kube.AnnoEphemeralLocalPV
	case "AnnoPreCordonedBy":
		return kube.AnnoPreCordonedBy
	case "AnnoAutoRollOnDelete":
		return kube.AnnoAutoRollOnDelete
	case "AnnoEvictOnPartition":
		return kube.AnnoEvictOnPartition
	case "AnnoQuarantinedEndpoints":
		return kube.AnnoQuarantinedEndpoints
	case "AnnoCircuitBrokenWebhooks":
		return kube.AnnoCircuitBrokenWebhooks
	case "AnnoLastCoreDNSRestart":
		return kube.AnnoLastCoreDNSRestart
	case "AnnoCatchup":
		return kube.AnnoCatchup
	case "LabelMissedCatchup":
		return kube.LabelMissedCatchup
	case "AnnoCronJobMaxActiveDuration":
		return kube.AnnoCronJobMaxActiveDuration
	case "AnnoConcourseBaselineNodeFSGiB":
		return kube.AnnoConcourseBaselineNodeFSGiB
	case "AnnoWatchdogForceResync":
		return kube.AnnoWatchdogForceResync
	case "AnnoStormGateHold":
		return kube.AnnoStormGateHold
	case "AnnoStormGateDecision":
		return kube.AnnoStormGateDecision
	case "AnnoFirstSeenKSMWedge":
		return kube.AnnoFirstSeenKSMWedge
	case "AnnoFirstSeenCPUStealClear":
		return kube.AnnoFirstSeenCPUStealClear
	case "AnnoFirstSeenKedaScaledObject":
		return kube.AnnoFirstSeenKedaScaledObject
	case "AnnoFirstSeenRabbitQuorum":
		return kube.AnnoFirstSeenRabbitQuorum
	case "AnnoFirstSeenRabbitSuspended":
		return kube.AnnoFirstSeenRabbitSuspended
	case "AnnoFirstSeenDragonflyLinkStorm":
		return kube.AnnoFirstSeenDragonflyLinkStorm
	case "AnnoFirstSeenOLMUnhealthy":
		return kube.AnnoFirstSeenOLMUnhealthy
	case "AnnoFirstSeenStatefulMasterless":
		return kube.AnnoFirstSeenStatefulMasterless
	case "AnnoFirstSeenOperatorWorkqueue":
		return kube.AnnoFirstSeenOperatorWorkqueue
	case "AnnoFirstSeenLinkerdEndpointSync":
		return kube.AnnoFirstSeenLinkerdEndpointSync
	case "AnnoFirstSeenArgoCDAppStuck":
		return kube.AnnoFirstSeenArgoCDAppStuck
	case "AnnoFirstSeenStormGateHold":
		return kube.AnnoFirstSeenStormGateHold
	case "AnnoFirstSeenNHCPause":
		return kube.AnnoFirstSeenNHCPause
	case "AnnoLastLinkerdOpaquePatch":
		return kube.AnnoLastLinkerdOpaquePatch
	case "AnnoLastKargoRefresh":
		return kube.AnnoLastKargoRefresh
	case "AnnoAllowEmptySecretKey":
		return kube.AnnoAllowEmptySecretKey
	case "AnnoRolledConfigHash":
		return kube.AnnoRolledConfigHash
	case "TaintKubeletUnresponsive":
		return kube.TaintKubeletUnresponsive
	case "TaintNetworkPartitioned":
		return kube.TaintNetworkPartitioned
	case "TaintCPUSteal":
		return kube.TaintCPUSteal
	case "TaintApiserverUnreachable":
		return kube.TaintApiserverUnreachable
	case "AnnoFluentConfigHash":
		return kube.AnnoFluentConfigHash
	case "TaintKuredNodeReboot":
		return kube.TaintKuredNodeReboot
	case "AnnoFluxRequestedAt":
		return kube.AnnoFluxRequestedAt
	case "AnnoFluxResetAt":
		return kube.AnnoFluxResetAt
	case "AnnoFluxForceAt":
		return kube.AnnoFluxForceAt
	case "AnnoKargoRefresh":
		return kube.AnnoKargoRefresh
	case "AnnoLastLinkerdIssuerRollout":
		return kube.AnnoLastLinkerdIssuerRollout
	case "AnnoLastLinkerdEndpointSyncHeal":
		return kube.AnnoLastLinkerdEndpointSyncHeal
	case "AnnoLastOLMOperatorHeal":
		return kube.AnnoLastOLMOperatorHeal
	case "AnnoLastLocalPVProvisionerHeal":
		return kube.AnnoLastLocalPVProvisionerHeal
	case "TaintNodeHangPreCordon":
		return kube.TaintNodeHangPreCordon
	case "AnnoVolumeSelectedNode":
		return kube.AnnoVolumeSelectedNode
	case "AnnoRelistStormSuspend":
		return kube.AnnoRelistStormSuspend
	case "AnnoRelistStormSuspendedBy":
		return kube.AnnoRelistStormSuspendedBy
	case "AnnoWriteStormSuspendedBy":
		return kube.AnnoWriteStormSuspendedBy
	case "AnnoWriteStormExempt":
		return kube.AnnoWriteStormExempt
	case "AnnoCoreDNSBoostUntil":
		return kube.AnnoCoreDNSBoostUntil
	case "AnnoCoreDNSBoostBase":
		return kube.AnnoCoreDNSBoostBase
	case "AnnoLastHPAHeal":
		return kube.AnnoLastHPAHeal
	case "AnnoLastDeploymentUnstick":
		return kube.AnnoLastDeploymentUnstick
	case "AnnoSubPathReloadOptOut":
		return kube.AnnoSubPathReloadOptOut
	case "AnnoLastSubPathReload":
		return kube.AnnoLastSubPathReload
	case "AnnoFirstSeenHPA":
		return kube.AnnoFirstSeenHPA
	case "AnnoWebhookNeverFailOpen":
		return kube.AnnoWebhookNeverFailOpen
	case "AnnoLastCertDriftRollout":
		return kube.AnnoLastCertDriftRollout
	case "AnnoCertDriftReloadOptOut":
		return kube.AnnoCertDriftReloadOptOut
	case "AnnoCertDriftReloadOptIn":
		return kube.AnnoCertDriftReloadOptIn
	case "AnnoTopologyRelaxedBy":
		return kube.AnnoTopologyRelaxedBy
	case "AnnoTopologyRelaxOptOut":
		return kube.AnnoTopologyRelaxOptOut
	case "AnnoTopologyRelaxOptIn":
		return kube.AnnoTopologyRelaxOptIn
	case "AnnoCircuitBrokenCELPolicy":
		return kube.AnnoCircuitBrokenCELPolicy
	case "AnnoMassPruneGuard":
		return kube.AnnoMassPruneGuard
	case "AnnoMassPruneExpected":
		return kube.AnnoMassPruneExpected
	case "AnnoMassPruneSuspendedBy":
		return kube.AnnoMassPruneSuspendedBy
	case "AnnoMutableImageExempt":
		return kube.AnnoMutableImageExempt
	case "AnnoLastVeleroBackupRetry":
		return kube.AnnoLastVeleroBackupRetry
	case "LabelVeleroRetryOf":
		return kube.LabelVeleroRetryOf
	case "AnnoSelfHeal":
		return kube.AnnoSelfHeal
	case "AnnoLastCNPGReseed":
		return kube.AnnoLastCNPGReseed
	case "AnnoLastNebulaRotatorTrigger":
		return kube.AnnoLastNebulaRotatorTrigger
	case "AnnoKMSKeyGeneration":
		return kube.AnnoKMSKeyGeneration
	case "AnnoLivenessCascadeHold":
		return kube.AnnoLivenessCascadeHold
	case "AnnoLivenessCascadePausedBy":
		return kube.AnnoLivenessCascadePausedBy
	case "AnnoLivenessCascadeBreakOptIn":
		return kube.AnnoLivenessCascadeBreakOptIn
	case "AnnoCPUCFSResizeOptIn":
		return kube.AnnoCPUCFSResizeOptIn
	case "AnnoCPUCFSResizeOrigLimit":
		return kube.AnnoCPUCFSResizeOrigLimit
	case "AnnoFluxImageAutoBreakOptIn":
		return kube.AnnoFluxImageAutoBreakOptIn
	case "AnnoFluxImageAutoSuspendedBy":
		return kube.AnnoFluxImageAutoSuspendedBy
	case "AnnoLastFluxImageRepoNudge":
		return kube.AnnoLastFluxImageRepoNudge
	case "TaintAWSCNIIPAMExhausted":
		return kube.TaintAWSCNIIPAMExhausted
	default:
		t.Fatalf("golden key %s no longer exists as an exported const in internal/platform/kube/annos.go — update the golden consciously", name)
		return ""
	}
}
