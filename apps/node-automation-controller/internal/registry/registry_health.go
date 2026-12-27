// registry_health.go — the health section of the module registry:
// one CheckReg row per check the cluster-health-probes sweep runs,
// then the sweep row itself (the section's only Setup). Concatenated
// after moduleRows into Modules — see registry.go for the table's
// ops-contract documentation.
package registry

import (
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/clusterhealthprobes"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/dragonfly"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/kafka"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/kinecnpg"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/nats"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/percona"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/postgres"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/rabbitmq"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/scylla"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/gitops"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/gitops/olm"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/cilium"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/cloudflared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/connectionskew"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/coredns"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/gateway"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/linkerd"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/liqo"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/routing"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/services"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nodehealth/aiworkload"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nodehealth/autoscaler"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nodehealth/hang"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nodehealth/lifecycle"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/ported"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/storage/localpv"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/storage/pvc"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/apiserver"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/cronjob"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/k0smotron"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/leases"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/resources"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/rollout"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/security"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/sprawl"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
)

// healthRows is the CheckReg half of the registry — one row per
// check the cluster-health-probes sweep runs, then the sweep row
// itself (the section's only Setup). A check row carries CheckReg
// instead of Setup: it contributes a {check-name, ctor} pair into
// the sweep roster — SetupModules collects the enabled, selected
// rows' registrations into Deps.CheckRegs in registry order (see
// internal/health/clusterhealthprobes/check_modules.go) — rather
// than registering runnables, so THE ROW ORDER BELOW IS THE SWEEP
// ORDER: the historical kuberhealthy sequence is an ops contract and
// must not be reordered. Each row's module Name is the check's
// kuberhealthy_check label value, so a check is also selectable by
// name via -modules — but it still requires the
// cluster-health-probes module to actually run the sweep (a check
// row selected alone contributes to a roster nothing consumes;
// cluster-health-probes selected alone sweeps an empty roster).
//
// The first block is the always-on checks — no GateEnv: the ported
// kuberhealthy checks and their successor checks ran unconditionally
// and keep doing so.
var healthRows = []shared.Module{
	{Name: "dns-status-internal", Group: groupHealth, CheckReg: &shared.CheckReg{Name: ported.CheckNameDNS, New: ported.NewDNSStatusCheck}},
	{Name: "http-content-check", Group: groupHealth, CheckReg: &shared.CheckReg{Name: ported.CheckNameHTTPContent, New: ported.NewHTTPContentCheck}},
	{Name: "pod-restarts", Group: groupHealth, CheckReg: &shared.CheckReg{Name: ported.CheckNamePodRestarts, New: ported.NewPodRestartsCheck}},
	{Name: "pod-status-check", Group: groupHealth, CheckReg: &shared.CheckReg{Name: ported.CheckNamePodStatus, New: ported.NewPodStatusCheck}},
	{Name: "resource-quota-check", Group: groupHealth, CheckReg: &shared.CheckReg{Name: ported.CheckNameResourceQuota, New: ported.NewResourceQuotaCheck}},
	{Name: "kcm-workqueue-watchdog", Group: groupHealth, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameKCMWorkqueue, New: apiserver.NewKcmWorkqueueCheck}},
	{Name: "operator-workqueue-watchdog", Group: groupHealth, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameOperatorWorkqueue, New: apiserver.NewOperatorWorkqueueCheck}},
	{Name: "stateful-masterless-services", Group: groupHealth, CheckReg: &shared.CheckReg{Name: datastore.CheckNameStatefulMasterless, New: datastore.NewStatefulMasterlessCheck}},
	{Name: "rabbitmq-suspended-listener", Group: groupHealth, CheckReg: &shared.CheckReg{Name: rabbitmq.CheckNameRabbitMQSuspended, New: rabbitmq.NewRabbitMQSuspendedCheck}},
	{Name: "localpv-stranded-pods", Group: groupHealth, CheckReg: &shared.CheckReg{Name: localpv.CheckNameLocalPVStranded, New: localpv.NewLocalPVStrandedCheck}},
	{Name: "olm-subscription-health", Group: groupHealth, CheckReg: &shared.CheckReg{Name: olm.CheckNameOLMHealth, New: olm.NewOlmHealthCheck}},
	{Name: "scheduler-watchdog", Group: groupHealth, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameSchedulerWatchdog, New: apiserver.NewSchedulerWatchdogCheck}},
	{Name: "mesh-controlplane-watchdog", Group: groupHealth, CheckReg: &shared.CheckReg{Name: watchdogs.CheckNameMeshWatchdog, New: watchdogs.NewMeshControlPlaneCheck}},
	{Name: "node-hang-precordon", Group: groupHealth, CheckReg: &shared.CheckReg{Name: hang.CheckNameNodeHang, New: hang.NewNodeHangCheck}},
	{Name: "linkerd-endpoint-sync", Group: groupHealth, CheckReg: &shared.CheckReg{Name: linkerd.CheckNameLinkerdEndpointSync, New: linkerd.NewLinkerdEndpointSyncCheck}},
	{Name: "scylla-cluster-health", Group: groupHealth, CheckReg: &shared.CheckReg{Name: scylla.CheckNameScyllaHealth, New: scylla.NewScyllaHealthCheck}},
	{Name: "flux-helmrelease-retries", Group: groupHealth, CheckReg: &shared.CheckReg{Name: gitops.CheckNameFluxHRRetries, New: gitops.NewFluxHRRetriesCheck}},
	{Name: "percona-cluster-quorum", Group: groupHealth, CheckReg: &shared.CheckReg{Name: percona.CheckNamePerconaQuorum, New: percona.NewPerconaQuorumCheck}},
	{Name: "cilium-bpf-map-pressure", Group: groupHealth, CheckReg: &shared.CheckReg{Name: cilium.CheckNameCiliumBPFMapPressure, New: cilium.NewCiliumBPFMapPressureCheck}},
	{Name: "linkerd-protocol-detection-stall", Group: groupHealth, CheckReg: &shared.CheckReg{Name: linkerd.CheckNameLinkerdOpaqueStall, New: linkerd.NewLinkerdProtocolDetectionStallCheck}},
	{Name: "coredns-upstream", Group: groupHealth, CheckReg: &shared.CheckReg{Name: coredns.CheckNameCoreDNSUpstream, New: coredns.NewCoreDNSUpstreamCheck}},
	{Name: "cilium-node-ipam-exhaustion", Group: groupHealth, CheckReg: &shared.CheckReg{Name: cilium.CheckNameCiliumNodeIPAM, New: cilium.NewCiliumNodeIPAMExhaustionCheck}},
	{Name: "namespace-terminating-wedged", Group: groupHealth, CheckReg: &shared.CheckReg{Name: lifecycle.CheckNameNamespaceWedged, New: lifecycle.NewNamespaceTerminatingWedgedCheck}},
	{Name: "argocd-app-stuck", Group: groupHealth, CheckReg: &shared.CheckReg{Name: gitops.CheckNameArgoCDAppStuck, New: gitops.NewArgoCDAppStuckCheck}},
	{Name: "kargo-promotion-health", Group: groupHealth, CheckReg: &shared.CheckReg{Name: gitops.CheckNameKargoPromotionHealth, New: gitops.NewKargoPromotionHealthCheck}},
	{Name: "rabbitmq-quorum-health", Group: groupHealth, CheckReg: &shared.CheckReg{Name: rabbitmq.CheckNameRabbitMQQuorum, New: rabbitmq.NewRabbitMQQuorumHealthCheck}},
	{Name: "dragonfly-replica-sync-storm", Group: groupHealth, CheckReg: &shared.CheckReg{Name: dragonfly.CheckNameDragonflySyncStorm, New: dragonfly.NewDragonflyReplicaSyncStormCheck}},
	{Name: "image-pull-storm", Group: groupHealth, CheckReg: &shared.CheckReg{Name: lifecycle.CheckNameImagePullStorm, New: lifecycle.NewImagePullStormCheck}},
	{Name: "api-object-sprawl-report-gc", Group: groupHealth, CheckReg: &shared.CheckReg{Name: sprawl.CheckNameAPIObjectSprawlReportGC, New: sprawl.NewAPIObjectSprawlReportGCCheck}},
	{Name: "cpu-steal-taint-sync", Group: groupHealth, CheckReg: &shared.CheckReg{Name: hang.CheckNameCPUStealTaintSync, New: hang.NewCPUStealTaintSyncCheck}},
	{Name: "cilium-missing-endpoint", Group: groupHealth, CheckReg: &shared.CheckReg{Name: cilium.CheckNameCiliumMissingEndpoints, New: cilium.NewCiliumMissingEndpointsCheck}},
	{Name: "linkerd-h2-stream-guard", Group: groupHealth, CheckReg: &shared.CheckReg{Name: linkerd.CheckNameLinkerdH2StreamGuard, New: linkerd.NewLinkerdH2StreamGuardCheck}},
	{Name: "cloudflared-tunnel-health", Group: groupHealth, CheckReg: &shared.CheckReg{Name: cloudflared.CheckNameCloudflaredTunnelHealth, New: cloudflared.NewCloudflaredTunnelHealthCheck}},
	{Name: "liqo-tunnel-health", Group: groupHealth, CheckReg: &shared.CheckReg{Name: liqo.CheckNameLiqoTunnelHealth, New: liqo.NewLiqoTunnelHealthCheck}},
	{Name: "konnectivity-tunnel-health", Group: groupHealth, CheckReg: &shared.CheckReg{Name: routing.CheckNameKonnectivityTunnelHealth, New: routing.NewKonnectivityTunnelHealthCheck}},
	{Name: "postgres-wal-archive-guard", Group: groupHealth, CheckReg: &shared.CheckReg{Name: postgres.CheckNamePostgresWALArchiveGuard, New: postgres.NewPostgresWALArchiveGuardCheck}},
	{Name: "scylla-compaction-schema-guard", Group: groupHealth, CheckReg: &shared.CheckReg{Name: scylla.CheckNameScyllaCompactionSchemaGuard, New: scylla.NewScyllaCompactionSchemaGuardCheck}},
	{Name: "nats-jetstream-health", Group: groupHealth, CheckReg: &shared.CheckReg{Name: nats.CheckNameNatsJetstreamHealth, New: nats.NewNatsJetstreamHealthCheck}},
	{Name: "keda-scaledobject-guard", Group: groupHealth, CheckReg: &shared.CheckReg{Name: gitops.CheckNameKedaScaledObjectGuard, New: gitops.NewKedaScaledObjectGuardCheck}},
	{Name: "gateway-route-health", Group: groupHealth, CheckReg: &shared.CheckReg{Name: gateway.CheckNameGatewayRouteHealth, New: gateway.NewGatewayRouteHealthCheck}},
	{Name: "controller-lease-guard", Group: groupHealth, CheckReg: &shared.CheckReg{Name: leases.CheckNameControllerLeaseGuard, New: leases.NewControllerLeaseGuardCheck}},
	{Name: "pvc-resize-stall-guard", Group: groupHealth, CheckReg: &shared.CheckReg{Name: pvc.CheckNamePVCResizeStallGuard, New: pvc.NewPVCResizeStallGuardCheck}},
	{Name: "endpointslice-zone-starvation", Group: groupHealth, CheckReg: &shared.CheckReg{Name: services.CheckNameEndpointSliceZoneStarvation, New: services.NewEndpointSliceZoneStarvationCheck}},
	{Name: "linkerd-outlier-guard", Group: groupHealth, CheckReg: &shared.CheckReg{Name: linkerd.CheckNameLinkerdOutlierGuard, New: linkerd.NewLinkerdOutlierGuardCheck}},
	{Name: "node-condition-sweeper", Group: groupHealth, CheckReg: &shared.CheckReg{Name: hang.CheckNameNodeCondSweeper, New: hang.NewNodeConditionSweeperCheck}},
	{Name: "onepassword-connect-sync-probe", Group: groupHealth, CheckReg: &shared.CheckReg{Name: watchdogs.CheckNameOnePasswordConnectSync, New: watchdogs.NewOnePasswordConnectSyncCheck}},
	{Name: "linkerd-sidecar-oom-guard", Group: groupHealth, CheckReg: &shared.CheckReg{Name: linkerd.CheckNameLinkerdSidecarOOMGuard, New: linkerd.NewLinkerdSidecarOOMGuardCheck}},
	{Name: "cilium-datapath-map-guard", Group: groupHealth, CheckReg: &shared.CheckReg{Name: cilium.CheckNameCiliumDatapathMapGuard, New: cilium.NewCiliumDatapathMapGuardCheck}},
	{Name: "cilium-l2-lease-guard", Group: groupHealth, CheckReg: &shared.CheckReg{Name: cilium.CheckNameCiliumL2LeaseGuard, New: cilium.NewCiliumL2LeaseGuardCheck}},
	{Name: "observability-pipeline-guard", Group: groupHealth, CheckReg: &shared.CheckReg{Name: watchdogs.CheckNameObservabilityPipelineGuard, New: watchdogs.NewObservabilityPipelineGuardCheck}},
	{Name: "apiserver-relist-storm-breaker", Group: groupHealth, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameAPIServerRelistStorm, New: apiserver.NewAPIServerRelistStormCheck}},
	// The gated gitops check rows carry the section's only per-check
	// registration gates; they close out the roster — the sweep
	// order contract puts them after the always-on block.
	{Name: "flux-kustomization-health", Group: groupHealth, GateEnv: "NODE_AUTOMATION_FLUX_KUSTOMIZATION_HEALTH_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gitops.CheckNameFluxKustomizationHealth, New: gitops.NewFluxKustomizationHealthCheck}},
	{Name: "workload-scale-flapping", Group: groupHealth, GateEnv: "NODE_AUTOMATION_WORKLOAD_SCALE_FLAPPING_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gitops.CheckNameWorkloadScaleFlapping, New: gitops.NewWorkloadScaleFlappingCheck}},
	{Name: "imagepull-secret-auditor", Group: groupHealth, GateEnv: "NODE_AUTOMATION_IMAGEPULL_SECRET_AUDITOR_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gitops.CheckNameImagePullSecretAuditor, New: gitops.NewImagePullSecretAuditorCheck}},
	{Name: "cluster-health-probes", Group: groupHealth, GateEnv: "CLUSTER_HEALTH_PROBES_ENABLED", DefaultOn: true, ConsumesCheckRegs: true, ProbeClients: true, Setup: clusterhealthprobes.Setup},
	// argocd-agent-spin — the argocd-agent reconnect hot-loop auto-healer closes
	// the roster after the gated block.
	{Name: "argocd-agent-spin", Group: groupHealth, CheckReg: &shared.CheckReg{Name: gitops.CheckNameArgoCDAgentSpin, New: gitops.NewArgoCDAgentSpinCheck}},
	// apiserver-node-reachability — the apiserver-dark node detector +
	// webhook-backend evacuee (2026-11-12 lanit-04 webhook EOF incident).
	{Name: "apiserver-node-reachability", Group: groupHealth, GateEnv: "NODE_AUTOMATION_APISERVER_NODE_REACHABILITY_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: routing.CheckNameApiserverNodeReachability, New: routing.NewApiserverNodeReachabilityCheck}},
	// apf-selfheal-shield — keeps the APF PriorityLevelConfiguration/
	// FlowSchema shield for self-heal traffic converged (appended per
	// the self-healing wave's roster order).
	{Name: "apf-selfheal-shield", Group: groupHealth, GateEnv: "NODE_AUTOMATION_APF_SHIELD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameAPFSelfHealShield, New: apiserver.NewAPFSelfHealShieldCheck}},
	// The three L3 workload/drain unstickers — appended after the APF
	// row per the self-healing wave's roster order.
	{Name: "statefulset-rollout-unstick", Group: groupHealth, GateEnv: "NODE_AUTOMATION_STATEFULSET_ROLLOUT_UNSTICK_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: rollout.CheckNameStatefulSetRolloutUnstick, New: rollout.NewStatefulSetRolloutUnstickCheck}},
	{Name: "daemonset-rollout-wedge", Group: groupHealth, GateEnv: "NODE_AUTOMATION_DAEMONSET_ROLLOUT_WEDGE_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: rollout.CheckNameDaemonSetRolloutWedge, New: rollout.NewDaemonSetRolloutWedgeCheck}},
	{Name: "cronjob-forbid-zombie", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CRONJOB_FORBID_ZOMBIE_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: cronjob.CheckNameCronJobForbidZombie, New: cronjob.NewCronJobForbidZombieCheck}},
	// The six self-healing wave-2 checks — appended after the
	// existing roster per the plan; each carries its own
	// NODE_AUTOMATION_*_ENABLED registration gate.
	{Name: "apiserver-write-storm-breaker", Group: groupHealth, GateEnv: "NODE_AUTOMATION_WRITE_STORM_BREAKER_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameAPIServerWriteStorm, New: apiserver.NewAPIServerWriteStormCheck}},
	{Name: "critical-daemonset-starvation", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CRITICAL_DS_STARVATION_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: rollout.CheckNameCriticalDSStarvation, New: rollout.NewCriticalDaemonSetStarvationCheck}},
	{Name: "coredns-forward-saturation", Group: groupHealth, GateEnv: "NODE_AUTOMATION_COREDNS_FORWARD_SATURATION_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: coredns.CheckNameCoreDNSForwardSaturation, New: coredns.NewCoreDNSForwardSaturationCheck}},
	{Name: "hpa-scaling-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_HPA_SCALING_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gitops.CheckNameHPAScalingGuard, New: gitops.NewHPAScalingGuardCheck}},
	{Name: "deployment-rollout-wedge", Group: groupHealth, GateEnv: "NODE_AUTOMATION_DEPLOYMENT_ROLLOUT_WEDGE_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: rollout.CheckNameDeploymentRolloutWedge, New: rollout.NewDeploymentRolloutWedgeCheck}},
	{Name: "subpath-config-drift", Group: groupHealth, GateEnv: "NODE_AUTOMATION_SUBPATH_CONFIG_DRIFT_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNameSubPathConfigDrift, New: resources.NewSubPathConfigDriftCheck}},
	// Self-healing wave-3 checks — appended at end of healthRows.
	{Name: "service-selector-blackhole", Group: groupHealth, GateEnv: "NODE_AUTOMATION_SERVICE_BLACKHOLE_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: services.CheckNameServiceSelectorBlackhole, New: services.NewServiceSelectorBlackholeCheck}},
	{Name: "topology-spread-zone-deadlock", Group: groupHealth, GateEnv: "NODE_AUTOMATION_TOPOLOGY_ZONE_DEADLOCK_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: rollout.CheckNameTopologyZoneDeadlock, New: rollout.NewTopologySpreadZoneDeadlockCheck}},
	// Wave 4A checks — appended at end of healthRows.
	{Name: "admission-security-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_ADMISSION_SECURITY_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: security.CheckNameAdmissionSecurityGuard, New: security.NewAdmissionSecurityGuardCheck}},
	// Wave 4B checks — appended at end of healthRows.
	{Name: "cilium-policy-bgp-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CILIUM_POLICY_BGP_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: cilium.CheckNameCiliumPolicyBGPGuard, New: cilium.NewCiliumPolicyBGPGuardCheck}},
	{Name: "service-traffic-policy-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_SERVICE_TRAFFIC_POLICY_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: services.CheckNameServiceTrafficPolicyGuard, New: services.NewServiceTrafficPolicyGuardCheck}},
	{Name: "pvc-lifecycle-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_PVC_LIFECYCLE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: pvc.CheckNamePVCLifecycleGuard, New: pvc.NewPVCLifecycleGuardCheck}},
	{Name: "workload-admission-block-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_WORKLOAD_ADMISSION_BLOCK_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: security.CheckNameWorkloadAdmissionBlockGuard, New: security.NewWorkloadAdmissionBlockGuardCheck}},
	// Wave 4C checks — appended at end of healthRows.
	{Name: "gitops-mass-prune-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_GITOPS_MASS_PRUNE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gitops.CheckNameGitOpsMassPruneGuard, New: gitops.NewGitOpsMassPruneGuardCheck}},
	{Name: "image-resilience-auditor", Group: groupHealth, GateEnv: "NODE_AUTOMATION_IMAGE_RESILIENCE_AUDITOR_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: lifecycle.CheckNameImageResilienceAuditor, New: lifecycle.NewImageResilienceAuditorCheck}},
	// Wave 5 checks — appended at end of healthRows.
	{Name: "volumesnapshot-lifecycle-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_VOLUMESNAPSHOT_LIFECYCLE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: pvc.CheckNameVolumeSnapshotLifecycleGuard, New: pvc.NewVolumeSnapshotLifecycleGuardCheck}},
	{Name: "dra-claim-wedge-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_DRA_CLAIM_WEDGE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: autoscaler.CheckNameDRAClaimWedgeGuard, New: autoscaler.NewDRAClaimWedgeGuardCheck}},
	{Name: "pod-resize-wedge-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_POD_RESIZE_WEDGE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNamePodResizeWedgeGuard, New: resources.NewPodResizeWedgeGuardCheck}},
	{Name: "ingress-nginx-retirement-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_INGRESS_NGINX_RETIREMENT_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: security.CheckNameIngressNginxRetirementGuard, New: security.NewIngressNginxRetirementGuardCheck}},
	{Name: "workload-connection-skew-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_WORKLOAD_CONNECTION_SKEW_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: connectionskew.CheckNameWorkloadConnectionSkewGuard, New: connectionskew.NewWorkloadConnectionSkewGuardCheck}},
	// Wave 6 checks — appended at end of healthRows.
	{Name: "pvc-auto-expand", Group: groupHealth, GateEnv: "NODE_AUTOMATION_PVC_AUTO_EXPAND_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: pvc.CheckNamePVCAutoExpand, New: pvc.NewPVCAutoExpandCheck}},
	{Name: "oom-inplace-resize-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_OOM_INPLACE_RESIZE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNameOOMInplaceResizeGuard, New: resources.NewOOMInplaceResizeGuardCheck}},
	{Name: "netpol-egress-lockout-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_NETPOL_EGRESS_LOCKOUT_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: routing.CheckNameNetpolEgressLockoutGuard, New: routing.NewNetpolEgressLockoutGuardCheck}},
	{Name: "service-cidr-exhaustion-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_SERVICE_CIDR_EXHAUSTION_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: services.CheckNameServiceCIDRExhaustionGuard, New: services.NewServiceCIDRExhaustionGuardCheck}},
	{Name: "root-ca-drift-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_ROOT_CA_DRIFT_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: security.CheckNameRootCADriftGuard, New: security.NewRootCADriftGuardCheck}},
	{Name: "kms-secret-canary-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_KMS_CANARY_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: security.CheckNameKMSCanaryGuard, New: security.NewKMSCanaryGuardCheck}},
	{Name: "crd-stored-versions-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CRD_STORED_VERSIONS_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameCRDStoredVersionsGuard, New: apiserver.NewCRDStoredVersionsGuardCheck}},
	{Name: "autoscaler-quota-posture-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_AUTOSCALER_QUOTA_POSTURE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNameAutoscalerQuotaPostureGuard, New: resources.NewAutoscalerQuotaPostureGuardCheck}},
	{Name: "zone-gray-failure-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_ZONE_GRAY_FAILURE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: hang.CheckNameZoneGrayFailureGuard, New: hang.NewZoneGrayFailureGuardCheck}},
	{Name: "init-container-wedge-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_INIT_CONTAINER_WEDGE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: rollout.CheckNameInitContainerWedgeGuard, New: rollout.NewInitContainerWedgeGuardCheck}},
	// Wave 7 standalone checks — appended at end of healthRows.
	{Name: "readiness-gate-wedge-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_READINESS_GATE_WEDGE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: rollout.CheckNameReadinessGateWedgeGuard, New: rollout.NewReadinessGateWedgeGuardCheck}},
	{Name: "scheduling-gate-wedge-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_SCHEDULING_GATE_WEDGE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: rollout.CheckNameSchedulingGateWedgeGuard, New: rollout.NewSchedulingGateWedgeGuardCheck}},
	{Name: "workload-dangling-refs-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_WORKLOAD_DANGLING_REFS_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNameWorkloadDanglingRefsGuard, New: resources.NewWorkloadDanglingRefsGuardCheck}},
	{Name: "service-lb-lifecycle-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_SERVICE_LB_LIFECYCLE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: services.CheckNameServiceLBLifecycleGuard, New: services.NewServiceLBLifecycleGuardCheck}},
	{Name: "apiserver-admission-token-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_APISERVER_ADMISSION_TOKEN_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameAPIServerAdmissionTokenGuard, New: apiserver.NewAPIServerAdmissionTokenGuardCheck}},
	{Name: "k8s-upgrade-gang-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_K8S_UPGRADE_GANG_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNameK8sUpgradeGangGuard, New: resources.NewK8sUpgradeGangGuardCheck}},
	{Name: "cluster-hygiene-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CLUSTER_HYGIENE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: lifecycle.CheckNameClusterHygieneGuard, New: lifecycle.NewClusterHygieneGuardCheck}},
	// Wave 8 standalone checks — appended at end of healthRows.
	{Name: "csi-stale-volume-inuse-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CSI_STALE_VOLUME_INUSE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: pvc.CheckNameCSIStaleVolumeInUseGuard, New: pvc.NewCSIStaleVolumeInUseGuard}},
	{Name: "autoscaler-runaway-breaker", Group: groupHealth, GateEnv: "NODE_AUTOMATION_AUTOSCALER_RUNAWAY_BREAKER_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gitops.CheckNameAutoscalerRunawayBreaker, New: gitops.NewAutoscalerRunawayBreaker}},
	{Name: "pod-terminating-sigkill-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_POD_TERMINATING_SIGKILL_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: lifecycle.CheckNamePodTerminatingSigkillGuard, New: lifecycle.NewPodTerminatingSigkillGuard}},
	{Name: "service-endpoints-hygiene-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_SERVICE_ENDPOINTS_HYGIENE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: services.CheckNameServiceEndpointsHygieneGuard, New: services.NewServiceEndpointsHygieneGuard}},
	{Name: "env-secret-config-drift", Group: groupHealth, GateEnv: "NODE_AUTOMATION_ENV_SECRET_CONFIG_DRIFT_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNameEnvSecretConfigDrift, New: resources.NewEnvSecretConfigDrift}},
	{Name: "cronjob-allow-runaway-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CRONJOB_ALLOW_RUNAWAY_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: cronjob.CheckNameCronJobAllowRunawayGuard, New: cronjob.NewCronJobAllowRunawayGuard}},
	{Name: "apiserver-event-churn-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_APISERVER_EVENT_CHURN_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameAPIServerEventChurnGuard, New: apiserver.NewAPIServerEventChurnGuard}},
	{Name: "kyverno-updaterequest-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_KYVERNO_UPDATEREQUEST_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: security.CheckNameKyvernoUpdateRequestGuard, New: security.NewKyvernoUpdateRequestGuard}},
	// Wave 9 standalone checks — appended at end of healthRows.
	{Name: "kms-secret-migrator", Group: groupHealth, GateEnv: "NODE_AUTOMATION_KMS_SECRET_MIGRATOR_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: security.CheckNameKMSSecretMigrator, New: security.NewKMSSecretMigrator}},
	{Name: "liveness-probe-cascade-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_LIVENESS_PROBE_CASCADE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNameLivenessProbeCascadeGuard, New: resources.NewLivenessProbeCascadeGuard}},
	{Name: "cpu-cfs-throttle-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CPU_CFS_THROTTLE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNameCPUCFSThrottleGuard, New: resources.NewCPUCFSThrottleGuard}},
	{Name: "autoscaler-nodeclaim-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_AUTOSCALER_NODECLAIM_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: autoscaler.CheckNameAutoscalerNodeClaimGuard, New: autoscaler.NewAutoscalerNodeClaimGuard}},
	{Name: "externaldns-health-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_EXTERNALDNS_HEALTH_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: coredns.CheckNameExternalDNSHealthGuard, New: coredns.NewExternalDNSHealthGuard}},
	{Name: "argo-rollouts-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_ARGO_ROLLOUTS_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gitops.CheckNameArgoRolloutsGuard, New: gitops.NewArgoRolloutsGuard}},
	{Name: "flux-image-automation-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_FLUX_IMAGE_AUTOMATION_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gitops.CheckNameFluxImageAutomationGuard, New: gitops.NewFluxImageAutomationGuard}},
	{Name: "distributed-csi-lock-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_DISTRIBUTED_CSI_LOCK_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: pvc.CheckNameDistributedCSILockGuard, New: pvc.NewDistributedCSILockGuard}},
	{Name: "datastore-wedge-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_DATASTORE_WEDGE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: datastore.CheckNameDatastoreWedgeGuard, New: datastore.NewDatastoreWedgeGuard}},
	// Wave 10 standalone checks — appended at end of healthRows.
	{Name: "apf-quarantine-breaker", Group: groupHealth, GateEnv: "NODE_AUTOMATION_APF_QUARANTINE_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameAPFQuarantineBreaker, New: apiserver.NewAPFQuarantineBreakerCheck}},
	{Name: "k8s-version-skew-api-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_K8S_VERSION_SKEW_API_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNameK8sVersionSkewAPIGuard, New: resources.NewK8sVersionSkewAPIGuardCheck}},
	{Name: "native-sidecar-health-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_NATIVE_SIDECAR_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: rollout.CheckNameNativeSidecarHealthGuard, New: rollout.NewNativeSidecarHealthGuardCheck}},
	{Name: "workload-graceful-shutdown-auditor", Group: groupHealth, GateEnv: "NODE_AUTOMATION_GRACEFUL_SHUTDOWN_AUDITOR_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: rollout.CheckNameWorkloadGracefulShutdownAuditor, New: rollout.NewWorkloadGracefulShutdownAuditorCheck}},
	{Name: "kube-proxy-sync-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_KUBE_PROXY_SYNC_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: routing.CheckNameKubeProxySyncGuard, New: routing.NewKubeProxySyncGuardCheck}},
	{Name: "etcd-cluster-health-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_ETCD_CLUSTER_HEALTH_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameEtcdClusterHealthGuard, New: apiserver.NewEtcdClusterHealthGuardCheck}},
	{Name: "mounted-secret-reload-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_MOUNTED_SECRET_RELOAD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNameMountedSecretReloadGuard, New: resources.NewMountedSecretReloadGuardCheck}},
	// Wave 11 standalone checks — appended at end of healthRows.
	{Name: "multicluster-mesh-trust-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_MULTICLUSTER_MESH_TRUST_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: routing.CheckNameMultiClusterMeshTrustGuard, New: routing.NewMultiClusterMeshTrustGuardCheck}},
	{Name: "crossplane-resilience-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CROSSPLANE_RESILIENCE_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gitops.CheckNameCrossplaneResilienceGuard, New: gitops.NewCrossplaneResilienceGuardCheck}},
	{Name: "gpu-fleet-straggler-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_GPU_STRAGGLER_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: aiworkload.CheckNameGPUFleetStragglerGuard, New: aiworkload.NewGPUFleetStragglerGuardCheck}},
	// Wave 12 standalone checks — appended at end of healthRows.
	{Name: "ssa-field-manager-war-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_SSA_FIELD_MANAGER_WAR_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameSSAFieldManagerWarGuard, New: apiserver.NewSSAFieldManagerWarGuardCheck}},
	{Name: "sa-token-cert-lifecycle-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_SA_TOKEN_CERT_LIFECYCLE_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: security.CheckNameSATokenCertLifecycleGuard, New: security.NewSATokenCertLifecycleGuardCheck}},
	{Name: "ai-training-gang-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_AI_TRAINING_GANG_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: aiworkload.CheckNameAITrainingGangGuard, New: aiworkload.NewAITrainingGangGuardCheck}},
	{Name: "istio-ambient-envoy-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_ISTIO_AMBIENT_ENVOY_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: routing.CheckNameIstioAmbientEnvoyGuard, New: routing.NewIstioAmbientEnvoyGuardCheck}},
	{Name: "volsync-dr-rpo-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_VOLSYNC_DR_RPO_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: pvc.CheckNameVolSyncDRRPOGuard, New: pvc.NewVolSyncDRRPOGuardCheck}},
	{Name: "spot-termination-coord-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_SPOT_TERMINATION_COORD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: hang.CheckNameSpotTerminationCoordGuard, New: hang.NewSpotTerminationCoordGuardCheck}},
	// Wave 13 standalone checks — appended at end of healthRows.
	{Name: "cilium-egress-gateway-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CILIUM_EGRESS_GATEWAY_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: cilium.CheckNameCiliumEgressGatewayGuard, New: cilium.NewCiliumEgressGatewayGuardCheck}},
	{Name: "vip-bgp-speaker-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_VIP_BGP_SPEAKER_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: routing.CheckNameVIPBGPSpeakerGuard, New: routing.NewVIPBGPSpeakerGuardCheck}},
	{Name: "scheduler-preemption-storm-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_SCHEDULER_PREEMPTION_STORM_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNameSchedulerPreemptionStormGuard, New: resources.NewSchedulerPreemptionStormGuardCheck}},
	{Name: "otel-collector-pipeline-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_OTEL_COLLECTOR_PIPELINE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: watchdogs.CheckNameOTelCollectorPipelineGuard, New: watchdogs.NewOTelCollectorPipelineGuardCheck}},
	{Name: "ai-inference-lws-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_AI_INFERENCE_LWS_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: aiworkload.CheckNameAIInferenceLWSGuard, New: aiworkload.NewAIInferenceLWSGuardCheck}},
	{Name: "vault-secrets-sync-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_VAULT_SECRETS_SYNC_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: security.CheckNameVaultSecretsSyncGuard, New: security.NewVaultSecretsSyncGuardCheck}},
	{Name: "kubevirt-vmi-migration-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_KUBEVIRT_VMI_MIGRATION_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: autoscaler.CheckNameKubeVirtVMIMigrationGuard, New: autoscaler.NewKubeVirtVMIMigrationGuardCheck}},
	// Wave 14B standalone checks — appended at end so check execution
	// ordering for existing checks stays unchanged.
	{Name: "inference-pool-epp-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_INFERENCE_POOL_EPP_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: aiworkload.CheckNameInferencePoolEPPGuard, New: aiworkload.NewInferencePoolEPPGuardCheck}},
	{Name: "kafka-connect-rebalance-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_KAFKA_CONNECT_REBALANCE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: kafka.CheckNameKafkaConnectRebalanceGuard, New: kafka.NewKafkaConnectRebalanceGuardCheck}},
	{Name: "workflow-compute-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_WORKFLOW_COMPUTE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: aiworkload.CheckNameWorkflowComputeGuard, New: aiworkload.NewWorkflowComputeGuardCheck}},
	{Name: "cloud-workload-identity-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CLOUD_WORKLOAD_IDENTITY_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: security.CheckNameCloudWorkloadIdentityGuard, New: security.NewCloudWorkloadIdentityGuardCheck}},
	{Name: "cloud-cni-nat-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CLOUD_CNI_NAT_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: routing.CheckNameCloudCNINATGuard, New: routing.NewCloudCNINATGuardCheck}},
	// Wave 15 standalone checks — appended at end so check execution
	// ordering for existing checks stays unchanged.
	{Name: "kubelet-posture-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_KUBELET_POSTURE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: lifecycle.CheckNameKubeletPostureGuard, New: lifecycle.NewKubeletPostureGuardCheck}},
	{Name: "gatekeeper-health-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_GATEKEEPER_HEALTH_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: security.CheckNameGatekeeperHealthGuard, New: security.NewGatekeeperHealthGuardCheck}},
	{Name: "ingress-health-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_INGRESS_HEALTH_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gateway.CheckNameIngressHealthGuard, New: gateway.NewIngressHealthGuardCheck}},
	// Phase 0 k0smotron + CNPG Kine standalone checks — appended at end so
	// existing check execution ordering stays byte-identical.
	{Name: "k0smotron-hcp-guardian", Group: groupHealth, GateEnv: "NODE_AUTOMATION_K0SMOTRON_HCP_GUARDIAN_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: k0smotron.CheckNameHCPGuardian, New: k0smotron.NewHCPGuardianCheck}},
	{Name: "kine-cnpg-maint", Group: groupHealth, GateEnv: "NODE_AUTOMATION_KINE_CNPG_MAINT_ENABLED", DefaultOn: false, CheckReg: &shared.CheckReg{Name: kinecnpg.CheckNameKineCNPGMaint, New: kinecnpg.NewKineCNPGMaintCheck}},
	// P0-1 & P0-2 standalone checks — appended at end so existing check
	// execution ordering stays byte-identical.
	{Name: "fence-readiness-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_FENCE_READINESS_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: lifecycle.CheckNameFenceReadinessGuard, New: lifecycle.NewFenceReadinessGuardCheck}},
	{Name: "stale-mount-evict-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_STALE_MOUNT_EVICT_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: pvc.CheckNameStaleMountEvictGuard, New: pvc.NewStaleMountEvictGuardCheck}},
	// P1-3 & P1-5 standalone checks — appended at end so existing check
	// execution ordering stays byte-identical.
	{Name: "apiserver-audit-pipeline-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_APISERVER_AUDIT_PIPELINE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameAPIServerAuditPipelineGuard, New: apiserver.NewAPIServerAuditPipelineGuardCheck}},
	{Name: "csi-readonly-volume-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CSI_READONLY_VOLUME_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: pvc.CheckNameCSIReadonlyVolumeGuard, New: pvc.NewCSIReadonlyVolumeGuardCheck}},
	// Sprint 2 P05 standalone check — appended at end so existing check
	// execution ordering stays byte-identical.
	{Name: "flux-suspend-watchdog", Group: groupHealth, GateEnv: "NODE_AUTOMATION_FLUX_SUSPEND_WATCHDOG_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gitops.CheckNameFluxSuspendWatchdog, New: gitops.NewFluxSuspendWatchdog}},
	// Sprint 3 standalone checks — appended at end so existing check
	// execution ordering stays byte-identical.
	{Name: "stateful-quorum-maintenance-gate", Group: groupHealth, GateEnv: "NODE_AUTOMATION_STATEFUL_QUORUM_GATE_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: datastore.CheckNameStatefulQuorumGate, New: datastore.NewStatefulQuorumGate}},
	{Name: "bgp-selector-posture-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_BGP_SELECTOR_POSTURE_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: routing.CheckNameBGPSelectorPostureGuard, New: routing.NewBGPSelectorPostureGuard}},
	{Name: "edge-ingress-differential-probe", Group: groupHealth, GateEnv: "NODE_AUTOMATION_EDGE_DIFFERENTIAL_PROBE_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gateway.CheckNameEdgeDifferentialProbe, New: gateway.NewEdgeDifferentialProbe}},
	{Name: "rollout-regression-breaker", Group: groupHealth, GateEnv: "NODE_AUTOMATION_ROLLOUT_REGRESSION_BREAKER_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: rollout.CheckNameRolloutRegressionBreaker, New: rollout.NewRolloutRegressionBreaker}},
	{Name: "quota-pressure-gc", Group: groupHealth, GateEnv: "NODE_AUTOMATION_QUOTA_PRESSURE_GC_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNameQuotaPressureGC, New: resources.NewQuotaPressureGC}},
	{Name: "runtime-security-drift-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_RUNTIME_SECURITY_DRIFT_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: security.CheckNameRuntimeSecurityDriftGuard, New: security.NewRuntimeSecurityDriftGuard}},
	// Wave 19 standalone checks — appended strictly at end so existing check
	// execution ordering stays byte-identical.
	{Name: "mesh-retry-storm-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_MESH_RETRY_STORM_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: linkerd.CheckNameMeshRetryStormGuard, New: linkerd.NewMeshRetryStormGuardCheck}},
	{Name: "scheduler-fragmentation-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_SCHEDULER_FRAGMENTATION_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: resources.CheckNameSchedulerFragmentationGuard, New: resources.NewSchedulerFragmentationGuardCheck}},
	// Wave 20 standalone checks — appended strictly at end so existing check
	// execution ordering stays byte-identical.
	{Name: "kro-rgd-health-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_KRO_RGD_HEALTH_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gitops.CheckNameKRORGDHealthGuard, New: gitops.NewKRORGDHealthGuardCheck}},
	// Wave 3 standalone observe-only checks — appended strictly at end so all
	// 161 existing checks keep byte-identical execution ordering.
	{Name: "apiserver-http2-hotspot-guard", Group: groupHealth, GateEnv: "NODE_AUTOMATION_APISERVER_HTTP2_HOTSPOT_GUARD_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: apiserver.CheckNameAPIServerHTTP2HotspotGuard, New: apiserver.NewAPIServerHTTP2HotspotGuard}},
	{Name: "lb-local-drain-race-audit", Group: groupHealth, GateEnv: "NODE_AUTOMATION_LB_LOCAL_DRAIN_RACE_AUDIT_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: services.CheckNameLBLocalDrainRaceAudit, New: services.NewLBLocalDrainRaceAudit}},
	{Name: "config-fanout-stampede-audit", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CONFIG_FANOUT_STAMPEDE_AUDIT_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: sprawl.CheckNameConfigFanoutStampedeAudit, New: sprawl.NewConfigFanoutStampedeAudit}},
	{Name: "ipv6-dualstack-posture-audit", Group: groupHealth, GateEnv: "NODE_AUTOMATION_IPV6_DUALSTACK_POSTURE_AUDIT_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: routing.CheckNameIPv6DualStackPostureAudit, New: routing.NewIPv6DualStackPostureAudit}},
	{Name: "flux-notification-audit", Group: groupHealth, GateEnv: "NODE_AUTOMATION_FLUX_NOTIFICATION_AUDIT_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: gitops.CheckNameFluxNotificationAudit, New: gitops.NewFluxNotificationAudit}},
	{Name: "cilium-hairpin-policy-audit", Group: groupHealth, GateEnv: "NODE_AUTOMATION_CILIUM_HAIRPIN_POLICY_AUDIT_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: cilium.CheckNameCiliumHairpinPolicyAudit, New: cilium.NewCiliumHairpinPolicyAudit}},
	{Name: "runtimeclass-handler-drift-audit", Group: groupHealth, GateEnv: "NODE_AUTOMATION_RUNTIMECLASS_HANDLER_DRIFT_AUDIT_ENABLED", DefaultOn: true, CheckReg: &shared.CheckReg{Name: lifecycle.CheckNameRuntimeClassHandlerDriftAudit, New: lifecycle.NewRuntimeClassHandlerDriftAudit}},
}
