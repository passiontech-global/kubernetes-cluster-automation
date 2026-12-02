// cluster_health_probes_test.go — prober-level coverage: the sweep
// runner's metric emission, error accounting and abort semantics,
// plus the HEALTH_* env-knob resolution. Per-check behavior lives in
// the check's own domain package tests.
package clusterhealthprobes

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/dragonfly"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/kafka"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/nats"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/percona"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/postgres"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/rabbitmq"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/datastore/scylla"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/gitops"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/gitops/olm"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/cilium"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/cloudflared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/connectionskew"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/gateway"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/linkerd"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nethealth/liqo"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/nodehealth"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/ported"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/storage/localpv"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/storage/pvc"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/apiserver"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/cronjob"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/leases"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/resources"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/rollout"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/security"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/watchdogs/sprawl"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
)

// testProber builds a prober with the env-equivalent defaults but
// deterministic seams: DNS always resolves, and the HTTP check points
// at a dead address (fast connection-refused FAIL) unless the test
// overrides Cfg.HTTPContent.URL/HTTPClient. dyn is a fake carrying
// every list-kind the sweep touches unconditionally — the fake
// PANICS on an unregistered GVR List, so tests that exercise the
// CR-scanning checks replace it via testProberDyn.
func testProber(cs *fake.Clientset) *clusterHealthProber {
	return testProberDyn(cs, probetest.OpDyn())
}

func testProberDyn(cs *fake.Clientset, dyn dynamic.Interface) *clusterHealthProber {
	// fleetCheckRegs() is valid by construction — an error here is a
	// refactor bug, not a fixture failure.
	p, err := newClusterHealthProber(shared.Deps{
		Name: "cluster-health-probes",
		CS:   cs, Dyn: dyn,
		CheckRegs: fleetCheckRegs(),
	}, probetest.NewDeps(cs, dyn).Cfg)
	if err != nil {
		panic(err)
	}
	p.LookupHost = func(context.Context, string) ([]string, error) {
		return []string{"10.0.0.1"}, nil
	}
	return p
}

// fleetCheckRegs mirrors the health section of registry.Modules —
// the full 142-check roster in sweep order, which is what
// SetupModules collects into Deps.CheckRegs on a default boot.
// clusterhealthprobes may not import internal/registry (depguard:
// domains never import the wiring layer — and a test-internal
// import would be an outright cycle since registry imports this
// package), so the mirror lives here; registry's
// TestCheckRegSweepOrder pins the canonical sequence this list
// copies, so drift between them fails THERE, not silently here.
func fleetCheckRegs() []shared.CheckReg {
	return []shared.CheckReg{
		{Name: ported.CheckNameDNS, New: ported.NewDNSStatusCheck},
		{Name: ported.CheckNameHTTPContent, New: ported.NewHTTPContentCheck},
		{Name: ported.CheckNamePodRestarts, New: ported.NewPodRestartsCheck},
		{Name: ported.CheckNamePodStatus, New: ported.NewPodStatusCheck},
		{Name: ported.CheckNameResourceQuota, New: ported.NewResourceQuotaCheck},
		{Name: apiserver.CheckNameKCMWorkqueue, New: apiserver.NewKcmWorkqueueCheck},
		{Name: apiserver.CheckNameOperatorWorkqueue, New: apiserver.NewOperatorWorkqueueCheck},
		{Name: datastore.CheckNameStatefulMasterless, New: datastore.NewStatefulMasterlessCheck},
		{Name: rabbitmq.CheckNameRabbitMQSuspended, New: rabbitmq.NewRabbitMQSuspendedCheck},
		{Name: localpv.CheckNameLocalPVStranded, New: localpv.NewLocalPVStrandedCheck},
		{Name: olm.CheckNameOLMHealth, New: olm.NewOlmHealthCheck},
		{Name: apiserver.CheckNameSchedulerWatchdog, New: apiserver.NewSchedulerWatchdogCheck},
		{Name: watchdogs.CheckNameMeshWatchdog, New: watchdogs.NewMeshControlPlaneCheck},
		{Name: nodehealth.CheckNameNodeHang, New: nodehealth.NewNodeHangCheck},
		{Name: linkerd.CheckNameLinkerdEndpointSync, New: linkerd.NewLinkerdEndpointSyncCheck},
		{Name: scylla.CheckNameScyllaHealth, New: scylla.NewScyllaHealthCheck},
		{Name: gitops.CheckNameFluxHRRetries, New: gitops.NewFluxHRRetriesCheck},
		{Name: percona.CheckNamePerconaQuorum, New: percona.NewPerconaQuorumCheck},
		{Name: cilium.CheckNameCiliumBPFMapPressure, New: cilium.NewCiliumBPFMapPressureCheck},
		{Name: linkerd.CheckNameLinkerdOpaqueStall, New: linkerd.NewLinkerdProtocolDetectionStallCheck},
		{Name: nethealth.CheckNameCoreDNSUpstream, New: nethealth.NewCoreDNSUpstreamCheck},
		{Name: cilium.CheckNameCiliumNodeIPAM, New: cilium.NewCiliumNodeIPAMExhaustionCheck},
		{Name: nodehealth.CheckNameNamespaceWedged, New: nodehealth.NewNamespaceTerminatingWedgedCheck},
		{Name: gitops.CheckNameArgoCDAppStuck, New: gitops.NewArgoCDAppStuckCheck},
		{Name: gitops.CheckNameKargoPromotionHealth, New: gitops.NewKargoPromotionHealthCheck},
		{Name: rabbitmq.CheckNameRabbitMQQuorum, New: rabbitmq.NewRabbitMQQuorumHealthCheck},
		{Name: dragonfly.CheckNameDragonflySyncStorm, New: dragonfly.NewDragonflyReplicaSyncStormCheck},
		{Name: nodehealth.CheckNameImagePullStorm, New: nodehealth.NewImagePullStormCheck},
		{Name: sprawl.CheckNameAPIObjectSprawlReportGC, New: sprawl.NewAPIObjectSprawlReportGCCheck},
		{Name: nodehealth.CheckNameCPUStealTaintSync, New: nodehealth.NewCPUStealTaintSyncCheck},
		{Name: cilium.CheckNameCiliumMissingEndpoints, New: cilium.NewCiliumMissingEndpointsCheck},
		{Name: linkerd.CheckNameLinkerdH2StreamGuard, New: linkerd.NewLinkerdH2StreamGuardCheck},
		{Name: cloudflared.CheckNameCloudflaredTunnelHealth, New: cloudflared.NewCloudflaredTunnelHealthCheck},
		{Name: liqo.CheckNameLiqoTunnelHealth, New: liqo.NewLiqoTunnelHealthCheck},
		{Name: nethealth.CheckNameKonnectivityTunnelHealth, New: nethealth.NewKonnectivityTunnelHealthCheck},
		{Name: postgres.CheckNamePostgresWALArchiveGuard, New: postgres.NewPostgresWALArchiveGuardCheck},
		{Name: scylla.CheckNameScyllaCompactionSchemaGuard, New: scylla.NewScyllaCompactionSchemaGuardCheck},
		{Name: nats.CheckNameNatsJetstreamHealth, New: nats.NewNatsJetstreamHealthCheck},
		{Name: gitops.CheckNameKedaScaledObjectGuard, New: gitops.NewKedaScaledObjectGuardCheck},
		{Name: gateway.CheckNameGatewayRouteHealth, New: gateway.NewGatewayRouteHealthCheck},
		{Name: leases.CheckNameControllerLeaseGuard, New: leases.NewControllerLeaseGuardCheck},
		{Name: pvc.CheckNamePVCResizeStallGuard, New: pvc.NewPVCResizeStallGuardCheck},
		{Name: nethealth.CheckNameEndpointSliceZoneStarvation, New: nethealth.NewEndpointSliceZoneStarvationCheck},
		{Name: linkerd.CheckNameLinkerdOutlierGuard, New: linkerd.NewLinkerdOutlierGuardCheck},
		{Name: nodehealth.CheckNameNodeCondSweeper, New: nodehealth.NewNodeConditionSweeperCheck},
		{Name: watchdogs.CheckNameOnePasswordConnectSync, New: watchdogs.NewOnePasswordConnectSyncCheck},
		{Name: linkerd.CheckNameLinkerdSidecarOOMGuard, New: linkerd.NewLinkerdSidecarOOMGuardCheck},
		{Name: cilium.CheckNameCiliumDatapathMapGuard, New: cilium.NewCiliumDatapathMapGuardCheck},
		{Name: cilium.CheckNameCiliumL2LeaseGuard, New: cilium.NewCiliumL2LeaseGuardCheck},
		{Name: watchdogs.CheckNameObservabilityPipelineGuard, New: watchdogs.NewObservabilityPipelineGuardCheck},
		{Name: apiserver.CheckNameAPIServerRelistStorm, New: apiserver.NewAPIServerRelistStormCheck},
		// The three gated gitops rows close out the roster —
		// the sweep-order contract keeps them after the always-on
		// sequence.
		{Name: gitops.CheckNameFluxKustomizationHealth, New: gitops.NewFluxKustomizationHealthCheck},
		{Name: gitops.CheckNameWorkloadScaleFlapping, New: gitops.NewWorkloadScaleFlappingCheck},
		{Name: gitops.CheckNameImagePullSecretAuditor, New: gitops.NewImagePullSecretAuditorCheck},
		{Name: gitops.CheckNameArgoCDAgentSpin, New: gitops.NewArgoCDAgentSpinCheck},
		{Name: nethealth.CheckNameApiserverNodeReachability, New: nethealth.NewApiserverNodeReachabilityCheck},
		{Name: apiserver.CheckNameAPFSelfHealShield, New: apiserver.NewAPFSelfHealShieldCheck},
		{Name: rollout.CheckNameStatefulSetRolloutUnstick, New: rollout.NewStatefulSetRolloutUnstickCheck},
		{Name: rollout.CheckNameDaemonSetRolloutWedge, New: rollout.NewDaemonSetRolloutWedgeCheck},
		{Name: cronjob.CheckNameCronJobForbidZombie, New: cronjob.NewCronJobForbidZombieCheck},
		{Name: apiserver.CheckNameAPIServerWriteStorm, New: apiserver.NewAPIServerWriteStormCheck},
		{Name: rollout.CheckNameCriticalDSStarvation, New: rollout.NewCriticalDaemonSetStarvationCheck},
		{Name: nethealth.CheckNameCoreDNSForwardSaturation, New: nethealth.NewCoreDNSForwardSaturationCheck},
		{Name: gitops.CheckNameHPAScalingGuard, New: gitops.NewHPAScalingGuardCheck},
		{Name: rollout.CheckNameDeploymentRolloutWedge, New: rollout.NewDeploymentRolloutWedgeCheck},
		{Name: resources.CheckNameSubPathConfigDrift, New: resources.NewSubPathConfigDriftCheck},
		{Name: nethealth.CheckNameServiceSelectorBlackhole, New: nethealth.NewServiceSelectorBlackholeCheck},
		{Name: rollout.CheckNameTopologyZoneDeadlock, New: rollout.NewTopologySpreadZoneDeadlockCheck},
		{Name: security.CheckNameAdmissionSecurityGuard, New: security.NewAdmissionSecurityGuardCheck},
		{Name: cilium.CheckNameCiliumPolicyBGPGuard, New: cilium.NewCiliumPolicyBGPGuardCheck},
		{Name: nethealth.CheckNameServiceTrafficPolicyGuard, New: nethealth.NewServiceTrafficPolicyGuardCheck},
		{Name: pvc.CheckNamePVCLifecycleGuard, New: pvc.NewPVCLifecycleGuardCheck},
		{Name: security.CheckNameWorkloadAdmissionBlockGuard, New: security.NewWorkloadAdmissionBlockGuardCheck},
		{Name: gitops.CheckNameGitOpsMassPruneGuard, New: gitops.NewGitOpsMassPruneGuardCheck},
		{Name: nodehealth.CheckNameImageResilienceAuditor, New: nodehealth.NewImageResilienceAuditorCheck},
		// Wave 5 checks — appended at end of healthRows.
		{Name: pvc.CheckNameVolumeSnapshotLifecycleGuard, New: pvc.NewVolumeSnapshotLifecycleGuardCheck},
		{Name: nodehealth.CheckNameDRAClaimWedgeGuard, New: nodehealth.NewDRAClaimWedgeGuardCheck},
		{Name: resources.CheckNamePodResizeWedgeGuard, New: resources.NewPodResizeWedgeGuardCheck},
		{Name: security.CheckNameIngressNginxRetirementGuard, New: security.NewIngressNginxRetirementGuardCheck},
		{Name: connectionskew.CheckNameWorkloadConnectionSkewGuard, New: connectionskew.NewWorkloadConnectionSkewGuardCheck},
		// Wave 6 checks — appended at end of healthRows.
		{Name: pvc.CheckNamePVCAutoExpand, New: pvc.NewPVCAutoExpandCheck},
		{Name: resources.CheckNameOOMInplaceResizeGuard, New: resources.NewOOMInplaceResizeGuardCheck},
		{Name: nethealth.CheckNameNetpolEgressLockoutGuard, New: nethealth.NewNetpolEgressLockoutGuardCheck},
		{Name: nethealth.CheckNameServiceCIDRExhaustionGuard, New: nethealth.NewServiceCIDRExhaustionGuardCheck},
		{Name: security.CheckNameRootCADriftGuard, New: security.NewRootCADriftGuardCheck},
		{Name: security.CheckNameKMSCanaryGuard, New: security.NewKMSCanaryGuardCheck},
		{Name: apiserver.CheckNameCRDStoredVersionsGuard, New: apiserver.NewCRDStoredVersionsGuardCheck},
		{Name: resources.CheckNameAutoscalerQuotaPostureGuard, New: resources.NewAutoscalerQuotaPostureGuardCheck},
		{Name: nodehealth.CheckNameZoneGrayFailureGuard, New: nodehealth.NewZoneGrayFailureGuardCheck},
		{Name: rollout.CheckNameInitContainerWedgeGuard, New: rollout.NewInitContainerWedgeGuardCheck},
		// Wave 7 standalone checks — appended at end of healthRows.
		{Name: rollout.CheckNameReadinessGateWedgeGuard, New: rollout.NewReadinessGateWedgeGuardCheck},
		{Name: rollout.CheckNameSchedulingGateWedgeGuard, New: rollout.NewSchedulingGateWedgeGuardCheck},
		{Name: resources.CheckNameWorkloadDanglingRefsGuard, New: resources.NewWorkloadDanglingRefsGuardCheck},
		{Name: nethealth.CheckNameServiceLBLifecycleGuard, New: nethealth.NewServiceLBLifecycleGuardCheck},
		{Name: apiserver.CheckNameAPIServerAdmissionTokenGuard, New: apiserver.NewAPIServerAdmissionTokenGuardCheck},
		{Name: resources.CheckNameK8sUpgradeGangGuard, New: resources.NewK8sUpgradeGangGuardCheck},
		{Name: nodehealth.CheckNameClusterHygieneGuard, New: nodehealth.NewClusterHygieneGuardCheck},
		// Wave 8 standalone checks — appended at end of healthRows.
		{Name: pvc.CheckNameCSIStaleVolumeInUseGuard, New: pvc.NewCSIStaleVolumeInUseGuard},
		{Name: gitops.CheckNameAutoscalerRunawayBreaker, New: gitops.NewAutoscalerRunawayBreaker},
		{Name: nodehealth.CheckNamePodTerminatingSigkillGuard, New: nodehealth.NewPodTerminatingSigkillGuard},
		{Name: nethealth.CheckNameServiceEndpointsHygieneGuard, New: nethealth.NewServiceEndpointsHygieneGuard},
		{Name: resources.CheckNameEnvSecretConfigDrift, New: resources.NewEnvSecretConfigDrift},
		{Name: cronjob.CheckNameCronJobAllowRunawayGuard, New: cronjob.NewCronJobAllowRunawayGuard},
		{Name: apiserver.CheckNameAPIServerEventChurnGuard, New: apiserver.NewAPIServerEventChurnGuard},
		{Name: security.CheckNameKyvernoUpdateRequestGuard, New: security.NewKyvernoUpdateRequestGuard},
		// Wave 9 standalone checks — appended at end of healthRows.
		{Name: security.CheckNameKMSSecretMigrator, New: security.NewKMSSecretMigrator},
		{Name: resources.CheckNameLivenessProbeCascadeGuard, New: resources.NewLivenessProbeCascadeGuard},
		{Name: resources.CheckNameCPUCFSThrottleGuard, New: resources.NewCPUCFSThrottleGuard},
		{Name: nodehealth.CheckNameAutoscalerNodeClaimGuard, New: nodehealth.NewAutoscalerNodeClaimGuard},
		{Name: nethealth.CheckNameExternalDNSHealthGuard, New: nethealth.NewExternalDNSHealthGuard},
		{Name: gitops.CheckNameArgoRolloutsGuard, New: gitops.NewArgoRolloutsGuard},
		{Name: gitops.CheckNameFluxImageAutomationGuard, New: gitops.NewFluxImageAutomationGuard},
		{Name: pvc.CheckNameDistributedCSILockGuard, New: pvc.NewDistributedCSILockGuard},
		{Name: datastore.CheckNameDatastoreWedgeGuard, New: datastore.NewDatastoreWedgeGuard},
		// Wave 10 standalone checks — appended at end of healthRows.
		{Name: apiserver.CheckNameAPFQuarantineBreaker, New: apiserver.NewAPFQuarantineBreakerCheck},
		{Name: resources.CheckNameK8sVersionSkewAPIGuard, New: resources.NewK8sVersionSkewAPIGuardCheck},
		{Name: rollout.CheckNameNativeSidecarHealthGuard, New: rollout.NewNativeSidecarHealthGuardCheck},
		{Name: rollout.CheckNameWorkloadGracefulShutdownAuditor, New: rollout.NewWorkloadGracefulShutdownAuditorCheck},
		{Name: nethealth.CheckNameKubeProxySyncGuard, New: nethealth.NewKubeProxySyncGuardCheck},
		{Name: apiserver.CheckNameEtcdClusterHealthGuard, New: apiserver.NewEtcdClusterHealthGuardCheck},
		{Name: resources.CheckNameMountedSecretReloadGuard, New: resources.NewMountedSecretReloadGuardCheck},
		// Wave 11 standalone checks — appended at end of healthRows.
		{Name: nethealth.CheckNameMultiClusterMeshTrustGuard, New: nethealth.NewMultiClusterMeshTrustGuardCheck},
		{Name: gitops.CheckNameCrossplaneResilienceGuard, New: gitops.NewCrossplaneResilienceGuardCheck},
		{Name: nodehealth.CheckNameGPUFleetStragglerGuard, New: nodehealth.NewGPUFleetStragglerGuardCheck},
		// Wave 12 standalone checks — appended at end of healthRows.
		{Name: apiserver.CheckNameSSAFieldManagerWarGuard, New: apiserver.NewSSAFieldManagerWarGuardCheck},
		{Name: security.CheckNameSATokenCertLifecycleGuard, New: security.NewSATokenCertLifecycleGuardCheck},
		{Name: nodehealth.CheckNameAITrainingGangGuard, New: nodehealth.NewAITrainingGangGuardCheck},
		{Name: nethealth.CheckNameIstioAmbientEnvoyGuard, New: nethealth.NewIstioAmbientEnvoyGuardCheck},
		{Name: pvc.CheckNameVolSyncDRRPOGuard, New: pvc.NewVolSyncDRRPOGuardCheck},
		{Name: nodehealth.CheckNameSpotTerminationCoordGuard, New: nodehealth.NewSpotTerminationCoordGuardCheck},
		// Wave 13 standalone checks — appended at end of healthRows.
		{Name: cilium.CheckNameCiliumEgressGatewayGuard, New: cilium.NewCiliumEgressGatewayGuardCheck},
		{Name: nethealth.CheckNameVIPBGPSpeakerGuard, New: nethealth.NewVIPBGPSpeakerGuardCheck},
		{Name: resources.CheckNameSchedulerPreemptionStormGuard, New: resources.NewSchedulerPreemptionStormGuardCheck},
		{Name: watchdogs.CheckNameOTelCollectorPipelineGuard, New: watchdogs.NewOTelCollectorPipelineGuardCheck},
		{Name: nodehealth.CheckNameAIInferenceLWSGuard, New: nodehealth.NewAIInferenceLWSGuardCheck},
		{Name: security.CheckNameVaultSecretsSyncGuard, New: security.NewVaultSecretsSyncGuardCheck},
		{Name: nodehealth.CheckNameKubeVirtVMIMigrationGuard, New: nodehealth.NewKubeVirtVMIMigrationGuardCheck},
		// Wave 14B standalone checks — appended at end of healthRows.
		{Name: nodehealth.CheckNameInferencePoolEPPGuard, New: nodehealth.NewInferencePoolEPPGuardCheck},
		{Name: kafka.CheckNameKafkaConnectRebalanceGuard, New: kafka.NewKafkaConnectRebalanceGuardCheck},
		{Name: nodehealth.CheckNameWorkflowComputeGuard, New: nodehealth.NewWorkflowComputeGuardCheck},
		{Name: security.CheckNameCloudWorkloadIdentityGuard, New: security.NewCloudWorkloadIdentityGuardCheck},
		{Name: nethealth.CheckNameCloudCNINATGuard, New: nethealth.NewCloudCNINATGuardCheck},
	}
}

// ---------------------------------------------------------------------------
// run() — metric emission + error accounting
// ---------------------------------------------------------------------------

// A passing cycle emits OK=1/FAIL=0 for every check under the original
// HealthCheck names and the literal "kuberhealthy" namespace label.
func TestRunEmitsAllChecksPassing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "Prometheus Server is Healthy.")
	}))
	t.Cleanup(srv.Close)

	p := testProber(fake.NewSimpleClientset())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	if err := p.run(t.Context()); err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, check := range []string{
		ported.CheckNameDNS, ported.CheckNameHTTPContent, ported.CheckNamePodRestarts,
		ported.CheckNamePodStatus, ported.CheckNameResourceQuota, apiserver.CheckNameKCMWorkqueue,
	} {
		v, ok := probetest.HealthGauge(t, check, "OK")
		if !ok || v != 1 {
			t.Fatalf("kuberhealthy_check{check=%s,status=OK} = %v,%v want 1", check, v, ok)
		}
		v, ok = probetest.HealthGauge(t, check, "FAIL")
		if !ok || v != 0 {
			t.Fatalf("kuberhealthy_check{check=%s,status=FAIL} = %v,%v want 0", check, v, ok)
		}
		m := probetest.FindMetric(t, "kuberhealthy_check_seconds_since_success",
			map[string]string{"check": check, "namespace": "kuberhealthy"})
		if m == nil {
			t.Fatalf("seconds_since_success series missing for %s", check)
		}
	}
}

// A check that keeps failing must report a growing
// seconds_since_success — the stale-alert contract.
func TestRunFailGrowsStaleness(t *testing.T) {
	p := testProber(fake.NewSimpleClientset())
	// Seed a past success so the fail path has something to measure.
	p.lastPass[ported.CheckNameDNS] = time.Now().Add(-time.Hour)
	p.LookupHost = func(context.Context, string) ([]string, error) {
		return nil, errors.New("SERVFAIL")
	}
	if err := p.run(t.Context()); err != nil {
		t.Fatalf("run: %v", err)
	}
	if v, _ := probetest.HealthGauge(t, ported.CheckNameDNS, "FAIL"); v != 1 {
		t.Fatalf("dns FAIL gauge = %v, want 1", v)
	}
	m := probetest.FindMetric(t, "kuberhealthy_check_seconds_since_success",
		map[string]string{"check": ported.CheckNameDNS, "namespace": "kuberhealthy"})
	if m == nil || m.GetGauge().GetValue() < 3599 {
		t.Fatalf("seconds_since_success = %v, want ~3600", m.GetGauge().GetValue())
	}
}

// An apiserver List error marks the check FAIL AND counts a queue run
// error, but the cycle still returns nil while other checks probe
// fine — check failures are the metric, not the run result.
func TestRunInfraErrorMarksFail(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver boom")
		})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "Prometheus Server is Healthy.")
	}))
	t.Cleanup(srv.Close)

	p := testProber(cs)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	errCount := func() float64 {
		m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
			map[string]string{"queue": p.Name})
		if m == nil {
			return 0
		}
		return m.GetCounter().GetValue()
	}
	before := errCount()

	if err := p.run(t.Context()); err != nil {
		t.Fatalf("partial infra failure must not fail the cycle: %v", err)
	}
	if v, _ := probetest.HealthGauge(t, ported.CheckNamePodRestarts, "FAIL"); v != 1 {
		t.Fatalf("pod-restarts FAIL gauge = %v, want 1 on List error", v)
	}
	if v, _ := probetest.HealthGauge(t, ported.CheckNamePodStatus, "FAIL"); v != 1 {
		t.Fatalf("pod-status FAIL gauge = %v, want 1 on List error", v)
	}
	// The two pod checks, the rabbitmq-suspended-listener sweep, the
	// localpv-stranded-pods scan, the cp-freeze-heal scheduler-watchdog
	// pending-pods List AND the scylla-cluster-health scylla-cluster-health census
	// all hit the same cluster-wide pods List error -> six run
	// errors, plus five checks that also census pods:
	// linkerd-protocol-detection-stall, cilium-node-ipam-exhaustion
	// (pod-count fallback), rabbitmq-quorum-health,
	// coredns-upstream (readiness fallback), image-pull-storm, plus
	// five more pod-census checks added since: cilium-missing-endpoint,
	// linkerd-h2-stream-guard, cloudflared-tunnel-health,
	// postgres-wal-archive-guard, scylla-compaction-schema-guard,
	// controller-lease-guard (KSM wedge scan), plus
	// endpointslice-zone-starvation (zone-starvation) AND
	// imagepull-secret-auditor (pullsecret-audit — its pull-secret census
	// starts at AllPods), plus four more checks added since:
	// onepassword-connect-sync-probe and linkerd-sidecar-oom-guard
	// (pod censuses), cilium-datapath-map-guard and
	// observability-pipeline-guard (their Prometheus queries die on
	// the health-text stub), plus the mesh-net-guards mesh-controlplane scan
	// whose pod list is its only input (mesh-net-guards no longer swallows
	// the failure) -> twenty-four total.
	// (linkerd-endpoint-sync skips its pod census entirely when no
	// namespace carries linkerd.io/inject=enabled, and
	// linkerd-outlier-guard bails on the failed Prometheus query
	// before ever listing pods.) The dragonfly-operator leader-bounce
	// heal rides the shared AllPods census now (was a namespaced
	// list this pods-outage fake never hit), so it meters the same
	// failure — twenty-five total. The CNPG masterless candidate
	// census in stateful-masterless-services lists the same pods —
	// twenty-six total. dragonfly-replica-sync-storm's PRIMARY
	// master-link query dies on the health-text stub and now reports
	// Infra instead of passing silently — twenty-seven total.
	// Plus cilium-l2-lease-guard and apiserver-relist-storm-breaker /
	// argocd-agent-spin / apiserver-node-reachability added to bring
	// fleetCheckRegs to parity with the 56-check registry -> twenty-nine total.
	// cilium-bpf-map-pressure now reports Infra (not silent pass) on
	// the Prometheus outage this fake produces -> thirty total.
	// Bringing fleetCheckRegs to full 68-check parity adds the 8 newly
	// registered checks that census pods or query Prometheus -> thirty-eight total.
	// Wave 4C image-resilience-auditor reads AllPods -> thirty-nine total.
	// M4.3 switched deployment-rollout-wedge from eager AllPods in Run()
	// to lazy per-namespace PodsIn(ctx, ns) inside unwedgeDeployment(),
	// so an empty cluster with 0 wedged Deployments no longer lists pods
	// (PodsIn infra-error propagation is covered by
	// TestRolloutWedgeAllTypedReplicaSetsAndLazyPodsIn in
	// Internal/health/watchdogs/deployment_rollout_wedge_test.go) ->
	// thirty-eight total.
	// Wave 5 checks added to fleetCheckRegs(): pod-resize-wedge-guard and
	// ingress-nginx-retirement-guard unconditionally call AllPods (+1 each),
	// while volumesnapshot-lifecycle-guard and dra-claim-wedge-guard return
	// early on empty OpDyn() (+0) -> forty total.
	// Wave 6: admission-security-guard (PriorityClass audit),
	// oom-inplace-resize-guard, netpol-egress-lockout-guard, and
	// init-container-wedge-guard unconditionally call AllPods (+1 each),
	// while the other 7 Wave 6 checks skip/return cleanly on empty/Prom-error
	// fakes (+0) -> forty-four total.
	// Wave 7: readiness-gate-wedge-guard, scheduling-gate-wedge-guard,
	// k8s-upgrade-gang-guard, and cluster-hygiene-guard call AllPods (+1 each),
	// while workload-dangling-refs-guard, service-lb-lifecycle-guard, and
	// apiserver-admission-token-guard return/skip cleanly on empty/Prom-error
	// fakes (+0) -> forty-eight total.
	// Wave 8: csi-stale-volume-inuse-guard, autoscaler-runaway-breaker,
	// pod-terminating-sigkill-guard, service-endpoints-hygiene-guard, and
	// kyverno-updaterequest-guard reach AllPods on empty fakes (+1 each), while
	// env-secret-config-drift, cronjob-allow-runaway-guard, and
	// apiserver-event-churn-guard skip/return cleanly (+0) -> fifty-three total.
	// Wave 9: liveness-probe-cascade-guard, externaldns-health-guard, and
	// distributed-csi-lock-guard reach AllPods on empty fakes (+1 each), while
	// the other 6 Wave 9 checks skip/return cleanly (+0) -> fifty-six total.
	// Wave 10: native-sidecar-health-guard and mounted-secret-reload-guard
	// reach AllPods on empty fakes (+1 each), while the other 5 Wave 10
	// checks skip/return cleanly (+0) -> fifty-eight total.
	// Wave 11: multicluster-mesh-trust-guard and crossplane-resilience-guard
	// reach AllPods on empty fakes (+1 each), gpu-fleet-straggler-guard
	// skips/returns cleanly on empty nodes (+0), and post-B4 apf-quarantine-breaker
	// & etcd-cluster-health-guard report Infra on failed PromQuery (+2) -> 62 total.
	// Wave 12: extended pvc-resize-stall-guard (+1) and Wave 12 checks
	// (ssa-field-manager-war-guard, istio-ambient-envoy-guard,
	// spot-termination-coord-guard) (+3) report Infra on failed list -> 66 total.
	// Round 3 Stage 1: additional presence-gated/B15-B17 check reporting
	// Infra on failed list/query -> 67 total.
	// Wave 13: 4 checks reach AllPods/PromQuery on empty fakes -> 71 total.
	// Wave 14B: cloud-workload-identity-guard and cloud-cni-nat-guard call
	// AllPods on empty fakes (+2), while inference-pool-epp-guard,
	// kafka-connect-rebalance-guard, and workflow-compute-guard skip
	// cleanly on empty fakes (+0) -> 73 total.
	if got := errCount() - before; got != 73 {
		t.Fatalf("run errors delta = %v, want 73", got)
	}
}

// infraPassCheck models the check bug the prober must defend against:
// a Result with Pass=true but an Infra error attached (the old
// dragonfly infraClose shape). "Can't tell" must read FAIL.
type infraPassCheck struct{ err error }

func (c infraPassCheck) Run(context.Context) probefw.Result {
	return probefw.Result{Pass: true, Infra: c.err}
}

func TestRunCheckIsolatedInfraErrorIsFail(t *testing.T) {
	out := runCheckIsolated(checkEntry{
		name: "infra-pass", check: infraPassCheck{err: errors.New("api down")},
	}, t.Context(), time.Minute)
	if !out.ran {
		t.Fatal("check must have run")
	}
	if out.pass {
		t.Fatalf("Result{Pass:true, Infra:err} must become a FAIL verdict: %+v", out)
	}
	if out.infra == nil {
		t.Fatal("infra error must be carried through for the run's single IncError")
	}
	if clean := runCheckIsolated(checkEntry{
		name: "clean", check: infraPassCheck{},
	}, t.Context(), time.Minute); !clean.pass {
		t.Fatalf("a clean pass must still pass: %+v", clean)
	}
}

// A cancelled sweep context (SIGTERM during rollout/shutdown) aborts
// the run silently: no FAIL series — a dying pod emitting FAIL=1 would
// leave a fake health signal behind — and no run-error increment. The
// DNS probe cancels mid-sweep to simulate the shutdown landing inside
// the first check.
func TestRunAbortEmitsNothing(t *testing.T) {
	cctx, cancel := context.WithCancel(t.Context())
	p := testProber(fake.NewSimpleClientset())
	p.LookupHost = func(context.Context, string) ([]string, error) {
		cancel() // SIGTERM lands mid-sweep
		return []string{"10.0.0.1"}, nil
	}

	snapshot := func() map[string]float64 {
		out := map[string]float64{}
		for _, check := range []string{ported.CheckNameDNS, ported.CheckNameHTTPContent,
			ported.CheckNamePodRestarts, ported.CheckNamePodStatus, ported.CheckNameResourceQuota} {
			for _, status := range []string{"OK", "FAIL"} {
				if v, ok := probetest.HealthGauge(t, check, status); ok {
					out[check+"/"+status] = v
				}
			}
		}
		m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
			map[string]string{"queue": p.Name})
		if m != nil {
			out["run-errors"] = m.GetCounter().GetValue()
		}
		return out
	}
	before := snapshot()

	if err := p.run(cctx); err != nil {
		t.Fatalf("aborted sweep must return nil, got %v", err)
	}
	after := snapshot()
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("series %q changed by aborted run: %v -> %v",
				k, v, after[k])
		}
	}
	if len(after) != len(before) {
		t.Fatalf("aborted run emitted new series: %v -> %v", before, after)
	}
}

// Regression test for the CI scheduling race where check #0 (DNS) yields
// slightly while concurrent workers enter olm-subscription-health's
// unmemoized installplans scan right as the sweep context cancels:
// direct IncError paths inside checks must suppress context.Canceled so
// an aborted sweep never leaks a +1 run-errors increment.
func TestRunAbortMidSweepConcurrentInstallPlanScanEmitsNothing(t *testing.T) {
	cctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	dyn := probetest.OpDyn()
	var once sync.Once
	subsListed := make(chan struct{})
	dyn.PrependReactor("list", "subscriptions", func(ktesting.Action) (bool, runtime.Object, error) {
		once.Do(func() {
			cancel()
			close(subsListed)
		})
		return false, nil, nil
	})

	p := testProberDyn(fake.NewSimpleClientset(), dyn)
	p.LookupHost = func(context.Context, string) ([]string, error) {
		select {
		case <-subsListed:
		case <-time.After(5 * time.Second):
			cancel()
		}
		return []string{"10.0.0.1"}, nil
	}

	errCount := func() float64 {
		m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
			map[string]string{"queue": p.Name})
		if m == nil {
			return 0
		}
		return m.GetCounter().GetValue()
	}
	beforeErrs := errCount()
	if err := p.run(cctx); err != nil {
		t.Fatalf("aborted sweep must return nil, got %v", err)
	}
	if afterErrs := errCount(); afterErrs != beforeErrs {
		t.Fatalf("aborted mid-sweep run incremented run-errors: %v -> %v", beforeErrs, afterErrs)
	}
}

// HEALTH_* env knobs: garbage strings, zero and negative values must
// not silently produce dangerous config — HEALTH_CHECK_TIMEOUT=0
// would instant-fail every probe, HEALTH_MAX_POD_RESTARTS=-1 would
// flag every container, and a 0s interval would panic the ticker.
// Each falls back to the default (and logs a warning) via the shared
// env helpers.
func TestHealthEnvKnobsClampBadValues(t *testing.T) {
	// Unset → defaults.
	for _, k := range []string{
		"HEALTH_CHECK_TIMEOUT", "HEALTH_POD_SKIP_DURATION",
		"HEALTH_KCM_LEASE_MAX_AGE", "HEALTH_KCM_FREEZE_MIN_AGE",
		"HEALTH_MAX_POD_RESTARTS", "HEALTH_RESOURCE_QUOTA_THRESHOLD",
		"CLUSTER_HEALTH_PROBES_INTERVAL",
	} {
		t.Setenv(k, "")
	}
	cfg := healthProbeConfigFromEnv()
	if cfg.Timeouts.Check != 30*time.Second || cfg.Timeouts.PerCheck != 2*time.Minute {
		t.Fatalf("unset env produced non-default config: %+v", cfg)
	}

	// Zero/negative durations → default, not instant-fail/panic.
	for _, v := range []string{"0", "0s", "-5s", "garbage"} {
		t.Setenv("HEALTH_CHECK_TIMEOUT", v)
		if got := healthProbeConfigFromEnv().Timeouts.Check; got != 30*time.Second {
			t.Fatalf("HEALTH_CHECK_TIMEOUT=%q → checkTimeout %v, want 30s default", v, got)
		}
	}
	// A parseable positive value wins.
	t.Setenv("HEALTH_CHECK_TIMEOUT", "15s")
	if got := healthProbeConfigFromEnv().Timeouts.Check; got != 15*time.Second {
		t.Fatalf("HEALTH_CHECK_TIMEOUT=15s → %v, want 15s", got)
	}
}

// A roster that shrinks between passes must not strand lastPass
// entries for checks it no longer sweeps: the pass after the shrink
// prunes the dropped check's entry while keeping the survivors — a
// failed survivor keeps its seeded stamp (no pass, no re-stamp), a
// passing survivor is re-stamped as usual. The roster is boot-time
// today, so this only guards a future dynamic roster.
func TestRunShrunkRosterPrunesLastPass(t *testing.T) {
	p := testProber(fake.NewSimpleClientset())
	// Seed entries as if an earlier pass had recorded passes — the
	// TestRunFailGrowsStaleness seeding convention. HTTP content
	// fails on the dead default URL, DNS passes on the fake resolver.
	seeded := time.Now().Add(-time.Hour)
	for _, name := range []string{
		ported.CheckNameDNS, ported.CheckNameHTTPContent,
		gitops.CheckNameImagePullSecretAuditor,
	} {
		p.lastPass[name] = seeded
	}

	if err := p.run(t.Context()); err != nil {
		t.Fatalf("full-roster run: %v", err)
	}
	if _, ok := p.lastPass[gitops.CheckNameImagePullSecretAuditor]; !ok {
		t.Fatalf("full-roster pass lost %q before the shrink", gitops.CheckNameImagePullSecretAuditor)
	}

	// Shrink the roster the way a future dynamic registry would:
	// only the first two checks (DNS, HTTP content) survive.
	p.checks = p.checks[:2]
	if err := p.run(t.Context()); err != nil {
		t.Fatalf("shrunk-roster run: %v", err)
	}
	if _, ok := p.lastPass[gitops.CheckNameImagePullSecretAuditor]; ok {
		t.Fatalf("shrunk roster kept stale lastPass entry for %q", gitops.CheckNameImagePullSecretAuditor)
	}
	if got := p.lastPass[ported.CheckNameHTTPContent]; !got.Equal(seeded) {
		t.Fatalf("failing survivor's lastPass = %v, want seeded %v untouched", got, seeded)
	}
	if got, ok := p.lastPass[ported.CheckNameDNS]; !ok || got.Equal(seeded) {
		t.Fatalf("passing survivor's lastPass = %v,%v, want re-stamped past %v", got, ok, seeded)
	}
}

// parallelProbeCheck blocks until ALL pool members are running
// simultaneously, then reports — a serial sweep would starve the
// wait and leave serial=true, failing the test. verdict lets one
// member carry a FAIL so the outcome accounting is asserted too.
type parallelProbeCheck struct {
	started *atomic.Int32
	serial  bool
	verdict func() probefw.Result
}

func (c *parallelProbeCheck) Run(ctx context.Context) probefw.Result {
	if ctx.Err() != nil {
		return probefw.Result{Pass: false, Why: "cancelled"}
	}
	now := c.started.Add(1)
	deadline := time.Now().Add(3 * time.Second)
	for now < defaultCheckParallelism && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		now = c.started.Load()
	}
	if now < defaultCheckParallelism {
		c.serial = true // sweep is not running the pool concurrently
	}
	return c.verdict()
}

// TestRunBoundedParallelism pins the B9 worker-pool contract: a full
// wave of defaultCheckParallelism checks runs CONCURRENTLY (each observes
// every sibling mid-Run — the serial loop could never do that), every
// verdict is reported exactly once under its own series, a FAIL
// without Infra stays metric-only (no run error), and lastPass
// carries the whole roster.
func TestRunBoundedParallelism(t *testing.T) {
	p := testProber(fake.NewSimpleClientset())
	started := &atomic.Int32{}
	failing := defaultCheckParallelism - 1
	checks := make([]checkEntry, defaultCheckParallelism)
	names := make([]string, defaultCheckParallelism)
	for i := range checks {
		name := fmt.Sprintf("parallel-probe-%d", i)
		names[i] = name
		verdict := func() probefw.Result { return probefw.Result{Pass: true} }
		if i == failing {
			verdict = func() probefw.Result {
				return probefw.Result{Pass: false, Why: "synthetic gray failure"}
			}
		}
		checks[i] = checkEntry{name: name, check: &parallelProbeCheck{
			started: started, verdict: verdict,
		}}
	}
	p.checks = checks

	// Run errors are a package-shared counter (other tests in this
	// binary bump it) — assert the DELTA across this run, not zero.
	runErrsBefore := 0.0
	if m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
		map[string]string{"queue": p.Name}); m != nil {
		runErrsBefore = m.GetCounter().GetValue()
	}
	if err := p.run(t.Context()); err != nil {
		t.Fatalf("parallel run: %v", err)
	}
	for i, c := range checks {
		probe := c.check.(*parallelProbeCheck)
		if probe.serial {
			t.Fatalf("check %d ran without full-pool concurrency — sweep serialized", i)
		}
		wantOK, wantFAIL := 1.0, 0.0
		if i == failing {
			wantOK, wantFAIL = 0.0, 1.0
		}
		if ok, _ := probetest.HealthGauge(t, names[i], "OK"); ok != wantOK {
			t.Fatalf("check %s OK series = %v, want %v", names[i], ok, wantOK)
		}
		if fail, _ := probetest.HealthGauge(t, names[i], "FAIL"); fail != wantFAIL {
			t.Fatalf("check %s FAIL series = %v, want %v", names[i], fail, wantFAIL)
		}
		if i != failing { // lastPass stamps PASSes only
			if _, ok := p.lastPass[names[i]]; !ok {
				t.Fatalf("check %s missing from lastPass", names[i])
			}
		}
	}
	if m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
		map[string]string{"queue": p.Name}); m != nil &&
		m.GetCounter().GetValue()-runErrsBefore != 0 {
		t.Fatalf("metric-only FAIL bumped run errors: +%v",
			m.GetCounter().GetValue()-runErrsBefore)
	}
}

type funcCheck struct {
	fn func(context.Context) probefw.Result
}

func (f funcCheck) Run(ctx context.Context) probefw.Result { return f.fn(ctx) }

// Streaming commit must publish completed prefix checks immediately
// instead of blocking behind g.SetLimit(6) until the whole pool drains.
func TestRunStreamingCommitBeforePoolDrains(t *testing.T) {
	p := testProber(fake.NewSimpleClientset())
	releaseTail := make(chan struct{})
	defer func() {
		select {
		case <-releaseTail:
		default:
			close(releaseTail)
		}
	}()

	checks := make([]checkEntry, defaultCheckParallelism+2)
	checks[0] = checkEntry{
		name: "stream-prefix-0",
		check: funcCheck{fn: func(context.Context) probefw.Result {
			return probefw.Result{Pass: true}
		}},
	}
	for i := 1; i <= defaultCheckParallelism; i++ {
		checks[i] = checkEntry{
			name: fmt.Sprintf("stream-blocker-%d", i),
			check: funcCheck{fn: func(ctx context.Context) probefw.Result {
				select {
				case <-releaseTail:
				case <-ctx.Done():
				}
				return probefw.Result{Pass: true}
			}},
		}
	}
	checks[len(checks)-1] = checkEntry{
		name: "stream-tail",
		check: funcCheck{fn: func(context.Context) probefw.Result {
			return probefw.Result{Pass: true}
		}},
	}
	p.checks = checks

	done := make(chan error, 1)
	go func() {
		done <- p.run(t.Context())
	}()

	deadline := time.Now().Add(3 * time.Second)
	committedEarly := false
	for time.Now().Before(deadline) {
		if v, ok := probetest.HealthGauge(t, "stream-prefix-0", "OK"); ok && v == 1 {
			committedEarly = true
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	close(releaseTail)
	if err := <-done; err != nil {
		t.Fatalf("run: %v", err)
	}
	if !committedEarly {
		t.Fatal("prefix check stream-prefix-0 did not commit before tail blockers drained")
	}
}

func TestRunDeadlineExceededIncErrorVsCanceled(t *testing.T) {
	p := testProber(fake.NewSimpleClientset())
	p.checks = []checkEntry{{
		name: "slow-deadline-check",
		check: funcCheck{fn: func(ctx context.Context) probefw.Result {
			<-ctx.Done()
			return probefw.Result{Pass: true}
		}},
	}}

	runErrs := func() float64 {
		m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
			map[string]string{"queue": p.Name})
		if m == nil {
			return 0
		}
		return m.GetCounter().GetValue()
	}

	before := runErrs()
	dctx, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
	defer cancel()
	if err := p.run(dctx); err != nil {
		t.Fatalf("run must return nil on DeadlineExceeded after counting IncError: %v", err)
	}
	if delta := runErrs() - before; delta != 1 {
		t.Fatalf("DeadlineExceeded run_errors delta = %v, want 1", delta)
	}

	// Verify Periodic.RunTimeout hits DeadlineExceeded and increments
	// run_errors exactly once (no double-counting). Guarantee stop()
	// runs after the first invocation even if RunTimeout expires before
	// runCheckIsolated enters check.Run under heavy -race load.
	beforePeriodic := runErrs()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	per := &shared.Periodic{
		Name:       p.Name,
		Interval:   time.Second,
		RunTimeout: 50 * time.Millisecond,
		Fn: func(c context.Context) error {
			defer stop()
			return p.run(c)
		},
	}
	p.checks = []checkEntry{{
		name: "slow-periodic-deadline",
		check: funcCheck{fn: func(c context.Context) probefw.Result {
			<-c.Done()
			return probefw.Result{Pass: true}
		}},
	}}
	if err := per.Start(ctx); err != nil {
		t.Fatalf("Periodic.Start: %v", err)
	}
	if delta := runErrs() - beforePeriodic; delta != 1 {
		t.Fatalf("Periodic RunTimeout run_errors delta = %v, want 1 (no double-count)", delta)
	}
}

func TestRunCheckIsolatedTimeoutBlocksPass(t *testing.T) {
	p := testProber(fake.NewSimpleClientset())
	p.Cfg.Timeouts.PerCheck = 10 * time.Millisecond
	p.checks = []checkEntry{{
		name: "ignore-ctx-timeout",
		check: funcCheck{fn: func(context.Context) probefw.Result {
			time.Sleep(35 * time.Millisecond)
			return probefw.Result{Pass: true}
		}},
	}}

	out := runCheckIsolated(p.checks[0], t.Context(), 10*time.Millisecond)
	if !out.timedOut {
		t.Fatal("expected out.timedOut == true")
	}
	if out.pass {
		t.Fatalf("timed-out check must not report pass=true: %+v", out)
	}
	if out.why == "" {
		t.Fatal("timed-out check must carry non-empty why")
	}

	if err := p.run(t.Context()); err != nil {
		t.Fatalf("run: %v", err)
	}
	if fail, ok := probetest.HealthGauge(t, "ignore-ctx-timeout", "FAIL"); !ok || fail != 1 {
		t.Fatalf("timed-out check FAIL gauge = %v,%v want 1", fail, ok)
	}
	if _, stamped := p.lastPass["ignore-ctx-timeout"]; stamped {
		t.Fatal("timed-out check must not stamp lastPass")
	}
}

func TestRunCheckIsolatedPanicCapturesStack(t *testing.T) {
	out := runCheckIsolated(checkEntry{
		name: "panicking-check",
		check: funcCheck{fn: func(context.Context) probefw.Result {
			panic("boom-stack")
		}},
	}, t.Context(), time.Minute)
	if out.pass {
		t.Fatalf("panicking check must fail: %+v", out)
	}
	if out.infra == nil || !strings.Contains(out.infra.Error(), "boom-stack") {
		t.Fatalf("infra error = %v, want panic message", out.infra)
	}
	if !strings.Contains(out.stack, "TestRunCheckIsolatedPanicCapturesStack") {
		t.Fatalf("captured stack missing caller frame: %q", out.stack)
	}
}

func TestSharedHealsRetainsMultiHourCooldownsAndBootUsesInjectedClock(t *testing.T) {
	cur := time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset()
	p := testProber(cs)
	if p.boot.IsZero() {
		t.Fatal("expected non-zero boot timestamp from deps.Now()")
	}
	p.Now = func() time.Time { return cur }
	p.boot = cur

	p.checks = []checkEntry{{
		name:  "noop-check",
		check: funcCheck{fn: func(context.Context) probefw.Result { return probefw.Result{Pass: true} }},
	}}

	// Seed 2h, 6h, and 24h cooldown entries via sharedHeals ledger.
	p.Heals.Stamp("cnpg/standby-1", cur)
	p.Heals.Stamp("pvc-expand/ns/claim", cur)
	p.Heals.Stamp("linkerd-sync/ns/svc", cur)

	// Advance +5h (exceeds old 1h sharedHealsMaxAge, still inside 6h and 24h cooldowns).
	cur = cur.Add(5 * time.Hour)
	if err := p.run(t.Context()); err != nil {
		t.Fatalf("prober run at +5h: %v", err)
	}
	if !p.Heals.CooledDown("pvc-expand/ns/claim", 6*time.Hour, cur) {
		t.Fatal("6h cooldown entry was prematurely pruned by sharedHealsMaxAge")
	}
	if !p.Heals.CooledDown("linkerd-sync/ns/svc", 24*time.Hour, cur) {
		t.Fatal("24h cooldown entry was prematurely pruned by sharedHealsMaxAge")
	}

	// Advance past 24h (now +25h from seed) -> entries are pruned.
	cur = cur.Add(20 * time.Hour)
	if err := p.run(t.Context()); err != nil {
		t.Fatalf("prober run at +25h: %v", err)
	}
	if p.Heals.CooledDown("linkerd-sync/ns/svc", 24*time.Hour, cur) {
		t.Fatal("expired 24h entry should be pruned at +25h")
	}
}

func TestSnapshotParallelismSlowMemoAndForceDryRun(t *testing.T) {
	t.Setenv("HEALTH_CHECK_PARALLELISM", "3")

	cs := fake.NewSimpleClientset()
	releasePods := make(chan struct{})
	defer close(releasePods)
	podsEntered := make(chan struct{})
	var podsOnce sync.Once
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podsOnce.Do(func() { close(podsEntered) })
		<-releasePods
		return false, nil, nil
	})

	p := testProber(cs)
	p.NodeReader = nopNodeReader{}
	p.parallelism = clampCheckParallelism(3)
	p.Cfg.Timeouts.PerCheck = 60 * time.Millisecond

	var slowAFinished, slowBFinished, fastPassed, sawForceDryRun atomic.Bool
	var fastErrMsg atomic.Value
	p.checks = []checkEntry{
		{
			name: "slow-pods-a",
			check: funcCheck{fn: func(ctx context.Context) probefw.Result {
				_, err := p.AllPods(ctx)
				slowAFinished.Store(true)
				if err == nil {
					return probefw.Result{Pass: true}
				}
				return probefw.Result{Infra: err}
			}},
		},
		{
			name: "slow-pods-b",
			check: funcCheck{fn: func(ctx context.Context) probefw.Result {
				select {
				case <-podsEntered:
				case <-ctx.Done():
					return probefw.Result{Infra: ctx.Err()}
				}
				_, err := p.AllPods(ctx)
				slowBFinished.Store(true)
				if err == nil {
					return probefw.Result{Pass: true}
				}
				return probefw.Result{Infra: err}
			}},
		},
		{
			name: "fast-nodes-dryrun",
			check: funcCheck{fn: func(ctx context.Context) probefw.Result {
				select {
				case <-podsEntered:
				case <-ctx.Done():
					fastErrMsg.Store(fmt.Sprintf("waited podsEntered: %v", ctx.Err()))
					return probefw.Result{Infra: ctx.Err()}
				}
				if _, err := p.AllNodes(ctx); err != nil {
					fastErrMsg.Store(fmt.Sprintf("AllNodes: %v", err))
					return probefw.Result{Infra: err}
				}
				sawForceDryRun.Store(heal.IsDryRunContext(ctx))
				fastPassed.Store(true)
				return probefw.Result{Pass: true}
			}},
		},
	}

	start := time.Now()
	if err := p.run(heal.WithForceDryRun(t.Context())); err != nil {
		t.Fatalf("p.run failed: %v", err)
	}
	elapsed := time.Since(start)

	if !slowAFinished.Load() || !slowBFinished.Load() {
		t.Fatalf("expected both stalled-snapshot waiters to honor PerCheck deadline (a=%v b=%v)",
			slowAFinished.Load(), slowBFinished.Load())
	}
	if !fastPassed.Load() {
		t.Fatalf("expected fast check to run concurrently under HEALTH_CHECK_PARALLELISM without starving (err=%v)", fastErrMsg.Load())
	}
	if !sawForceDryRun.Load() {
		t.Fatal("expected heal.WithForceDryRun context flag propagated into concurrent checks")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("sweep took %v; expected quick PerCheck exit on stalled memo", elapsed)
	}
}

type nopNodeReader struct{}

func (nopNodeReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return nil
}
