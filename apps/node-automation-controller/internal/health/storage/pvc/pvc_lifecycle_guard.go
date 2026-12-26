// pvc_lifecycle_guard.go — health check "pvc-lifecycle-guard" (#72):
// storage lifecycle guard covering non-terminating storage failure modes
// (explicitly skipping DeletionTimestamp != nil on PVCs and PVs to avoid
// overlap with stuck_terminating_storage.go):
//  1. PVC Pending deadlock >= 10m (pvc_pending_fsgroup.go).
//  2. Pod fsGroup recursive chown stall >= 5m (pvc_pending_fsgroup.go).
//  3. Released non-terminating PVs older than NODE_AUTOMATION_PV_RELEASED_MAX_AGE (pv_released_sc.go).
//  4. Default StorageClass count != 1 anomaly (pv_released_sc.go).
//  5. Deployment(RollingUpdate) + RWO/RWOP Multi-Attach deadlock >= 10m (pvc_rwo_deadlock.go).
//  6. CSINode allocatable.count volume attachment exhaustion >= 90% (pvc_csi_pressure.go).
//  7. Bound StatefulSet PVC orphans >= 7d (pvc_orphan_sts.go).
//
// VolumeSnapshot readiness/error (>2h) lives exclusively in
// volumesnapshot_lifecycle_guard.go so VolumeSnapshots are scanned once per sweep.
package pvc

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNamePVCLifecycleGuard is the registry check name for #7/#72.
	CheckNamePVCLifecycleGuard = "pvc-lifecycle-guard"

	pvcLifecycleDefaultReleasedMaxAge = 168 * time.Hour
	pvcPendingDeadlockMinAge          = 10 * time.Minute
	podFSGroupStallMinAge             = 5 * time.Minute
	podFSGroupMountErrMaxAge          = 15 * time.Minute

	pvcDeadlockStorageClassNotFound = "StorageClassNotFound"
	pvcDeadlockFailedProvisioning   = "FailedProvisioning"
	pvcDeadlockWaitForFirstConsumer = "WaitForFirstConsumer"
	pvcDeadlockPendingTimeout       = "PendingTimeout"

	pvcExtEventCooldown     = 30 * time.Minute
	rwoDeadlockMinAge       = 10 * time.Minute
	rwoDeadlockHealCooldown = 15 * time.Minute
	csiTaintCooldown        = 30 * time.Minute
	csiVolumePressureTaint  = "passiontech.dev/csi-volume-pressure"

	orphanSTSPVCMinAge              = 7 * 24 * time.Hour
	orphanSTSPVCCooldown            = time.Hour
	orphanSTSPVCMaxDeletes          = 10
	annoOrphanSTSPVCGC              = "passiontech.dev/orphan-sts-pvc-gc"
	pvcFSGroupPostureMinBytes       = int64(50) << 30 // 50 GiB
	pvcPostureEventCooldown         = 6 * time.Hour
	pvcPostureEventReason           = "FSGroupRecursiveChownRisk"
	pvcScaledDownSTSMinAge          = 24 * time.Hour
	pvcScaledDownSTSEscalateCool    = 24 * time.Hour
	pvcRuntimeFSGroupStallMinAge    = 3 * time.Minute
	pvcRuntimeFSGroupEventReason    = "PVCFSGroupChownStall"
	pvcScaledDownSTSPostureEvReason = "ScaledDownStatefulSetPVCRisk"
)

var (
	pvcPendingDeadlockGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pvc_pending_deadlock",
		Help: "1 while a non-terminating PVC remains Pending past 10m with a classified deadlock reason.",
	}, []string{"namespace", "pvc", "reason"})

	podFSGroupStallGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pod_fsgroup_stall",
		Help: "1 while a Pod with Bound PVCs and fsGroup (without OnRootMismatch) is stalled in ContainerCreating past 5m.",
	}, []string{"namespace", "pod"})

	pvReleasedStaleGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pv_released_stale",
		Help: "1 while a non-terminating PersistentVolume remains Released older than NODE_AUTOMATION_PV_RELEASED_MAX_AGE.",
	}, []string{"pv", "storageclass"})

	pvReleasedDecommissionedNodeGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pv_released_decommissioned_node",
		Help: "1 while a Released local/node-pinned PersistentVolume references only nonexistent (decommissioned) Nodes.",
	}, []string{"pv", "storageclass", "node"})

	storageClassDefaultAnomalyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_storageclass_default_anomaly",
		Help: "1 when default StorageClass count != 1 (multiple_defaults or zero_defaults).",
	}, []string{"reason"})

	rwoRollingUpdateDeadlockGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_rwo_rollingupdate_deadlock",
		Help: "1 while a RollingUpdate Deployment is pinned >=10m by a ReadWriteOnce/ReadWriteOncePod Multi-Attach deadlock on a live node.",
	}, []string{"namespace", "deployment", "pvc"})

	csiVolumePressureGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_csinode_volume_pressure",
		Help: "1 while a CSINode driver volume attachment count reaches >=90% of allocatable.count.",
	}, []string{"node", "driver"})

	orphanSTSPVCGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pvc_orphan_sts",
		Help: "1 while a Bound StatefulSet PVC has no live mounting pod and its owning StatefulSet is absent or scaled below its ordinal for >=7d.",
	}, []string{"namespace", "pvc", "statefulset"})

	pvcPopulatorMissingGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pvc_populator_missing",
		Help: "1 while a Pending PVC with spec.dataSourceRef (VolumePopulator) has a missing or unready populator CRD/controller >=10m.",
	}, []string{"namespace", "pvc", "reason"})

	csiStorageCapacityGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_csi_storage_capacity_issue",
		Help: "1 while a storage.k8s.io/v1 CSIStorageCapacity has capacity == 0 or is orphaned for deleted nodes.",
	}, []string{"namespace", "name", "reason"})

	pvZoneAffinityStrandedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pv_zone_affinity_stranded",
		Help: "1 while a Pending Pod is stranded >=10m by a PV spec.nodeAffinity zone constraint (zone_zero_nodes, zone_all_cordoned, or node_taint_mismatch).",
	}, []string{"namespace", "pod", "pv", "zone", "reason"})

	pvcFSGroupPostureRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pvc_fsgroup_posture_risk",
		Help: "1 while an active Deployment or StatefulSet mounts a Bound >=50GiB or ReadWriteMany PVC with securityContext.fsGroup set without fsGroupChangePolicy: OnRootMismatch.",
	}, []string{"namespace", "kind", "name", "pvc"})

	csiSELinuxMountPostureRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_csi_selinux_mount_posture_risk",
		Help: "1 while a CSIDriver object does not set spec.seLinuxMount: true.",
	}, []string{"driver"})

	pvcScaledDownSTSPostureGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pvc_scaled_down_sts_posture_risk",
		Help: "1 while a Bound PVC belonging to a scaled-down StatefulSet ordinal (>= spec.replicas) stays unmounted >24h (observe-only).",
	}, []string{"namespace", "pvc", "statefulset"})

	pvcRuntimeFSGroupStallPostureGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_pvc_runtime_fsgroup_chown_stall_risk",
		Help: "1 while a ContainerCreating Pod mounts a large (>=50GiB) or RWX PVC lacking fsGroupChangePolicy: OnRootMismatch >3m (observe-only).",
	}, []string{"namespace", "pod"})

	statefulPVReclaimDeleteGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_stateful_pv_reclaim_delete",
		Help: "1 while a Bound PersistentVolume backing a StatefulSet or database PVC carries reclaimPolicy=Delete (honors passiontech.dev/reclaim-delete-exempt=\"true\").",
	}, []string{"namespace", "pvc", "pv", "storageclass"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		pvcPendingDeadlockGauge,
		podFSGroupStallGauge,
		pvReleasedStaleGauge,
		pvReleasedDecommissionedNodeGauge,
		storageClassDefaultAnomalyGauge,
		rwoRollingUpdateDeadlockGauge,
		csiVolumePressureGauge,
		orphanSTSPVCGauge,
		pvcPopulatorMissingGauge,
		csiStorageCapacityGauge,
		pvZoneAffinityStrandedGauge,
		pvcFSGroupPostureRiskGauge,
		csiSELinuxMountPostureRiskGauge,
		pvcScaledDownSTSPostureGauge,
		pvcRuntimeFSGroupStallPostureGauge,
		statefulPVReclaimDeleteGauge,
	)
}

type pvcLifecycleGuardCheck struct {
	*probefw.Deps

	pvReleasedMaxAge      time.Duration
	rwoHealEnabled        bool
	csiTaintEnabled       bool
	orphanSTSPVCGCEnabled bool

	pendingSeen        state.FirstSeenLedger
	fsgroupSeen        state.FirstSeenLedger
	runtimeFSGroupSeen state.FirstSeenLedger
	rwoSeen            state.FirstSeenLedger
	orphanSTSSeen      state.FirstSeenLedger
	scaledDownSTSSeen  state.FirstSeenLedger
	populatorSeen      state.FirstSeenLedger

	pendingEmitted        state.GaugeLedger[string]
	fsgroupEmitted        state.GaugeLedger[string]
	runtimeFSGroupEmitted state.GaugeLedger[string]
	pvEmitted             state.GaugeLedger[string]
	pvDecommEmitted       state.GaugeLedger[string]
	scDefaultEmitted      state.GaugeLedger[string]
	rwoEmitted            state.GaugeLedger[string]
	csiEmitted            state.GaugeLedger[string]
	orphanSTSEmitted      state.GaugeLedger[string]
	scaledDownSTSEmitted  state.GaugeLedger[string]
	populatorEmitted      state.GaugeLedger[string]
	capacityEmitted       state.GaugeLedger[string]
	zoneAffinityEmitted   state.GaugeLedger[string]
	fsgroupPostureEmitted state.GaugeLedger[string]
	csiSELinuxEmitted     state.GaugeLedger[string]
	reclaimDeleteEmitted  state.GaugeLedger[string]

	postureCadence        probefw.HeavyCadence
	lastFSGroupPosture    []fsgroupPostureFinding
	lastCSISELinuxPosture []string
	lastReclaimDelete     []reclaimDeleteFinding

	rwoHeals             state.CooldownSet
	csiHeals             state.CooldownSet
	orphanSTSHeals       state.CooldownSet
	eventCooldown        *state.CooldownSet
	postureEventCooldown state.CooldownSet
	g9EscalateCooldown   state.CooldownSet
}

// NewPVCLifecycleGuardCheck builds the pvc-lifecycle-guard check, resolving
// its env knobs once at construction.
func NewPVCLifecycleGuardCheck(d *probefw.Deps) probefw.Check {
	c := &pvcLifecycleGuardCheck{
		Deps:                  d,
		pvReleasedMaxAge:      envx.GetenvDuration("NODE_AUTOMATION_PV_RELEASED_MAX_AGE", pvcLifecycleDefaultReleasedMaxAge),
		rwoHealEnabled:        envx.Gate("NODE_AUTOMATION_RWO_DEADLOCK_HEAL_ENABLED", false),
		csiTaintEnabled:       envx.Gate("NODE_AUTOMATION_CSINODE_TAINT_ENABLED", true),
		orphanSTSPVCGCEnabled: envx.Gate("NODE_AUTOMATION_ORPHAN_STS_PVC_GC_ENABLED", false),
		postureCadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNamePVCLifecycleGuard + "-posture",
		},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNamePVCLifecycleGuard,
		WhyPrefix: "pvc lifecycle guard: ",
		Run:       c.run,
	})
}

func (c *pvcLifecycleGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	c.Deps = sc.Deps
	c.eventCooldown = sc.Check.EventCooldown()
	log := sc.Log
	now := sc.Now
	c.eventCooldown.PruneExpired(now, pvcExtEventCooldown)
	c.postureEventCooldown.PruneExpired(now, pvcPostureEventCooldown)
	c.rwoHeals.PruneExpired(now, rwoDeadlockHealCooldown)
	c.csiHeals.PruneExpired(now, csiTaintCooldown)
	c.orphanSTSHeals.PruneExpired(now, orphanSTSPVCCooldown)
	c.g9EscalateCooldown.PruneExpired(now, pvcScaledDownSTSEscalateCool)

	var pendingRep, fsgroupRep, runtimeFSGroupRep, pvRep, pvDecommRep, scDefaultRep, rwoRep, csiRep, orphanSTSRep, scaledDownSTSRep, populatorRep, capacityRep, zoneAffinityRep, fsgroupPostureRep, csiSELinuxRep, reclaimDeleteRep probefw.SweepReport
	summaryRep := &sc.Report

	c.scanPVCsAndFSGroup(ctx, log, now, &pendingRep, &fsgroupRep, &runtimeFSGroupRep, summaryRep)
	c.scanReleasedPVs(ctx, log, now, &pvRep, &pvDecommRep, summaryRep)
	c.scanDefaultStorageClasses(ctx, log, now, &scDefaultRep, summaryRep)
	c.scanRWORollingUpdateDeadlocks(ctx, log, now, &rwoRep, summaryRep)
	c.scanCSINodeVolumePressure(ctx, log, now, &csiRep, summaryRep)
	c.scanOrphanStatefulSetPVCs(ctx, log, now, &orphanSTSRep, &scaledDownSTSRep, summaryRep)
	c.scanVolumePopulators(ctx, log, now, &populatorRep, summaryRep)
	c.scanCSIStorageCapacities(ctx, log, now, &capacityRep, summaryRep)
	c.scanPVZoneAffinityStranding(ctx, log, now, &zoneAffinityRep, summaryRep)
	c.scanPostureAudit(ctx, log, now, &fsgroupPostureRep, &csiSELinuxRep, &reclaimDeleteRep, summaryRep)

	pendingRep.Close(&c.pendingEmitted, pvcPendingDeadlockGauge.DeleteLabelValues)
	fsgroupRep.Close(&c.fsgroupEmitted, podFSGroupStallGauge.DeleteLabelValues)
	runtimeFSGroupRep.Close(&c.runtimeFSGroupEmitted, pvcRuntimeFSGroupStallPostureGauge.DeleteLabelValues)
	pvRep.Close(&c.pvEmitted, pvReleasedStaleGauge.DeleteLabelValues)
	pvDecommRep.Close(&c.pvDecommEmitted, pvReleasedDecommissionedNodeGauge.DeleteLabelValues)
	scDefaultRep.Close(&c.scDefaultEmitted, storageClassDefaultAnomalyGauge.DeleteLabelValues)
	rwoRep.Close(&c.rwoEmitted, rwoRollingUpdateDeadlockGauge.DeleteLabelValues)
	csiRep.Close(&c.csiEmitted, csiVolumePressureGauge.DeleteLabelValues)
	orphanSTSRep.Close(&c.orphanSTSEmitted, orphanSTSPVCGauge.DeleteLabelValues)
	scaledDownSTSRep.Close(&c.scaledDownSTSEmitted, pvcScaledDownSTSPostureGauge.DeleteLabelValues)
	populatorRep.Close(&c.populatorEmitted, pvcPopulatorMissingGauge.DeleteLabelValues)
	capacityRep.Close(&c.capacityEmitted, csiStorageCapacityGauge.DeleteLabelValues)
	zoneAffinityRep.Close(&c.zoneAffinityEmitted, pvZoneAffinityStrandedGauge.DeleteLabelValues)
	fsgroupPostureRep.Close(&c.fsgroupPostureEmitted, pvcFSGroupPostureRiskGauge.DeleteLabelValues)
	csiSELinuxRep.Close(&c.csiSELinuxEmitted, csiSELinuxMountPostureRiskGauge.DeleteLabelValues)
	reclaimDeleteRep.Close(&c.reclaimDeleteEmitted, statefulPVReclaimDeleteGauge.DeleteLabelValues)
	return sc.Finish()
}
