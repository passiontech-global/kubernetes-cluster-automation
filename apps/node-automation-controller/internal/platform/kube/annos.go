// annos.go — the central registry of annotation/label/taint KEYS the
// controller reads or stamps. This file is the single place the
// values are spelled out; call sites adopt the consts.
//
// Two ownership classes matter:
//
//   - EXTERNAL contract keys (marked per const) are written or read
//     by tooling outside this controller — the fluent-bit config
//     hash annotations, the kured reboot keys. Their VALUES MUST
//     NEVER CHANGE: renaming one silently breaks the integration.
//   - Internal-owned keys — the whole passiontech.dev/* family —
//     answer only to this codebase. Renames are still
//     persistence-visible (a renamed stamp reads as "never stamped"
//     until re-written), but nothing off-cluster depends on them.
//
// Naming: AnnoXxx for annotations, LabelXxx for labels, TaintXxx for
// taint keys — the same domain literal is used as a taint key by the
// node-side modules (a taint named "Anno" would invite misuse).
package kube

// ---------------------------------------------------------------------------
// passiontech.dev/* — internal-owned annotations (the operator's own
// stamps). The last-* family are durable cooldown stamps read via
// AnnoTime; see annotools.go for the two accepted timestamp formats.
// ---------------------------------------------------------------------------
const (
	// AnnoLastHelmUnlock is helmrelease-unlocker's durable
	// pending-secret unlock stamp on the HelmRelease.
	AnnoLastHelmUnlock = "passiontech.dev/last-helm-unlock"
	// AnnoLastHelmStallUnwedge is helmrelease-unlocker's stall-unwedge
	// stamp (suspended-too-long unwedge cooldown).
	AnnoLastHelmStallUnwedge = "passiontech.dev/last-helm-stall-unwedge"
	// AnnoLastImmutableJobHeal is helmrelease-unlocker's
	// immutable-Job recreate stamp.
	AnnoLastImmutableJobHeal = "passiontech.dev/last-immutable-job-heal"
	// AnnoLastSourceNudge is helmrelease-unlocker's flux source
	// reconcile-nudge stamp.
	AnnoLastSourceNudge = "passiontech.dev/last-source-nudge"
	// AnnoLastESNudge is externalsecret-nudge's per-ES nudge stamp —
	// persisted alongside the legacy unix force-sync annotation.
	AnnoLastESNudge = "passiontech.dev/last-es-nudge"
	// AnnoLastOperatorHeal is the watchdogs' operator-leader-heal
	// stamp on the healed operator.
	AnnoLastOperatorHeal = "passiontech.dev/last-operator-heal"
	// AnnoLastDragonflyOperatorHeal / AnnoLastDragonflyPodHeal are
	// the datastore stateful-masterless check's two dragonfly heal
	// stamps (operator bounce vs direct pod bounce).
	AnnoLastDragonflyOperatorHeal = "passiontech.dev/last-dragonfly-operator-heal"
	AnnoLastDragonflyPodHeal      = "passiontech.dev/last-dragonfly-pod-heal"
	// AnnoACMEOrderResets is cert-manager-reaper's count of ACME
	// order resets stamped on the order.
	AnnoACMEOrderResets = "passiontech.dev/acme-order-resets"
	// AnnoStartingDeadlinePatched is cronjob-catchup's marker that a
	// CronJob's startingDeadlineSeconds was already patched once.
	AnnoStartingDeadlinePatched = "passiontech.dev/starting-deadline-patched"
	// AnnoEphemeralLocalPV marks a nodehealth-stranded pod as localPV
	// ephemeral — safe to reap with its node.
	AnnoEphemeralLocalPV = "passiontech.dev/ephemeral-localpv"
	// AnnoPreCordonedBy records which controller pre-cordoned a
	// hanging node (nodehealth node-hang path).
	AnnoPreCordonedBy = "passiontech.dev/precordoned-by"
	// AnnoAutoRollOnDelete opts a StatefulSet into
	// statefulset-roller's roll-on-delete.
	AnnoAutoRollOnDelete = "passiontech.dev/auto-roll-ondelete"
	// AnnoEvictOnPartition opts an individual POD (in any namespace)
	// into partition-evictor's partitioned-node eviction — pod-level
	// opt-in only: the sweep reads p.Annotations, never the
	// namespace's, so annotating the namespace object opts nothing in.
	AnnoEvictOnPartition = "passiontech.dev/evict-on-partition"
	// AnnoQuarantinedEndpoints is apiserver-endpoint-guard's record
	// of endpoints it removed from the apiserver Service.
	AnnoQuarantinedEndpoints = "passiontech.dev/quarantined-endpoints"
	// AnnoQuarantinedEndpointPorts records ip=port pairs for
	// quarantined apiserver endpoints so per-backend probe and restore
	// ports survive across sweeps and controller restarts.
	AnnoQuarantinedEndpointPorts = "passiontech.dev/quarantined-endpoint-ports"
	// AnnoCircuitBrokenWebhooks is webhook-guard's open-circuit
	// record — the webhooks currently being skipped.
	AnnoCircuitBrokenWebhooks = "passiontech.dev/circuit-broken-webhooks"
	// AnnoLastCoreDNSRestart is coredns-watchdog's restart stamp.
	AnnoLastCoreDNSRestart = "passiontech.dev/last-coredns-restart"
	// AnnoCatchup is cronjob-catchup's annotation marker on a CronJob
	// it already caught up.
	AnnoCatchup = "passiontech.dev/catchup"
	// AnnoWriteStormSuspendedBy is apiserver-write-storm's stamp on a
	// Flux Kustomization/HelmRelease it suspended — restore touches
	// ONLY stamped objects, never a hand-suspended one.
	AnnoWriteStormSuspendedBy = "passiontech.dev/write-storm-suspended-by"
	// AnnoWriteStormExempt opts a Flux Kustomization/HelmRelease out
	// of the write-storm breaker's suspend pass.
	AnnoWriteStormExempt = "passiontech.dev/write-storm-exempt"
	// AnnoCoreDNSBoostUntil is coredns-forward-saturation's boost
	// window stamp on the kube-system/coredns Deployment — the
	// coredns-patcher adds COREDNS_SATURATION_BOOST_REPLICAS while
	// now < this timestamp.
	AnnoCoreDNSBoostUntil = "passiontech.dev/coredns-boost-until"
	// AnnoCoreDNSBoostBase is coredns-forward-saturation's record of
	// the pre-boost replica count on the same Deployment — the
	// staircase guard reads it so consecutive boost windows never
	// compound a surge on top of a previous one. It shares the
	// until stamp's lifecycle: both are cleared together when the
	// boost window lapses.
	AnnoCoreDNSBoostBase = "passiontech.dev/coredns-boost-base"
	// AnnoLastHPAHeal is hpa-scaling-guard's persisted cooldown
	// stamp — cold-start rescue + metrics-server bounce.
	AnnoLastHPAHeal = "passiontech.dev/last-hpa-heal"
	// AnnoLastDeploymentUnstick is deployment-rollout-wedge's
	// persisted template-nudge cooldown stamp.
	AnnoLastDeploymentUnstick = "passiontech.dev/last-deployment-unstick"
	// AnnoSubPathReloadOptOut opts a workload out of
	// subpath-config-drift's restart-template reload when set to
	// "true", "1", or "yes" (case-insensitive).
	AnnoSubPathReloadOptOut = "passiontech.dev/subpath-reload-opt-out"
	// AnnoLastSubPathReload is subpath-config-drift's persisted
	// cooldown stamp on the restarted workload.
	AnnoLastSubPathReload = "passiontech.dev/last-subpath-reload"
	// LabelMissedCatchup is cronjob-catchup's LABEL marking a Job it
	// spawned for a missed CronJob schedule.
	LabelMissedCatchup = "passiontech.dev/missed-catchup"
	// AnnoCronJobMaxActiveDuration opts a concurrencyPolicy=Forbid
	// CronJob into terminating active Jobs that run past the parsed
	// time.Duration (e.g. "4h"), preventing missing-
	// activeDeadlineSeconds permanent stalls.
	AnnoCronJobMaxActiveDuration = "passiontech.dev/max-active-duration"
	// AnnoConcourseBaselineNodeFSGiB is concourse-janitor's recorded
	// baseline node filesystem size on the node.
	AnnoConcourseBaselineNodeFSGiB = "passiontech.dev/baseline-nodefs-gib"
	// AnnoWatchdogForceResync is cftunnel-proxy-watchdog's annotation
	// an operator sets to force a tunnel proxy resync.
	AnnoWatchdogForceResync = "passiontech.dev/force-resync"
	// AnnoStormGateHold / AnnoStormGateDecision are
	// descheduler-storm-gate's node annotations recording an active
	// hold and the last verdict — internal-owned.
	AnnoStormGateHold     = "passiontech.dev/storm-gate-hold"
	AnnoStormGateDecision = "passiontech.dev/storm-gate-decision"

	// AnnoFirstSeen* are the persisted first-seen window stamps —
	// the durable half of "signature must hold >= N before the
	// remediation fires" tracking (heal.FirstSeenPersisted). Each is
	// a JSON object {"<ledger-key>": "<rfc3339>", ...} stamped on the
	// object the signature is evaluated against, one anno per check
	// so concurrent modules never share a map (a lost update on a
	// shared key would corrupt a sibling check's window). The stamp
	// dies with the object — a bounced pod or deleted CR needs no
	// sweep-side cleanup; live-but-resolved objects are cleared by
	// heal.ClearPersistedFirstSeen on the healthy path.
	AnnoFirstSeenKSMWedge            = "passiontech.dev/first-seen-ksm-wedge"
	AnnoFirstSeenCPUStealClear       = "passiontech.dev/first-seen-cpu-steal-clear"
	AnnoFirstSeenKedaScaledObject    = "passiontech.dev/first-seen-keda-scaledobject"
	AnnoFirstSeenRabbitQuorum        = "passiontech.dev/first-seen-rabbitmq-quorum"
	AnnoFirstSeenRabbitSuspended     = "passiontech.dev/first-seen-rabbitmq-suspended"
	AnnoFirstSeenDragonflyLinkStorm  = "passiontech.dev/first-seen-dragonfly-linkstorm"
	AnnoFirstSeenOLMUnhealthy        = "passiontech.dev/first-seen-olm-unhealthy"
	AnnoFirstSeenStatefulMasterless  = "passiontech.dev/first-seen-stateful-masterless"
	AnnoFirstSeenOperatorWorkqueue   = "passiontech.dev/first-seen-operator-workqueue"
	AnnoFirstSeenLinkerdEndpointSync = "passiontech.dev/first-seen-linkerd-endpoint-sync"
	AnnoFirstSeenArgoCDAppStuck      = "passiontech.dev/first-seen-argocd-app-stuck"
	AnnoFirstSeenHPA                 = "passiontech.dev/first-seen-hpa-scaling"
	// AnnoFirstSeenStormGateHold is descheduler-storm-gate's persisted
	// first-seen stamp for a passiontech.dev/storm-gate-hold="true"
	// hold — the hold annotation carries no timestamp of its own, so
	// the maintenance-hold-stale MaintenanceHoldStale warning (>2h continuous hold)
	// measures from this map on the descheduler Deployment.
	AnnoFirstSeenStormGateHold = "passiontech.dev/first-seen-storm-gate-hold"
	// AnnoFirstSeenNHCPause is the same persisted first-seen window
	// for a NodeHealthCheck whose spec.pauseRequests has been
	// non-empty — the maintenance-hold-stale MaintenanceHoldStale warning rides this
	// map on the NHC object itself.
	AnnoFirstSeenNHCPause = "passiontech.dev/first-seen-nhc-pause"
	// AnnoLastLinkerdOpaquePatch is linkerd-protocol-detection-stall's
	// durable stamp on the owning Deployment/StatefulSet — a GitOps
	// (Flux/ArgoCD) managed workload whose pod template keeps losing
	// opaque-ports to force/selfHeal must not trigger a 30m
	// patch-vs-revert fight (6h cooldown).
	AnnoLastLinkerdOpaquePatch = "passiontech.dev/last-linkerd-opaque-patch"
	// AnnoLastLinkerdIssuerRollout is cert-drift-auditor's durable
	// linkerd-identity issuer-rotation rollout stamp — the persisted
	// half of the 30m re-roll cooldown (survives operator restarts).
	AnnoLastLinkerdIssuerRollout = "passiontech.dev/last-linkerd-issuer-rollout"
	// AnnoLastKargoRefresh is kargo-promotion-health's persisted
	// cooldown for its warehouse-refresh merge-patches.
	AnnoLastKargoRefresh = "passiontech.dev/last-kargo-refresh"
	// AnnoLastLinkerdEndpointSyncHeal is linkerd-endpoint-sync's
	// durable bounce stamp on the desynced Service — the persisted
	// half of the escalating per-service destination-bounce cooldown
	// (survives operator restarts).
	AnnoLastLinkerdEndpointSyncHeal = "passiontech.dev/last-linkerd-endpoint-sync-heal"
	// AnnoLastOLMOperatorHeal is olm-subscription-health's durable
	// stamp on the olm-operator Deployment — the persisted half of
	// the 1h operator-bounce cooldown (survives operator restarts).
	AnnoLastOLMOperatorHeal = "passiontech.dev/last-olm-operator-heal"
	// AnnoLastLocalPVProvisionerHeal is localpv-stranded-pods' durable
	// stamp on the openebs-localpv-provisioner Deployment — the
	// persisted half of the 1h provisioner-bounce cooldown.
	AnnoLastLocalPVProvisionerHeal = "passiontech.dev/last-localpv-provisioner-heal"
	// AnnoAllowEmptySecretKey opts an ExternalSecret out of the
	// externalsecret-nudge empty/whitespace-key audit (some Secrets
	// legitimately carry empty values).
	AnnoAllowEmptySecretKey = "passiontech.dev/allow-empty-secret-key"
	// AnnoRolledConfigHash is the EXTERNAL contract: fluentbit-roller
	// stamps it on the fluent-bit Secret so other tooling sees which
	// fluent.io/config-hash was last rolled out. Value must never
	// change.
	AnnoRolledConfigHash = "passiontech.dev/rolled-config-hash"

	// AnnoWebhookNeverFailOpen protects a webhook configuration from having its
	// failurePolicy tripped to Ignore or its timeoutSeconds clamped by
	// webhookguard.
	AnnoWebhookNeverFailOpen = "passiontech.dev/webhook-never-fail-open"
	// AnnoLastCertDriftRollout records the RFC3339 timestamp of the last
	// live-socket certificate drift rollout triggered on the workload.
	AnnoLastCertDriftRollout = "passiontech.dev/last-cert-drift-rollout"
	// AnnoCertDriftReloadOptOut disables automatic rollout on a stateless
	// Deployment/DaemonSet when live-socket TLS cert drift is detected.
	AnnoCertDriftReloadOptOut = "passiontech.dev/cert-drift-reload-opt-out"
	// AnnoCertDriftReloadOptIn opts a StatefulSet into automatic rollout when
	// live-socket TLS cert drift is detected.
	AnnoCertDriftReloadOptIn = "passiontech.dev/cert-drift-reload-opt-in"
	// AnnoTopologyRelaxedBy records that topology-spread-zone-deadlock relaxed
	// topology.kubernetes.io/zone constraints from DoNotSchedule to ScheduleAnyway.
	AnnoTopologyRelaxedBy = "passiontech.dev/topology-relaxed-by"
	// AnnoTopologyRelaxOptOut prevents topology-spread-zone-deadlock from
	// relaxing DoNotSchedule constraints on a Deployment.
	AnnoTopologyRelaxOptOut = "passiontech.dev/topology-relax-opt-out"
	// AnnoTopologyRelaxOptIn opts a StatefulSet into temporary relaxation of
	// topology.kubernetes.io/zone DoNotSchedule constraints during a dead zone.
	AnnoTopologyRelaxOptIn = "passiontech.dev/topology-relax-opt-in"
	// AnnoCircuitBrokenCELPolicy records the timestamp and reason on a
	// ValidatingAdmissionPolicy or MutatingAdmissionPolicy tripped to
	// failurePolicy=Ignore by webhookguard/celpolicy.
	AnnoCircuitBrokenCELPolicy = "passiontech.dev/circuit-broken-cel-policy"
	// AnnoCircuitBrokenCELReinvocation records the timestamp and reason on a
	// MutatingAdmissionPolicy tripped from reinvocationPolicy=IfNeeded to Never
	// by webhookguard/celpolicy.
	AnnoCircuitBrokenCELReinvocation = "passiontech.dev/circuit-broken-cel-reinvocation"
	// AnnoMassPruneGuard opts a Flux Kustomization into automatic suspend
	// (when set to "suspend") on a gitops-mass-prune-guard inventory drop.
	AnnoMassPruneGuard = "passiontech.dev/mass-prune-guard"
	// AnnoMassPruneExpected suppresses gitops-mass-prune-guard alerts/suspends
	// for an intentional large inventory reduction when set to "true".
	AnnoMassPruneExpected = "passiontech.dev/mass-prune-expected"
	// AnnoMassPruneSuspendedBy stamps a Flux Kustomization suspended by
	// gitops-mass-prune-guard so operators know which guard suspended it.
	AnnoMassPruneSuspendedBy = "passiontech.dev/mass-prune-suspended-by"
	// AnnoMutableImageExempt exempts a workload/pod from
	// image-resilience-auditor checks when set to "true".
	AnnoMutableImageExempt = "passiontech.dev/mutable-image-exempt"
	// AnnoLastVeleroBackupRetry records the name of the failed Velero Backup
	// that velero-backup-auditor last auto-retried for this Schedule so the
	// same failed backup is never retried twice.
	AnnoLastVeleroBackupRetry = "passiontech.dev/last-velero-backup-retry"
	// LabelVeleroRetryOf labels an auto-retried Velero Backup with the name
	// of the failed Backup it replaces.
	LabelVeleroRetryOf = "passiontech.dev/retry-of"
	// AnnoSafetyVerdicts stores compact cross-process safety verdicts
	// (StatefulQuorumGate, RegistryAuthFreeze, external CP freeze trips, and
	// RecoveryPacer storm signals) on the sibling safety-verdicts Lease for
	// ADR-108 split-mode auditor -> healer handoff.
	AnnoSafetyVerdicts = "passiontech.dev/safety-verdicts"
	// AnnoSelfHeal controls per-object self-healing mode: "audit" or
	// "disabled" suppresses live mutations, emits
	// node_automation_dry_run_actions_total and records a k8s Event.
	AnnoSelfHeal = "passiontech.dev/self-heal"
	// AnnoLastCNPGReseed records the RFC3339 timestamp of the last
	// standby-only CNPG LocalPV PVC+Pod reseed on the CNPG Cluster CR
	// (2h cooldown).
	AnnoLastCNPGReseed = "passiontech.dev/last-cnpg-reseed"
	// AnnoLastNebulaRotatorTrigger records the RFC3339 timestamp of
	// the last manual nebula-cert-rotator Job triggered by
	// cert-drift-auditor on CronJob/nebula-cert-rotator (24h cooldown).
	AnnoLastNebulaRotatorTrigger = "passiontech.dev/last-nebula-rotator-trigger"
	// AnnoKMSKeyGeneration records the KMSv2 key generation / keyID on
	// a Secret (after re-encryption) or on a Namespace as target keyID
	// for kms-secret-migrator.
	AnnoKMSKeyGeneration = "passiontech.dev/kms-key-generation"
	// AnnoLivenessCascadeHold marks a Deployment/StatefulSet held by
	// liveness-probe-cascade-guard during a correlated liveness-probe
	// restart storm (auto-cleared on recovery).
	AnnoLivenessCascadeHold = "passiontech.dev/liveness-cascade-hold"
	// AnnoLivenessCascadePausedBy records that liveness-probe-cascade-guard
	// set spec.paused=true on a Deployment so recovery only unpauses
	// Deployments paused by the guard.
	AnnoLivenessCascadePausedBy = "passiontech.dev/liveness-cascade-paused-by"
	// AnnoLivenessCascadeBreakOptIn opts a Deployment/StatefulSet into
	// (or out of with "false") liveness-probe-cascade-guard rollout pause /
	// storm-hold annotation.
	AnnoLivenessCascadeBreakOptIn = "passiontech.dev/liveness-cascade-break"
	// AnnoCPUCFSResizeOptIn opts a Pod or workload into (or out of with
	// "false") cpu-cfs-throttle-guard in-place CPU limit bumps.
	AnnoCPUCFSResizeOptIn = "passiontech.dev/cpu-cfs-resize"
	// AnnoCPUCFSResizeOrigLimit records the per-container baseline CPU
	// limit JSON map on a Pod resized by cpu-cfs-throttle-guard so the
	// 2x baseline cap survives restarts.
	AnnoCPUCFSResizeOrigLimit = "passiontech.dev/cpu-cfs-resize-orig-limit"
	// AnnoFluxImageAutoBreakOptIn opts a Flux ImageUpdateAutomation into
	// (or out of with "false") flux-image-automation-guard loop suspension.
	AnnoFluxImageAutoBreakOptIn = "passiontech.dev/flux-image-auto-break"
	// AnnoFluxImageAutoSuspendedBy marks an ImageUpdateAutomation
	// suspended by flux-image-automation-guard.
	AnnoFluxImageAutoSuspendedBy = "passiontech.dev/flux-image-auto-suspended-by"
	// AnnoLastFluxImageRepoNudge records the RFC3339 timestamp of the
	// last reconcile nudge stamped on a recovered ImageRepository.
	AnnoLastFluxImageRepoNudge = "passiontech.dev/last-flux-imagerepo-nudge"
	// AnnoHealState stores the compact JSON snapshot of heal.Budget and
	// heal.TargetBreaker on the dedicated sibling heal-state Lease.
	AnnoHealState = "passiontech.dev/heal-state"
	// AnnoLastHCPKonnHeal records the RFC3339 timestamp of the last
	// hub-side k0smotron-hcp-guardian Konnectivity pod delete per
	// K0smotronControlPlane for durable 30m per-CP cooldown enforcement.
	AnnoLastHCPKonnHeal = "passiontech.dev/hcp-konn-heal-last"
	// AnnoFluxSuspendExemptUntil records an RFC3339 timestamp until which
	// a suspended Flux/ArgoCD GitOps resource is exempted from
	// flux-suspend-watchdog findings.
	AnnoFluxSuspendExemptUntil = "passiontech.dev/suspend-exempt-until"
	// AnnoFluxAutoResumeAt records an explicit RFC3339 TTL timestamp after
	// which flux-suspend-watchdog clears spec.suspend=false and removes the
	// annotation.
	AnnoFluxAutoResumeAt = "passiontech.dev/auto-resume-at"
	// AnnoImagePullRefresherCronJob references "<ns>/<name>" of the CronJob
	// that imagepull-secret-auditor instantiates as a one-shot Job when the
	// annotated pull Secret expires or fails live auth.
	AnnoImagePullRefresherCronJob = "passiontech.dev/refresher-cronjob"
	// AnnoRebootOrchestratorLock records the singleton coordination lock held
	// by node-reboot-orchestrator on the active maintenance-reboot Node.
	AnnoRebootOrchestratorLock = "passiontech.dev/reboot-orchestrator-lock"
	// AnnoRebootRequestNonce carries the one-time nonce verified by
	// node-host-agent's rebootexec subsystem before executing a reboot.
	AnnoRebootRequestNonce = "passiontech.dev/reboot-request-nonce"
	// AnnoRebootRequestBootID binds a reboot request to the Node's current
	// /proc/sys/kernel/random/boot_id so reboots are at-most-once per boot.
	AnnoRebootRequestBootID = "passiontech.dev/reboot-request-boot-id"
	// AnnoLastRebootOrchestrated stamps the RFC3339 completion time of the
	// last coordinated maintenance reboot on the Node (24h cooldown).
	AnnoLastRebootOrchestrated = "passiontech.dev/last-reboot-orchestrated"
	// AnnoFenceHistory persists RFC3339 fence timestamps (capped to 10) on
	// the Node for dead-node-sweeper's hardware fence-loop breaker.
	AnnoFenceHistory = "passiontech.dev/fence-history"
	// AnnoSecurityAuditExempt opts a Pod out of runtime-security-drift-guard
	// findings when set to "true".
	AnnoSecurityAuditExempt = "passiontech.dev/security-audit-exempt"
	// AnnoExpectedImageDigest specifies expected container image digests on
	// a Pod or workload for runtime-security-drift-guard verification.
	AnnoExpectedImageDigest = "passiontech.dev/expected-image-digest"
	// AnnoImagePolicyRef references a Flux ImagePolicy for
	// runtime-security-drift-guard digest verification.
	AnnoImagePolicyRef = "passiontech.dev/image-policy"
	// AnnoStatefulQuorumGate configures opt-out ("ignore"/"exempt"/"false")
	// or explicit critical participation ("critical") on a cluster CR,
	// StatefulSet, or Namespace for stateful-quorum-maintenance-gate.
	AnnoStatefulQuorumGate = "passiontech.dev/stateful-quorum-gate"
	// AnnoAutoPauseBadRollout opts a Deployment into (or out of with "false")
	// rollout-regression-breaker automatic rollout pausing.
	AnnoAutoPauseBadRollout = "passiontech.dev/auto-pause-bad-rollout"
	// AnnoRolloutRegressionPausedRev records the ReplicaSet revision paused
	// by rollout-regression-breaker.
	AnnoRolloutRegressionPausedRev = "passiontech.dev/rollout-regression-paused-rev"
	// AnnoRolloutRegressionPausedGen records the Deployment generation paused
	// by rollout-regression-breaker.
	AnnoRolloutRegressionPausedGen = "passiontech.dev/rollout-regression-paused-gen"
	// AnnoRolloutRegressionPausedTpl records the normalized pod template hash
	// paused by rollout-regression-breaker so a new roll unpauses cleanly.
	AnnoRolloutRegressionPausedTpl = "passiontech.dev/rollout-regression-paused-template"
	// AnnoPVCAutoExpandMaxSize caps pvc-auto-expand expansion with an explicit
	// Kubernetes resource.Quantity size (e.g. "50Gi").
	AnnoPVCAutoExpandMaxSize = "passiontech.dev/pvc-auto-expand-max-size"
	// AnnoBackupExempt opts a Bound StatefulSet PVC (or owning StatefulSet)
	// out of velero-backup-auditor's unbacked PVC alert when set to "true".
	AnnoBackupExempt = "passiontech.dev/backup-exempt"
)

// ---------------------------------------------------------------------------
// passiontech.dev/* — internal-owned TAINT keys (node markers, not
// annotations; the storm-gate and webhook-guard both read these off
// Node objects).
// ---------------------------------------------------------------------------
const (
	// TaintKubeletUnresponsive is kubelet-reaper's mark on a node
	// whose kubelet stopped reporting.
	TaintKubeletUnresponsive = "passiontech.dev/kubelet-unresponsive"
	// TaintNetworkPartitioned is partition-evictor's mark on a
	// network-partitioned node.
	TaintNetworkPartitioned = "passiontech.dev/network-partitioned"
	// TaintCPUSteal is cpu-steal-taint-sync's mark on a worker under
	// sustained hypervisor steal pressure — PreferNoSchedule, drains
	// new placements only.
	TaintCPUSteal = "passiontech.dev/cpu-steal"
	// TaintNodeHangPreCordon is nodehealth's node-hang pre-cordon
	// mark — stamped while the deeper hang verdict is still being
	// confirmed so the scheduler stops packing new pods onto a node
	// that is about to be fenced.
	TaintNodeHangPreCordon = "passiontech.dev/node-hang-precordon"
	// TaintApiserverUnreachable is apiserver-node-reachability's
	// mark on a node whose kubelet stays alive (fresh node-lease)
	// while the apiserver's proxied path to it fails — the
	// asymmetric "apiserver-dark" partition where node-side
	// conditions all read healthy (incident 2026-11-12 nonprod
	// lanit-04: webhook EOFs on linkerd-destination pods).
	TaintApiserverUnreachable = "passiontech.dev/apiserver-unreachable"
	// TaintAWSCNIIPAMExhausted is cloud-cni-nat-guard's opt-in soft
	// PreferNoSchedule taint applied to worker nodes experiencing
	// AWS VPC CNI subnet IP exhaustion (auto-removed on recovery).
	TaintAWSCNIIPAMExhausted = "passiontech.dev/aws-cni-ipam-exhausted"
	// TaintZoneGrayFailure is zone-gray-failure-guard's PreferNoSchedule
	// taint applied to workers in a degraded availability zone.
	TaintZoneGrayFailure = "passiontech.dev/zone-gray-failure"
	// TaintHardwareFailed marks a node whose automated fence budget exhausted
	// in dead-node-sweeper's hardware fence-loop breaker (true:NoSchedule).
	TaintHardwareFailed = "passiontech.dev/hardware-failed"
)

// RemediationTaints is the canonical list of EVERY remediation
// taint this platform stamps — kubelet-reaper, partition-evictor,
// nodehealth (node-hang pre-cordon), cpu-steal-taint-sync, and
// apiserver-node-reachability.
// Callers that must survive or reason about remediation nodes
// (storm gate census, Cilium L2 stale-holder checks, fencing
// decisions) iterate this single list so adding a new remediation
// taint touches one place — mirrors the REQUIRED_TAINTS
// list in passiontech-fluxcd scripts/check-taint-sync.sh, which is
// its own static gate across descheduler/node-ops/SNR manifests.
var RemediationTaints = []string{
	TaintKubeletUnresponsive, TaintNetworkPartitioned,
	TaintNodeHangPreCordon, TaintCPUSteal, TaintApiserverUnreachable,
}

// ---------------------------------------------------------------------------
// EXTERNAL contracts — keys owned by tooling outside this controller.
// The values below must never change.
// ---------------------------------------------------------------------------
const (
	// AnnoFluentConfigHash is stamped BY fluent-bit's own tooling on
	// its config Secret; fluentbit-roller only reads it.
	AnnoFluentConfigHash = "fluent.io/config-hash"
	// TaintKuredNodeReboot is the taint kured places on a node it is
	// rebooting; metrics-server-patcher tolerates it.
	TaintKuredNodeReboot = "weave.works/kured-node-reboot"
	// AnnoFluxRequestedAt / AnnoFluxResetAt / AnnoFluxForceAt are
	// flux's reconcile-control annotations —
	// helmrelease-unlocker and flux-helmrelease-retries stamp them on
	// HelmReleases and source objects to nudge a reconcile
	// (resetAt/forceAt bump the counters flux checks so a retry it
	// would otherwise dedupe goes through).
	AnnoFluxRequestedAt = "reconcile.fluxcd.io/requestedAt"
	AnnoFluxResetAt     = "reconcile.fluxcd.io/resetAt"
	AnnoFluxForceAt     = "reconcile.fluxcd.io/forceAt"
	// AnnoKargoRefresh is kargo's own refresh-request annotation —
	// kargo-promotion-health stamps it on a Warehouse to nudge a
	// credential/artifact refresh. Value must never change.
	AnnoKargoRefresh = "kargo.akuity.io/refresh"
	// AnnoVolumeSelectedNode is the kube-scheduler's late-binding
	// marker on a PVC — the node the volume was selected for (the
	// openebs localpv provisioner provisions hostpath claims against
	// it). localpv-stranded-pods reads it as the "a node was picked
	// but the volume never landed" gate: a Pending hostpath claim
	// without it has no selected node, so it is not
	// stalled-provisioning evidence. Value must never change
	// (upstream key).
	AnnoVolumeSelectedNode = "volume.kubernetes.io/selected-node"
	// AnnoRelistStormSuspend opts a CronJob into the
	// apiserver-relist-storm-breaker's relief window: while an
	// apiserver LIST storm is proven, the check flips
	// spec.suspend=true on every CronJob carrying this annotation
	// (value "true") and restores it — but only objects it stamped
	// itself — when the storm clears. Background scanners like
	// popeye are exactly the LIST-heavy clients a relist storm
	// cannot afford. Value must never change.
	AnnoRelistStormSuspend = "passiontech.dev/relist-storm-suspend"
	// AnnoRelistStormSuspendedBy marks a CronJob the storm breaker
	// itself suspended — the restore path only unsuspends objects
	// carrying THIS stamp, so a CronJob an operator suspended
	// manually is never resurrected by the check.
	AnnoRelistStormSuspendedBy = "passiontech.dev/relist-storm-suspended-by"
)

// The third external key — weave.works/kured-node-lock, the reboot
// drain coordination annotation kured holds on its DaemonSet —
// already lives in this package as KuredLockAnno (maintenance.go,
// the maintenance mutex) and is deliberately not redeclared here.
