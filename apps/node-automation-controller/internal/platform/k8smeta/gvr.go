// gvr.go — the named schema.GroupVersionResource registry for every
// CRD/operator API the modules read through the dynamic client.
// Before this file each module carried its own copy of the literal
// (cert-manager.io/v1 certificates alone was declared in three
// packages); centralizing them keeps group/version/resource typos
// impossible to diverge and gives adopters one place to look up the
// GVR a check scans. Values are verbatim from the call sites — do
// NOT "fix" a version here without checking every consumer: several
// modules deliberately probe multiple served versions of the same
// resource (HelmRelease v2+v2beta2, ExternalSecret v1+v1beta1).
//
// Domain groups mirror the operator each CRD belongs to; the
// clusterhealthprobes operator-watchdog table is the largest
// consumer.
package k8smeta

import (
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/crdspec"
)

// CRDSpec pairs a dynamic-client GVR with its Kubernetes Kind and ListKind so
// production GVR lookups and testhelp's fake dynamic client derive from one
// catalog.
type CRDSpec = crdspec.CRDSpec

// CRDSpecs is the canonical catalog of every CRD/dynamic-client GVR alongside
// its singular Kind and ListKind.
var CRDSpecs = crdspec.Specs

var (
	// ---------------------------------------------------------------
	// Kubernetes aggregated API (apiservice-guard) + apiextensions.
	// ---------------------------------------------------------------
	GVRAPIService = schema.GroupVersionResource{
		Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}
	// GVRCustomResourceDefinition is the apiextensions/v1 CRD GVR —
	// cluster-scoped, read through the dynamic client (no typed
	// client for apiextensions in this module's imports).
	GVRCustomResourceDefinition = schema.GroupVersionResource{
		Group: "apiextensions.k8s.io", Version: "v1",
		Resource: "customresourcedefinitions"}

	// ---------------------------------------------------------------
	// FluxCD (helmrelease-unlocker, cluster-health-probes).
	// HelmReleases ship two served versions — modules probe BOTH and
	// use the first that lists (helmReleaseGVRs /
	// helmReleaseRetryGVRs were identical literals).
	// ---------------------------------------------------------------
	GVRHelmReleaseV2 = schema.GroupVersionResource{
		Group: "helm.toolkit.fluxcd.io", Version: "v2", Resource: "helmreleases"}
	GVRHelmReleaseV2Beta2 = schema.GroupVersionResource{
		Group: "helm.toolkit.fluxcd.io", Version: "v2beta2", Resource: "helmreleases"}
	// HelmReleaseGVRs is the probe order: current v2 first, then the
	// previous storage version.
	HelmReleaseGVRs = []schema.GroupVersionResource{
		GVRHelmReleaseV2, GVRHelmReleaseV2Beta2}
	GVRFluxKustomization = schema.GroupVersionResource{
		Group: "kustomize.toolkit.fluxcd.io", Version: "v1", Resource: "kustomizations"}
	// Flux source kinds (source.toolkit.fluxcd.io/v1) — the objects
	// a stale-artifact reconcile nudge lands on; helmrelease-unlocker
	// maps sourceRef kinds onto these.
	GVRFluxHelmChart      = schema.GroupVersionResource{Group: "source.toolkit.fluxcd.io", Version: "v1", Resource: "helmcharts"}
	GVRFluxGitRepository  = schema.GroupVersionResource{Group: "source.toolkit.fluxcd.io", Version: "v1", Resource: "gitrepositories"}
	GVRFluxHelmRepository = schema.GroupVersionResource{Group: "source.toolkit.fluxcd.io", Version: "v1", Resource: "helmrepositories"}
	GVRFluxOCIRepository  = schema.GroupVersionResource{Group: "source.toolkit.fluxcd.io", Version: "v1", Resource: "ocirepositories"}
	GVRFluxBucket         = schema.GroupVersionResource{Group: "source.toolkit.fluxcd.io", Version: "v1", Resource: "buckets"}
	GVRFluxAlert          = schema.GroupVersionResource{Group: "notification.toolkit.fluxcd.io", Version: "v1beta3", Resource: "alerts"}
	GVRFluxProvider       = schema.GroupVersionResource{Group: "notification.toolkit.fluxcd.io", Version: "v1beta3", Resource: "providers"}
	GVRFluxReceiver       = schema.GroupVersionResource{Group: "notification.toolkit.fluxcd.io", Version: "v1beta3", Resource: "receivers"}
	// Flux Operator (fluxcd.controlplane.io/v1) — operator-workqueue-watchdog.
	GVRFluxInstance                 = schema.GroupVersionResource{Group: "fluxcd.controlplane.io", Version: "v1", Resource: "fluxinstances"}
	GVRFluxResourceSet              = schema.GroupVersionResource{Group: "fluxcd.controlplane.io", Version: "v1", Resource: "resourcesets"}
	GVRFluxResourceSetInputProvider = schema.GroupVersionResource{Group: "fluxcd.controlplane.io", Version: "v1", Resource: "resourcesetinputproviders"}

	// ---------------------------------------------------------------
	// cert-manager + ACME (certmanager-reaper, cert-drift-auditor,
	// cluster-health-probes).
	// ---------------------------------------------------------------
	GVRCertificate = schema.GroupVersionResource{
		Group: "cert-manager.io", Version: "v1", Resource: "certificates"}
	GVRCertificateRequest = schema.GroupVersionResource{
		Group: "cert-manager.io", Version: "v1", Resource: "certificaterequests"}
	GVRIssuer = schema.GroupVersionResource{
		Group: "cert-manager.io", Version: "v1", Resource: "issuers"}
	GVRClusterIssuer = schema.GroupVersionResource{
		Group: "cert-manager.io", Version: "v1", Resource: "clusterissuers"}
	GVRACMEOrder = schema.GroupVersionResource{
		Group: "acme.cert-manager.io", Version: "v1", Resource: "orders"}
	GVRACMEChallenge = schema.GroupVersionResource{
		Group: "acme.cert-manager.io", Version: "v1", Resource: "challenges"}

	// ---------------------------------------------------------------
	// External Secrets Operator — every resource ships v1 AND
	// v1beta1; modules probe both (externalsecret-nudge's
	// clusterSecretStoreGVRs/secretStoreGVRs/externalSecretGVRs and
	// the cluster-health-probes watchdog rows).
	// ---------------------------------------------------------------
	GVRExternalSecretV1 = schema.GroupVersionResource{
		Group: "external-secrets.io", Version: "v1", Resource: "externalsecrets"}
	GVRExternalSecretV1Beta1 = schema.GroupVersionResource{
		Group: "external-secrets.io", Version: "v1beta1", Resource: "externalsecrets"}
	ExternalSecretGVRs = []schema.GroupVersionResource{
		GVRExternalSecretV1, GVRExternalSecretV1Beta1}
	GVRSecretStoreV1 = schema.GroupVersionResource{
		Group: "external-secrets.io", Version: "v1", Resource: "secretstores"}
	GVRSecretStoreV1Beta1 = schema.GroupVersionResource{
		Group: "external-secrets.io", Version: "v1beta1", Resource: "secretstores"}
	SecretStoreGVRs = []schema.GroupVersionResource{
		GVRSecretStoreV1, GVRSecretStoreV1Beta1}
	GVRClusterSecretStoreV1 = schema.GroupVersionResource{
		Group: "external-secrets.io", Version: "v1", Resource: "clustersecretstores"}
	GVRClusterSecretStoreV1Beta1 = schema.GroupVersionResource{
		Group: "external-secrets.io", Version: "v1beta1", Resource: "clustersecretstores"}
	ClusterSecretStoreGVRs = []schema.GroupVersionResource{
		GVRClusterSecretStoreV1, GVRClusterSecretStoreV1Beta1}

	// ---------------------------------------------------------------
	// Cilium (cilium-identity-auditor). CiliumEndpointSlice is the
	// v2alpha1 CES-enabled replacement — the agent stops writing
	// CiliumEndpoints entirely on CES clusters.
	// ---------------------------------------------------------------
	GVRCiliumIdentity = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2", Resource: "ciliumidentities"}
	GVRCiliumEndpoint = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2", Resource: "ciliumendpoints"}
	GVRCiliumEndpointSlice = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2alpha1", Resource: "ciliumendpointslices"}
	GVRCiliumNetworkPolicy = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}
	GVRCiliumClusterwideNetworkPolicy = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"}
	GVRCiliumBGPNodeConfigV2 = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2", Resource: "ciliumbgpnodeconfigs"}
	GVRCiliumBGPNodeConfigV2Alpha1 = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2alpha1", Resource: "ciliumbgpnodeconfigs"}
	GVRCiliumNode = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2", Resource: "ciliumnodes"}
	// CiliumBGPNodeConfigGVRs is the probe order: stable v2 first, then v2alpha1.
	CiliumBGPNodeConfigGVRs = []schema.GroupVersionResource{
		GVRCiliumBGPNodeConfigV2, GVRCiliumBGPNodeConfigV2Alpha1}

	// ---------------------------------------------------------------
	// Velero (velero-backup-auditor).
	// ---------------------------------------------------------------
	GVVeleroSchedule = schema.GroupVersionResource{
		Group: "velero.io", Version: "v1", Resource: "schedules"}
	// GVVeleroBackup is the velero.io/v1 Backup — velero-backup-auditor's
	// census subject and the operator watchdog's never-reconciled
	// signature (W20). (The operator watchdog's row used to carry its
	// own duplicate GVRVeleroBackup declaration of the same GVR.)
	GVVeleroBackup = schema.GroupVersionResource{
		Group: "velero.io", Version: "v1", Resource: "backups"}
	GVVeleroBackupStorageLocation = schema.GroupVersionResource{
		Group: "velero.io", Version: "v1", Resource: "backupstoragelocations"}
	GVVeleroPodVolumeBackup = schema.GroupVersionResource{
		Group: "velero.io", Version: "v1", Resource: "podvolumebackups"}
	// GVVeleroPodVolumeRestore is the restore-side twin —
	// velero-inflight-audit's velero-restore-wedge-audit wedge scan.
	GVVeleroPodVolumeRestore = schema.GroupVersionResource{
		Group: "velero.io", Version: "v1", Resource: "podvolumerestores"}
	// GVVeleroBackupRepository is the restic/kopia BackupRepository —
	// velero-backup-auditor's backup-health repo health/maintenance scan.
	GVVeleroBackupRepository = schema.GroupVersionResource{
		Group: "velero.io", Version: "v1", Resource: "backuprepositories"}
	// GVVeleroRestore is the velero.io/v1 Restore — velero-backup-auditor's
	// stuck InProgress Restore scan.
	GVVeleroRestore = schema.GroupVersionResource{
		Group: "velero.io", Version: "v1", Resource: "restores"}

	// ---------------------------------------------------------------
	// Percona Everest operator (velero-backup-auditor backup-posture-audit) and the
	// three Percona database operators (cluster-health-probes percona-cluster-quorum
	// quorum check + operator-workqueue-watchdog watchdog rows).
	// ---------------------------------------------------------------
	GVREverestDatabaseCluster = schema.GroupVersionResource{
		Group: "everest.percona.com", Version: "v1alpha1", Resource: "databaseclusters"}
	GVREverestDatabaseClusterBackup = schema.GroupVersionResource{
		Group: "everest.percona.com", Version: "v1alpha1", Resource: "databaseclusterbackups"}
	GVRPerconaXtraDBCluster = schema.GroupVersionResource{
		Group: "pxc.percona.com", Version: "v1", Resource: "perconaxtradbclusters"}
	GVRPerconaPGCluster = schema.GroupVersionResource{
		Group: "pgv2.percona.com", Version: "v2", Resource: "perconapgclusters"}
	GVRPerconaServerMongoDB = schema.GroupVersionResource{
		Group: "psmdb.percona.com", Version: "v1", Resource: "perconaservermongodbs"}
	// PerconaClusterGVRs is the quorum check's sweep set — a cluster
	// without a given operator simply has no objects.
	PerconaClusterGVRs = []schema.GroupVersionResource{
		GVRPerconaXtraDBCluster, GVRPerconaPGCluster, GVRPerconaServerMongoDB}

	// ---------------------------------------------------------------
	// medik8s operators (dead-node-sweeper, cluster-health-probes
	// watchdog rows).
	// ---------------------------------------------------------------
	GVRNodeHealthCheck = schema.GroupVersionResource{
		Group: "remediation.medik8s.io", Version: "v1alpha1", Resource: "nodehealthchecks"}
	GVRSelfNodeRemediation = schema.GroupVersionResource{
		Group: "self-node-remediation.medik8s.io", Version: "v1alpha1", Resource: "selfnoderemediations"}
	GVRFenceAgentsRemediation = schema.GroupVersionResource{
		Group: "fence-agents-remediation.medik8s.io", Version: "v1alpha1", Resource: "fenceagentsremediations"}
	GVRFenceAgentsRemediationTemplate = schema.GroupVersionResource{
		Group: "fence-agents-remediation.medik8s.io", Version: "v1alpha1", Resource: "fenceagentsremediationtemplates"}
	// GVRNodeMaintenance is the nodemaintenance.medik8s.io/v1beta1
	// NodeMaintenance CR (NMO) — the object a remediation requester
	// creates to cordon+drain a node; it lives for exactly as long as
	// the maintenance it requests (deleted on completion).
	GVRNodeMaintenance = schema.GroupVersionResource{
		Group: "nodemaintenance.medik8s.io", Version: "v1beta1", Resource: "nodemaintenances"}
	// Medik8sRemediationGVRs is the maintenance-mutex's medik8s sweep
	// set — a live SelfNodeRemediation/FenceAgentsRemediation means a
	// fencing remediation is in flight on a node, a live
	// NodeMaintenance means an operator-requested cordon+drain is.
	Medik8sRemediationGVRs = []schema.GroupVersionResource{
		GVRSelfNodeRemediation, GVRFenceAgentsRemediation, GVRNodeMaintenance}

	// ---------------------------------------------------------------
	// k0s autopilot (kube.MaintenanceActive, concourse-workdir-
	// janitor, descheduler-storm-gate). Declared here so every
	// consumer shares one literal; AutopilotPlanGVR is the original
	// exported name kept for API stability.
	// ---------------------------------------------------------------
	// AutopilotPlanGVR is the k0s autopilot Plan resource — a Plan in a
	// non-terminal state means a cluster upgrade is in flight.
	AutopilotPlanGVR = schema.GroupVersionResource{
		Group:    "autopilot.k0sproject.io",
		Version:  "v1beta2",
		Resource: "plans",
	}

	// ---------------------------------------------------------------
	// StateFul / data-platform operators (cluster-health-probes).
	// ---------------------------------------------------------------
	GVRScyllaCluster = schema.GroupVersionResource{
		Group: "scylla.scylladb.com", Version: "v1", Resource: "scyllaclusters"}
	GVRDragonfly = schema.GroupVersionResource{
		Group: "dragonflydb.io", Version: "v1alpha1", Resource: "dragonflies"}
	GVRRabbitMQCluster = schema.GroupVersionResource{
		Group: "rabbitmq.com", Version: "v1beta1", Resource: "rabbitmqclusters"}

	// ---------------------------------------------------------------
	// GitOps / delivery operators (cluster-health-probes watchdog
	// rows; argocd_app_stuck reads Applications).
	// ---------------------------------------------------------------
	// GVRArgoCD is the argoproj.io/v1beta1 ArgoCD cluster CR (the
	// operator watchdog's target); GVRArgoCDApplication is the
	// argoproj.io/v1alpha1 Application CR the stuck-app auditor reads
	// — different resource, different version, do not merge.
	GVRArgoCD = schema.GroupVersionResource{
		Group: "argoproj.io", Version: "v1beta1", Resource: "argocds"}
	GVRArgoCDApplication = schema.GroupVersionResource{
		Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}
	GVRArgoCDApplicationSet = schema.GroupVersionResource{
		Group: "argoproj.io", Version: "v1alpha1", Resource: "applicationsets"}
	GVRKargoStage = schema.GroupVersionResource{
		Group: "kargo.akuity.io", Version: "v1alpha1", Resource: "stages"}
	GVRKargoWarehouse = schema.GroupVersionResource{
		Group: "kargo.akuity.io", Version: "v1alpha1", Resource: "warehouses"}
	GVRKargoPromotion = schema.GroupVersionResource{
		Group: "kargo.akuity.io", Version: "v1alpha1", Resource: "promotions"}
	// GVRArgoAnalysisRun is the argoproj.io/v1alpha1 AnalysisRun the
	// kargo-promotion-health zombie guard scans (Rollouts analysis).
	GVRArgoAnalysisRun = schema.GroupVersionResource{
		Group: "argoproj.io", Version: "v1alpha1", Resource: "analysisruns"}
	// GVRArgoRollout / GVRArgoExperiment are the argoproj.io/v1alpha1
	// Rollouts CRs: a first-class workload kind (not a Deployment) that
	// workload watchdogs, scale-flapping, Linkerd outlier sampling,
	// opaque-ports patching and the sprawl GC must all recognise.
	GVRArgoRollout = schema.GroupVersionResource{
		Group: "argoproj.io", Version: "v1alpha1", Resource: "rollouts"}
	GVRArgoExperiment = schema.GroupVersionResource{
		Group: "argoproj.io", Version: "v1alpha1", Resource: "experiments"}

	// ---------------------------------------------------------------
	// CloudNativePG backup audit + Velero data movement (in-flight
	// DataUpload / DataDownload objects Velero uses for pod-volume and
	// data-mover transfers; GVRCNPGCluster already exists below).
	// ---------------------------------------------------------------
	GVRCNPGScheduledBackup = schema.GroupVersionResource{
		Group: "postgresql.cnpg.io", Version: "v1", Resource: "scheduledbackups"}
	GVRCNPGBackup = schema.GroupVersionResource{
		Group: "postgresql.cnpg.io", Version: "v1", Resource: "backups"}
	GVRVeleroDataUpload = schema.GroupVersionResource{
		Group: "velero.io", Version: "v2alpha1", Resource: "datauploads"}
	GVRVeleroDataDownload = schema.GroupVersionResource{
		Group: "velero.io", Version: "v2alpha1", Resource: "datadownloads"}

	// ---------------------------------------------------------------
	// KEDA + OLM (cluster-health-probes watchdog rows).
	// ---------------------------------------------------------------
	GVRKedaScaledObject = schema.GroupVersionResource{
		Group: "keda.sh", Version: "v1alpha1", Resource: "scaledobjects"}
	GVROLMClusterServiceVersion = schema.GroupVersionResource{
		Group: "operators.coreos.com", Version: "v1alpha1", Resource: "clusterserviceversions"}
	GVROLMSubscription = schema.GroupVersionResource{
		Group: "operators.coreos.com", Version: "v1alpha1", Resource: "subscriptions"}
	GVROLMInstallPlan = schema.GroupVersionResource{
		Group: "operators.coreos.com", Version: "v1alpha1", Resource: "installplans"}

	// ---------------------------------------------------------------
	// Gateway API (cluster-health-probes cilium-operator signature —
	// the gwv1(resource) helper built these inline).
	// ---------------------------------------------------------------
	GVRGatewayClass = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gatewayclasses"}
	GVRGateway = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}
	GVRHTTPRoute = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"}
	GVRGRPCRoute = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1", Resource: "grpcroutes"}
	GVRTLSRouteV1 = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1", Resource: "tlsroutes"}
	GVRTLSRouteV1Alpha3 = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1alpha3", Resource: "tlsroutes"}
	GVRTLSRouteV1Alpha2 = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1alpha2", Resource: "tlsroutes"}
	// TLSRouteGVRs is the probe order: GA v1 first, then legacy experimental versions.
	TLSRouteGVRs = []schema.GroupVersionResource{
		GVRTLSRouteV1, GVRTLSRouteV1Alpha3, GVRTLSRouteV1Alpha2}
	GVRReferenceGrantV1 = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1", Resource: "referencegrants"}
	GVRReferenceGrantV1Beta1 = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1beta1", Resource: "referencegrants"}
	GVRReferenceGrantV1Alpha2 = schema.GroupVersionResource{
		Group: "gateway.networking.k8s.io", Version: "v1alpha2", Resource: "referencegrants"}
	// ReferenceGrantGVRs is the probe order: GA v1 first, then v1beta1 and v1alpha2.
	ReferenceGrantGVRs = []schema.GroupVersionResource{
		GVRReferenceGrantV1, GVRReferenceGrantV1Beta1, GVRReferenceGrantV1Alpha2}

	// ---------------------------------------------------------------
	// Trivy operator report CRDs + Policy Reporter (api-object-sprawl-
	// report-gc). The aquasecurity reports and PolicyReports pile up
	// per ReplicaSet/Pod churn — the GC deletes ones whose owner is
	// gone.
	// ---------------------------------------------------------------
	GVRVulnerabilityReport = schema.GroupVersionResource{
		Group: "aquasecurity.github.io", Version: "v1alpha1", Resource: "vulnerabilityreports"}
	GVRConfigAuditReport = schema.GroupVersionResource{
		Group: "aquasecurity.github.io", Version: "v1alpha1", Resource: "configauditreports"}
	GVRExposedSecretReport = schema.GroupVersionResource{
		Group: "aquasecurity.github.io", Version: "v1alpha1", Resource: "exposedsecretreports"}
	GVREphemeralReport = schema.GroupVersionResource{
		Group: "aquasecurity.github.io", Version: "v1alpha1", Resource: "ephemeralreports"}
	GVRPolicyReport = schema.GroupVersionResource{
		Group: "wgpolicyk8s.io", Version: "v1alpha2", Resource: "policyreports"}

	// ---------------------------------------------------------------
	// Liqo multi-cluster networking (liqo-tunnel-health) + CiliumNode
	// (cilium-missing-endpoint node census).
	// ---------------------------------------------------------------
	GVRLiqoConnection = schema.GroupVersionResource{
		Group: "networking.liqo.io", Version: "v1beta1", Resource: "connections"}
	GVRLiqoGatewayClient = schema.GroupVersionResource{
		Group: "networking.liqo.io", Version: "v1beta1", Resource: "gatewayclients"}
	GVRLiqoGatewayServer = schema.GroupVersionResource{
		Group: "networking.liqo.io", Version: "v1beta1", Resource: "gatewayservers"}
	// GVRLiqoForeignCluster is the core.liqo.io/v1beta1 ForeignCluster
	// the liqo-controller-manager watchdog watches (W20).
	GVRLiqoForeignCluster = schema.GroupVersionResource{
		Group: "core.liqo.io", Version: "v1beta1", Resource: "foreignclusters"}

	// ---------------------------------------------------------------
	// CloudNativePG (postgres-wal-archive-guard — complements the
	// Percona/Everest GVRs above).
	// ---------------------------------------------------------------
	GVRCNPGCluster = schema.GroupVersionResource{
		Group: "postgresql.cnpg.io", Version: "v1", Resource: "clusters"}

	// ---------------------------------------------------------------
	// CSI Snapshotter (stuck_terminating_storage bound-protection unstick).
	// ---------------------------------------------------------------
	// The discoverable API group is snapshot.storage.k8s.io. The similar
	// snapshot.storage.kubernetes.io is the bound-protection FINALIZER
	// prefix used by the snapshot controller, not an API group — using it
	// here makes every real-cluster List/Get 404 (silently swallowed by
	// IsCRDAbsent) and disables the unstick feature entirely.
	GVRVolumeSnapshot = schema.GroupVersionResource{
		Group: "snapshot.storage.k8s.io", Version: "v1", Resource: "volumesnapshots"}
	GVRVolumeSnapshotClass = schema.GroupVersionResource{
		Group: "snapshot.storage.k8s.io", Version: "v1", Resource: "volumesnapshotclasses"}
	GVRVolumeSnapshotContent = schema.GroupVersionResource{
		Group: "snapshot.storage.k8s.io", Version: "v1", Resource: "volumesnapshotcontents"}

	// ---------------------------------------------------------------
	// Dynamic Resource Allocation (dra-claim-wedge-guard).
	// ---------------------------------------------------------------
	GVRResourceClaim = schema.GroupVersionResource{
		Group: "resource.k8s.io", Version: "v1", Resource: "resourceclaims"}
	GVRResourceSlice = schema.GroupVersionResource{
		Group: "resource.k8s.io", Version: "v1", Resource: "resourceslices"}

	// ---------------------------------------------------------------
	// VictoriaMetrics & Prometheus Operator scrape CRDs
	// (api-object-sprawl-report-gc orphan scrape CRD auditor).
	// ---------------------------------------------------------------
	GVRVMServiceScrape = schema.GroupVersionResource{
		Group: "operator.victoriametrics.com", Version: "v1beta1", Resource: "vmservicescrapes"}
	GVRVMPodScrape = schema.GroupVersionResource{
		Group: "operator.victoriametrics.com", Version: "v1beta1", Resource: "vmpodscrapes"}
	GVRServiceMonitor = schema.GroupVersionResource{
		Group: "monitoring.coreos.com", Version: "v1", Resource: "servicemonitors"}
	GVRPodMonitor = schema.GroupVersionResource{
		Group: "monitoring.coreos.com", Version: "v1", Resource: "podmonitors"}

	// ---------------------------------------------------------------
	// Autoscaling NodeClaims & CAPI Machines (autoscaler-nodeclaim-guard).
	// ---------------------------------------------------------------
	GVRKarpenterNodeClaim = schema.GroupVersionResource{
		Group: "karpenter.sh", Version: "v1", Resource: "nodeclaims"}
	GVRKarpenterNodeClaimV1Beta1 = schema.GroupVersionResource{
		Group: "karpenter.sh", Version: "v1beta1", Resource: "nodeclaims"}
	KarpenterNodeClaimGVRs = []schema.GroupVersionResource{
		GVRKarpenterNodeClaim, GVRKarpenterNodeClaimV1Beta1}
	GVRCAPICluster = schema.GroupVersionResource{
		Group: "cluster.x-k8s.io", Version: "v1beta2", Resource: "clusters"}
	GVRCAPIClusterV1Beta1 = schema.GroupVersionResource{
		Group: "cluster.x-k8s.io", Version: "v1beta1", Resource: "clusters"}
	CAPIClusterGVRs = []schema.GroupVersionResource{
		GVRCAPICluster, GVRCAPIClusterV1Beta1}
	GVRCAPIMachine = schema.GroupVersionResource{
		Group: "cluster.x-k8s.io", Version: "v1beta1", Resource: "machines"}
	GVRCAPIMachineV1Beta2 = schema.GroupVersionResource{
		Group: "cluster.x-k8s.io", Version: "v1beta2", Resource: "machines"}
	CAPIMachineGVRs = []schema.GroupVersionResource{
		GVRCAPIMachineV1Beta2, GVRCAPIMachine}
	GVRCAPIMachineHealthCheck = schema.GroupVersionResource{
		Group: "cluster.x-k8s.io", Version: "v1beta1", Resource: "machinehealthchecks"}
	GVRKubeadmControlPlane = schema.GroupVersionResource{
		Group: "controlplane.cluster.x-k8s.io", Version: "v1beta1", Resource: "kubeadmcontrolplanes"}
	GVRK0smotronControlPlane = schema.GroupVersionResource{
		Group: "controlplane.cluster.x-k8s.io", Version: "v1beta2", Resource: "k0smotroncontrolplanes"}
	GVRK0smotronControlPlaneV1Beta1 = schema.GroupVersionResource{
		Group: "controlplane.cluster.x-k8s.io", Version: "v1beta1", Resource: "k0smotroncontrolplanes"}
	K0smotronControlPlaneGVRs = []schema.GroupVersionResource{
		GVRK0smotronControlPlane, GVRK0smotronControlPlaneV1Beta1}
	GVRK0smotronCluster = schema.GroupVersionResource{
		Group: "k0smotron.io", Version: "v1beta1", Resource: "clusters"}
	GVRK0sClusterConfig = schema.GroupVersionResource{
		Group: "k0s.k0sproject.io", Version: "v1beta1", Resource: "clusterconfigs"}
	GVRRemoteCluster = schema.GroupVersionResource{
		Group: "infrastructure.cluster.x-k8s.io", Version: "v1beta1", Resource: "remoteclusters"}
	GVRRemoteMachine = schema.GroupVersionResource{
		Group: "infrastructure.cluster.x-k8s.io", Version: "v1beta1", Resource: "remotemachines"}
	GVRRemoteMachineV1Beta2 = schema.GroupVersionResource{
		Group: "infrastructure.cluster.x-k8s.io", Version: "v1beta2", Resource: "remotemachines"}
	RemoteMachineGVRs = []schema.GroupVersionResource{
		GVRRemoteMachineV1Beta2, GVRRemoteMachine}
	GVRK0sWorkerConfig = schema.GroupVersionResource{
		Group: "bootstrap.cluster.x-k8s.io", Version: "v1beta2", Resource: "k0sworkerconfigs"}

	// ---------------------------------------------------------------
	// Kubernetes native StorageVersionMigration (crd-stored-versions-guard).
	// ---------------------------------------------------------------
	GVRStorageVersionMigrationV1Beta1 = schema.GroupVersionResource{
		Group: "storagemigration.k8s.io", Version: "v1beta1", Resource: "storageversionmigrations"}
	GVRStorageVersionMigrationV1Alpha1 = schema.GroupVersionResource{
		Group: "storagemigration.k8s.io", Version: "v1alpha1", Resource: "storageversionmigrations"}
	StorageVersionMigrationGVRs = []schema.GroupVersionResource{
		GVRStorageVersionMigrationV1Beta1, GVRStorageVersionMigrationV1Alpha1}

	// ---------------------------------------------------------------
	// Flux Image Automation (flux-image-automation-guard).
	// ---------------------------------------------------------------
	GVRFluxImageRepositoryV1 = schema.GroupVersionResource{
		Group: "image.toolkit.fluxcd.io", Version: "v1", Resource: "imagerepositories"}
	GVRFluxImageRepositoryV1Beta2 = schema.GroupVersionResource{
		Group: "image.toolkit.fluxcd.io", Version: "v1beta2", Resource: "imagerepositories"}
	GVRFluxImageRepositoryV1Beta1 = schema.GroupVersionResource{
		Group: "image.toolkit.fluxcd.io", Version: "v1beta1", Resource: "imagerepositories"}
	FluxImageRepositoryGVRs = []schema.GroupVersionResource{
		GVRFluxImageRepositoryV1, GVRFluxImageRepositoryV1Beta2, GVRFluxImageRepositoryV1Beta1}

	GVRFluxImagePolicyV1 = schema.GroupVersionResource{
		Group: "image.toolkit.fluxcd.io", Version: "v1", Resource: "imagepolicies"}
	GVRFluxImagePolicyV1Beta2 = schema.GroupVersionResource{
		Group: "image.toolkit.fluxcd.io", Version: "v1beta2", Resource: "imagepolicies"}
	GVRFluxImagePolicyV1Beta1 = schema.GroupVersionResource{
		Group: "image.toolkit.fluxcd.io", Version: "v1beta1", Resource: "imagepolicies"}
	FluxImagePolicyGVRs = []schema.GroupVersionResource{
		GVRFluxImagePolicyV1, GVRFluxImagePolicyV1Beta2, GVRFluxImagePolicyV1Beta1}

	GVRFluxImageUpdateAutomationV1 = schema.GroupVersionResource{
		Group: "image.toolkit.fluxcd.io", Version: "v1", Resource: "imageupdateautomations"}
	GVRFluxImageUpdateAutomationV1Beta2 = schema.GroupVersionResource{
		Group: "image.toolkit.fluxcd.io", Version: "v1beta2", Resource: "imageupdateautomations"}
	GVRFluxImageUpdateAutomationV1Beta1 = schema.GroupVersionResource{
		Group: "image.toolkit.fluxcd.io", Version: "v1beta1", Resource: "imageupdateautomations"}
	FluxImageUpdateAutomationGVRs = []schema.GroupVersionResource{
		GVRFluxImageUpdateAutomationV1, GVRFluxImageUpdateAutomationV1Beta2, GVRFluxImageUpdateAutomationV1Beta1}

	// ---------------------------------------------------------------
	// Distributed CSI & Datastore operators (distributed-csi-lock-guard,
	// datastore-wedge-guard).
	// ---------------------------------------------------------------
	GVRLonghornVolume = schema.GroupVersionResource{
		Group: "longhorn.io", Version: "v1beta2", Resource: "volumes"}
	GVRStrimziKafka = schema.GroupVersionResource{
		Group: "kafka.strimzi.io", Version: "v1beta2", Resource: "kafkas"}
	GVRStrimziKafkaConnector = schema.GroupVersionResource{
		Group: "kafka.strimzi.io", Version: "v1beta2", Resource: "kafkaconnectors"}
	GVRStrimziKafkaRebalance = schema.GroupVersionResource{
		Group: "kafka.strimzi.io", Version: "v1beta2", Resource: "kafkarebalances"}

	// ---------------------------------------------------------------
	// Wave 14B.1: InferencePool EPP, Argo Workflow, Ray, Spark, Flink.
	// ---------------------------------------------------------------
	GVRInferencePoolV1 = schema.GroupVersionResource{
		Group: "inference.networking.x-k8s.io", Version: "v1", Resource: "inferencepools"}
	GVRInferencePoolV1Alpha2 = schema.GroupVersionResource{
		Group: "inference.networking.x-k8s.io", Version: "v1alpha2", Resource: "inferencepools"}
	InferencePoolGVRs = []schema.GroupVersionResource{
		GVRInferencePoolV1, GVRInferencePoolV1Alpha2}

	GVRArgoWorkflow = schema.GroupVersionResource{
		Group: "argoproj.io", Version: "v1alpha1", Resource: "workflows"}
	GVRRayService = schema.GroupVersionResource{
		Group: "ray.io", Version: "v1", Resource: "rayservices"}
	GVRSparkApplication = schema.GroupVersionResource{
		Group: "sparkoperator.k8s.io", Version: "v1beta2", Resource: "sparkapplications"}
	GVRFlinkDeployment = schema.GroupVersionResource{
		Group: "flink.apache.org", Version: "v1beta1", Resource: "flinkdeployments"}
	GVRVerticalPodAutoscaler = schema.GroupVersionResource{
		Group: "autoscaling.k8s.io", Version: "v1", Resource: "verticalpodautoscalers"}

	// ---------------------------------------------------------------
	// Wave 20 P0 & GitOps: CNPG-I Barman Cloud ObjectStore + KRO RGD.
	// ---------------------------------------------------------------
	GVRBarmanObjectStore = schema.GroupVersionResource{
		Group: "barmancloud.cnpg.io", Version: "v1", Resource: "objectstores"}
	GVRKRORGDV1 = schema.GroupVersionResource{
		Group: "kro.run", Version: "v1", Resource: "resourcegraphdefinitions"}
	GVRKRORGD = schema.GroupVersionResource{
		Group: "kro.run", Version: "v1alpha1", Resource: "resourcegraphdefinitions"}
	// KRORGDGVRs is the probe order: GA v1 first, then v1alpha1 fallback.
	KRORGDGVRs = []schema.GroupVersionResource{GVRKRORGDV1, GVRKRORGD}
)
