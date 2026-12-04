// operator_watchdog_targets_inventory.go — the operatorTargets rows of the
// operator-workqueue-watchdog check: every watched operator's
// leader-election Lease, pod selector, stuck window and the CRD
// resources bound to their stall signatures. Split from
// operator_watchdog_targets.go (see its header for the module contract).
package apiserver

import (
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

var operatorTargets = []operatorTarget{
	{
		name:        "cilium-operator",
		leaseNS:     "kube-system",
		leaseNames:  []string{"cilium-operator-resource-lock"},
		podSelector: "io.cilium/app=operator",
		stuckMinAge: ciliumStuckMinAge,
		resources: []opStuckResource{
			// GatewayClass has no top-level status.observedGeneration
			// — the serving controller stamps the reconciled
			// generation inside conditions[type=Accepted] only.
			{gvr: k8smeta.GVRGatewayClass, reason: opReasonStaleGWStatus,
				stuck: gatewayClassStuck, owns: ciliumOwnsGatewayClass},
			{gvr: k8smeta.GVRGateway, reason: opReasonStaleGWStatus,
				stuck: gatewayObjectStuck, owns: ciliumOwnsGatewayObject},
			{gvr: k8smeta.GVRHTTPRoute, reason: opReasonStaleGWStatus,
				stuck: gatewayStatusStuck, owns: ciliumOwnsRouteParent},
			{gvr: k8smeta.GVRGRPCRoute, reason: opReasonStaleGWStatus,
				stuck: gatewayStatusStuck, owns: ciliumOwnsRouteParent},
		},
	},
	{
		name:        "scylla-operator",
		leaseNS:     "scylla-operator",
		leaseNames:  []string{"scylla-operator-lock"},
		podSelector: "app.kubernetes.io/name=scylla-operator",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRScyllaCluster,
			reason: kcmReasonStaleGen, stuck: staleObservedGeneration,
		}},
	},
	{
		name:          "dragonfly-operator",
		leaseNS:       kube.DragonflyOperatorNS,
		leaseNames:    []string{"7898635c.dragonflydb.io"},
		podSelector:   "control-plane=controller-manager",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{{
			// Dragonfly CRD status carries only {isRollingUpdate, phase} —
			// no status.observedGeneration or status.conditions.
			gvr:    k8smeta.GVRDragonfly,
			reason: opReasonNoPhase, stuck: emptyStatusPhase,
		}},
	},
	{
		name:        "helm-controller",
		leaseNS:     "flux-system",
		leaseNames:  []string{"helm-controller-leader-election"},
		podSelector: "app=helm-controller",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRHelmReleaseV2,
			reason: kcmReasonStaleGen, stuck: fluxUnsuspendedStaleGen,
		}},
	},
	{
		name:        "kustomize-controller",
		leaseNS:     "flux-system",
		leaseNames:  []string{"kustomize-controller-leader-election"},
		podSelector: "app=kustomize-controller",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRFluxKustomization,
			reason: kcmReasonStaleGen, stuck: fluxUnsuspendedStaleGen,
		}},
	},
	// operator-watchdog-targets — the ten additional leader-electing operators: every one
	// a controller-runtime leader whose zombie-leader gray failure
	// would wedge a whole slice of the stack (gitops sources, cert
	// issuance, secret sync, autoscaling, stateful operands).
	{
		name:        "source-controller",
		leaseNS:     "flux-system",
		leaseNames:  []string{"source-controller-leader-election"},
		podSelector: "app=source-controller",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{
			{gvr: k8smeta.GVRFluxGitRepository,
				reason: kcmReasonStaleGen, stuck: fluxUnsuspendedStaleGen},
			{gvr: k8smeta.GVRFluxHelmRepository,
				reason: kcmReasonStaleGen, stuck: helmRepoStaleGen},
			{gvr: k8smeta.GVRFluxHelmChart,
				reason: kcmReasonStaleGen, stuck: fluxUnsuspendedStaleGen},
			{gvr: k8smeta.GVRFluxOCIRepository,
				reason: kcmReasonStaleGen, stuck: fluxUnsuspendedStaleGen},
			{gvr: k8smeta.GVRFluxBucket,
				reason: kcmReasonStaleGen, stuck: fluxUnsuspendedStaleGen},
		},
	},
	{
		// flux-operator reconciles FluxInstance, ResourceSet, and
		// ResourceSetInputProvider in flux-system. Runs with optional
		// leader-election lease ("flux-operator", empty holder when
		// replicas:1 / leader-elect disabled), so leaseOptional lets
		// the Running-pod fallback prove liveness.
		name:          "flux-operator",
		leaseNS:       "flux-system",
		leaseNames:    []string{"flux-operator"},
		podSelector:   "app.kubernetes.io/name=flux-operator",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{
			{gvr: k8smeta.GVRFluxInstance,
				reason: kcmReasonStaleGen, stuck: fluxOperatorStaleGen},
			{gvr: k8smeta.GVRFluxResourceSet,
				reason: kcmReasonStaleGen, stuck: fluxOperatorStaleGen},
			{gvr: k8smeta.GVRFluxResourceSetInputProvider,
				reason: kcmReasonStaleGen, stuck: fluxOperatorStaleGen},
		},
	},
	// notification-controller is deliberately absent: its v1beta3
	// Alert/Provider/Receiver are static objects — the API version
	// dropped their reconcilers, so no controller ever writes
	// status.observedGeneration or conditions on them and every
	// stuck signature flags healthy objects forever (the
	// passiontech-k0s-nonprod false-positive incident 2026-11-04).
	// Liveness stays covered by the pod/lease watches elsewhere.
	{
		name: "cert-manager",
		// The cert-manager helm chart elects leaders in kube-system
		// (global.leaderElection.namespace default) — the lease does
		// NOT live in the release namespace.
		leaseNS:    "kube-system",
		leaseNames: []string{"cert-manager-controller"},
		// The chart elects in kube-system but runs its pods in the
		// release namespace — pod lookups must not scan kube-system
		// (operator-watchdog-leases).
		podNS:       "cert-manager",
		podSelector: "app.kubernetes.io/name=cert-manager",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{
			{gvr: k8smeta.GVRCertificate,
				reason: opReasonNoConditions, stuck: noStatusConditions},
			// Certificate reports observedGeneration inside
			// status.conditions[].observedGeneration (no top-level
			// status.observedGeneration in the cert-manager CRD schema).
			{gvr: k8smeta.GVRCertificate,
				reason: kcmReasonStaleGen, stuck: condObservedGenStale},
		},
	},
	{
		name:    "external-secrets",
		leaseNS: "external-secrets",
		// Helm-default lease id — the deployment runs leaderElect:
		// false today (single replica), so the leaseOptional pod
		// fallback carries the liveness proof until HA is switched
		// on. externalsecret-operator-leader-election is the
		// OLM-installed name, not the helm chart's.
		leaseNames:    []string{"external-secrets-controller"},
		podSelector:   "app.kubernetes.io/name=external-secrets",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{
			// ExternalSecret CRD has no observedGeneration (top-level or
			// in conditions) — watch status.conditions presence only.
			{gvr: k8smeta.GVRExternalSecretV1,
				reason: opReasonNoConditions, stuck: noStatusConditions},
			{gvr: k8smeta.GVRExternalSecretV1Beta1,
				reason: opReasonNoConditions, stuck: noStatusConditions},
		},
	},
	{
		name:        "rabbitmq-cluster-operator",
		leaseNS:     "operators",
		leaseNames:  []string{"9c433e27.rabbitmq.com"},
		podSelector: "app.kubernetes.io/name=rabbitmq-cluster-operator",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRRabbitMQCluster,
			reason: kcmReasonStaleGen, stuck: staleObservedGeneration,
		}},
	},
	{
		name:        "keda-operator",
		leaseNS:     "operators",
		leaseNames:  []string{"operator.keda.sh"},
		podSelector: "app=keda-operator",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{
			// ScaledObject CRD has no observedGeneration (top-level or
			// in conditions) — watch status.conditions presence only.
			{gvr: k8smeta.GVRKedaScaledObject,
				reason: opReasonNoConditions, stuck: noStatusConditions},
		},
	},
	{
		name: "argocd-operator",
		// The OLM Subscription sits in argocd-operator-system (see
		// infrastructure/base/operators/argocd-operator.yaml) — OLM
		// places the CSV deployment AND the leader-election lease
		// there, and the manager pods carry the kubebuilder
		// control-plane label, not name=argocd-operator.
		leaseNS:     "argocd-operator-system",
		leaseNames:  []string{"b23f6029.argoproj.io"},
		podSelector: "control-plane=controller-manager",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{
			// ArgoCD CRD has no status.observedGeneration — watch
			// status.phase presence only.
			{gvr: k8smeta.GVRArgoCD,
				reason: opReasonNoPhase, stuck: emptyStatusPhase},
		},
	},
	{
		name:        "kargo-controller",
		leaseNS:     "kargo",
		leaseNames:  []string{"kargo-controller"},
		podSelector: "app.kubernetes.io/name=kargo,app.kubernetes.io/component=controller",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{
			{gvr: k8smeta.GVRKargoStage,
				reason: kcmReasonStaleGen, stuck: staleObservedGeneration},
			{gvr: k8smeta.GVRKargoWarehouse,
				reason: kcmReasonStaleGen, stuck: staleObservedGeneration},
		},
	},
	{
		name:        "everest-operator",
		leaseNS:     "everest-system",
		leaseNames:  []string{"a8916322.percona.com"},
		podSelector: "control-plane=controller-manager",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVREverestDatabaseCluster,
			reason: kcmReasonStaleGen, stuck: staleObservedGeneration,
		}},
	},
	{
		name:        "shipwright-build-controller",
		leaseNS:     "shipwright-build",
		leaseNames:  []string{"shipwright-build-controller"},
		podSelector: "app.kubernetes.io/name=shipwright-build-controller",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRShipwrightBuild,
			reason: kcmReasonStaleGen, stuck: staleObservedGeneration,
		}},
	},

	// ------------------------------------------------------------------
	// operator-workqueue-watchdog — the remaining operators whose stuck queues still gate
	// the self-healing path. Lease ids, namespaces, pod selectors and
	// CRD anchors were verified against the cluster's Flux manifests
	// and upstream kubebuilder scaffolds (medik8s election ids
	// e1f13584/547f6cb6.medik8s.io, fluent 45c4fdd2.fluent.io,
	// shipwright 01a9b2d1.shipwright.io); where upstream can
	// legitimately run without a Lease (single replica or
	// leader-elect patched out) leaseOptional lets the Running-pod
	// fallback carry the liveness proof.
	// ------------------------------------------------------------------
	{
		// flux notification-controller: the v1beta3
		// Alert/Provider/Receiver objects are STATIC user config —
		// the controller reconciles no status into them, so there
		// is no CR signature to watch (the watchdog entry exists so
		// the Lease liveness signal is still covered).
		name:        "notification-controller",
		leaseNS:     "flux-system",
		leaseNames:  []string{"notification-controller-leader-election"},
		podSelector: "app=notification-controller",
		stuckMinAge: operatorStuckMinAge,
	},
	{
		name:        "node-healthcheck-operator",
		leaseNS:     "operators",
		leaseNames:  []string{"e1f13584.medik8s.io"},
		podSelector: "app.kubernetes.io/name=node-healthcheck-operator",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRNodeHealthCheck,
			reason: opReasonNoStatus, stuck: noStatusAtAll,
		}},
	},
	{
		name:        "self-node-remediation-operator",
		leaseNS:     "operators",
		leaseNames:  []string{"547f6cb6.medik8s.io"},
		podSelector: "app.kubernetes.io/name=self-node-remediation-operator",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRSelfNodeRemediation,
			reason: opReasonNoStatus, stuck: noStatusAtAll,
		}},
	},
	{
		// Percona DB operators are installed by the everest
		// dbNamespace (openeverest values dbNamespace.
		// namespaceOverride: everest) — NOT everest-system, which
		// only runs the everest server + DatabaseCluster CRs.
		// Each ships multiple election-id generations across
		// releases, so leaseNames carries every candidate and
		// leaseOptional lets the pod fallback cover a total id
		// rotation (operator-workqueue-watchdog).
		name:          "percona-xtradb-cluster-operator",
		leaseNS:       "everest",
		leaseNames:    []string{"90888d0c.percona.com", "percona-xtradb-cluster-operator-lock"},
		podSelector:   "app.kubernetes.io/name=percona-xtradb-cluster-operator",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRPerconaXtraDBCluster,
			reason: kcmReasonStaleGen, stuck: perconaUnpausedStaleGen,
		}},
	},
	{
		name:          "percona-postgresql-operator",
		leaseNS:       "everest",
		leaseNames:    []string{"pgo-controller-lease", "percona-postgresql-operator-lock"},
		podSelector:   "app.kubernetes.io/name=percona-postgresql-operator",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRPerconaPGCluster,
			reason: kcmReasonStaleGen, stuck: perconaUnpausedStaleGen,
		}},
	},
	{
		name:          "percona-server-mongodb-operator",
		leaseNS:       "everest",
		leaseNames:    []string{"087f5a08.percona.com", "percona-server-mongodb-operator-lock"},
		podSelector:   "app.kubernetes.io/name=percona-server-mongodb-operator",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRPerconaServerMongoDB,
			reason: kcmReasonStaleGen, stuck: perconaUnpausedStaleGen,
		}},
	},
	{
		// fluent-operator (fluent-system): every fluentbit.fluent.io
		// CRD ships an EMPTY status struct — there is no status
		// channel to fingerprint, so the entry exists purely for
		// lease/pod liveness parity with the other operators.
		name:          "fluent-operator",
		leaseNS:       "fluent-system",
		leaseNames:    []string{"fluent-operator-leader-election", "45c4fdd2.fluent.io"},
		podSelector:   "app.kubernetes.io/name=fluent-operator",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
	},
	{
		name:          "tekton-pipelines-controller",
		leaseNS:       "tekton-pipelines",
		leaseNames:    []string{"tekton-pipelines-controller.tkn-leader-election", "tekton-pipelines-controller.pipelinerun.00-of-01"},
		podSelector:   "app.kubernetes.io/component=controller,app.kubernetes.io/part-of=tekton-pipelines",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRTektonPipelineRun,
			reason: opReasonNoConditions, stuck: noStatusConditions,
		}},
	},
	{
		name:          "shipwright-operator",
		leaseNS:       "operators",
		leaseNames:    []string{"01a9b2d1.shipwright.io"},
		podSelector:   "name=shipwright-operator",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRShipwrightOperatorBuild,
			reason: opReasonNoConditions, stuck: noStatusConditions,
		}},
	},
	{
		// rollout-scale-flap — argo-rollouts: the Rollouts controller reconciles
		// argoproj.io/v1alpha1 Rollouts (the cluster runs the official
		// chart in the argo-rollouts namespace — infrastructure/base/
		// helm/helm-releases/argo-rollouts). A stalled observedGeneration
		// is the same wedged-queue signature the other typed operators
		// carry: the analysis-template gate wedged, the canary stuck
		// mid-promotion, or the controller crashed-looping on one CR.
		name:        "argo-rollouts-controller",
		leaseNS:     "argo-rollouts",
		leaseNames:  []string{"argo-rollouts-controller", "rollouts-controller-leader-election"},
		podSelector: "app.kubernetes.io/name=argo-rollouts",
		stuckMinAge: operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRArgoRollout,
			reason: kcmReasonStaleGen, stuck: staleObservedGeneration,
		}},
	},
	{
		// rollout-scale-flap — cloudflare-tunnel-gateway-controller (lexfrei chart,
		// cloudflare-tunnel-system ns — infrastructure/base/helm/
		// helm-releases/cloudflare-tunnel-gateway-controller). The
		// controller owns NO CRD of its own: it reconciles Gateway API
		// objects whose traffic rides its GatewayClass, so the stuck
		// set is the gateway/route kinds filtered to its class by the
		// cftOwns* filters in gateway_targets.go. The chart may or may
		// not leader-elect depending on replica count — leaseOptional
		// lets a live pod prove liveness when no Lease exists
		// (dragonfly-operator's operator-watchdog-leases posture).
		name:          "cloudflare-tunnel-gateway-controller",
		leaseNS:       "cloudflare-tunnel-system",
		leaseNames:    []string{"cloudflare-tunnel-gateway-controller"},
		podSelector:   "app.kubernetes.io/name=cloudflare-tunnel-gateway-controller",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{
			{gvr: k8smeta.GVRGateway, reason: opReasonStaleGWStatus,
				stuck: gatewayObjectStuck, owns: cftOwnsGatewayObject},
			{gvr: k8smeta.GVRHTTPRoute, reason: opReasonStaleGWStatus,
				stuck: gatewayStatusStuck, owns: cftOwnsRouteParent},
			{gvr: k8smeta.GVRGRPCRoute, reason: opReasonStaleGWStatus,
				stuck: gatewayStatusStuck, owns: cftOwnsRouteParent},
		},
	},
	{
		// cloudnative-pg (W20): the CNPG instance operator in
		// cnpg-system — Cluster CRs whose status.observedGeneration
		// lags while the manager lease renews are the same
		// wedged-queue signature the other typed operators carry.
		name:          "cloudnative-pg",
		leaseNS:       "cnpg-system",
		leaseNames:    []string{"cnpg-controller-manager", "cloudnative-pg"},
		podSelector:   "app.kubernetes.io/name=cloudnative-pg",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRCNPGCluster,
			reason: kcmReasonStaleGen, stuck: staleObservedGeneration,
		}},
	},
	{
		// velero (W20): the backup controller in velero — a Backup
		// whose status.phase never lands means the controller never
		// picked the object up (the in-flight backup audit owns the
		// stuck-InProgress class; this row owns never-reconciled).
		name:          "velero",
		leaseNS:       "velero",
		leaseNames:    []string{"velero", "velero-leader-election"},
		podSelector:   "app.kubernetes.io/name=velero",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVVeleroBackup,
			reason: opReasonNoPhase, stuck: emptyStatusPhase,
		}},
	},
	{
		// fence-agents-remediation (W20): the FAR operator in
		// operators — medik8s election ids are per-operator hashes
		// (e1f13584/547f6cb6.medik8s.io for NHC/SNR; v0.8.0 FAR uses
		// cb305759.medik8s.io, legacy c21c06a5.medik8s.io); the pinned
		// lease restores the stale-Lease check and cooldown-annotation
		// heal the pod fallback cannot provide, while leaseOptional
		// still covers a future id rotation. Covers both empty-status
		// CRs (noStatusAtAll) and wedged terminating/nhc-timed-out CRs
		// (farRemediationStuck — 2026-11-27 nonprod datahub-03 incident).
		name:          "fence-agents-remediation-operator",
		leaseNS:       "operators",
		leaseNames:    []string{"cb305759.medik8s.io", "c21c06a5.medik8s.io"},
		podSelector:   "app.kubernetes.io/name=fence-agents-remediation-operator",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{
			{
				gvr:    k8smeta.GVRFenceAgentsRemediation,
				reason: opReasonNoStatus, stuck: noStatusAtAll,
			},
			{
				gvr:    k8smeta.GVRFenceAgentsRemediation,
				reason: opReasonStuckRemediation, stuck: farRemediationStuck,
			},
		},
	},
	{
		// liqo-controller-manager (W20): the Liqo control plane in
		// liqo — ForeignCluster CRs whose status.conditions never
		// land mean the peering controller never reconciled them.
		name:          "liqo-controller-manager",
		leaseNS:       "liqo",
		leaseNames:    []string{"liqo-controller-manager"},
		podSelector:   "app.kubernetes.io/name=liqo-controller-manager",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{{
			gvr:    k8smeta.GVRLiqoForeignCluster,
			reason: opReasonNoConditions, stuck: noStatusConditions,
		}},
	},
	{
		// capi-controller-manager: Cluster API core controller in
		// capi-system — Cluster and Machine CRs with missing
		// conditions or lagging observedGeneration indicate the CAPI
		// reconciler workqueue stalled.
		name:          "capi-controller-manager",
		leaseNS:       "capi-system",
		leaseNames:    []string{"controller-leader-election-capi", "capi-controller-manager"},
		podSelector:   "cluster.x-k8s.io/provider=cluster-api",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{
			{gvr: k8smeta.GVRCAPICluster,
				reason: opReasonNoConditions, stuck: noStatusConditions},
			{gvr: k8smeta.GVRCAPIClusterV1Beta1,
				reason: opReasonNoConditions, stuck: noStatusConditions},
			{gvr: k8smeta.GVRCAPICluster,
				reason: kcmReasonStaleGen, stuck: staleObservedGeneration},
			{gvr: k8smeta.GVRCAPIClusterV1Beta1,
				reason: kcmReasonStaleGen, stuck: staleObservedGeneration},
			{gvr: k8smeta.GVRCAPIMachineV1Beta2,
				reason: opReasonNoConditions, stuck: noStatusConditions},
			{gvr: k8smeta.GVRCAPIMachine,
				reason: opReasonNoConditions, stuck: noStatusConditions},
			{gvr: k8smeta.GVRCAPIMachineV1Beta2,
				reason: kcmReasonStaleGen, stuck: staleObservedGeneration},
			{gvr: k8smeta.GVRCAPIMachine,
				reason: kcmReasonStaleGen, stuck: staleObservedGeneration},
		},
	},
	{
		// k0smotron-controller-manager: k0smotron ControlPlane/Infra
		// controller in k0smotron — K0smotronControlPlane and
		// RemoteMachine CRs stuck without status conditions or with
		// lagging observedGeneration detect wedged k0smotron queues.
		name:          "k0smotron-controller-manager",
		leaseNS:       "k0smotron",
		leaseNames:    []string{"k0smotron-operator-leader", "k0smotron-controller-manager", "controller-leader-election-k0smotron"},
		podSelector:   "control-plane=controller-manager",
		leaseOptional: true,
		stuckMinAge:   operatorStuckMinAge,
		resources: []opStuckResource{
			{gvr: k8smeta.GVRK0smotronControlPlane,
				reason: opReasonNoConditions, stuck: noStatusConditions},
			{gvr: k8smeta.GVRK0smotronControlPlaneV1Beta1,
				reason: opReasonNoConditions, stuck: noConditionsOrReady},
			{gvr: k8smeta.GVRK0smotronControlPlane,
				reason: kcmReasonStaleGen, stuck: staleObservedGeneration},
			{gvr: k8smeta.GVRK0smotronControlPlaneV1Beta1,
				reason: kcmReasonStaleGen, stuck: staleObservedGeneration},
			{gvr: k8smeta.GVRRemoteMachineV1Beta2,
				reason: opReasonNoConditions, stuck: noStatusConditions},
			{gvr: k8smeta.GVRRemoteMachine,
				reason: opReasonNoConditions, stuck: noConditionsOrReady},
			{gvr: k8smeta.GVRRemoteMachineV1Beta2,
				reason: kcmReasonStaleGen, stuck: staleObservedGeneration},
			{gvr: k8smeta.GVRRemoteMachine,
				reason: kcmReasonStaleGen, stuck: staleObservedGeneration},
		},
	},
}
