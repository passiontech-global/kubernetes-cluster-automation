// snapshot_cluster.go — the cluster-scoped census readers of the
// per-sweep snapshot: EndpointSlices, Services, Namespaces, Events
// and Leases, plus the ns/name → object index joins behind the
// Lease/Service single-object lookups (split out of snapshot.go —
// see its header for the memoizer contract).
package probefw

import (
	"context"
	"slices"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	nodev1 "k8s.io/api/node/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	schedulingv1 "k8s.io/api/scheduling/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/helmprune"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// AllEndpointSlices is the discovery twin — the shared census the
// endpoint-desync checks used to each list on their own.
func (d *Deps) AllEndpointSlices(ctx context.Context) ([]discoveryv1.EndpointSlice, error) {
	s := sweepSnap(ctx)
	return s.slices.get(ctx, func(bool) ([]discoveryv1.EndpointSlice, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		if d.Census != nil {
			return d.Census.EndpointSlices(lctx, d.CS)
		}
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.EndpointSlices(d.CS, metav1.NamespaceAll))
	})
}

// EndpointSlicesForService resolves the EndpointSlices bound to one
// Service — the kubernetes.io/service-name label join behind
// Service(ns).Get → slices lookups, index-backed so repeat resolves
// in one sweep don't rescan the census. Slices without the label
// (and DeletionTimestamp-set ones stay INCLUDED — callers filter
// lifecycle themselves, same as the raw census) never match. The
// returned slice is freshly allocated; elements alias the snapshot's
// slice structs — read-only like AllEndpointSlices.
func (d *Deps) EndpointSlicesForService(ctx context.Context,
	ns, name string) ([]*discoveryv1.EndpointSlice, error) {

	eps, err := d.AllEndpointSlices(ctx)
	if err != nil {
		return nil, err
	}
	byKey := sweepSnap(ctx).sliceSvc.lookup(eps)
	return slices.Clone(byKey[types.NamespacedName{
		Namespace: ns, Name: name}]), nil
}

// AllServices is the service twin.
func (d *Deps) AllServices(ctx context.Context) ([]corev1.Service, error) {
	s := sweepSnap(ctx)
	return s.services.get(ctx, func(bool) ([]corev1.Service, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		if d.Census != nil {
			return d.Census.Services(lctx, d.CS)
		}
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.Services(d.CS, metav1.NamespaceAll))
	})
}

// AllEndpoints is the core/v1 Endpoints census memoized once per sweep.
//
//nolint:staticcheck // SA1019: shared sweep census for endpoints-hygiene check.
func (d *Deps) AllEndpoints(ctx context.Context) ([]corev1.Endpoints, error) {
	s := sweepSnap(ctx)
	return s.endpoints.get(ctx, func(bool) ([]corev1.Endpoints, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.Endpoints(d.CS, metav1.NamespaceAll))
	})
}

// AllServiceCIDRs is the networking.k8s.io/v1 ServiceCIDR census memoized once per sweep.
func (d *Deps) AllServiceCIDRs(ctx context.Context) ([]networkingv1.ServiceCIDR, error) {
	s := sweepSnap(ctx)
	return s.serviceCIDRs.get(ctx, func(bool) ([]networkingv1.ServiceCIDR, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			func(pctx context.Context, opts metav1.ListOptions) ([]networkingv1.ServiceCIDR, string, error) {
				page, err := d.CS.NetworkingV1().ServiceCIDRs().List(pctx, opts)
				if err != nil {
					return nil, "", err
				}
				return page.Items, page.GetContinue(), nil
			})
	})
}

// AllServiceAccounts is the ServiceAccount twin — shared across
// imagepull-secret-auditor and sprawl's SA-token history GC so both
// pay one cluster-wide list per sweep.
func (d *Deps) AllServiceAccounts(ctx context.Context) ([]corev1.ServiceAccount, error) {
	s := sweepSnap(ctx)
	return s.serviceAccounts.get(ctx, func(bool) ([]corev1.ServiceAccount, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.ServiceAccounts(d.CS, metav1.NamespaceAll))
	})
}

// AllNamespaces is the namespace twin.
func (d *Deps) AllNamespaces(ctx context.Context) ([]corev1.Namespace, error) {
	s := sweepSnap(ctx)
	return s.namespaces.get(ctx, func(bool) ([]corev1.Namespace, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.Namespaces(d.CS))
	})
}

// AllEvents is the events twin — the cluster-wide event census the
// event-signature checks (scale flapping, restart storms, OOM
// watchers) used to each LIST per check. Events churn constantly and
// are read-only for every check, so the memoized snapshot is both
// safe and the single largest read saving after Pods.
func (d *Deps) AllEvents(ctx context.Context) ([]corev1.Event, error) {
	s := sweepSnap(ctx)
	return s.events.get(ctx, func(bool) ([]corev1.Event, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.Events(d.CS, metav1.NamespaceAll))
	})
}

// EventsWithReason filters the shared event census to one reason —
// the client-side equivalent of an Events List with
// FieldSelector "reason=<reason>" (the apiserver cannot field-select
// reasons on most versions anyway, so the checks filtered client-side
// too). Builds on AllEvents: the LIST is paid once per sweep, only
// the filter re-runs. The returned slice is freshly allocated; the
// elements alias the snapshot's event structs — read-only like every
// snapshot payload.
func (d *Deps) EventsWithReason(ctx context.Context, reason string) ([]corev1.Event, error) {
	events, err := d.AllEvents(ctx)
	if err != nil {
		return nil, err
	}
	var out []corev1.Event
	for i := range events {
		if events[i].Reason == reason {
			out = append(out, events[i])
		}
	}
	return out, nil
}

// AllLeases is the coordination.k8s.io census — the leader-election
// objects ~40 health checks used to GET one-by-one per sweep
// (operator-workqueue ~35 GETs, mesh/kcm watchdogs, lease guards,
// percona quorum). One paged cluster LIST per sweep replaces them
// all; callers find their Lease by namespace+name in the result.
func (d *Deps) AllLeases(ctx context.Context) ([]coordinationv1.Lease, error) {
	s := sweepSnap(ctx)
	return s.leases.get(ctx, func(bool) ([]coordinationv1.Lease, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.Leases(d.CS, metav1.NamespaceAll))
	})
}

// AllNodeHealthReportLeases lists the per-node NodeHealthReport Leases in
// node-ops (LabelSelector passiontech.dev/projection=node-health-report, RV="0"),
// memoized once per sweep so condition consumers and orphan Lease GC share one
// namespaced read (0 API calls if neither runs).
func (d *Deps) AllNodeHealthReportLeases(ctx context.Context) ([]coordinationv1.Lease, error) {
	s := sweepSnap(ctx)
	return s.nodeHealthLeases.get(ctx, func(bool) ([]coordinationv1.Lease, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListNodeHealthReportLeases(lctx, d.CS, nodecond.HealthReportDefaultNamespace)
	})
}

// AllNodeHealthReports returns the memoized per-sweep map of decoded off-node
// NodeHealthReports keyed by node name. API/RBAC errors fail soft (logging
// and returning an empty map with nil error) so callers fall back to
// Node.status.Conditions.
func (d *Deps) AllNodeHealthReports(ctx context.Context) (map[string]kube.NodeHealthReportEntry, error) {
	s := sweepSnap(ctx)
	return s.nodeHealthReports.get(ctx, func(bool) (map[string]kube.NodeHealthReportEntry, error) {
		lctx, cancel := s.detachCallerCtx(ctx)
		defer cancel()
		leases, err := d.AllNodeHealthReportLeases(lctx)
		if err != nil {
			logf.FromContext(lctx).Info("WARN: failed to list NodeHealthReport leases (fail-soft)",
				"namespace", nodecond.HealthReportDefaultNamespace, "error", err)
			return map[string]kube.NodeHealthReportEntry{}, nil
		}
		return kube.ParseNodeHealthReports(lctx, leases), nil
	})
}

// LeasesFetchedAt reports the wall-clock instant the memoized Lease
// census was fetched — the correct "now" for spec.renewTime staleness
// windows. p.Now() at check-run time lags the fetch by however long
// the worker queue delayed this check, which would overstate lease
// staleness (a lease renewed 9m before the fetch reads 11m-stale to a
// check that ran 2m late and gets bounced for nothing). Outside a
// sweep — or before the census loads — it falls back to d.Now(), the
// pre-snapshot semantics.
func (d *Deps) LeasesFetchedAt(ctx context.Context) time.Time {
	s := sweepSnap(ctx)
	if t := s.leases.fetched(); !t.IsZero() {
		return t
	}
	return d.Now()
}

// Lease finds one Lease in the AllLeases census — the snapshot
// equivalent of `Leases(ns).Get(ctx, name)`: a hit returns the
// listed object, a miss returns nil (callers treat absent the same
// as a NotFound GET). The lookup rides the memoized ns/name index —
// the percona quorum check calls it once per cluster CR and a linear
// census walk per call was ~36 full scans per sweep. List errors
// propagate so callers keep their fail-open/closed semantics.
func (d *Deps) Lease(ctx context.Context, ns, name string) (*coordinationv1.Lease, error) {
	s := sweepSnap(ctx)
	idx, err := s.leaseIndex.get(ctx, func(bool) (map[types.NamespacedName]*coordinationv1.Lease, error) {
		lctx, cancel := s.detachCallerCtx(ctx)
		defer cancel()
		leases, err := d.AllLeases(lctx)
		if err != nil {
			return nil, err
		}
		return buildNamespacedIndex(leases), nil
	})
	if err != nil {
		return nil, err
	}
	return idx[types.NamespacedName{Namespace: ns, Name: name}], nil
}

// Service is the AllServices twin of Lease — the ns/name → object
// lookup over the memoized service index for callers that need one
// Service out of the census (a miss returns nil, list errors
// propagate).
func (d *Deps) Service(ctx context.Context, ns, name string) (*corev1.Service, error) {
	s := sweepSnap(ctx)
	idx, err := s.serviceIndex.get(ctx, func(bool) (map[types.NamespacedName]*corev1.Service, error) {
		lctx, cancel := s.detachCallerCtx(ctx)
		defer cancel()
		svcs, err := d.AllServices(lctx)
		if err != nil {
			return nil, err
		}
		return buildNamespacedIndex(svcs), nil
	})
	if err != nil {
		return nil, err
	}
	return idx[types.NamespacedName{Namespace: ns, Name: name}], nil
}

// AllValidatingWebhookConfigurations / AllMutatingWebhookConfigurations
// are the admissionregistration twins — the cluster-scoped webhook
// census the apiserver-reachability heal maps webhook backends onto
// dark nodes through. Cluster-scoped (NamespaceAll-equivalent LIST),
// memoized like every census; elements alias snapshot state —
// read-only.
func (d *Deps) AllValidatingWebhookConfigurations(ctx context.Context) ([]admissionv1.ValidatingWebhookConfiguration, error) {
	s := sweepSnap(ctx)
	return s.validatingWebhooks.get(ctx, func(bool) ([]admissionv1.ValidatingWebhookConfiguration, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.ValidatingWebhookConfigurations(d.CS))
	})
}

func (d *Deps) AllMutatingWebhookConfigurations(ctx context.Context) ([]admissionv1.MutatingWebhookConfiguration, error) {
	s := sweepSnap(ctx)
	return s.mutatingWebhooks.get(ctx, func(bool) ([]admissionv1.MutatingWebhookConfiguration, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.MutatingWebhookConfigurations(d.CS))
	})
}

// AllIngresses is the networking/v1 Ingress census shared across ingress
// retirement and preStop checks. Read-only.
func (d *Deps) AllIngresses(ctx context.Context) ([]networkingv1.Ingress, error) {
	s := sweepSnap(ctx)
	return s.ingresses.get(ctx, func(bool) ([]networkingv1.Ingress, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.Ingresses(d.CS, metav1.NamespaceAll))
	})
}

// AllIngressClasses is the cluster-scoped IngressClass census. Read-only.
func (d *Deps) AllIngressClasses(ctx context.Context) ([]networkingv1.IngressClass, error) {
	s := sweepSnap(ctx)
	return s.ingressClasses.get(ctx, func(bool) ([]networkingv1.IngressClass, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.IngressClasses(d.CS))
	})
}

// AllNetworkPolicies is the networking/v1 NetworkPolicy census shared
// by netpol-egress-lockout-guard and admission-security-guard. Read-only.
func (d *Deps) AllNetworkPolicies(ctx context.Context) ([]networkingv1.NetworkPolicy, error) {
	s := sweepSnap(ctx)
	return s.networkPolicies.get(ctx, func(bool) ([]networkingv1.NetworkPolicy, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.NetworkPolicies(d.CS, metav1.NamespaceAll))
	})
}

// AllClusterRoleBindings is the cluster-scoped RBAC ClusterRoleBinding census. Read-only.
func (d *Deps) AllClusterRoleBindings(ctx context.Context) ([]rbacv1.ClusterRoleBinding, error) {
	s := sweepSnap(ctx)
	return s.clusterRoleBindings.get(ctx, func(bool) ([]rbacv1.ClusterRoleBinding, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.ClusterRoleBindings(d.CS))
	})
}

// AllRoleBindings is the RBAC RoleBinding census across all namespaces. Read-only.
func (d *Deps) AllRoleBindings(ctx context.Context) ([]rbacv1.RoleBinding, error) {
	s := sweepSnap(ctx)
	return s.roleBindings.get(ctx, func(bool) ([]rbacv1.RoleBinding, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.RoleBindings(d.CS, metav1.NamespaceAll))
	})
}

// AllResourceQuotas is the core/v1 ResourceQuota census across all namespaces. Read-only.
func (d *Deps) AllResourceQuotas(ctx context.Context) ([]corev1.ResourceQuota, error) {
	s := sweepSnap(ctx)
	return s.resourceQuotas.get(ctx, func(bool) ([]corev1.ResourceQuota, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.ResourceQuotas(d.CS, metav1.NamespaceAll))
	})
}

// AllLimitRanges is the core/v1 LimitRange census across all namespaces. Read-only.
func (d *Deps) AllLimitRanges(ctx context.Context) ([]corev1.LimitRange, error) {
	s := sweepSnap(ctx)
	return s.limitRanges.get(ctx, func(bool) ([]corev1.LimitRange, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.LimitRanges(d.CS, metav1.NamespaceAll))
	})
}

// AllPriorityClasses is the scheduling.k8s.io/v1 PriorityClass census. Read-only.
func (d *Deps) AllPriorityClasses(ctx context.Context) ([]schedulingv1.PriorityClass, error) {
	s := sweepSnap(ctx)
	return s.priorityClasses.get(ctx, func(bool) ([]schedulingv1.PriorityClass, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			func(pctx context.Context, opts metav1.ListOptions) ([]schedulingv1.PriorityClass, string, error) {
				page, err := d.CS.SchedulingV1().PriorityClasses().List(pctx, opts)
				if err != nil {
					return nil, "", err
				}
				return page.Items, page.GetContinue(), nil
			})
	})
}

// AllRuntimeClasses is the node.k8s.io/v1 RuntimeClass census. Read-only.
func (d *Deps) AllRuntimeClasses(ctx context.Context) ([]nodev1.RuntimeClass, error) {
	s := sweepSnap(ctx)
	return s.runtimeClasses.get(ctx, func(bool) ([]nodev1.RuntimeClass, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			func(pctx context.Context, opts metav1.ListOptions) ([]nodev1.RuntimeClass, string, error) {
				page, err := d.CS.NodeV1().RuntimeClasses().List(pctx, opts)
				if err != nil {
					return nil, "", err
				}
				return page.Items, page.GetContinue(), nil
			})
	})
}

// GetConfigMap returns one ConfigMap memoized per (namespace, name) inside the
// active sweep snapshot so multiple checks sharing a ConfigMap issue one GET.
// Returned objects alias snapshot state — treat as read-only.
func (d *Deps) GetConfigMap(ctx context.Context, ns, name string) (*corev1.ConfigMap, error) {
	s := sweepSnap(ctx)
	return s.configMapMemo(types.NamespacedName{Namespace: ns, Name: name}).get(ctx, func(bool) (*corev1.ConfigMap, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return d.CS.CoreV1().ConfigMaps(ns).Get(lctx, name, metav1.GetOptions{})
	})
}

// GetSecret returns one Secret memoized per (namespace, name) inside the
// active sweep snapshot so multiple checks sharing a Secret issue one GET
// without cluster-wide Secret LISTs. Returned objects alias snapshot state —
// treat as read-only.
func (d *Deps) GetSecret(ctx context.Context, ns, name string) (*corev1.Secret, error) {
	s := sweepSnap(ctx)
	return s.secretMemo(types.NamespacedName{Namespace: ns, Name: name}).get(ctx, func(bool) (*corev1.Secret, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return d.CS.CoreV1().Secrets(ns).Get(lctx, name, metav1.GetOptions{})
	})
}

// AllSecretMeta returns metadata-only Secret headers across all namespaces,
// memoized once per sweep so checks that inspect Secret metadata share one
// PartialObjectMetadata LIST without retaining Secret Data payloads in RAM.
func (d *Deps) AllSecretMeta(ctx context.Context) ([]metav1.PartialObjectMetadata, error) {
	s := sweepSnap(ctx)
	return s.secretMeta.get(ctx, func(bool) ([]metav1.PartialObjectMetadata, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return k8smeta.ListPartialOrFallback(lctx, d.Meta, d.CS, nil,
			corev1.SchemeGroupVersion.WithResource("secrets"),
			metav1.NamespaceAll,
			snapshotListOpts())
	})
}

// AllConfigMapMeta returns metadata-only ConfigMap headers across all namespaces,
// memoized once per sweep so checks that inspect ConfigMap existence share one
// PartialObjectMetadata LIST without retaining ConfigMap Data payloads in RAM.
func (d *Deps) AllConfigMapMeta(ctx context.Context) ([]metav1.PartialObjectMetadata, error) {
	s := sweepSnap(ctx)
	return s.configMapMeta.get(ctx, func(bool) ([]metav1.PartialObjectMetadata, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return k8smeta.ListPartialOrFallback(lctx, d.Meta, d.CS, nil,
			corev1.SchemeGroupVersion.WithResource("configmaps"),
			metav1.NamespaceAll,
			snapshotListOpts())
	})
}

// AllHelmReleaseSecretMeta returns metadata-only Helm release Secrets across
// all namespaces, memoized once per sweep so sprawl/helm_secret_prune and
// k8s_version_skew_api_guard share one metadata read (R12). Read-only.
func (d *Deps) AllHelmReleaseSecretMeta(ctx context.Context) ([]corev1.Secret, error) {
	s := sweepSnap(ctx)
	return s.helmSecretMeta.get(ctx, func(bool) ([]corev1.Secret, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return helmprune.ListHelmSecretsMeta(lctx, d.Meta, d.CS, d.Dyn)
	})
}
