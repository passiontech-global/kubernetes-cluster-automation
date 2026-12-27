// snapshot.go — the per-sweep cluster-state snapshot: lazy, memoized
// cluster-wide LISTs shared by every check inside one run() cycle.
//
// Before this, ~30 of the 41 sweep checks each issued their own
// cluster-wide Pods/Nodes/EndpointSlices/Services/Namespaces LIST —
// ~17 full pod LISTs and ~11 node LISTs per 5-minute cycle — the
// single largest apiserver read load this module produced. The
// sweep is serial and most checks read the same cluster truth, so
// one shared snapshot replaces them all: each resource LISTs at most
// once per run() and every check reads the memoized copy.
//
// The snapshot lives on the sweep's context, not on Deps: run()
// installs a fresh one via WithSweepSnapshot at the top of each
// cycle, so expiry is structural — there is no TTL to tune and no
// cross-cycle staleness possible. Checks invoked outside a sweep
// (unit tests driving check.Run directly, ad-hoc helpers) get an
// empty snapshot per call, which preserves the old "list fresh
// every call" semantics exactly — a test that mutates the fake
// clientset between two Run calls sees the new fixtures.
//
// The ctx each memoized LIST runs under is the ctx WithSweepSnapshot
// captured (or the caller's own ctx outside a sweep) — NEVER the
// per-check ctx passed to AllXxx: each check's Run gets a
// WithTimeout(ctx, PerCheck) child, so a LIST under the first
// caller's ctx could die with that check's deadline and cache a
// context.DeadlineExceeded every later check then reads as a real
// apiserver failure — one slow check poisoning the whole roster.
// The snapshot ctx gets its own bound (snapshotListTimeout) so a
// wedged apiserver read still cannot stall the sweep forever.
//
// Mutation + staleness: a check that deletes a pod or mutates a
// node mid-sweep must invalidate what it changed so later checks
// re-list instead of acting on the pre-mutation view (a stale pod
// would otherwise be evaluated — and possibly re-healed — as if
// still alive; UID-preconditioned deletes make that harmless but
// noisy). InvalidatePods/InvalidateNodes/InvalidateEndpointSlices/
// InvalidateLeases each drop exactly the kind the mutation touched —
// Nodes additionally force the next AllNodes to bypass the
// just-patched informer cache — InvalidateSweep remains the blanket
// for Service/Namespace-level mutations, and its reset list is
// registered once at construction so a NEW census kind cannot be
// forgotten the way the Lease census was (a mid-sweep Lease
// delete/patch used to stay visible to every later check). The
// snapshot is read-only: callers must not mutate returned objects
// in place (several checks sort/filter — sort a copy).
//
// The per-kind readers live in sibling files grouped by census
// family — snapshot_pods.go, snapshot_nodes.go,
// snapshot_workloads.go, snapshot_cluster.go, snapshot_crds.go —
// this file keeps the shared memo[T] primitive, its ctx plumbing,
// and the Invalidate* write-side API.
package probefw

import (
	"context"
	"sync"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	nodev1 "k8s.io/api/node/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	schedulingv1 "k8s.io/api/scheduling/v1"
	storagev1 "k8s.io/api/storage/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

// snapshotListTimeout bounds one memoized LIST below the sweep ctx —
// a dedicated snapshot deadline, deliberately NOT any single check's
// PerCheck ctx (an expiring per-check ctx would cache its
// DeadlineExceeded and fail every later check in the cycle). Sized
// at the default PerCheck budget: a cluster-wide read slower than
// that is a real apiserver problem and caches as a legitimate shared
// failure, not a poisoned one.
const snapshotListTimeout = 2 * time.Minute

// snapshotListOpts is the ListOptions every census read shares.
// ResourceVersion "0" routes the LIST to the apiserver's in-memory
// watch cache: ONE response for the whole census instead of
// HealthListPageSize-bounded pages — under kube-apiserver-on-Kine
// each page was a separate SQL round-trip against the datastore
// (the paged-read amplification the snapshot exists to kill), and a
// paged read can also straddle writes (page N and page N+1 served
// at different resourceVersions), which a census must never do —
// the cache answers the whole list at one version. pageOpts strips
// the Limit companion on the wire; it stays in the literal so the
// page bound is still documented for the day the RV changes.
func snapshotListOpts() metav1.ListOptions {
	return metav1.ListOptions{
		Limit:           HealthListPageSize,
		ResourceVersion: "0",
	}
}

// sweepCtxKey is the context key WithSweepSnapshot installs the
// per-sweep memoizer under. Unexported: the sweep attaches it once
// and Deps methods resolve it, so no other package can inject one.
type sweepCtxKey struct{}

// sweepSnapshot carries one sweep's memoized reads (memo[T] lives in snapshot_memo.go).
// a memo[T]; the derived placement/key joins (NodeZones, PodNodes,
// LeaseIndex, ServiceIndex) are memos of their own so they invalidate
// alongside their census. unstructReads stays a map — the dynamic
// reads are unbounded in kind (gateway-api routes, scylla clusters,
// flux releases, ...), so the same (items, err) pair hangs off a map
// keyed by the comparable GVR struct under one family mutex.
//
// resets is the blanket-invalidation list, bound ONCE at
// construction: InvalidateSweep iterates it so a newly added census
// kind joins the reset set by being declared — it cannot be forgotten
// the way the Lease census was.
type sweepSnapshot struct {
	ctx context.Context

	pods   memo[[]corev1.Pod]
	nodes  memo[[]corev1.Node]
	slices memo[[]discoveryv1.EndpointSlice]
	//nolint:staticcheck // SA1019: shared sweep census for endpoints-hygiene check.
	endpoints         memo[[]corev1.Endpoints]
	services          memo[[]corev1.Service]
	serviceCIDRs      memo[[]networkingv1.ServiceCIDR]
	serviceAccounts   memo[[]corev1.ServiceAccount]
	namespaces        memo[[]corev1.Namespace]
	events            memo[[]corev1.Event]
	pvcs              memo[[]corev1.PersistentVolumeClaim]
	pvs               memo[[]corev1.PersistentVolume]
	statefulSets      memo[[]appsv1.StatefulSet]
	deployments       memo[[]appsv1.Deployment]
	daemonSets        memo[[]appsv1.DaemonSet]
	leases            memo[[]coordinationv1.Lease]
	nodeHealthLeases  memo[[]coordinationv1.Lease]
	nodeHealthReports memo[map[string]kube.NodeHealthReportEntry]
	// Lazy workload censuses — populated only when a check actually
	// asks (the plan's "lazy getters"): ReplicaSets ride the
	// metadata-only path (ObjectMeta is all the ownership joins
	// read), CronJobs/PDBs stay typed because their consumers read
	// spec fields. Declared here so InvalidateSweep drops them with
	// the rest — a mid-sweep workload mutation must not leave a
	// stale census behind for the next check.
	replicaSets      memo[[]metav1.PartialObjectMetadata]
	typedReplicaSets memo[[]appsv1.ReplicaSet]
	cronJobs         memo[[]batchv1.CronJob]
	jobs             memo[[]batchv1.Job]
	pdbs             memo[[]policyv1.PodDisruptionBudget]
	// Webhook configurations — cluster-scoped admission objects the
	// apiserver-reachability heal reads to map webhook backends onto
	// dark nodes; memoized so N checks pay one LIST pair per sweep.
	validatingWebhooks memo[[]admissionv1.ValidatingWebhookConfiguration]
	mutatingWebhooks   memo[[]admissionv1.MutatingWebhookConfiguration]
	// Lazy cluster/networking/RBAC/storage/quota censuses — populated
	// only when a check asks, one watch-cache LIST per sweep.
	ingresses            memo[[]networkingv1.Ingress]
	ingressClasses       memo[[]networkingv1.IngressClass]
	storageClasses       memo[[]storagev1.StorageClass]
	networkPolicies      memo[[]networkingv1.NetworkPolicy]
	clusterRoleBindings  memo[[]rbacv1.ClusterRoleBinding]
	roleBindings         memo[[]rbacv1.RoleBinding]
	resourceQuotas       memo[[]corev1.ResourceQuota]
	hpas                 memo[[]autoscalingv2.HorizontalPodAutoscaler]
	controllerRevisions  memo[[]appsv1.ControllerRevision]
	limitRanges          memo[[]corev1.LimitRange]
	priorityClasses      memo[[]schedulingv1.PriorityClass]
	runtimeClasses       memo[[]nodev1.RuntimeClass]
	csiNodes             memo[[]storagev1.CSINode]
	csiDrivers           memo[[]storagev1.CSIDriver]
	csiStorageCapacities memo[[]storagev1.CSIStorageCapacity]
	volumeAttachments    memo[[]storagev1.VolumeAttachment]
	secretMeta           memo[[]metav1.PartialObjectMetadata]
	configMapMeta        memo[[]metav1.PartialObjectMetadata]
	helmSecretMeta       memo[[]corev1.Secret]
	crds                 memo[[]apiextensionsv1.CustomResourceDefinition]

	// Derived joins — memoized like the censuses: the derived error
	// is the census's own, and each drops WITH its census (a join
	// built from the pre-mutation view is the same stale read in
	// map form).
	nodeZones memo[map[string]string]
	podNodes  memo[podNodeIndex]
	// nodeByName is the O(1) name → *Node join over the shared node
	// census — the sweep-scoped lookup heal's local-remediation
	// yield resolves pod.Spec.NodeName through instead of a live
	// Nodes().Get per heal. Values point into the memoized census
	// slice (read-only contract, same as every census consumer).
	nodeByName   memo[map[string]*corev1.Node]
	leaseIndex   memo[map[types.NamespacedName]*coordinationv1.Lease]
	serviceIndex memo[map[types.NamespacedName]*corev1.Service]

	// Lazy ns/name indexes over the workload censuses — see
	// snapshot_index.go. Built on the FIRST by-key lookup (not on
	// census load: checks that never resolve a single workload pay
	// nothing) and dropped WITH their census via the same resets
	// list, so an invalidation can never leave a stale index behind.
	deploymentsIdx     censusIndex[appsv1.Deployment]
	statefulSetsIdx    censusIndex[appsv1.StatefulSet]
	daemonSetsIdx      censusIndex[appsv1.DaemonSet]
	replicaSetsIdx     censusIndex[metav1.PartialObjectMetadata]
	cronJobsIdx        censusIndex[batchv1.CronJob]
	jobsIdx            censusIndex[batchv1.Job]
	serviceAccountsIdx censusIndex[corev1.ServiceAccount]

	// podPlacement/sliceSvc are the content indexes over the pod
	// and EndpointSlice censuses (PodsIn/PodsOnNode/
	// EndpointSlicesForService) — see snapshot_index.go. Unlike the
	// censusIndex family they self-validate on (tombstone gen,
	// census slice identity) per call, so they join NO resets list:
	// an invalidated or tombstone-bumped census changes the key and
	// the next lookup rebuilds on its own.
	podPlacement podPlacementIndex
	sliceSvc     sliceServiceIndex
	svcNS        serviceNamespaceIndex

	// AllUnstructured memoizes per GVR instead of per field — see
	// the type comment above. Each entry is a full memo[T] so one
	// GVR's LIST serializes on ITS OWN lock: the parallel check
	// workers that fan out across different CRDs no longer queue
	// behind a single family mutex (and InvalidateSweep resets each
	// memo in place — a reader holding an entry pointer can never
	// observe a map swap mid-read).
	muUnstructs   sync.Mutex
	unstructReads map[schema.GroupVersionResource]*memo[[]unstructured.Unstructured]

	// Per-object ConfigMap / Secret GET memos keyed by NamespacedName so
	// multiple drift checks reading the same ConfigMap or Secret in one
	// sweep pay a single apiserver GET (without cluster-wide Secret LISTs).
	muConfigMaps sync.Mutex
	configMaps   map[types.NamespacedName]*memo[*corev1.ConfigMap]
	muSecrets    sync.Mutex
	secrets      map[types.NamespacedName]*memo[*corev1.Secret]

	// derived caches check-family-specific derived views (e.g. shared
	// PodSpec workload-ref indexes) keyed by caller-private comparable keys;
	// dropped on InvalidateSweep and verified by VerifySweepSnapshotUnmutated.
	derivedMu sync.Mutex
	derived   map[any]*memo[any]

	// podView caches the two tombstone-filtered pod views — the
	// AllPods filtered census and the PodNodes placement map —
	// keyed by (view-source identity, overlay podTombstoneGen).
	// Between MarkPodDeleted bumps every check shares the ONE
	// filtered slice/map instead of re-copying the census and
	// re-walking the placement join per call (the 25–30x pod-list
	// copies a heal-heavy sweep used to pay); a bump or a census
	// invalidation rebuilds exactly once. podViewMu guards the
	// trio — the check workers read concurrently.
	podViewMu       sync.Mutex
	podViewGen      uint64
	podViewSrc      []corev1.Pod
	podFiltered     []corev1.Pod
	podNodesView    map[string]string
	podNodesViewGen uint64
	podNodesViewSrc []corev1.Pod

	pvcViewMu   sync.Mutex
	pvcViewGen  uint64
	pvcViewSrc  []corev1.PersistentVolumeClaim
	pvcFiltered []corev1.PersistentVolumeClaim

	// promQueries dedupes identical instant PromQL strings inside
	// one sweep — several checks issue the same vector (kube-state
	// series, linkerd metrics) and each used to pay a full
	// Prometheus round-trip (~75 queries/cycle measured). Successes
	// memoize for the sweep (getLive); FAILURES deliberately do
	// not — a transient Prometheus error must not replay to every
	// later identical query (the old get+reset pair raced a sibling
	// read between unlock and reset). The map is NOT in resets —
	// Prometheus data lags apiserver mutations by a scrape interval
	// anyway, so mid-sweep invalidation would buy nothing but a
	// second round-trip.
	promMu      sync.Mutex
	promQueries map[string]*memo[[]promq.Sample]
	obsTarget   memo[obsTargetMemo]
	promBackend memo[promq.BackendKind]
	// promFails/promOpen are the per-sweep Prometheus circuit
	// breaker: promCircuitThreshold consecutive transport-level
	// failures (dial/TLS/timeout — promq.TransportError, never a
	// server-side answer) open the circuit for the rest of the
	// sweep so ~40 Prom-backed checks stop each paying a dial
	// timeout against a dead endpoint. promOpen is sticky — a
	// sweep that proved Prometheus unreachable does not re-probe
	// it; the next sweep gets a fresh snapshot and tries again.
	promFails int
	promOpen  bool

	// nowFn is the sweep's fetch-stamp clock — Deps.Now when the
	// snapshot was built with Deps, time.Now otherwise. Declared
	// memos are armed in newSweepSnapshot; lazily-created memos
	// (unstruct reads, prom dedup) copy it at creation.
	nowFn func() time.Time

	// verdict is the sweep-local maintenance mutex Verdict so
	// maintSnapshot (frozen sweep censuses) never writes into the
	// process-global shared.Deps.Maintenance.
	verdict maintenance.Verdict

	// memos and resets hold every registered census/index member bound ONCE
	// at construction: InvalidateSweep resets both, and verifyUnmutated
	// walks memos so new census fields can never drift between invalidation
	// and fingerprint verification.
	memos    []memoMember
	resets   []func()
	flightWG sync.WaitGroup
}

// detachCallerCtx returns a context preserving caller's sweep values (snapshot,
// overlay) while detaching caller's PerCheck cancellation when inside a sweep,
// so a single check's deadline cannot poison derived joins (PodNodes/NodeZones).
func (s *sweepSnapshot) detachCallerCtx(caller context.Context) (context.Context, context.CancelFunc) {
	if s.ctx == nil {
		return context.WithTimeout(caller, snapshotListTimeout)
	}
	lctx, cancel := context.WithTimeout(context.WithoutCancel(caller), snapshotListTimeout)
	stop := context.AfterFunc(s.ctx, cancel)
	return lctx, func() {
		stop()
		cancel()
	}
}

// newSweepSnapshot builds an empty snapshot and binds its blanket
// reset and verify lists — every memo declared on the struct joins memos
// at construction so InvalidateSweep and VerifySweepSnapshotUnmutated can
// never drift behind the field set.
func newSweepSnapshot(ctx context.Context, nowFn func() time.Time) *sweepSnapshot {
	if nowFn == nil {
		nowFn = time.Now
	}
	s := &sweepSnapshot{ctx: ctx, nowFn: nowFn}
	s.memos = []memoMember{
		&s.pods, &s.nodes, &s.slices, &s.endpoints,
		&s.services, &s.serviceCIDRs, &s.serviceAccounts, &s.namespaces, &s.events,
		&s.pvcs, &s.pvs, &s.statefulSets, &s.deployments,
		&s.daemonSets, &s.leases, &s.nodeHealthLeases, &s.nodeHealthReports,
		&s.replicaSets, &s.typedReplicaSets, &s.cronJobs, &s.jobs, &s.pdbs,
		&s.validatingWebhooks, &s.mutatingWebhooks,
		&s.ingresses, &s.ingressClasses, &s.storageClasses,
		&s.networkPolicies, &s.clusterRoleBindings, &s.roleBindings,
		&s.resourceQuotas,
		&s.hpas, &s.controllerRevisions, &s.limitRanges,
		&s.priorityClasses, &s.runtimeClasses,
		&s.csiNodes, &s.csiDrivers, &s.csiStorageCapacities, &s.volumeAttachments,
		&s.secretMeta, &s.configMapMeta, &s.helmSecretMeta, &s.crds,
		&s.nodeZones, &s.podNodes, &s.nodeByName,
		&s.leaseIndex, &s.serviceIndex,
	}
	for _, mm := range s.memos {
		mm.setNow(nowFn)
		mm.setWG(&s.flightWG)
	}
	// obsTarget and promBackend persist across InvalidateSweep: apiserver
	// mutations do not change which Prometheus backend is in use, so keep
	// their detection memoized for the whole sweep while still arming nowFn.
	s.obsTarget.setNow(nowFn)
	s.obsTarget.setWG(&s.flightWG)
	s.promBackend.setNow(nowFn)
	s.promBackend.setWG(&s.flightWG)
	s.resets = []func(){
		s.deploymentsIdx.reset, s.statefulSetsIdx.reset,
		s.daemonSetsIdx.reset, s.replicaSetsIdx.reset,
		s.cronJobsIdx.reset, s.jobsIdx.reset,
		s.serviceAccountsIdx.reset,
		s.resetUnstructs,
		s.resetConfigMaps,
		s.resetSecrets,
		s.resetDerived,
	}
	return s
}

// resetUnstructs drops every per-GVR dynamic memo — the unstructured
// twin of the typed resets. Entries reset IN PLACE (never map-swap):
// a worker mid-Load on one GVR finishes its read, then the reset
// clears it so the NEXT reader re-lists — identical semantics to the
// typed memos' reset().
func (s *sweepSnapshot) resetUnstructs() {
	s.muUnstructs.Lock()
	if len(s.unstructReads) == 0 {
		s.muUnstructs.Unlock()
		return
	}
	memos := make([]*memo[[]unstructured.Unstructured], 0, len(s.unstructReads))
	for _, m := range s.unstructReads {
		memos = append(memos, m)
	}
	s.muUnstructs.Unlock()
	for _, m := range memos {
		m.reset()
	}
}

// resetUnstructGVR drops a single GVR's dynamic memo in place without
// invalidating unrelated CR censuses held by concurrent workers.
func (s *sweepSnapshot) resetUnstructGVR(gvr schema.GroupVersionResource) {
	s.muUnstructs.Lock()
	m := s.unstructReads[gvr]
	s.muUnstructs.Unlock()
	if m != nil {
		m.reset()
	}
}

func (s *sweepSnapshot) configMapMemo(key types.NamespacedName) *memo[*corev1.ConfigMap] {
	s.muConfigMaps.Lock()
	defer s.muConfigMaps.Unlock()
	if s.configMaps == nil {
		s.configMaps = map[types.NamespacedName]*memo[*corev1.ConfigMap]{}
	}
	m, ok := s.configMaps[key]
	if !ok {
		m = &memo[*corev1.ConfigMap]{now: s.nowFn, wg: &s.flightWG}
		s.configMaps[key] = m
	}
	return m
}

func (s *sweepSnapshot) secretMemo(key types.NamespacedName) *memo[*corev1.Secret] {
	s.muSecrets.Lock()
	defer s.muSecrets.Unlock()
	if s.secrets == nil {
		s.secrets = map[types.NamespacedName]*memo[*corev1.Secret]{}
	}
	m, ok := s.secrets[key]
	if !ok {
		m = &memo[*corev1.Secret]{now: s.nowFn, wg: &s.flightWG}
		s.secrets[key] = m
	}
	return m
}

func (s *sweepSnapshot) resetConfigMaps() {
	s.muConfigMaps.Lock()
	if len(s.configMaps) == 0 {
		s.muConfigMaps.Unlock()
		return
	}
	memos := make([]*memo[*corev1.ConfigMap], 0, len(s.configMaps))
	for _, m := range s.configMaps {
		memos = append(memos, m)
	}
	s.muConfigMaps.Unlock()
	for _, m := range memos {
		m.reset()
	}
}

func (s *sweepSnapshot) resetSecrets() {
	s.muSecrets.Lock()
	if len(s.secrets) == 0 {
		s.muSecrets.Unlock()
		return
	}
	memos := make([]*memo[*corev1.Secret], 0, len(s.secrets))
	for _, m := range s.secrets {
		memos = append(memos, m)
	}
	s.muSecrets.Unlock()
	for _, m := range memos {
		m.reset()
	}
}

// WithSweepSnapshot installs a fresh, empty snapshot on ctx — the
// sweep-root calls it once per run() so the whole check roster
// shares the cycle's cluster reads. The snapshot captures ctx as its
// LIST context: the sweep parent outlives every per-check PerCheck
// child, so one check's expired deadline can no longer poison the
// shared census. Safe to call on a ctx that already carries one (the
// old snapshot is simply replaced).
//
// It also installs the sweep write-overlay (kube.WithSweepOverlay)
// on the same ctx: the census stays read-only and mid-sweep
// annotation patches / pod deletes land as overlay deltas the later
// checks resolve through EffectiveAnno/IsPodDeleted instead of
// mutating the shared objects (the data race the overlay exists to
// remove) or invalidating whole censuses (the re-LIST storm
// MarkPodDeleted replaces).
func WithSweepSnapshot(ctx context.Context, deps ...*Deps) context.Context {
	var nowFn func() time.Time
	if len(deps) > 0 && deps[0] != nil {
		// Close over the Deps pointer, never copy deps[0].Now by
		// value: tests (and any caller) may install/replace the
		// clock AFTER the snapshot is installed, and every memo's
		// fetchedAt stamp must read the CURRENT seam — otherwise
		// a frozen clock set via probetest.FreezeNow is ignored
		// for the whole sweep.
		d := deps[0]
		nowFn = func() time.Time {
			if d.Now != nil {
				return d.Now()
			}
			return time.Now()
		}
	}
	snap := newSweepSnapshot(ctx, nowFn)
	if len(deps) > 0 && deps[0] != nil {
		snap.verdict.NodeReader = deps[0].NodeReader
		if deps[0].Maintenance != nil {
			snap.verdict.FreezeNamespace = deps[0].Maintenance.FreezeNamespace
		}
	}
	ctx = context.WithValue(ctx, sweepCtxKey{}, snap)
	ctx = kube.WithSweepOverlay(ctx)
	// Bind the O(1) node lookup heal's local-remediation yield
	// prefers over a live GET — only when the caller can supply
	// Deps (the production sweep root does; bare test ctxs keep
	// the GET fallback).
	if len(deps) > 0 && deps[0] != nil {
		d := deps[0]
		ctx = kube.WithSweepNodeLookup(ctx,
			func(lctx context.Context, name string) (*corev1.Node, error) {
				idx, err := d.nodeIndex(lctx)
				if err != nil {
					return nil, err
				}
				return idx[name], nil // absent → (nil,nil) = NotFound
			})
	}
	return ctx
}
