// snapshot_index.go — lazy ns/name indexes over the sweep's typed
// workload censuses: point lookups ("the pod's controller workload",
// the ownership joins the linkerd heal walks per violating pod) used
// to linear-scan the whole memoized census slice per call —
// O(census) per lookup, repeated for every offending pod. The index
// builds the ns/name → object map on the FIRST lookup for its census
// and stays for the rest of the sweep, memoized alongside the census
// like the lease/service joins: it drops WITH its census via the
// snapshot's resets list (a mid-sweep invalidation rebuilds both),
// and outside a sweep — empty snapshot per call — it costs one build
// per call, the pre-snapshot semantics of a fresh GET-per-call read.
//
// The returned pointers alias the census structs; snapshot payloads
// are read-only like every other memoized view.
package probefw

import (
	"context"
	"slices"
	"sync"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// censusIndex is one census's lazy ns/name map backed by memo so concurrent
// lookups coalesce on one load without holding any lock across network LISTs
// (M1) and honor caller ctx.Done().
type censusIndex[T any] struct {
	m memo[map[types.NamespacedName]*T]
}

// reset returns the index to its never-built state — the resets-list
// twin of memo.reset; a census invalidation drops the index so the
// next lookup rebuilds from the fresh census.
func (ix *censusIndex[T]) reset() {
	ix.m.reset()
}

// buildNamespacedIndex builds a namespace/name → item pointer map
// over a census slice.
func buildNamespacedIndex[T any, PT interface {
	*T
	metav1.Object
}](items []T) map[types.NamespacedName]*T {

	m := make(map[types.NamespacedName]*T, len(items))
	for i := range items {
		p := PT(&items[i])
		m[types.NamespacedName{
			Namespace: p.GetNamespace(),
			Name:      p.GetName(),
		}] = &items[i]
	}
	return m
}

// lookup returns the named object, building the index from the
// census on first call. The census error propagates (memoized like
// every snapshot read — every later caller in the sweep reads the
// same failure instead of re-LISTing). PT is the census element's
// pointer type — the ObjectMeta accessors hang off that.
func indexLookup[T any, PT interface {
	*T
	metav1.Object
}](ctx context.Context, s *sweepSnapshot, ix *censusIndex[T],
	load func(context.Context) ([]T, error),
	ns, name string) (*T, error) {

	byKey, err := ix.m.get(ctx, func(bool) (map[types.NamespacedName]*T, error) {
		lctx, cancel := s.detachCallerCtx(ctx)
		defer cancel()
		items, err := load(lctx)
		if err != nil {
			return nil, err
		}
		return buildNamespacedIndex[T, PT](items), nil
	})
	if err != nil {
		return nil, err
	}
	return byKey[types.NamespacedName{Namespace: ns, Name: name}], nil
}

// deployment resolves one Deployment from the shared census — the
// snapshot equivalent of Deployments(ns).Get(name): a hit returns the
// listed object, a miss returns nil (callers treat absent the same
// as a NotFound GET). List errors propagate.
func (d *Deps) Deployment(ctx context.Context,
	ns, name string) (*appsv1.Deployment, error) {

	s := sweepSnap(ctx)
	return indexLookup(ctx, s, &s.deploymentsIdx, d.AllDeployments, ns, name)
}

// StatefulSet is Deployment's statefulset twin.
func (d *Deps) StatefulSet(ctx context.Context,
	ns, name string) (*appsv1.StatefulSet, error) {

	s := sweepSnap(ctx)
	return indexLookup(ctx, s, &s.statefulSetsIdx, d.AllStatefulSets, ns, name)
}

// DaemonSet is Deployment's daemonset twin.
func (d *Deps) DaemonSet(ctx context.Context,
	ns, name string) (*appsv1.DaemonSet, error) {

	s := sweepSnap(ctx)
	return indexLookup(ctx, s, &s.daemonSetsIdx, d.AllDaemonSets, ns, name)
}

// ReplicaSet is the metadata-only twin — the ownership join reads
// ObjectMeta only, so the index rides AllReplicaSets'
// ListPartialOrFallback census.
func (d *Deps) ReplicaSet(ctx context.Context,
	ns, name string) (*metav1.PartialObjectMetadata, error) {

	s := sweepSnap(ctx)
	return indexLookup(ctx, s, &s.replicaSetsIdx, d.AllReplicaSets, ns, name)
}

// CronJob is Deployment's cronjob twin.
func (d *Deps) CronJob(ctx context.Context,
	ns, name string) (*batchv1.CronJob, error) {

	s := sweepSnap(ctx)
	return indexLookup(ctx, s, &s.cronJobsIdx, d.AllCronJobs, ns, name)
}

// Job is Deployment's job twin.
func (d *Deps) Job(ctx context.Context, ns, name string) (*batchv1.Job, error) {
	s := sweepSnap(ctx)
	return indexLookup(ctx, s, &s.jobsIdx, d.AllJobs, ns, name)
}

// ServiceAccount resolves one ServiceAccount from the shared census.
func (d *Deps) ServiceAccount(ctx context.Context, ns, name string) (*corev1.ServiceAccount, error) {
	s := sweepSnap(ctx)
	return indexLookup(ctx, s, &s.serviceAccountsIdx, d.AllServiceAccounts, ns, name)
}

// ---------------------------------------------------------------------------
// Pod placement + EndpointSlice service indexes
// ---------------------------------------------------------------------------

// elemSliceSame is the generic twin of podSliceSame for non-pod
// censuses: two slices share one backing array iff their first
// elements alias — the memoized census hands back the same slice
// header every read, so this is the exact "same census" test.
func elemSliceSame[T any](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	return &a[0] == &b[0]
}

// podPlacementIndex lazily indexes the tombstone-FILTERED pod census
// two ways — namespace → pods (PodsIn) and spec.nodeName → pods
// (PodsOnNode) — so repeat lookups in one sweep stop re-scanning the
// whole census per call. It self-validates on every lookup against
// (podTombstoneGen, filtered-census identity): a MarkPodDeleted bump
// or an InvalidatePods refetch changes the key and the next call
// rebuilds, so the index needs no resets-list entry — the same
// identity-keyed laziness podCensusView/podNodeView already use.
// Elements alias the snapshot's pod structs — read-only like every
// other census payload.
type podPlacementIndex struct {
	mu     sync.Mutex
	gen    uint64
	src    []corev1.Pod
	byNS   map[string][]*corev1.Pod
	byNode map[string][]*corev1.Pod
	byKey  map[types.NamespacedName]*corev1.Pod
	built  bool
}

// lookup returns the (byNS, byNode, byKey) triple for pods — the
// filtered census slice AllPods hands out. All three maps are built
// together: they share one pass and one validity key.
func (ix *podPlacementIndex) lookup(ctx context.Context,
	pods []corev1.Pod) (map[string][]*corev1.Pod, map[string][]*corev1.Pod,
	map[types.NamespacedName]*corev1.Pod) {

	gen := kube.PodTombstoneGen(ctx)
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.built && ix.gen == gen && elemSliceSame(ix.src, pods) {
		return ix.byNS, ix.byNode, ix.byKey
	}
	byNS := make(map[string][]*corev1.Pod)
	byNode := make(map[string][]*corev1.Pod)
	byKey := make(map[types.NamespacedName]*corev1.Pod, len(pods))
	for i := range pods {
		p := &pods[i]
		byNS[p.Namespace] = append(byNS[p.Namespace], p)
		byNode[p.Spec.NodeName] = append(byNode[p.Spec.NodeName], p)
		byKey[types.NamespacedName{Namespace: p.Namespace, Name: p.Name}] = p
	}
	ix.gen, ix.src, ix.byNS, ix.byNode, ix.byKey, ix.built =
		gen, pods, byNS, byNode, byKey, true
	return byNS, byNode, byKey
}

// sliceServiceIndex lazily indexes the EndpointSlice census by its
// kubernetes.io/service-name binding (ns + label → slices) — the
// per-service join EndpointSlicesForService resolves without a
// cluster-wide rescan per call. Self-validating on census slice
// identity like podPlacementIndex (a slice delete invalidates the
// memo → new backing array → rebuild), so it needs no resets entry.
type sliceServiceIndex struct {
	mu    sync.Mutex
	src   []discoveryv1.EndpointSlice
	byKey map[types.NamespacedName][]*discoveryv1.EndpointSlice
	built bool
}

func (ix *sliceServiceIndex) lookup(
	slices []discoveryv1.EndpointSlice) map[types.NamespacedName][]*discoveryv1.EndpointSlice {

	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.built && elemSliceSame(ix.src, slices) {
		return ix.byKey
	}
	m := make(map[types.NamespacedName][]*discoveryv1.EndpointSlice)
	for i := range slices {
		s := &slices[i]
		name := s.Labels[discoveryv1.LabelServiceName]
		if name == "" {
			continue
		}
		k := types.NamespacedName{Namespace: s.Namespace, Name: name}
		m[k] = append(m[k], s)
	}
	ix.src, ix.byKey, ix.built = slices, m, true
	return m
}

// serviceNamespaceIndex lazily indexes AllServices by namespace so
// per-namespace Service scans avoid O(STS * allServices) quadratic loops.
// Self-validating on census slice identity like sliceServiceIndex.
type serviceNamespaceIndex struct {
	mu    sync.Mutex
	src   []corev1.Service
	byNS  map[string][]*corev1.Service
	built bool
}

func (ix *serviceNamespaceIndex) lookup(svcs []corev1.Service) map[string][]*corev1.Service {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.built && elemSliceSame(ix.src, svcs) {
		return ix.byNS
	}
	m := make(map[string][]*corev1.Service)
	for i := range svcs {
		s := &svcs[i]
		m[s.Namespace] = append(m[s.Namespace], s)
	}
	ix.src, ix.byNS, ix.built = svcs, m, true
	return m
}

// ServicesByNS returns a cloned slice of Services in namespace ns backed by
// the shared AllServices census, indexed once per sweep in O(1) after first build.
// Elements alias snapshot state — read-only.
func (d *Deps) ServicesByNS(ctx context.Context, ns string) ([]*corev1.Service, error) {
	svcs, err := d.AllServices(ctx)
	if err != nil {
		return nil, err
	}
	return slices.Clone(sweepSnap(ctx).svcNS.lookup(svcs)[ns]), nil
}
