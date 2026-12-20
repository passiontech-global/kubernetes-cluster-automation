// shared_census.go — process-wide short-TTL singleflight read cache for
// high-churn periodic module censuses (Pods, Services, EndpointSlices).
//
// Eight periodic modules outside the cluster-health sweep
// (webhookguard/unmeshed + guardstate, certdriftauditor,
// ciliumidentityauditor, evictedpodjanitor, zombiesidecarreaper,
// partitionevictor, pdbdeadlockwatchdog, orphanendpointslicecleaner) all
// poll the same Pods, Services, and EndpointSlices on independent 5m–15m
// tickers. Because their tickers frequently align (especially right after
// controller startup or leader election), each alignment previously triggered
// a burst of redundant cluster-wide LISTs.
//
// SharedCensus coalesces concurrent fills via singleflight and serves cached
// read-only slices for a short TTL (default 20s) from watch cache
// (ResourceVersion="0"). Every mutation site calls InvalidatePods /
// InvalidateServices / InvalidateEndpointSlices after modifying objects,
// and callers keep their live confirmation GETs before mutating any target.
//
// Read-only contract: returned slices and elements are shared across
// callers and MUST NOT be modified in place.
package kube

import (
	"context"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// DefaultSharedCensusTTL is the default freshness window across periodic
// module sweeps (~15–30s balances watch-cache reuse against freshness).
const DefaultSharedCensusTTL = 20 * time.Second

const sharedCensusListTimeout = 30 * time.Second

// SharedCensus caches cluster-wide watch-cache reads (ResourceVersion="0")
// for Pods, Services, and EndpointSlices over a short TTL and coalesces
// concurrent misses via singleflight.
//
// A nil *SharedCensus or a zero-value SharedCensus is valid: nil bypasses
// caching and lists directly; zero-value uses DefaultSharedCensusTTL and
// time.Now.
type SharedCensus struct {
	// TTL bounds how long a successful LIST stays warm. <=0 uses DefaultSharedCensusTTL.
	TTL time.Duration
	// Now overrides time.Now for deterministic expiry tests. Nil uses time.Now.
	Now func() time.Time
	// BaseCtx optionally bounds in-flight singleflight fetches (e.g. manager
	// shutdown context). Nil defaults to context.Background().
	BaseCtx context.Context

	initOnce       sync.Once
	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc

	pods     censusSlot[corev1.Pod]
	services censusSlot[corev1.Service]
	slices   censusSlot[discoveryv1.EndpointSlice]
}

// NewSharedCensus builds a SharedCensus with ttl (defaulting to
// DefaultSharedCensusTTL when ttl <= 0).
func NewSharedCensus(ttl time.Duration) *SharedCensus {
	if ttl <= 0 {
		ttl = DefaultSharedCensusTTL
	}
	return &SharedCensus{TTL: ttl}
}

func (c *SharedCensus) ttl() time.Duration {
	if c != nil && c.TTL > 0 {
		return c.TTL
	}
	return DefaultSharedCensusTTL
}

// EffectiveTTL returns the resolved cache freshness window for c.
func (c *SharedCensus) EffectiveTTL() time.Duration {
	return c.ttl()
}

func (c *SharedCensus) shutdownContext() context.Context {
	if c == nil {
		return nil
	}
	c.initOnce.Do(func() {
		parent := c.BaseCtx
		if parent == nil {
			parent = context.Background()
		}
		c.shutdownCtx, c.shutdownCancel = context.WithCancel(parent)
	})
	return c.shutdownCtx
}

// Close cancels any in-flight singleflight list contexts so manager shutdown
// does not wait for a hung apiserver list. Safe to call on a nil *SharedCensus.
func (c *SharedCensus) Close() {
	if c == nil {
		return
	}
	_ = c.shutdownContext()
	if c.shutdownCancel != nil {
		c.shutdownCancel()
	}
}

func (c *SharedCensus) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

type censusSlot[T any] struct {
	mu        sync.Mutex
	sf        singleflight.Group
	items     []T
	fetchedAt time.Time
	gen       uint64

	// Optional UID tombstone overlay (used by the Pods slot so single-pod
	// deletes hide the dead UID without dropping the cached slice).
	tombstones   map[types.UID]uint64
	tombstoneGen uint64
	viewGen      uint64
	viewSrc      []T
	viewFiltered []T
}

func (s *censusSlot[T]) invalidate() {
	s.mu.Lock()
	s.items = nil
	s.fetchedAt = time.Time{}
	s.gen++
	s.tombstones = nil
	s.tombstoneGen++
	s.viewSrc = nil
	s.viewFiltered = nil
	s.sf.Forget("list")
	s.mu.Unlock()
}

func (s *censusSlot[T]) markDeleted(uids ...types.UID) bool {
	if len(uids) == 0 {
		return true
	}
	for _, uid := range uids {
		if uid == "" {
			// UID-less test fixture: fall back to full invalidation so
			// subsequent reads do not serve a stale deleted object.
			s.invalidate()
			return false
		}
	}
	s.mu.Lock()
	if s.tombstones == nil {
		s.tombstones = make(map[types.UID]uint64, len(uids))
	}
	s.tombstoneGen++
	for _, uid := range uids {
		s.tombstones[uid] = s.tombstoneGen
	}
	s.mu.Unlock()
	return true
}

func (s *censusSlot[T]) get(ctx context.Context, ttl time.Duration, nowFn func() time.Time, fetch func(context.Context) ([]T, error)) ([]T, error) {
	return s.getWithShutdown(ctx, nil, ttl, nowFn, fetch)
}

func (s *censusSlot[T]) getWithShutdown(ctx, shutdownCtx context.Context, ttl time.Duration, nowFn func() time.Time, fetch func(context.Context) ([]T, error)) ([]T, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if shutdownCtx != nil {
		if err := shutdownCtx.Err(); err != nil {
			return nil, err
		}
	}

	s.mu.Lock()
	if s.items != nil {
		if age := nowFn().Sub(s.fetchedAt); age >= 0 && age < ttl {
			items := s.items
			s.mu.Unlock()
			return items, nil
		}
	}
	startGen := s.gen
	startTombstoneGen := s.tombstoneGen
	s.mu.Unlock()

	// DoChan decouples individual waiter cancellation from the shared LIST
	// (preventing one expired caller deadline from failing concurrent waiters)
	// while still letting each caller observe its own ctx.Done() and bounding
	// the shared fetch to shutdownCtx / sharedCensusListTimeout.
	ch := s.sf.DoChan("list", func() (any, error) {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sharedCensusListTimeout)
		defer cancel()
		if shutdownCtx != nil {
			stop := context.AfterFunc(shutdownCtx, cancel)
			defer stop()
		}
		items, err := fetch(fctx)
		if err != nil {
			return nil, err
		}
		if items == nil {
			items = []T{}
		}
		s.mu.Lock()
		// Skip storing if an Invalidate* happened while this LIST was in flight.
		if s.gen == startGen {
			s.items = items
			s.fetchedAt = nowFn()
			s.viewSrc = nil
			s.viewFiltered = nil
			for uid, tGen := range s.tombstones {
				if tGen <= startTombstoneGen {
					delete(s.tombstones, uid)
				}
			}
		}
		s.mu.Unlock()
		return items, nil
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.([]T), nil
	}
}

func (c *SharedCensus) filterPodTombstones(items []corev1.Pod) []corev1.Pod {
	if c == nil {
		return items
	}
	c.pods.mu.Lock()
	defer c.pods.mu.Unlock()
	return c.filterPodTombstonesLocked(items)
}

func (c *SharedCensus) filterPodTombstonesLocked(items []corev1.Pod) []corev1.Pod {
	if len(c.pods.tombstones) == 0 {
		return items
	}
	if c.pods.viewFiltered != nil &&
		c.pods.viewGen == c.pods.tombstoneGen &&
		samePodSliceBacking(c.pods.viewSrc, items) {
		return c.pods.viewFiltered
	}
	out := make([]corev1.Pod, 0, len(items))
	for i := range items {
		if _, dead := c.pods.tombstones[items[i].UID]; !dead {
			out = append(out, items[i])
		}
	}
	c.pods.viewGen = c.pods.tombstoneGen
	c.pods.viewSrc = items
	c.pods.viewFiltered = out
	return out
}

func samePodSliceBacking(a, b []corev1.Pod) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return a != nil && b != nil
	}
	return &a[0] == &b[0]
}

// WarmPods returns the cached Pod slice (minus any UID tombstones) ONLY if c
// is non-nil and already holds a non-expired warm entry. Returns (nil, false)
// when cold or nil so filtered callers can fall back to server-side selectors
// without triggering an unfiltered cluster-wide LIST.
func (c *SharedCensus) WarmPods() ([]corev1.Pod, bool) {
	if c == nil {
		return nil, false
	}
	c.pods.mu.Lock()
	defer c.pods.mu.Unlock()
	if c.pods.items == nil {
		return nil, false
	}
	if age := c.now().Sub(c.pods.fetchedAt); age < 0 || age >= c.ttl() {
		return nil, false
	}
	return c.filterPodTombstonesLocked(c.pods.items), true
}

// Pods returns a cached read-only cluster-wide Pod slice (ResourceVersion="0")
// minus any tombstoned UIDs. Callers must NOT mutate the returned slice or
// its Pod elements in place.
func (c *SharedCensus) Pods(ctx context.Context, cs kubernetes.Interface) ([]corev1.Pod, error) {
	fetch := func(lctx context.Context) ([]corev1.Pod, error) {
		return ListAll(lctx, metav1.ListOptions{
			Limit:           DefaultListPageSize,
			ResourceVersion: "0",
		}, Pods(cs, metav1.NamespaceAll))
	}
	if c == nil {
		return fetch(ctx)
	}
	items, err := c.pods.getWithShutdown(ctx, c.shutdownContext(), c.ttl(), c.now, fetch)
	if err != nil {
		return nil, err
	}
	return c.filterPodTombstones(items), nil
}

// ListPodsOrCensus visits cluster-wide Pods from census when appropriate:
//   - For unfiltered requests (empty FieldSelector and LabelSelector), non-nil
//     census is populated via census.Pods if cold and reused while warm.
//   - For filtered requests (non-empty FieldSelector or LabelSelector), census
//     is reused ONLY when it already holds a warm entry; when cold (or nil),
//     it streams pages via ListEach(ctx, opts, Pods(cs, metav1.NamespaceAll),
//     visit) so the server-side selector is honored without paying an
//     unfiltered cluster-wide LIST.
//
// Callers passing FieldSelector/LabelSelector in opts must still apply
// equivalent filtering inside visit because warm SharedCensus caches
// unfiltered Pods.
func ListPodsOrCensus(ctx context.Context, census *SharedCensus, cs kubernetes.Interface,
	opts metav1.ListOptions, visit func([]corev1.Pod) error) error {
	if census != nil {
		if opts.FieldSelector == "" && opts.LabelSelector == "" {
			items, err := census.Pods(ctx, cs)
			if err != nil {
				return err
			}
			return visit(items)
		}
		if items, warm := census.WarmPods(); warm {
			return visit(items)
		}
	}
	if opts.Limit <= 0 {
		opts.Limit = DefaultListPageSize
	}
	return ListEach(ctx, opts, Pods(cs, metav1.NamespaceAll), visit)
}

// MarkPodDeleted records one or more deleted pod UIDs in the SharedCensus
// tombstone overlay so subsequent Pods() / WarmPods() reads hide them in O(1)
// without dropping the cached Pod slice. Safe to call on a nil *SharedCensus.
// An empty UID triggers InvalidatePods() so UID-less test fixtures stay honest.
func (c *SharedCensus) MarkPodDeleted(uids ...types.UID) {
	if c == nil {
		return
	}
	c.pods.markDeleted(uids...)
}

// WarmServices returns the cached Service slice ONLY if c is non-nil and
// already holds a non-expired warm entry. Returns (nil, false) when cold or
// nil so filtered callers can fall back to server-side selectors without
// triggering an unfiltered cluster-wide LIST.
func (c *SharedCensus) WarmServices() ([]corev1.Service, bool) {
	if c == nil {
		return nil, false
	}
	c.services.mu.Lock()
	defer c.services.mu.Unlock()
	if c.services.items == nil {
		return nil, false
	}
	if age := c.now().Sub(c.services.fetchedAt); age < 0 || age >= c.ttl() {
		return nil, false
	}
	return c.services.items, true
}

// Services returns a cached read-only cluster-wide Service slice (ResourceVersion="0").
// Callers must NOT mutate the returned slice or its Service elements in place.
func (c *SharedCensus) Services(ctx context.Context, cs kubernetes.Interface) ([]corev1.Service, error) {
	fetch := func(lctx context.Context) ([]corev1.Service, error) {
		return ListAll(lctx, metav1.ListOptions{
			Limit:           DefaultListPageSize,
			ResourceVersion: "0",
		}, Services(cs, metav1.NamespaceAll))
	}
	if c == nil {
		return fetch(ctx)
	}
	return c.services.getWithShutdown(ctx, c.shutdownContext(), c.ttl(), c.now, fetch)
}

// ListServicesOrCensus visits cluster-wide Services from census when appropriate:
//   - For unfiltered requests (empty FieldSelector and LabelSelector), non-nil
//     census is populated via census.Services if cold and reused while warm.
//   - For filtered requests (non-empty FieldSelector or LabelSelector), census
//     is reused ONLY when it already holds a warm entry; when cold (or nil),
//     it streams pages via ListEach(ctx, opts, Services(cs, metav1.NamespaceAll),
//     visit) so the server-side selector is honored without paying an
//     unfiltered cluster-wide LIST.
//
// Callers passing FieldSelector/LabelSelector in opts must still apply
// equivalent filtering inside visit because warm SharedCensus caches
// unfiltered Services.
func ListServicesOrCensus(ctx context.Context, census *SharedCensus, cs kubernetes.Interface,
	opts metav1.ListOptions, visit func([]corev1.Service) error) error {
	if census != nil {
		if opts.FieldSelector == "" && opts.LabelSelector == "" {
			items, err := census.Services(ctx, cs)
			if err != nil {
				return err
			}
			return visit(items)
		}
		if items, warm := census.WarmServices(); warm {
			return visit(items)
		}
	}
	if opts.Limit <= 0 {
		opts.Limit = DefaultListPageSize
	}
	return ListEach(ctx, opts, Services(cs, metav1.NamespaceAll), visit)
}

// EndpointSlices returns a cached read-only cluster-wide EndpointSlice slice
// (ResourceVersion="0"). Callers must NOT mutate the returned slice or elements in place.
func (c *SharedCensus) EndpointSlices(ctx context.Context, cs kubernetes.Interface) ([]discoveryv1.EndpointSlice, error) {
	fetch := func(lctx context.Context) ([]discoveryv1.EndpointSlice, error) {
		return ListAll(lctx, metav1.ListOptions{
			Limit:           DefaultListPageSize,
			ResourceVersion: "0",
		}, EndpointSlices(cs, metav1.NamespaceAll))
	}
	if c == nil {
		return fetch(ctx)
	}
	return c.slices.getWithShutdown(ctx, c.shutdownContext(), c.ttl(), c.now, fetch)
}

// InvalidatePods drops any warm Pod cache entry so the next Pods() call re-lists.
// Safe to call on a nil *SharedCensus.
func (c *SharedCensus) InvalidatePods() {
	if c == nil {
		return
	}
	c.pods.invalidate()
}

// InvalidateServices drops any warm Service cache entry so the next Services() call re-lists.
// Safe to call on a nil *SharedCensus.
func (c *SharedCensus) InvalidateServices() {
	if c == nil {
		return
	}
	c.services.invalidate()
}

// InvalidateEndpointSlices drops any warm EndpointSlice cache entry so the next
// EndpointSlices() call re-lists. Safe to call on a nil *SharedCensus.
func (c *SharedCensus) InvalidateEndpointSlices() {
	if c == nil {
		return
	}
	c.slices.invalidate()
}
