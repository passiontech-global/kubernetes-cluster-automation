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
}

func (s *censusSlot[T]) invalidate() {
	s.mu.Lock()
	s.items = nil
	s.fetchedAt = time.Time{}
	s.gen++
	s.sf.Forget("list")
	s.mu.Unlock()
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

// Pods returns a cached read-only cluster-wide Pod slice (ResourceVersion="0").
// Callers must NOT mutate the returned slice or its Pod elements in place.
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
	return c.pods.getWithShutdown(ctx, c.shutdownContext(), c.ttl(), c.now, fetch)
}

// ListPodsOrCensus visits cluster-wide Pods from census when non-nil,
// or streams pages via ListEach(ctx, opts, Pods(cs, metav1.NamespaceAll),
// visit) when census is nil. Callers passing FieldSelector/LabelSelector
// in opts must still apply equivalent filtering inside visit because
// SharedCensus caches unfiltered Pods.
func ListPodsOrCensus(ctx context.Context, census *SharedCensus, cs kubernetes.Interface,
	opts metav1.ListOptions, visit func([]corev1.Pod) error) error {
	if census != nil {
		items, err := census.Pods(ctx, cs)
		if err != nil {
			return err
		}
		return visit(items)
	}
	if opts.Limit <= 0 {
		opts.Limit = DefaultListPageSize
	}
	return ListEach(ctx, opts, Pods(cs, metav1.NamespaceAll), visit)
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
