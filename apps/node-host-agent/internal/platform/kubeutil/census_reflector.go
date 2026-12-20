// census_reflector.go — ClusterCensus reflector lifecycle, watch-stream
// consumption, API-pressure backoff, and lazy snapshot accessors.
// Split out of census.go.
package kubeutil

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// ClusterCensus maintains shared, minimal-projection reflector stores for
// Pods, Nodes, and EndpointSlices. Each resource reflector starts lazily on
// first access so disabled/unused resource watches never hit the apiserver.
type ClusterCensus struct {
	cs      kubernetes.Interface
	now     func() time.Time
	started atomic.Bool

	ctxMu     sync.Mutex
	daemonCtx context.Context

	podsOnce     sync.Once
	nodesOnce    sync.Once
	slicesOnce   sync.Once
	servicesOnce sync.Once

	pods     *censusStore[CensusPod]
	nodes    *censusStore[CensusNode]
	slices   *censusStore[CensusEndpointSlice]
	services *censusStore[CensusService]

	pressure *APIPressureTracker
}

// SetPressureTracker attaches an APIPressureTracker so reflector backoff waits
// stretch 2x while Kubernetes API stress is detected. Safe before Start.
func (c *ClusterCensus) SetPressureTracker(p *APIPressureTracker) {
	if c == nil {
		return
	}
	c.ctxMu.Lock()
	c.pressure = p
	c.ctxMu.Unlock()
}

func (c *ClusterCensus) pressureTracker() *APIPressureTracker {
	c.ctxMu.Lock()
	p := c.pressure
	c.ctxMu.Unlock()
	return p
}

// NewClusterCensus creates a shared minimal-projection ClusterCensus backed by cs.
func NewClusterCensus(cs kubernetes.Interface, now func() time.Time) *ClusterCensus {
	if now == nil {
		now = time.Now
	}
	return &ClusterCensus{
		cs:       cs,
		now:      now,
		pods:     newCensusStore[CensusPod](now),
		nodes:    newCensusStore[CensusNode](now),
		slices:   newCensusStore[CensusEndpointSlice](now),
		services: newCensusStore[CensusService](now),
	}
}

// Start arms the ClusterCensus with the daemon-lifetime context so individual
// resource reflectors can start lazily on first query until ctx is cancelled.
func (c *ClusterCensus) Start(ctx context.Context) {
	if c == nil || c.cs == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	c.ctxMu.Lock()
	c.daemonCtx = ctx
	c.ctxMu.Unlock()
	c.started.Store(true)
}

func (c *ClusterCensus) runCtx() context.Context {
	c.ctxMu.Lock()
	ctx := c.daemonCtx
	c.ctxMu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (c *ClusterCensus) ensurePodsStarted() {
	c.podsOnce.Do(func() {
		dctx := c.runCtx()
		go runReflectorPressureWith(dctx, c.pods, c.listPods,
			func(ctx context.Context, rv string) (watch.Interface, error) {
				return c.cs.CoreV1().Pods("").Watch(ctx, metav1.ListOptions{
					ResourceVersion:     rv,
					AllowWatchBookmarks: true,
				})
			},
			func(obj runtime.Object) (string, CensusPod, bool) {
				p, ok := obj.(*corev1.Pod)
				if !ok || p == nil {
					return "", CensusPod{}, false
				}
				k, v := projectPod(p)
				return k, v, true
			}, sleepCtx, c.now, c.pressureTracker())
	})
}

func (c *ClusterCensus) ensureNodesStarted() {
	c.nodesOnce.Do(func() {
		dctx := c.runCtx()
		go runReflectorPressureWith(dctx, c.nodes, c.listNodes,
			func(ctx context.Context, rv string) (watch.Interface, error) {
				return c.cs.CoreV1().Nodes().Watch(ctx, metav1.ListOptions{
					ResourceVersion:     rv,
					AllowWatchBookmarks: true,
				})
			},
			func(obj runtime.Object) (string, CensusNode, bool) {
				n, ok := obj.(*corev1.Node)
				if !ok || n == nil {
					return "", CensusNode{}, false
				}
				k, v := projectNode(n)
				return k, v, true
			}, sleepCtx, c.now, c.pressureTracker())
	})
}

func (c *ClusterCensus) ensureSlicesStarted() {
	c.slicesOnce.Do(func() {
		dctx := c.runCtx()
		go runReflectorPressureWith(dctx, c.slices, c.listSlices,
			func(ctx context.Context, rv string) (watch.Interface, error) {
				return c.cs.DiscoveryV1().EndpointSlices("").Watch(ctx, metav1.ListOptions{
					ResourceVersion:     rv,
					AllowWatchBookmarks: true,
				})
			},
			func(obj runtime.Object) (string, CensusEndpointSlice, bool) {
				sl, ok := obj.(*discoveryv1.EndpointSlice)
				if !ok || sl == nil {
					return "", CensusEndpointSlice{}, false
				}
				k, v := projectEndpointSlice(sl)
				return k, v, true
			}, sleepCtx, c.now, c.pressureTracker())
	})
}

func (c *ClusterCensus) ensureServicesStarted() {
	c.servicesOnce.Do(func() {
		dctx := c.runCtx()
		go runReflectorPressureWith(dctx, c.services, c.listServices,
			func(ctx context.Context, rv string) (watch.Interface, error) {
				return c.cs.CoreV1().Services("").Watch(ctx, metav1.ListOptions{
					ResourceVersion:     rv,
					AllowWatchBookmarks: true,
				})
			},
			func(obj runtime.Object) (string, CensusService, bool) {
				svc, ok := obj.(*corev1.Service)
				if !ok || svc == nil {
					return "", CensusService{}, false
				}
				k, v := projectService(svc)
				return k, v, true
			}, sleepCtx, c.now, c.pressureTracker())
	})
}

func (c *ClusterCensus) listPods(ctx context.Context) (map[string]CensusPod, string, error) {
	opts := metav1.ListOptions{ResourceVersion: "0", Limit: censusListPageLimit}
	out := make(map[string]CensusPod)
	var rv string
	for {
		page, err := c.cs.CoreV1().Pods("").List(ctx, opts)
		if err != nil {
			return nil, "", err
		}
		rv = page.ResourceVersion
		for i := range page.Items {
			k, v := projectPod(&page.Items[i])
			out[k] = v
		}
		if page.Continue == "" {
			break
		}
		opts.Continue = page.Continue
		opts.ResourceVersion = ""
	}
	return out, rv, nil
}

func (c *ClusterCensus) listNodes(ctx context.Context) (map[string]CensusNode, string, error) {
	opts := metav1.ListOptions{ResourceVersion: "0", Limit: censusListPageLimit}
	out := make(map[string]CensusNode)
	var rv string
	for {
		page, err := c.cs.CoreV1().Nodes().List(ctx, opts)
		if err != nil {
			return nil, "", err
		}
		rv = page.ResourceVersion
		for i := range page.Items {
			k, v := projectNode(&page.Items[i])
			out[k] = v
		}
		if page.Continue == "" {
			break
		}
		opts.Continue = page.Continue
		opts.ResourceVersion = ""
	}
	return out, rv, nil
}

func (c *ClusterCensus) listSlices(ctx context.Context) (map[string]CensusEndpointSlice, string, error) {
	opts := metav1.ListOptions{ResourceVersion: "0", Limit: censusListPageLimit}
	out := make(map[string]CensusEndpointSlice)
	var rv string
	for {
		page, err := c.cs.DiscoveryV1().EndpointSlices("").List(ctx, opts)
		if err != nil {
			return nil, "", err
		}
		rv = page.ResourceVersion
		for i := range page.Items {
			k, v := projectEndpointSlice(&page.Items[i])
			out[k] = v
		}
		if page.Continue == "" {
			break
		}
		opts.Continue = page.Continue
		opts.ResourceVersion = ""
	}
	return out, rv, nil
}

func (c *ClusterCensus) listServices(ctx context.Context) (map[string]CensusService, string, error) {
	opts := metav1.ListOptions{ResourceVersion: "0", Limit: censusListPageLimit}
	out := make(map[string]CensusService)
	var rv string
	for {
		page, err := c.cs.CoreV1().Services("").List(ctx, opts)
		if err != nil {
			return nil, "", err
		}
		rv = page.ResourceVersion
		for i := range page.Items {
			k, v := projectService(&page.Items[i])
			out[k] = v
		}
		if page.Continue == "" {
			break
		}
		opts.Continue = page.Continue
		opts.ResourceVersion = ""
	}
	return out, rv, nil
}

func runReflectorWith[T any](
	ctx context.Context,
	store *censusStore[T],
	listFn func(context.Context) (map[string]T, string, error),
	watchFn func(context.Context, string) (watch.Interface, error),
	projectFn func(runtime.Object) (string, T, bool),
	sleepFn func(context.Context, time.Duration) bool,
	nowFn func() time.Time,
) {
	runReflectorPressureWith(ctx, store, listFn, watchFn, projectFn, sleepFn, nowFn, nil)
}

func runReflectorPressureWith[T any](
	ctx context.Context,
	store *censusStore[T],
	listFn func(context.Context) (map[string]T, string, error),
	watchFn func(context.Context, string) (watch.Interface, error),
	projectFn func(runtime.Object) (string, T, bool),
	sleepFn func(context.Context, time.Duration) bool,
	nowFn func() time.Time,
	pressure *APIPressureTracker,
) {
	scaleWait := func(d time.Duration) time.Duration {
		if pressure != nil && pressure.UnderPressure(nowFn()) {
			return d * 2
		}
		return d
	}
	retryWait := censusMinRetryWait
	backoffActive := false
	shortCleanCloses := 0
	for {
		if ctx.Err() != nil {
			return
		}
		if rem, backedOff := store.isForbiddenBackedOff(); backedOff {
			if !sleepFn(ctx, rem) {
				return
			}
		}

		items, rv, err := listFn(ctx)
		if err != nil {
			store.recordError(err)
			if rem, backedOff := store.isForbiddenBackedOff(); backedOff {
				if !sleepFn(ctx, rem) {
					return
				}
				continue
			}
			if !sleepFn(ctx, scaleWait(retryWait)) {
				return
			}
			retryWait = min(retryWait*2, censusMaxRetryWait)
			continue
		}

		if !backoffActive {
			retryWait = censusMinRetryWait
		}
		backoffActive = false
		shortCleanCloses = 0
		store.replace(items)

		for {
			if ctx.Err() != nil {
				return
			}
			w, err := watchFn(ctx, rv)
			if err != nil || w == nil {
				if err == nil {
					err = errors.New("watch returned nil interface")
				}
				store.recordError(err)
				if !sleepFn(ctx, scaleWait(retryWait)) {
					return
				}
				retryWait = min(retryWait*2, censusMaxRetryWait)
				if apierrors.IsForbidden(err) || apierrors.IsResourceExpired(err) || apierrors.IsGone(err) {
					backoffActive = true
					break
				}
				continue
			}
			store.markHealthy()
			startedAt := nowFn()
			relist, sawEvent := consumeWatch(ctx, store, w, &rv, projectFn)
			w.Stop()
			if ctx.Err() != nil {
				return
			}
			elapsed := nowFn().Sub(startedAt)
			if relist && elapsed < censusShortWatchThreshold {
				// Repeated watch.Error (e.g. 410 Gone) relists within the short-watch
				// threshold must back off exponentially instead of resetting to 1s and
				// driving a cluster-wide LIST storm from every DaemonSet node.
				wait := retryWait
				retryWait = min(retryWait*2, censusMaxRetryWait)
				backoffActive = true
				if !sleepFn(ctx, scaleWait(wait)) {
					return
				}
				break
			}
			if !relist && !sawEvent && elapsed < censusShortWatchThreshold {
				shortCleanCloses++
				store.recordError(fmt.Errorf("watch closed cleanly with 0 events in %s (%d/%d)",
					elapsed.Round(time.Millisecond), shortCleanCloses, censusShortWatchMaxCloses))
				wait := retryWait
				retryWait = min(retryWait*2, censusMaxRetryWait)
				if shortCleanCloses >= censusShortWatchMaxCloses {
					backoffActive = true
					shortCleanCloses = 0
					relist = true
				}
				if !sleepFn(ctx, scaleWait(wait)) {
					return
				}
				if relist {
					break
				}
				continue
			}
			shortCleanCloses = 0
			backoffActive = false
			retryWait = censusMinRetryWait
			if elapsed < censusMinRetryWait {
				if !sleepFn(ctx, scaleWait(censusMinRetryWait)) {
					return
				}
			}
			if relist {
				break
			}
		}
	}
}

func consumeWatch[T any](
	ctx context.Context,
	store *censusStore[T],
	w watch.Interface,
	rv *string,
	projectFn func(runtime.Object) (string, T, bool),
) (relist, sawEvent bool) {
	ch := w.ResultChan()
	for {
		select {
		case <-ctx.Done():
			return false, sawEvent
		case ev, ok := <-ch:
			if !ok {
				return false, sawEvent
			}
			switch ev.Type {
			case watch.Error:
				if st, ok := ev.Object.(*metav1.Status); ok {
					if st.Code == http.StatusGone {
						return true, sawEvent
					}
					store.recordError(fmt.Errorf("watch status %d: %s", st.Code, st.Message))
				}
				return true, sawEvent
			case watch.Bookmark:
				sawEvent = true
				store.markHealthy()
				if metaObj, ok := ev.Object.(metav1.Object); ok {
					if nextRV := metaObj.GetResourceVersion(); nextRV != "" {
						*rv = nextRV
					}
				}
			case watch.Added, watch.Modified:
				sawEvent = true
				if metaObj, ok := ev.Object.(metav1.Object); ok {
					if nextRV := metaObj.GetResourceVersion(); nextRV != "" {
						*rv = nextRV
					}
				}
				if k, v, ok := projectFn(ev.Object); ok {
					store.upsert(k, v)
				}
			case watch.Deleted:
				sawEvent = true
				if metaObj, ok := ev.Object.(metav1.Object); ok {
					if nextRV := metaObj.GetResourceVersion(); nextRV != "" {
						*rv = nextRV
					}
				}
				if k, _, ok := projectFn(ev.Object); ok {
					store.remove(k)
				}
			}
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	return timex.Sleep(ctx, d) == nil
}

// HasSynced reports whether the ClusterCensus Pods reflector has completed
// its initial list-and-sync and is healthy (not forbidden-backed-off).
func (c *ClusterCensus) HasSynced() bool {
	if c == nil || !c.started.Load() {
		return false
	}
	c.ensurePodsStarted()
	now := c.now()
	c.pods.mu.RLock()
	ok := c.pods.synced && c.pods.healthy &&
		(c.pods.forbiddenUntil.IsZero() || !now.Before(c.pods.forbiddenUntil) || c.pods.forbiddenUntil.Sub(now) > censusForbiddenBackoff)
	c.pods.mu.RUnlock()
	return ok
}

// Pods returns an immutable copy-on-write snapshot of projected Pods and true
// when synced and healthy. Callers MUST NOT mutate the returned slice.
func (c *ClusterCensus) Pods(ctx context.Context) ([]CensusPod, bool) {
	if c == nil || !c.started.Load() {
		return nil, false
	}
	c.ensurePodsStarted()
	return c.pods.snapshot(ctx, true)
}

// Nodes returns an immutable copy-on-write snapshot of projected Nodes and true
// when synced and healthy. Callers MUST NOT mutate the returned slice.
func (c *ClusterCensus) Nodes(ctx context.Context) ([]CensusNode, bool) {
	if c == nil || !c.started.Load() {
		return nil, false
	}
	c.ensureNodesStarted()
	return c.nodes.snapshot(ctx, true)
}

// EndpointSlices returns an immutable copy-on-write snapshot of projected
// EndpointSlices and true when synced and healthy. Callers MUST NOT mutate
// the returned slice.
func (c *ClusterCensus) EndpointSlices(ctx context.Context) ([]CensusEndpointSlice, bool) {
	if c == nil || !c.started.Load() {
		return nil, false
	}
	c.ensureSlicesStarted()
	return c.slices.snapshot(ctx, true)
}

// EndpointSlicesWithStatus returns projected EndpointSlices plus a forbidden
// flag when RBAC denies listing/watching EndpointSlices.
func (c *ClusterCensus) EndpointSlicesWithStatus(ctx context.Context) ([]CensusEndpointSlice, bool, bool) {
	if c == nil || !c.started.Load() {
		return nil, false, false
	}
	c.ensureSlicesStarted()
	return c.slices.snapshotWithStatus(ctx, true)
}

// Services returns an immutable copy-on-write snapshot of projected Services
// and true when synced and healthy. Reflector starts lazily on first call.
func (c *ClusterCensus) Services(ctx context.Context) ([]CensusService, bool) {
	if c == nil || !c.started.Load() {
		return nil, false
	}
	c.ensureServicesStarted()
	return c.services.snapshot(ctx, true)
}

// ServicesWithStatus returns projected Services plus a forbidden flag when
// RBAC denies listing/watching Services.
func (c *ClusterCensus) ServicesWithStatus(ctx context.Context) ([]CensusService, bool, bool) {
	if c == nil || !c.started.Load() {
		return nil, false, false
	}
	c.ensureServicesStarted()
	return c.services.snapshotWithStatus(ctx, true)
}
