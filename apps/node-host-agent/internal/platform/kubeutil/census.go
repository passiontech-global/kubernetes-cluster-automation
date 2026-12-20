// census.go — lightweight minimal-projection shared reflector cache for
// Pods, Nodes, and EndpointSlices (OPT-1). Replaces periodic cluster-wide
// paginated LISTs in nethealth and workerhygiene/runtime_udp_stale with a
// single shared watch-maintained projection store safe inside a 512Mi pod.
package kubeutil

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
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

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

const (
	censusListPageLimit       = 500
	censusForbiddenBackoff    = 15 * time.Minute
	censusInitialWait         = 5 * time.Second
	censusMinRetryWait        = 1 * time.Second
	censusMaxRetryWait        = 30 * time.Second
	censusShortWatchThreshold = 5 * time.Second
	censusShortWatchMaxCloses = 3
)

// CensusPod retains only the Pod fields needed for dead-pod IP classification
// and Calico peer readiness checks.
type CensusPod struct {
	Namespace   string
	Name        string
	NodeName    string
	K8sApp      string
	Phase       corev1.PodPhase
	HostNetwork bool
	Deleting    bool
	PodIP       string
	PodIPs      []string
	Ready       bool
	ReadySince  time.Time
}

// CensusNode retains only the Node fields needed for PodCIDR, node IP,
// readiness/role classification, GPU capacity, and Cilium/Calico checks.
type CensusNode struct {
	Name           string
	Addresses      []string
	InternalIPs    []string
	PodCIDR        string
	PodCIDRs       []string
	NodeReady      bool
	Deleting       bool
	Labels         map[string]string
	Annotations    map[string]string
	GPUAllocatable int64
	GPUCapacity    int64
	MIGAllocatable int64
	MIGCapacity    int64
	IsMIG          bool
}

// CensusEndpoint retains only the EndpointSlice endpoint addresses, node name,
// and readiness.
type CensusEndpoint struct {
	Addresses []string
	NodeName  string
	Serving   *bool
	Ready     *bool
}

// CensusService retains only the Service fields needed for local LoadBalancer
// healthCheckNodePort skew detection (Wave 19 #10).
type CensusService struct {
	Namespace             string
	Name                  string
	Type                  corev1.ServiceType
	ExternalTrafficPolicy corev1.ServiceExternalTrafficPolicy
	HealthCheckNodePort   int32
}

// CensusEndpointSlice retains only the EndpointSlice ports and projected endpoints.
type CensusEndpointSlice struct {
	Namespace   string
	Name        string
	ServiceName string
	Ports       []discoveryv1.EndpointPort
	Endpoints   []CensusEndpoint
}

var retainedNodeLabels = []string{
	"liqo.io/type",
	"virtual-kubelet.io/provider",
	"type",
	"node-role.kubernetes.io/control-plane",
	"node-role.kubernetes.io/master",
}

var retainedNodeAnnotations = []string{
	"io.cilium.network.ipv4-health-ip",
	"io.cilium.network.ipv6-health-ip",
	"io.cilium.network.ipv4-cilium-host",
	"io.cilium.network.ipv6-cilium-host",
	"projectcalico.org/IPv4Address",
	"projectcalico.org/WireguardPublicKey",
	"projectcalico.org/IPv4VXLANTunnelAddr",
	"projectcalico.org/IPv4IPIPTunnelAddr",
	nodecond.AnnoCiliumCTFlushUntil,
}

func projectPod(p *corev1.Pod) (string, CensusPod) {
	ips := make([]string, 0, len(p.Status.PodIPs))
	for _, pip := range p.Status.PodIPs {
		if pip.IP != "" {
			ips = append(ips, pip.IP)
		}
	}
	var ready bool
	var readySince time.Time
	for _, cond := range p.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
			ready = true
			readySince = cond.LastTransitionTime.Time
			break
		}
	}
	return p.Namespace + "/" + p.Name, CensusPod{
		Namespace:   p.Namespace,
		Name:        p.Name,
		NodeName:    p.Spec.NodeName,
		K8sApp:      p.Labels["k8s-app"],
		Phase:       p.Status.Phase,
		HostNetwork: p.Spec.HostNetwork,
		Deleting:    p.DeletionTimestamp != nil,
		PodIP:       p.Status.PodIP,
		PodIPs:      ips,
		Ready:       ready,
		ReadySince:  readySince,
	}
}

func projectNode(n *corev1.Node) (string, CensusNode) {
	addrs := make([]string, 0, len(n.Status.Addresses))
	var internalIPs []string
	for _, a := range n.Status.Addresses {
		if a.Address != "" {
			addrs = append(addrs, a.Address)
			if a.Type == corev1.NodeInternalIP {
				internalIPs = append(internalIPs, a.Address)
			}
		}
	}
	var nodeReady bool
	for _, cond := range n.Status.Conditions {
		if cond.Type == corev1.NodeReady && cond.Status == corev1.ConditionTrue {
			nodeReady = true
			break
		}
	}
	var labels map[string]string
	for _, k := range retainedNodeLabels {
		if v, ok := n.Labels[k]; ok {
			if labels == nil {
				labels = make(map[string]string, len(retainedNodeLabels))
			}
			labels[k] = v
		}
	}
	var annos map[string]string
	for _, k := range retainedNodeAnnotations {
		if v := n.Annotations[k]; v != "" {
			if annos == nil {
				annos = make(map[string]string, len(retainedNodeAnnotations))
			}
			annos[k] = v
		}
	}
	var gpuAlloc, gpuCap, migAlloc, migCap int64
	var isMIG bool
	if q, has := n.Status.Allocatable["nvidia.com/gpu"]; has {
		gpuAlloc = q.Value()
	}
	if q, has := n.Status.Capacity["nvidia.com/gpu"]; has {
		gpuCap = q.Value()
	}
	for resName, q := range n.Status.Capacity {
		if strings.HasPrefix(string(resName), "nvidia.com/mig-") && q.Value() > 0 {
			isMIG = true
			migCap += q.Value()
		}
	}
	for resName, q := range n.Status.Allocatable {
		if strings.HasPrefix(string(resName), "nvidia.com/mig-") && q.Value() > 0 {
			isMIG = true
			migAlloc += q.Value()
		}
	}
	return n.Name, CensusNode{
		Name:           n.Name,
		Addresses:      addrs,
		InternalIPs:    internalIPs,
		PodCIDR:        n.Spec.PodCIDR,
		PodCIDRs:       slices.Clone(n.Spec.PodCIDRs),
		NodeReady:      nodeReady,
		Deleting:       n.DeletionTimestamp != nil,
		Labels:         labels,
		Annotations:    annos,
		GPUAllocatable: gpuAlloc,
		GPUCapacity:    gpuCap,
		MIGAllocatable: migAlloc,
		MIGCapacity:    migCap,
		IsMIG:          isMIG,
	}
}

// ProjectNode projects a Kubernetes Node into CensusNode for callers falling
// back to direct list/get queries when Census is nil.
func ProjectNode(n *corev1.Node) CensusNode {
	_, projected := projectNode(n)
	return projected
}

func cloneBoolPtr(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

func projectEndpointSlice(sl *discoveryv1.EndpointSlice) (string, CensusEndpointSlice) {
	ports := make([]discoveryv1.EndpointPort, len(sl.Ports))
	for i, p := range sl.Ports {
		ports[i] = p
		if p.Name != nil {
			s := *p.Name
			ports[i].Name = &s
		}
		if p.Port != nil {
			v := *p.Port
			ports[i].Port = &v
		}
		if p.Protocol != nil {
			pr := *p.Protocol
			ports[i].Protocol = &pr
		}
		if p.AppProtocol != nil {
			ap := *p.AppProtocol
			ports[i].AppProtocol = &ap
		}
	}
	eps := make([]CensusEndpoint, len(sl.Endpoints))
	for i, ep := range sl.Endpoints {
		nodeName := ""
		if ep.NodeName != nil {
			nodeName = *ep.NodeName
		}
		eps[i] = CensusEndpoint{
			Addresses: slices.Clone(ep.Addresses),
			NodeName:  nodeName,
			Serving:   cloneBoolPtr(ep.Conditions.Serving),
			Ready:     cloneBoolPtr(ep.Conditions.Ready),
		}
	}
	return sl.Namespace + "/" + sl.Name, CensusEndpointSlice{
		Namespace:   sl.Namespace,
		Name:        sl.Name,
		ServiceName: sl.Labels[discoveryv1.LabelServiceName],
		Ports:       ports,
		Endpoints:   eps,
	}
}

// ProjectEndpointSlice projects a Kubernetes EndpointSlice into CensusEndpointSlice
// for callers falling back to direct list queries when Census is nil.
func ProjectEndpointSlice(sl *discoveryv1.EndpointSlice) CensusEndpointSlice {
	_, projected := projectEndpointSlice(sl)
	return projected
}

func projectService(svc *corev1.Service) (string, CensusService) {
	return svc.Namespace + "/" + svc.Name, CensusService{
		Namespace:             svc.Namespace,
		Name:                  svc.Name,
		Type:                  svc.Spec.Type,
		ExternalTrafficPolicy: svc.Spec.ExternalTrafficPolicy,
		HealthCheckNodePort:   svc.Spec.HealthCheckNodePort,
	}
}

// ProjectService projects a Kubernetes Service into CensusService for callers
// falling back to direct list queries when Census is nil.
func ProjectService(svc *corev1.Service) CensusService {
	_, projected := projectService(svc)
	return projected
}

type censusStore[T any] struct {
	mu             sync.RWMutex
	items          map[string]T
	cached         []T // immutable CoW snapshot; invalidated on replace/upsert/remove
	synced         bool
	healthy        bool
	forbiddenUntil time.Time
	settledOnce    sync.Once
	settled        chan struct{}
	now            func() time.Time
}

func newCensusStore[T any](now func() time.Time) *censusStore[T] {
	if now == nil {
		now = time.Now
	}
	return &censusStore[T]{
		items:   make(map[string]T),
		settled: make(chan struct{}),
		now:     now,
	}
}

func (s *censusStore[T]) settle() {
	s.settledOnce.Do(func() { close(s.settled) })
}

func (s *censusStore[T]) replace(next map[string]T) {
	s.mu.Lock()
	s.items = next
	s.cached = nil
	s.synced = true
	s.healthy = true
	s.forbiddenUntil = time.Time{}
	s.mu.Unlock()
	s.settle()
}

func (s *censusStore[T]) upsert(key string, val T) {
	s.mu.Lock()
	s.items[key] = val
	s.cached = nil
	s.healthy = true
	s.mu.Unlock()
}

func (s *censusStore[T]) remove(key string) {
	s.mu.Lock()
	if _, ok := s.items[key]; ok {
		delete(s.items, key)
		s.cached = nil
	}
	s.healthy = true
	s.mu.Unlock()
}

func (s *censusStore[T]) markHealthy() {
	s.mu.Lock()
	if s.synced {
		s.healthy = true
	}
	s.mu.Unlock()
}

func (s *censusStore[T]) recordError(err error) {
	now := s.now()
	s.mu.Lock()
	s.healthy = false
	if apierrors.IsForbidden(err) {
		s.forbiddenUntil = now.Add(censusForbiddenBackoff)
	}
	s.mu.Unlock()
	s.settle()
}

func (s *censusStore[T]) isForbiddenBackedOff() (time.Duration, bool) {
	now := s.now()
	s.mu.RLock()
	until := s.forbiddenUntil
	s.mu.RUnlock()
	if !until.IsZero() && now.Before(until) {
		rem := until.Sub(now)
		if rem <= censusForbiddenBackoff {
			return rem, true
		}
	}
	return 0, false
}

func (s *censusStore[T]) snapshot(ctx context.Context, started bool) ([]T, bool) {
	items, ok, _ := s.snapshotWithStatus(ctx, started)
	return items, ok
}

func (s *censusStore[T]) snapshotWithStatus(ctx context.Context, started bool) ([]T, bool, bool) {
	if !started {
		return nil, false, false
	}
	select {
	case <-s.settled:
	default:
		if ctx == nil {
			ctx = context.Background()
		}
		waitCtx, cancel := context.WithTimeout(ctx, censusInitialWait)
		select {
		case <-s.settled:
		case <-waitCtx.Done():
		}
		cancel()
	}
	now := s.now()
	s.mu.RLock()
	forbidden := !s.forbiddenUntil.IsZero() && now.Before(s.forbiddenUntil) && s.forbiddenUntil.Sub(now) <= censusForbiddenBackoff
	if !s.synced || !s.healthy || forbidden {
		s.mu.RUnlock()
		return nil, false, forbidden
	}
	if cached := s.cached; cached != nil {
		s.mu.RUnlock()
		return cached, true, false
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	forbidden = !s.forbiddenUntil.IsZero() && now.Before(s.forbiddenUntil) && s.forbiddenUntil.Sub(now) <= censusForbiddenBackoff
	if !s.synced || !s.healthy || forbidden {
		return nil, false, forbidden
	}
	if s.cached != nil {
		return s.cached, true, false
	}
	snap := make([]T, 0, len(s.items))
	for _, v := range s.items {
		snap = append(snap, v)
	}
	// Clip cap == len so callers appending to the snapshot cannot overwrite the
	// shared backing array.
	snap = snap[:len(snap):len(snap)]
	s.cached = snap
	return snap, true, false
}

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
