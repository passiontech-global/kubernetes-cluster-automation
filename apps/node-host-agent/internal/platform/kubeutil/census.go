// census.go — lightweight minimal-projection shared reflector cache for
// Pods, Nodes, and EndpointSlices (OPT-1). Replaces periodic cluster-wide
// paginated LISTs in nethealth and workerhygiene/runtime_udp_stale with a
// single shared watch-maintained projection store safe inside a 512Mi pod.
package kubeutil

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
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
