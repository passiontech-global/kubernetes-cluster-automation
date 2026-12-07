// topology.go — 2D k0smotron control-plane topology detection
// (CPHosting x IsK0smotronManagement) with env override, fail-safe
// defaults, and 15m TTL singleflight caching.
package kube

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/crdspec"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CPHostingSelfHosted denotes a cluster whose own control plane
	// runs locally (standard kubeadm/k0s standalone, or the management
	// cluster's own control plane). Fail-safe default on ambiguity.
	CPHostingSelfHosted = "self-hosted"
	// CPHostingHostedK0smotron denotes a child cluster whose Kubernetes
	// control plane is hosted externally by a k0smotron management
	// cluster (no local etcd/apiserver pods/metrics in-cluster).
	CPHostingHostedK0smotron = "hosted-k0smotron"

	// TopologyEnvKey overrides 2D cluster topology auto-detection.
	TopologyEnvKey = "CLUSTER_CP_TOPOLOGY"
	// TopologyModeAuto auto-detects both topology dimensions.
	TopologyModeAuto = "auto"
	// TopologyModeStandalone forces self-hosted, non-management.
	TopologyModeStandalone = "standalone"
	// TopologyModeK0smotronChild forces hosted-k0smotron, non-management.
	TopologyModeK0smotronChild = "k0smotron-child"
	// TopologyModeK0smotronMgmt forces self-hosted + IsK0smotronManagement.
	TopologyModeK0smotronMgmt = "k0smotron-management"

	defaultTopologyTTL      = 15 * time.Minute
	defaultTopologyRetryTTL = 30 * time.Second
	topologyDetectTimeout   = 10 * time.Second

	crdNameK0smotronControlPlanes = "k0smotroncontrolplanes.controlplane.cluster.x-k8s.io"
	crdNameK0smotronClusters      = "clusters.k0smotron.io"

	capiControlPlaneGroup         = "controlplane.cluster.x-k8s.io"
	k0smotronControlPlaneRes      = "k0smotroncontrolplanes"
	k0smotronGroup                = "k0smotron.io"
	k0smotronClusterRes           = "clusters"
	k0sEndpointReconcilerLease    = "k0s-endpoint-reconciler"
	k0sLeaseNamespace             = "kube-node-lease"
	kubeSystemNamespace           = "kube-system"
	endpointSliceMirrorController = "endpointslicemirroring-controller.k8s.io"
)

var gvrK0sClusterConfig = schema.GroupVersionResource{
	Group:    "k0s.k0sproject.io",
	Version:  "v1beta1",
	Resource: "clusterconfigs",
}

// ClusterTopology captures the two independent dimensions of cluster
// control-plane topology: whether this cluster's own CP is hosted by
// k0smotron, and whether this cluster acts as a k0smotron management
// host for child clusters.
type ClusterTopology struct {
	CPHosting             string
	IsK0smotronManagement bool
}

// IsHostedControlPlane reports whether this cluster's control plane is
// hosted externally by k0smotron.
func (t ClusterTopology) IsHostedControlPlane() bool {
	return t.CPHosting == CPHostingHostedK0smotron
}

// TopologyOpts configures cluster topology detection and caching.
type TopologyOpts struct {
	CS         kubernetes.Interface
	Dyn        dynamic.Interface
	NodeReader CachedNodeReader
	// Nodes supplies pre-fetched nodes for one-shot detection paths so
	// callers already holding the sweep node snapshot avoid an extra LIST.
	Nodes     []corev1.Node
	Mode      string
	Now       func() time.Time
	TTL       time.Duration
	RetryTTL  time.Duration
	OnObserve func(ClusterTopology)
}

// TopologyDetector detects and caches ClusterTopology with a 15m TTL
// (30s short retry TTL on transient API errors) and singleflight fills.
type TopologyDetector struct {
	mu        sync.Mutex
	cached    ClusterTopology
	expiresAt time.Time
	opts      TopologyOpts
	sf        singleflight.Group
}

// NewTopologyDetector returns a TTL-cached 2D cluster topology detector.
func NewTopologyDetector(opts TopologyOpts) *TopologyDetector {
	return &TopologyDetector{opts: opts}
}

// TopologyModeFromEnv reads CLUSTER_CP_TOPOLOGY, returning TopologyModeAuto
// (with an envx warning) on unrecognized non-empty values.
func TopologyModeFromEnv() string {
	raw := strings.ToLower(strings.TrimSpace(envx.String(TopologyEnvKey, TopologyModeAuto)))
	return parseTopologyMode(raw)
}

func parseTopologyMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", TopologyModeAuto:
		return TopologyModeAuto
	case TopologyModeStandalone, TopologyModeK0smotronChild, TopologyModeK0smotronMgmt:
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		envx.Warnf("invalid env value — using default",
			"key", TopologyEnvKey, "val", raw, "default", TopologyModeAuto)
		return TopologyModeAuto
	}
}

// Topology returns the cached ClusterTopology or runs detection on miss.
func (d *TopologyDetector) Topology(ctx context.Context) ClusterTopology {
	return d.TopologyWithOpts(ctx, TopologyOpts{})
}

// TopologyWithOpts returns the cached ClusterTopology, merging non-zero
// per-call options for cache-miss fills without mutating detector state.
func (d *TopologyDetector) TopologyWithOpts(ctx context.Context, callOpts TopologyOpts) ClusterTopology {
	if d == nil {
		res, _ := DetectClusterTopology(ctx, callOpts)
		if callOpts.OnObserve != nil {
			callOpts.OnObserve(res)
		}
		return res
	}
	opts := mergeTopologyOpts(d.opts, callOpts)
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	d.mu.Lock()
	if !d.expiresAt.IsZero() && nowFn().Before(d.expiresAt) {
		res := d.cached
		d.mu.Unlock()
		return res
	}
	d.mu.Unlock()

	v, _, _ := d.sf.Do("detect", func() (any, error) {
		d.mu.Lock()
		if !d.expiresAt.IsZero() && nowFn().Before(d.expiresAt) {
			res := d.cached
			d.mu.Unlock()
			return res, nil
		}
		d.mu.Unlock()

		baseCtx := ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		detectCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), topologyDetectTimeout)
		defer cancel()

		res, retry := DetectClusterTopology(detectCtx, opts)
		ttl := opts.TTL
		if ttl <= 0 {
			ttl = defaultTopologyTTL
		}
		if retry {
			retryTTL := opts.RetryTTL
			if retryTTL <= 0 {
				retryTTL = defaultTopologyRetryTTL
			}
			ttl = retryTTL
		}

		d.mu.Lock()
		d.cached = res
		d.expiresAt = nowFn().Add(ttl)
		d.mu.Unlock()

		if opts.OnObserve != nil {
			opts.OnObserve(res)
		}
		return res, nil
	})
	if res, ok := v.(ClusterTopology); ok {
		return res
	}
	return ClusterTopology{CPHosting: CPHostingSelfHosted}
}

func mergeTopologyOpts(base, override TopologyOpts) TopologyOpts {
	out := base
	if out.CS == nil {
		out.CS = override.CS
	}
	if out.Dyn == nil {
		out.Dyn = override.Dyn
	}
	if out.NodeReader == nil {
		out.NodeReader = override.NodeReader
	}
	if len(out.Nodes) == 0 && len(override.Nodes) > 0 {
		out.Nodes = override.Nodes
	}
	if out.Mode == "" {
		out.Mode = override.Mode
	}
	if out.Now == nil {
		out.Now = override.Now
	}
	if out.TTL <= 0 {
		out.TTL = override.TTL
	}
	if out.RetryTTL <= 0 {
		out.RetryTTL = override.RetryTTL
	}
	if out.OnObserve == nil {
		out.OnObserve = override.OnObserve
	}
	return out
}

// DetectClusterTopology evaluates both topology dimensions without cache
// state. The second return value is true when a transient API failure left
// auto-detection incomplete and a shorter retry TTL should be used.
func DetectClusterTopology(ctx context.Context, opts TopologyOpts) (ClusterTopology, bool) {
	mode := opts.Mode
	if mode == "" {
		mode = TopologyModeFromEnv()
	} else {
		mode = parseTopologyMode(mode)
	}
	switch mode {
	case TopologyModeStandalone:
		return ClusterTopology{CPHosting: CPHostingSelfHosted, IsK0smotronManagement: false}, false
	case TopologyModeK0smotronChild:
		return ClusterTopology{CPHosting: CPHostingHostedK0smotron, IsK0smotronManagement: false}, false
	case TopologyModeK0smotronMgmt:
		return ClusterTopology{CPHosting: CPHostingSelfHosted, IsK0smotronManagement: true}, false
	}

	isMgmt, mgmtTransient := detectK0smotronManagement(ctx, opts)
	if isMgmt {
		// Management clusters run their own self-hosted control plane.
		return ClusterTopology{CPHosting: CPHostingSelfHosted, IsK0smotronManagement: true}, false
	}

	nodes, transient, ok := topologyNodes(ctx, opts)
	if !ok {
		return ClusterTopology{CPHosting: CPHostingSelfHosted}, mgmtTransient || transient
	}
	for i := range nodes {
		if IsControlPlane(&nodes[i]) {
			return ClusterTopology{CPHosting: CPHostingSelfHosted}, mgmtTransient
		}
	}

	// Standalone k0s pure controllers also expose zero control-plane Node
	// objects; require positive hosted-CP evidence before classifying as
	// hosted-k0smotron.
	hosted, branchTransient := detectHostedChildEvidence(ctx, opts)
	if hosted {
		return ClusterTopology{CPHosting: CPHostingHostedK0smotron}, mgmtTransient
	}
	return ClusterTopology{CPHosting: CPHostingSelfHosted}, mgmtTransient || branchTransient
}

func detectK0smotronManagement(ctx context.Context, opts TopologyOpts) (bool, bool) {
	transient := false
	if cr, ok := opts.NodeReader.(client.Reader); ok && CRDInformerEnabled() {
		informerConclusive := true
		for _, name := range []string{crdNameK0smotronControlPlanes, crdNameK0smotronClusters} {
			var crd apiextensionsv1.CustomResourceDefinition
			err := cr.Get(ctx, client.ObjectKey{Name: name}, &crd)
			if err == nil {
				return true, false
			}
			if !apierrors.IsNotFound(err) {
				informerConclusive = false
				if !isNonTransientTopologyErr(err) {
					transient = true
				}
			}
		}
		if informerConclusive {
			return false, false
		}
	}

	if opts.CS != nil && opts.CS.Discovery() != nil {
		found, discTransient := discoveryHasK0smotronCRD(opts.CS)
		if found {
			return true, false
		}
		if discTransient {
			transient = true
		}
	}

	if opts.Dyn != nil {
		for _, name := range []string{crdNameK0smotronControlPlanes, crdNameK0smotronClusters} {
			_, err := safeGetUnstructured(ctx, opts.Dyn, crdspec.CustomResourceDefinitionGVR, "", name)
			if err == nil {
				return true, false
			}
			if !isNonTransientTopologyErr(err) {
				transient = true
			}
		}
	}
	return false, transient
}

func discoveryHasK0smotronCRD(cs kubernetes.Interface) (bool, bool) {
	disc := cs.Discovery()
	groups, err := disc.ServerGroups()
	transient := err != nil && !isNonTransientTopologyErr(err)
	if groups == nil {
		return false, transient
	}
	var wantKCPVersions []string
	var wantClusterVersions []string
	for i := range groups.Groups {
		g := &groups.Groups[i]
		switch g.Name {
		case capiControlPlaneGroup:
			for _, v := range g.Versions {
				wantKCPVersions = append(wantKCPVersions, v.GroupVersion)
			}
		case k0smotronGroup:
			for _, v := range g.Versions {
				wantClusterVersions = append(wantClusterVersions, v.GroupVersion)
			}
		}
	}
	for _, gv := range wantKCPVersions {
		found, resTransient := groupHasResource(disc, gv, k0smotronControlPlaneRes)
		if found {
			return true, false
		}
		if resTransient {
			transient = true
		}
	}
	for _, gv := range wantClusterVersions {
		found, resTransient := groupHasResource(disc, gv, k0smotronClusterRes)
		if found {
			return true, false
		}
		if resTransient {
			transient = true
		}
	}
	return false, transient
}

func groupHasResource(disc interface {
	ServerResourcesForGroupVersion(groupVersion string) (*metav1.APIResourceList, error)
}, gv, resource string) (bool, bool) {
	list, err := disc.ServerResourcesForGroupVersion(gv)
	transient := err != nil && !isNonTransientTopologyErr(err)
	if list == nil {
		return false, transient
	}
	// Tolerate partial discovery errors alongside populated resources.
	for i := range list.APIResources {
		if list.APIResources[i].Name == resource {
			return true, false
		}
	}
	return false, transient
}

func topologyNodes(ctx context.Context, opts TopologyOpts) ([]corev1.Node, bool, bool) {
	if opts.Nodes != nil {
		return opts.Nodes, false, true
	}
	if opts.NodeReader == nil && opts.CS == nil {
		return nil, false, false
	}
	nodes, err := ListNodesCached(ctx, opts.NodeReader, opts.CS)
	if err != nil {
		return nil, !isNonTransientTopologyErr(err), false
	}
	return nodes, false, true
}

func detectHostedChildEvidence(ctx context.Context, opts TopologyOpts) (bool, bool) {
	var transient bool

	// Evidence branch A: default/kubernetes EndpointSlice managed by
	// endpointslicemirroring-controller.k8s.io AND absent
	// kube-node-lease/k0s-endpoint-reconciler Lease (standalone k0s creates
	// that Lease; fail-graceful on 403/other read errors).
	if opts.CS != nil {
		esList, err := opts.CS.DiscoveryV1().EndpointSlices("default").List(ctx, metav1.ListOptions{
			LabelSelector: "kubernetes.io/service-name=kubernetes",
		})
		if err != nil {
			if !isNonTransientTopologyErr(err) {
				transient = true
			}
		} else if endpointSlicesHaveMirrorEvidence(esList.Items) {
			_, leaseErr := opts.CS.CoordinationV1().Leases(k0sLeaseNamespace).Get(
				ctx, k0sEndpointReconcilerLease, metav1.GetOptions{})
			if apierrors.IsNotFound(leaseErr) {
				return true, false
			}
			if leaseErr != nil && !isNonTransientTopologyErr(leaseErr) {
				transient = true
			}
		}
	}

	// Evidence branch B: kube-system k0s ClusterConfig showing
	// k0smotron-entrypoint or endpoint-reconciler-type: none.
	if opts.Dyn != nil {
		items, err := safeListUnstructured(ctx, opts.Dyn, gvrK0sClusterConfig, kubeSystemNamespace, metav1.ListOptions{Limit: 20})
		if err != nil {
			if !isNonTransientTopologyErr(err) {
				transient = true
			}
		} else {
			for i := range items {
				if clusterConfigHasHostedCPEvidence(&items[i]) {
					return true, false
				}
			}
		}
	}

	return false, transient
}

func endpointSlicesHaveMirrorEvidence(items []discoveryv1.EndpointSlice) bool {
	for i := range items {
		es := &items[i]
		if mapHasMirrorEvidence(es.Labels) || mapHasMirrorEvidence(es.Annotations) {
			return true
		}
	}
	return false
}

func mapHasMirrorEvidence(m map[string]string) bool {
	for k, v := range m {
		kl := strings.ToLower(k)
		vl := strings.ToLower(strings.TrimSpace(v))
		if strings.Contains(kl, endpointSliceMirrorController) || strings.Contains(vl, endpointSliceMirrorController) {
			return true
		}
		if strings.Contains(kl, "mirror") && (vl == "true" || strings.Contains(vl, "mirror")) {
			return true
		}
	}
	return false
}

func clusterConfigHasHostedCPEvidence(item *unstructured.Unstructured) bool {
	if item == nil {
		return false
	}
	return valueHasHostedCPEvidence(item.Object["spec"], 0) ||
		valueHasHostedCPEvidence(item.Object["metadata"], 0)
}

func valueHasHostedCPEvidence(v any, depth int) bool {
	if v == nil || depth > 16 {
		return false
	}
	switch x := v.(type) {
	case string:
		xl := strings.ToLower(strings.TrimSpace(x))
		return strings.Contains(xl, "k0smotron-entrypoint") ||
			strings.Contains(xl, "endpoint-reconciler-type=none") ||
			strings.Contains(xl, "endpoint-reconciler-type: none")
	case []any:
		for _, elem := range x {
			if valueHasHostedCPEvidence(elem, depth+1) {
				return true
			}
		}
	case []string:
		for _, elem := range x {
			if valueHasHostedCPEvidence(elem, depth+1) {
				return true
			}
		}
	case map[string]any:
		for k, val := range x {
			if strings.EqualFold(k, "endpoint-reconciler-type") || strings.EqualFold(k, "endpointReconcilerType") {
				if s, ok := val.(string); ok && strings.EqualFold(strings.TrimSpace(s), "none") {
					return true
				}
			}
			if valueHasHostedCPEvidence(val, depth+1) {
				return true
			}
		}
	case map[string]string:
		for k, val := range x {
			if strings.EqualFold(k, "endpoint-reconciler-type") || strings.EqualFold(k, "endpointReconcilerType") {
				if strings.EqualFold(strings.TrimSpace(val), "none") {
					return true
				}
			}
			if valueHasHostedCPEvidence(val, depth+1) {
				return true
			}
		}
	}
	return false
}

func safeGetUnstructured(ctx context.Context, dyn dynamic.Interface, gvr schema.GroupVersionResource, ns, name string) (res *unstructured.Unstructured, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("dynamic get %s panicked: %v", gvr.String(), r)
		}
	}()
	if ns != "" {
		return dyn.Resource(gvr).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	}
	return dyn.Resource(gvr).Get(ctx, name, metav1.GetOptions{})
}

func safeListUnstructured(ctx context.Context, dyn dynamic.Interface, gvr schema.GroupVersionResource, ns string, opts metav1.ListOptions) (items []unstructured.Unstructured, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("dynamic list %s panicked: %v", gvr.String(), r)
		}
	}()
	var list *unstructured.UnstructuredList
	if ns != "" {
		list, err = dyn.Resource(gvr).Namespace(ns).List(ctx, opts)
	} else {
		list, err = dyn.Resource(gvr).List(ctx, opts)
	}
	if err != nil {
		return nil, err
	}
	return list.Items, nil
}

func isNonTransientTopologyErr(err error) bool {
	if err == nil {
		return true
	}
	return apierrors.IsForbidden(err) ||
		apierrors.IsUnauthorized(err) ||
		apierrors.IsNotFound(err) ||
		apierrors.IsMethodNotSupported(err) ||
		meta.IsNoMatchError(err) ||
		runtime.IsNotRegisteredError(err)
}
