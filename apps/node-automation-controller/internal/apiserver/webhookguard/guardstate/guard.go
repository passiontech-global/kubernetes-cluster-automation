// guard.go — the shared dep bundle and the per-run Snapshot every
// webhookguard duty draws from: Guard carries the clients, queue
// name, clock, probe seam and maintenance-mutex verdict the sweeps
// reach through snap.G, and Snapshot is the once-per-run cluster
// census (namespaces, both webhook-config lists, CRDs, node health)
// plus the lazily-computed ready-endpoint census.
package guardstate

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
)

// EndpointProber is the circuit-breaker-bounce brownout probe seam — a TCP connect +
// TLS handshake against a Ready endpoint IP on the webhook port.
// Injectable for tests; a nil Guard.EndpointProber falls back to
// tcpTLSEndpointProber.
type EndpointProber func(ctx context.Context, ip string, port int32) bool

// Guard bundles the deps every webhookguard duty shares — the direct
// clientset, the dynamic client (autopilot-Plan signal of the
// maintenance mutex, unmeshed-pod-auditor), the ops queue name every IncError label
// is stamped from, the clock seam, the brownout probe seam, and the
// verdict memoizing the maintenance-mutex evaluation the pod-kill
// paths share within a run. The facade embeds it so the sweep state
// and the deps live on one object across runs.
type Guard struct {
	CS    kubernetes.Interface
	Dyn   dynamic.Interface
	Queue string
	// Now is the clock seam for the dead-backend streak — tests pin
	// a scripted now to reach past the dead threshold. A nil Clock
	// reads as system time (shared.Clock.Now is nil-safe).
	Now shared.Clock
	// EndpointProber is the circuit-breaker-bounce brownout probe — injectable for
	// tests; nil falls back to tcpTLSEndpointProber.
	EndpointProber EndpointProber
	// Verdict memoizes the maintenance-mutex evaluation the unmeshed-pod-auditor
	// gates (pod bounce + unmeshed remediation) share within a run —
	// one evaluation per Verdict TTL instead of three API reads per
	// consumer.
	Verdict *maintenance.Verdict
	// NodeReader backs ListNodesCached — the manager's
	// informer-backed client. A nil reader (literally-built test
	// fixtures) falls back to the direct clientset read.
	NodeReader kube.CachedNodeReader
	// Census is the shared short-TTL read cache across periodic modules
	// (nil falls back to direct filtered/unfiltered ListAll/ListEach).
	Census *kube.SharedCensus
	// PromEndpoint and PromClient feed Prometheus-backed admission
	// latency/5xx queries; empty PromEndpoint disables the queries.
	// PromResolver (or AutoDetectProm + ObsBackendMode) resolves
	// PromEndpoint per sweep when no explicit URL override was
	// configured at Setup.
	PromEndpoint    string
	PromUnreachable bool // true when previously detected Prometheus is currently unreachable (fail closed)
	PromClient      promq.Client
	PromResolver    *promq.EndpointResolver
	AutoDetectProm  bool
	ObsBackendMode  promq.ObsBackendMode
	// WebhookErrorRateThreshold, WebhookLatencyP99Seconds, and
	// LatencyBreakerTripEnabled tune slow/5xx admission degradation and
	// circuit tripping.
	WebhookErrorRateThreshold float64
	WebhookLatencyP99Seconds  float64
	LatencyBreakerTripEnabled bool
	// TimeoutClampEnabled and MaxWebhookTimeoutSeconds control the
	// admission timeoutSeconds clamp.
	TimeoutClampEnabled      bool
	MaxWebhookTimeoutSeconds int32
	// ExtraCriticalSelfHealingNamespaces appends operator-configured
	// self-healing namespaces (from CRITICAL_SELF_HEALING_NAMESPACES_EXTRA)
	// to CriticalSelfHealingNamespaces.
	ExtraCriticalSelfHealingNamespaces []string
	// Topology supplies the shared 15m-cached k0smotron topology detector so
	// apiserver PromQL correlation cleanly degrades to posture-audit-only on
	// hosted-k0smotron child clusters lacking apiserver_* metrics.
	Topology *kube.TopologyDetector
	// ReinvocationBreakerEnabled opts into active reinvocationPolicy: IfNeeded
	// -> Never tripping when overlapping mutating webhooks correlate with
	// apiserver_admission_webhook_* p99 latency spikes.
	ReinvocationBreakerEnabled bool
	// CELMAPReinvocationBreakerEnabled opts into active reinvocationPolicy:
	// IfNeeded -> Never tripping for MutatingAdmissionPolicies whose IfNeeded
	// rules overlap another IfNeeded policy/webhook while CEL runtime cost
	// budget exhaustion is active.
	CELMAPReinvocationBreakerEnabled bool
	// KyvernoVerifyImagesBreakerEnabled opts into temporary Enforce -> Audit
	// fallback for non-critical Kyverno verifyImages policies experiencing
	// remote Rekor/TUF verification outages.
	KyvernoVerifyImagesBreakerEnabled bool
	// SecurityAllowlist holds caller-specified webhook/policy keys
	// exempted from fail-open/reinvocation/Kyverno circuit trips.
	SecurityAllowlist map[string]bool
	// RekorOutageProbe optionally checks remote Rekor/TUF URL reachability;
	// nil uses in-cluster Policy status & K8s Event outage signals only.
	RekorOutageProbe func(ctx context.Context, urls []string) bool

	apiMetrics atomic.Pointer[apiMetricsCache]
}

// Snapshot carries the cluster state one run shares across its
// sub-sweeps: the namespace census and both webhook-config lists are
// identical inputs for the orphan sweep, the circuit breaker and the
// unmeshed-pod audit, so they are listed ONCE per run instead of once
// per consumer.
type Snapshot struct {
	G   *Guard
	Ctx context.Context

	NS     *corev1.NamespaceList
	NSErr  error
	MWC    *admissionv1.MutatingWebhookConfigurationList
	MWCErr error
	VWC    *admissionv1.ValidatingWebhookConfigurationList
	VWCErr error

	// CRDs feeds the conversion-webhook duties — the orphan sweep's
	// missing-backend warn and the unhealthy-backend gauge + pod
	// bounce. A list failure degrades those duties only: the
	// admission sweeps never see the error.
	CRDs   []unstructured.Unstructured
	CRDErr error

	// UnhealthyNodes is the endpoint-census node census: nodes whose Ready
	// endpoints cannot actually serve webhook traffic (NotReady,
	// partitioned, kubelet-unresponsive, unreachable/out-of-service
	// taints, or an explicit NetworkPartitioned condition). The
	// endpoint census discounts endpoints hosted on them.
	UnhealthyNodes map[string]bool
	NodesErr       error

	// Services is the cluster-wide Service census the probe-port
	// resolver and the ready-endpoint math share — the orphansweep
	// already pays for the same LIST; taking it once here removes
	// the per-backend Services(ns).Get fan-out. A list failure is
	// recorded like every other snapshot input: consumers degrade
	// to their no-data verdicts.
	Services       []corev1.Service
	ServicesErr    error
	ServiceGetErrs map[string]error

	// servicesErrCounted ensures shared ServicesErr increments the module's
	// error counter at most once across duties sharing this Snapshot (M18).
	servicesErrCounted bool
	// readyErrCounted ensures shared readyErr increments the module's
	// error counter at most once across circuitbreaker and unmeshed.
	readyErrCounted bool
	// mwcErrCounted ensures shared MWCErr increments the module's error counter
	// at most once across orphansweep, circuitbreaker, and unmeshed.
	mwcErrCounted bool

	// readyOnce/ready/readyErr lazily cache the EndpointSlice ready
	// census — the circuit breaker and the injector-health check
	// share it, and a run whose breaker is disabled and has no
	// unmeshed candidates never pays for the list at all.
	readyOnce sync.Once
	ready     EndpointCensus
	readyErr  error
}

// TakeSnapshot lists the shared inputs once — see Snapshot. A list
// failure is recorded on the snapshot, not returned — every duty
// still decides for itself whether the missing piece aborts it
// (fail-closed source) or merely skips a check.
func (g *Guard) TakeSnapshot(ctx context.Context) *Snapshot {
	s := &Snapshot{G: g, Ctx: ctx}
	// Watch-cache censuses (Namespaces, MWC, VWC): ResourceVersion="0"
	// lets kube-apiserver serve the list from its watch cache without
	// Kine quorum pagination (pageOpts clears Limit when RV="0").
	opts := metav1.ListOptions{ResourceVersion: "0", Limit: ListPageSize}
	if items, err := kube.ListAll(ctx, opts, kube.Namespaces(g.CS)); err != nil {
		s.NSErr = err
	} else {
		s.NS = &corev1.NamespaceList{Items: items}
	}
	if items, err := kube.ListAll(ctx, opts,
		kube.MutatingWebhookConfigurations(g.CS)); err != nil {
		s.MWCErr = err
	} else {
		s.MWC = &admissionv1.MutatingWebhookConfigurationList{Items: items}
	}
	if items, err := kube.ListAll(ctx, opts,
		kube.ValidatingWebhookConfigurations(g.CS)); err != nil {
		s.VWCErr = err
	} else {
		s.VWC = &admissionv1.ValidatingWebhookConfigurationList{Items: items}
	}
	// endpoint-census — the node census feeds the effective-ready math: a
	// "Ready" webhook pod on a partitioned node cannot be called by
	// the apiserver, so it must not count toward backend health.
	s.UnhealthyNodes = map[string]bool{}
	nodes, err := kube.ListNodesCached(ctx, g.NodeReader, g.CS)
	s.NodesErr = err
	if err == nil {
		for i := range nodes {
			if nodeUnhealthyForEndpoints(&nodes[i]) {
				s.UnhealthyNodes[nodes[i].Name] = true
			}
		}
	}
	// Conversion-webhook CRDs — listed once here because the orphan
	// sweep and the backend-health sweep both read them. PREFERRED
	// source is the manager's CRD informer cache (see
	// crdCacheTransform in cmd/manager): the cached objects are
	// schema-stripped with .spec.conversion kept — exactly the slice
	// the compact projection below retains — so the run pays zero
	// wire/serializations for the census instead of re-listing
	// multi-MB CRD bodies every 5 minutes. A cache read error (no
	// informer yet, RBAC lag right after rollout) falls back to the
	// legacy dynamic full-object list, so the census can never regress
	// below the pre-cache posture.
	if crds, ok := g.cachedCRDs(ctx); ok {
		s.CRDs = crds
	} else if g.Dyn == nil {
		s.CRDErr = errors.New("no dynamic client — CRD list skipped")
	} else {
		// ListEach at the CRD page bound: each page's full objects
		// (OpenAPI schemas included) are projected to name +
		// spec.conversion inside the visit and die with the page —
		// retaining the raw census pinned ~80–150 MiB of schema for
		// the whole run. The duties only ever read spec.conversion.*
		// and the name, so the compact objects are value-identical
		// for every consumer.
		s.CRDErr = kube.ListEach(ctx,
			metav1.ListOptions{Limit: crdPageSize},
			kube.DynamicPage(g.Dyn.Resource(k8smeta.GVRCustomResourceDefinition)),
			func(page []unstructured.Unstructured) error {
				for i := range page {
					s.CRDs = append(s.CRDs,
						compactCRDConversion(&page[i]))
				}
				return nil
			})
	}
	// Services — targeted GETs for exactly the backends the webhook
	// configs + CRD conversion webhooks reference (the same key set
	// webhookBackendServices resolves ports through), NOT a
	// cluster-wide census: a fleet of thousands of Services used to
	// cross the wire every run for a resolver that only ever reads
	// the ~tens of webhook backends. MWC/VWC/CRDs are already
	// populated above, so the key set is complete here. Per-service
	// misses degrade exactly like the old absent-from-census path
	// (name matching alone); the first GET error is recorded on
	// ServicesErr for observability while the rest still resolve.
	s.ServiceGetErrs = map[string]error{}
	for key := range webhookBackendServices(s) {
		ns, name, ok := strings.Cut(key, "/")
		if !ok {
			continue
		}
		svc, err := g.CS.CoreV1().Services(ns).Get(ctx, name,
			metav1.GetOptions{})
		if err != nil {
			// A 404 is the NORMAL case orphansweep exists to
			// catch — a webhook pointing at a not-yet-created or
			// deleted Service. Recording it on ServicesErr would
			// IncError every sweep and blind the missing-Service
			// warning for every other backend.
			if !apierrors.IsNotFound(err) {
				s.ServiceGetErrs[key] = err
				if s.ServicesErr == nil {
					s.ServicesErr = err
				}
			}
			continue
		}
		s.Services = append(s.Services, *svc)
	}
	return s
}

// CountServicesErrOnce marks the shared ServicesErr as counted for error
// metrics and returns true on the first call for this Snapshot.
func (s *Snapshot) CountServicesErrOnce() bool {
	if s == nil || s.servicesErrCounted {
		return false
	}
	s.servicesErrCounted = true
	return true
}

// CountReadyErrOnce marks the shared ReadyCounts error as counted for error
// metrics and returns true on the first call for this Snapshot.
func (s *Snapshot) CountReadyErrOnce() bool {
	if s == nil || s.readyErrCounted {
		return false
	}
	s.readyErrCounted = true
	return true
}

// CountMWCErrOnce marks the shared MWCErr as counted for error metrics
// and returns true on the first call for this Snapshot.
func (s *Snapshot) CountMWCErrOnce() bool {
	if s == nil || s.mwcErrCounted {
		return false
	}
	s.mwcErrCounted = true
	return true
}

// cachedCRDs reads the CRD census from the manager's informer cache
// and projects each object to the compact conversion shape
// (compactCRDFromTyped). ok=false means "no cache reader wired or the
// cached read failed" — the caller falls back to the dynamic list.
func (g *Guard) cachedCRDs(ctx context.Context) (
	[]unstructured.Unstructured, bool) {

	if g.NodeReader == nil || !kube.CRDInformerEnabled() {
		return nil, false
	}
	var list apiextensionsv1.CustomResourceDefinitionList
	if err := g.NodeReader.List(ctx, &list); err != nil {
		logf.FromContext(ctx).Info(
			"CRD informer cache read failed — falling back to the dynamic list",
			"error", err)
		return nil, false
	}
	out := make([]unstructured.Unstructured, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, compactCRDFromTyped(&list.Items[i]))
	}
	return out, true
}

// SetMWC writes a just-patched MutatingWebhookConfiguration back
// into the snapshot — every duty that patches a config (orphan
// entry drops, circuit-breaker failurePolicy flips) must keep the
// shared view current or the later duties (the unmeshed
// injector-health read, the next circuitPatch evaluation) act on
// stale webhook entries. A name absent from the list is ignored.
func (s *Snapshot) SetMWC(cfg *admissionv1.MutatingWebhookConfiguration) {
	if s.MWC == nil || cfg == nil {
		return
	}
	for i := range s.MWC.Items {
		if s.MWC.Items[i].Name == cfg.Name {
			s.MWC.Items[i] = *cfg
			return
		}
	}
}

// SetVWC is the ValidatingWebhookConfiguration twin of SetMWC.
func (s *Snapshot) SetVWC(cfg *admissionv1.ValidatingWebhookConfiguration) {
	if s.VWC == nil || cfg == nil {
		return
	}
	for i := range s.VWC.Items {
		if s.VWC.Items[i].Name == cfg.Name {
			s.VWC.Items[i] = *cfg
			return
		}
	}
}

// ReadyCounts returns the EndpointSlice ready census, listing it at
// most once per run — the circuit breaker and the injector-health
// check both draw from the same result, including the same error.
func (s *Snapshot) ReadyCounts() (EndpointCensus, error) {
	s.readyOnce.Do(func() {
		if s.Ctx == nil {
			// Literally-built test fixtures carry no ctx — the probe
			// pool reads ctx.Err(), which would nil-deref otherwise.
			s.Ctx = context.Background()
		}
		s.ready, s.readyErr = s.G.readyEndpointCounts(s.Ctx, s)
	})
	return s.ready, s.readyErr
}
