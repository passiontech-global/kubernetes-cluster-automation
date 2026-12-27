// Package probefw is the framework half of the cluster-health probe
// sweep: the dependencies every check shares (Deps), the resolved
// HEALTH_* knobs (Config), the per-check verdict (Result) and the
// uniform Check shape the root clusterhealthprobes registry sweeps.
//
// Each check lives in a domain subpackage under internal/health and
// exposes a New(*Deps) Check constructor; the registry's health
// CheckReg rows (collected into shared.Deps.CheckRegs) are the
// single sweep-order list. probefw sits at internal/ top level — a
// leaf like platform/metrics/promq — because shared.CheckReg.New is
// typed `func(*probefw.Deps) probefw.Check`: the package must be
// importable by the shared contract layer, which the health domain
// tree can never be (depguard + the import cycle probefw → shared
// it would force). NewDeps takes the dependency fields verbatim
// (not shared.Deps) for the same reason.
package probefw

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	hosthttpx "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// HealthListPageSize bounds the cluster-wide EndpointSlice list the
// masterless check pages through — same pagination posture as the
// webhook guard's census. Kept as an exported alias of the shared
// page bound so the domain checks' spelling stays stable.
const HealthListPageSize = kube.DefaultListPageSize

// HeavyScanCycles is the internal cadence divider for the cluster's
// heaviest censuses — the checks that page EVERY ConfigMap/Secret
// (or the full pull-secret reference set) cluster-wide cannot afford
// a fresh read every 5m sweep. A check counts its Runs and audits on
// cycles 1, 1+HeavyScanCycles, … — every 6th sweep ≈ 30m at the
// default interval — carrying its last emitted tuples and findings
// forward between audits (state.GaugeLedger.Last + a stored finding
// slice) so neither the gauge nor the verdict flaps on "not
// evaluated this cycle". Bloat/secret-hygiene drift is slow; a
// 30-minute detection bound is the right cost/benefit.
const HeavyScanCycles = 6

// Result is one check's verdict. Pass=false + Infra=nil is an
// observed health failure (the metric's FAIL=1); Infra!=nil is a
// client/apiserver error — the check is still marked FAIL (it did not
// succeed) but the error also counts against the queue run errors.
type Result struct {
	Pass  bool
	Why   string
	Infra error
}

// Check is the uniform shape every sweep check satisfies — the
// per-check types each carry a Run method with this signature, so
// the registry needs no per-check adapter.
type Check interface {
	Run(ctx context.Context) Result
}

// PerCheckTimeoutProvider is optionally implemented by checks that run bounded
// long-running maintenance (such as kine-cnpg-maint chunked compaction and
// REINDEX CONCURRENTLY) needing more headroom than the global PerCheck timeout.
type PerCheckTimeoutProvider interface {
	PerCheckTimeout() time.Duration
}

// Deps carries the genuinely shared, read-mostly dependencies every
// check needs: the module's ops/queue name, the typed and dynamic
// clients, the resolved HEALTH_* config, and the test seams
// (LookupHost, HTTPClient, Now). It also owns the state that outlives
// any single check: Heals, the shared self-heal cooldown ledger every
// pod-delete heal stamps, and Prom, the Prometheus instant-query
// client the metrics-backed checks share. The sweep drives checks
// serially inside one shared.Periodic goroutine; per-check bodies may
// fan out into bounded worker pools, which is why the sweep snapshot
// carries a per-kind mutex per memoized read (see snapshot.go).
type Deps struct {
	// Name is the module's ops/queue name — the module's registry row
	// name, stamped by newClusterHealthProber; it labels the
	// run-error counters and the registered periodic.
	Name string
	CS   kubernetes.Interface
	// Meta is the metadata-only client ListPartialOrFallback prefers
	// for census reads that only need ObjectMeta (ReplicaSets today)
	// — nil in tests, where the CS/Dyn fallbacks serve the same
	// objects heavier but identically.
	Meta metadata.Interface
	// NodeReader is the informer-cache reader AllNodes prefers —
	// mgr.GetClient() in production, nil in tests (falls back to the
	// direct ListNodes). Read-only censuses only; destructive acts
	// still confirm on CS.
	NodeReader kube.CachedNodeReader
	// Dyn reads the CRD types the operator-workqueue-watchdog stuck signatures scan
	// (gateway-api, scylladb, dragonflydb, flux) and the autopilot
	// Plan inside the maintenance mutex — no typed clients exist.
	Dyn dynamic.Interface
	Cfg Config
	// LookupHost is the DNS seam (tests inject a fake; production
	// uses the default resolver — in-cluster CoreDNS via
	// /etc/resolv.conf).
	LookupHost func(ctx context.Context, host string) ([]string, error)
	// ReadFile reads mounted controller files (e.g. ServiceAccount ca.crt)
	// injected from cmd/manager so internal packages never import os.
	ReadFile   func(string) ([]byte, error)
	HTTPClient *http.Client
	Now        timex.Clock

	// Heals is the shared heal-cooldown ledger. DeletePodHeal keys
	// "selfheal/<check>/<target>"; the mesh watchdog keys bare
	// component names (cilium-operator, linkerd-destination/-identity)
	// and the db-operator masterless heals key operator names — one
	// keyspace so a heal under any spelling honors the same stamp
	// (the former deps.meshHealed map).
	Heals state.CooldownSet

	// CRDSize is the informer-fed CRD serialized-size side table
	// (nil in tests falls back to kube.CRDSizeIndex).
	CRDSize *kube.CRDSizeTable

	// Census is the optional process-wide short-TTL SharedCensus shared
	// with non-sweep periodic modules when the sweep interval is at
	// least Census.EffectiveTTL(). Nil (tests or fast intervals) lists
	// directly per sweep.
	Census *kube.SharedCensus

	// Topology is the 15m TTL 2D k0smotron topology detector shared across
	// checks and core modules. Nil falls back to uncached DetectClusterTopology.
	Topology *kube.TopologyDetector
	topoMode string

	apiMetrics atomic.Pointer[apiMetricsCache]

	// Maintenance is the shared maintenance-mutex verdict every heal
	// gate in the sweep memoizes on — wired from
	// shared.Deps.Maintenance by the sweep module so ALL checks pay
	// one mutex evaluation per Verdict TTL across the whole sweep
	// instead of three API reads per target per check. Nil
	// (literally-constructed test Deps) falls back to the per-Deps
	// verdictFallback — same memoization, just not shared across
	// modules.
	Maintenance     *maintenance.Verdict
	verdictFallback maintenance.Verdict

	// Policy optionally injects an isolated heal.Policy (budget, target
	// breaker, Flux conflict loop, dry-run config) for parallel tests;
	// nil falls back to heal.DefaultPolicy().
	Policy *heal.Policy

	// APIPressure optionally injects an isolated APIPressureTracker for
	// adaptive check shedding; nil falls back to kube.DefaultAPIPressureTracker().
	APIPressure *kube.APIPressureTracker

	// Prom is the shared Prometheus instant-query client the
	// metrics-backed checks run through PromQuery; Timeout bounds
	// each query below the check's own deadline.
	Prom promq.Client

	// promEndpointOverride is the HEALTH_PROMETHEUS_QUERY_URL env
	// knob resolved ONCE in NewDeps — reading env inside a run is a
	// bug, so the override freezes at construction. The endpoint
	// itself still derives per call from Cfg.HTTPContent.URL (plain
	// resolved config, mutated by no production path) when no
	// override was set; "" means no override.
	promEndpointOverride string
}

// NewDeps builds the production-wired shared dependencies from the
// fields the sweep module stamps: the ops name and the clients pass
// through, and the test seams take their production defaults — the
// system DNS resolver, a plain http.Client, the real clock. The
// signature is primitives, not shared.Deps — probefw is a leaf the
// shared contract layer itself names (CheckReg.New's type), so it
// may not import shared back. nodeReader is the manager's cached
// client; nil (the literally-constructed test Deps shape) leaves the
// documented fall-back-to-ListNodes posture.
//
// Prom deliberately shares the HTTPClient POINTER: tests swap
// d.HTTPClient post-construction and PromQuery re-read the field per
// call, so the one seam serves both the plain-HTTP checks and the
// PromQL-backed ones. Timeout bounds each query by the check timeout
// — the posture the retired promInstantQuery encoded inline. The
// HEALTH_PROMETHEUS_QUERY_URL env override resolves ONCE here —
// reading env inside a run is a bug; the fallback derivation from
// Cfg.HTTPContent.URL stays live because Cfg is resolved config,
// not env.
func NewDeps(name string, cs kubernetes.Interface, dyn dynamic.Interface,
	nodeReader kube.CachedNodeReader, cfg Config) *Deps {
	deps := &Deps{
		Name:       name,
		CS:         cs,
		Dyn:        dyn,
		NodeReader: nodeReader,
		Cfg:        cfg,
		LookupHost: (&net.Resolver{}).LookupHost,
		HTTPClient: &http.Client{
			Transport: hosthttpx.PooledTransport(16, nil),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		Now: time.Now,
	}
	deps.Prom = promq.Client{HTTP: deps.HTTPClient, Timeout: cfg.Timeouts.Check}
	deps.promEndpointOverride = envx.Getenv("HEALTH_PROMETHEUS_QUERY_URL", "")
	deps.topoMode = kube.TopologyModeFromEnv()
	deps.Topology = kube.NewTopologyDetector(kube.TopologyOpts{
		Mode:      deps.topoMode,
		OnObserve: ObserveTopologyMetric,
	})
	deps.apiMetrics.Store(&apiMetricsCache{})
	heal.SetDryRunHookIfUnset(func(sig heal.DryRunSignal) {
		metrics.DryRunActionsTotal.WithLabelValues(sig.Module, sig.Action).Inc()
	})
	return deps
}

// APIPressureTracker returns d.APIPressure when non-nil, else the
// process-wide kube.DefaultAPIPressureTracker().
func (d *Deps) APIPressureTracker() *kube.APIPressureTracker {
	if d != nil && d.APIPressure != nil {
		return d.APIPressure
	}
	return kube.DefaultAPIPressureTracker()
}

// ObserveTopologyMetric exports the active 2D cluster topology gauge pair.
func ObserveTopologyMetric(t kube.ClusterTopology) {
	metrics.ObserveClusterTopology(t.CPHosting, t.IsK0smotronManagement)
}

// ClusterTopology returns the cached 2D cluster control-plane topology,
// reusing sweep-cached nodes when already loaded.
func (d *Deps) ClusterTopology(ctx context.Context) kube.ClusterTopology {
	opts := kube.TopologyOpts{
		CS:         d.CS,
		Dyn:        d.Dyn,
		NodeReader: d.NodeReader,
		Now:        d.Now,
		Mode:       d.topoMode,
		OnObserve:  ObserveTopologyMetric,
	}
	if ctx != nil {
		if s, ok := ctx.Value(sweepCtxKey{}).(*sweepSnapshot); ok && s != nil {
			if nodes, loaded := s.nodes.peek(); loaded {
				opts.Nodes = nodes
			}
		}
	}
	if d.Topology != nil {
		return d.Topology.TopologyWithOpts(ctx, opts)
	}
	res, _ := kube.DetectClusterTopology(ctx, opts)
	ObserveTopologyMetric(res)
	return res
}

// IncError increments the module's run-error counters unless ctx was
// cancelled (SIGTERM / sweep abort): an aborted sweep must bail silently
// without emitting FAIL or run-error signals, whereas per-check
// DeadlineExceeded and active contexts still increment normally.
func (d *Deps) IncError(ctx context.Context) {
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	metrics.IncError(d.Name)
}

// Config holds the framework-wide sweep configuration: remote-call
// timeouts, the HTTP/Prometheus target URL used by http-content-check
// and PromEndpointCtx, and the observability backend mode.
// Check-specific knobs live in the check packages themselves.
type Config struct {
	Timeouts       TimeoutsConfig
	HTTPContent    HTTPContentConfig
	ObsBackendMode promq.ObsBackendMode
	// StaggerHeavy enables deterministic initial HeavyCadence staggering in
	// periodic production sweeps while leaving direct check tests un-staggered.
	StaggerHeavy bool
}

// TimeoutsConfig bounds remote calls at two levels: Check is the
// per-request deadline the ported checks (and the shared Prometheus
// client) wrap each remote call in; PerCheck bounds one check's whole
// share of the sweep.
type TimeoutsConfig struct {
	Check    time.Duration // HEALTH_CHECK_TIMEOUT
	PerCheck time.Duration // HEALTH_PER_CHECK_TIMEOUT
}

// HTTPContentConfig — http-content-check & shared Prometheus base URL.
type HTTPContentConfig struct {
	URL              string // HEALTH_HTTP_CONTENT_URL
	Expected         string // HEALTH_HTTP_EXPECTED_CONTENT
	URLExplicit      bool   // true when HEALTH_HTTP_CONTENT_URL was explicitly set
	ExpectedExplicit bool   // true when HEALTH_HTTP_EXPECTED_CONTENT was explicitly set
	AutoDetect       bool   // true when built without explicit URL override
}
