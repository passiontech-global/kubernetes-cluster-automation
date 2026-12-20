// prom.go — Prometheus / VictoriaMetrics endpoint resolution, backend
// detection, and sweep-memoized instant query helpers for probefw.
// Split from helpers.go.
package probefw

import (
	"context"
	"errors"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

// PromEndpoint resolves the Prometheus /api/v1/query URL:
// HEALTH_PROMETHEUS_QUERY_URL (a full query URL) wins — the override
// was resolved ONCE at Deps construction (NewDeps), so mid-run env
// churn cannot flip it — else the endpoint derives from the
// http-content-check target's scheme://host, the same Prometheus
// that check health-probes. The derivation reads Cfg, not env, so a
// caller re-pointing Cfg (tests) keeps working.
func (d *Deps) promEndpoint() (string, error) {
	return promq.ResolveEndpoint(
		d.promEndpointOverride, d.Cfg.HTTPContent.URL)
}

var (
	errObsBackendUnknown = errors.New("observability backend undetermined")
	errNoPromEndpoint    = errors.New("prometheus endpoint unconfigured")
)

// ObsTarget returns the active observability target for this sweep.
// When Cfg.HTTPContent.AutoDetect is true and HEALTH_HTTP_CONTENT_URL
// was not explicitly set, it probes candidate endpoints via
// promq.AutoDetectTarget (memoized per sweep — including negative
// detections — so concurrent checks in one sweep never amplify probes;
// promq.TargetDetector never caches negative detections across sweeps).
// Explicit configs and literal test Deps (probetest.NewDeps) return
// Cfg.HTTPContent verbatim with zero network probes.
func (d *Deps) ObsTarget(ctx context.Context) (promq.ObsTarget, bool) {
	if !d.Cfg.HTTPContent.AutoDetect || d.Cfg.HTTPContent.URLExplicit {
		endpoint, _ := d.promEndpoint()
		return promq.ObsTarget{
			Backend:      promq.DetectBackendFromURL(endpoint),
			HealthURL:    d.Cfg.HTTPContent.URL,
			ExpectedBody: d.Cfg.HTTPContent.Expected,
			QueryURL:     endpoint,
		}, false
	}

	s := sweepSnap(ctx)
	res, err := s.obsTarget.get(ctx, func(bool) (obsTargetMemo, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		target, detected := promq.AutoDetectTarget(lctx, d.HTTPClient, d.Cfg.ObsBackendMode)
		return obsTargetMemo{target: target, detected: detected}, nil
	})
	if err != nil {
		return promq.ObsTarget{}, false
	}
	target := res.target
	if d.Cfg.HTTPContent.ExpectedExplicit {
		target.ExpectedBody = d.Cfg.HTTPContent.Expected
	}
	if d.promEndpointOverride != "" {
		target.QueryURL = d.promEndpointOverride
	}
	return target, res.detected
}

// resolvePromEndpoint resolves the /api/v1/query URL for ctx without gating
// on the sweep's Prometheus circuit breaker, allowing PromQuery to check
// already-memoized responses before enforcing circuit-open fast-fail.
func (d *Deps) resolvePromEndpoint(ctx context.Context) (string, error) {
	if d.promEndpointOverride == "" &&
		!d.Cfg.HTTPContent.AutoDetect &&
		!d.Cfg.HTTPContent.URLExplicit &&
		d.Cfg.HTTPContent.URL == "" {
		return "", errNoPromEndpoint
	}
	if d.promEndpointOverride != "" {
		return d.promEndpointOverride, nil
	}
	if d.Cfg.HTTPContent.AutoDetect && !d.Cfg.HTTPContent.URLExplicit {
		s := sweepSnap(ctx)
		if s.promCircuitOpen() {
			if res, ok := s.obsTarget.peek(); ok {
				if res.target.QueryURL != "" {
					return res.target.QueryURL, nil
				}
				return promq.ResolveEndpoint("", res.target.HealthURL)
			}
			return "", errPromCircuitOpen
		}
		target, _ := d.ObsTarget(ctx)
		if target.QueryURL != "" {
			return target.QueryURL, nil
		}
		return promq.ResolveEndpoint("", target.HealthURL)
	}
	return d.promEndpoint()
}

// PromEndpointCtx resolves the /api/v1/query URL for ctx: an explicit
// HEALTH_PROMETHEUS_QUERY_URL override wins verbatim, else when
// auto-detection is active it uses ObsTarget(ctx), otherwise it falls
// back to promEndpoint() (returning errNoPromEndpoint when neither
// override, auto-detect, nor any URL is configured).
func (d *Deps) PromEndpointCtx(ctx context.Context) (string, error) {
	if d.promEndpointOverride == "" &&
		!d.Cfg.HTTPContent.AutoDetect &&
		!d.Cfg.HTTPContent.URLExplicit &&
		d.Cfg.HTTPContent.URL == "" {
		return "", errNoPromEndpoint
	}
	if sweepSnap(ctx).promCircuitOpen() {
		return "", errPromCircuitOpen
	}
	return d.resolvePromEndpoint(ctx)
}

// PromBackend returns the detected observability backend for the sweep,
// memoizing positive determinations in sweepSnapshot and leaving
// transient errors or undetermined results un-memoized.
func (d *Deps) PromBackend(ctx context.Context) promq.BackendKind {
	s := sweepSnap(ctx)
	backend, err := s.promBackend.getLive(ctx, func() (promq.BackendKind, error) {
		lctx, cancel := s.detachCallerCtx(ctx)
		defer cancel()
		var endpoint string
		var err error
		if d.Cfg.HTTPContent.AutoDetect && !d.Cfg.HTTPContent.URLExplicit && d.promEndpointOverride == "" {
			target, detected := d.ObsTarget(lctx)
			if detected && target.Backend != promq.BackendUnknown {
				return target.Backend, nil
			}
			if s.promCircuitOpen() {
				return promq.BackendUnknown, errPromCircuitOpen
			}
			endpoint = target.QueryURL
			if endpoint == "" {
				endpoint, err = promq.ResolveEndpoint("", target.HealthURL)
			}
		} else {
			if s.promCircuitOpen() {
				return promq.BackendUnknown, errPromCircuitOpen
			}
			endpoint, err = d.PromEndpointCtx(lctx)
		}
		if err != nil {
			return promq.BackendUnknown, err
		}
		c := d.Prom
		c.HTTP = d.HTTPClient
		kind, err := promq.DetectBackend(lctx, &c, endpoint)
		if err != nil {
			base := s.ctx
			if base == nil {
				base = ctx
			}
			if base.Err() == nil {
				s.promNoteResult(err)
			}
			return promq.BackendUnknown, err
		}
		if kind == promq.BackendUnknown {
			return promq.BackendUnknown, errObsBackendUnknown
		}
		return kind, nil
	})
	if err != nil {
		return promq.BackendUnknown
	}
	return backend
}

// PromQuery runs an instant PromQL query against the resolved
// endpoint and returns the vector samples. d.Prom carries the client
// config; HTTP is re-read per call so the HTTPClient seam (tests
// swap it after construction) keeps working.
//
// Inside a sweep the query dedupes through the snapshot's promMemo:
// several checks issue byte-identical PromQL and each used to pay a
// full Prometheus round-trip — the first caller's (samples, err) is
// shared with every later identical query in the cycle. Outside a
// sweep the per-call snapshot means no dedup — the pre-cache
// semantics.
func (d *Deps) PromQuery(ctx context.Context, query string) ([]promq.Sample, error) {
	endpoint, err := d.resolvePromEndpoint(ctx)
	if err != nil {
		return nil, err
	}
	c := d.Prom
	c.HTTP = d.HTTPClient
	s := sweepSnap(ctx)
	// Memo key is (endpoint, query): two checks pointing at
	// different Prometheus endpoints must never share a result,
	// and the same query text against a re-resolved endpoint is a
	// different question.
	m := s.promMemo(endpoint + "\x00" + query)
	// getLive, not get: a failed query must NOT be memoized — the
	// next identical query retries the wire. (The old get+reset
	// pair raced: a sibling get between the unlock and the reset
	// replayed the just-cached error to the whole sweep.)
	v, err := m.getLive(ctx, func() ([]promq.Sample, error) {
		// Per-sweep circuit breaker: once Prometheus has proven
		// unreachable (promCircuitThreshold consecutive transport
		// failures), every NEW query fast-fails for the rest of
		// the sweep instead of each of the ~40 Prom-backed checks
		// paying its own dial timeout. Already-memoized successes
		// still serve — the circuit only gates wire calls.
		if s.promCircuitOpen() {
			return nil, errPromCircuitOpen
		}
		// Run the shared flight on the sweep ctx (bounded by
		// snapshotListTimeout), never the first caller's PerCheck ctx:
		// a nearly-expired caller unblocks on its own ctx.Done() inside
		// getLive without aborting the HTTP query for concurrent waiters.
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		samples, queryErr := c.InstantQuery(lctx, endpoint, query)
		// Only feed the circuit when the flight's base ctx is still alive.
		base := s.ctx
		if base == nil {
			base = ctx
		}
		if base.Err() == nil {
			s.promNoteResult(queryErr)
		}
		return samples, queryErr
	})
	return v, err
}

// ErrNoPromEndpoint is returned when no Prometheus endpoint is configured.
var ErrNoPromEndpoint = errNoPromEndpoint

const (
	apiserverMetricsCacheTTL   = 30 * time.Minute
	apiserverMetricsProbeQuery = "count(apiserver_request_total)"
)

type apiMetricsCache struct {
	mu        sync.Mutex
	sf        singleflight.Group
	set       bool
	has       bool
	endpoint  string
	expiresAt time.Time
}

func (d *Deps) ensureAPIMetricsCache() *apiMetricsCache {
	if c := d.apiMetrics.Load(); c != nil {
		return c
	}
	nc := &apiMetricsCache{}
	if d.apiMetrics.CompareAndSwap(nil, nc) {
		return nc
	}
	return d.apiMetrics.Load()
}

// HasAPIServerMetrics reports whether Prometheus exposes any apiserver_*
// series (via count(apiserver_request_total)), caching positive and
// clean-empty responses per endpoint for 30m. Transient Prom errors and
// unconfigured endpoints are never cached so checks remain fail-closed.
func (d *Deps) HasAPIServerMetrics(ctx context.Context) (bool, error) {
	if ctx != nil && ctx.Err() != nil {
		return false, ctx.Err()
	}
	endpoint, err := d.PromEndpointCtx(ctx)
	if err != nil {
		return false, err
	}
	nowFn := d.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()

	cache := d.ensureAPIMetricsCache()
	cache.mu.Lock()
	if cache.set && cache.endpoint == endpoint && now.Before(cache.expiresAt) {
		has := cache.has
		cache.mu.Unlock()
		return has, nil
	}
	cache.mu.Unlock()

	type probeRes struct {
		has bool
	}
	ch := cache.sf.DoChan(endpoint, func() (any, error) {
		nowInner := nowFn()
		cache.mu.Lock()
		if cache.set && cache.endpoint == endpoint && nowInner.Before(cache.expiresAt) {
			has := cache.has
			cache.mu.Unlock()
			return probeRes{has: has}, nil
		}
		cache.mu.Unlock()

		probeCtx := ctx
		if probeCtx == nil {
			probeCtx = context.Background()
		}
		probeCtx, cancel := context.WithTimeout(context.WithoutCancel(probeCtx), snapshotListTimeout)
		if ctx != nil {
			if s, ok := ctx.Value(sweepCtxKey{}).(*sweepSnapshot); ok && s != nil && s.ctx != nil {
				stop := context.AfterFunc(s.ctx, cancel)
				defer stop()
			}
		}
		defer cancel()

		samples, err := d.PromQuery(probeCtx, apiserverMetricsProbeQuery)
		if err != nil {
			return nil, err
		}
		has := len(samples) > 0 && samples[0].Value > 0

		cache.mu.Lock()
		cache.set = true
		cache.has = has
		cache.endpoint = endpoint
		cache.expiresAt = nowInner.Add(apiserverMetricsCacheTTL)
		cache.mu.Unlock()
		return probeRes{has: has}, nil
	})
	var res singleflight.Result
	if ctx != nil {
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case res = <-ch:
		}
	} else {
		res = <-ch
	}
	if res.Err != nil {
		return false, res.Err
	}
	pr, ok := res.Val.(probeRes)
	if !ok {
		return false, nil
	}
	return pr.has, nil
}

// ShouldRunAPIServerPromQL reports whether apiserver_* PromQL queries should
// execute in the current cluster topology. Self-hosted clusters always return
// (true, nil). On hosted-k0smotron child clusters it checks the 30m-cached
// HasAPIServerMetrics probe: returning (false, nil) when Prometheus confirms no
// apiserver series exist, (false, ErrNoPromEndpoint) when unconfigured, or
// (false, err) on transient Prometheus failure so callers stay fail-closed.
func (d *Deps) ShouldRunAPIServerPromQL(ctx context.Context) (bool, error) {
	if !d.ClusterTopology(ctx).IsHostedControlPlane() {
		return true, nil
	}
	has, err := d.HasAPIServerMetrics(ctx)
	if err != nil {
		return false, err
	}
	return has, nil
}

// errPromCircuitOpen is the fast-fail PromQuery returns once the
// sweep's Prometheus circuit has tripped — the endpoint produced
// promCircuitThreshold consecutive transport failures, so further
// queries this sweep skip the wire entirely. It is a plain error,
// not a sentinel callers match on: every Prom-backed check already
// treats a PromQuery error as inconclusive/infra, which is exactly
// the right verdict for "Prometheus is down".
var errPromCircuitOpen = errors.New(
	"prometheus circuit open: endpoint unreachable this sweep")
