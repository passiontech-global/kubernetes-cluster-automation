// endpoint_resolver.go — unified Prometheus / VictoriaMetrics endpoint
// resolution for periodic modules and health checks: reads
// HEALTH_PROMETHEUS_QUERY_URL / HEALTH_HTTP_CONTENT_URL +
// NODE_AUTOMATION_OBS_BACKEND once at Setup, and in auto-detect mode
// probes via AutoDetectTarget with a bounded negative-probe cache TTL
// (2m). Only returns a query URL when detection succeeds (detected ==
// true), so absent Prometheus/VictoriaMetrics never falls back to an
// unreachable default URL (B6).
package promq

import (
	"context"
	"fmt"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

const defaultNegativeDetectTTL = 2 * time.Minute

type negCacheKey struct {
	mode   ObsBackendMode
	client *http.Client
}

type resolveOutcome struct {
	endpoint string
	ok       bool
}

type resolveSlot struct {
	sf    ledger.Singleflight[resolveOutcome]
	refs  int
	epoch uint64
}

// EndpointResolver resolves a /api/v1/query URL from either explicit
// Setup-time configuration or live AutoDetectTarget probing.
// Negative detections (no reachable Prometheus/VictoriaMetrics backend)
// are cached for NegativeTTL (default 2m) and return ("", false) so
// callers skip PromQL cleanly instead of querying an unreachable default.
// Concurrent callers for the same (mode, client) share one in-flight
// probe instead of stampeding.
type EndpointResolver struct {
	ExplicitEndpoint  string
	AutoDetect        bool
	Mode              ObsBackendMode
	NegativeTTL       time.Duration // 0 defaults to 2m; <0 disables negative caching
	Now               func() time.Time
	DetectFn          func(ctx context.Context, httpClient *http.Client, mode ObsBackendMode) (ObsTarget, bool)
	DetectExcludingFn func(ctx context.Context, httpClient *http.Client, mode ObsBackendMode, excludeQueryURL string) (ObsTarget, bool)

	mu       sync.Mutex
	epoch    uint64
	negUntil map[negCacheKey]time.Time
	flights  map[negCacheKey]*resolveSlot
}

// NewEndpointResolverFromEnv resolves HEALTH_PROMETHEUS_QUERY_URL,
// HEALTH_HTTP_CONTENT_URL, and NODE_AUTOMATION_OBS_BACKEND once at
// Setup. When neither URL env var is set, AutoDetect is armed with an
// empty ExplicitEndpoint. defaultHealthURL is used only when
// HEALTH_HTTP_CONTENT_URL is resolved alongside another explicit knob.
func NewEndpointResolverFromEnv(defaultHealthURL string) *EndpointResolver {
	mode := EnvObsBackendMode()
	promExplicit := envx.IsSet("HEALTH_PROMETHEUS_QUERY_URL")
	httpExplicit := envx.IsSet("HEALTH_HTTP_CONTENT_URL")
	if !promExplicit && !httpExplicit {
		return &EndpointResolver{
			AutoDetect: true,
			Mode:       mode,
		}
	}
	endpoint, err := ResolveEndpoint(
		envx.Getenv("HEALTH_PROMETHEUS_QUERY_URL", ""),
		envx.Getenv("HEALTH_HTTP_CONTENT_URL", defaultHealthURL),
	)
	if err != nil {
		endpoint = ""
	}
	return &EndpointResolver{
		ExplicitEndpoint: endpoint,
		AutoDetect:       false,
		Mode:             mode,
	}
}

// Resolve returns the active /api/v1/query URL and true if an endpoint
// is configured or live-detected. When AutoDetect is enabled and no
// backend responds healthy, Resolve caches the negative probe for
// NegativeTTL and returns ("", false).
func (r *EndpointResolver) Resolve(ctx context.Context, httpClient *http.Client) (string, bool) {
	if r == nil {
		return "", false
	}
	if !r.AutoDetect {
		if r.ExplicitEndpoint == "" {
			return "", false
		}
		return r.ExplicitEndpoint, true
	}

	mode, ok := ParseObsBackendMode(string(r.Mode))
	if !ok {
		mode = ObsBackendAuto
	}
	clientKey := httpClient
	if clientKey == nil {
		clientKey = defaultHTTPClient
	}
	ttl := r.NegativeTTL
	if ttl == 0 {
		ttl = defaultNegativeDetectTTL
	}
	nowFn := r.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	key := negCacheKey{mode: mode, client: clientKey}

	detect := r.DetectFn
	if detect == nil {
		detect = AutoDetectTarget
	}

	if ctx != nil && ctx.Err() != nil {
		return "", false
	}

	r.mu.Lock()
	if ttl > 0 {
		if until, negCached := r.negUntil[key]; negCached {
			rem := until.Sub(nowFn())
			if rem > 0 && rem <= ttl {
				r.mu.Unlock()
				return "", false
			}
			delete(r.negUntil, key)
		}
	}
	slot := r.flights[key]
	if slot == nil {
		slot = &resolveSlot{epoch: r.epoch}
		if r.flights == nil {
			r.flights = map[negCacheKey]*resolveSlot{}
		}
		r.flights[key] = slot
	}
	slot.refs++
	r.mu.Unlock()

	defer func() {
		r.mu.Lock()
		slot.refs--
		if slot.refs == 0 && r.flights[key] == slot {
			delete(r.flights, key)
		}
		r.mu.Unlock()
	}()

	flightCtx := ctx
	if flightCtx == nil {
		flightCtx = context.Background()
	}
	out, err := slot.sf.Do(flightCtx, func(fctx context.Context) (res resolveOutcome, _ error) {
		defer func() {
			if rec := recover(); rec != nil {
				logf.FromContext(fctx).Error(
					fmt.Errorf("panic: %v\n%s", rec, debug.Stack()),
					"observability endpoint resolve panicked",
					"mode", mode,
				)
			}
		}()

		target, detected := detect(fctx, httpClient, mode)
		if detected && target.QueryURL != "" {
			res = resolveOutcome{endpoint: target.QueryURL, ok: true}
		}

		now := nowFn()
		r.mu.Lock()
		if r.epoch == slot.epoch {
			if res.ok {
				delete(r.negUntil, key)
			} else if ttl > 0 && fctx.Err() == nil && flightCtx.Err() == nil {
				if r.negUntil == nil {
					r.negUntil = map[negCacheKey]time.Time{}
				}
				r.pruneNegCacheLocked(now, ttl)
				r.negUntil[key] = now.Add(ttl)
			}
		}
		r.mu.Unlock()
		return res, nil
	})
	if err != nil {
		return "", false
	}
	return out.endpoint, out.ok
}

func (r *EndpointResolver) pruneNegCacheLocked(now time.Time, ttl time.Duration) {
	for k, until := range r.negUntil {
		rem := until.Sub(now)
		if rem <= 0 || rem > ttl {
			delete(r.negUntil, k)
		}
	}
	for len(r.negUntil) >= maxDetectCacheEntries {
		var oldestKey negCacheKey
		var earliest time.Time
		first := true
		for k, until := range r.negUntil {
			if first || until.Before(earliest) {
				oldestKey, earliest, first = k, until, false
			}
		}
		delete(r.negUntil, oldestKey)
	}
}

// ResolveExcluding bypasses a cached/degraded auto-detected endpoint
// (e.g. vmauth returning 502/503/504) and probes remaining candidates
// directly (e.g. vmsingle:8428). Explicit endpoints are never
// redirected.
func (r *EndpointResolver) ResolveExcluding(ctx context.Context, httpClient *http.Client, excludeEndpoint string) (string, bool) {
	if r == nil || !r.AutoDetect || excludeEndpoint == "" {
		return "", false
	}
	if ctx != nil && ctx.Err() != nil {
		return "", false
	}
	mode, ok := ParseObsBackendMode(string(r.Mode))
	if !ok {
		mode = ObsBackendAuto
	}
	detectExcl := r.DetectExcludingFn
	if detectExcl == nil {
		if r.DetectFn != nil {
			return "", false
		}
		detectExcl = AutoDetectTargetExcluding
	}
	clientKey := httpClient
	if clientKey == nil {
		clientKey = defaultHTTPClient
	}
	key := negCacheKey{mode: mode, client: clientKey}
	target, detected := detectExcl(ctx, httpClient, mode, excludeEndpoint)
	if !detected || target.QueryURL == "" || target.QueryURL == excludeEndpoint {
		return "", false
	}
	r.mu.Lock()
	delete(r.negUntil, key)
	r.mu.Unlock()
	return target.QueryURL, true
}

// Invalidate clears any cached negative-probe entries and detaches any
// in-flight probes on r.
func (r *EndpointResolver) Invalidate() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.epoch++
	clear(r.negUntil)
	clear(r.flights)
	r.mu.Unlock()
}
