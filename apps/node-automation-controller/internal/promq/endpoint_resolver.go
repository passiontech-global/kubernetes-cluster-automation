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
	"net/http"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const defaultNegativeDetectTTL = 2 * time.Minute

type negCacheKey struct {
	mode   ObsBackendMode
	client *http.Client
}

type resolveFlight struct {
	done     chan struct{}
	endpoint string
	ok       bool
}

// EndpointResolver resolves a /api/v1/query URL from either explicit
// Setup-time configuration or live AutoDetectTarget probing.
// Negative detections (no reachable Prometheus/VictoriaMetrics backend)
// are cached for NegativeTTL (default 2m) and return ("", false) so
// callers skip PromQL cleanly instead of querying an unreachable default.
// Concurrent callers for the same (mode, client) share one in-flight
// probe instead of stampeding.
type EndpointResolver struct {
	ExplicitEndpoint string
	AutoDetect       bool
	Mode             ObsBackendMode
	NegativeTTL      time.Duration // 0 defaults to 2m; <0 disables negative caching
	Now              func() time.Time
	DetectFn         func(ctx context.Context, httpClient *http.Client, mode ObsBackendMode) (ObsTarget, bool)

	mu       sync.Mutex
	negUntil map[negCacheKey]time.Time
	flights  map[negCacheKey]*resolveFlight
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

	r.mu.Lock()
	if ttl > 0 {
		if until, negCached := r.negUntil[key]; negCached && nowFn().Before(until) {
			r.mu.Unlock()
			return "", false
		}
	}
	if ctx != nil && ctx.Err() != nil {
		r.mu.Unlock()
		target, detected := detect(ctx, httpClient, mode)
		if detected && target.QueryURL != "" {
			return target.QueryURL, true
		}
		return "", false
	}
	f := r.flights[key]
	if f == nil {
		f = &resolveFlight{done: make(chan struct{})}
		if r.flights == nil {
			r.flights = map[negCacheKey]*resolveFlight{}
		}
		r.flights[key] = f
		flightCtx := context.Background()
		if ctx != nil {
			flightCtx = context.WithoutCancel(ctx)
		}
		go r.runResolveFlight(flightCtx, key, httpClient, mode, ttl, nowFn, detect, f)
	}
	r.mu.Unlock()

	if ctx != nil {
		select {
		case <-f.done:
		case <-ctx.Done():
			return "", false
		}
	} else {
		<-f.done
	}
	return f.endpoint, f.ok
}

func (r *EndpointResolver) runResolveFlight(ctx context.Context, key negCacheKey, httpClient *http.Client,
	mode ObsBackendMode, ttl time.Duration, nowFn func() time.Time,
	detect func(context.Context, *http.Client, ObsBackendMode) (ObsTarget, bool), f *resolveFlight) {
	settled := false
	defer func() {
		if rec := recover(); rec != nil {
			r.mu.Lock()
			if r.flights[key] == f {
				delete(r.flights, key)
			}
			if !settled {
				f.endpoint, f.ok = "", false
				close(f.done)
				settled = true
			}
			r.mu.Unlock()
		}
	}()

	target, detected := detect(ctx, httpClient, mode)
	ep := ""
	ok := detected && target.QueryURL != ""
	if ok {
		ep = target.QueryURL
	}

	r.mu.Lock()
	if r.flights[key] == f {
		delete(r.flights, key)
		if ok {
			delete(r.negUntil, key)
		} else if ttl > 0 {
			if r.negUntil == nil {
				r.negUntil = map[negCacheKey]time.Time{}
			}
			r.negUntil[key] = nowFn().Add(ttl)
		}
	}
	r.mu.Unlock()

	f.endpoint, f.ok = ep, ok
	close(f.done)
	settled = true
}

// Invalidate clears any cached negative-probe entries and detaches any
// in-flight probes on r.
func (r *EndpointResolver) Invalidate() {
	if r == nil {
		return
	}
	r.mu.Lock()
	clear(r.negUntil)
	clear(r.flights)
	r.mu.Unlock()
}
