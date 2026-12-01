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

// EndpointResolver resolves a /api/v1/query URL from either explicit
// Setup-time configuration or live AutoDetectTarget probing.
// Negative detections (no reachable Prometheus/VictoriaMetrics backend)
// are cached for NegativeTTL (default 2m) and return ("", false) so
// callers skip PromQL cleanly instead of querying an unreachable default.
type EndpointResolver struct {
	ExplicitEndpoint string
	AutoDetect       bool
	Mode             ObsBackendMode
	NegativeTTL      time.Duration // 0 defaults to 2m; <0 disables negative caching
	Now              func() time.Time
	DetectFn         func(ctx context.Context, httpClient *http.Client, mode ObsBackendMode) (ObsTarget, bool)

	mu       sync.Mutex
	negUntil map[negCacheKey]time.Time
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

	if ttl > 0 {
		now := nowFn()
		r.mu.Lock()
		until, negCached := r.negUntil[key]
		r.mu.Unlock()
		if negCached && now.Before(until) {
			return "", false
		}
	}

	detect := r.DetectFn
	if detect == nil {
		detect = AutoDetectTarget
	}
	target, detected := detect(ctx, httpClient, mode)
	if detected && target.QueryURL != "" {
		r.mu.Lock()
		delete(r.negUntil, key)
		r.mu.Unlock()
		return target.QueryURL, true
	}

	if ttl > 0 && (ctx == nil || ctx.Err() == nil) {
		r.mu.Lock()
		if r.negUntil == nil {
			r.negUntil = map[negCacheKey]time.Time{}
		}
		r.negUntil[key] = nowFn().Add(ttl)
		r.mu.Unlock()
	}
	return "", false
}

// Invalidate clears any cached negative-probe entries on r.
func (r *EndpointResolver) Invalidate() {
	if r == nil {
		return
	}
	r.mu.Lock()
	clear(r.negUntil)
	r.mu.Unlock()
}
