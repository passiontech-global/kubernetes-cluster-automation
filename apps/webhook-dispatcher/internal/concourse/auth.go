// auth.go — dual-mode ATC authentication wired to hostkit's shared
// concourseauth.TokenSource (bearer token minted at /sky/issuer/token
// with /sky/token fallback, singleflight caching, 401 self-healing,
// and automatic basic-auth fallback on legacy web nodes).
package concourse

import (
	"context"
	"net/http"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/concourseauth"
)

// ensureAuth returns the client's shared TokenSource, building it on
// first call. The build runs under authOnce — a sync.Once independent
// of c.mu — and the result is published through authPtr, so concurrent
// first callers share one construction and invalidateToken can read
// the pointer without taking any lock.
func (c *Client) ensureAuth() *concourseauth.TokenSource {
	c.authOnce.Do(func() {
		safe := c.trimmedBaseURL()
		c.authPtr.Store(concourseauth.NewTokenSource(concourseauth.Config{
			BaseURL:    safe,
			User:       c.cfg.User,
			Password:   c.cfg.Password,
			HTTPClient: c.httpClient(),
			Now:        c.cfg.now,
			Logger:     logger(),
		}))
	})
	return c.authPtr.Load()
}

// authorize stamps credentials on req: bearer when a token is
// available, basic otherwise. It returns the bearer token it used
// ("" for basic auth or no token) so a 401 can invalidateToken the
// EXACT credential that failed — never a newer token another worker
// already re-minted.
func (c *Client) authorize(ctx context.Context, req *http.Request) (string, error) {
	return c.ensureAuth().Authorize(ctx, req)
}

// invalidateToken drops the cached token after a 401 — but ONLY when
// the cache still holds badToken (compare-and-clear inside TokenSource).
func (c *Client) invalidateToken(badToken string) {
	if badToken == "" {
		return
	}
	if ts := c.authPtr.Load(); ts != nil {
		ts.InvalidateToken(badToken)
	}
}

// recoverBasicOn401 resets ModeBasic -> ModeAuto when the ATC API
// returns 401 in basic-auth mode (rate-limited inside TokenSource).
func (c *Client) recoverBasicOn401() bool {
	ts := c.authPtr.Load()
	if ts == nil {
		return false
	}
	return ts.RecoverBasicOn401()
}
