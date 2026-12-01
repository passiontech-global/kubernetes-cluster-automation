// auth.go — dual-mode ATC authentication.
//
// Concourse web nodes accept two credential shapes on the team API:
// HTTP Basic (the LOCAL_USERS pair) and an OIDC-style bearer token
// minted by the web node's own token endpoint. Basic works
// everywhere but is checked per request; the bearer token is what
// the fly CLI uses and what newer/SSO-fronted deployments may
// require. This file implements the bearer path with automatic
// fallback:
//
//   - POST {base}/sky/issuer/token (newer web nodes), falling back
//     to {base}/sky/token when the issuer route 404s/405s — a 404/405
//     from BOTH endpoints latches the client into basic-auth mode
//     permanently (an old web node has no token endpoint at all).
//   - grant_type=password with the LOCAL_USERS credentials and the
//     fly client's scope set; client auth is the literal
//     "fly:Zmx5" basic pair the fly CLI sends to the token endpoint.
//   - The token is refreshed 60s before expiry under a singleflight:
//     concurrent callers share one mint, never a thundering herd.
//   - A 401 on a request that USED a bearer token invalidates the
//     cache and re-mints exactly once — a revoked/expired-early
//     token self-heals instead of failing the whole index fetch.
package concourse

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

// tokenRefreshMargin is how early before expiry a cached token is
// considered stale — clock skew between dispatcher and ATC plus the
// request flight time must not expire mid-call. It is capped at
// half the token's TTL at store time so a short-lived token never
// gets a refresh window wider than its own lifetime.
const tokenRefreshMargin = 60 * time.Second

// tokenMintTimeout bounds one token mint detached from the caller's
// context — the flight's waiters share the result, so a single
// caller's cancellation must not abort a mint others are waiting on.
const tokenMintTimeout = 15 * time.Second

// tokenDefaultTTL applies when the token response omits expires_in.
const tokenDefaultTTL = time.Hour

// tokenMaxTTL caps a token lifetime at 24h: expires_in is attacker-
// influenced server data, and time.Duration(expires_in) * time.Second
// overflows int64 for values beyond ~292y — clamping keeps the
// multiply inside the representable range and refuses to honor a
// multi-day token claim from a misbehaving endpoint.
const tokenMaxTTL = 24 * time.Hour

// basicRecoveryBackoff bounds how often an API 401 in authModeBasic
// resets the client to authModeAuto to probe token endpoints again.
const basicRecoveryBackoff = time.Minute

// authMode selects how authorize() credentials a request.
type authMode int

const (
	// authModeAuto tries bearer first; a token-endpoint 404/405
	// latches authModeBasic.
	authModeAuto authMode = iota
	authModeBearer
	authModeBasic
)

// atcAuth is the Client's lazily-built auth state. It is created
// exactly once — Client.authOnce (sync.Once, NOT c.mu) builds it and
// publishes it through Client.authPtr — so zero-value Clients (tests
// constructing Client literals) work unchanged and invalidateToken's
// compare-and-clear never contends with the index mutex.
type atcAuth struct {
	client      *http.Client // token-endpoint transport (same as API calls)
	baseURL     string       // trimmed SafeBaseURL — token paths are root-relative
	safeBaseURL string       // userinfo-stripped URL for logs
	user        string
	pass        string
	// form is the OAuth2 password-grant body, url-encoded ONCE at
	// build time — mint used to re-encode the same five fields on
	// every token request (and every /sky/token fallback retry).
	form string
	now  func() time.Time // nil -> time.Now

	mu           sync.Mutex
	mode         authMode
	token        string
	basicRetryAt time.Time
	// refreshAt is expiresAt minus the effective refresh margin —
	// the fast path treats the token as stale once now passes it.
	refreshAt time.Time
	// flight is the in-flight token mint — done closes when it
	// settles; waiters read the result fields after <-done.
	flight *tokenFlight
}

func (a *atcAuth) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

type tokenFlight struct {
	done    chan struct{}
	token   string
	expires time.Time
	basic   bool
	err     error
}

// ensureAuth returns the client's auth state, building it on first
// call. The build runs under authOnce — a sync.Once independent of
// c.mu — and the result is published through authPtr, so concurrent
// first callers share one construction and invalidateToken can read
// the pointer without taking any lock.
func (c *Client) ensureAuth() *atcAuth {
	c.authOnce.Do(func() {
		safe := c.trimmedBaseURL()
		c.authPtr.Store(&atcAuth{
			client:      c.httpClient(),
			baseURL:     safe,
			safeBaseURL: safe,
			user:        c.User,
			pass:        c.Password,
			now:         c.now,
			form: url.Values{
				"grant_type": {"password"},
				"username":   {c.User},
				"password":   {c.Password},
				"scope":      {"openid profile email federated:id groups"},
			}.Encode(),
		})
	})
	return c.authPtr.Load()
}

// authorize stamps credentials on req: bearer when a token is
// available, basic otherwise. It returns the bearer token it used
// ("" for basic auth or no token) so a 401 can invalidateToken the
// EXACT credential that failed — never a newer token another worker
// already re-minted.
func (c *Client) authorize(ctx context.Context, req *http.Request) (string, error) {
	return c.ensureAuth().authorize(ctx, req)
}

// invalidateToken drops the cached token after a 401 — but ONLY when
// the cache still holds badToken, the exact credential the failed
// request carried (compare-and-clear under a.mu). Without the match
// check, N workers whose requests all 401'd on the same dead token
// would each wipe the cache in turn, stampeding re-mints every time
// a fresher token lands.
func (c *Client) invalidateToken(badToken string) {
	if badToken == "" {
		return
	}
	a := c.authPtr.Load()
	if a == nil {
		return // auth never built — nothing cached to invalidate
	}
	a.mu.Lock()
	if a.token == badToken {
		a.token = ""
		a.refreshAt = time.Time{}
	}
	a.mu.Unlock()
}

// recoverBasicOn401 resets authModeBasic -> authModeAuto when the ATC
// API returns 401 in basic-auth mode (e.g., an upgraded web node that
// now requires OIDC bearer tokens), rate-limited by basicRecoveryBackoff.
func (c *Client) recoverBasicOn401() bool {
	a := c.authPtr.Load()
	if a == nil {
		return false
	}
	return a.recoverBasicOn401()
}

func (a *atcAuth) recoverBasicOn401() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.mode != authModeBasic {
		// Another worker already transitioned Basic -> Auto/Bearer.
		return true
	}
	now := a.clock()
	if !a.basicRetryAt.IsZero() && now.Before(a.basicRetryAt) {
		return false
	}
	a.mode = authModeAuto
	a.basicRetryAt = now.Add(basicRecoveryBackoff)
	logger().Warn("concourse API returned 401 in basic-auth mode — resetting to auto to probe token endpoints",
		"concourse_url", a.safeBaseURL)
	return true
}

func (a *atcAuth) authorize(ctx context.Context, req *http.Request) (string, error) {
	a.mu.Lock()
	if a.mode == authModeBasic {
		a.mu.Unlock()
		req.SetBasicAuth(a.user, a.pass)
		return "", nil
	}
	// Fast path: cached token still fresh (refreshAt already folds
	// in the min(margin, ttl/2) cap computed at store time).
	if a.token != "" && a.clock().Before(a.refreshAt) {
		tok := a.token
		a.mu.Unlock()
		req.Header.Set("Authorization", "Bearer "+tok)
		return tok, nil
	}
	// Singleflight: one mint at a time; everyone waits on done —
	// INCLUDING the caller that opened the flight, so leader and
	// waiter share one code path below.
	if a.flight == nil {
		f := new(tokenFlight{done: make(chan struct{})})
		a.flight = f
		// The mint runs DETACHED from this caller's ctx: the flight
		// is shared, so one worker's cancellation must not fail a
		// mint the other seven are waiting on. WithoutCancel keeps
		// values; the 15s timeout bounds a wedged ATC.
		mintCtx, cancel := context.WithTimeout(
			context.WithoutCancel(ctx), tokenMintTimeout)
		go func() {
			defer cancel()
			settled := false
			defer func() {
				if r := recover(); r != nil {
					a.mu.Lock()
					if a.flight == f {
						a.flight = nil
					}
					if !settled {
						f.err = fmt.Errorf("concourse token mint panicked: %v", r)
						close(f.done)
						settled = true
					}
					a.mu.Unlock()
					logger().Error("concourse token mint panicked",
						"concourse_url", a.safeBaseURL, "panic", r)
				}
			}()
			token, expires, basic, err := a.mint(mintCtx)
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.flight == f {
				a.flight = nil
			}
			if err == nil {
				if basic {
					if a.mode == authModeBearer {
						// Bearer succeeded earlier; 404/405 on both token
						// endpoints during an ATC rollout is transient —
						// never downgrade to Basic.
						basic = false
						err = errors.New("concourse token endpoints unavailable (404/405) in bearer mode")
						logger().Warn("token endpoints returned 404/405 in bearer mode — keeping bearer auth",
							"concourse_url", a.safeBaseURL)
					} else {
						a.mode = authModeBasic
					}
				} else {
					a.mode = authModeBearer
					a.token = token
					a.basicRetryAt = time.Time{}
					// Refresh margin: early enough to absorb clock
					// skew + flight time, but never wider than half
					// the TTL — a 90s token with a 60s margin would
					// be stale before it was ever used.
					margin := tokenRefreshMargin
					if half := expires.Sub(a.clock()) / 2; half < margin {
						if half < 0 {
							half = 0
						}
						margin = half
					}
					a.refreshAt = expires.Add(-margin)
				}
			}
			f.token, f.expires, f.basic, f.err = token, expires, basic, err
			close(f.done)
			settled = true
		}()
	}
	f := a.flight
	a.mu.Unlock()

	select {
	case <-f.done:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if f.err != nil {
		return "", f.err
	}
	if f.basic {
		req.SetBasicAuth(a.user, a.pass)
		return "", nil
	}
	req.Header.Set("Authorization", "Bearer "+f.token)
	return f.token, nil
}

// maxTokenBody caps a token-endpoint response at 64 KiB (a JWT plus a
// little metadata) — anything longer is a wedged/hostile peer, not a
// bigger token.
const maxTokenBody = 64 << 10

// mint performs the token request, returning (token, expiry, basic,
// err). basic=true means both token endpoints 404/405'd — latch
// basic-auth mode.
func (a *atcAuth) mint(ctx context.Context) (string, time.Time, bool, error) {
	for _, path := range []string{"/sky/issuer/token", "/sky/token"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			a.baseURL+path, strings.NewReader(a.form))
		if err != nil {
			return "", time.Time{}, false, stripURLError(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		// The fly CLI's client pair on the token endpoint.
		req.SetBasicAuth("fly", "Zmx5")
		resp, err := a.client.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
		if err != nil {
			return "", time.Time{}, false, stripURLError(err)
		}
		if resp.StatusCode == http.StatusNotFound ||
			resp.StatusCode == http.StatusMethodNotAllowed {
			// Check 404/405 fallback BEFORE reading/enforcing maxTokenBody
			// so a verbose proxy/ingress 404 page cannot block legacy fallback.
			httpx.DrainAndClose(resp.Body, maxDrainBytes)
			continue
		}
		if resp.StatusCode/100 != 2 {
			httpx.DrainAndClose(resp.Body, maxDrainBytes)
			return "", time.Time{}, false,
				fmt.Errorf("token endpoint %s: status %d", path, resp.StatusCode)
		}
		body, err := httpx.ReadAllBounded(resp.Body, maxTokenBody)
		httpx.DrainAndClose(resp.Body, maxDrainBytes)
		if err != nil {
			return "", time.Time{}, false, fmt.Errorf("token endpoint %s: %w", path, err)
		}
		var tr struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   int64  `json:"expires_in"`
		}
		if err := json.Unmarshal(body, &tr); err != nil {
			return "", time.Time{}, false,
				fmt.Errorf("token endpoint %s: decode: %w", path, err)
		}
		if tr.AccessToken == "" {
			return "", time.Time{}, false,
				fmt.Errorf("token endpoint %s: empty access_token", path)
		}
		var ttl time.Duration
		switch {
		case tr.ExpiresIn <= 0:
			// Missing or nonsensical — fall back to the default.
			ttl = tokenDefaultTTL
		case tr.ExpiresIn > int64(tokenMaxTTL/time.Second):
			// Clamp instead of multiplying: the raw multiply can
			// overflow int64 and wrap the expiry into the past.
			ttl = tokenMaxTTL
		default:
			ttl = time.Duration(tr.ExpiresIn) * time.Second
		}
		return tr.AccessToken, a.clock().Add(ttl), false, nil
	}
	// Both token endpoints are absent — this web node predates OIDC
	// tokens; latch basic auth permanently.
	return "", time.Time{}, true, nil
}
