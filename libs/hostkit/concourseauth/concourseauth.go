// Package concourseauth implements dual-mode Concourse ATC
// authentication shared across Concourse clients:
//
//   - POST {base}/sky/issuer/token (newer web nodes), falling back
//     to {base}/sky/token when the issuer route 404s/405s — a 404/405
//     from BOTH endpoints latches the source into basic-auth mode
//     permanently (an old web node has no token endpoint at all).
//   - grant_type=password with the LOCAL_USERS credentials and the
//     fly client's scope set; client auth is the literal
//     "fly:Zmx5" basic pair the fly CLI sends to the token endpoint.
//   - The token is refreshed 60s before expiry under a singleflight:
//     concurrent callers share one mint, never a thundering herd.
//   - InvalidateToken compare-and-clears a failed bearer token so a
//     401 self-heals on the next call without wiping a fresher token.
//   - RecoverBasicOn401 resets ModeBasic -> ModeAuto (rate-limited by
//     1m backoff) so an upgraded ATC that starts requiring bearer
//     tokens recovers without restarting the client.
package concourseauth

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

const (
	// tokenRefreshMargin is how early before expiry a cached token is
	// considered stale — capped at half the token's TTL at store time so
	// a short-lived token never gets a refresh window wider than its
	// own lifetime.
	tokenRefreshMargin = 60 * time.Second

	// tokenMintTimeout bounds one token mint detached from the caller's
	// context so a single caller's cancellation does not abort a shared
	// singleflight mint.
	tokenMintTimeout = 15 * time.Second

	// tokenDefaultTTL applies when the token response omits expires_in.
	tokenDefaultTTL = time.Hour

	// tokenMaxTTL caps a token lifetime at 24h to guard against int64
	// overflow in time.Duration(expires_in) * time.Second and reject
	// multi-day token claims from a misbehaving endpoint.
	tokenMaxTTL = 24 * time.Hour

	// basicRecoveryBackoff bounds how often an API 401 in ModeBasic
	// resets the source to ModeAuto to probe token endpoints again.
	basicRecoveryBackoff = time.Minute

	// maxTokenBody caps a token-endpoint response at 64 KiB.
	maxTokenBody = 64 << 10

	// maxDrainBytes bounds keep-alive body draining on token responses.
	maxDrainBytes = 64 << 10

	// defaultHTTPClientTimeout bounds fallback HTTP requests when Config.HTTPClient is nil.
	defaultHTTPClientTimeout = 30 * time.Second
)

// Mode selects how TokenSource credentials an ATC request.
type Mode int

const (
	// ModeAuto tries OAuth2 bearer first; a 404/405 from both token
	// endpoints latches ModeBasic.
	ModeAuto Mode = iota
	// ModeBearer uses OAuth2 bearer tokens and treats subsequent
	// token-endpoint 404/405 responses as transient rollout errors.
	ModeBearer
	// ModeBasic sends HTTP Basic credentials on every request.
	ModeBasic
)

// String returns a human-readable mode name.
func (m Mode) String() string {
	switch m {
	case ModeAuto:
		return "auto"
	case ModeBearer:
		return "bearer"
	case ModeBasic:
		return "basic"
	default:
		return fmt.Sprintf("Mode(%d)", int(m))
	}
}

// Config configures a TokenSource for a single Concourse ATC endpoint.
type Config struct {
	BaseURL    string
	User       string
	Password   string
	HTTPClient *http.Client
	Now        func() time.Time
	Logger     *slog.Logger
}

type mintOutcome struct {
	token string
	basic bool
}

// TokenSource manages Concourse ATC credentials with thread-safe
// caching, singleflight token minting, expiry refresh, and automatic
// fallback to HTTP Basic auth on legacy ATC web nodes.
type TokenSource struct {
	client      *http.Client
	baseURL     string
	safeBaseURL string
	user        string
	pass        string
	form        string
	now         timex.Clock
	logger      *slog.Logger

	flight ledger.Singleflight[mintOutcome]

	mu           sync.Mutex
	mode         Mode
	token        string
	basicRetryAt time.Time
	refreshAt    time.Time
}

// NewTokenSource constructs a TokenSource for cfg. If HTTPClient is nil,
// a bounded-timeout same-origin client backed by httpx.PooledTransport(4, nil)
// is used. If HTTPClient has a nil CheckRedirect, a shallow copy with
// httpx.SameOriginRedirectPolicy is used so POST credentials cannot be
// replayed cross-origin on 307/308 redirects. If Now is nil, time.Now is
// used. If Logger is nil, slog.Default() is used at log time.
func NewTokenSource(cfg Config) *TokenSource {
	base := strings.TrimRight(cfg.BaseURL, "/")
	var parsedBase *url.URL
	if u, err := httpx.ParseHTTPBaseURL(base, httpx.AllowUserinfo()); err == nil {
		u.User = nil
		base = u.String()
		parsedBase = u
	} else if u, perr := url.Parse(base); perr == nil {
		u.User = nil
		u.RawQuery = ""
		u.ForceQuery = false
		u.Fragment = ""
		u.RawFragment = ""
		u.Path = strings.TrimRight(u.Path, "/")
		u.RawPath = strings.TrimRight(u.RawPath, "/")
		base = u.String()
		parsedBase = u
	}
	hc := httpx.EnsureSameOriginClient(cfg.HTTPClient, parsedBase, defaultHTTPClientTimeout, 4)
	return &TokenSource{
		client:      hc,
		baseURL:     base,
		safeBaseURL: base,
		user:        cfg.User,
		pass:        cfg.Password,
		now:         timex.NewClock(cfg.Now),
		logger:      cfg.Logger,
		form: url.Values{
			"grant_type": {"password"},
			"username":   {cfg.User},
			"password":   {cfg.Password},
			"scope":      {"openid profile email federated:id groups"},
		}.Encode(),
	}
}

func (ts *TokenSource) clock() time.Time {
	return ts.now.Now()
}

func (ts *TokenSource) log() *slog.Logger {
	if ts.logger != nil {
		return ts.logger
	}
	return slog.Default()
}

// Mode returns the current authentication mode.
func (ts *TokenSource) Mode() Mode {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.mode
}

// Authorize stamps credentials on req: Bearer when a token is available,
// HTTP Basic otherwise. It returns the bearer token placed on req (""
// for Basic auth) so a 401 handler can pass it to InvalidateToken and
// only clear the exact credential that failed.
func (ts *TokenSource) Authorize(ctx context.Context, req *http.Request) (string, error) {
	if req == nil {
		return "", errors.New("concourseauth: nil request")
	}
	tok, basic, err := ts.resolve(ctx)
	if err != nil {
		return "", err
	}
	if basic {
		req.SetBasicAuth(ts.user, ts.pass)
		return "", nil
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	return tok, nil
}

// InvalidateToken drops the cached bearer token after a 401 — ONLY
// when the cache still holds badToken (compare-and-clear), preventing
// concurrent 401s on an old token from wiping a fresher token already
// minted by another goroutine.
func (ts *TokenSource) InvalidateToken(badToken string) {
	if badToken == "" {
		return
	}
	ts.mu.Lock()
	if ts.token == badToken {
		ts.token = ""
		ts.refreshAt = time.Time{}
	}
	ts.mu.Unlock()
}

// RecoverBasicOn401 resets ModeBasic -> ModeAuto when the ATC API
// returns 401 in basic-auth mode (e.g., an upgraded web node that now
// requires OIDC bearer tokens), rate-limited by basicRecoveryBackoff.
func (ts *TokenSource) RecoverBasicOn401() bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.mode != ModeBasic {
		// Another caller already transitioned Basic -> Auto/Bearer.
		return true
	}
	now := ts.clock()
	if !ts.basicRetryAt.IsZero() && now.Before(ts.basicRetryAt) {
		return false
	}
	ts.mode = ModeAuto
	ts.basicRetryAt = now.Add(basicRecoveryBackoff)
	ts.log().Warn("concourse API returned 401 in basic-auth mode — resetting to auto to probe token endpoints",
		"concourse_url", ts.safeBaseURL)
	return true
}

func (ts *TokenSource) resolve(ctx context.Context) (token string, basic bool, err error) {
	ts.mu.Lock()
	if ts.mode == ModeBasic {
		ts.mu.Unlock()
		return "", true, nil
	}
	if ts.token != "" && ts.clock().Before(ts.refreshAt) {
		tok := ts.token
		ts.mu.Unlock()
		return tok, false, nil
	}
	ts.mu.Unlock()

	res, err := ts.flight.Do(ctx, func(flightCtx context.Context) (out mintOutcome, mintErr error) {
		// Re-check under ts.mu in case an adjacent singleflight completed
		// between our fast-path unlock and entering Do.
		ts.mu.Lock()
		if ts.mode == ModeBasic {
			ts.mu.Unlock()
			return mintOutcome{basic: true}, nil
		}
		if ts.token != "" && ts.clock().Before(ts.refreshAt) {
			tok := ts.token
			ts.mu.Unlock()
			return mintOutcome{token: tok}, nil
		}
		ts.mu.Unlock()

		defer func() {
			if r := recover(); r != nil {
				mintErr = fmt.Errorf("concourse token mint panicked: %v", r)
				ts.log().Error("concourse token mint panicked",
					"concourse_url", ts.safeBaseURL, "panic", r)
			}
		}()

		mintCtx, cancel := context.WithTimeout(flightCtx, tokenMintTimeout)
		defer cancel()

		tok, expires, isBasic, err := ts.mint(mintCtx)
		if err != nil {
			return mintOutcome{}, err
		}

		ts.mu.Lock()
		defer ts.mu.Unlock()
		if isBasic {
			if ts.mode == ModeBearer {
				// Bearer succeeded earlier; 404/405 on both token endpoints
				// during an ATC rollout is transient — never downgrade.
				ts.log().Warn("token endpoints returned 404/405 in bearer mode — keeping bearer auth",
					"concourse_url", ts.safeBaseURL)
				return mintOutcome{}, errors.New("concourse token endpoints unavailable (404/405) in bearer mode")
			}
			ts.mode = ModeBasic
			return mintOutcome{basic: true}, nil
		}

		ts.mode = ModeBearer
		ts.token = tok
		ts.basicRetryAt = time.Time{}
		margin := tokenRefreshMargin
		if half := expires.Sub(ts.clock()) / 2; half < margin {
			if half < 0 {
				half = 0
			}
			margin = half
		}
		ts.refreshAt = expires.Add(-margin)
		return mintOutcome{token: tok}, nil
	})
	if err != nil {
		return "", false, err
	}
	if res.basic {
		return "", true, nil
	}
	return res.token, false, nil
}

func (ts *TokenSource) mint(ctx context.Context) (string, time.Time, bool, error) {
	for _, path := range []string{"/sky/issuer/token", "/sky/token"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			ts.baseURL+path, strings.NewReader(ts.form))
		if err != nil {
			return "", time.Time{}, false, httpx.StripURLError(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		// The fly CLI's client pair on the token endpoint.
		req.SetBasicAuth("fly", "Zmx5")
		resp, err := ts.client.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
		if err != nil {
			return "", time.Time{}, false, httpx.StripURLError(err)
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
			ttl = tokenDefaultTTL
		case tr.ExpiresIn > int64(tokenMaxTTL/time.Second):
			ttl = tokenMaxTTL
		default:
			ttl = time.Duration(tr.ExpiresIn) * time.Second
		}
		return tr.AccessToken, ts.clock().Add(ttl), false, nil
	}
	// Both token endpoints absent — latch basic auth.
	return "", time.Time{}, true, nil
}
