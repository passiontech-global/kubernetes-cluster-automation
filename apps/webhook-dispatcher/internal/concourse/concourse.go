// Package concourse implements the small slice of the Concourse ATC
// API the dispatcher needs: listing pipelines and their resources to
// build a repo -> resource index, and POSTing resource check webhooks.
//
// The package is split by concern: this file owns the Client value,
// its HTTP/check-webhook surface and the shared error/URL helpers;
// index.go owns the singleflight cache machinery (Resources /
// EnsureIndex / Refresh / RefreshIndex); match.go owns repo
// normalization, the index fetch itself and the O(1) Match lookup.
package concourse

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/concourseauth"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// Resource is one Concourse resource pinned to a GitHub repo. Repo is
// the normalized "org/repo" form produced by NormalizeRepo.
type Resource struct {
	Team     string
	Pipeline string
	Name     string
	Type     string
	Repo     string
	// InstanceVarsQuery is the pipeline's instance_vars rendered as
	// the ATC dot-notation query fragment ("vars.k=<json>&…", "" for
	// non-instanced pipelines). Instanced pipelines only resolve
	// their config/checks under ?vars.<key>=, so the fragment
	// rides every Resource and is appended to both the /config
	// fetch and the check-webhook POST.
	InstanceVarsQuery string
}

// Config holds the immutable configuration for a Concourse ATC Client.
type Config struct {
	BaseURL string // e.g. http://concourse-web:8080
	// Team is the legacy single-team setting, used when Teams is empty.
	Team string
	// Teams lists one or more Concourse teams to index and dispatch to.
	// Entries are trimmed, empty entries skipped, and duplicates removed
	// preserving order. When non-empty, Teams takes precedence over Team;
	// if both are empty, the client defaults to ["main"].
	Teams        []string
	User         string // basic auth, parsed from LOCAL_USERS
	Password     string
	WebhookToken string // CI_WEBHOOK_TOKEN, sent as webhook_token=…

	// HTTP is the client used for ATC calls; nil -> default 15s-timeout
	// same-origin client. When CheckRedirect is nil, NewClient shallow-copies
	// it with httpx.SameOriginRedirectPolicy so tokens/auth cannot replay
	// cross-origin.
	HTTP *http.Client

	// IndexTTL bounds how long the resource index is served from
	// cache before a refresh; zero -> 1 minute.
	IndexTTL time.Duration

	// MinRefreshInterval bounds forced Refresh calls — zero-match
	// deliveries for repos with no pipeline would otherwise refetch
	// the whole index on every push. Zero -> 30 seconds.
	MinRefreshInterval time.Duration

	// NegCacheTTL is the cold-start negative-cache window: when a
	// fetch fails with NO index to serve, Resources callers used to
	// each stamp a fresh attempt and start their own fetch — N
	// concurrent first deliveries serialized N doomed index
	// rebuilds at a flapping ATC. The shared error is returned
	// instead for this window. Zero -> 3 seconds.
	NegCacheTTL time.Duration

	// now is the internal clock — nil means time.Now. Seam for the
	// index tests: they advance it instead of sleeping across real
	// TTL/backoff windows. Production code leaves it nil.
	now func() time.Time
}

// Client talks to one or more Concourse ATC teams. Construct via
// NewClient; its configuration is immutable after construction,
// isolated from the runtime cache and synchronization state below.
type Client struct {
	cfg  Config
	http *http.Client
	now  timex.Clock

	// Precomputed URL prefixes derived from cfg in NewClient so
	// CheckWebhook and getJSON never re-parse BaseURL or re-escape
	// Team/WebhookToken per call.
	cachedSafeBaseURL string
	cachedTrimmedBase string
	teams             []string
	teamPrefixes      map[string]string
	cachedTokenQuery  string

	// mu guards the index cache fields below. It is a RWMutex so the
	// per-delivery Match read path takes only RLock — webhook volume
	// is read-dominated and the publish path replaces the snapshot
	// wholesale, never mutating it in place.
	mu sync.RWMutex

	// index is the last successfully fetched index; lookup is its
	// (type, repo) -> resources map, built once per fetch publish so
	// the per-delivery match is a map hit (Client.Match) instead of a
	// linear scan of every resource in the team. Both are replaced
	// wholesale on publish — never mutated in place — so serving a
	// snapshot is race-free and Match returns value copies.
	index             []Resource
	lookup            map[indexKey][]Resource
	pipelineUpdated   map[pipelineKey]int64
	fetchedAt         time.Time
	lastFetchStart    time.Time
	lastFullFetchedAt time.Time
	// lastAttemptAt stamps the start of the most recent fetch attempt
	// made by Resources — success or failure — so a failed fetch backs
	// off instead of letting every caller block on a fresh fetch
	// against a dead ATC, and callers arriving mid-fetch are served
	// the current index rather than queueing a second fetch. It
	// belongs to Resources alone: Refresh throttles on its own
	// lastForceRefreshAt clock, so one entry point's attempt stamp
	// never masks the other's.
	lastAttemptAt time.Time
	// lastForceRefreshAt stamps the most recent forced Refresh
	// attempt, throttling Refresh to MinRefreshInterval. It is kept
	// separate from lastAttemptAt: a zero-match delivery's forced
	// refresh must not be suppressed by an unrelated Resources cache
	// miss that just stamped its own attempt, and a Refresh attempt
	// must never double as Resources' backoff stamp.
	lastForceRefreshAt time.Time
	// flight is the in-flight index fetch, if any. Starting a fetch
	// installs a fresh flight under the lock and closes its done
	// channel — only when that fetch itself settles — so concurrent
	// starters never clear each other's in-flight marker. Cold-start
	// callers (no index to serve) capture the channel and wait on it,
	// sharing the in-flight fetch's result instead of stampeding the
	// ATC with duplicate full-index fetches.
	flight *fetchFlight
	// lastErr/lastErrAt are the cold-start negative cache — see
	// NegCacheTTL. Written under c.mu on any fetch failure EXCEPT a
	// caller-cancelled context (not an ATC failure), cleared on
	// success; consulted only while c.index == nil.
	lastErr   error
	lastErrAt time.Time

	// shutdownCtx/shutdownCancel cancel detached background index
	// fetches during graceful shutdown; activeFetches/fetchDone track
	// running runFetch goroutines under c.mu so Close can await them
	// without spawning a waiter goroutine.
	shutdownOnce   sync.Once
	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc
	closed         bool
	activeFetches  int
	fetchDone      chan struct{}

	// auth is the lazily-built dual-mode credential state (bearer
	// token with basic fallback — see auth.go). It is built ONCE via
	// authOnce — sync.Once, not c.mu — and published through authPtr
	// so invalidateToken's compare-and-clear never has to take the
	// index mutex (or observe a half-built state).
	authOnce sync.Once
	authPtr  atomic.Pointer[concourseauth.TokenSource]
}

// NewClient validates cfg and returns a Client with an immutable copy
// of the configuration and precomputed, credential-stripped URL prefixes.
func NewClient(cfg Config) (*Client, error) {
	base := strings.TrimSpace(cfg.BaseURL)
	if base == "" {
		return nil, errors.New("concourse: BaseURL is required")
	}
	u, err := httpx.ParseHTTPBaseURL(base, httpx.AllowUserinfo())
	if err != nil {
		return nil, fmt.Errorf("concourse: invalid BaseURL: %w", err)
	}
	if cfg.IndexTTL < 0 {
		return nil, fmt.Errorf("concourse: IndexTTL must not be negative (%v)", cfg.IndexTTL)
	}
	if cfg.MinRefreshInterval < 0 {
		return nil, fmt.Errorf("concourse: MinRefreshInterval must not be negative (%v)", cfg.MinRefreshInterval)
	}
	if cfg.NegCacheTTL < 0 {
		return nil, fmt.Errorf("concourse: NegCacheTTL must not be negative (%v)", cfg.NegCacheTTL)
	}

	cfg.BaseURL = base
	teams := resolveTeams(cfg.Teams, cfg.Team)
	cfg.Teams = slices.Clone(teams)
	cfg.Team = teams[0]
	teamPrefixes := make(map[string]string, len(teams))
	for _, team := range teams {
		teamPrefixes[team] = "/api/v1/teams/" + url.PathEscape(team) + "/"
	}
	safe := stripBaseURLUserinfo(base)
	baseURL := *u
	baseURL.User = nil
	hc := httpx.EnsureSameOriginClient(cfg.HTTP, &baseURL, 15*time.Second, 32)
	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())
	return &Client{
		cfg:               cfg,
		http:              hc,
		now:               timex.NewClock(cfg.now),
		cachedSafeBaseURL: safe,
		cachedTrimmedBase: baseURL.String(),
		teams:             teams,
		teamPrefixes:      teamPrefixes,
		cachedTokenQuery:  "?webhook_token=" + url.QueryEscape(cfg.WebhookToken),
		shutdownCtx:       shutdownCtx,
		shutdownCancel:    shutdownCancel,
	}, nil
}

func resolveTeams(teams []string, single string) []string {
	var out []string
	seen := make(map[string]struct{}, len(teams)+1)
	for _, t := range teams {
		if t = strings.TrimSpace(t); t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	if len(out) > 0 {
		return out
	}
	if t := strings.TrimSpace(single); t != "" {
		return []string{t}
	}
	return []string{"main"}
}

// statusError carries the HTTP status of a failed ATC call so callers
// can distinguish 404 (the object is gone — e.g. a pipeline deleted
// between the listing and its resource fetch) from transient failures
// that must keep last-known data.
type statusError struct {
	status int
	path   string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("GET %s: unexpected status %d", e.path, e.status)
}

// stripURLError unwraps *url.Error via httpx.StripURLError so query
// credentials/userinfo never leak into error logs.
func stripURLError(err error) error {
	return httpx.StripURLError(err)
}

func stripBaseURLUserinfo(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		u.User = nil
		return u.String()
	}
	return raw
}

// SafeBaseURL renders BaseURL with any userinfo stripped — a Concourse
// URL may carry basic-auth credentials in the authority, and the
// value is logged on startup and every index refresh/failure. Logs
// must never see them.
func (c *Client) SafeBaseURL() string {
	return c.cachedSafeBaseURL
}

// Team returns the primary (first) configured Concourse ATC team name.
func (c *Client) Team() string {
	if len(c.teams) == 0 {
		return c.cfg.Team
	}
	return c.teams[0]
}

// Teams returns a copy of all configured Concourse ATC team names in order.
func (c *Client) Teams() []string {
	return slices.Clone(c.teams)
}

// CloseIdleConnections closes idle connections on the client's
// configured HTTP transport, if any.
func (c *Client) CloseIdleConnections() {
	if c == nil || c.http == nil {
		return
	}
	c.http.CloseIdleConnections()
}

// Close stops new background index fetches, cancels any in-flight
// detached runFetch goroutines, waits for them to exit or for ctx to
// expire, and closes idle HTTP connections. Safe to call repeatedly or
// on a nil receiver.
func (c *Client) Close(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	c.closed = true
	cancel := c.shutdownCancel
	done := c.fetchDone
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	var err error
	if done != nil {
		if ctx == nil {
			<-done
		} else {
			select {
			case <-done:
			case <-ctx.Done():
				err = ctx.Err()
			}
		}
	}
	c.CloseIdleConnections()
	return err
}

func (c *Client) safeBaseURL() string { return c.SafeBaseURL() }

func (c *Client) trimmedBaseURL() string {
	return c.cachedTrimmedBase
}

func (c *Client) webhookTokenQuery() string {
	return c.cachedTokenQuery
}

// SameOriginRedirectPolicy builds an http.Client CheckRedirect that
// allows redirects only back to the origin of base (via
// httpx.SameOriginRedirectPolicy).
func SameOriginRedirectPolicy(base string) func(*http.Request, []*http.Request) error {
	bu, err := url.Parse(base)
	if err != nil {
		bu = nil
	}
	return httpx.SameOriginRedirectPolicy(bu)
}

func (c *Client) httpClient() *http.Client {
	if c.http != nil {
		return c.http
	}
	return c.cfg.HTTP
}

func (c *Client) ttl() time.Duration {
	if c.cfg.IndexTTL > 0 {
		return c.cfg.IndexTTL
	}
	return time.Minute
}

func (c *Client) minRefreshInterval() time.Duration {
	if c.cfg.MinRefreshInterval > 0 {
		return c.cfg.MinRefreshInterval
	}
	return 30 * time.Second
}

func (c *Client) negCacheTTL() time.Duration {
	if c.cfg.NegCacheTTL > 0 {
		return c.cfg.NegCacheTTL
	}
	return 3 * time.Second
}

// maxIncrementalAge bounds how long incremental last_updated skips can
// defer a full /config sweep: even under ATC/dispatcher clock skew a
// stale pipeline config cannot stay pinned past this window.
func (c *Client) maxIncrementalAge() time.Duration {
	return 10 * c.ttl()
}

// CheckWebhook POSTs the resource's check webhook. The webhook_token
// query param is the credential, so no basic auth is sent. It returns
// the ATC status code so the caller can classify warn vs error;
// transport errors return 0.
func (c *Client) CheckWebhook(ctx context.Context, r Resource) (int, error) {
	team := r.Team
	if team == "" {
		team = c.Team()
	}
	u := c.trimmedBaseURL() + c.teamAPIPath(team,
		"pipelines/"+url.PathEscape(r.Pipeline)+
			"/resources/"+url.PathEscape(r.Name)+"/check/webhook") +
		c.webhookTokenQuery()
	if r.InstanceVarsQuery != "" {
		// Instanced pipelines check under their instance vars —
		// without ?vars.<key>= the ATC can't resolve which instance
		// to check (and may 404 the resource outright).
		u += "&" + r.InstanceVarsQuery
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		// url.Parse failures surface as *url.Error embedding the raw
		// URL — webhook_token included. Unwrap like the Do path.
		return 0, stripURLError(err)
	}
	resp, err := c.httpClient().Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		// Do wraps transport failures in *url.Error, which embeds the
		// full request URL — webhook_token included — and would leak
		// the token into error logs. Return only the wrapped error.
		return 0, stripURLError(err)
	}
	defer httpx.DrainAndClose(resp.Body, maxDrainBytes)
	return resp.StatusCode, nil
}

const maxDrainBytes = 64 << 10

func (c *Client) teamAPIPath(team, p string) string {
	if prefix, ok := c.teamPrefixes[team]; ok {
		return prefix + p
	}
	return "/api/v1/teams/" + url.PathEscape(team) + "/" + p
}

func (c *Client) apiPath(p string) string {
	return c.teamAPIPath(c.Team(), p)
}

// maxJSONBody bounds how much of a 2xx ATC response getJSON will
// decode — matched to the handler's 8 MiB inbound webhook body cap
// (handler.maxBodyBytes). Real index/listing payloads are far
// smaller, so a longer body means a wedged or hostile peer and the
// decode must fail instead of buffering the stream whole.
const maxJSONBody = 8 << 20 // 8 MiB

func (c *Client) getJSON(ctx context.Context, path string, out any) error {
	// Up to two attempts: a 401 on a bearer-token request invalidates
	// the cached token and re-mints exactly once (auth.go) — a
	// revoked/expired-early token self-heals instead of failing the
	// whole index fetch. Basic-mode requests never retry: their 401
	// is a credential problem, not a stale token.
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			c.trimmedBaseURL()+path, nil)
		if err != nil {
			return stripURLError(err)
		}
		usedToken, err := c.authorize(ctx, req)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		resp, err := c.httpClient().Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
		if err != nil {
			return stripURLError(err)
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			if usedToken != "" {
				// Drain (bounded) BEFORE closing so the keep-alive
				// connection survives into the retry instead of being
				// dropped by the transport over unconsumed bytes.
				httpx.DrainAndClose(resp.Body, maxDrainBytes)
				// Invalidate only the token THIS request carried — a
				// fresher token another worker already minted survives.
				c.invalidateToken(usedToken)
				continue
			}
			if c.recoverBasicOn401() {
				httpx.DrainAndClose(resp.Body, maxDrainBytes)
				continue
			}
		}
		defer httpx.DrainAndClose(resp.Body, maxDrainBytes)
		if resp.StatusCode/100 != 2 {
			return &statusError{status: resp.StatusCode, path: path}
		}
		// Bound the read so an ATC body exceeding maxJSONBody errors
		// cleanly instead of buffering unboundedly or silently truncating.
		data, err := httpx.ReadAllBounded(resp.Body, maxJSONBody)
		if err != nil {
			return err
		}
		return json.Unmarshal(
			data,
			out,
			jsontext.AllowInvalidUTF8(true),
			jsontext.AllowDuplicateNames(true),
		)
	}
}
