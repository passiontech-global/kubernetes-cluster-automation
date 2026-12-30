// Minimal Concourse ATC HTTP client (Concourse 8.3.2) — net/http
// + hostkit/concourseauth, replacing the fly binary the bash janitor
// downloaded from /api/v1/cli on every run. Only the calls the janitor
// needs are implemented: dual-mode OAuth2/Basic login, workers list,
// land, prune.
package concoursejanitor

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/concourseauth"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	maxATCTokenBytes = 64 << 10 // 64 KiB OAuth2 token response cap (kept for test contract)
	maxATCAPIBytes   = 4 << 20  // 4 MiB ATC API response cap
)

// decodeBoundedJSON reads at most maxBytes bytes from r (probing
// maxBytes+1) so an oversized payload is rejected explicitly rather
// than silently truncated or allowed to OOM.
func decodeBoundedJSON(r io.Reader, maxBytes int64, out any) error {
	body, truncated, err := httpx.ReadBounded(r, maxBytes)
	if err != nil {
		return err
	}
	if truncated {
		return fmt.Errorf("response body exceeds %d byte limit", maxBytes)
	}
	return json.Unmarshal(body, out)
}

// atcClient is the production atcIface.
type atcClient struct {
	base string
	hc   *http.Client
	auth *concourseauth.TokenSource
}

func newATCClient(base string, hc *http.Client) *atcClient {
	trimmed := strings.TrimRight(base, "/")
	if hc == nil {
		baseURL, _ := url.Parse(trimmed)
		hc = httpx.NewSameOriginClient(baseURL, cjATCTimeout, 16)
	}
	return &atcClient{base: trimmed, hc: hc}
}

// login configures a concourseauth.TokenSource and primes the initial
// credential (trying /sky/issuer/token, falling back to /sky/token, and
// latching Basic auth only when both token endpoints return 404/405).
// Any stale c.auth from an earlier sweep is cleared before probing, and
// when ModeBasic is selected the probe request is executed against
// /api/v1/workers to verify the Basic credentials immediately. Any
// failure here is a real error; the caller degrades to flyOK=false.
func (c *atcClient) login(ctx context.Context, user, pass string) error {
	c.auth = nil
	ts := concourseauth.NewTokenSource(concourseauth.Config{
		BaseURL:    c.base,
		User:       user,
		Password:   pass,
		HTTPClient: c.hc,
	})
	probeReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1/workers", nil)
	if err != nil {
		return err
	}
	if _, err := ts.Authorize(ctx, probeReq); err != nil {
		return err
	}
	if ts.Mode() == concourseauth.ModeBasic {
		hc := c.hc
		if hc == nil {
			baseURL, _ := url.Parse(c.base)
			hc = httpx.NewSameOriginClient(baseURL, cjATCTimeout, 16)
		}
		resp, err := hc.Do(probeReq) //nolint:bodyclose // closed via httpx.DrainAndClose
		if err != nil {
			return err
		}
		httpx.DrainAndClose(resp.Body, 64<<10)
		if resp.StatusCode/100 != 2 {
			return fmt.Errorf("atc %s %s: status %s", probeReq.Method, probeReq.URL.Path, resp.Status)
		}
	}
	c.auth = ts
	return nil
}

// workerRef is the slice of GET /api/v1/workers the janitor consumes.
type workerRef struct {
	Name        string `json:"name"`
	State       string `json:"state"`
	Team        string `json:"team"`
	ActiveTasks int    `json:"active_tasks"`
}

// workers returns all registered ATC workers with state, team, and active_tasks.
func (c *atcClient) workers(ctx context.Context) ([]workerRef, error) {
	var workers []workerRef
	if err := c.doJSON(ctx, http.MethodGet, c.base+"/api/v1/workers", &workers); err != nil {
		return nil, err
	}
	return workers, nil
}

// workerStates returns the map of worker name -> ATC state across all registered workers.
func (c *atcClient) workerStates(ctx context.Context) (map[string]string, error) {
	workers, err := c.workers(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(workers))
	for _, w := range workers {
		out[w.Name] = w.State
	}
	return out, nil
}

// workerState returns the ATC-recorded state of worker `name` (exact
// match or UID-suffixed `<name>-<uid>`), or "" when not registered.
func (c *atcClient) workerState(ctx context.Context, name string) (string, error) {
	workers, err := c.workers(ctx)
	if err != nil {
		return "", err
	}
	w, ok := matchATCWorkerRef(workers, name)
	if !ok {
		return "", nil
	}
	return w.State, nil
}

// landWorker PUTs /api/v1/workers/<name>/land — ATC stops scheduling
// new builds onto the worker. Concourse >=8 requires a JSON body
// carrying the worker's team. Matches exact or UID-suffixed worker names.
func (c *atcClient) landWorker(ctx context.Context, name string) error {
	workers, err := c.workers(ctx)
	if err != nil {
		return fmt.Errorf("atc workers list for land team: %w", err)
	}
	target := name
	team := ""
	if w, ok := matchATCWorkerRef(workers, name); ok {
		target = w.Name
		team = w.Team
	}
	payload, err := json.Marshal(struct {
		Team string `json:"team"`
	}{Team: team})
	if err != nil {
		return err
	}
	return c.doJSONBody(ctx, http.MethodPut,
		fmt.Sprintf("%s/api/v1/workers/%s/land", c.base, url.PathEscape(target)), payload, nil)
}

// pruneWorker PUTs /api/v1/workers/<name>/prune — drops the worker
// record and cascade-deletes its volumes/containers from PostgreSQL.
func (c *atcClient) pruneWorker(ctx context.Context, name string) error {
	return c.doJSON(ctx, http.MethodPut,
		fmt.Sprintf("%s/api/v1/workers/%s/prune", c.base, url.PathEscape(name)), nil)
}

// doJSON runs an authenticated request; a 401 invalidates the failed
// bearer token (or recovers Basic -> Auto) and retries once.
func (c *atcClient) doJSON(ctx context.Context, method, endpoint string, out any) error {
	return c.doJSONBody(ctx, method, endpoint, nil, out)
}

// doJSONBody is doJSON with a request body (land's team payload);
// a non-nil body is sent as application/json.
func (c *atcClient) doJSONBody(ctx context.Context, method, endpoint string, body []byte, out any) error {
	status, usedToken, authErr, err := c.atcDo(ctx, method, endpoint, body, out)
	if err == nil && authErr == nil {
		return nil
	}
	if authErr != nil {
		return authErr
	}
	if status != http.StatusUnauthorized || c.auth == nil {
		return err
	}
	if usedToken != "" {
		c.auth.InvalidateToken(usedToken)
	} else if !c.auth.RecoverBasicOn401() {
		return err
	}
	_, _, retryAuthErr, retryErr := c.atcDo(ctx, method, endpoint, body, out)
	if retryAuthErr != nil {
		return fmt.Errorf("atc re-login after 401 on %s %s: %w", method, endpoint, retryAuthErr)
	}
	return retryErr
}

// atcDo issues ONE authenticated request; status is the HTTP status
// code (0 on transport/auth error), usedToken is the bearer token used
// (if any), authErr separates token-minting failures from request errors.
func (c *atcClient) atcDo(ctx context.Context, method, endpoint string, body []byte, out any) (int, string, error, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, rdr)
	if err != nil {
		return 0, "", nil, err
	}
	var usedToken string
	if c.auth != nil {
		usedToken, err = c.auth.Authorize(ctx, req)
		if err != nil {
			return 0, "", err, err
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.hc
	if hc == nil {
		baseURL, _ := url.Parse(c.base)
		hc = httpx.NewSameOriginClient(baseURL, cjATCTimeout, 16)
	}
	resp, err := hc.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		return 0, usedToken, nil, err
	}
	defer httpx.DrainAndClose(resp.Body, 64<<10)
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, usedToken, nil, fmt.Errorf("atc %s %s: status %s", method, endpoint, resp.Status)
	}
	if out == nil {
		return resp.StatusCode, usedToken, nil, nil
	}
	return resp.StatusCode, usedToken, nil, decodeBoundedJSON(resp.Body, maxATCAPIBytes, out)
}
