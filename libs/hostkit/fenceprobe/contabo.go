// contabo.go — compile-time read-only Contabo REST API v1 client (OAuth2
// password grant, single 401 token refresh, CloseIdleConnections, and read-only
// instance discovery / status inspection).
package fenceprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// DefaultContaboAPIURL is the default Contabo REST API v1 base URL.
	DefaultContaboAPIURL = "https://api.contabo.com/v1"
	// DefaultContaboAuthURL is the default Contabo Keycloak OAuth2 token URL.
	DefaultContaboAuthURL = "https://auth.contabo.com/auth/realms/contabo/protocol/openid-connect/token"
)

// ContaboConfig configures a read-only ContaboClient.
type ContaboConfig struct {
	APIURL       string
	AuthURL      string
	ClientID     string
	ClientSecret string
	Username     string
	Password     string
	Timeout      time.Duration
	HTTPClient   *http.Client
	AuthClient   *http.Client
}

// ContaboClient implements StatusLister against the Contabo REST API v1.
type ContaboClient struct {
	baseURL    string
	authURL    string
	parsedAuth *url.URL
	timeout    time.Duration
	formBody   string
	client     *http.Client
	authClient *http.Client

	refreshMu sync.Mutex
	mu        sync.Mutex
	token     string
}

var _ StatusLister = (*ContaboClient)(nil)

// NewContaboClient constructs a read-only ContaboClient.
func NewContaboClient(cfg ContaboConfig) (*ContaboClient, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	apiRaw := strings.TrimSpace(cfg.APIURL)
	if apiRaw == "" {
		apiRaw = DefaultContaboAPIURL
	}
	parsedAPI, apiURL, err := parseHTTPURL(apiRaw, "contabo api_url")
	if err != nil {
		return nil, err
	}
	authRaw := strings.TrimSpace(cfg.AuthURL)
	if authRaw == "" {
		authRaw = DefaultContaboAuthURL
	}
	parsedAuth, authURL, err := parseHTTPURL(authRaw, "contabo auth_url")
	if err != nil {
		return nil, err
	}

	form := url.Values{
		"client_id":     {cfg.ClientID},
		"client_secret": {cfg.ClientSecret},
		"grant_type":    {"password"},
		"username":      {cfg.Username},
		"password":      {cfg.Password},
	}.Encode()

	var authClient *http.Client
	if cfg.AuthClient != nil {
		authClient = ensureSameOriginClient(cfg.AuthClient, parsedAuth, timeout)
	}

	return &ContaboClient{
		baseURL:    apiURL,
		authURL:    authURL,
		parsedAuth: parsedAuth,
		timeout:    timeout,
		formBody:   form,
		client:     ensureSameOriginClient(cfg.HTTPClient, parsedAPI, timeout),
		authClient: authClient,
	}, nil
}

// BaseURL returns the normalized Contabo API base URL.
func (c *ContaboClient) BaseURL() string { return c.baseURL }

// HTTPClient returns the underlying same-origin HTTP client.
func (c *ContaboClient) HTTPClient() *http.Client { return c.client }

// Close closes idle connections on the underlying HTTP client(s).
func (c *ContaboClient) Close() error {
	if c.client != nil {
		c.client.CloseIdleConnections()
	}
	if c.authClient != nil {
		c.authClient.CloseIdleConnections()
	}
	return nil
}

// Token returns the cached OAuth2 bearer token, fetching one if empty.
func (c *ContaboClient) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	tok := c.token
	c.mu.Unlock()
	if tok != "" {
		return tok, nil
	}
	return c.RefreshToken(ctx, "")
}

// RefreshToken refreshes the OAuth2 bearer token if the cached token still
// matches staleToken (preventing concurrent 401 refresh storms).
func (c *ContaboClient) RefreshToken(ctx context.Context, staleToken string) (string, error) {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	c.mu.Lock()
	cur := c.token
	c.mu.Unlock()
	if cur != "" && cur != staleToken {
		return cur, nil
	}

	tok, err := c.fetchToken(ctx)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.token = tok
	c.mu.Unlock()
	return tok, nil
}

func (c *ContaboClient) fetchToken(ctx context.Context) (string, error) {
	hc := c.authClient
	if hc == nil {
		hc = httpx.NewSameOriginClient(c.parsedAuth, c.timeout, 2)
		defer hc.CloseIdleConnections()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.authURL, strings.NewReader(c.formBody))
	if err != nil {
		return "", httpx.StripURLError(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		return "", fmt.Errorf("token request: %w", httpx.StripURLError(err))
	}
	defer httpx.DrainAndClose(resp.Body, maxDrainBytes)

	body, truncated, err := httpx.ReadBounded(resp.Body, 1<<20)
	if err != nil {
		return "", err
	}
	if truncated {
		return "", fmt.Errorf("token request HTTP %d: %w", resp.StatusCode, httpx.ErrBodyTooLarge)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("token request HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", err
	}
	if tok.AccessToken == "" {
		return "", errors.New("token response missing access_token")
	}
	return tok.AccessToken, nil
}

func (c *ContaboClient) doGet(ctx context.Context, pathAndQuery, token string) (map[string]any, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+pathAndQuery, nil)
	if err != nil {
		return nil, 0, httpx.StripURLError(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-request-id", NewRequestID())

	status, res, err := DoJSONObject(c.client, req, DefaultMaxBodyBytes, true)
	return res, status, err
}

func (c *ContaboClient) get(ctx context.Context, pathAndQuery string) (map[string]any, error) {
	tok, err := c.Token(ctx)
	if err != nil {
		return nil, err
	}
	res, status, err := c.doGet(ctx, pathAndQuery, tok)
	if err != nil && status == http.StatusUnauthorized && c.authURL != "" {
		newTok, terr := c.RefreshToken(ctx, tok)
		if terr != nil {
			return nil, fmt.Errorf("%w; token refresh failed: %w", err, terr)
		}
		res, _, err = c.doGet(ctx, pathAndQuery, newTok)
	}
	return res, err
}

// CheckAuth validates OAuth2 credentials and Contabo API reachability.
func (c *ContaboClient) CheckAuth(ctx context.Context) error {
	if _, err := c.Token(ctx); err != nil {
		return err
	}
	_, err := c.get(ctx, "/compute/instances?size=1")
	return err
}

func (c *ContaboClient) listInstancesRaw(ctx context.Context) ([]map[string]any, error) {
	var all []map[string]any
	for page := 1; ; page++ {
		res, err := c.get(ctx, fmt.Sprintf("/compute/instances?page=%d&size=100", page))
		if err != nil {
			return nil, err
		}
		if data, ok := res["data"].([]any); ok {
			for _, item := range data {
				if m, ok := item.(map[string]any); ok {
					all = append(all, m)
				}
			}
		}
		totalPages := page
		if pag, ok := res["_pagination"].(map[string]any); ok {
			if tp, ok := ToIntAny(pag["totalPages"]); ok && tp > 0 {
				totalPages = tp
			}
		}
		if page >= totalPages {
			return all, nil
		}
	}
}

func contaboInstanceIPs(inst map[string]any) []string {
	var ips []string
	for _, key := range []string{"ipv4", "ipV4", "ipv6", "ipV6"} {
		switch v := inst[key].(type) {
		case map[string]any:
			if ip, ok := v["ip"].(string); ok && ip != "" {
				ips = append(ips, ip)
			}
		case string:
			if v != "" {
				ips = append(ips, v)
			}
		}
	}
	if cfg, ok := inst["ipConfig"].(map[string]any); ok {
		for _, fam := range []string{"v4", "v6"} {
			if fm, ok := cfg[fam].(map[string]any); ok {
				if ip, ok := fm["ip"].(string); ok && ip != "" {
					ips = append(ips, ip)
				}
			}
		}
	}
	return ips
}

func contaboPowerState(raw any) PowerState {
	switch strings.ToLower(strings.TrimSpace(AnyToString(raw))) {
	case "running", "on", "started":
		return PowerOn
	case "stopped", "off", "shutoff", "shutdown":
		return PowerOff
	default:
		return PowerUnknown
	}
}

func contaboToInstance(inst map[string]any) Instance {
	id := AnyToString(inst["instanceId"])
	alias := AnyToString(inst["name"])
	displayName := AnyToString(inst["displayName"])
	return Instance{
		ID:     id,
		Alias:  alias,
		Names:  appendUniqueNonEmpty(nil, alias, displayName),
		IPs:    contaboInstanceIPs(inst),
		Status: contaboPowerState(inst["status"]),
	}
}

// ListInstances lists all Contabo compute instances across all pages.
func (c *ContaboClient) ListInstances(ctx context.Context) ([]Instance, error) {
	list, err := c.listInstancesRaw(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Instance, 0, len(list))
	for _, inst := range list {
		out = append(out, contaboToInstance(inst))
	}
	return out, nil
}

// ResolveInstance resolves plug (numeric instanceId, name, displayName, or IP)
// to a single Contabo Instance, failing closed on ambiguity.
func (c *ContaboClient) ResolveInstance(ctx context.Context, plug string) (Instance, error) {
	if plug == "" {
		return Instance{}, errors.New("instance \"\" not found")
	}
	if IsDigits(plug) {
		res, err := c.get(ctx, "/compute/instances/"+plug)
		if err != nil {
			return Instance{}, err
		}
		if data, ok := res["data"].([]any); ok {
			var matches []Instance
			for _, item := range data {
				if m, ok := item.(map[string]any); ok {
					matches = append(matches, contaboToInstance(m))
				}
			}
			if len(matches) == 1 {
				return matches[0], nil
			}
			if len(matches) > 1 {
				return Instance{}, ambiguousInstanceError(plug, matches)
			}
		}
		return Instance{}, fmt.Errorf("instance %q not found", plug)
	}
	list, err := c.ListInstances(ctx)
	if err != nil {
		return Instance{}, err
	}
	var matches []Instance
	for _, inst := range list {
		if inst.MatchesPlug(plug) {
			matches = append(matches, inst)
		}
	}
	if len(matches) == 0 {
		return Instance{}, fmt.Errorf("instance %q not found", plug)
	}
	if len(matches) > 1 {
		return Instance{}, ambiguousInstanceError(plug, matches)
	}
	return matches[0], nil
}

// GetPowerStatus returns the current power state of the instance identified by plug,
// failing closed if the provider reports an unknown or transitional state.
func (c *ContaboClient) GetPowerStatus(ctx context.Context, plug string) (PowerState, error) {
	inst, err := c.ResolveInstance(ctx, plug)
	if err != nil {
		return "", err
	}
	if inst.Status != PowerOn && inst.Status != PowerOff {
		return PowerUnknown, fmt.Errorf("contabo instance %q power state is %s", plug, inst.Status)
	}
	return inst.Status, nil
}
