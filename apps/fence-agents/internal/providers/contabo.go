// contabo.go — fence_contabo provider implementation over Contabo REST API v1
// (OAuth2 password grant + /v1/compute/instances + /actions/{start|stop}).
package providers

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	defaultContaboAPIURL  = "https://api.contabo.com/v1"
	defaultContaboAuthURL = "https://auth.contabo.com/auth/realms/contabo/protocol/openid-connect/token"
)

// ContaboSpec returns the AgentSpec for fence_contabo.
func ContaboSpec() fencing.AgentSpec {
	return fencing.AgentSpec{
		Name:      "fence_contabo",
		ShortDesc: "Fence agent for Contabo VPS",
		LongDesc:  "fence_contabo is a Power Fencing agent which can be used with Contabo via its REST API to fence VPS instances (hard stop/start).",
		VendorURL: "https://contabo.com",
		Params: []fencing.ParamSpec{
			{Name: "api_url", LongOpt: "api-url", Default: defaultContaboAPIURL, ShortDesc: "Contabo API URL"},
			{Name: "auth_url", LongOpt: "auth-url", Default: defaultContaboAuthURL, ShortDesc: "Contabo OAuth2 token URL"},
			{Name: "client_id", LongOpt: "client-id", Required: true, ShortDesc: "Contabo API client ID"},
			{Name: "client_secret", LongOpt: "client-secret", Required: true, ShortDesc: "Contabo API client secret"},
			{Name: "username", LongOpt: "username", Required: true, ShortDesc: "Contabo API username"},
			{Name: "password", LongOpt: "password", Required: true, ShortDesc: "Contabo API password"},
		},
		Connect: connectContabo,
	}
}

type contaboSession struct {
	baseURL string
	authURL string
	timeout time.Duration
	opts    map[string]string
	mu      sync.Mutex
	token   string
	client  *http.Client
}

func connectContabo(ctx context.Context, opts map[string]string) (fencing.Session, error) {
	timeout := parseTimeout(opts["shell-timeout"], 20*time.Second)
	apiURL := strings.TrimRight(opts["api-url"], "/")
	if apiURL == "" {
		apiURL = defaultContaboAPIURL
	}
	authURL := opts["auth-url"]
	if authURL == "" {
		authURL = defaultContaboAuthURL
	}

	parsedAPI, err := url.Parse(apiURL)
	if err != nil {
		return nil, err
	}
	client := httpx.NewSameOriginClient(parsedAPI, timeout, 4)

	copiedOpts := map[string]string{
		"client-id":     opts["client-id"],
		"client-secret": opts["client-secret"],
		"username":      opts["username"],
		"password":      opts["password"],
	}
	token, err := fetchContaboToken(ctx, timeout, authURL, copiedOpts)
	if err != nil {
		client.CloseIdleConnections()
		return nil, err
	}
	s := &contaboSession{
		baseURL: apiURL,
		authURL: authURL,
		timeout: timeout,
		opts:    copiedOpts,
		token:   token,
		client:  client,
	}
	if _, err := s.send(ctx, "/compute/instances?size=1", http.MethodGet); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func fetchContaboToken(ctx context.Context, timeout time.Duration, authURL string, opts map[string]string) (string, error) {
	parsedAuth, err := url.Parse(authURL)
	if err != nil {
		return "", err
	}
	authClient := httpx.NewSameOriginClient(parsedAuth, timeout, 2)
	defer authClient.CloseIdleConnections()
	form := url.Values{
		"client_id":     {opts["client-id"]},
		"client_secret": {opts["client-secret"]},
		"grant_type":    {"password"},
		"username":      {opts["username"]},
		"password":      {opts["password"]},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, authURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", httpx.StripURLError(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := authClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("token request: %w", httpx.StripURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	body, _, err := httpx.ReadBounded(resp.Body, 1<<20)
	if err != nil {
		return "", err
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

func newRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func (s *contaboSession) currentToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.token
}

func (s *contaboSession) setToken(tok string) {
	s.mu.Lock()
	s.token = tok
	s.mu.Unlock()
}

func (s *contaboSession) send(ctx context.Context, pathAndQuery, method string) (map[string]any, error) {
	res, status, err := s.doSend(ctx, pathAndQuery, method, s.currentToken())
	if err != nil && status == http.StatusUnauthorized && s.authURL != "" {
		tok, terr := fetchContaboToken(ctx, s.timeout, s.authURL, s.opts)
		if terr != nil {
			return nil, fmt.Errorf("%w; token refresh failed: %w", err, terr)
		}
		s.setToken(tok)
		res, _, err = s.doSend(ctx, pathAndQuery, method, tok)
	}
	return res, err
}

func (s *contaboSession) doSend(ctx context.Context, pathAndQuery, method, token string) (map[string]any, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, s.baseURL+pathAndQuery, nil)
	if err != nil {
		return nil, 0, httpx.StripURLError(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-request-id", newRequestID())

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, 0, httpx.StripURLError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _, err := httpx.ReadBounded(resp.Body, 4<<20)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	res, err := decodeJSONObject(body)
	return res, resp.StatusCode, err
}

func (s *contaboSession) listInstances(ctx context.Context) ([]map[string]any, error) {
	var all []map[string]any
	for page := 1; ; page++ {
		res, err := s.send(ctx, fmt.Sprintf("/compute/instances?page=%d&size=100", page), http.MethodGet)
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
			if tp, ok := toIntAny(pag["totalPages"]); ok && tp > 0 {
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

func (s *contaboSession) getInstance(ctx context.Context, plug string) (map[string]any, error) {
	if isDigits(plug) {
		res, err := s.send(ctx, "/compute/instances/"+plug, http.MethodGet)
		if err != nil {
			return nil, err
		}
		if data, ok := res["data"].([]any); ok && len(data) == 1 {
			if m, ok := data[0].(map[string]any); ok {
				return m, nil
			}
		}
		return nil, fmt.Errorf("instance %q not found", plug)
	}
	list, err := s.listInstances(ctx)
	if err != nil {
		return nil, err
	}
	for _, inst := range list {
		idStr := anyToString(inst["instanceId"])
		if plug == anyToString(inst["name"]) ||
			plug == anyToString(inst["displayName"]) ||
			plug == idStr ||
			sliceContains(contaboInstanceIPs(inst), plug) {
			return inst, nil
		}
	}
	return nil, fmt.Errorf("instance %q not found", plug)
}

func (s *contaboSession) GetPowerStatus(ctx context.Context, plug string) (fencing.PowerState, error) {
	inst, err := s.getInstance(ctx, plug)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(anyToString(inst["status"]), "stopped") {
		return fencing.PowerOff, nil
	}
	return fencing.PowerOn, nil
}

func (s *contaboSession) SetPowerStatus(ctx context.Context, plug, action string) error {
	actMap := map[string]string{"on": "start", "off": "stop"}
	actName, ok := actMap[action]
	if !ok {
		return fmt.Errorf("invalid action %q", action)
	}
	inst, err := s.getInstance(ctx, plug)
	if err != nil {
		return err
	}
	idStr := anyToString(inst["instanceId"])
	if idStr == "" {
		return errors.New("instance missing instanceId")
	}
	_, err = s.send(ctx, fmt.Sprintf("/compute/instances/%s/actions/%s", idStr, actName), http.MethodPost)
	return err
}

func (s *contaboSession) List(ctx context.Context) ([]fencing.Outlet, error) {
	list, err := s.listInstances(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]fencing.Outlet, 0, len(list))
	for _, inst := range list {
		st := fencing.PowerOn
		if strings.EqualFold(anyToString(inst["status"]), "stopped") {
			st = fencing.PowerOff
		}
		out = append(out, fencing.Outlet{
			ID:     anyToString(inst["instanceId"]),
			Alias:  anyToString(inst["name"]),
			Status: st,
		})
	}
	return out, nil
}

func (s *contaboSession) Close() error {
	if tr, ok := s.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
	return nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func toIntAny(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		return int(t), true
	case int:
		return t, true
	case string:
		n, err := strconv.Atoi(t)
		return n, err == nil
	default:
		return 0, false
	}
}

func anyToString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	default:
		return fmt.Sprint(t)
	}
}

func sliceContains(sl []string, target string) bool {
	for _, s := range sl {
		if s == target {
			return true
		}
	}
	return false
}

func decodeJSONObject(raw []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	var result map[string]any
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("invalid JSON response: %w", err)
	}
	if result == nil {
		return map[string]any{}, nil
	}
	return result, nil
}

func parseTimeout(raw string, def time.Duration) time.Duration {
	if raw == "" {
		return def
	}
	if f, err := strconv.ParseFloat(strings.TrimSpace(raw), 64); err == nil && f > 0 {
		return time.Duration(f * float64(time.Second))
	}
	return def
}
