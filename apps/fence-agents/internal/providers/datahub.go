// datahub.go — fence_datahub provider implementation over thuemaychu.vn
// (TMC) Portal REST API v1 (/portal/vps/services + /action).
package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const defaultDatahubAPIURL = "https://thuemaychu.vn/api/v1"

var tmcStatusOff = map[string]bool{
	"stopped":    true,
	"stop":       true,
	"off":        true,
	"shutdown":   true,
	"shutoff":    true,
	"suspended":  true,
	"terminated": true,
}

// DatahubSpec returns the AgentSpec for fence_datahub.
func DatahubSpec() fencing.AgentSpec {
	return fencing.AgentSpec{
		Name:      "fence_datahub",
		ShortDesc: "Fence agent for thuemaychu.vn (TMC) VPS",
		LongDesc:  "fence_datahub is a Power Fencing agent which can be used with thuemaychu.vn via its portal REST API to fence VPS (stop/start).",
		VendorURL: "https://thuemaychu.vn",
		Params: []fencing.ParamSpec{
			{Name: "api_url", LongOpt: "api-url", Default: defaultDatahubAPIURL, ShortDesc: "TMC API base URL"},
			{Name: "api_key", LongOpt: "api-key", Required: true, ShortDesc: "TMC API key (Bearer)"},
		},
		Connect: connectDatahub,
	}
}

type datahubSession struct {
	baseURL string
	token   string
	client  *http.Client
}

func connectDatahub(ctx context.Context, opts map[string]string) (fencing.Session, error) {
	timeout := parseTimeout(opts["shell-timeout"], 20*time.Second)
	apiURL := strings.TrimRight(opts["api-url"], "/")
	if apiURL == "" {
		apiURL = defaultDatahubAPIURL
	}
	parsed, err := url.Parse(apiURL)
	if err != nil {
		return nil, err
	}
	s := &datahubSession{
		baseURL: apiURL,
		token:   opts["api-key"],
		client:  httpx.NewSameOriginClient(parsed, timeout, 4),
	}
	if _, err := s.listServices(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *datahubSession) send(ctx context.Context, path, method string, payload any) (any, error) {
	var bodyReader io.Reader
	if payload != nil && method != http.MethodGet {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.baseURL+path, bodyReader)
	if err != nil {
		return nil, httpx.StripURLError(err)
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, httpx.StripURLError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _, err := httpx.ReadBounded(resp.Body, 4<<20)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var decoded any = map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return nil, fmt.Errorf("invalid JSON response: %w", err)
		}
		if decoded == nil {
			decoded = map[string]any{}
		}
	}
	return decoded, nil
}

func asListServices(decoded any) []map[string]any {
	extractMapList := func(sl []any) []map[string]any {
		out := make([]map[string]any, 0, len(sl))
		for _, item := range sl {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	switch t := decoded.(type) {
	case []any:
		return extractMapList(t)
	case map[string]any:
		for _, key := range []string{"data", "services", "items", "results"} {
			switch v := t[key].(type) {
			case []any:
				return extractMapList(v)
			case map[string]any:
				out := make([]map[string]any, 0, len(v))
				for _, item := range v {
					if m, ok := item.(map[string]any); ok {
						out = append(out, m)
					}
				}
				return out
			}
		}
	}
	return nil
}

func isLastTMCPage(decoded any, page int) bool {
	m, ok := decoded.(map[string]any)
	if !ok {
		return true
	}
	holders := []map[string]any{m}
	for _, k := range []string{"_pagination", "meta", "pagination"} {
		if sub, ok := m[k].(map[string]any); ok {
			holders = append(holders, sub)
		}
	}
	for _, h := range holders {
		for _, k := range []string{"totalPages", "last_page", "total_pages"} {
			if tp, ok := toIntAny(h[k]); ok {
				return page >= tp
			}
		}
	}
	return true
}

func (s *datahubSession) listServices(ctx context.Context) ([]map[string]any, error) {
	var all []map[string]any
	for page := 1; ; page++ {
		decoded, err := s.send(ctx, fmt.Sprintf("/portal/vps/services?page=%d", page), http.MethodGet, nil)
		if err != nil {
			return nil, err
		}
		batch := asListServices(decoded)
		all = append(all, batch...)
		if len(batch) == 0 || isLastTMCPage(decoded, page) {
			return all, nil
		}
	}
}

func unwrapTMCDetail(decoded any) map[string]any {
	m, ok := decoded.(map[string]any)
	if !ok {
		return map[string]any{}
	}
	for _, key := range []string{"data", "service"} {
		if sub, ok := m[key].(map[string]any); ok {
			return sub
		}
	}
	return m
}

func tmcServiceID(svc map[string]any) string {
	for _, k := range []string{"vpsid", "id", "service_id", "vps_id"} {
		if v := svc[k]; v != nil {
			if s := anyToString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func tmcServiceIPs(svc map[string]any) []string {
	var ips []string
	collect := func(v any) {
		switch t := v.(type) {
		case string:
			if t != "" {
				ips = append(ips, t)
			}
		case []any:
			for _, item := range t {
				if s := anyToString(item); s != "" {
					ips = append(ips, s)
				}
			}
		case map[string]any:
			for _, item := range t {
				if s := anyToString(item); s != "" {
					ips = append(ips, s)
				}
			}
		}
	}
	for _, key := range []string{"ip", "ip_address", "main_ip", "ipv4", "ipv6", "ips"} {
		collect(svc[key])
	}
	return ips
}

func tmcIsOff(svc map[string]any) bool {
	for _, key := range []string{"power_state", "powerStatus"} {
		if v := svc[key]; v != nil {
			if s := strings.ToLower(strings.TrimSpace(anyToString(v))); s != "" {
				return tmcStatusOff[s]
			}
		}
	}
	if st, exists := svc["status"]; exists && st != nil {
		switch t := st.(type) {
		case bool:
			return !t
		case float64:
			return int(t) == 0
		case int:
			return t == 0
		default:
			if s := strings.ToLower(strings.TrimSpace(anyToString(t))); s != "" {
				return tmcStatusOff[s]
			}
		}
	}
	for _, key := range []string{"state", "power_status", "powerState"} {
		if v := svc[key]; v != nil {
			if s := strings.ToLower(strings.TrimSpace(anyToString(v))); s != "" {
				return tmcStatusOff[s]
			}
		}
	}
	return false
}

func (s *datahubSession) getService(ctx context.Context, plug string) (map[string]any, error) {
	if isDigits(plug) {
		decoded, err := s.send(ctx, "/portal/vps/services/"+plug, http.MethodGet, nil)
		if err != nil {
			return nil, err
		}
		svc := unwrapTMCDetail(decoded)
		if tmcServiceID(svc) != "" {
			return svc, nil
		}
		return nil, fmt.Errorf("service %q not found", plug)
	}
	list, err := s.listServices(ctx)
	if err != nil {
		return nil, err
	}
	// IP match first (panel hostnames can be non-unique).
	for _, svc := range list {
		if sliceContains(tmcServiceIPs(svc), plug) {
			return svc, nil
		}
	}
	for _, svc := range list {
		if plug == tmcServiceID(svc) ||
			plug == anyToString(svc["hostname"]) ||
			plug == anyToString(svc["vps_name"]) ||
			plug == anyToString(svc["name"]) ||
			plug == anyToString(svc["label"]) ||
			plug == anyToString(svc["domain"]) {
			return svc, nil
		}
	}
	return nil, fmt.Errorf("service %q not found", plug)
}

func (s *datahubSession) GetPowerStatus(ctx context.Context, plug string) (fencing.PowerState, error) {
	svc, err := s.getService(ctx, plug)
	if err != nil {
		return "", err
	}
	if tmcIsOff(svc) {
		return fencing.PowerOff, nil
	}
	return fencing.PowerOn, nil
}

func (s *datahubSession) SetPowerStatus(ctx context.Context, plug, action string) error {
	actMap := map[string]string{"on": "start", "off": "stop"}
	actName, ok := actMap[action]
	if !ok {
		return fmt.Errorf("invalid action %q", action)
	}
	svc, err := s.getService(ctx, plug)
	if err != nil {
		return err
	}
	id := tmcServiceID(svc)
	if id == "" {
		return errors.New("service missing vpsid")
	}
	_, err = s.send(ctx, fmt.Sprintf("/portal/vps/services/%s/action", id), http.MethodPost, map[string]string{"action": actName})
	return err
}

func (s *datahubSession) List(ctx context.Context) ([]fencing.Outlet, error) {
	list, err := s.listServices(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]fencing.Outlet, 0, len(list))
	for _, svc := range list {
		st := fencing.PowerOn
		if tmcIsOff(svc) {
			st = fencing.PowerOff
		}
		alias := anyToString(svc["hostname"])
		if alias == "" {
			alias = anyToString(svc["name"])
		}
		out = append(out, fencing.Outlet{
			ID:     tmcServiceID(svc),
			Alias:  alias,
			Status: st,
		})
	}
	return out, nil
}

func (s *datahubSession) Close() error {
	if tr, ok := s.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
	return nil
}
