// datahub.go — compile-time read-only thuemaychu.vn (TMC / Datahub) Portal
// REST API v1 client (read-only service listing, IP-first plug matching, and
// tmcIsOff fallback chain).
package fenceprobe

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

// DefaultDatahubAPIURL is the default TMC / Datahub portal API base URL.
const DefaultDatahubAPIURL = "https://thuemaychu.vn/api/v1"

var tmcStatusOff = map[string]bool{
	"0":          true,
	"false":      true,
	"stopped":    true,
	"stop":       true,
	"off":        true,
	"shutdown":   true,
	"shutoff":    true,
	"suspended":  true,
	"terminated": true,
}

var tmcStatusOn = map[string]bool{
	"1":       true,
	"true":    true,
	"running": true,
	"started": true,
	"start":   true,
	"on":      true,
	"active":  true,
	"online":  true,
}

// DatahubConfig configures a read-only DatahubClient.
type DatahubConfig struct {
	APIURL     string
	APIKey     string
	Timeout    time.Duration
	HTTPClient *http.Client
}

// DatahubClient implements StatusLister against the TMC / Datahub Portal API.
type DatahubClient struct {
	baseURL string
	token   string
	client  *http.Client
}

var _ StatusLister = (*DatahubClient)(nil)

// NewDatahubClient constructs a read-only DatahubClient.
func NewDatahubClient(cfg DatahubConfig) (*DatahubClient, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	apiRaw := strings.TrimSpace(cfg.APIURL)
	if apiRaw == "" {
		apiRaw = DefaultDatahubAPIURL
	}
	parsedAPI, apiURL, err := parseHTTPURL(apiRaw, "datahub api_url")
	if err != nil {
		return nil, err
	}
	return &DatahubClient{
		baseURL: apiURL,
		token:   cfg.APIKey,
		client:  httpx.EnsureSameOriginClient(cfg.HTTPClient, parsedAPI, timeout, 4),
	}, nil
}

// BaseURL returns the normalized Datahub API base URL.
func (c *DatahubClient) BaseURL() string { return c.baseURL }

// HTTPClient returns the underlying same-origin HTTP client.
func (c *DatahubClient) HTTPClient() *http.Client { return c.client }

// Close closes idle connections on the underlying HTTP client.
func (c *DatahubClient) Close() error {
	if c.client != nil {
		c.client.CloseIdleConnections()
	}
	return nil
}

func (c *DatahubClient) get(ctx context.Context, path string) (any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, httpx.StripURLError(err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	_, decoded, err := DoJSONAny(c.client, req, DefaultMaxBodyBytes, true)
	return decoded, err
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
				keys := make([]string, 0, len(v))
				for k := range v {
					keys = append(keys, k)
				}
				slices.Sort(keys)
				out := make([]map[string]any, 0, len(v))
				for _, k := range keys {
					if m, ok := v[k].(map[string]any); ok {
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
			if tp, ok := ToIntAny(h[k]); ok {
				return page >= tp
			}
		}
	}
	return true
}

func (c *DatahubClient) listServicesRaw(ctx context.Context) ([]map[string]any, error) {
	var all []map[string]any
	for page := 1; ; page++ {
		if page > maxPaginationPages {
			return nil, fmt.Errorf("datahub pagination exceeded %d pages", maxPaginationPages)
		}
		decoded, err := c.get(ctx, fmt.Sprintf("/portal/vps/services?page=%d", page))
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
			if s := AnyToString(v); s != "" {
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
				if s := AnyToString(item); s != "" {
					ips = append(ips, s)
				}
			}
		case map[string]any:
			for _, item := range t {
				if s := AnyToString(item); s != "" {
					ips = append(ips, s)
				}
			}
		}
	}
	for _, key := range []string{"ip", "ip_address", "main_ip", "ipv4", "ipv6", "ips"} {
		collect(svc[key])
	}
	slices.Sort(ips)
	return ips
}

func classifyTMCStatusStr(s string) PowerState {
	switch {
	case tmcStatusOff[s]:
		return PowerOff
	case tmcStatusOn[s]:
		return PowerOn
	default:
		return PowerUnknown
	}
}

func classifyTMCPowerValue(v any) (PowerState, bool) {
	if v == nil {
		return PowerUnknown, false
	}
	switch t := v.(type) {
	case bool:
		if t {
			return PowerOn, true
		}
		return PowerOff, true
	case float64:
		switch t {
		case 0:
			return PowerOff, true
		case 1:
			return PowerOn, true
		default:
			return PowerUnknown, true
		}
	case int:
		switch t {
		case 0:
			return PowerOff, true
		case 1:
			return PowerOn, true
		default:
			return PowerUnknown, true
		}
	case int64:
		switch t {
		case 0:
			return PowerOff, true
		case 1:
			return PowerOn, true
		default:
			return PowerUnknown, true
		}
	default:
		if s := strings.ToLower(strings.TrimSpace(AnyToString(t))); s != "" {
			return classifyTMCStatusStr(s), true
		}
		return PowerUnknown, false
	}
}

func tmcPowerState(svc map[string]any) PowerState {
	// Explicit power-state keys take precedence over billing/service status/state
	// (e.g. WHMCS/TMC billing status=1/"active" while power_status="stopped").
	for _, key := range []string{"power_state", "powerStatus", "power_status", "powerState", "status", "state"} {
		if st, ok := classifyTMCPowerValue(svc[key]); ok {
			return st
		}
	}
	return PowerUnknown
}

// TMCIsOff reports whether TMC service status fields explicitly indicate an OFF
// state across power_state, powerStatus, power_status, powerState, status, and
// state, falling through empty values and returning false for ON or
// unknown/transitional states.
func TMCIsOff(svc map[string]any) bool {
	return tmcPowerState(svc) == PowerOff
}

func tmcToInstance(svc map[string]any) Instance {
	hostname := AnyToString(svc["hostname"])
	vpsName := AnyToString(svc["vps_name"])
	name := AnyToString(svc["name"])
	label := AnyToString(svc["label"])
	domain := AnyToString(svc["domain"])
	alias := hostname
	if alias == "" {
		alias = name
	}
	return Instance{
		ID:     tmcServiceID(svc),
		Alias:  alias,
		Names:  appendUniqueNonEmpty(nil, hostname, vpsName, name, label, domain),
		IPs:    tmcServiceIPs(svc),
		Status: tmcPowerState(svc),
	}
}

// CheckAuth validates Datahub API credentials and reachability.
func (c *DatahubClient) CheckAuth(ctx context.Context) error {
	_, err := c.listServicesRaw(ctx)
	return err
}

// ListInstances lists all TMC / Datahub VPS instances across all pages.
func (c *DatahubClient) ListInstances(ctx context.Context) ([]Instance, error) {
	list, err := c.listServicesRaw(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Instance, 0, len(list))
	for _, svc := range list {
		out = append(out, tmcToInstance(svc))
	}
	return out, nil
}

// ResolveInstance resolves plug (numeric service ID, IP address first, then
// hostname/name/label/domain) to a single Datahub Instance, failing closed on
// ambiguity.
func (c *DatahubClient) ResolveInstance(ctx context.Context, plug string) (Instance, error) {
	if plug == "" {
		return Instance{}, errors.New("service \"\" not found")
	}
	if IsDigits(plug) {
		decoded, err := c.get(ctx, "/portal/vps/services/"+plug)
		if err != nil {
			return Instance{}, err
		}
		svc := unwrapTMCDetail(decoded)
		if tmcServiceID(svc) != "" {
			return tmcToInstance(svc), nil
		}
		return Instance{}, fmt.Errorf("service %q not found", plug)
	}
	list, err := c.ListInstances(ctx)
	if err != nil {
		return Instance{}, err
	}
	// IP match first (panel hostnames can be non-unique).
	var ipMatches []Instance
	for _, inst := range list {
		if SliceContains(inst.IPs, plug) {
			ipMatches = append(ipMatches, inst)
		}
	}
	if len(ipMatches) == 1 {
		return ipMatches[0], nil
	}
	if len(ipMatches) > 1 {
		return Instance{}, ambiguousInstanceError(plug, ipMatches)
	}
	var nameMatches []Instance
	for _, inst := range list {
		if plug == inst.ID || SliceContains(inst.Names, plug) {
			nameMatches = append(nameMatches, inst)
		}
	}
	if len(nameMatches) == 1 {
		return nameMatches[0], nil
	}
	if len(nameMatches) > 1 {
		return Instance{}, ambiguousInstanceError(plug, nameMatches)
	}
	return Instance{}, fmt.Errorf("service %q not found", plug)
}

// GetPowerStatus returns the current power state of the service identified by plug,
// failing closed if the provider reports an unknown or transitional state.
func (c *DatahubClient) GetPowerStatus(ctx context.Context, plug string) (PowerState, error) {
	inst, err := c.ResolveInstance(ctx, plug)
	if err != nil {
		return "", err
	}
	if inst.Status != PowerOn && inst.Status != PowerOff {
		return PowerUnknown, fmt.Errorf("datahub service %q power state is %s", plug, inst.Status)
	}
	return inst.Status, nil
}
