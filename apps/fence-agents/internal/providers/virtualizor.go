// virtualizor.go — fence_virtualizor provider implementation over Virtualizor
// Enduser API (index.php?act=listvs|start|poweroff).
package providers

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
)

// VirtualizorSpec returns the AgentSpec for fence_virtualizor.
func VirtualizorSpec() fencing.AgentSpec {
	return fencing.AgentSpec{
		Name:      "fence_virtualizor",
		ShortDesc: "Fence agent for Virtualizor VPS",
		LongDesc:  "fence_virtualizor is a Power Fencing agent which can be used with Virtualizor enduser API to fence VPS (hard poweroff/start).",
		VendorURL: "https://www.virtualizor.com",
		Params: []fencing.ParamSpec{
			{Name: "api_url", LongOpt: "api-url", Required: true, ShortDesc: "Virtualizor panel base URL (e.g. https://panel.provider:4083)"},
			{Name: "api_key", LongOpt: "api-key", Required: true, ShortDesc: "Virtualizor API key"},
			{Name: "api_pass", LongOpt: "api-pass", Required: true, ShortDesc: "Virtualizor API password"},
			{Name: "insecure", LongOpt: "insecure", Default: "true", ContentType: "boolean", ShortDesc: "Skip TLS verification for self-signed panel certs"},
		},
		Connect: connectVirtualizor,
	}
}

type virtualizorSession struct {
	baseURL string
	apiKey  string
	apiPass string
	client  *http.Client
}

func parseInsecureFlag(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid --insecure value %q", raw)
	}
}

func connectVirtualizor(ctx context.Context, opts map[string]string) (fencing.Session, error) {
	timeout := parseTimeout(opts["shell-timeout"], 20*time.Second)
	base := strings.TrimRight(opts["api-url"], "/") + "/index.php"
	parsed, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	insecure, err := parseInsecureFlag(opts["insecure"])
	if err != nil {
		return nil, err
	}
	if insecure {
		if w, ok := fencing.StderrFromContext(ctx); ok {
			_, _ = fmt.Fprintln(w, "fence_virtualizor: warning: TLS certificate verification is disabled (pass --insecure=false to verify certificates)")
		} else {
			logx.For("fence_virtualizor").Warn("TLS certificate verification is disabled (pass --insecure=false to verify certificates)")
		}
	}
	tr := httpx.PooledTransport(4, &tls.Config{
		InsecureSkipVerify: insecure, //nolint:gosec // Default true kept for backward compatibility with self-signed Virtualizor panels
		MinVersion:         tls.VersionTLS12,
	})
	client := &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: httpx.SameOriginRedirectPolicy(parsed),
	}
	s := &virtualizorSession{
		baseURL: base,
		apiKey:  opts["api-key"],
		apiPass: opts["api-pass"],
		client:  client,
	}
	if _, err := s.listVPS(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *virtualizorSession) send(ctx context.Context, params map[string]string) (map[string]any, error) {
	q := url.Values{}
	for k, v := range params {
		q.Set(k, v)
	}
	q.Set("api", "json")
	q.Set("apikey", s.apiKey)
	q.Set("apipass", s.apiPass)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+"?"+q.Encode(), nil)
	if err != nil {
		return nil, httpx.StripURLError(err)
	}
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
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	result, err := decodeJSONObject(raw)
	if err != nil {
		return nil, err
	}
	if err := checkVirtualizorError(result); err != nil {
		return nil, err
	}
	return result, nil
}

func checkVirtualizorError(res map[string]any) error {
	errVal, exists := res["error"]
	if !exists || errVal == nil {
		return nil
	}
	switch t := errVal.(type) {
	case string:
		if s := strings.TrimSpace(t); s != "" {
			return fmt.Errorf("virtualizor error: %s", s)
		}
	case bool:
		if t {
			return errors.New("virtualizor error")
		}
	case float64:
		if t != 0 {
			return fmt.Errorf("virtualizor error: %v", t)
		}
	case int:
		if t != 0 {
			return fmt.Errorf("virtualizor error: %d", t)
		}
	case []any:
		if len(t) > 0 {
			return fmt.Errorf("virtualizor error: %v", t)
		}
	case map[string]any:
		if len(t) > 0 {
			return fmt.Errorf("virtualizor error: %v", t)
		}
	default:
		if s := strings.TrimSpace(fmt.Sprint(t)); s != "" {
			return fmt.Errorf("virtualizor error: %s", s)
		}
	}
	return nil
}

func (s *virtualizorSession) listVPS(ctx context.Context) (map[string]map[string]any, error) {
	res, err := s.send(ctx, map[string]string{"act": "listvs"})
	if err != nil {
		return nil, err
	}
	if err := checkVirtualizorError(res); err != nil {
		return nil, err
	}
	var vses map[string]any
	hasStruct := false
	for _, key := range []string{"vs", "vps"} {
		sub, exists := res[key]
		if !exists {
			continue
		}
		switch t := sub.(type) {
		case map[string]any:
			vses = t
			hasStruct = true
		case []any:
			if len(t) == 0 {
				hasStruct = true
			}
		default:
			return nil, fmt.Errorf("virtualizor listvs unexpected %q type %T", key, sub)
		}
		break
	}
	if !hasStruct {
		vses = res
	}
	out := map[string]map[string]any{}
	for k, v := range vses {
		if m, ok := v.(map[string]any); ok {
			if _, hasID := m["vpsid"]; hasID {
				out[k] = m
			}
		}
	}
	if !hasStruct && len(out) == 0 {
		return nil, errors.New("virtualizor listvs response missing expected vs/vps structure")
	}
	return out, nil
}

func virtVPSIPs(vps map[string]any) []string {
	var ips []string
	collect := func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for _, item := range t {
				if s := anyToString(item); s != "" {
					ips = append(ips, s)
				}
			}
		case []any:
			for _, item := range t {
				if s := anyToString(item); s != "" {
					ips = append(ips, s)
				}
			}
		case string:
			if t != "" {
				ips = append(ips, t)
			}
		}
	}
	collect(vps["ips"])
	collect(vps["ip"])
	return ips
}

func (s *virtualizorSession) getVPS(ctx context.Context, plug string) (map[string]any, error) {
	vses, err := s.listVPS(ctx)
	if err != nil {
		return nil, err
	}
	if v, ok := vses[plug]; ok {
		return v, nil
	}
	for _, v := range vses {
		if plug == anyToString(v["vpsid"]) ||
			plug == anyToString(v["hostname"]) ||
			plug == anyToString(v["vps_name"]) ||
			sliceContains(virtVPSIPs(v), plug) {
			return v, nil
		}
	}
	return nil, fmt.Errorf("vps %q not found", plug)
}

func (s *virtualizorSession) GetPowerStatus(ctx context.Context, plug string) (fencing.PowerState, error) {
	vps, err := s.getVPS(ctx, plug)
	if err != nil {
		return "", err
	}
	res, err := s.send(ctx, map[string]string{
		"act": "start",
		"svs": anyToString(vps["vpsid"]),
	})
	if err != nil {
		return "", err
	}
	if err := checkVirtualizorError(res); err != nil {
		return "", err
	}
	stVal := strings.ToLower(strings.TrimSpace(anyToString(res["status"])))
	switch stVal {
	case "0", "off", "stopped", "false":
		return fencing.PowerOff, nil
	case "1", "on", "running", "true":
		return fencing.PowerOn, nil
	default:
		return "", fmt.Errorf("unrecognized virtualizor power status %q", stVal)
	}
}

func (s *virtualizorSession) SetPowerStatus(ctx context.Context, plug, action string) error {
	actMap := map[string]string{"on": "start", "off": "poweroff"}
	actName, ok := actMap[action]
	if !ok {
		return fmt.Errorf("invalid action %q", action)
	}
	vps, err := s.getVPS(ctx, plug)
	if err != nil {
		return err
	}
	res, err := s.send(ctx, map[string]string{
		"act": actName,
		"svs": anyToString(vps["vpsid"]),
		"do":  "1",
	})
	if err != nil {
		return err
	}
	if !isVirtualizorDone(res["done"]) {
		return fmt.Errorf("virtualizor action did not succeed (done=%v)", res["done"])
	}
	return nil
}

func isVirtualizorDone(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case float64:
		return t == 1
	case int:
		return t == 1
	case int64:
		return t == 1
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		return s == "1" || s == "true"
	default:
		return false
	}
}

func (s *virtualizorSession) List(ctx context.Context) ([]fencing.Outlet, error) {
	vses, err := s.listVPS(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]fencing.Outlet, 0, len(vses))
	for id, v := range vses {
		out = append(out, fencing.Outlet{
			ID:     id,
			Alias:  anyToString(v["hostname"]),
			Status: fencing.PowerOn,
		})
	}
	return out, nil
}

func (s *virtualizorSession) Close() error {
	if tr, ok := s.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
	return nil
}
