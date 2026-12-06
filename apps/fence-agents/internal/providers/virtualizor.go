// virtualizor.go — fence_virtualizor provider implementation over Virtualizor
// Enduser API (wrapping libs/hostkit/fenceprobe for TLS/read-only listvs and
// adding power-mutation actions with per-session plug->ID caching).
package providers

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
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
	client  *fenceprobe.VirtualizorClient
	apiKey  string
	apiPass string
	cache   plugCache
}

func connectVirtualizor(ctx context.Context, opts map[string]string) (fencing.Session, error) {
	var warnWriter io.Writer
	if w, ok := fencing.StderrFromContext(ctx); ok {
		warnWriter = w
	}
	client, err := fenceprobe.NewVirtualizorClient(fenceprobe.VirtualizorConfig{
		APIURL:        opts["api-url"],
		APIKey:        opts["api-key"],
		APIPass:       opts["api-pass"],
		Insecure:      opts["insecure"],
		Timeout:       fenceprobe.ParseTimeout(opts["shell-timeout"], fenceprobe.DefaultTimeout),
		WarningWriter: warnWriter,
	})
	if err != nil {
		return nil, err
	}
	if err := client.CheckAuth(ctx); err != nil {
		_ = client.Close()
		return nil, err
	}
	return &virtualizorSession{
		client:  client,
		apiKey:  opts["api-key"],
		apiPass: opts["api-pass"],
	}, nil
}

func (s *virtualizorSession) send(ctx context.Context, params map[string]string) (map[string]any, error) {
	q := url.Values{}
	for k, v := range params {
		q.Set(k, v)
	}
	q.Set("api", "json")
	q.Set("apikey", s.apiKey)
	q.Set("apipass", s.apiPass)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.client.BaseURL()+"?"+q.Encode(), nil)
	if err != nil {
		return nil, httpx.StripURLError(err)
	}
	_, result, err := fenceprobe.DoJSONObject(s.client.HTTPClient(), req, fenceprobe.DefaultMaxBodyBytes, false)
	if err != nil {
		return nil, err
	}
	if err := fenceprobe.CheckVirtualizorError(result); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *virtualizorSession) GetPowerStatus(ctx context.Context, plug string) (fencing.PowerState, error) {
	id, err := s.cache.resolveID(ctx, s.client.ResolveInstance, plug)
	if err != nil {
		return "", err
	}
	res, err := s.send(ctx, map[string]string{
		"act": "start",
		"svs": id,
	})
	if err != nil {
		return "", err
	}
	stVal := strings.ToLower(strings.TrimSpace(fenceprobe.AnyToString(res["status"])))
	switch stVal {
	case "0", "off", "stopped", "false":
		return fencing.PowerOff, nil
	case "1", "on", "running", "true":
		return fencing.PowerOn, nil
	default:
		return fencing.PowerUnknown, fmt.Errorf("unrecognized virtualizor power status %q", stVal)
	}
}

func (s *virtualizorSession) SetPowerStatus(ctx context.Context, plug, action string) error {
	actName, err := powerActionName(action, "start", "poweroff")
	if err != nil {
		return err
	}
	id, err := s.cache.resolveID(ctx, s.client.ResolveInstance, plug)
	if err != nil {
		return err
	}
	res, err := s.send(ctx, map[string]string{
		"act": actName,
		"svs": id,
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
	instances, err := s.client.ListInstances(ctx)
	if err != nil {
		return nil, err
	}
	return toOutlets(instances), nil
}

func (s *virtualizorSession) Close() error {
	return s.client.Close()
}
