// datahub.go — fence_datahub provider implementation over thuemaychu.vn
// (TMC) Portal REST API v1 (wrapping libs/hostkit/fenceprobe for read-only
// service discovery/status and adding power-mutation actions with per-session
// plug->ID caching).
package providers

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

// DatahubSpec returns the AgentSpec for fence_datahub.
func DatahubSpec() fencing.AgentSpec {
	return fencing.AgentSpec{
		Name:      "fence_datahub",
		ShortDesc: "Fence agent for thuemaychu.vn (TMC) VPS",
		LongDesc:  "fence_datahub is a Power Fencing agent which can be used with thuemaychu.vn via its portal REST API to fence VPS (stop/start).",
		VendorURL: "https://thuemaychu.vn",
		Params: []fencing.ParamSpec{
			{Name: "api_url", LongOpt: "api-url", Default: fenceprobe.DefaultDatahubAPIURL, ShortDesc: "TMC API base URL"},
			{Name: "api_key", LongOpt: "api-key", Required: true, ShortDesc: "TMC API key (Bearer)"},
		},
		Connect: connectDatahub,
	}
}

type datahubSession struct {
	client *fenceprobe.DatahubClient
	token  string
	cache  plugCache
}

func connectDatahub(ctx context.Context, opts map[string]string) (fencing.Session, error) {
	token := opts["api-key"]
	client, err := fenceprobe.NewDatahubClient(fenceprobe.DatahubConfig{
		APIURL:  opts["api-url"],
		APIKey:  token,
		Timeout: fenceprobe.ParseTimeout(opts["shell-timeout"], fenceprobe.DefaultTimeout),
	})
	if err != nil {
		return nil, err
	}
	act := strings.ToLower(strings.TrimSpace(opts["action"]))
	if act == "" || act == "monitor" {
		if err := client.CheckAuth(ctx); err != nil {
			_ = client.Close()
			return nil, err
		}
	}
	return &datahubSession{client: client, token: token}, nil
}

func (s *datahubSession) GetPowerStatus(ctx context.Context, plug string) (fencing.PowerState, error) {
	return s.cache.getPowerStatus(ctx, s.client, s.client.ResolveInstance, plug)
}

func (s *datahubSession) SetPowerStatus(ctx context.Context, plug, action string) error {
	actName, err := powerActionName(action, "start", "stop")
	if err != nil {
		return err
	}
	id, err := s.cache.resolveID(ctx, s.client.ResolveInstance, plug)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]string{"action": actName})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		fmt.Sprintf("%s/portal/vps/services/%s/action", s.client.BaseURL(), url.PathEscape(id)),
		bytes.NewReader(body),
	)
	if err != nil {
		return httpx.StripURLError(err)
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	if _, _, err = fenceprobe.DoJSONAnyNoRetry(s.client.HTTPClient(), req, fenceprobe.DefaultMaxBodyBytes, false); err != nil {
		return tolerateAlreadyInState(ctx, action, err, func(gctx context.Context) (fencing.PowerState, error) {
			return s.GetPowerStatus(gctx, plug)
		})
	}
	return nil
}

func (s *datahubSession) List(ctx context.Context) ([]fencing.Outlet, error) {
	instances, err := s.client.ListInstances(ctx)
	if err != nil {
		return nil, err
	}
	return toOutlets(instances), nil
}

func (s *datahubSession) Close() error {
	return s.client.Close()
}
