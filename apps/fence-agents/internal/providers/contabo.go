// contabo.go — fence_contabo provider implementation over Contabo REST API v1
// (wrapping libs/hostkit/fenceprobe for OAuth2 + read-only discovery/status
// and adding power-mutation actions with per-session plug->ID caching).
package providers

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

// ContaboSpec returns the AgentSpec for fence_contabo.
func ContaboSpec() fencing.AgentSpec {
	return fencing.AgentSpec{
		Name:      "fence_contabo",
		ShortDesc: "Fence agent for Contabo VPS",
		LongDesc:  "fence_contabo is a Power Fencing agent which can be used with Contabo via its REST API to fence VPS instances (hard stop/start).",
		VendorURL: "https://contabo.com",
		Params: []fencing.ParamSpec{
			{Name: "api_url", LongOpt: "api-url", Default: fenceprobe.DefaultContaboAPIURL, ShortDesc: "Contabo API URL"},
			{Name: "auth_url", LongOpt: "auth-url", Default: fenceprobe.DefaultContaboAuthURL, ShortDesc: "Contabo OAuth2 token URL"},
			{Name: "client_id", LongOpt: "client-id", Required: true, ShortDesc: "Contabo API client ID"},
			{Name: "client_secret", LongOpt: "client-secret", Required: true, ShortDesc: "Contabo API client secret"},
			{Name: "username", LongOpt: "username", Required: true, ShortDesc: "Contabo API username"},
			{Name: "password", LongOpt: "password", Required: true, ShortDesc: "Contabo API password"},
		},
		Connect: connectContabo,
	}
}

type contaboSession struct {
	client *fenceprobe.ContaboClient
	cache  plugCache
}

func connectContabo(ctx context.Context, opts map[string]string) (fencing.Session, error) {
	client, err := fenceprobe.NewContaboClient(fenceprobe.ContaboConfig{
		APIURL:       opts["api-url"],
		AuthURL:      opts["auth-url"],
		ClientID:     opts["client-id"],
		ClientSecret: opts["client-secret"],
		Username:     opts["username"],
		Password:     opts["password"],
		Timeout:      fenceprobe.ParseTimeout(opts["shell-timeout"], fenceprobe.DefaultTimeout),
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
	return &contaboSession{client: client}, nil
}

func (s *contaboSession) doPost(ctx context.Context, path, token string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.client.BaseURL()+path, nil)
	if err != nil {
		return 0, httpx.StripURLError(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-request-id", fenceprobe.NewRequestID())

	status, _, err := fenceprobe.DoJSONObjectNoRetry(s.client.HTTPClient(), req, fenceprobe.DefaultMaxBodyBytes, false)
	return status, err
}

func (s *contaboSession) postAction(ctx context.Context, path string) error {
	tok, err := s.client.Token(ctx)
	if err != nil {
		return err
	}
	status, err := s.doPost(ctx, path, tok)
	if err != nil && status == http.StatusUnauthorized {
		newTok, terr := s.client.RefreshToken(ctx, tok)
		if terr != nil {
			return fmt.Errorf("%w; token refresh failed: %w", err, terr)
		}
		_, err = s.doPost(ctx, path, newTok)
	}
	return err
}

func (s *contaboSession) GetPowerStatus(ctx context.Context, plug string) (fencing.PowerState, error) {
	return s.cache.getPowerStatus(ctx, s.client, s.client.ResolveInstance, plug)
}

func (s *contaboSession) SetPowerStatus(ctx context.Context, plug, action string) error {
	actName, err := powerActionName(action, "start", "stop")
	if err != nil {
		return err
	}
	id, err := s.cache.resolveID(ctx, s.client.ResolveInstance, plug)
	if err != nil {
		return err
	}
	if err := s.postAction(ctx, fmt.Sprintf("/compute/instances/%s/actions/%s", url.PathEscape(id), actName)); err != nil {
		return tolerateAlreadyInState(ctx, action, err, func(gctx context.Context) (fencing.PowerState, error) {
			return s.GetPowerStatus(gctx, plug)
		})
	}
	return nil
}

func (s *contaboSession) List(ctx context.Context) ([]fencing.Outlet, error) {
	instances, err := s.client.ListInstances(ctx)
	if err != nil {
		return nil, err
	}
	return toOutlets(instances), nil
}

func (s *contaboSession) Close() error {
	return s.client.Close()
}
