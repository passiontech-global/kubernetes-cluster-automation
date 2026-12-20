// redfish.go — fence_redfish provider implementation over DMTF Redfish REST API
// (wrapping libs/hostkit/fenceprobe for session auth, TLS verification with
// default insecure=false, single-system auto-discovery, and read-only status,
// while adding ComputerSystem.Reset ForceOff/On power mutations with mandatory
// session DELETE cleanup in Close()).
package providers

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

// RedfishSpec returns the AgentSpec for fence_redfish.
func RedfishSpec() fencing.AgentSpec {
	return fencing.AgentSpec{
		Name:         "fence_redfish",
		ShortDesc:    "Fence agent for bare-metal Redfish BMCs",
		LongDesc:     "fence_redfish is a Power Fencing agent which uses the DMTF Redfish REST API (iDRAC, iLO, Supermicro, OpenBMC) to fence bare-metal servers (ForceOff/On).",
		VendorURL:    "https://www.dmtf.org/standards/redfish",
		PlugOptional: true,
		Params: []fencing.ParamSpec{
			{Name: "api_url", LongOpt: "api-url", Required: true, ShortDesc: "Redfish BMC base URL (e.g. https://bmc.example.com)"},
			{Name: "username", LongOpt: "username", Required: true, ShortDesc: "Redfish BMC username (alias: --login / -l)"},
			{Name: "password", LongOpt: "password", Required: true, ShortDesc: "Redfish BMC password (alias: --passwd / -p)"},
			{Name: "ca_file", LongOpt: "ca-file", ShortDesc: "Path to PEM CA bundle for verifying Redfish BMC TLS certificates"},
			{Name: "insecure", LongOpt: "insecure", Default: "false", ContentType: "boolean", ShortDesc: "Skip TLS verification for self-signed BMC certs (default false; prefer --ca-file)"},
		},
		Connect:         connectRedfish,
		ValidateOptions: validateRedfishOptions,
	}
}

func validateRedfishOptions(opts map[string]string) error {
	if raw := strings.TrimSpace(opts["insecure"]); raw != "" {
		if _, err := fenceprobe.ParseInsecureFlagDefaultFalse(raw); err != nil {
			return err
		}
	}
	if caFile := strings.TrimSpace(opts["ca-file"]); caFile != "" {
		if _, err := fenceprobe.ValidateCAFile(caFile); err != nil {
			return err
		}
	}
	return nil
}

type redfishSession struct {
	client *fenceprobe.RedfishClient
	cache  plugCache
}

func connectRedfish(ctx context.Context, opts map[string]string) (fencing.Session, error) {
	var warnWriter io.Writer
	if w, ok := fencing.StderrFromContext(ctx); ok {
		warnWriter = w
	}
	client, err := fenceprobe.NewRedfishClient(fenceprobe.RedfishConfig{
		BaseURL:       opts["api-url"],
		Username:      opts["username"],
		Password:      opts["password"],
		SystemID:      opts["plug"],
		CAFile:        opts["ca-file"],
		Insecure:      opts["insecure"],
		Timeout:       fenceprobe.ParseTimeout(opts["shell-timeout"], fenceprobe.DefaultTimeout),
		WarningWriter: warnWriter,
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
	return &redfishSession{client: client}, nil
}

const redfishDefaultPlugCacheKey = "\x00default"

func (s *redfishSession) resolveSystemID(ctx context.Context, plug string) (string, error) {
	target := strings.TrimSpace(plug)
	cacheKey := target
	if cacheKey == "" {
		cacheKey = redfishDefaultPlugCacheKey
	}
	if id, ok := s.cache.lookup(cacheKey); ok {
		return id, nil
	}
	if target == "" {
		id, err := s.client.ResolveSystemID(ctx, "")
		if err != nil {
			return "", err
		}
		s.cache.store(cacheKey, id)
		s.cache.store(id, id)
		return id, nil
	}
	inst, err := s.client.ResolveInstance(ctx, target)
	if err != nil {
		return "", err
	}
	if inst.ID == "" {
		return "", fmt.Errorf("redfish system %q missing id", target)
	}
	s.cache.store(cacheKey, inst.ID)
	s.cache.store(inst.ID, inst.ID)
	return inst.ID, nil
}

func (s *redfishSession) doReset(ctx context.Context, id, resetType string) (int, string, error) {
	body, err := json.Marshal(map[string]string{"ResetType": resetType})
	if err != nil {
		return 0, "", err
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		fmt.Sprintf("%s/redfish/v1/Systems/%s/Actions/ComputerSystem.Reset", s.client.BaseURL(), url.PathEscape(id)),
		bytes.NewReader(body),
	)
	if err != nil {
		return 0, "", httpx.StripURLError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	usedTok, err := s.client.ApplyAuth(ctx, req)
	if err != nil {
		return 0, "", err
	}
	status, _, err := fenceprobe.DoJSONObject(s.client.HTTPClient(), req, fenceprobe.DefaultMaxBodyBytes, false)
	return status, usedTok, err
}

func (s *redfishSession) GetPowerStatus(ctx context.Context, plug string) (fencing.PowerState, error) {
	id, err := s.resolveSystemID(ctx, plug)
	if err != nil {
		return "", err
	}
	st, err := s.client.SystemStatus(ctx, id)
	if err != nil {
		if st == "" {
			return "", err
		}
		return toFencingPowerState(st), err
	}
	return toFencingPowerState(st), nil
}

func (s *redfishSession) SetPowerStatus(ctx context.Context, plug, action string) error {
	resetType, err := powerActionName(action, "On", "ForceOff")
	if err != nil {
		return err
	}
	id, err := s.resolveSystemID(ctx, plug)
	if err != nil {
		return err
	}
	status, usedTok, err := s.doReset(ctx, id, resetType)
	if err != nil && status == http.StatusUnauthorized && usedTok != "" {
		if rerr := s.client.RefreshSession(ctx, usedTok); rerr != nil {
			return fmt.Errorf("%w; session refresh failed: %w", err, rerr)
		}
		_, _, err = s.doReset(ctx, id, resetType)
	}
	if err != nil {
		return tolerateAlreadyInState(ctx, action, err, func(gctx context.Context) (fencing.PowerState, error) {
			return s.GetPowerStatus(gctx, plug)
		})
	}
	return nil
}

func (s *redfishSession) List(ctx context.Context) ([]fencing.Outlet, error) {
	instances, err := s.client.ListInstances(ctx)
	if err != nil {
		return nil, err
	}
	return toOutlets(instances), nil
}

func (s *redfishSession) Close() error {
	return s.client.Close()
}
