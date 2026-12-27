// redfish.go — fence_redfish provider implementation over DMTF Redfish REST API
// (wrapping libs/hostkit/fenceprobe for session auth, TLS verification with
// default insecure=false, single-system auto-discovery, and read-only status,
// while adding ComputerSystem.Reset ForceOff/On power mutations with mandatory
// session DELETE cleanup in Close()).
package providers

import (
	"bytes"
	"cmp"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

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
	client     *fenceprobe.RedfishClient
	action     string
	warnWriter io.Writer
	cache      plugCache

	fallbackMu        sync.Mutex
	basicAuthFallback bool
	warnedFallback    bool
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
	return &redfishSession{
		client:     client,
		action:     act,
		warnWriter: warnWriter,
	}, nil
}

const (
	redfishDefaultPlugCacheKey = "\x00default"
	maxRedfishBasicSystems     = 64
)

func (s *redfishSession) isEmergencyFenceAction() bool {
	return s.action == "off" || s.action == "reboot"
}

func (s *redfishSession) useBasicAuthFallback() bool {
	s.fallbackMu.Lock()
	defer s.fallbackMu.Unlock()
	return s.basicAuthFallback
}

func (s *redfishSession) enableBasicAuthFallback(ctx context.Context, err error) bool {
	if !s.isEmergencyFenceAction() || !fenceprobe.IsRedfishSessionFull(err) {
		return false
	}
	s.fallbackMu.Lock()
	s.basicAuthFallback = true
	shouldWarn := !s.warnedFallback
	s.warnedFallback = true
	w := s.warnWriter
	s.fallbackMu.Unlock()
	if shouldWarn {
		if w == nil {
			if cw, ok := fencing.StderrFromContext(ctx); ok {
				w = cw
			}
		}
		if w != nil {
			_, _ = fmt.Fprintf(w, "fence_redfish: warning: Redfish session creation failed (%v); falling back to stateless HTTP Basic Auth for emergency %s\n", err, s.action)
		}
	}
	return true
}

func (s *redfishSession) getJSONWithBasicAuth(ctx context.Context, path string) (int, map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.client.BaseURL()+path, nil)
	if err != nil {
		return 0, nil, httpx.StripURLError(err)
	}
	req.Header.Set("Accept", "application/json")
	s.client.ApplyBasicAuth(req)
	return fenceprobe.DoJSONObject(s.client.HTTPClient(), req, fenceprobe.DefaultMaxBodyBytes, false)
}

func redfishMemberID(odataID string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(odataID), "/")
	if trimmed == "" {
		return ""
	}
	seg := trimmed
	if idx := strings.LastIndexByte(trimmed, '/'); idx >= 0 {
		seg = trimmed[idx+1:]
	}
	if unescaped, err := url.PathUnescape(seg); err == nil && unescaped != "" {
		return unescaped
	}
	return seg
}

func (s *redfishSession) resolveSystemIDWithBasicAuth(ctx context.Context, target string) (string, error) {
	if target != "" {
		status, obj, err := s.getJSONWithBasicAuth(ctx, "/redfish/v1/Systems/"+url.PathEscape(target))
		if err == nil {
			return cmp.Or(strings.TrimSpace(fenceprobe.AnyToString(obj["Id"])), target), nil
		}
		if status != http.StatusNotFound {
			return "", err
		}
	}
	_, col, err := s.getJSONWithBasicAuth(ctx, "/redfish/v1/Systems")
	if err != nil {
		return "", err
	}
	members, _ := col["Members"].([]any)
	var ids []string
	for _, item := range members {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		id := redfishMemberID(fenceprobe.AnyToString(m["@odata.id"]))
		if id == "" || slices.Contains(ids, id) {
			continue
		}
		if len(ids) >= maxRedfishBasicSystems {
			return "", fmt.Errorf("redfish: /redfish/v1/Systems contains more than %d systems (limit exceeded)", maxRedfishBasicSystems)
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if len(ids) == 0 {
		return "", errors.New("redfish: no computer systems found under /redfish/v1/Systems")
	}
	if target == "" {
		if len(ids) > 1 {
			return "", fmt.Errorf("redfish: multiple systems found [%s]; explicit system_id/--plug required", strings.Join(ids, ", "))
		}
		return ids[0], nil
	}
	var matches []string
	for _, id := range ids {
		_, obj, err := s.getJSONWithBasicAuth(ctx, "/redfish/v1/Systems/"+url.PathEscape(id))
		if err != nil {
			return "", err
		}
		sysID := cmp.Or(strings.TrimSpace(fenceprobe.AnyToString(obj["Id"])), id)
		hostName := strings.TrimSpace(fenceprobe.AnyToString(obj["HostName"]))
		name := strings.TrimSpace(fenceprobe.AnyToString(obj["Name"]))
		uuid := strings.TrimSpace(fenceprobe.AnyToString(obj["UUID"]))
		if target == id || target == sysID || target == hostName || target == name || target == uuid {
			matches = append(matches, sysID)
		}
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("redfish system %q not found", target)
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("ambiguous plug %q matched %d instances: candidate IDs [%s]", target, len(matches), strings.Join(matches, ", "))
	}
	return matches[0], nil
}

func (s *redfishSession) systemStatusWithBasicAuth(ctx context.Context, id string) (fencing.PowerState, error) {
	_, obj, err := s.getJSONWithBasicAuth(ctx, "/redfish/v1/Systems/"+url.PathEscape(id))
	if err != nil {
		return "", err
	}
	raw := strings.TrimSpace(fenceprobe.AnyToString(obj["PowerState"]))
	switch strings.ToLower(raw) {
	case "on":
		return fencing.PowerOn, nil
	case "off":
		return fencing.PowerOff, nil
	default:
		if raw == "" {
			raw = string(fencing.PowerUnknown)
		}
		return fencing.PowerUnknown, fmt.Errorf("redfish system %q power state is %s", id, raw)
	}
}

func (s *redfishSession) resolveSystemID(ctx context.Context, plug string) (string, error) {
	target := strings.TrimSpace(plug)
	cacheKey := target
	if cacheKey == "" {
		cacheKey = redfishDefaultPlugCacheKey
	}
	if id, ok := s.cache.lookup(cacheKey); ok {
		return id, nil
	}
	if s.useBasicAuthFallback() {
		id, err := s.resolveSystemIDWithBasicAuth(ctx, target)
		if err != nil {
			return "", err
		}
		s.cache.store(cacheKey, id)
		s.cache.store(id, id)
		return id, nil
	}
	if target == "" {
		id, err := s.client.ResolveSystemID(ctx, "")
		if err != nil {
			if s.enableBasicAuthFallback(ctx, err) {
				id, err = s.resolveSystemIDWithBasicAuth(ctx, "")
			}
			if err != nil {
				return "", err
			}
		}
		s.cache.store(cacheKey, id)
		s.cache.store(id, id)
		return id, nil
	}
	inst, err := s.client.ResolveInstance(ctx, target)
	if err != nil {
		if s.enableBasicAuthFallback(ctx, err) {
			id, ferr := s.resolveSystemIDWithBasicAuth(ctx, target)
			if ferr != nil {
				return "", ferr
			}
			s.cache.store(cacheKey, id)
			s.cache.store(id, id)
			return id, nil
		}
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

	var usedTok string
	if s.useBasicAuthFallback() {
		s.client.ApplyBasicAuth(req)
	} else {
		usedTok, err = s.client.ApplyAuth(ctx, req)
		if err != nil {
			if s.enableBasicAuthFallback(ctx, err) {
				s.client.ApplyBasicAuth(req)
				usedTok = ""
			} else {
				return 0, "", err
			}
		}
	}
	status, _, err := fenceprobe.DoJSONObjectNoRetry(s.client.HTTPClient(), req, fenceprobe.DefaultMaxBodyBytes, false)
	return status, usedTok, err
}

func (s *redfishSession) GetPowerStatus(ctx context.Context, plug string) (fencing.PowerState, error) {
	id, err := s.resolveSystemID(ctx, plug)
	if err != nil {
		return "", err
	}
	if s.useBasicAuthFallback() {
		return s.systemStatusWithBasicAuth(ctx, id)
	}
	st, err := s.client.SystemStatus(ctx, id)
	if err != nil {
		if s.enableBasicAuthFallback(ctx, err) {
			return s.systemStatusWithBasicAuth(ctx, id)
		}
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
			if !s.enableBasicAuthFallback(ctx, rerr) {
				return fmt.Errorf("%w; session refresh failed: %w", err, rerr)
			}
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
