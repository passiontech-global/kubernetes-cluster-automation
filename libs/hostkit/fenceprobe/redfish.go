// redfish.go — compile-time read-only DMTF Redfish BMC client (session login
// with mandatory DELETE cleanup in Close(), HTTP Basic Auth fallback on
// 404/405/501, default-false TLS verification with optional CAFile, single-
// system auto-discovery, StatusLister implementation, and ProbeReadiness for
// BMC TLS cert expiry and session-table saturation).
//
// Strictly read-only: zero power-mutation endpoints exist in fenceprobe.
package fenceprobe

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	redfishCloseTimeout = 3 * time.Second
	maxRedfishSystems   = 64
)

// RedfishConfig configures a read-only RedfishClient.
type RedfishConfig struct {
	BaseURL                string
	Username               string
	Password               string
	SystemID               string // optional — auto-discover single system from /redfish/v1/Systems if empty
	CAFile                 string
	Insecure               string // MUST default to false (TLS verification enabled by default)
	Timeout                time.Duration
	HTTPClient             *http.Client
	WarningWriter          io.Writer
	Logger                 *slog.Logger
	BlockLoopbackLinkLocal bool // when true and HTTPClient is nil, reject localhost/loopback/link-local/IMDS (allow RFC1918/ULA BMC LANs)
}

// RedfishReadiness captures read-only BMC health and readiness signals.
type RedfishReadiness struct {
	PowerState   PowerState
	CertNotAfter time.Time
	SessionFull  bool
	SystemsCount int
}

// RedfishClient implements StatusLister and read-only BMC readiness probing
// against a DMTF Redfish BMC. Callers MUST defer Close() so Redfish sessions
// are always deleted from the BMC's bounded session table.
type RedfishClient struct {
	baseURL    string
	parsedBase *url.URL
	username   string
	password   string
	systemID   string
	client     *http.Client

	authMu       sync.Mutex
	mu           sync.Mutex
	closed       bool
	sessionToken string
	sessionURI   string
	useBasicAuth bool
}

var _ StatusLister = (*RedfishClient)(nil)

// NewRedfishClient constructs a strictly read-only RedfishClient.
// TLS certificate verification defaults to enabled (insecure=false).
func NewRedfishClient(cfg RedfishConfig) (*RedfishClient, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	rawBase := strings.TrimSpace(cfg.BaseURL)
	if rawBase == "" {
		return nil, errors.New("fenceprobe: redfish base_url is required")
	}
	parsed, normalized, err := parseHTTPURL(rawBase, "redfish base_url")
	if err != nil {
		return nil, err
	}
	// Normalize optional trailing /redfish/v1 suffix so paths never double up.
	normalized = strings.TrimRight(normalized, "/")
	if strings.HasSuffix(strings.ToLower(normalized), "/redfish/v1") {
		normalized = normalized[:len(normalized)-len("/redfish/v1")]
		parsed, normalized, err = parseHTTPURL(normalized, "redfish base_url")
		if err != nil {
			return nil, err
		}
		normalized = strings.TrimRight(normalized, "/")
	}

	insecure, err := ParseInsecureFlagDefaultFalse(cfg.Insecure)
	if err != nil {
		return nil, err
	}
	client, err := buildTLSClient(
		"fence_redfish",
		parsed,
		timeout,
		insecure,
		cfg.CAFile,
		cfg.HTTPClient,
		cfg.WarningWriter,
		cfg.Logger,
		cfg.BlockLoopbackLinkLocal,
	)
	if err != nil {
		return nil, err
	}

	return &RedfishClient{
		baseURL:    normalized,
		parsedBase: parsed,
		username:   cfg.Username,
		password:   cfg.Password,
		systemID:   strings.TrimSpace(cfg.SystemID),
		client:     client,
	}, nil
}

// BaseURL returns the normalized Redfish BMC base URL (without trailing slash
// or /redfish/v1).
func (c *RedfishClient) BaseURL() string { return c.baseURL }

// HTTPClient returns the underlying same-origin HTTP client.
func (c *RedfishClient) HTTPClient() *http.Client { return c.client }

// SystemID returns the configured default SystemID (may be empty for auto-discovery).
func (c *RedfishClient) SystemID() string { return c.systemID }

// Close deletes any active Redfish session from the BMC (using a short bounded
// timeout) and closes idle HTTP connections. Safe to defer and idempotent.
func (c *RedfishClient) Close() error {
	c.mu.Lock()
	c.closed = true
	tok := c.sessionToken
	uri := c.sessionURI
	c.sessionToken = ""
	c.sessionURI = ""
	c.mu.Unlock()

	var closeErr error
	if tok != "" && uri != "" && c.client != nil {
		closeErr = c.deleteSession(tok, uri)
	}
	if c.client != nil {
		c.client.CloseIdleConnections()
	}
	return closeErr
}

func (c *RedfishClient) deleteSession(tok, sessionURL string) error {
	delCtx, cancel := context.WithTimeout(context.Background(), redfishCloseTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(delCtx, http.MethodDelete, sessionURL, nil)
	if err != nil {
		return httpx.StripURLError(err)
	}
	req.Header.Set("X-Auth-Token", tok)
	req.Header.Set("Accept", "application/json")
	res, err := doHTTPWithRetry(c.client, req, maxDrainBytes, false, 1)
	if err != nil && res.StatusCode != http.StatusNotFound {
		return err
	}
	return nil
}

func (c *RedfishClient) resolveSameOriginSessionURI(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("redfish: invalid session URI %q", trimmed)
	}
	resolved := c.parsedBase.ResolveReference(u)
	if !httpx.SameOrigin(resolved, c.parsedBase) {
		return "", errors.New("redfish: refusing cross-origin session URI")
	}
	return resolved.String(), nil
}

func (c *RedfishClient) ensureAuth(ctx context.Context) (*tls.ConnectionState, int, error) {
	c.mu.Lock()
	closed := c.closed
	ready := c.sessionToken != "" || c.useBasicAuth
	c.mu.Unlock()
	if closed {
		return nil, 0, errors.New("redfish: client closed")
	}
	if ready {
		return nil, 0, nil
	}

	c.authMu.Lock()
	defer c.authMu.Unlock()

	c.mu.Lock()
	closed = c.closed
	ready = c.sessionToken != "" || c.useBasicAuth
	c.mu.Unlock()
	if closed {
		return nil, 0, errors.New("redfish: client closed")
	}
	if ready {
		return nil, 0, nil
	}

	return c.loginLocked(ctx)
}

// sessionLimitError marks an HTTP error response indicating BMC session-table
// exhaustion without leaking raw response bodies into error strings.
type sessionLimitError struct {
	err error
}

func (e *sessionLimitError) Error() string { return e.err.Error() }
func (e *sessionLimitError) Unwrap() error { return e.err }

// isRedfishSessionFull reports whether a Redfish HTTP response indicates BMC
// session-table exhaustion: HTTP 429/503, or HTTP 400 with SessionLimitExceeded
// in the response body (used by Dell iDRAC and Supermicro BMCs).
func isRedfishSessionFull(status int, body []byte) bool {
	if status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
		return true
	}
	return status == http.StatusBadRequest && bytes.Contains(body, []byte("SessionLimitExceeded"))
}

// IsRedfishSessionFull reports whether err indicates Redfish BMC session-table
// exhaustion (HTTP 429/503, or HTTP 400 with SessionLimitExceeded).
func IsRedfishSessionFull(err error) bool {
	if err == nil {
		return false
	}
	var sle *sessionLimitError
	if errors.As(err, &sle) {
		return true
	}
	var coder interface{ HTTPStatus() int }
	if errors.As(err, &coder) {
		code := coder.HTTPStatus()
		return code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable
	}
	return false
}

// ApplyBasicAuth attaches HTTP Basic Auth credentials to req without creating
// a Redfish session — intended for emergency ForceOff fencing calls when BMC
// session-table creation fails with 503/session-exhausted.
func (c *RedfishClient) ApplyBasicAuth(req *http.Request) {
	if c == nil || req == nil {
		return
	}
	req.SetBasicAuth(c.username, c.password)
}

func (c *RedfishClient) loginLocked(ctx context.Context) (*tls.ConnectionState, int, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, 0, errors.New("redfish session login: client closed")
	}

	payload, err := json.Marshal(map[string]string{
		"UserName": c.username,
		"Password": c.password,
	})
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.baseURL+"/redfish/v1/SessionService/Sessions",
		bytes.NewReader(payload),
	)
	if err != nil {
		return nil, 0, httpx.StripURLError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	// Never retry on non-idempotent session creation POST: dropped TCP
	// responses or 502/503 gateway errors after backend commit can mint
	// orphaned BMC sessions, and 429/503 already signal session-table
	// exhaustion.
	res, err := doHTTPWithRetryOpts(c.client, req, DefaultMaxBodyBytes, false, 1, false)
	if err != nil {
		if res.StatusCode == http.StatusNotFound ||
			res.StatusCode == http.StatusMethodNotAllowed ||
			res.StatusCode == http.StatusNotImplemented {
			c.mu.Lock()
			if !c.closed {
				c.useBasicAuth = true
			}
			c.mu.Unlock()
			return res.TLS, res.StatusCode, nil
		}
		err = fmt.Errorf("redfish session login: %w", err)
		if isRedfishSessionFull(res.StatusCode, res.Body) {
			err = &sessionLimitError{err: err}
		}
		return res.TLS, res.StatusCode, err
	}

	tok := strings.TrimSpace(res.Header.Get("X-Auth-Token"))
	if tok == "" {
		return res.TLS, res.StatusCode, errors.New("redfish session login: response missing X-Auth-Token header")
	}

	odataID := ""
	if len(bytes.TrimSpace(res.Body)) > 0 {
		if obj, derr := DecodeJSONObject(res.Body); derr == nil {
			odataID = strings.TrimSpace(AnyToString(obj["@odata.id"]))
		}
	}
	locRaw := strings.TrimSpace(res.Header.Get("Location"))
	if locRaw == "" {
		locRaw = odataID
	}
	sessionURL, err := c.resolveSameOriginSessionURI(locRaw)
	if err != nil {
		// Never send X-Auth-Token to an invalid/cross-origin Location; only
		// attempt best-effort DELETE when @odata.id provides a verified
		// same-origin session URI.
		if odataID != "" && odataID != locRaw {
			if fallbackURI, ferr := c.resolveSameOriginSessionURI(odataID); ferr == nil && fallbackURI != "" && c.client != nil {
				_ = c.deleteSession(tok, fallbackURI)
			}
		}
		return res.TLS, res.StatusCode, err
	}

	c.mu.Lock()
	closed = c.closed
	if !closed {
		c.sessionToken = tok
		c.sessionURI = sessionURL
	}
	c.mu.Unlock()
	if closed {
		if sessionURL != "" && c.client != nil {
			_ = c.deleteSession(tok, sessionURL)
		}
		return res.TLS, res.StatusCode, errors.New("redfish session login: client closed during login")
	}
	return res.TLS, res.StatusCode, nil
}

// ApplyAuth ensures the client has an active Redfish session (or Basic Auth
// fallback) and attaches authentication headers to req. It returns the session
// token attached (empty string when Basic Auth fallback is active).
func (c *RedfishClient) ApplyAuth(ctx context.Context, req *http.Request) (string, error) {
	if _, _, err := c.ensureAuth(ctx); err != nil {
		return "", err
	}
	c.mu.Lock()
	tok := c.sessionToken
	basic := c.useBasicAuth
	c.mu.Unlock()
	if tok != "" {
		req.Header.Set("X-Auth-Token", tok)
		return tok, nil
	}
	if basic {
		req.SetBasicAuth(c.username, c.password)
		return "", nil
	}
	return "", errors.New("redfish: no active authentication mechanism")
}

// RefreshSession clears a stale session token (if it still matches staleToken)
// and re-establishes a fresh Redfish session.
func (c *RedfishClient) RefreshSession(ctx context.Context, staleToken string) error {
	c.authMu.Lock()
	defer c.authMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("redfish: client closed")
	}
	curTok := c.sessionToken
	curURI := c.sessionURI
	basic := c.useBasicAuth
	if basic || (curTok != "" && curTok != staleToken) {
		c.mu.Unlock()
		return nil
	}
	c.sessionToken = ""
	c.sessionURI = ""
	c.mu.Unlock()

	if curTok != "" && curURI != "" {
		_ = c.deleteSession(curTok, curURI)
	}
	_, _, err := c.loginLocked(ctx)
	return err
}

func (c *RedfishClient) doGet(ctx context.Context, path string) (map[string]any, *tls.ConnectionState, int, error) {
	tlsState, status, err := c.ensureAuth(ctx)
	if err != nil {
		return nil, tlsState, status, err
	}

	execOnce := func() (map[string]any, *tls.ConnectionState, int, string, error) {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
		if rerr != nil {
			return nil, nil, 0, "", httpx.StripURLError(rerr)
		}
		req.Header.Set("Accept", "application/json")
		usedTok, aerr := c.ApplyAuth(ctx, req)
		if aerr != nil {
			return nil, nil, 0, "", aerr
		}
		res, derr := doHTTPWithRetry(c.client, req, DefaultMaxBodyBytes, false, MaxRetryAttempts)
		if derr != nil {
			if isRedfishSessionFull(res.StatusCode, res.Body) {
				derr = &sessionLimitError{err: derr}
			}
			return nil, res.TLS, res.StatusCode, usedTok, derr
		}
		obj, jerr := DecodeJSONObject(res.Body)
		return obj, res.TLS, res.StatusCode, usedTok, jerr
	}

	obj, getTLS, getStatus, usedTok, err := execOnce()
	if getTLS == nil {
		getTLS = tlsState
	}
	if err != nil && getStatus == http.StatusUnauthorized && usedTok != "" {
		if rerr := c.RefreshSession(ctx, usedTok); rerr != nil {
			return nil, getTLS, getStatus, fmt.Errorf("%w; session refresh failed: %w", err, rerr)
		}
		obj, getTLS, getStatus, _, err = execOnce()
		if getTLS == nil {
			getTLS = tlsState
		}
	}
	return obj, getTLS, getStatus, err
}

func extractRedfishMemberID(odataID string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(odataID), "/")
	if trimmed == "" {
		return ""
	}
	idx := strings.LastIndexByte(trimmed, '/')
	seg := trimmed
	if idx >= 0 {
		seg = trimmed[idx+1:]
	}
	if unescaped, err := url.PathUnescape(seg); err == nil && unescaped != "" {
		return unescaped
	}
	return seg
}

func (c *RedfishClient) listSystemIDs(ctx context.Context) ([]string, *tls.ConnectionState, int, error) {
	obj, tlsState, status, err := c.doGet(ctx, "/redfish/v1/Systems")
	if err != nil {
		return nil, tlsState, status, err
	}
	members, _ := obj["Members"].([]any)
	ids := make([]string, 0, min(len(members), maxRedfishSystems))
	for _, item := range members {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if id := extractRedfishMemberID(AnyToString(m["@odata.id"])); id != "" && !SliceContains(ids, id) {
			if len(ids) >= maxRedfishSystems {
				return nil, tlsState, status, fmt.Errorf("redfish: /redfish/v1/Systems contains more than %d systems (limit exceeded)", maxRedfishSystems)
			}
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids, tlsState, status, nil
}

func (c *RedfishClient) getSystemRaw(ctx context.Context, systemID string) (map[string]any, *tls.ConnectionState, int, error) {
	return c.doGet(ctx, "/redfish/v1/Systems/"+url.PathEscape(systemID))
}

func redfishPowerState(raw any) PowerState {
	switch strings.ToLower(strings.TrimSpace(AnyToString(raw))) {
	case "on":
		return PowerOn
	case "off":
		return PowerOff
	default:
		return PowerUnknown
	}
}

func redfishToInstance(fallbackID string, obj map[string]any) Instance {
	id := cmp.Or(strings.TrimSpace(AnyToString(obj["Id"])), fallbackID)
	hostName := strings.TrimSpace(AnyToString(obj["HostName"]))
	name := strings.TrimSpace(AnyToString(obj["Name"]))
	uuid := strings.TrimSpace(AnyToString(obj["UUID"]))
	alias := cmp.Or(hostName, name, id)
	return Instance{
		ID:     id,
		Alias:  alias,
		Names:  appendUniqueNonEmpty(nil, fallbackID, id, hostName, name, uuid),
		Status: redfishPowerState(obj["PowerState"]),
	}
}

// CheckAuth validates BMC credentials (creating a Redfish session or falling
// back to HTTP Basic Auth) and verifies read access to /redfish/v1/Systems.
func (c *RedfishClient) CheckAuth(ctx context.Context) error {
	_, _, _, err := c.listSystemIDs(ctx)
	return err
}

// ResolveSystemID resolves an explicit systemID, falling back to the client's
// configured SystemID, or auto-discovering a single system from
// /redfish/v1/Systems (failing closed on 0 or >1 systems).
func (c *RedfishClient) ResolveSystemID(ctx context.Context, systemID string) (string, error) {
	if id := strings.TrimSpace(systemID); id != "" {
		return id, nil
	}
	if c.systemID != "" {
		return c.systemID, nil
	}
	ids, _, _, err := c.listSystemIDs(ctx)
	if err != nil {
		return "", err
	}
	if len(ids) == 0 {
		return "", errors.New("redfish: no computer systems found under /redfish/v1/Systems")
	}
	if len(ids) > 1 {
		return "", fmt.Errorf("redfish: multiple systems found [%s]; explicit system_id/--plug required", strings.Join(ids, ", "))
	}
	return ids[0], nil
}

// ListInstances lists all Redfish ComputerSystem members and their current
// power state.
func (c *RedfishClient) ListInstances(ctx context.Context) ([]Instance, error) {
	ids, _, _, err := c.listSystemIDs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Instance, 0, len(ids))
	for _, id := range ids {
		obj, _, _, err := c.getSystemRaw(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, redfishToInstance(id, obj))
	}
	return out, nil
}

// ResolveInstance resolves plug (system ID, HostName, Name, or UUID — or empty
// to auto-discover a single system) to a Redfish Instance, failing closed on
// ambiguity.
func (c *RedfishClient) ResolveInstance(ctx context.Context, plug string) (Instance, error) {
	target := strings.TrimSpace(plug)
	if target == "" {
		id, err := c.ResolveSystemID(ctx, "")
		if err != nil {
			return Instance{}, err
		}
		obj, _, _, err := c.getSystemRaw(ctx, id)
		if err != nil {
			return Instance{}, err
		}
		return redfishToInstance(id, obj), nil
	}

	// Fast path: direct lookup by system ID avoids N+1 calls on multi-blade BMCs.
	obj, _, status, err := c.getSystemRaw(ctx, target)
	if err == nil {
		return redfishToInstance(target, obj), nil
	}
	if status != http.StatusNotFound {
		return Instance{}, err
	}

	// Fallback: scan /redfish/v1/Systems to match by HostName, Name, or UUID.
	list, listErr := c.ListInstances(ctx)
	if listErr != nil {
		return Instance{}, listErr
	}
	var matches []Instance
	for _, inst := range list {
		if inst.MatchesPlug(target) {
			matches = append(matches, inst)
		}
	}
	if len(matches) == 0 {
		return Instance{}, fmt.Errorf("redfish system %q not found", target)
	}
	if len(matches) > 1 {
		return Instance{}, ambiguousInstanceError(target, matches)
	}
	return matches[0], nil
}

// SystemStatus returns the observed PowerState ("on"/"off") for systemID
// (auto-discovering a single system if systemID and Config.SystemID are empty),
// failing closed on transitional or unrecognized power states.
func (c *RedfishClient) SystemStatus(ctx context.Context, systemID string) (PowerState, error) {
	id, err := c.ResolveSystemID(ctx, systemID)
	if err != nil {
		return "", err
	}
	obj, _, _, err := c.getSystemRaw(ctx, id)
	if err != nil {
		return "", err
	}
	st := redfishPowerState(obj["PowerState"])
	if st != PowerOn && st != PowerOff {
		raw := strings.TrimSpace(AnyToString(obj["PowerState"]))
		if raw == "" {
			raw = string(PowerUnknown)
		}
		return PowerUnknown, fmt.Errorf("redfish system %q power state is %s", id, raw)
	}
	return st, nil
}

// GetPowerStatus implements StatusLister by resolving plug (system ID,
// HostName, Name, UUID, or empty for single-system auto-discovery) and
// returning its observed power state.
func (c *RedfishClient) GetPowerStatus(ctx context.Context, plug string) (PowerState, error) {
	inst, err := c.ResolveInstance(ctx, plug)
	if err != nil {
		return "", err
	}
	if inst.Status != PowerOn && inst.Status != PowerOff {
		return PowerUnknown, fmt.Errorf("redfish system %q power state is %s", cmp.Or(plug, inst.ID), inst.Status)
	}
	return inst.Status, nil
}

// ProbeReadiness probes BMC authentication, session-table saturation (HTTP
// 429/503, or HTTP 400 with SessionLimitExceeded), peer TLS leaf certificate
// NotAfter, Systems collection count, and target ComputerSystem PowerState. Even
// when an error is returned, partial readiness findings (such as CertNotAfter
// and SessionFull) are populated when observed.
func (c *RedfishClient) ProbeReadiness(ctx context.Context) (RedfishReadiness, error) {
	out := RedfishReadiness{PowerState: PowerUnknown}
	recordTLS := func(st *tls.ConnectionState) {
		if st != nil && len(st.PeerCertificates) > 0 && out.CertNotAfter.IsZero() {
			out.CertNotAfter = st.PeerCertificates[0].NotAfter
		}
	}
	checkSessionFull := func(status int, err error) {
		var sle *sessionLimitError
		if status == http.StatusTooManyRequests ||
			status == http.StatusServiceUnavailable ||
			errors.As(err, &sle) {
			out.SessionFull = true
		}
	}

	tlsState, status, err := c.ensureAuth(ctx)
	recordTLS(tlsState)
	if err != nil {
		checkSessionFull(status, err)
		return out, err
	}

	ids, tlsState, status, err := c.listSystemIDs(ctx)
	recordTLS(tlsState)
	if err != nil {
		checkSessionFull(status, err)
		return out, err
	}
	out.SystemsCount = len(ids)

	targetID := c.systemID
	if targetID == "" {
		switch len(ids) {
		case 0:
			return out, errors.New("redfish: no computer systems found under /redfish/v1/Systems")
		case 1:
			targetID = ids[0]
		default:
			return out, fmt.Errorf("redfish: multiple systems found [%s]; explicit system_id required", strings.Join(ids, ", "))
		}
	}

	obj, tlsState, status, err := c.getSystemRaw(ctx, targetID)
	recordTLS(tlsState)
	if err != nil {
		checkSessionFull(status, err)
		return out, err
	}
	out.PowerState = redfishPowerState(obj["PowerState"])
	if out.PowerState != PowerOn && out.PowerState != PowerOff {
		return out, fmt.Errorf("redfish system %q power state is %s", targetID, out.PowerState)
	}
	return out, nil
}
