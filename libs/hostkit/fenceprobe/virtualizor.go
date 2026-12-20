// virtualizor.go — compile-time read-only Virtualizor Enduser API client
// (listvs structure validation, TLS insecure parsing + warning, explicit
// fail-closed power-status allowlist, and error-field inspection).
package fenceprobe

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const maxCAFileBytes int64 = 4 << 20

// ValidateCAFile reads a PEM CA bundle from caFile (bounded, regular file) and
// returns a cert pool containing the parsed root certificates.
func ValidateCAFile(caFile string) (*x509.CertPool, error) {
	path := strings.TrimSpace(caFile)
	if path == "" {
		return nil, errors.New("fenceprobe: ca_file path is empty")
	}
	f, err := os.Open(path) //nolint:gosec // Operator-configured CA bundle path
	if err != nil {
		return nil, fmt.Errorf("fenceprobe: open ca_file %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fenceprobe: stat ca_file %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("fenceprobe: ca_file %q is not a regular file", path)
	}
	pemBytes, err := httpx.ReadAllBounded(f, maxCAFileBytes)
	if err != nil {
		return nil, fmt.Errorf("fenceprobe: read ca_file %q: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("fenceprobe: ca_file %q contains no valid PEM certificates", path)
	}
	return pool, nil
}

// VirtualizorConfig configures a read-only VirtualizorClient.
type VirtualizorConfig struct {
	APIURL        string
	APIKey        string
	APIPass       string
	Insecure      string
	CAFile        string
	Timeout       time.Duration
	HTTPClient    *http.Client
	WarningWriter io.Writer
	Logger        *slog.Logger
}

// VirtualizorClient implements StatusLister against the Virtualizor Enduser API.
type VirtualizorClient struct {
	baseURL string
	apiKey  string
	apiPass string
	client  *http.Client
}

var _ StatusLister = (*VirtualizorClient)(nil)

// NewVirtualizorClient constructs a read-only VirtualizorClient, validating
// APIURL and the --insecure flag and warning when TLS verification is disabled.
func NewVirtualizorClient(cfg VirtualizorConfig) (*VirtualizorClient, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if strings.TrimSpace(cfg.APIURL) == "" {
		return nil, errors.New("fenceprobe: virtualizor api_url is required")
	}
	baseRaw := strings.TrimRight(strings.TrimSpace(cfg.APIURL), "/") + "/index.php"
	parsed, baseURL, err := parseHTTPURL(baseRaw, "virtualizor api_url")
	if err != nil {
		return nil, err
	}
	caFile := strings.TrimSpace(cfg.CAFile)
	insecureRaw := strings.TrimSpace(cfg.Insecure)
	var rootCAs *x509.CertPool
	var insecure bool
	if caFile != "" {
		rootCAs, err = ValidateCAFile(caFile)
		if err != nil {
			return nil, err
		}
		if insecureRaw == "" {
			// When a CA bundle is explicitly supplied without --insecure, verify TLS by default.
			insecure = false
		} else {
			insecure, err = ParseInsecureFlag(insecureRaw)
			if err != nil {
				return nil, err
			}
		}
	} else {
		insecure, err = ParseInsecureFlag(insecureRaw)
		if err != nil {
			return nil, err
		}
	}
	if cfg.HTTPClient == nil && insecure {
		msg := "fence_virtualizor: DEPRECATION: TLS certificate verification is disabled (migrate to --ca-file=<path> or pass explicit --insecure=true; default will flip to verify in a future release)"
		if caFile != "" {
			msg = "fence_virtualizor: warning: TLS certificate verification is disabled because --insecure=true overrides --ca-file"
		}
		if cfg.WarningWriter != nil {
			_, _ = fmt.Fprintln(cfg.WarningWriter, msg)
		} else if cfg.Logger != nil {
			cfg.Logger.Warn(strings.TrimPrefix(msg, "fence_virtualizor: "))
		} else {
			slog.Default().With("logger", "fence_virtualizor").Warn(strings.TrimPrefix(msg, "fence_virtualizor: "))
		}
	}

	var client *http.Client
	if cfg.HTTPClient == nil {
		tlsCfg := &tls.Config{
			InsecureSkipVerify: insecure, //nolint:gosec // Default true kept temporarily for 2-step migration; --ca-file verifies by default
			MinVersion:         tls.VersionTLS12,
		}
		if !insecure && rootCAs != nil {
			tlsCfg.RootCAs = rootCAs
		}
		tr := httpx.PooledTransport(4, tlsCfg)
		client = &http.Client{
			Timeout:       timeout,
			Transport:     tr,
			CheckRedirect: httpx.SameOriginRedirectPolicy(parsed),
		}
	} else {
		client = httpx.EnsureSameOriginClient(cfg.HTTPClient, parsed, timeout, 4)
	}

	return &VirtualizorClient{
		baseURL: baseURL,
		apiKey:  cfg.APIKey,
		apiPass: cfg.APIPass,
		client:  client,
	}, nil
}

// BaseURL returns the normalized Virtualizor index.php endpoint URL.
func (c *VirtualizorClient) BaseURL() string { return c.baseURL }

// HTTPClient returns the underlying same-origin HTTP client.
func (c *VirtualizorClient) HTTPClient() *http.Client { return c.client }

// Close closes idle connections on the underlying HTTP client.
func (c *VirtualizorClient) Close() error {
	if c.client != nil {
		c.client.CloseIdleConnections()
	}
	return nil
}

// CheckVirtualizorError inspects a decoded Virtualizor API response object for
// a non-empty "error" field.
func CheckVirtualizorError(res map[string]any) error {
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
			return fmt.Errorf("virtualizor error: %s", strconv.FormatFloat(t, 'f', -1, 64))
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

func (c *VirtualizorClient) get(ctx context.Context, params map[string]string) (map[string]any, error) {
	q := url.Values{}
	for k, v := range params {
		q.Set(k, v)
	}
	q.Set("api", "json")
	q.Set("apikey", c.apiKey)
	q.Set("apipass", c.apiPass)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"?"+q.Encode(), nil)
	if err != nil {
		return nil, httpx.StripURLError(err)
	}
	_, result, err := DoJSONObject(c.client, req, DefaultMaxBodyBytes, false)
	if err != nil {
		return nil, err
	}
	if err := CheckVirtualizorError(result); err != nil {
		return nil, err
	}
	return result, nil
}

func (c *VirtualizorClient) listVPSRaw(ctx context.Context) (map[string]map[string]any, error) {
	res, err := c.get(ctx, map[string]string{"act": "listvs"})
	if err != nil {
		return nil, err
	}
	if err := CheckVirtualizorError(res); err != nil {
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
				if s := AnyToString(item); s != "" {
					ips = append(ips, s)
				}
			}
		case []any:
			for _, item := range t {
				if s := AnyToString(item); s != "" {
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
	slices.Sort(ips)
	return ips
}

func virtPowerState(raw any) PowerState {
	switch t := raw.(type) {
	case nil:
		return PowerUnknown
	case bool:
		if t {
			return PowerOn
		}
		return PowerOff
	case int:
		switch t {
		case 0:
			return PowerOff
		case 1:
			return PowerOn
		default:
			return PowerUnknown
		}
	case int64:
		switch t {
		case 0:
			return PowerOff
		case 1:
			return PowerOn
		default:
			return PowerUnknown
		}
	case float64:
		switch t {
		case 0:
			return PowerOff
		case 1:
			return PowerOn
		default:
			return PowerUnknown
		}
	}
	switch strings.ToLower(strings.TrimSpace(AnyToString(raw))) {
	case "0", "off", "stopped", "false":
		return PowerOff
	case "1", "on", "running", "true":
		return PowerOn
	default:
		return PowerUnknown
	}
}

func virtToInstance(mapKey string, vps map[string]any) Instance {
	vpsID := cmp.Or(AnyToString(vps["vpsid"]), mapKey)
	hostname := AnyToString(vps["hostname"])
	vpsName := AnyToString(vps["vps_name"])
	return Instance{
		ID:     vpsID,
		Alias:  hostname,
		Names:  appendUniqueNonEmpty(nil, mapKey, hostname, vpsName),
		IPs:    virtVPSIPs(vps),
		Status: virtPowerState(vps["status"]),
	}
}

// CheckAuth validates Virtualizor API credentials and listvs response shape.
func (c *VirtualizorClient) CheckAuth(ctx context.Context) error {
	_, err := c.listVPSRaw(ctx)
	return err
}

// ListInstances lists all Virtualizor VPS instances from listvs, sorted
// deterministically by ID.
func (c *VirtualizorClient) ListInstances(ctx context.Context) ([]Instance, error) {
	vses, err := c.listVPSRaw(ctx)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(vses))
	for k := range vses {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]Instance, 0, len(keys))
	for _, k := range keys {
		out = append(out, virtToInstance(k, vses[k]))
	}
	return out, nil
}

// ResolveInstance resolves plug (map key, vpsid, hostname, vps_name, or IP) to
// a single Virtualizor Instance, failing closed on ambiguity.
func (c *VirtualizorClient) ResolveInstance(ctx context.Context, plug string) (Instance, error) {
	if plug == "" {
		return Instance{}, errors.New("vps \"\" not found")
	}
	vses, err := c.listVPSRaw(ctx)
	if err != nil {
		return Instance{}, err
	}
	keys := make([]string, 0, len(vses))
	for k := range vses {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var matches []Instance
	for _, k := range keys {
		inst := virtToInstance(k, vses[k])
		if inst.MatchesPlug(plug) {
			matches = append(matches, inst)
		}
	}
	if len(matches) == 0 {
		return Instance{}, fmt.Errorf("vps %q not found", plug)
	}
	if len(matches) > 1 {
		return Instance{}, ambiguousInstanceError(plug, matches)
	}
	return matches[0], nil
}

// GetPowerStatusByID queries the live power state of the VPS identified by
// its resolved ID using Virtualizor's read-only act=start (without do=1) status
// probe and an explicit fail-closed allowlist.
func (c *VirtualizorClient) GetPowerStatusByID(ctx context.Context, id string) (PowerState, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", errors.New("vps id is required")
	}
	res, err := c.get(ctx, map[string]string{
		"act": "start",
		"svs": id,
	})
	if err != nil {
		return "", err
	}
	st := virtPowerState(res["status"])
	if st != PowerOn && st != PowerOff {
		return PowerUnknown, fmt.Errorf("unrecognized virtualizor power status %q", strings.ToLower(strings.TrimSpace(AnyToString(res["status"]))))
	}
	return st, nil
}

// GetPowerStatus queries the live power state of the VPS identified by plug
// using Virtualizor's read-only act=start (without do=1) status probe and an
// explicit fail-closed allowlist.
func (c *VirtualizorClient) GetPowerStatus(ctx context.Context, plug string) (PowerState, error) {
	inst, err := c.ResolveInstance(ctx, plug)
	if err != nil {
		return "", err
	}
	return c.GetPowerStatusByID(ctx, inst.ID)
}
