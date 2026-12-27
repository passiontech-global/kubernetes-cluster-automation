// Package fenceprobe provides compile-time read-only cloud/VPS/BMC provider
// clients (Contabo, Datahub/TMC, Virtualizor, Redfish) exposing only
// StatusLister inspection methods (CheckAuth, ListInstances, GetPowerStatus)
// and read-only BMC readiness probes with zero power-mutation methods
// (on/off/reboot) anywhere in the package.
//
// Like the rest of libs/hostkit, fenceprobe is stdlib-only (depguard:
// hostkit-stdlib-only).
package fenceprobe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	json "encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
)

const (
	// DefaultTimeout is the per-request timeout applied when Config.Timeout <= 0.
	DefaultTimeout = 20 * time.Second
	// DefaultMaxBodyBytes caps decoded provider API response bodies (4 MiB).
	DefaultMaxBodyBytes int64 = 4 << 20
	maxDrainBytes       int64 = 64 << 10
	maxListPages              = 100
	maxErrBodyBytes           = 512
)

// PowerState represents an instance's observed power state ("on", "off", or "unknown").
type PowerState string

const (
	// PowerOn indicates the instance is powered on / running.
	PowerOn PowerState = "on"
	// PowerOff indicates the instance is powered off / stopped.
	PowerOff PowerState = "off"
	// PowerUnknown indicates the instance's power state could not be determined.
	PowerUnknown PowerState = "unknown"
)

// Instance describes one fenceable provider instance returned by read-only
// discovery and resolution calls.
type Instance struct {
	ID     string
	Alias  string
	Names  []string
	IPs    []string
	Status PowerState
}

// MatchesPlug reports whether plug matches this instance's ID, Alias, any known
// Name, or any IP address.
func (inst Instance) MatchesPlug(plug string) bool {
	if plug == "" {
		return false
	}
	if plug == inst.ID || plug == inst.Alias {
		return true
	}
	return SliceContains(inst.Names, plug) || SliceContains(inst.IPs, plug)
}

// StatusLister is the compile-time read-only provider interface shared by
// out-of-band readiness probes and ClusterLabs fence agents. It intentionally
// exposes no power-mutation methods.
type StatusLister interface {
	CheckAuth(ctx context.Context) error
	ListInstances(ctx context.Context) ([]Instance, error)
	GetPowerStatus(ctx context.Context, plug string) (PowerState, error)
}

// IsDigits reports whether s is non-empty and consists solely of ASCII digits.
func IsDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ToIntAny converts common JSON numeric/string representations into an int.
// Non-finite, non-integral, or out-of-range float64 values are rejected.
func ToIntAny(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		const (
			minI64Float = -0x1p63
			maxI64Bound = 0x1p63
		)
		if math.IsNaN(t) || math.IsInf(t, 0) || math.Trunc(t) != t || t < minI64Float || t >= maxI64Bound {
			return 0, false
		}
		i64 := int64(t)
		if i64 < math.MinInt || i64 > math.MaxInt {
			return 0, false
		}
		return int(i64), true
	case int:
		return t, true
	case int64:
		if t < math.MinInt || t > math.MaxInt {
			return 0, false
		}
		return int(t), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(t))
		return n, err == nil
	default:
		return 0, false
	}
}

// AnyToString converts arbitrary decoded JSON values to their string form
// (returning "" for nil). Integral finite float64 values format without a
// decimal point; fractional or non-finite floats preserve their full value.
func AnyToString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		const (
			minI64Float = -0x1p63
			maxI64Bound = 0x1p63
		)
		if !math.IsNaN(t) && !math.IsInf(t, 0) && math.Trunc(t) == t && t >= minI64Float && t < maxI64Bound {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'g', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	default:
		return fmt.Sprint(t)
	}
}

// SliceContains reports whether target appears in sl.
func SliceContains(sl []string, target string) bool {
	return slices.Contains(sl, target)
}

// ParseTimeout parses a floating-point second string, falling back to def when
// raw is empty or non-positive/unparseable/non-finite/overflowing.
func ParseTimeout(raw string, def time.Duration) time.Duration {
	if d, err := envx.ParseFloatSeconds(raw); err == nil && d > 0 {
		return d
	}
	return def
}

// HTTPError represents a non-2xx HTTP response (or oversized body on an HTTP
// response) returned by fenceprobe helpers. Callers can inspect the status
// reliably via errors.As or an interface{ HTTPStatus() int } assertion instead
// of substring matching "HTTP <code>".
type HTTPError struct {
	StatusCode int
	Body       string
	Err        error
}

// Error formats the HTTP status error.
func (e *HTTPError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Err.Error())
	}
	if e.Body != "" {
		return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Body)
	}
	return fmt.Sprintf("HTTP %d", e.StatusCode)
}

// HTTPStatus returns the HTTP status code associated with this error.
func (e *HTTPError) HTTPStatus() int {
	if e == nil {
		return 0
	}
	return e.StatusCode
}

// Unwrap returns the underlying sentinel error, if any.
func (e *HTTPError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// NewBlockLoopbackLinkLocalDialContext returns a DialContext function that
// blocks localhost, loopback (127.0.0.0/8, ::1), link-local/IMDS
// (169.254.0.0/16, fe80::/10), unspecified, multicast, and reserved non-public
// addresses via httpx.NewSSRFSafeDialContextWithIPAllow while permitting
// RFC1918/ULA private LAN addresses (common for out-of-band BMC networks).
func NewBlockLoopbackLinkLocalDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return httpx.NewSSRFSafeDialContextWithIPAllow(dialer, nil, func(ip netip.Addr) bool {
		return ip.Unmap().IsPrivate()
	})
}

// NewSSRFSafeTransport returns a pooled *http.Transport with SSRF dial
// protection enabled. When allowPrivate is true, RFC1918/ULA private LAN IPs
// are permitted while localhost, loopback, link-local/IMDS (169.254.169.254),
// unspecified, multicast, and reserved ranges are rejected. When allowPrivate
// is false, all private and link-local IPs are rejected.
func NewSSRFSafeTransport(maxIdlePerHost int, tlsCfg *tls.Config, allowPrivate bool) *http.Transport {
	tr := httpx.PooledTransport(maxIdlePerHost, tlsCfg)
	if allowPrivate {
		tr.DialContext = NewBlockLoopbackLinkLocalDialContext(nil)
	} else {
		tr.DialContext = httpx.NewSSRFSafeDialContext(nil, nil)
	}
	return tr
}

func buildTLSClient(
	agentLabel string,
	parsed *url.URL,
	timeout time.Duration,
	insecure bool,
	caFile string,
	httpClient *http.Client,
	warnWriter io.Writer,
	logger *slog.Logger,
	blockLoopbackLinkLocal bool,
) (*http.Client, error) {
	caFile = strings.TrimSpace(caFile)
	var rootCAs *x509.CertPool
	var err error
	if caFile != "" {
		rootCAs, err = ValidateCAFile(caFile)
		if err != nil {
			return nil, err
		}
	}
	if httpClient == nil && insecure {
		msg := agentLabel + ": warning: TLS certificate verification is disabled (--insecure=true; prefer --ca-file)"
		if caFile != "" {
			msg = agentLabel + ": warning: TLS certificate verification is disabled because --insecure=true overrides --ca-file"
		}
		if warnWriter != nil {
			_, _ = fmt.Fprintln(warnWriter, msg)
		} else if logger != nil {
			logger.Warn(strings.TrimPrefix(msg, agentLabel+": "))
		} else {
			slog.Default().With("logger", agentLabel).Warn(strings.TrimPrefix(msg, agentLabel+": "))
		}
	}

	if httpClient != nil {
		return httpx.EnsureSameOriginClient(httpClient, parsed, timeout, 4), nil
	}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: insecure, //nolint:gosec // Default false; explicitly opt-in via --insecure=true
		MinVersion:         tls.VersionTLS12,
	}
	if !insecure && rootCAs != nil {
		tlsCfg.RootCAs = rootCAs
	}
	var tr *http.Transport
	if blockLoopbackLinkLocal {
		tr = NewSSRFSafeTransport(4, tlsCfg, true)
	} else {
		tr = httpx.PooledTransport(4, tlsCfg)
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: httpx.SameOriginRedirectPolicy(parsed),
	}, nil
}

func buildProviderClient(hc *http.Client, parsed *url.URL, timeout time.Duration, maxIdle int, blockLoopbackLinkLocal bool) *http.Client {
	if hc != nil {
		return httpx.EnsureSameOriginClient(hc, parsed, timeout, maxIdle)
	}
	if blockLoopbackLinkLocal {
		return &http.Client{
			Timeout:       timeout,
			Transport:     NewSSRFSafeTransport(maxIdle, nil, true),
			CheckRedirect: httpx.SameOriginRedirectPolicy(parsed),
		}
	}
	return httpx.NewSameOriginClient(parsed, timeout, maxIdle)
}

var (
	errRedactAuthSchemeRe  = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`)
	errRedactQuotedCredsRe = regexp.MustCompile(`(?i)\b(apikey|apipass|api_key|api_pass|password|passwd|client_secret|access_token|token|authorization)(["']?\s*[:=]\s*)("(?:\\.|[^"\\\r\n])+"|'(?:\\.|[^'\\\r\n])+')`)
	errRedactQueryCredsRe  = regexp.MustCompile(`(?i)\b(apikey|apipass|api_key|api_pass|password|passwd|client_secret|access_token|token)(["']?\s*[:=]\s*["']?)(\[REDACTED\]|[^&\s"';\]]+)`)
)

func redactErrorText(s string) string {
	s = errRedactQuotedCredsRe.ReplaceAllStringFunc(s, func(match string) string {
		parts := errRedactQuotedCredsRe.FindStringSubmatch(match)
		if len(parts) != 4 {
			return match
		}
		q := parts[3][:1]
		if parts[3] == q+"[REDACTED]"+q {
			return match
		}
		return parts[1] + parts[2] + q + "[REDACTED]" + q
	})
	s = errRedactAuthSchemeRe.ReplaceAllString(s, "$1 [REDACTED]")
	return errRedactQueryCredsRe.ReplaceAllStringFunc(s, func(match string) string {
		parts := errRedactQueryCredsRe.FindStringSubmatch(match)
		if len(parts) != 4 || parts[3] == "[REDACTED]" {
			return match
		}
		return parts[1] + parts[2] + "[REDACTED]"
	})
}

// ParseInsecureFlagDefaultFalse parses a boolean --insecure flag whose empty
// default is strictly false (TLS verification enabled by default), accepting
// "true"/"1"/"yes"/"on" => true and ""/"false"/"0"/"no"/"off" => false while
// rejecting invalid strings fail-closed.
func ParseInsecureFlagDefaultFalse(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "false", "0", "no", "off":
		return false, nil
	case "true", "1", "yes", "on":
		return true, nil
	default:
		return false, fmt.Errorf("invalid --insecure value %q", raw)
	}
}

// DecodeJSONObject decodes raw into a JSON object, treating an empty/whitespace
// body (e.g. HTTP 201/204) or literal JSON null as an empty map while rejecting
// non-JSON bodies (e.g. HTML WAF error pages) with an "invalid JSON response" error.
func DecodeJSONObject(raw []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	var result map[string]any
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("invalid JSON response: %w", err)
	}
	if result == nil {
		return map[string]any{}, nil
	}
	return result, nil
}

// DecodeJSONAny decodes raw into an arbitrary JSON value (map or slice), treating
// an empty/whitespace body or literal JSON null as an empty map while rejecting
// invalid JSON.
func DecodeJSONAny(raw []byte) (any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, fmt.Errorf("invalid JSON response: %w", err)
	}
	if decoded == nil {
		return map[string]any{}, nil
	}
	return decoded, nil
}

// NewRequestID generates a random UUIDv4 string for provider correlation headers.
func NewRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// DoJSONObject executes req via client, drains/closes the response body, bounds
// reads to maxBodyBytes (default DefaultMaxBodyBytes), checks 2xx status, and
// decodes a JSON object via DecodeJSONObject.
func DoJSONObject(client *http.Client, req *http.Request, maxBodyBytes int64, includeErrBody bool) (int, map[string]any, error) {
	status, raw, err := doReadBounded(client, req, maxBodyBytes, includeErrBody)
	if err != nil {
		return status, nil, err
	}
	obj, err := DecodeJSONObject(raw)
	return status, obj, err
}

// DoJSONAny executes req via client, drains/closes the response body, bounds
// reads to maxBodyBytes (default DefaultMaxBodyBytes), checks 2xx status, and
// decodes an arbitrary JSON payload via DecodeJSONAny.
func DoJSONAny(client *http.Client, req *http.Request, maxBodyBytes int64, includeErrBody bool) (int, any, error) {
	status, raw, err := doReadBounded(client, req, maxBodyBytes, includeErrBody)
	if err != nil {
		return status, nil, err
	}
	decoded, err := DecodeJSONAny(raw)
	return status, decoded, err
}

// DoJSONObjectNoRetry executes req once (no retries on transport or HTTP
// errors) via client, drains/closes the response body, bounds reads to
// maxBodyBytes (default DefaultMaxBodyBytes), checks 2xx status, and decodes a
// JSON object via DecodeJSONObject. Suitable for non-idempotent power mutations.
func DoJSONObjectNoRetry(client *http.Client, req *http.Request, maxBodyBytes int64, includeErrBody bool) (int, map[string]any, error) {
	status, raw, err := doReadBoundedAttempts(client, req, maxBodyBytes, includeErrBody, 1)
	if err != nil {
		return status, nil, err
	}
	obj, err := DecodeJSONObject(raw)
	return status, obj, err
}

// DoJSONAnyNoRetry executes req once (no retries on transport or HTTP errors)
// via client, drains/closes the response body, bounds reads to maxBodyBytes
// (default DefaultMaxBodyBytes), checks 2xx status, and decodes an arbitrary
// JSON payload via DecodeJSONAny. Suitable for non-idempotent power mutations.
func DoJSONAnyNoRetry(client *http.Client, req *http.Request, maxBodyBytes int64, includeErrBody bool) (int, any, error) {
	status, raw, err := doReadBoundedAttempts(client, req, maxBodyBytes, includeErrBody, 1)
	if err != nil {
		return status, nil, err
	}
	decoded, err := DecodeJSONAny(raw)
	return status, decoded, err
}

func doReadBounded(client *http.Client, req *http.Request, maxBodyBytes int64, includeErrBody bool) (int, []byte, error) {
	return doReadBoundedAttempts(client, req, maxBodyBytes, includeErrBody, MaxRetryAttempts)
}

func doReadBoundedAttempts(client *http.Client, req *http.Request, maxBodyBytes int64, includeErrBody bool, maxAttempts int) (int, []byte, error) {
	res, err := doHTTPWithRetry(client, req, maxBodyBytes, includeErrBody, maxAttempts)
	if err != nil {
		return res.StatusCode, nil, err
	}
	return res.StatusCode, res.Body, nil
}

func truncateErrBody(raw []byte) string {
	// Redact before truncating so credentials straddling maxErrBodyBytes cannot leak partial prefixes.
	s := redactErrorText(strings.TrimSpace(string(raw)))
	if len(s) <= maxErrBodyBytes {
		return s
	}
	return logx.TruncateUTF8(s, maxErrBodyBytes) + "..."
}

func parseHTTPURL(raw, fieldName string) (*url.URL, string, error) {
	u, err := httpx.ParseHTTPBaseURL(raw)
	if err != nil {
		return nil, "", fmt.Errorf("fenceprobe: invalid %s: %w", fieldName, err)
	}
	return u, u.String(), nil
}

func appendUniqueNonEmpty(dst []string, vals ...string) []string {
	for _, v := range vals {
		if v == "" || SliceContains(dst, v) {
			continue
		}
		dst = append(dst, v)
	}
	return dst
}

func ambiguousInstanceError(plug string, matches []Instance) error {
	ids := make([]string, 0, len(matches))
	for _, m := range matches {
		switch {
		case m.ID != "":
			ids = append(ids, m.ID)
		case m.Alias != "":
			ids = append(ids, m.Alias)
		default:
			ids = append(ids, "<unknown>")
		}
	}
	return fmt.Errorf("ambiguous plug %q matched %d instances: candidate IDs [%s]", plug, len(matches), strings.Join(ids, ", "))
}
