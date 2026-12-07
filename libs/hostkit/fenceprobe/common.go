// Package fenceprobe provides compile-time read-only cloud/VPS provider clients
// (Contabo, Datahub/TMC, Virtualizor) exposing only StatusLister inspection
// methods (CheckAuth, ListInstances, GetPowerStatus) with zero power-mutation
// methods (on/off/reboot) anywhere in the package.
//
// Like the rest of libs/hostkit, fenceprobe is stdlib-only (depguard:
// hostkit-stdlib-only).
package fenceprobe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// DefaultTimeout is the per-request timeout applied when Config.Timeout <= 0.
	DefaultTimeout = 20 * time.Second
	// DefaultMaxBodyBytes caps decoded provider API response bodies (4 MiB).
	DefaultMaxBodyBytes int64 = 4 << 20
	maxDrainBytes       int64 = 64 << 10
	maxPaginationPages        = 1000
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

// ParseInsecureFlag parses the ClusterLabs/Virtualizor --insecure boolean flag,
// keeping "" / "true" / "1" / "yes" / "on" => true for backward compatibility
// while accepting "false" / "0" / "no" / "off" => false and rejecting invalid
// strings fail-closed.
func ParseInsecureFlag(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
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

func doReadBounded(client *http.Client, req *http.Request, maxBodyBytes int64, includeErrBody bool) (int, []byte, error) {
	if client == nil {
		return 0, nil, errors.New("fenceprobe: nil HTTP client")
	}
	if req == nil {
		return 0, nil, errors.New("fenceprobe: nil HTTP request")
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxBodyBytes
	}
	resp, err := client.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
	if err != nil {
		return 0, nil, httpx.StripURLError(err)
	}
	defer httpx.DrainAndClose(resp.Body, maxDrainBytes)

	raw, truncated, err := httpx.ReadBounded(resp.Body, maxBodyBytes)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if truncated {
		return resp.StatusCode, nil, fmt.Errorf("HTTP %d: %w (%d bytes)", resp.StatusCode, httpx.ErrBodyTooLarge, maxBodyBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if includeErrBody {
			return resp.StatusCode, nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateErrBody(raw))
		}
		return resp.StatusCode, nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, raw, nil
}

func truncateErrBody(raw []byte) string {
	s := strings.TrimSpace(string(raw))
	if len(s) <= maxErrBodyBytes {
		return s
	}
	n := maxErrBodyBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

func parseHTTPURL(raw, fieldName string) (*url.URL, string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, "", fmt.Errorf("fenceprobe: invalid %s: %w", fieldName, httpx.StripURLError(err))
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return nil, "", fmt.Errorf("fenceprobe: invalid %s %q: http/https scheme and host required", fieldName, u.Redacted())
	}
	return u, trimmed, nil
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
