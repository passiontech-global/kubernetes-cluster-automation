package httpx

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// IsPrivateOrLinkLocalIP reports whether addr (after unmapping IPv4-mapped
// IPv6 forms like ::ffff:127.0.0.1 or ::ffff:169.254.169.254) is a private,
// loopback, link-local, unspecified, or multicast address that outbound SSRF
// guards should reject.
func IsPrivateOrLinkLocalIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	return addr.IsPrivate() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() ||
		addr.IsMulticast()
}

type urlValidateConfig struct {
	rejectPrivateIPs bool
	rejectQueryFrag  bool
	rejectUserinfo   bool
	httpsOnly        bool
}

// URLOption configures ValidateHTTPURL.
type URLOption func(*urlValidateConfig)

// WithRejectPrivateIPs rejects literal private, loopback, link-local,
// unspecified, multicast IPs and localhost hostnames to guard against SSRF.
func WithRejectPrivateIPs() URLOption {
	return func(c *urlValidateConfig) { c.rejectPrivateIPs = true }
}

// WithRejectQueryOrFragment rejects URLs carrying query parameters or fragments.
func WithRejectQueryOrFragment() URLOption {
	return func(c *urlValidateConfig) { c.rejectQueryFrag = true }
}

// WithRejectUserinfo rejects URLs embedding username/password credentials.
func WithRejectUserinfo() URLOption {
	return func(c *urlValidateConfig) { c.rejectUserinfo = true }
}

// WithHTTPSOnly restricts ValidateHTTPURL to the https scheme.
func WithHTTPSOnly() URLOption {
	return func(c *urlValidateConfig) { c.httpsOnly = true }
}

// ValidateHTTPURL validates that raw parses as an http/https URL with a
// non-empty hostname and valid port (1..65535 when present), applying opts.
// Returned errors never expose embedded URL credentials.
func ValidateHTTPURL(raw string, opts ...URLOption) (*url.URL, error) {
	var cfg urlValidateConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("httpx: empty URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("httpx: invalid URL: %w", StripURLError(err))
	}

	scheme := strings.ToLower(u.Scheme)
	if cfg.httpsOnly {
		if scheme != "https" {
			return nil, fmt.Errorf("httpx: URL %q must use https scheme", u.Redacted())
		}
	} else if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("httpx: URL %q must use http or https scheme", u.Redacted())
	}

	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("httpx: URL %q must include a non-empty host", u.Redacted())
	}

	if p := u.Port(); p != "" {
		n, perr := strconv.ParseUint(p, 10, 16)
		if perr != nil || n == 0 {
			return nil, fmt.Errorf("httpx: URL %q has invalid port %q", u.Redacted(), p)
		}
	}

	if cfg.rejectUserinfo && u.User != nil {
		return nil, fmt.Errorf("httpx: URL %q must not embed userinfo", u.Redacted())
	}
	if cfg.rejectQueryFrag && (u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "") {
		return nil, fmt.Errorf("httpx: URL %q must not include query parameters or a fragment", u.Redacted())
	}
	if cfg.rejectPrivateIPs {
		lowHost := strings.ToLower(host)
		if lowHost == "localhost" || strings.HasSuffix(lowHost, ".localhost") {
			return nil, fmt.Errorf("httpx: URL %q resolves to localhost", u.Redacted())
		}
		if ip, perr := netip.ParseAddr(host); perr == nil && IsPrivateOrLinkLocalIP(ip) {
			return nil, fmt.Errorf("httpx: URL %q targets private or link-local IP %s", u.Redacted(), ip.String())
		}
	}

	return u, nil
}

// ParseHMACSHA256Header parses a "sha256=<64-hex>" signature header into a
// fixed-size SHA-256 digest without heap allocation.
func ParseHMACSHA256Header(header string) ([sha256.Size]byte, bool) {
	var sig [sha256.Size]byte
	rawHex, ok := strings.CutPrefix(strings.TrimSpace(header), "sha256=")
	if !ok || len(rawHex) != sha256.Size*2 {
		return sig, false
	}
	var tmp [sha256.Size * 2]byte
	copy(tmp[:], rawHex)
	n, err := hex.Decode(sig[:], tmp[:])
	return sig, err == nil && n == sha256.Size
}

// HasHMACSHA256HeaderFormat reports whether header matches "sha256=<64-hex>".
func HasHMACSHA256HeaderFormat(header string) bool {
	_, ok := ParseHMACSHA256Header(header)
	return ok
}

// VerifyHMACSHA256Header verifies that header equals "sha256=<hex>" for the
// HMAC-SHA256 of body keyed by secret using constant-time comparison. An empty
// secret always fails closed.
func VerifyHMACSHA256Header(secret, body []byte, header string) bool {
	if len(secret) == 0 {
		return false
	}
	expected, ok := ParseHMACSHA256Header(header)
	if !ok {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	var digest [sha256.Size]byte
	mac.Sum(digest[:0])
	return hmac.Equal(expected[:], digest[:])
}

// SplitHostPortIPv6Safe splits addr into host and port, handling hostnames,
// IPv4, bracketed IPv6 ([::1]:5432 or [::1]), and bare IPv6 literals (::1)
// without mistaking IPv6 colons for a port separator. When addr omits a port
// (or carries an empty trailing colon), defaultPort is returned.
func SplitHostPortIPv6Safe(addr, defaultPort string) (host, port string, err error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", "", errors.New("httpx: empty address")
	}

	// Bracketed IPv6 literal without port, e.g. "[::1]".
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") &&
		!strings.Contains(trimmed[1:len(trimmed)-1], "]") {
		inner := trimmed[1 : len(trimmed)-1]
		if ip, perr := netip.ParseAddr(inner); perr == nil && ip.Is6() {
			return inner, defaultPort, nil
		}
		return "", "", fmt.Errorf("httpx: invalid bracketed host %q", addr)
	}

	// Bare IPv4 or IPv6 literal (with optional zone ID, no port).
	if _, perr := netip.ParseAddr(trimmed); perr == nil {
		return trimmed, defaultPort, nil
	}

	if h, p, serr := net.SplitHostPort(trimmed); serr == nil {
		if h == "" {
			return "", "", fmt.Errorf("httpx: empty host in address %q", addr)
		}
		if p == "" {
			p = defaultPort
		}
		return h, p, nil
	} else if strings.ContainsAny(trimmed, "[]") || strings.Contains(trimmed, ":") {
		return "", "", fmt.Errorf("httpx: invalid host:port %q: %w", addr, serr)
	}

	// Bare hostname without port.
	return trimmed, defaultPort, nil
}
