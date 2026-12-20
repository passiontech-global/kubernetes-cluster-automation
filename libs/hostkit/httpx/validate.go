package httpx

import (
	"context"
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
	"time"
)

var (
	// Non-public IPv4 ranges not covered by netip.Addr's IsPrivate/IsLoopback/
	// IsLinkLocal/IsUnspecified/IsMulticast helpers.
	ssrfV4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),          // RFC 1122 "this network"
		netip.MustParsePrefix("100.64.0.0/10"),      // RFC 6598 Shared Address Space / CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),       // RFC 6890 IETF protocol assignments
		netip.MustParsePrefix("198.18.0.0/15"),      // RFC 2544 benchmarking
		netip.MustParsePrefix("240.0.0.0/4"),        // RFC 1112 reserved / Class E
		netip.MustParsePrefix("255.255.255.255/32"), // Limited broadcast
	}
	ipv4CompatPrefix     = netip.MustParsePrefix("::/96")          // Deprecated IPv4-compatible IPv6
	ipv6To4Prefix        = netip.MustParsePrefix("2002::/16")      // RFC 3056 6to4 (IPv4 in bytes 2..5)
	teredoPrefix         = netip.MustParsePrefix("2001:0000::/32") // RFC 4380 Teredo (inverted IPv4 in bytes 12..15)
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")   // RFC 6052 well-known NAT64
	nat64LocalPrefix     = netip.MustParsePrefix("64:ff9b:1::/48") // RFC 8215 local-use NAT64
)

// IsPrivateOrLinkLocalIP reports whether addr (after unmapping IPv4-mapped
// IPv6 forms like ::ffff:127.0.0.1 or ::ffff:169.254.169.254 and inspecting
// embedded-IPv4 IPv6 forms like ::/96 and NAT64) is a private, loopback,
// link-local, unspecified, multicast, or reserved non-public address that
// outbound SSRF guards should reject.
func IsPrivateOrLinkLocalIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	// Strip zone ID so Prefix.Contains cannot be bypassed by zoned literals.
	addr = addr.WithZone("").Unmap()
	if addr.IsPrivate() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() ||
		addr.IsMulticast() {
		return true
	}
	if addr.Is4() {
		for _, pfx := range ssrfV4Prefixes {
			if pfx.Contains(addr) {
				return true
			}
		}
		return false
	}
	// RFC 8215 reserves 64:ff9b:1::/48 for local-use NAT64; never globally routable.
	if nat64LocalPrefix.Contains(addr) {
		return true
	}
	if ipv4CompatPrefix.Contains(addr) || nat64WellKnownPrefix.Contains(addr) {
		b := addr.As16()
		return IsPrivateOrLinkLocalIP(netip.AddrFrom4([4]byte(b[12:16])))
	}
	if ipv6To4Prefix.Contains(addr) {
		b := addr.As16()
		return IsPrivateOrLinkLocalIP(netip.AddrFrom4([4]byte(b[2:6])))
	}
	if teredoPrefix.Contains(addr) {
		b := addr.As16()
		return IsPrivateOrLinkLocalIP(netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]}))
	}
	return false
}

type urlValidateConfig struct {
	rejectPrivateIPs bool
	rejectQueryFrag  bool
	rejectUserinfo   bool
	httpsOnly        bool
}

// URLOption configures ValidateHTTPURL and ParseHTTPBaseURL.
type URLOption func(*urlValidateConfig)

// URLOpt is an alias for URLOption.
type URLOpt = URLOption

// WithRejectPrivateIPs rejects literal private, loopback, link-local,
// unspecified, multicast IPs and localhost hostnames to guard against SSRF.
// URL validation alone cannot catch DNS rebinding or alternate numeric IPv4
// encodings (e.g. 0x7f000001, 2130706433, 127.1); always pair it with
// NewSSRFSafeDialContext on the outbound http.Client transport.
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

// AllowUserinfo permits embedded username/password credentials in ParseHTTPBaseURL.
func AllowUserinfo() URLOption {
	return func(c *urlValidateConfig) { c.rejectUserinfo = false }
}

// WithHTTPSOnly restricts ValidateHTTPURL/ParseHTTPBaseURL to the https scheme.
func WithHTTPSOnly() URLOption {
	return func(c *urlValidateConfig) { c.httpsOnly = true }
}

// ValidateHTTPURL validates that raw parses as an http/https URL with a
// non-empty hostname and valid port (1..65535 when present), applying opts.
// Returned errors never expose embedded URL credentials.
func ValidateHTTPURL(raw string, opts ...URLOption) (*url.URL, error) {
	return validateHTTPURLWithConfig(raw, urlValidateConfig{}, opts...)
}

// ParseHTTPBaseURL validates raw as an http/https base URL (rejecting queries,
// fragments, and embedded userinfo by default unless AllowUserinfo() is passed)
// and strips trailing slashes from the path.
func ParseHTTPBaseURL(raw string, opts ...URLOpt) (*url.URL, error) {
	u, err := validateHTTPURLWithConfig(raw, urlValidateConfig{
		rejectQueryFrag: true,
		rejectUserinfo:  true,
	}, opts...)
	if err != nil {
		return nil, err
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = strings.TrimRight(u.RawPath, "/")
	return u, nil
}

func validateHTTPURLWithConfig(raw string, cfg urlValidateConfig, opts ...URLOption) (*url.URL, error) {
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
	if cfg.rejectQueryFrag && (u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || strings.Contains(trimmed, "#")) {
		return nil, fmt.Errorf("httpx: URL %q must not include query parameters or a fragment", u.Redacted())
	}
	if cfg.rejectPrivateIPs {
		lowHost := strings.TrimRight(strings.ToLower(host), ".")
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

// ParseSHA256Signature parses a "sha256=<64-hex>" signature header and returns
// the decoded 32-byte digest slice.
func ParseSHA256Signature(header string) ([]byte, bool) {
	sig, ok := ParseHMACSHA256Header(header)
	if !ok {
		return nil, false
	}
	out := make([]byte, sha256.Size)
	copy(out, sig[:])
	return out, true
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

// VerifyHMACSHA256 is an alias for VerifyHMACSHA256Header.
func VerifyHMACSHA256(secret, body []byte, header string) bool {
	return VerifyHMACSHA256Header(secret, body, header)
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
		if strings.HasPrefix(trimmed, "[") {
			if ip, perr := netip.ParseAddr(h); perr != nil || !ip.Is6() {
				return "", "", fmt.Errorf("httpx: invalid bracketed host %q", addr)
			}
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

// ErrSSRFBlocked is wrapped by NewSSRFSafeDialContext and
// NewSSRFSafeDialContextWithIPAllow when a dial target is rejected by the
// SSRF guard (localhost, private/link-local literal IP, or private/link-local
// DNS resolution result).
var ErrSSRFBlocked = errors.New("httpx: blocked by SSRF guard")

// NewSSRFSafeDialContext returns a DialContext function that resolves DNS once
// per dial attempt, rejects any private, loopback, link-local, metadata, or
// reserved non-public IP (unless allowPrivate != nil and allowPrivate(host)
// returns true), and dials the validated IP literal directly so DNS rebinding
// TOCTOU windows are eliminated.
//
// When dialer is nil, a default &net.Dialer{Timeout: 30 * time.Second,
// KeepAlive: 30 * time.Second} is used. When dialer.Resolver is nil,
// net.DefaultResolver is used.
func NewSSRFSafeDialContext(dialer *net.Dialer, allowPrivate func(host string) bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return NewSSRFSafeDialContextWithIPAllow(dialer, allowPrivate, nil)
}

// NewSSRFSafeDialContextWithIPAllow behaves like NewSSRFSafeDialContext, except
// private/link-local literal or DNS-resolved IPs are permitted when allowIP != nil
// and allowIP(ip) returns true.
func NewSSRFSafeDialContextWithIPAllow(
	dialer *net.Dialer,
	allowHost func(host string) bool,
	allowIP func(netip.Addr) bool,
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := dialer
	if d == nil {
		d = &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}
	}
	ipRejected := func(ip netip.Addr) bool {
		return IsPrivateOrLinkLocalIP(ip) && (allowIP == nil || !allowIP(ip))
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("httpx: invalid dial address %q: %w", addr, err)
		}
		if allowHost != nil && allowHost(host) {
			return d.DialContext(ctx, network, addr)
		}
		lowHost := strings.TrimRight(strings.ToLower(host), ".")
		if lowHost == "localhost" || strings.HasSuffix(lowHost, ".localhost") {
			return nil, fmt.Errorf("%w: dial to localhost %q rejected", ErrSSRFBlocked, host)
		}
		if ip, perr := netip.ParseAddr(host); perr == nil {
			if ipRejected(ip) {
				return nil, fmt.Errorf("%w: dial to private or link-local IP %s rejected", ErrSSRFBlocked, ip.String())
			}
			return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		resolver := d.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		ips, err := resolver.LookupNetIP(ctx, lookupIPNetwork(network), host)
		if err != nil {
			return nil, fmt.Errorf("httpx: resolve %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("httpx: resolve %q returned no addresses", host)
		}
		for _, ip := range ips {
			if ipRejected(ip) {
				return nil, fmt.Errorf("%w: host %q resolved to private or link-local IP %s", ErrSSRFBlocked, host, ip.String())
			}
		}
		var lastErr error
		for _, ip := range ips {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			conn, derr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}
}

func lookupIPNetwork(network string) string {
	switch network {
	case "tcp4", "udp4":
		return "ip4"
	case "tcp6", "udp6":
		return "ip6"
	default:
		return "ip"
	}
}
