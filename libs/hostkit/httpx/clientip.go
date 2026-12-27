// clientip.go — trusted-proxy client IP extraction via right-to-left
// X-Forwarded-For hop walking and CF-Connecting-IP fallback.
package httpx

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ParseTrustedProxyCIDRs parses a comma-separated list of CIDR prefixes
// (trimming whitespace and skipping empty segments). Returns (nil, nil) when
// raw is empty or contains only whitespace/commas.
func ParseTrustedProxyCIDRs(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for part := range strings.SplitSeq(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", item, err)
		}
		prefixes = append(prefixes, pfx)
	}
	if len(prefixes) == 0 {
		return nil, nil
	}
	return prefixes, nil
}

// ClientIPResolver extracts the client IP for pre-auth rate limiting.
// Trusted proxy CIDRs are pre-normalized once at construction so
// per-request checks pay no prefix normalization cost.
type ClientIPResolver struct {
	trustedProxyCIDRs []netip.Prefix
}

// NewClientIPResolver returns a ClientIPResolver with trustedCIDRs
// pre-normalized (e.g. IPv4-mapped IPv6 prefixes unmapped to IPv4).
func NewClientIPResolver(trustedCIDRs []netip.Prefix) *ClientIPResolver {
	if len(trustedCIDRs) == 0 {
		return &ClientIPResolver{}
	}
	normalized := make([]netip.Prefix, len(trustedCIDRs))
	for i, pfx := range trustedCIDRs {
		normalized[i] = normalizeProxyPrefix(pfx)
	}
	return &ClientIPResolver{trustedProxyCIDRs: normalized}
}

func normalizeProxyPrefix(pfx netip.Prefix) netip.Prefix {
	if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
		return netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
	}
	return pfx
}

// IsTrustedProxy reports whether addr falls within any configured
// trusted proxy CIDR.
func (r *ClientIPResolver) IsTrustedProxy(addr netip.Addr) bool {
	if r == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range r.trustedProxyCIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// ClientIP returns the peer IP used for pre-auth rate limiting.
// When trustedProxyCIDRs is empty or the TCP peer is outside it,
// proxy headers are ignored to prevent IP spoofing.
func (r *ClientIPResolver) ClientIP(req *http.Request) string {
	if req == nil {
		return ""
	}
	peerHost, peerAddr, hasPeerAddr := parseRemotePeer(req.RemoteAddr)
	if r == nil || len(r.trustedProxyCIDRs) == 0 || !hasPeerAddr || !r.IsTrustedProxy(peerAddr) {
		if hasPeerAddr {
			return peerAddr.String()
		}
		return peerHost
	}
	xff := req.Header.Values("X-Forwarded-For")
	hasXFF := false
	for _, v := range xff {
		if strings.TrimSpace(v) != "" {
			hasXFF = true
			break
		}
	}
	if hasXFF {
		if ip, ok := r.clientIPFromXFF(xff); ok {
			return ip.String()
		}
		// Malformed X-Forwarded-For must fail back to peerAddr rather than
		// trusting CF-Connecting-IP (non-Cloudflare proxies do not strip it).
		return peerAddr.String()
	}
	if cf := strings.TrimSpace(req.Header.Get("CF-Connecting-IP")); cf != "" {
		if addr, ok := parseClientAddr(cf); ok {
			return addr.String()
		}
	}
	return peerAddr.String()
}

// clientIPFromXFF walks X-Forwarded-For hops right-to-left without
// allocating a hop slice, stripping trusted proxy hops until the first
// untrusted client IP is reached. An invalid or empty segment fails
// closed (returns false) so the caller falls back to peerAddr instead
// of bucketing traffic onto a trusted proxy IP.
func (r *ClientIPResolver) clientIPFromXFF(values []string) (netip.Addr, bool) {
	var lastTrusted netip.Addr
	haveTrusted := false
	for vi := len(values) - 1; vi >= 0; vi-- {
		v := values[vi]
		if strings.TrimSpace(v) == "" {
			continue
		}
		for {
			comma := strings.LastIndexByte(v, ',')
			hop := v
			if comma >= 0 {
				hop = v[comma+1:]
			}
			addr, ok := parseClientAddr(hop)
			if !ok {
				return netip.Addr{}, false
			}
			if !r.IsTrustedProxy(addr) {
				return addr, true
			}
			lastTrusted = addr
			haveTrusted = true
			if comma < 0 {
				break
			}
			v = v[:comma]
		}
	}
	return lastTrusted, haveTrusted
}

func parseRemotePeer(remoteAddr string) (host string, addr netip.Addr, ok bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil || host == "" {
		host = remoteAddr
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		return host, a.Unmap(), true
	}
	return host, netip.Addr{}, false
}

func parseClientAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if strings.HasPrefix(s, "[") {
		if strings.HasSuffix(s, "]") {
			if a, err := netip.ParseAddr(s[1 : len(s)-1]); err == nil && a.Zone() == "" && a.Is6() {
				return a.Unmap(), true
			}
			return netip.Addr{}, false
		}
		if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
			if a, err := netip.ParseAddr(host); err == nil && a.Zone() == "" && a.Is6() {
				return a.Unmap(), true
			}
		}
		return netip.Addr{}, false
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.Unmap(), true
	}
	if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
		if a, err := netip.ParseAddr(host); err == nil && a.Zone() == "" {
			return a.Unmap(), true
		}
	}
	return netip.Addr{}, false
}
