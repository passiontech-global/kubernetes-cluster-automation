// helpers.go — bounded post-cancel reporting contexts, IPv6-safe
// host[:port] parsing, and UTF-8 rune-safe truncation helpers shared across
// domain runners without breaking downward dependency layering.
package hostctx

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"
)

const defaultReportTimeout = 15 * time.Second

// ReportCtx returns a bounded non-cancellable context for final status
// ConfigMap upserts and Telegram notifications after an operational run fails
// due to ctx timeout/SIGTERM. Nil ctx defaults to context.Background();
// non-positive timeout defaults to 15s.
func ReportCtx(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = defaultReportTimeout
	}
	return context.WithTimeout(context.WithoutCancel(ctx), timeout)
}

// SplitHostPortDefault splits host[:port] safely for hostnames, IPv4,
// bracketed IPv6 ([::1]:5432), and bare IPv6 literals (::1 -> ::1, defPort).
func SplitHostPortDefault(hp, defPort string) (string, string) {
	hp = strings.TrimSpace(hp)
	unbracketed := strings.Trim(hp, "[]")
	if _, err := netip.ParseAddr(unbracketed); err == nil {
		return unbracketed, defPort
	}
	if h, p, err := net.SplitHostPort(hp); err == nil {
		h = strings.Trim(h, "[]")
		if p == "" {
			p = defPort
		}
		return h, p
	}
	if i := strings.LastIndexByte(hp, ':'); i > 0 {
		return strings.Trim(hp[:i], "[]"), hp[i+1:]
	}
	return unbracketed, defPort
}

// TruncateRunes shortens s to at most maxBytes without splitting a multi-byte
// UTF-8 rune boundary.
func TruncateRunes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

// TailRunes trims whitespace from s and returns at most the trailing maxBytes
// without splitting a leading multi-byte UTF-8 rune boundary.
func TailRunes(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	i := len(s) - maxBytes
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}
