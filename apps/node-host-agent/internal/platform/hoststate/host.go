// host.go — shared endpoint/host formatting helpers for watchdog state keys.
package hoststate

import (
	"net"
	"net/netip"
	"strings"
)

// DashedHost maps "ip[:port]" (or "host[:port]") to the dashed watchdog file
// suffix used by state-apiserver-backend-stale-<dashed> and apibe-gap-<dashed>.
func DashedHost(addr string) string {
	host := strings.TrimSpace(addr)
	unbracketed := strings.Trim(host, "[]")
	if _, err := netip.ParseAddr(unbracketed); err == nil {
		host = unbracketed
	} else if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return strings.ReplaceAll(host, ".", "-")
}
