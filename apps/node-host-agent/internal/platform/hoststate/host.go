// host.go — shared endpoint/host formatting helpers for watchdog state keys.
package hoststate

import (
	"net"
	"strings"
)

// DashedHost maps "ip[:port]" (or "host[:port]") to the dashed watchdog file
// suffix used by state-apiserver-backend-stale-<dashed> and apibe-gap-<dashed>.
func DashedHost(addr string) string {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	} else if i := strings.LastIndexByte(addr, ':'); i >= 0 {
		host = addr[:i]
	}
	return strings.ReplaceAll(host, ".", "-")
}
