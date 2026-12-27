// dns_probe.go — layer 2 of coredns-stale-watchdog, the active
// freshness query: resolve the probe FQDN directly through each
// coredns pod over BOTH UDP :53 and TCP :53 (nslookup-equivalent)
// and judge the answers against the live endpoint set. A transport
// that fails, answers empty, or serves an off-set IP is the same
// stale-watch signature — CoreDNS can wedge one listener while the
// other still answers, so both must independently pass.
package corednswatchdog

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"time"
)

// ErrNXDOMAIN indicates a CoreDNS replica explicitly answered RCODE=3
// (NXDOMAIN) for a verified live Service FQDN.
var ErrNXDOMAIN = errors.New("dns: NXDOMAIN")

func isNXDOMAINErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrNXDOMAIN) {
		return true
	}
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

// dnsAnswerFresh reports whether a coredns pod's answer proves its
// watch is alive: at least one A record, and — when the caller knows
// the expected answer set — every returned IP inside it. A stale
// replica either resolves NODATA (no records) or answers with IPs the
// EndpointSlice no longer carries.
func dnsAnswerFresh(ips []string, want map[string]bool) bool {
	if len(ips) == 0 {
		return false
	}
	if want == nil {
		return true
	}
	for _, ip := range ips {
		if !want[ip] {
			return false
		}
	}
	return true
}

// dnsExchange resolves fqdn through one coredns pod over a single
// transport ("udp"/"tcp") — `nslookup <fqdn> <podIP>` forced onto one
// protocol so each listener is judged on its own. Bounded the same as
// the original UDP-only probe: 3s dial plus a 4s whole-lookup budget
// (nslookup's default is ~5s).
func dnsRootedFQDN(fqdn string) string {
	if !strings.HasSuffix(fqdn, ".") {
		return fqdn + "."
	}
	return fqdn
}

func dnsPickProto(configuredNet, dialNet string) string {
	// Honor Go's automatic TCP retry when UDP receives TC=1 truncation.
	if configuredNet == "udp" && strings.HasPrefix(dialNet, "tcp") {
		return dialNet
	}
	return configuredNet
}

func dnsExchange(ctx context.Context, network, podIP, fqdn string) ([]string, error) {
	fqdn = dnsRootedFQDN(fqdn)
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, dialNet, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, dnsPickProto(network, dialNet), net.JoinHostPort(podIP, "53"))
		},
	}
	// Bound the whole lookup (dial timeout alone does not cover the
	// resolver's read/retries).
	pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	return r.LookupHost(pctx, fqdn)
}

// dnsProbe resolves fqdn directly through one coredns pod over BOTH
// UDP :53 and TCP :53 — equivalent to `nslookup <fqdn> <podIP>` run
// once per transport. The union of both answers is returned so the
// caller's dnsAnswerFresh diff catches an off-set IP no matter which
// listener served it; a transport that errors or answers NODATA is
// itself the failure, so it returns an error rather than a partial
// answer that would read as fresh.
func (w *coreDNSWatchdog) dnsProbe(ctx context.Context, podIP, fqdn string) ([]string, error) {
	lookup := w.dnsExchangeFn
	if lookup == nil {
		lookup = dnsExchange
	}
	merged := map[string]bool{}
	var out []string
	for _, network := range []string{"udp", "tcp"} {
		ips, err := lookup(ctx, network, podIP, fqdn)
		if err != nil {
			return nil, fmt.Errorf("%s :53 lookup failed: %w", network, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%s :53 returned no A records for %s", network, fqdn)
		}
		for _, ip := range ips {
			if !merged[ip] {
				merged[ip] = true
				out = append(out, ip)
			}
		}
	}
	return out, nil
}

// dnsWireCheckNXDOMAIN sends a raw RFC 1035 IN A query to addr and inspects the
// DNS header RCODE directly so RCODE=3 (NXDOMAIN) is distinguished from
// RCODE=0 NODATA responses. Falls back to TCP when TC=1 truncation is set.
func dnsWireCheckNXDOMAINOnAddr(ctx context.Context, addr, fqdn string) (bool, error) {
	pkt, id, err := buildDNSAQuery(fqdn)
	if err != nil {
		return false, err
	}
	qCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(qCtx, "udp", addr)
	if err != nil {
		return false, err
	}
	if dl, ok := qCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	_, werr := conn.Write(pkt)
	resp := make([]byte, 512)
	var n int
	var rerr error
	if werr == nil {
		n, rerr = conn.Read(resp)
	}
	_ = conn.Close()

	if werr != nil || rerr != nil || n < 12 || (resp[2]&0x02) != 0 {
		// Retry over TCP if UDP failed or TC=1 truncated.
		tConn, terr := d.DialContext(qCtx, "tcp", addr)
		if terr != nil {
			if werr != nil {
				return false, werr
			}
			if rerr != nil {
				return false, rerr
			}
			return false, terr
		}
		defer func() { _ = tConn.Close() }()
		if dl, ok := qCtx.Deadline(); ok {
			_ = tConn.SetDeadline(dl)
		}
		if len(pkt) > math.MaxUint16 {
			return false, fmt.Errorf("dns query packet length %d exceeds uint16 max", len(pkt))
		}
		lenBuf := make([]byte, 2+len(pkt))
		binary.BigEndian.PutUint16(lenBuf[:2], uint16(len(pkt)))
		copy(lenBuf[2:], pkt)
		if _, err := tConn.Write(lenBuf); err != nil {
			return false, err
		}
		var sz [2]byte
		if _, err := io.ReadFull(tConn, sz[:]); err != nil {
			return false, err
		}
		msgLen := int(binary.BigEndian.Uint16(sz[:]))
		if msgLen < 12 || msgLen > 65535 {
			return false, fmt.Errorf("invalid tcp dns response length %d", msgLen)
		}
		resp = make([]byte, msgLen)
		if _, err := io.ReadFull(tConn, resp); err != nil {
			return false, err
		}
		n = msgLen
	}

	if n < 12 || binary.BigEndian.Uint16(resp[:2]) != id || (resp[2]&0x80) == 0 {
		return false, errors.New("malformed dns wire response")
	}
	rcode := resp[3] & 0x0F
	switch rcode {
	case 3:
		return true, nil
	case 0:
		return false, nil
	default:
		return false, fmt.Errorf("dns rcode=%d", rcode)
	}
}

func buildDNSAQuery(fqdn string) ([]byte, uint16, error) {
	trimmed := strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	if trimmed == "" {
		return nil, 0, errors.New("empty fqdn")
	}
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		binary.BigEndian.PutUint16(idBytes[:], uint16(time.Now().UnixNano()))
	}
	id := binary.BigEndian.Uint16(idBytes[:])

	// 12-byte DNS header + encoded QNAME + 4-byte QTYPE/QCLASS.
	buf := make([]byte, 12, 64)
	copy(buf[:2], idBytes[:])
	buf[2] = 0x01 // RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)
	for label := range strings.SplitSeq(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, 0, fmt.Errorf("invalid dns label %q in %q", label, fqdn)
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0x00, 0x00, 0x01, 0x00, 0x01) // terminator, QTYPE=A, QCLASS=IN
	return buf, id, nil
}

func (w *coreDNSWatchdog) dnsWireCheckNXDOMAIN(ctx context.Context, podIP, fqdn string) (bool, error) {
	return dnsWireCheckNXDOMAINOnAddr(ctx, net.JoinHostPort(podIP, "53"), fqdn)
}
