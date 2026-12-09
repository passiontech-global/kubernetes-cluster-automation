// seams_cilium — the Cilium agent unix-API group of the Seams test-seam surface, split out of
// seams.go (which keeps the Seams aggregate + applyDefaults
// orchestration).
package wdeps

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/probee"
)

// Cilium holds the Cilium agent unix-API seams — UnixGet (shared read
// transport) and UnixDelete (zombie endpoint DELETE). The WireGuard
// allowed-ips / encrypt-peers / BPF service-map evidence reads are
// derived from UnixGet (or from Config.Systemd for the `wg` exec):
// they are methods below, not seams — stubbing UnixGet and testing
// the parsers directly gives equal coverage with less surface.
type Cilium struct {
	// UnixGet GETs path over a unix socket and returns the body —
	// the cilium-dbg endpoint list replacement (35). Seam.
	UnixGet func(ctx context.Context, socket, path string) ([]byte, error)
	// UnixDelete sends HTTP DELETE for path over the cilium-agent
	// unix socket (zombie endpoint reap via DELETE /v1/endpoint/{id}).
	// Seam (default probee.UnixDelete).
	UnixDelete func(ctx context.Context, socket, path string) error
	// WGDump returns the raw `wg show cilium_wg0 dump` output —
	// the legacy TSV zombie-peer test seam. Production uses WGPeersFn
	// (NETLINK_GENERIC) whenever set.
	WGDump func(ctx context.Context, hx *hostexec.Runner) (string, error)
	// WGPeersFn queries WireGuard peer runtime statistics via
	// NETLINK_GENERIC WG_CMD_GET_DEVICE (default netlinkx.WGDevicePeers).
	WGPeersFn func(pid int, iface string) ([]netlinkx.WGPeer, error)
	// MonotonicNow supplies "now" to the per-peer zombie state
	// machine — seam so tests drive cycles (default time.Now).
	MonotonicNow func() time.Time
}

// WGAllowedIPs returns how many cilium_wg0 peers carry a real
// allowed-ips set — `wg show cilium_wg0 allowed-ips` through the
// hostexec runner (hx is Config.HostExec), ParseWGAllowedIPs'd
// (peers at "(none)" are wiped). The cilium-wg-peer-gc check's derived read —
// tests drive it through the hostexec fake.
func (s *Cilium) WGAllowedIPs(ctx context.Context, hx *hostexec.Runner) (int, error) {
	return s.WGAllowedIPsOn(ctx, hx, "cilium_wg0")
}

// WGAllowedIPsOn is WGAllowedIPs for an explicit WireGuard interface name.
func (s *Cilium) WGAllowedIPsOn(ctx context.Context, hx *hostexec.Runner, iface string) (int, error) {
	if hx == nil {
		return 0, errors.New("no hostexec runner wired")
	}
	if iface == "" {
		iface = "cilium_wg0"
	}
	out, err := hx.Exec(ctx, hostexec.NSAll, "wg", "show", iface, "allowed-ips")
	if err != nil {
		return 0, err
	}
	return ParseWGAllowedIPs(out), nil
}

// WGDumpPeer is one parsed `wg show <dev> dump` peer row.
type WGDumpPeer struct {
	Pub        string // peer public key
	AllowedIPs string // "(none)" when wiped
	Handshake  int64  // latest handshake, unix seconds (0 = never)
	RX         int64  // received bytes
	TX         int64  // sent bytes
}

// NetlinkWGPeersToDump adapts netlinkx.WGPeer slices returned by
// NETLINK_GENERIC WG_CMD_GET_DEVICE into WGDumpPeer records. Always returns a
// non-nil slice so a zero-peer WireGuard interface stays distinguishable from a
// probe error.
func NetlinkWGPeersToDump(peers []netlinkx.WGPeer) []WGDumpPeer {
	out := make([]WGDumpPeer, 0, len(peers))
	for _, p := range peers {
		allowed := "(none)"
		if len(p.AllowedIPs) > 0 {
			cidrs := make([]string, len(p.AllowedIPs))
			for i, ipn := range p.AllowedIPs {
				cidrs[i] = ipn.String()
			}
			allowed = strings.Join(cidrs, ",")
		}
		var hs int64
		if !p.LastHandshake.IsZero() {
			hs = p.LastHandshake.Unix()
		}
		out = append(out, WGDumpPeer{
			Pub:        p.PublicKey,
			AllowedIPs: allowed,
			Handshake:  hs,
			RX:         int64(p.RxBytes),
			TX:         int64(p.TxBytes),
		})
	}
	return out
}

// WGDumpPeers returns the parsed cilium_wg0 dump peer rows — the
// Zombie-peer read. Derived over the WGDump seam so tests
// stub the one exec.
func (s *Cilium) WGDumpPeers(ctx context.Context, hx *hostexec.Runner) ([]WGDumpPeer, error) {
	out, err := s.WGDump(ctx, hx)
	if err != nil {
		return nil, err
	}
	return ParseWGDump(out), nil
}

// EncryptPeers returns the expected WG peer count — the agent's
// /v1/healthz cluster.nodes[] member count through the UnixGet
// seam. The agent's own API beats `cilium-dbg`: the binary only
// lives INSIDE the cilium-agent container — an sd.Exec on the host
// always fails and silently degrades every cycle to the
// ReadyNodes-1 fallback. /v1/healthz's cluster.nodes[] lists
// exactly the remote cilium members this node should peer with
// (virtual/liqo nodes run no agent, so they never appear). An error
// or a count <=0 makes the caller fall back to ReadyNodes-1.
func (s *Cilium) EncryptPeers(ctx context.Context, socket string) (int, error) {
	body, err := s.UnixGet(ctx, socket, "/v1/healthz")
	if err != nil {
		return 0, err
	}
	n, ok := ParseCiliumHealthNodes(body)
	if !ok {
		return 0, errors.New("no cluster.nodes in cilium healthz")
	}
	return n, nil
}

// CiliumHealthz fetches /v1/healthz from the cilium agent socket,
// using e.CiliumHealthzOnce when set (one probe per cycle) and falling
// back to an uncached UnixGet when nil.
func (d *Deps) CiliumHealthz(ctx context.Context, e *CycleEnv) ([]byte, error) {
	if e != nil && e.CiliumHealthzOnce != nil {
		return e.CiliumHealthzOnce(ctx)
	}
	return d.Cfg.Seams.Cilium.UnixGet(ctx, d.Cfg.Cilium.Socket, "/v1/healthz")
}

// CiliumEncryptPeers returns the expected WG peer count from
// /v1/healthz, reusing the per-cycle CiliumHealthz cache when set.
func (d *Deps) CiliumEncryptPeers(ctx context.Context, e *CycleEnv) (int, error) {
	body, err := d.CiliumHealthz(ctx, e)
	if err != nil {
		return 0, err
	}
	n, ok := ParseCiliumHealthNodes(body)
	if !ok {
		return 0, errors.New("no cluster.nodes in cilium healthz")
	}
	return n, nil
}

// CiliumEndpoints fetches /v1/endpoint from the cilium agent socket,
// using e.CiliumEndpointOnce when set (one scrape per cycle shared across
// cilium-init, cilium-ipam-reap, and cilium-fqdn) and falling back to an
// uncached UnixGet when nil.
func (d *Deps) CiliumEndpoints(ctx context.Context, e *CycleEnv) ([]byte, error) {
	if e != nil && e.CiliumEndpointOnce != nil {
		return e.CiliumEndpointOnce(ctx)
	}
	return d.Cfg.Seams.Cilium.UnixGet(ctx, d.Cfg.Cilium.Socket, "/v1/endpoint")
}

// CiliumService fetches /v1/service from the cilium agent socket,
// using e.CiliumServiceOnce when set (one scrape per cycle shared across
// cilium-lrp and cilium-kpr-stale) and falling back to UnixGet when nil.
func (d *Deps) CiliumService(ctx context.Context, e *CycleEnv) ([]byte, error) {
	if e != nil && e.CiliumServiceOnce != nil {
		return e.CiliumServiceOnce(ctx)
	}
	return d.Cfg.Seams.Cilium.UnixGet(ctx, d.Cfg.Cilium.Socket, "/v1/service")
}

// CiliumServiceBackends returns the local BPF service map's backend
// counts keyed "<namespace>/<name>", reusing e.CiliumServiceOnce when set.
func (d *Deps) CiliumServiceBackends(ctx context.Context, e *CycleEnv) (map[string]int, error) {
	body, err := d.CiliumService(ctx, e)
	if err != nil {
		return nil, err
	}
	return ParseCiliumServiceBackends(body)
}

// CiliumServiceBackendIPs returns unique normalized backend IPs keyed by
// "<namespace>/<name>", reusing e.CiliumServiceOnce when set.
func (d *Deps) CiliumServiceBackendIPs(ctx context.Context, e *CycleEnv) (map[string][]string, error) {
	body, err := d.CiliumService(ctx, e)
	if err != nil {
		return nil, err
	}
	return ParseCiliumServiceBackendIPs(body)
}

// ServiceBackends returns the local BPF service map's backend
// counts keyed "<namespace>/<name>" — the cilium-lrp desync
// evidence source. GET /v1/service off the agent socket through
// the UnixGet seam (`cilium-dbg service list -o json` equivalent —
// the CLI scrapes the same endpoint over the same socket; no
// container exec).
func (s *Cilium) ServiceBackends(ctx context.Context, socket string) (map[string]int, error) {
	body, err := s.UnixGet(ctx, socket, "/v1/service")
	if err != nil {
		return nil, err
	}
	return ParseCiliumServiceBackends(body)
}

// ServiceBackendIPs returns unique normalized backend IPs keyed by
// "<namespace>/<name>" from Cilium's GET /v1/service map over UnixGet.
func (s *Cilium) ServiceBackendIPs(ctx context.Context, socket string) (map[string][]string, error) {
	body, err := s.UnixGet(ctx, socket, "/v1/service")
	if err != nil {
		return nil, err
	}
	return ParseCiliumServiceBackendIPs(body)
}

func (s *Cilium) applyDefaults(c *Config) {
	if s.UnixGet == nil {
		s.UnixGet = probee.UnixGet
	}
	if s.UnixDelete == nil {
		s.UnixDelete = probee.UnixDelete
	}
	if s.WGDump == nil {
		iface := ""
		if c != nil {
			iface = c.Cilium.WG0Iface
		}
		if iface == "" {
			iface = defaultCiliumWG0Iface
		}
		s.WGDump = func(ctx context.Context, hx *hostexec.Runner) (string, error) {
			if hx == nil {
				return "", errors.New("no hostexec runner wired")
			}
			return hx.Exec(ctx, hostexec.NSAll, "wg", "show", iface, "dump")
		}
	}
	if s.WGPeersFn == nil {
		s.WGPeersFn = netlinkx.WGDevicePeers
	}
	if s.MonotonicNow == nil {
		s.MonotonicNow = time.Now
	}
}
