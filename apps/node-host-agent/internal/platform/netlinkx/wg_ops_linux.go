//go:build linux

// wg_ops_linux.go — read-only WireGuard peer dump via NETLINK_GENERIC
// (WG_CMD_GET_DEVICE) inside pid's network namespace. Replaces shelling out to
// `wg show <iface> dump` while eliminating host-binary / subprocess churn.
package netlinkx

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const wgNetlinkTimeout = 5 * time.Second

// Kernel UAPI constants from <linux/wireguard.h>.
const (
	wgGenlName    = "wireguard"
	wgGenlVersion = 1
	wgCmdGet      = 0

	wgDeviceAIfname = 2
	wgDeviceAPeers  = 8

	wgPeerAPublicKey           = 1
	wgPeerAEndpoint            = 4
	wgPeerAPersistentKeepalive = 5
	wgPeerALastHandshakeTime   = 6
	wgPeerARxBytes             = 7
	wgPeerATxBytes             = 8
	wgPeerAAllowedIPs          = 9

	wgAllowedIPAFamily   = 1
	wgAllowedIPAIpAddr   = 2
	wgAllowedIPACIDRMask = 3

	wgKeyLen = 32
)

func newWGGetDeviceRequest(sh *nl.SocketHandle, famID uint16, iface string) *nl.NetlinkRequest {
	req := &nl.NetlinkRequest{
		NlMsghdr: unix.NlMsghdr{
			Len:   uint32(unix.SizeofNlMsghdr),
			Type:  famID,
			Flags: unix.NLM_F_REQUEST | unix.NLM_F_DUMP,
		},
		Sockets: map[int]*nl.SocketHandle{
			unix.NETLINK_GENERIC: sh,
		},
	}
	req.AddData(&nl.Genlmsg{Command: wgCmdGet, Version: wgGenlVersion})
	req.AddData(nl.NewRtAttr(wgDeviceAIfname, nl.ZeroTerminated(iface)))
	return req
}

func newGenlFamilyGetRequest(sh *nl.SocketHandle, familyName string) *nl.NetlinkRequest {
	req := &nl.NetlinkRequest{
		NlMsghdr: unix.NlMsghdr{
			Len:   uint32(unix.SizeofNlMsghdr),
			Type:  nl.GENL_ID_CTRL,
			Flags: unix.NLM_F_REQUEST,
		},
		Sockets: map[int]*nl.SocketHandle{
			unix.NETLINK_GENERIC: sh,
		},
	}
	req.AddData(&nl.Genlmsg{Command: nl.GENL_CTRL_CMD_GETFAMILY, Version: nl.GENL_CTRL_VERSION})
	req.AddData(nl.NewRtAttr(nl.GENL_CTRL_ATTR_FAMILY_NAME, nl.ZeroTerminated(familyName)))
	return req
}

func parseGenlFamilyID(msgs [][]byte) (uint16, error) {
	if len(msgs) != 1 {
		return 0, fmt.Errorf("invalid response for GENL_CTRL_CMD_GETFAMILY (%d messages)", len(msgs))
	}
	msg := msgs[0]
	if len(msg) < nl.SizeofGenlmsg {
		return 0, fmt.Errorf("genl family message too short (%d bytes)", len(msg))
	}
	attrs, err := nl.ParseRouteAttr(msg[nl.SizeofGenlmsg:])
	if err != nil {
		return 0, fmt.Errorf("parse genl family attrs: %w", err)
	}
	native := nl.NativeEndian()
	for _, a := range attrs {
		if a.Attr.Type&nl.NLA_TYPE_MASK == nl.GENL_CTRL_ATTR_FAMILY_ID && len(a.Value) >= 2 {
			id := native.Uint16(a.Value[:2])
			if id == 0 {
				return 0, errors.New("genl family ID is 0")
			}
			return id, nil
		}
	}
	return 0, errors.New("genl family ID attribute missing")
}

func resolveGenlFamilyIDOnSocket(sh *nl.SocketHandle, familyName string) (uint16, error) {
	msgs, err := newGenlFamilyGetRequest(sh, familyName).Execute(unix.NETLINK_GENERIC, 0)
	if err != nil {
		return 0, fmt.Errorf("genl family %s: %w", familyName, err)
	}
	id, perr := parseGenlFamilyID(msgs)
	if perr != nil {
		return 0, fmt.Errorf("genl family %s: %w", familyName, perr)
	}
	return id, nil
}

// WGDevicePeers queries WireGuard peer runtime statistics for iface inside
// pid's network namespace using a single NETLINK_GENERIC socket for both
// family resolution and WG_CMD_GET_DEVICE dump (retrying on NLM_F_DUMP_INTR).
func WGDevicePeers(pid int, iface string) ([]WGPeer, error) {
	if iface == "" {
		return nil, errors.New("netlinkx: wireguard interface name is empty")
	}
	s, err := openTimedSocketInNS(pid, defaultNetnsOps(), wgNetlinkTimeout, "generic", func() (netfilterSocketOps, error) {
		return nl.GetNetlinkSocketAt(netns.None(), netns.None(), unix.NETLINK_GENERIC)
	})
	if err != nil {
		return nil, err
	}
	ns := s.(*nl.NetlinkSocket)
	defer ns.Close()

	sh := &nl.SocketHandle{Socket: ns}
	famID, err := resolveGenlFamilyIDOnSocket(sh, wgGenlName)
	if err != nil {
		return nil, err
	}
	msgs, eerr := dumpWGDeviceWithRetry(func() ([][]byte, error) {
		return newWGGetDeviceRequest(sh, famID, iface).Execute(unix.NETLINK_GENERIC, 0)
	})
	if eerr != nil {
		return nil, fmt.Errorf("wg get device %s: %w", iface, eerr)
	}
	return parseWGDeviceMessages(msgs)
}

func dumpWGDeviceWithRetry(execFn func() ([][]byte, error)) ([][]byte, error) {
	return retryDumpInterrupted(execFn)
}

func parseWGDeviceMessages(msgs [][]byte) ([]WGPeer, error) {
	if len(msgs) == 0 {
		return nil, nil
	}
	var peers []WGPeer
	byKey := make(map[string]int)

	for _, msg := range msgs {
		if len(msg) < nl.SizeofGenlmsg {
			return nil, fmt.Errorf("wireguard netlink message too short (%d bytes)", len(msg))
		}
		devAttrs, err := nl.ParseRouteAttr(msg[nl.SizeofGenlmsg:])
		if err != nil {
			return nil, fmt.Errorf("parse wireguard device attrs: %w", err)
		}
		for _, da := range devAttrs {
			if da.Attr.Type&nl.NLA_TYPE_MASK != wgDeviceAPeers {
				continue
			}
			peerItems, err := nl.ParseRouteAttr(da.Value)
			if err != nil {
				return nil, fmt.Errorf("parse wireguard peers list: %w", err)
			}
			for _, pi := range peerItems {
				parsed, err := parseWGPeerAttrs(pi.Value)
				if err != nil {
					return nil, err
				}
				if parsed.PublicKey == "" {
					continue
				}
				if idx, ok := byKey[parsed.PublicKey]; ok {
					mergeWGPeer(&peers[idx], parsed)
					continue
				}
				byKey[parsed.PublicKey] = len(peers)
				peers = append(peers, parsed)
			}
		}
	}
	return peers, nil
}

func mergeWGPeer(dst *WGPeer, src WGPeer) {
	if src.Endpoint != "" {
		dst.Endpoint = src.Endpoint
	}
	if !src.LastHandshake.IsZero() {
		dst.LastHandshake = src.LastHandshake
	}
	if src.RxBytes > dst.RxBytes {
		dst.RxBytes = src.RxBytes
	}
	if src.TxBytes > dst.TxBytes {
		dst.TxBytes = src.TxBytes
	}
	if src.PersistentKeepalive != 0 {
		dst.PersistentKeepalive = src.PersistentKeepalive
	}
	for _, cidr := range src.AllowedIPs {
		cidrStr := cidr.String()
		if !slices.ContainsFunc(dst.AllowedIPs, func(existing net.IPNet) bool {
			return existing.String() == cidrStr
		}) {
			dst.AllowedIPs = append(dst.AllowedIPs, cidr)
		}
	}
}

func parseWGPeerAttrs(raw []byte) (WGPeer, error) {
	attrs, err := nl.ParseRouteAttr(raw)
	if err != nil {
		return WGPeer{}, fmt.Errorf("parse wireguard peer attrs: %w", err)
	}
	native := nl.NativeEndian()
	var p WGPeer
	for _, a := range attrs {
		switch a.Attr.Type & nl.NLA_TYPE_MASK {
		case wgPeerAPublicKey:
			if len(a.Value) != wgKeyLen {
				return WGPeer{}, fmt.Errorf("wireguard peer public key len %d != %d", len(a.Value), wgKeyLen)
			}
			p.PublicKey = base64.StdEncoding.EncodeToString(a.Value)
		case wgPeerAEndpoint:
			if ep := parseWGSockaddr(a.Value, native); ep != "" {
				p.Endpoint = ep
			}
		case wgPeerAPersistentKeepalive:
			if len(a.Value) >= 2 {
				p.PersistentKeepalive = native.Uint16(a.Value[:2])
			}
		case wgPeerALastHandshakeTime:
			if len(a.Value) >= 16 {
				sec := int64(native.Uint64(a.Value[0:8]))
				nsec := int64(native.Uint64(a.Value[8:16]))
				if sec > 0 || nsec > 0 {
					p.LastHandshake = time.Unix(sec, nsec).UTC()
				}
			}
		case wgPeerARxBytes:
			if len(a.Value) >= 8 {
				p.RxBytes = native.Uint64(a.Value[:8])
			}
		case wgPeerATxBytes:
			if len(a.Value) >= 8 {
				p.TxBytes = native.Uint64(a.Value[:8])
			}
		case wgPeerAAllowedIPs:
			allowed, aerr := parseWGAllowedIPs(a.Value, native)
			if aerr != nil {
				return WGPeer{}, aerr
			}
			p.AllowedIPs = append(p.AllowedIPs, allowed...)
		}
	}
	return p, nil
}

func parseWGAllowedIPs(raw []byte, native binary.ByteOrder) ([]net.IPNet, error) {
	items, err := nl.ParseRouteAttr(raw)
	if err != nil {
		return nil, fmt.Errorf("parse wireguard allowedips: %w", err)
	}
	out := make([]net.IPNet, 0, len(items))
	for _, item := range items {
		attrs, err := nl.ParseRouteAttr(item.Value)
		if err != nil {
			return nil, fmt.Errorf("parse wireguard allowedip entry: %w", err)
		}
		var (
			family  uint16
			ipBytes []byte
			cidr    uint8
			hasCIDR bool
		)
		for _, a := range attrs {
			switch a.Attr.Type & nl.NLA_TYPE_MASK {
			case wgAllowedIPAFamily:
				if len(a.Value) >= 2 {
					family = native.Uint16(a.Value[:2])
				}
			case wgAllowedIPAIpAddr:
				ipBytes = a.Value
			case wgAllowedIPACIDRMask:
				if len(a.Value) >= 1 {
					cidr = a.Value[0]
					hasCIDR = true
				}
			}
		}
		if !hasCIDR {
			continue
		}
		var bits int
		var ip net.IP
		switch family {
		case unix.AF_INET:
			if len(ipBytes) != net.IPv4len || int(cidr) > 32 {
				continue
			}
			bits = 32
			ip = net.IP(slices.Clone(ipBytes)).To4()
		case unix.AF_INET6:
			if len(ipBytes) != net.IPv6len || int(cidr) > 128 {
				continue
			}
			bits = 128
			ip = net.IP(slices.Clone(ipBytes))
		default:
			continue
		}
		mask := net.CIDRMask(int(cidr), bits)
		out = append(out, net.IPNet{IP: ip.Mask(mask), Mask: mask})
	}
	return out, nil
}

func parseWGSockaddr(b []byte, native binary.ByteOrder) string {
	if len(b) < 8 {
		return ""
	}
	family := native.Uint16(b[0:2])
	switch family {
	case unix.AF_INET:
		port := binary.BigEndian.Uint16(b[2:4])
		ip := net.IP(slices.Clone(b[4:8])).To4()
		if ip == nil {
			return ""
		}
		return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
	case unix.AF_INET6:
		if len(b) < 24 {
			return ""
		}
		port := binary.BigEndian.Uint16(b[2:4])
		ip := net.IP(slices.Clone(b[8:24]))
		return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
	default:
		return ""
	}
}

// Compile-time check that ParseRouteAttr returns syscall.NetlinkRouteAttr.
var _ []syscall.NetlinkRouteAttr
