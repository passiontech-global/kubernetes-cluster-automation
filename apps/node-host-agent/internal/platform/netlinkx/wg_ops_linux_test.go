//go:build linux

// wg_ops_linux_test.go — tests WireGuard generic-netlink dump attribute
// parsing (endpoints, timespec handshakes, rx/tx counters, allowed IPs, and
// multi-message kernel continuation merging) from realistic binary payloads.
package netlinkx

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

func buildWGGenlMessage(t *testing.T, attrs ...*nl.RtAttr) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.Write((&nl.Genlmsg{Command: wgCmdGet, Version: wgGenlVersion}).Serialize())
	for _, a := range attrs {
		buf.Write(a.Serialize())
	}
	return buf.Bytes()
}

func encodeSockaddrV4(ip string, port uint16) []byte {
	b := make([]byte, 16)
	nl.NativeEndian().PutUint16(b[0:2], unix.AF_INET)
	binary.BigEndian.PutUint16(b[2:4], port)
	copy(b[4:8], net.ParseIP(ip).To4())
	return b
}

func encodeSockaddrV6(ip string, port uint16) []byte {
	b := make([]byte, 28)
	nl.NativeEndian().PutUint16(b[0:2], unix.AF_INET6)
	binary.BigEndian.PutUint16(b[2:4], port)
	copy(b[8:24], net.ParseIP(ip).To16())
	return b
}

func encodeTimespec(ts time.Time) []byte {
	b := make([]byte, 16)
	if ts.IsZero() {
		return b
	}
	nl.NativeEndian().PutUint64(b[0:8], uint64(ts.Unix()))
	nl.NativeEndian().PutUint64(b[8:16], uint64(ts.Nanosecond()))
	return b
}

func makeAllowedIPAttr(idx int, cidr string) *nl.RtAttr {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	ones, bits := ipNet.Mask.Size()
	family := uint16(unix.AF_INET)
	addr := ip.To4()
	if bits == 128 {
		family = unix.AF_INET6
		addr = ip.To16()
	}
	entry := nl.NewRtAttr(idx|int(nl.NLA_F_NESTED), nil)
	entry.AddRtAttr(wgAllowedIPAFamily, nl.Uint16Attr(family))
	entry.AddRtAttr(wgAllowedIPAIpAddr, addr)
	entry.AddRtAttr(wgAllowedIPACIDRMask, nl.Uint8Attr(uint8(ones)))
	return entry
}

func TestParseWGDeviceMessages(t *testing.T) {
	key1 := bytes.Repeat([]byte{0x11}, 32)
	key2 := bytes.Repeat([]byte{0x22}, 32)
	wantKey1 := base64.StdEncoding.EncodeToString(key1)
	wantKey2 := base64.StdEncoding.EncodeToString(key2)
	handshake1 := time.Date(2026, 12, 7, 10, 0, 0, 123456000, time.UTC)

	t.Run("empty reply", func(t *testing.T) {
		peers, err := parseWGDeviceMessages(nil)
		if err != nil || len(peers) != 0 {
			t.Fatalf("got (%v, %v), want (nil, nil)", peers, err)
		}
	})

	t.Run("multi-message peer continuation and ipv4/ipv6 endpoints", func(t *testing.T) {
		peersAttr1 := nl.NewRtAttr(wgDeviceAPeers|int(nl.NLA_F_NESTED), nil)
		p1 := peersAttr1.AddRtAttr(0|int(nl.NLA_F_NESTED), nil)
		p1.AddRtAttr(wgPeerAPublicKey, key1)
		p1.AddRtAttr(wgPeerAEndpoint, encodeSockaddrV4("10.0.0.12", 51820))
		p1.AddRtAttr(wgPeerAPersistentKeepalive, nl.Uint16Attr(25))
		p1.AddRtAttr(wgPeerALastHandshakeTime, encodeTimespec(handshake1))
		p1.AddRtAttr(wgPeerARxBytes, nl.Uint64Attr(4096))
		p1.AddRtAttr(wgPeerATxBytes, nl.Uint64Attr(8192))
		aips1 := p1.AddRtAttr(wgPeerAAllowedIPs|int(nl.NLA_F_NESTED), nil)
		aips1.AddChild(makeAllowedIPAttr(0, "10.244.2.0/26"))

		// Continuation dump packet: peer 1 repeats key with additional AllowedIP, plus peer 2 with IPv6 endpoint and zero handshake.
		peersAttr2 := nl.NewRtAttr(wgDeviceAPeers|int(nl.NLA_F_NESTED), nil)
		p1cont := peersAttr2.AddRtAttr(0|int(nl.NLA_F_NESTED), nil)
		p1cont.AddRtAttr(wgPeerAPublicKey, key1)
		aips1cont := p1cont.AddRtAttr(wgPeerAAllowedIPs|int(nl.NLA_F_NESTED), nil)
		aips1cont.AddChild(makeAllowedIPAttr(0, "10.244.2.0/26")) // duplicate must dedup
		aips1cont.AddChild(makeAllowedIPAttr(1, "10.244.2.64/26"))

		p2 := peersAttr2.AddRtAttr(1|int(nl.NLA_F_NESTED), nil)
		p2.AddRtAttr(wgPeerAPublicKey, key2)
		p2.AddRtAttr(wgPeerAEndpoint, encodeSockaddrV6("fd00::2", 51821))
		p2.AddRtAttr(wgPeerALastHandshakeTime, encodeTimespec(time.Time{}))
		p2.AddRtAttr(wgPeerARxBytes, nl.Uint64Attr(0))
		p2.AddRtAttr(wgPeerATxBytes, nl.Uint64Attr(1024))
		aips2 := p2.AddRtAttr(wgPeerAAllowedIPs|int(nl.NLA_F_NESTED), nil)
		aips2.AddChild(makeAllowedIPAttr(0, "fd00:1::/64"))

		msg1 := buildWGGenlMessage(t,
			nl.NewRtAttr(wgDeviceAIfname, nl.ZeroTerminated("wireguard.cali")),
			peersAttr1,
		)
		msg2 := buildWGGenlMessage(t,
			nl.NewRtAttr(wgDeviceAIfname, nl.ZeroTerminated("wireguard.cali")),
			peersAttr2,
		)

		peers, err := parseWGDeviceMessages([][]byte{msg1, msg2})
		if err != nil {
			t.Fatalf("parseWGDeviceMessages: %v", err)
		}
		if len(peers) != 2 {
			t.Fatalf("len(peers)=%d want 2 (%+v)", len(peers), peers)
		}

		if peers[0].PublicKey != wantKey1 || peers[0].Endpoint != "10.0.0.12:51820" {
			t.Errorf("peer[0] identity mismatch: %+v", peers[0])
		}
		if !peers[0].LastHandshake.Equal(handshake1) || peers[0].RxBytes != 4096 || peers[0].TxBytes != 8192 || peers[0].PersistentKeepalive != 25 {
			t.Errorf("peer[0] stats mismatch: %+v", peers[0])
		}
		if len(peers[0].AllowedIPs) != 2 || peers[0].AllowedIPs[0].String() != "10.244.2.0/26" || peers[0].AllowedIPs[1].String() != "10.244.2.64/26" {
			t.Errorf("peer[0] allowed IPs = %+v", peers[0].AllowedIPs)
		}

		if peers[1].PublicKey != wantKey2 || peers[1].Endpoint != "[fd00::2]:51821" {
			t.Errorf("peer[1] identity mismatch: %+v", peers[1])
		}
		if !peers[1].LastHandshake.IsZero() || peers[1].RxBytes != 0 || peers[1].TxBytes != 1024 {
			t.Errorf("peer[1] stats mismatch: %+v", peers[1])
		}
		if len(peers[1].AllowedIPs) != 1 || peers[1].AllowedIPs[0].String() != "fd00:1::/64" {
			t.Errorf("peer[1] allowed IPs = %+v", peers[1].AllowedIPs)
		}
	})

	t.Run("error on truncated message and bad key length", func(t *testing.T) {
		if _, err := parseWGDeviceMessages([][]byte{{1, 2}}); err == nil {
			t.Fatal("expected error for truncated genl message")
		}
		peersAttr := nl.NewRtAttr(wgDeviceAPeers|int(nl.NLA_F_NESTED), nil)
		badPeer := peersAttr.AddRtAttr(0|int(nl.NLA_F_NESTED), nil)
		badPeer.AddRtAttr(wgPeerAPublicKey, []byte{1, 2, 3})
		msg := buildWGGenlMessage(t, peersAttr)
		if _, err := parseWGDeviceMessages([][]byte{msg}); err == nil {
			t.Fatal("expected error for short wireguard public key")
		}
	})

	t.Run("empty iface rejected", func(t *testing.T) {
		if _, err := WGDevicePeers(1, ""); err == nil {
			t.Fatal("expected error for empty iface")
		}
	})
}

func TestWGGenlSocketTimeoutAndNetNSQuarantine(t *testing.T) {
	if wgNetlinkTimeout != 5*time.Second {
		t.Fatalf("wgNetlinkTimeout = %v, want 5s", wgNetlinkTimeout)
	}

	// Verify newWGGetDeviceRequest binds the provided timed socket into req.Sockets.
	sh := &nl.SocketHandle{Socket: &nl.NetlinkSocket{}}
	req := newWGGetDeviceRequest(sh, 42, "cilium_wg0")
	if req.Sockets[unix.NETLINK_GENERIC] != sh {
		t.Fatalf("req.Sockets[NETLINK_GENERIC] = %v, want %v", req.Sockets[unix.NETLINK_GENERIC], sh)
	}
	if req.Type != 42 || req.Flags&(unix.NLM_F_REQUEST|unix.NLM_F_DUMP) != (unix.NLM_F_REQUEST|unix.NLM_F_DUMP) {
		t.Fatalf("unexpected nlmsghdr: %+v", req.NlMsghdr)
	}

	// Timed handle/socket open closes on timeout setup failure and quarantines thread on netns restore failure.
	var locks, unlocks, closedFds int
	fh := &fakeNetfilterHandle{}
	ops := netnsOps{
		sameNetNS:  func(int) (bool, error) { return false, nil },
		openSelf:   func() (io.Closer, int, error) { return fakeCloser{&closedFds}, 11, nil },
		openTarget: func(int) (io.Closer, int, error) { return fakeCloser{&closedFds}, 22, nil },
		setns: func(fd, _ int) error {
			if fd == 11 {
				return unix.EIO
			}
			return nil
		},
		lockThread:   func() { locks++ },
		unlockThread: func() { unlocks++ },
	}
	if _, err := openTimedHandleInNS(42, ops, wgNetlinkTimeout, "generic", func() (netfilterHandleOps, error) {
		return fh, nil
	}); err == nil || !strings.Contains(err.Error(), "restore netns") || locks != 1 || unlocks != 0 || fh.closed != 1 {
		t.Fatalf("genl handle restore fail: err=%v locks=%d unlocks=%d fh.closed=%d", err, locks, unlocks, fh.closed)
	}

	fsRecv := &fakeNetfilterSocket{recvErr: errors.New("recv timeout fail")}
	if _, err := openTimedSocketInNS(1, netnsOps{sameNetNS: func(int) (bool, error) { return true, nil }}, wgNetlinkTimeout, "generic", func() (netfilterSocketOps, error) {
		return fsRecv, nil
	}); err == nil || fsRecv.closed != 1 {
		t.Fatalf("genl socket timeout fail: err=%v closed=%d", err, fsRecv.closed)
	}
}

func TestWGGenlSingleSocketFamilyParseAndDumpRetry(t *testing.T) {
	sh := &nl.SocketHandle{Socket: &nl.NetlinkSocket{}}
	famReq := newGenlFamilyGetRequest(sh, wgGenlName)
	if famReq.Sockets[unix.NETLINK_GENERIC] != sh || famReq.Type != nl.GENL_ID_CTRL || famReq.Flags != unix.NLM_F_REQUEST {
		t.Fatalf("unexpected genl family request: %+v", famReq.NlMsghdr)
	}

	var buf bytes.Buffer
	buf.Write((&nl.Genlmsg{Command: unix.CTRL_CMD_NEWFAMILY, Version: nl.GENL_CTRL_VERSION}).Serialize())
	buf.Write(nl.NewRtAttr(nl.GENL_CTRL_ATTR_FAMILY_NAME, nl.ZeroTerminated(wgGenlName)).Serialize())
	buf.Write(nl.NewRtAttr(nl.GENL_CTRL_ATTR_FAMILY_ID, nl.Uint16Attr(37)).Serialize())
	id, err := parseGenlFamilyID([][]byte{buf.Bytes()})
	if err != nil || id != 37 {
		t.Fatalf("parseGenlFamilyID = (%d, %v), want (37, nil)", id, err)
	}

	if _, err := parseGenlFamilyID(nil); err == nil {
		t.Fatal("expected error for empty genl family response")
	}

	attempts := 0
	msgs, err := dumpWGDeviceWithRetry(func() ([][]byte, error) {
		attempts++
		if attempts < 3 {
			return nil, netlink.ErrDumpInterrupted
		}
		return [][]byte{{1, 2, 3, 4}}, nil
	})
	if err != nil || attempts != 3 || len(msgs) != 1 {
		t.Fatalf("dumpWGDeviceWithRetry = (%v, %v, attempts=%d), want (1 msg, nil, 3)", msgs, err, attempts)
	}
}
