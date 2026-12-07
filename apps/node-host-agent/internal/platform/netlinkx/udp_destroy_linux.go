//go:build linux

// udp_destroy_linux.go — Wave-3 #3: pure-Go NETLINK_SOCK_DIAG dump +
// SOCK_DESTROY for connected UDP sockets (IPPROTO_UDP, idiag_dport != 0).
package netlinkx

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const tcpStateEstablished = 1

// DumpConnectedUDP dumps every connected UDP socket (TCP_ESTABLISHED state
// with idiag_dport != 0) inside pid's network namespace.
func DumpConnectedUDP(pid int) ([]ConnectedUDPSocket, error) {
	var out []ConnectedUDPSocket
	err := InNetNS(pid, func() error {
		var derr error
		out, derr = dumpConnectedUDPInNS()
		return derr
	})
	return out, err
}

func dumpConnectedUDPInNS() ([]ConnectedUDPSocket, error) {
	var out []ConnectedUDPSocket
	err := withSockDiagRetry(diagSock, func(fd int, buf []byte) error {
		var derr error
		out, derr = dumpConnectedUDPWithFD(fd, buf)
		return derr
	})
	return out, err
}

func dumpConnectedUDPWithFD(fd int, buf []byte) ([]ConnectedUDPSocket, error) {
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	var out []ConnectedUDPSocket
	seq := uint32(200)
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		seq++
		req := diagRequestProto(seq, family, unix.IPPROTO_UDP,
			1<<tcpStateEstablished, nil,
			unix.SOCK_DIAG_BY_FAMILY, unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
		if err := unix.Sendto(fd, req, 0, sa); err != nil {
			return nil, fmt.Errorf("udp sock_diag send %d: %w", family, err)
		}
		dumpSeq := seq
		if err := diagRecvLoop(fd, buf,
			fmt.Sprintf("udp sock_diag recv %d", family),
			func(b []byte) (bool, error) {
				return parseConnectedUDPWithSeq(b, dumpSeq, family, &out)
			}); err != nil {
			if family == unix.AF_INET6 && noInet6Family(err) {
				continue
			}
			return nil, err
		}
	}
	return out, nil
}

// DumpConnectedAndBoundUDP dumps both connected UDP sockets and (when at least
// one connected UDP socket exists) UNCONN bound UDP ports inside a single
// InNetNS + diagSock scope.
func DumpConnectedAndBoundUDP(pid int) ([]ConnectedUDPSocket, map[uint16]bool, error) {
	var socks []ConnectedUDPSocket
	var bound map[uint16]bool
	err := InNetNS(pid, func() error {
		fd, err := diagSock()
		if err != nil {
			return err
		}
		defer func() {
			if fd >= 0 {
				_ = unix.Close(fd)
			}
		}()

		bufp := diagBufPool.Get().(*[]byte)
		defer diagBufPool.Put(bufp)
		buf := *bufp

		for attempt := range maxDumpInterruptedAttempts {
			socks, err = dumpConnectedUDPWithFD(fd, buf)
			if err == nil || !errors.Is(err, netlink.ErrDumpInterrupted) || attempt+1 >= maxDumpInterruptedAttempts {
				break
			}
			_ = unix.Close(fd)
			fd = -1
			fd, err = diagSock()
			if err != nil {
				fd = -1
				return err
			}
		}
		if err != nil || len(socks) == 0 {
			return err
		}
		bound = map[uint16]bool{}
		for attempt := range maxDumpInterruptedAttempts {
			err = udpBoundPortsWithFD(fd, buf, bound)
			if err == nil || !errors.Is(err, netlink.ErrDumpInterrupted) || attempt+1 >= maxDumpInterruptedAttempts {
				return err
			}
			_ = unix.Close(fd)
			fd = -1
			fd, err = diagSock()
			if err != nil {
				fd = -1
				return err
			}
		}
		return nil
	})
	return socks, bound, err
}

// DumpTCPAndUDP enters pid's network namespace ONCE, opens a
// NETLINK_SOCK_DIAG socket, and runs both the TCP census and the
// connected+bound UDP dump. If the TCP dump fails, it replaces the
// netlink fd before running the UDP dump so unread TCP diag packets
// cannot leak into the UDP results.
func DumpTCPAndUDP(pid int) (tcp TCPCensus, tcpErr error, socks []ConnectedUDPSocket, bound map[uint16]bool, udpErr error) {
	return DumpTCPAndUDPWithPortRange(pid, 0, 0)
}

// DumpTCPAndUDPWithPortRange enters pid's network namespace ONCE, opens a
// NETLINK_SOCK_DIAG socket, and runs both the range-aware TCP census and
// the connected+bound UDP dump.
func DumpTCPAndUDPWithPortRange(pid int, loPort, hiPort uint16) (tcp TCPCensus, tcpErr error, socks []ConnectedUDPSocket, bound map[uint16]bool, udpErr error) {
	err := InNetNS(pid, func() error {
		tcp, tcpErr, socks, bound, udpErr = dumpTCPAndUDPWith(
			diagSock,
			func(fd int, buf []byte, out *TCPCensus) error {
				return tcpCensusDumpWithRange(fd, buf, out, loPort, hiPort)
			},
			dumpConnectedUDPWithFD, udpBoundPortsWithFD)
		return nil
	})
	if err != nil {
		return TCPCensus{}, err, nil, nil, err
	}
	return tcp, tcpErr, socks, bound, udpErr
}

func dumpTCPAndUDPWith(
	openSock func() (int, error),
	tcpDump func(int, []byte, *TCPCensus) error,
	udpDump func(int, []byte) ([]ConnectedUDPSocket, error),
	boundDump func(int, []byte, map[uint16]bool) error,
) (tcp TCPCensus, tcpErr error, socks []ConnectedUDPSocket, bound map[uint16]bool, udpErr error) {
	fd, err := openSock()
	if err != nil {
		return TCPCensus{}, err, nil, nil, err
	}
	defer func() {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}()

	bufp := diagBufPool.Get().(*[]byte)
	defer diagBufPool.Put(bufp)
	buf := *bufp

	for attempt := range maxDumpInterruptedAttempts {
		tcpErr = tcpDump(fd, buf, &tcp)
		if tcpErr == nil || !errors.Is(tcpErr, netlink.ErrDumpInterrupted) || attempt+1 >= maxDumpInterruptedAttempts {
			break
		}
		_ = unix.Close(fd)
		fd = -1
		fd, err = openSock()
		if err != nil {
			fd = -1
			return tcp, err, nil, nil, err
		}
	}
	if tcpErr != nil {
		// Never reuse a netlink fd after an aborted TCP dump: unread TCP
		// inet_diag_msg packets or NLMSG_DONE in the recv buffer would
		// corrupt or prematurely terminate the subsequent UDP dump.
		_ = unix.Close(fd)
		fd = -1
		fd, udpErr = openSock()
		if udpErr != nil {
			fd = -1
			return tcp, tcpErr, nil, nil, udpErr
		}
	}
	for attempt := range maxDumpInterruptedAttempts {
		socks, udpErr = udpDump(fd, buf)
		if udpErr == nil || !errors.Is(udpErr, netlink.ErrDumpInterrupted) || attempt+1 >= maxDumpInterruptedAttempts {
			break
		}
		_ = unix.Close(fd)
		fd = -1
		fd, udpErr = openSock()
		if udpErr != nil {
			fd = -1
			return tcp, tcpErr, nil, nil, udpErr
		}
	}
	if udpErr == nil && len(socks) > 0 {
		bound = map[uint16]bool{}
		for attempt := range maxDumpInterruptedAttempts {
			udpErr = boundDump(fd, buf, bound)
			if udpErr == nil || !errors.Is(udpErr, netlink.ErrDumpInterrupted) || attempt+1 >= maxDumpInterruptedAttempts {
				break
			}
			_ = unix.Close(fd)
			fd = -1
			fd, udpErr = openSock()
			if udpErr != nil {
				fd = -1
				return tcp, tcpErr, socks, nil, udpErr
			}
		}
	}
	return tcp, tcpErr, socks, bound, udpErr
}

// UDPBoundPorts returns the UDP ports with a socket bound in pid's
// netns — the `ss -lun` UNCONN rows (UDP has no LISTEN state, so every
// UDP socket with sport != 0 counts). This is the "is this port a
// local server" evidence the stale-socket check needs: a connected
// UDP socket whose SrcPort is bound here is a server replying to a
// client, never a blackhole to a dead Service backend.
func UDPBoundPorts(pid int) (map[uint16]bool, error) {
	out := map[uint16]bool{}
	err := InNetNS(pid, func() error { return udpBoundPortsDump(out) })
	return out, err
}

func udpBoundPortsDump(out map[uint16]bool) error {
	return withSockDiagRetry(diagSock, func(fd int, buf []byte) error {
		return udpBoundPortsWithFD(fd, buf, out)
	})
}

func udpBoundPortsWithFD(fd int, buf []byte, out map[uint16]bool) error {
	clear(out)
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	seq := uint32(300)
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		seq++
		req := diagRequestProto(seq, family, unix.IPPROTO_UDP,
			uint32(0xFFF)&^(uint32(1)<<tcpStateEstablished), nil, unix.SOCK_DIAG_BY_FAMILY,
			unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
		if err := unix.Sendto(fd, req, 0, sa); err != nil {
			return fmt.Errorf("udp bound-port sock_diag send %d: %w", family, err)
		}
		boundSeq := seq
		if err := diagRecvLoop(fd, buf,
			fmt.Sprintf("udp bound-port sock_diag recv %d", family),
			func(b []byte) (bool, error) {
				return parseUDPBoundPorts(b, boundSeq, family, out)
			}); err != nil {
			if family == unix.AF_INET6 && noInet6Family(err) {
				continue // kernel has no IPv6 — not an error
			}
			return err
		}
	}
	return nil
}

func parseUDPBoundPorts(buf []byte, expectedSeq uint32, family uint8, out map[uint16]bool) (bool, error) {
	_, done, err := walkNLMsgs(buf, expectedSeq, false, func(payload []byte) {
		if len(payload) < diagMsg || payload[0] != family {
			return
		}
		// Only UNCONN sockets count as "a local server is bound to
		// this port" (the `ss -lun` rows). A connected UDP client's
		// ephemeral sport MUST NOT be recorded: on a real kernel
		// every connected socket has sport!=0 with state
		// TCP_ESTABLISHED and dport!=0, so accepting those would
		// mark every client SrcPort as bound and permanently
		// suppress SOCK_DESTROY (the check would never act).
		if payload[1] == tcpStateEstablished {
			return
		}
		if dport := binary.BigEndian.Uint16(payload[6:8]); dport != 0 {
			return // connected socket, not an UNCONN bind
		}
		// inet_diag_msg's sockid starts at payload+4; idiag_sport
		// is its first 2 bytes, big-endian. sport==0 is unbound.
		if sport := binary.BigEndian.Uint16(payload[4:6]); sport != 0 {
			out[sport] = true
		}
	})
	return done, err
}

func parseConnectedUDP(buf []byte, family uint8, out *[]ConnectedUDPSocket) (bool, error) {
	return parseConnectedUDPWithSeq(buf, 0, family, out)
}

func parseConnectedUDPWithSeq(buf []byte, expectedSeq uint32, family uint8, out *[]ConnectedUDPSocket) (bool, error) {
	_, done, err := walkNLMsgs(buf, expectedSeq, false, func(payload []byte) {
		if len(payload) < diagMsg {
			return
		}
		if payload[0] != family || payload[1] != tcpStateEstablished {
			return
		}
		sport := binary.BigEndian.Uint16(payload[4:6])
		dport := binary.BigEndian.Uint16(payload[6:8])
		if dport == 0 {
			return
		}
		var sock ConnectedUDPSocket
		sock.Family = family
		sock.SrcPort = sport
		sock.DstPort = dport
		copy(sock.ID[:], payload[4:4+sockidLen])
		switch family {
		case unix.AF_INET:
			sock.SrcIP = net.IP(append([]byte(nil), payload[8:12]...))
			sock.DstIP = net.IP(append([]byte(nil), payload[24:28]...))
		case unix.AF_INET6:
			sock.SrcIP = net.IP(append([]byte(nil), payload[8:24]...))
			sock.DstIP = net.IP(append([]byte(nil), payload[24:40]...))
		default:
			return
		}
		*out = append(*out, sock)
	})
	return done, err
}

// DestroyUDPSocket sends NETLINK_SOCK_DIAG SOCK_DESTROY for one connected
// UDP socket identified by family + verbatim idiag_sockid inside pid's
// netns. destroyed reports whether the kernel actually accepted the
// kill: ENOENT (the socket vanished between dump and destroy) is
// idempotent success with destroyed=false — the caller must NOT count
// that as a real SOCK_DESTROY (Wave-5 P0).
func DestroyUDPSocket(pid int, family uint8, id [48]byte) (bool, error) {
	var destroyed bool
	err := InNetNS(pid, func() error {
		var derr error
		destroyed, derr = destroyUDPSocketInNS(family, id)
		return derr
	})
	return destroyed, err
}

func destroyUDPSocketInNS(family uint8, id [48]byte) (bool, error) {
	fd, err := diagSock()
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(fd) }()

	bufp := diagBufPool.Get().(*[]byte)
	defer diagBufPool.Put(bufp)
	return destroyUDPSocketWithFD(fd, *bufp, 1, family, id)
}

// DestroyUDPSockets sends NETLINK_SOCK_DIAG SOCK_DESTROY for every target in
// pid's netns over a single InNetNS scope, closing and reopening the netlink
// socket on any recv/timeout/seq error so unread kernel packets never poison
// subsequent targets.
func DestroyUDPSockets(pid int, targets []UDPSocketTarget) ([]UDPDestroyResult, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	results := make([]UDPDestroyResult, len(targets))
	err := InNetNS(pid, func() error {
		return destroyUDPSocketsWith(diagSock, destroyUDPSocketWithFD, targets, results)
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

func destroyUDPSocketsWith(
	openSock func() (int, error),
	destroyFn func(int, []byte, uint32, uint8, [48]byte) (bool, error),
	targets []UDPSocketTarget,
	results []UDPDestroyResult,
) error {
	fd, err := openSock()
	if err != nil {
		return err
	}
	defer func() {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}()

	bufp := diagBufPool.Get().(*[]byte)
	defer diagBufPool.Put(bufp)
	buf := *bufp

	for i, t := range targets {
		if fd < 0 {
			fd, err = openSock()
			if err != nil {
				fd = -1
				for j := i; j < len(targets); j++ {
					results[j] = UDPDestroyResult{Err: err}
				}
				return nil
			}
		}
		destroyed, derr := destroyFn(fd, buf, uint32(1+i), t.Family, t.ID)
		results[i] = UDPDestroyResult{Destroyed: destroyed, Err: derr}
		if derr != nil {
			_ = unix.Close(fd)
			fd = -1
		}
	}
	return nil
}

func destroyUDPSocketWithFD(fd int, buf []byte, seq uint32, family uint8, id [48]byte) (bool, error) {
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	var sid [sockidLen]byte
	copy(sid[:], id[:])
	req := diagRequestProto(seq, family, unix.IPPROTO_UDP,
		1<<tcpStateEstablished, &sid,
		unix.SOCK_DESTROY, unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	if err := unix.Sendto(fd, req, 0, sa); err != nil {
		return false, fmt.Errorf("udp sock_diag destroy send: %w", err)
	}
	// Use walkNLMsgs' done flag directly instead of parseDiagAck's
	// "ENOENT == success" fold: a positive ACK / NLMSG_DONE means the
	// kernel destroyed the socket and set done=true; ENOENT means the
	// id was already gone (idempotent, but NOT a kill we performed).
	var destroyed bool
	if err := diagRecvLoop(fd, buf, "udp sock_diag destroy recv", func(b []byte) (bool, error) {
		_, done, err := walkNLMsgs(b, seq, true, nil)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return true, nil // already gone — no real destroy
			}
			return true, err
		}
		if !done {
			return false, nil
		}
		destroyed = true
		return true, nil
	}); err != nil {
		return false, err
	}
	return destroyed, nil
}
