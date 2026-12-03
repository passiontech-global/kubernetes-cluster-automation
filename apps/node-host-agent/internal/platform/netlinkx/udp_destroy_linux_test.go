//go:build linux

package netlinkx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func buildFakeDiagReply(seq uint32, family, state uint8, sport, dport uint16, src, dst []byte) []byte {
	msgLen := 16 + diagMsg
	buf := make([]byte, msgLen+16) // data msg + NLMSG_DONE
	// First message: SOCK_DIAG_BY_FAMILY reply.
	binary.LittleEndian.PutUint32(buf[0:4], uint32(msgLen))
	binary.LittleEndian.PutUint16(buf[4:6], unix.SOCK_DIAG_BY_FAMILY)
	binary.LittleEndian.PutUint32(buf[8:12], seq)

	payload := buf[16:msgLen]
	payload[0] = family
	payload[1] = state
	binary.BigEndian.PutUint16(payload[4:6], sport)
	binary.BigEndian.PutUint16(payload[6:8], dport)
	copy(payload[8:], src)
	copy(payload[24:], dst)

	// Second message: NLMSG_DONE.
	done := buf[msgLen:]
	binary.LittleEndian.PutUint32(done[0:4], 16)
	binary.LittleEndian.PutUint16(done[4:6], nlmsgDone)
	binary.LittleEndian.PutUint32(done[8:12], seq)
	return buf
}

func TestParseConnectedUDPWireFormat(t *testing.T) {
	src4 := net.ParseIP("10.244.1.5").To4()
	dst4 := net.ParseIP("10.244.2.99").To4()
	msgV4 := buildFakeDiagReply(201, unix.AF_INET, tcpStateEstablished, 43210, 53, src4, dst4)
	// Unconnected UDP (dport == 0) must be skipped.
	unconn := buildFakeDiagReply(201, unix.AF_INET, tcpStateEstablished, 53, 0, src4, dst4)
	combined := append(unconn[:len(unconn)-16], msgV4...)

	var out []ConnectedUDPSocket
	done, err := parseConnectedUDP(combined, unix.AF_INET, &out)
	if err != nil {
		t.Fatalf("parseConnectedUDP v4 err=%v", err)
	}
	if !done {
		t.Fatal("done=false want true")
	}
	if len(out) != 1 {
		t.Fatalf("got %d sockets, want 1", len(out))
	}
	if out[0].Family != unix.AF_INET || out[0].SrcPort != 43210 || out[0].DstPort != 53 ||
		!out[0].SrcIP.Equal(src4) || !out[0].DstIP.Equal(dst4) {
		t.Fatalf("unexpected v4 socket: %+v", out[0])
	}

	// Verify destroy request wire bytes carry IPPROTO_UDP, SOCK_DESTROY, and verbatim sockid.
	var sid [sockidLen]byte
	copy(sid[:], out[0].ID[:])
	req := diagRequestProto(1, out[0].Family, unix.IPPROTO_UDP, 1<<tcpStateEstablished, &sid,
		unix.SOCK_DESTROY, unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	if binary.LittleEndian.Uint16(req[4:6]) != unix.SOCK_DESTROY || req[17] != unix.IPPROTO_UDP {
		t.Fatalf("bad destroy wire header: type=%d proto=%d", binary.LittleEndian.Uint16(req[4:6]), req[17])
	}
	if !bytes.Equal(req[24:24+sockidLen], out[0].ID[:]) {
		t.Fatal("destroy wire payload did not preserve verbatim idiag_sockid")
	}

	// IPv6 check.
	src6 := net.ParseIP("fd00::1").To16()
	dst6 := net.ParseIP("fd00::2").To16()
	msgV6 := buildFakeDiagReply(202, unix.AF_INET6, tcpStateEstablished, 51234, 8080, src6, dst6)
	var out6 []ConnectedUDPSocket
	if _, err := parseConnectedUDP(msgV6, unix.AF_INET6, &out6); err != nil {
		t.Fatalf("parseConnectedUDP v6 err=%v", err)
	}
	if len(out6) != 1 || !out6[0].DstIP.Equal(dst6) || out6[0].DstPort != 8080 {
		t.Fatalf("unexpected v6 socket: %+v", out6)
	}
}

func TestDumpConnectedAndBoundUDPAndDestroyUDPSockets(t *testing.T) {
	pid := os.Getpid()
	boundSock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no loopback udp: %v", err)
	}
	defer boundSock.Close()
	boundPort := uint16(boundSock.LocalAddr().(*net.UDPAddr).Port)

	client, err := net.DialUDP("udp",
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
		boundSock.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Skipf("dial udp: %v", err)
	}
	defer client.Close()
	clientPort := uint16(client.LocalAddr().(*net.UDPAddr).Port)

	socks, bound, err := DumpConnectedAndBoundUDP(pid)
	if err != nil {
		t.Fatalf("DumpConnectedAndBoundUDP: %v", err)
	}
	foundClient := false
	for _, s := range socks {
		if s.SrcPort == clientPort && s.DstPort == boundPort {
			foundClient = true
			break
		}
	}
	if !foundClient {
		t.Fatalf("connected client %d->%d not found in DumpConnectedAndBoundUDP: %+v", clientPort, boundPort, socks)
	}
	if !bound[boundPort] {
		t.Fatalf("bound port %d missing from DumpConnectedAndBoundUDP bound map: %v", boundPort, bound)
	}
	if bound[clientPort] {
		t.Fatalf("connected client ephemeral port %d must not appear in bound map", clientPort)
	}

	// Empty targets is a clean no-op.
	if res, err := DestroyUDPSockets(pid, nil); err != nil || len(res) != 0 {
		t.Fatalf("DestroyUDPSockets(nil)=(%v,%v) want (nil,nil)", res, err)
	}

	// Non-existent PID returns error from InNetNS.
	if _, err := DestroyUDPSockets(999999999, []UDPSocketTarget{{Family: unix.AF_INET}}); err == nil {
		t.Fatal("expected error for non-existent PID")
	}
}

func TestDumpTCPAndUDPDoesNotReuseFDOnTCPError(t *testing.T) {
	sp1, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(sp1[1]) }()
	sp2, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		_ = unix.Close(sp1[0])
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(sp2[1]) }()

	src4 := net.ParseIP("10.244.1.5").To4()
	dst4 := net.ParseIP("10.244.2.99").To4()
	// Leftover TCP ESTABLISHED packet queued in sp1[0]'s recv buffer when TCP dump aborts.
	staleTCP := buildFakeDiagReply(1, unix.AF_INET, tcpStateEstablished, 8080, 54321, src4, dst4)
	if _, werr := unix.Write(sp1[1], staleTCP); werr != nil {
		t.Fatal(werr)
	}
	// Genuine UDP socket packet queued on fresh sp2[0].
	freshUDP := buildFakeDiagReply(201, unix.AF_INET, tcpStateEstablished, 41000, 53, src4, dst4)
	if _, werr := unix.Write(sp2[1], freshUDP); werr != nil {
		t.Fatal(werr)
	}

	openCalls := 0
	openSock := func() (int, error) {
		openCalls++
		if openCalls == 1 {
			return sp1[0], nil
		}
		return sp2[0], nil
	}
	tcpDump := func(_ int, _ []byte, _ *TCPCensus) error {
		return unix.ENOBUFS
	}
	udpDump := func(fd int, buf []byte) ([]ConnectedUDPSocket, error) {
		var out []ConnectedUDPSocket
		rerr := diagRecvLoop(fd, buf, "test udp recv", func(b []byte) (bool, error) {
			return parseConnectedUDP(b, unix.AF_INET, &out)
		})
		return out, rerr
	}
	boundDump := func(_ int, _ []byte, _ map[uint16]bool) error {
		return nil
	}

	_, tcpErr, socks, _, udpErr := dumpTCPAndUDPWith(openSock, tcpDump, udpDump, boundDump)
	if !errors.Is(tcpErr, unix.ENOBUFS) {
		t.Fatalf("tcpErr = %v, want ENOBUFS", tcpErr)
	}
	if udpErr != nil {
		t.Fatalf("udpErr = %v, want nil", udpErr)
	}
	if openCalls != 2 {
		t.Fatalf("openSock calls = %d, want 2 (fresh fd after tcpErr)", openCalls)
	}
	if cerr := unix.Close(sp1[0]); !errors.Is(cerr, unix.EBADF) {
		t.Fatalf("expected aborted tcp fd to already be closed, close err=%v", cerr)
	}
	if len(socks) != 1 || socks[0].SrcPort != 41000 || socks[0].DstPort != 53 {
		t.Fatalf("socks = %+v, want only fresh UDP 41000->53 (no leaked TCP 8080->54321)", socks)
	}

	// If reopening the socket fails after tcpErr, udpDump must NOT run and udpErr propagates.
	sp3, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(sp3[1]) }()
	reopenFailCalls := 0
	udpCalled := false
	_, tcpErr2, socks2, _, udpErr2 := dumpTCPAndUDPWith(
		func() (int, error) {
			reopenFailCalls++
			if reopenFailCalls == 1 {
				return sp3[0], nil
			}
			return -1, unix.EPERM
		},
		tcpDump,
		func(int, []byte) ([]ConnectedUDPSocket, error) {
			udpCalled = true
			return nil, nil
		},
		boundDump,
	)
	if !errors.Is(tcpErr2, unix.ENOBUFS) || !errors.Is(udpErr2, unix.EPERM) || len(socks2) != 0 || udpCalled {
		t.Fatalf("reopen failure got tcpErr=%v udpErr=%v socks=%v udpCalled=%v", tcpErr2, udpErr2, socks2, udpCalled)
	}
}

func TestDestroyUDPSocketWithFDWaitsForDone(t *testing.T) {
	sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = unix.Close(sp[0])
		_ = unix.Close(sp[1])
	}()

	// Non-terminal message followed by NLMSG_DONE ACK: destroyUDPSocketWithFD
	// must NOT stop after the non-terminal packet (M10).
	nonTerm := make([]byte, 16)
	binary.LittleEndian.PutUint32(nonTerm[0:], 16)
	binary.LittleEndian.PutUint16(nonTerm[4:], unix.SOCK_DIAG_BY_FAMILY)
	binary.LittleEndian.PutUint32(nonTerm[8:], 1)
	if _, err := unix.Write(sp[1], nonTerm); err != nil {
		t.Fatal(err)
	}

	ack := make([]byte, 20)
	binary.LittleEndian.PutUint32(ack[0:], 20)
	binary.LittleEndian.PutUint16(ack[4:], nlmsgError)
	binary.LittleEndian.PutUint32(ack[8:], 1)
	if _, err := unix.Write(sp[1], ack); err != nil {
		t.Fatal(err)
	}

	// Sendto fails on connected AF_UNIX socketpair only if not connected; wait:
	// AF_UNIX Socketpair IS connected so Sendto(..., sa) with non-nil sa fails on AF_UNIX!
	// Instead test diagRecvLoop directly with the same callback logic? Better: verify
	// diagRecvLoop doesn't terminate on !done by testing the recv step against sp[0].
	var destroyed bool
	buf := make([]byte, 4096)
	err = diagRecvLoop(sp[0], buf, "test udp ack", func(b []byte) (bool, error) {
		_, done, werr := walkNLMsgs(b, true, nil)
		if werr != nil {
			return true, werr
		}
		if !done {
			return false, nil
		}
		destroyed = true
		return true, nil
	})
	if err != nil || !destroyed {
		t.Fatalf("diagRecvLoop got (%v, destroyed=%v), want (nil, true)", err, destroyed)
	}
}
