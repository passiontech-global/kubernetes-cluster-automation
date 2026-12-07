//go:build linux

// sockstat_destroy_linux_test.go — binary wire-format pins for the
// SOCK_DESTROY kill path. The nlmsghdr/inet_diag_req_v2 fields and
// the inet_diag_sockid offsets carry no compiler-checked contract:
// a byte at the wrong offset reads as ENOENT (no dump flag), zero
// matches (sport read off the dport slot) or a silent no-kill
// (destroy sent on the wrong message type). The fixtures
// hand-assemble the kernel layouts from include/uapi/linux/
// {netlink,inet_diag}.h and assert the exact bytes.
package netlinkx

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDumpRequestWireFormat(t *testing.T) {
	req := diagRequest(7, unix.AF_INET6, 1<<tcpStateListen, nil,
		unix.SOCK_DIAG_BY_FAMILY, unix.NLM_F_REQUEST|unix.NLM_F_DUMP)

	if got := binary.LittleEndian.Uint32(req[0:4]); got != uint32(16+diagReqV2) {
		t.Fatalf("nlmsg_len=%d want %d", got, 16+diagReqV2)
	}
	if got := binary.LittleEndian.Uint16(req[4:6]); got != unix.SOCK_DIAG_BY_FAMILY {
		t.Fatalf("dump type=%d want SOCK_DIAG_BY_FAMILY(%d)", got, unix.SOCK_DIAG_BY_FAMILY)
	}
	// The NLM_F_DUMP flag is the whole dump: without it the kernel
	// reads the all-zero idiag_sockid as a single-socket lookup and
	// answers ENOENT.
	if got := binary.LittleEndian.Uint16(req[6:8]); got != unix.NLM_F_REQUEST|unix.NLM_F_DUMP {
		t.Fatalf("dump flags=%#x want REQUEST|DUMP", got)
	}
	if got := binary.LittleEndian.Uint32(req[8:12]); got != 7 {
		t.Fatalf("nlmsg_seq=%d want 7", got)
	}
	if req[16] != unix.AF_INET6 {
		t.Fatalf("sdiag_family=%d want AF_INET6", req[16])
	}
	if req[17] != unix.IPPROTO_TCP {
		t.Fatalf("sdiag_protocol=%d want IPPROTO_TCP(%d)", req[17], unix.IPPROTO_TCP)
	}
	// Kernel-side state filter: LISTEN only, not the 0xFFF
	// all-states mask.
	if got := binary.LittleEndian.Uint32(req[20:24]); got != 1<<tcpStateListen {
		t.Fatalf("idiag_states=%#x want 1<<TCP_LISTEN(%#x)", got, 1<<tcpStateListen)
	}
	// A dump carries no idiag_sockid — the 48-byte field stays zero.
	if !bytes.Equal(req[24:24+sockidLen], make([]byte, sockidLen)) {
		t.Fatal("idiag_sockid must be zeroed on a dump request")
	}
}

func TestDestroyRequestCarriesSockDestroy(t *testing.T) {
	var id [sockidLen]byte
	for i := range id {
		id[i] = byte(i)
	}
	req := diagRequest(101, unix.AF_INET, 0xFFF, &id,
		unix.SOCK_DESTROY, unix.NLM_F_REQUEST|unix.NLM_F_ACK)

	// SOCK_DESTROY (21), not SOCK_DIAG_BY_FAMILY (20): the destroy
	// operation lives on its own netlink message type — a type-20
	// request without NLM_F_DUMP is a lookup, never a kill.
	if got := binary.LittleEndian.Uint16(req[4:6]); got != unix.SOCK_DESTROY {
		t.Fatalf("destroy type=%d want SOCK_DESTROY(%d)", got, unix.SOCK_DESTROY)
	}
	if got := binary.LittleEndian.Uint16(req[6:8]); got != unix.NLM_F_REQUEST|unix.NLM_F_ACK {
		t.Fatalf("destroy flags=%#x want REQUEST|ACK", got)
	}
	if req[16] != unix.AF_INET {
		t.Fatalf("sdiag_family=%d want AF_INET", req[16])
	}
	if req[17] != unix.IPPROTO_TCP {
		t.Fatalf("sdiag_protocol=%d want IPPROTO_TCP(%d)", req[17], unix.IPPROTO_TCP)
	}
	if got := binary.LittleEndian.Uint32(req[20:24]); got != 0xFFF {
		t.Fatalf("idiag_states=%#x want 0xFFF (the sockid identifies the socket)", got)
	}
	if !bytes.Equal(req[24:24+sockidLen], id[:]) {
		t.Fatal("destroy request must carry the dumped sockid verbatim")
	}
}

// inetDiagMsg hand-assembles one inet_diag_msg reply (nlmsghdr +
// 72-byte body) for a socket in the given state — the exact layout
// collectPortSockets must parse: family@16, state@17,
// idiag_sockid@20 (sport big-endian at +0, dport at +2).
func inetDiagMsg(family uint8, state uint8, sport, dport uint16) []byte {
	msg := make([]byte, 16+diagMsg)
	binary.LittleEndian.PutUint32(msg[0:], uint32(len(msg)))
	binary.LittleEndian.PutUint16(msg[4:], unix.SOCK_DIAG_BY_FAMILY) // reply type
	msg[16] = family
	msg[17] = state
	sockid := msg[16+4:] // idiag_sockid
	binary.BigEndian.PutUint16(sockid[0:2], sport)
	binary.BigEndian.PutUint16(sockid[2:4], dport)
	return msg
}

func TestCollectPortListenersReadsSport(t *testing.T) {
	const port = 32001
	var matches []sockMatch

	// A real listener bound to port: sport=port, dport=0.
	done, err := collectPortSockets(
		inetDiagMsg(unix.AF_INET, tcpStateListen, port, 0),
		unix.AF_INET, 1<<tcpStateListen, port, &matches)
	if err != nil {
		t.Fatalf("collectPortSockets: %v", err)
	}
	if done {
		t.Fatal("a single-message batch must not report DONE")
	}
	if len(matches) != 1 {
		t.Fatalf("matches=%d want 1 — the port filter must read "+
			"idiag_sport (sockid+0), not idiag_dport (sockid+2, "+
			"always 0 for listeners)", len(matches))
	}
	if matches[0].family != unix.AF_INET {
		t.Fatalf("family=%d want AF_INET", matches[0].family)
	}

	// The dumped sockid must be copied verbatim for the destroy
	// request to identify the same socket.
	want := inetDiagMsg(unix.AF_INET, tcpStateListen, port, 0)[16+4 : 16+4+sockidLen]
	if !bytes.Equal(matches[0].id[:], want) {
		t.Fatal("sockid not copied verbatim from the dump reply")
	}

	// The historical bug: a socket whose DPORT slot carries the
	// target (sport=0) must NOT match.
	matches = nil
	done, err = collectPortSockets(
		inetDiagMsg(unix.AF_INET, tcpStateListen, 0, port),
		unix.AF_INET, 1<<tcpStateListen, port, &matches)
	if err != nil || done || len(matches) != 0 {
		t.Fatalf("dport-only socket matched: done=%v err=%v matches=%d",
			done, err, len(matches))
	}

	// Non-LISTEN states and other ports don't match either.
	for _, tc := range []struct {
		name         string
		state        uint8
		sport        uint16
		wantMatching bool
	}{
		{"established on port", 1 /* TCP_ESTABLISHED */, port, false},
		{"listen other port", tcpStateListen, port + 1, false},
	} {
		matches = nil
		_, _ = collectPortSockets(
			inetDiagMsg(unix.AF_INET, tc.state, tc.sport, 0),
			unix.AF_INET, 1<<tcpStateListen, port, &matches)
		if got := len(matches); (got == 1) != tc.wantMatching {
			t.Fatalf("%s: matches=%d wantMatching=%v", tc.name, got, tc.wantMatching)
		}
	}
}

func TestCollectPortListenersDoneAndError(t *testing.T) {
	// NLMSG_DONE ends the batch — the recv loop breaks on it.
	done := make([]byte, 16)
	binary.LittleEndian.PutUint32(done[0:], 16)
	binary.LittleEndian.PutUint16(done[4:], nlmsgDone)

	listener := inetDiagMsg(unix.AF_INET6, tcpStateListen, 9115, 0)
	var matches []sockMatch
	got, err := collectPortSockets(append(listener, done...),
		unix.AF_INET6, 1<<tcpStateListen, 9115, &matches)
	if err != nil {
		t.Fatalf("collectPortSockets: %v", err)
	}
	if !got || len(matches) != 1 {
		t.Fatalf("done=%v matches=%d want true/1", got, len(matches))
	}

	// NLMSG_ERROR with a negative errno surfaces the kernel error.
	nlerr := make([]byte, 20)
	binary.LittleEndian.PutUint32(nlerr[0:], 20)
	binary.LittleEndian.PutUint16(nlerr[4:], nlmsgError)
	errno := -int32(unix.ENOENT)
	binary.LittleEndian.PutUint32(nlerr[16:], uint32(errno))
	matches = nil
	if _, err := collectPortSockets(nlerr, unix.AF_INET, 1<<tcpStateListen, 9115, &matches); err == nil {
		t.Fatal("NLMSG_ERROR with negative errno must surface as an error")
	}

	// A zero/positive errno is an ACK: end silently, no error.
	binary.LittleEndian.PutUint32(nlerr[16:], 0)
	if got, err := collectPortSockets(nlerr, unix.AF_INET, 1<<tcpStateListen, 9115, &matches); err != nil || !got {
		t.Fatalf("ACK batch: done=%v err=%v want true/nil", got, err)
	}
}

// synSentMsg is inetDiagMsg plus the idiag_retrans byte (inet_diag_msg
// offset 3 = msg[19]) the SYN_SENT wedge filter keys on.
func synSentMsg(family uint8, retrans uint8, sport uint16) []byte {
	msg := inetDiagMsg(family, tcpStateSynSent, sport, 0)
	msg[19] = retrans
	return msg
}

func TestCollectStateSocketsReadsRetrans(t *testing.T) {
	var matches []sockMatch
	batch := append(
		append(synSentMsg(unix.AF_INET, 2, 40001),
			synSentMsg(unix.AF_INET, 7, 40002)...),
		synSentMsg(unix.AF_INET6, 9, 40003)...)
	done, err := collectStateSockets(batch, unix.AF_INET, tcpStateSynSent, &matches)
	if err != nil || done {
		t.Fatalf("collectStateSockets: done=%v err=%v", done, err)
	}
	// The family recheck: AF_INET filter collects only the two v4
	// sockets; the v6 message is skipped.
	if len(matches) != 2 || matches[0].retrans != 2 || matches[1].retrans != 7 {
		t.Fatalf("matches=%+v want two v4 sockets retrans 2/7",
			matches)
	}
	matches = nil
	if _, err := collectStateSockets(batch, unix.AF_INET6, tcpStateSynSent, &matches); err != nil {
		t.Fatalf("collectStateSockets v6: %v", err)
	}
	if len(matches) != 1 || matches[0].retrans != 9 {
		t.Fatalf("v6 matches=%+v want one socket retrans 9", matches)
	}
}

func TestWedgedSynSentFilterAndCap(t *testing.T) {
	var matches []sockMatch
	// 5 wedged (retrans 9) + 2 fresh (retrans 1) SYN_SENT sockets.
	batch := make([]byte, 0)
	for i := 0; i < 5; i++ {
		batch = append(batch, synSentMsg(unix.AF_INET, 9, uint16(41000+i))...)
	}
	for i := 0; i < 2; i++ {
		batch = append(batch, synSentMsg(unix.AF_INET, 1, uint16(42000+i))...)
	}
	if _, err := collectStateSockets(batch, unix.AF_INET, tcpStateSynSent, &matches); err != nil {
		t.Fatalf("collectStateSockets: %v", err)
	}
	if len(matches) != 7 {
		t.Fatalf("collected %d want 7", len(matches))
	}

	got := wedgedSynSent(matches, 4, 128)
	if len(got) != 5 {
		t.Fatalf("wedgedSynSent(minRetrans=4)=%d want 5 — fresh "+
			"in-flight SYN_SENT sockets must stay alive", len(got))
	}
	// minRetrans above every counter → nothing is wedged.
	if got := wedgedSynSent(matches, 10, 128); len(got) != 0 {
		t.Fatalf("wedgedSynSent(minRetrans=10)=%d want 0", len(got))
	}
	// maxKills bounds the per-cycle destroy storm.
	if got := wedgedSynSent(matches, 4, 2); len(got) != 2 {
		t.Fatalf("wedgedSynSent(maxKills=2)=%d want 2", len(got))
	}
	if got := wedgedSynSent(matches, 4, 0); len(got) != 0 {
		t.Fatalf("wedgedSynSent(maxKills=0)=%d want 0", len(got))
	}
}

func TestParseDiagAck(t *testing.T) {
	// Empty / trailing short bytes return (false, nil).
	if destroyed, err := parseDiagAck(nil); err != nil || destroyed {
		t.Fatalf("parseDiagAck(nil) = (%v, %v), want (false, nil)", destroyed, err)
	}

	// ACK (NLMSG_ERROR with errno=0) succeeds with destroyed=true.
	ack := make([]byte, 20)
	binary.LittleEndian.PutUint32(ack[0:], 20)
	binary.LittleEndian.PutUint16(ack[4:], nlmsgError)
	if destroyed, err := parseDiagAck(ack); err != nil || !destroyed {
		t.Fatalf("parseDiagAck(ACK) = (%v, %v), want (true, nil)", destroyed, err)
	}

	// NLMSG_DONE followed by ACK succeeds with destroyed=true.
	done := make([]byte, 16)
	binary.LittleEndian.PutUint32(done[0:], 16)
	binary.LittleEndian.PutUint16(done[4:], unix.NLMSG_DONE)
	if destroyed, err := parseDiagAck(slices.Concat(done, ack)); err != nil || !destroyed {
		t.Fatalf("parseDiagAck(DONE+ACK) = (%v, %v), want (true, nil)", destroyed, err)
	}

	// ENOENT means the socket already vanished -> idempotent (false, nil).
	enoent := make([]byte, 20)
	binary.LittleEndian.PutUint32(enoent[0:], 20)
	binary.LittleEndian.PutUint16(enoent[4:], nlmsgError)
	enoentErrno := -int32(unix.ENOENT)
	binary.LittleEndian.PutUint32(enoent[16:], uint32(enoentErrno))
	if destroyed, err := parseDiagAck(enoent); err != nil || destroyed {
		t.Fatalf("parseDiagAck(ENOENT) = (%v, %v), want (false, nil)", destroyed, err)
	}

	// Negative errno other than ENOENT surfaces as an error.
	nack := make([]byte, 20)
	binary.LittleEndian.PutUint32(nack[0:], 20)
	binary.LittleEndian.PutUint16(nack[4:], nlmsgError)
	errno := -int32(unix.EPERM)
	binary.LittleEndian.PutUint32(nack[16:], uint32(errno))
	if destroyed, err := parseDiagAck(nack); err == nil || destroyed {
		t.Fatalf("parseDiagAck(negative errno) = (%v, %v), want (false, error)", destroyed, err)
	}

	// Bad nlmsg length (<16 or >len(buf)) returns error.
	bad := make([]byte, 16)
	binary.LittleEndian.PutUint32(bad[0:], 8)
	if _, err := parseDiagAck(bad); err == nil {
		t.Fatal("parseDiagAck(len=8) = nil, want error")
	}
	binary.LittleEndian.PutUint32(bad[0:], 32)
	if _, err := parseDiagAck(bad); err == nil {
		t.Fatal("parseDiagAck(len>buf) = nil, want error")
	}
}

func TestDiagAckStepMultiPacket(t *testing.T) {
	// A non-terminal netlink message (neither NLMSG_ERROR nor NLMSG_DONE) must
	// keep diagRecvLoop running (done=false).
	nonTerm := make([]byte, 16)
	binary.LittleEndian.PutUint32(nonTerm[0:], 16)
	binary.LittleEndian.PutUint16(nonTerm[4:], unix.SOCK_DIAG_BY_FAMILY)

	var destroyed bool
	step := diagAckStep(&destroyed)
	if done, err := step(nonTerm); err != nil || done {
		t.Fatalf("step(non-terminal) = (%v, %v), want (false, nil)", done, err)
	}

	// Subsequent NLMSG_ERROR ACK completes the loop with destroyed=true.
	ack := make([]byte, 20)
	binary.LittleEndian.PutUint32(ack[0:], 20)
	binary.LittleEndian.PutUint16(ack[4:], nlmsgError)
	if done, err := step(ack); err != nil || !done || !destroyed {
		t.Fatalf("step(ACK) = (%v, %v, destroyed=%v), want (true, nil, true)", done, err, destroyed)
	}

	// Subsequent ENOENT completes the loop with destroyed=false.
	enoent := make([]byte, 20)
	binary.LittleEndian.PutUint32(enoent[0:], 20)
	binary.LittleEndian.PutUint16(enoent[4:], nlmsgError)
	enoentErrno := -int32(unix.ENOENT)
	binary.LittleEndian.PutUint32(enoent[16:], uint32(enoentErrno))
	destroyed = true
	if done, err := step(enoent); err != nil || !done || destroyed {
		t.Fatalf("step(ENOENT) = (%v, %v, destroyed=%v), want (true, nil, false)", done, err, destroyed)
	}
}

func TestCollectPortConnectedExcludesListen(t *testing.T) {
	const sport = 6443
	batch := make([]byte, 0)
	// TCP_LISTEN on sport 6443 must NEVER be matched (would return EOPNOTSUPP).
	batch = append(batch, inetDiagMsg(unix.AF_INET, tcpStateListen, sport, 0)...)
	// Connected states on sport 6443 must all be matched.
	connectedStates := []uint8{
		tcpStateEstablished,
		tcpStateCloseWait,
		tcpStateFinWait1,
		tcpStateFinWait2,
		tcpStateClosing,
		tcpStateLastAck,
	}
	for _, st := range connectedStates {
		batch = append(batch, inetDiagMsg(unix.AF_INET, st, sport, 50000)...)
	}
	// Connected socket on a different sport must be ignored.
	batch = append(batch, inetDiagMsg(unix.AF_INET, tcpStateEstablished, 443, 50001)...)
	// Connected socket where dport==6443 but sport!=6443 must be ignored.
	batch = append(batch, inetDiagMsg(unix.AF_INET, tcpStateEstablished, 51234, sport)...)

	doneMsg := make([]byte, 16)
	binary.LittleEndian.PutUint32(doneMsg[0:], 16)
	binary.LittleEndian.PutUint16(doneMsg[4:], nlmsgDone)
	batch = append(batch, doneMsg...)

	var matches []sockMatch
	done, err := collectPortConnected(batch, unix.AF_INET, sport, &matches)
	if err != nil || !done {
		t.Fatalf("collectPortConnected = (%v, %v), want (true, nil)", done, err)
	}
	if len(matches) != len(connectedStates) {
		t.Fatalf("matches = %d, want %d (must exclude TCP_LISTEN and other ports)",
			len(matches), len(connectedStates))
	}
}

func TestDestroyMatchedSocketsContinuesAndReopensFDOnError(t *testing.T) {
	// Target 1: open fails or sendto fails on AF_UNIX pipe (write on read-end EBADF),
	// Target 2: verifies destroyMatchedSockets continues to subsequent targets and reopens fd.
	var opened []int
	var closeWrite []int
	t.Cleanup(func() {
		for _, fd := range closeWrite {
			_ = unix.Close(fd)
		}
	})
	openSock := func() (int, error) {
		var p [2]int
		if err := unix.Pipe(p[:]); err != nil {
			return -1, err
		}
		opened = append(opened, p[0])
		closeWrite = append(closeWrite, p[1])
		return p[0], nil
	}
	targets := []sockMatch{
		{family: unix.AF_INET},
		{family: unix.AF_INET},
	}
	killed, err := destroyMatchedSockets(openSock, targets)
	if err == nil || killed != 0 {
		t.Fatalf("destroyMatchedSockets on pipe = (%d, %v), want (0, non-nil err)", killed, err)
	}
	// Both targets attempted -> 2 socket opens (reopened after first send error).
	if len(opened) != 2 {
		t.Fatalf("opened=%d sockets, want 2 (reopen after first target error)", len(opened))
	}
}
