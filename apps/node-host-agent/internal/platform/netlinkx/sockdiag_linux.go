//go:build linux

// sockdiag_linux.go — the NETLINK_SOCK_DIAG half: the 1-pass TCP
// census (TCPTables — per-state histogram + per-tuple hot-spot
// table) and the SOCK_DESTROY helpers.
// Both run for pid's netns through the InNetNS setns scope.
// Split out of sockstat_linux.go so each file stays under the
// ~500-LOC bar; the cheap /proc sockstat{,6} aggregate reader
// stays there.
package netlinkx

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// --- NETLINK_SOCK_DIAG TCP census: the one binary read --------------------
//
// inet_diag_req_v2 (64 bytes) / inet_diag_msg (72 bytes) wire
// layouts, linux/include/uapi/linux/inet_diag.h. Each dump reply
// message already carries everything the per-cycle connection-table
// evidence needs — idiag_state at byte offset 1 (the per-state
// histogram) and the idiag_sockid's daddr/dport (the per-tuple
// hot-spot table) — so ONE session serving the AF_INET + AF_INET6
// dumps replaces the old two-socket-per-family histogram AND the
// /proc/net/tcp{,6} text scan that fed CLOSE_WAIT + the hot tuples.

const (
	nlmsgDone  = 3  // NLMSG_DONE
	nlmsgError = 2  // NLMSG_ERROR
	diagReqV2  = 64 // sizeof(struct inet_diag_req_v2)
	diagMsg    = 72 // sizeof(struct inet_diag_msg)
)

// diagBufPool recycles the 64 KiB receive buffer across cycles —
// the dump reply batches churn megabytes per scrape on a busy node,
// and a fresh 1<<16 allocation per family per cycle is pure GC load.
var diagBufPool = sync.Pool{
	New: func() any { b := make([]byte, 1<<16); return &b },
}

// TCPTables is the 1-pass NETLINK_SOCK_DIAG census for pid's netns:
// one bound socket, both address families dumped through it (seq
// 10/11), every inet_diag_msg folded once. Runs inside InNetNS so a
// non-hostNetwork pod sees the host table.
func TCPTables(pid int) (TCPCensus, error) {
	var c TCPCensus
	err := InNetNS(pid, func() error { return tcpCensusDump(&c) })
	return c, err
}

// TCPTablesWithPortRange runs the TCP census inside pid's netns while also
// populating ListenPorts and OutboundPerTuple (non-LISTEN sockets whose local
// sport lies within [loPort, hiPort] and is not a listening port).
func TCPTablesWithPortRange(pid int, loPort, hiPort uint16) (TCPCensus, error) {
	var c TCPCensus
	err := InNetNS(pid, func() error {
		return withSockDiagRetry(diagSock, func(fd int, buf []byte) error {
			return tcpCensusDumpWithRange(fd, buf, &c, loPort, hiPort)
		})
	})
	return c, err
}

// withSockDiagRetry opens one sock_diag socket and retries fn up to
// maxDumpInterruptedAttempts when the kernel signals NLM_F_DUMP_INTR
// (netlink.ErrDumpInterrupted), closing and reopening the socket before each
// retry so unread interrupted dump packets cannot leak into the next attempt.
func withSockDiagRetry(openSock func() (int, error), fn func(fd int, buf []byte) error) error {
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

	for attempt := range maxDumpInterruptedAttempts {
		err := fn(fd, buf)
		if err == nil {
			return nil
		}
		if !errors.Is(err, netlink.ErrDumpInterrupted) || attempt+1 >= maxDumpInterruptedAttempts {
			return err
		}
		_ = unix.Close(fd)
		fd = -1
		fd, err = openSock()
		if err != nil {
			fd = -1
			return err
		}
	}
	return nil
}

// tcpCensusDump sends the AF_INET + AF_INET6 SOCK_DIAG_BY_FAMILY
// dumps over ONE socket and folds the replies until each family's
// NLMSG_DONE arrives. Netlink serializes NLM_F_DUMP requests per
// socket — a second dump sent while the first still streams answers
// EBUSY — so the two families drain sequentially; the merge still
// saves one full socket+bind+rcvtimeo setup per cycle. A failed dump
// leaves out zeroed — the caller treats an error as "inconclusive,
// emit nothing".
func diagRecvLoop(fd int, buf []byte, op string, onBatch func([]byte) (bool, error)) error {
	for {
		n, _, rerr := unix.Recvfrom(fd, buf, 0)
		if errors.Is(rerr, unix.EINTR) {
			continue // signal interruption is not a dump failure
		}
		if rerr != nil {
			return fmt.Errorf("%s: %w", op, rerr)
		}
		done, err := onBatch(buf[:n])
		if err != nil {
			return err
		}
		if done {
			return nil
		}
	}
}

// tcpCensusDump opens one NETLINK_SOCK_DIAG socket and dumps AF_INET
// + AF_INET6 TCP tables into out. Pre-sized out + pooled 64 KiB recv
// buffer keep per-cycle allocations to the map growth alone.
func tcpCensusDump(out *TCPCensus) error {
	return withSockDiagRetry(diagSock, func(fd int, buf []byte) error {
		return tcpCensusDumpWithFD(fd, buf, out)
	})
}

func tcpCensusDumpWithFD(fd int, buf []byte, out *TCPCensus) error {
	return tcpCensusDumpWithRange(fd, buf, out, 0, 0)
}

func tcpCensusDumpWithRange(fd int, buf []byte, out *TCPCensus, loPort, hiPort uint16) error {
	*out = TCPCensus{
		States:   map[uint8]int{},
		PerTuple: map[string]int{},
	}
	acc := newDiagCensusAcc(out, loPort, hiPort)
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}

	// Single 0xFFF pass for AF_INET + AF_INET6 collects ListenPorts inline
	// and buffers [loPort, hiPort] outbound candidates until both families'
	// dumps complete so out.OutboundPerTuple sees the full ListenPorts set.
	seq := uint32(9)
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		seq++
		dumpSeq := seq
		if err := diagSendto(fd, diagRequest(dumpSeq, family, 0xFFF, nil,
			unix.SOCK_DIAG_BY_FAMILY, unix.NLM_F_REQUEST|unix.NLM_F_DUMP),
			0, sa); err != nil {
			return fmt.Errorf("sock_diag send %d: %w", family, err)
		}
		if err := diagRecvLoop(fd, buf, fmt.Sprintf("sock_diag recv %d", family), func(b []byte) (bool, error) {
			return acc.parseBatchWithSeq(b, dumpSeq)
		}); err != nil {
			if family == unix.AF_INET6 && noInet6Family(err) {
				continue // kernel has no IPv6 — not an error
			}
			return err
		}
	}
	acc.flush()
	return nil
}

// noInet6Family reports whether err is the kernel's "no such
// protocol family" answer for an AF_INET6 dump — ipv6.disable=1 /
// a kernel without IPv6 returns EAFNOSUPPORT (older kernels
// EOPNOTSUPP, containers EINVAL-adjacent ENOENT variants). The
// AF_INET half already succeeded; the census just has no v6 rows.
func noInet6Family(err error) bool {
	return errors.Is(err, unix.EAFNOSUPPORT) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENOENT)
}

// parseDiagCensus folds every inet_diag_msg in one recv batch into
// out — idiag_state into States, the sockid daddr+dport into
// PerTuple — and returns the nlmsg seq of the terminating
// NLMSG_DONE/NLMSG_ERROR (0 when the batch was mid-dump).
// NLMSG_ERROR payloads carry a negative errno — a positive/zero
// error is an ACK and ends the dump silently (kernel sent nothing
// more).
// walkNLMsgs iterates 4-byte-aligned netlink messages in buf, handling
// NLMSG_DONE and NLMSG_ERROR (returning non-nil error on negative errno,
// or seq + done=true on ACK/DONE) and passing data payloads to onPayload.
// When expectedSeq != 0, messages whose nlmsg_seq mismatches are rejected.
func walkNLMsgs(buf []byte, expectedSeq uint32, destroyCtx bool, onPayload func(payload []byte)) (seq uint32, done bool, err error) {
	for len(buf) >= 16 {
		length := int(binary.LittleEndian.Uint32(buf[0:4]))
		mtype := binary.LittleEndian.Uint16(buf[4:6])
		flags := binary.LittleEndian.Uint16(buf[6:8])
		msgSeq := binary.LittleEndian.Uint32(buf[8:12])
		if length < 16 || length > len(buf) {
			return 0, false, fmt.Errorf("sock_diag: bad nlmsg len %d", length)
		}
		if expectedSeq != 0 && msgSeq != expectedSeq {
			if destroyCtx {
				return 0, false, fmt.Errorf("sock_diag destroy: unexpected nlmsg seq %d (want %d)", msgSeq, expectedSeq)
			}
			return 0, false, fmt.Errorf("sock_diag: unexpected nlmsg seq %d (want %d)", msgSeq, expectedSeq)
		}
		if flags&unix.NLM_F_DUMP_INTR != 0 {
			if destroyCtx {
				return 0, false, fmt.Errorf("sock_diag destroy: %w", netlink.ErrDumpInterrupted)
			}
			return 0, false, fmt.Errorf("sock_diag: %w", netlink.ErrDumpInterrupted)
		}
		switch mtype {
		case nlmsgDone:
			return msgSeq, true, nil
		case nlmsgError:
			if length >= 20 {
				errno := int32(binary.LittleEndian.Uint32(buf[16:20]))
				if errno < 0 {
					if destroyCtx {
						return 0, false, fmt.Errorf("sock_diag destroy: %w", unix.Errno(-errno))
					}
					return 0, false, fmt.Errorf("sock_diag: %w", unix.Errno(-errno))
				}
			}
			return msgSeq, true, nil
		default:
			if onPayload != nil {
				onPayload(buf[16:length])
			}
		}
		// NLMSG_ALIGN(4): headers and payloads are 4-byte aligned.
		// A short tail batch can round the aligned length past the
		// buffer — clamp instead of trusting the kernel's padding.
		advance := (length + 3) &^ 3
		if advance > len(buf) {
			advance = len(buf)
		}
		buf = buf[advance:]
	}
	return 0, false, nil
}

type outboundKey4 struct {
	dst   [6]byte
	sport uint16
}

type outboundKey6 struct {
	dst   [18]byte
	sport uint16
}

type diagCensusAcc struct {
	out     *TCPCensus
	loPort  uint16
	hiPort  uint16
	track   bool
	counts4 map[[6]byte]int
	counts6 map[[18]byte]int
	out4    map[outboundKey4]int
	out6    map[outboundKey6]int
}

func newDiagCensusAcc(out *TCPCensus, loPort, hiPort uint16) *diagCensusAcc {
	if out.States == nil {
		out.States = map[uint8]int{}
	}
	if out.PerTuple == nil {
		out.PerTuple = map[string]int{}
	}
	track := loPort > 0 && hiPort >= loPort
	if track {
		if out.ListenPorts == nil {
			out.ListenPorts = map[uint16]bool{}
		}
		if out.OutboundPerTuple == nil {
			out.OutboundPerTuple = map[string]int{}
		}
	}
	return &diagCensusAcc{
		out:    out,
		loPort: loPort,
		hiPort: hiPort,
		track:  track,
	}
}

func (a *diagCensusAcc) parseBatch(buf []byte) (bool, error) {
	return a.parseBatchWithSeq(buf, 0)
}

func (a *diagCensusAcc) parseBatchWithSeq(buf []byte, expectedSeq uint32) (bool, error) {
	_, done, err := walkNLMsgs(buf, expectedSeq, false, func(payload []byte) {
		// inet_diag_msg: family@0, state@1, sockid@4 —
		// sport (BE) at sockid+0, dport (BE) at sockid+2, daddr at sockid+20 (4 bytes
		// for AF_INET, the full 16 for AF_INET6; the kernel
		// stores __be32s verbatim, so the bytes are already
		// network order).
		if len(payload) < diagMsg {
			return
		}
		state := payload[1]
		sport := binary.BigEndian.Uint16(payload[4:6])
		if a.track && state == tcpStateListen && sport != 0 {
			a.out.ListenPorts[sport] = true
		}
		trackCandidate := a.track && state != tcpStateListen &&
			sport >= a.loPort && sport <= a.hiPort
		switch payload[0] {
		case unix.AF_INET:
			a.out.States[state]++
			var kb [6]byte
			copy(kb[:4], payload[24:28])
			copy(kb[4:], payload[6:8])
			if a.counts4 == nil {
				a.counts4 = make(map[[6]byte]int, 32)
			}
			a.counts4[kb]++
			if trackCandidate {
				if a.out4 == nil {
					a.out4 = make(map[outboundKey4]int, 16)
				}
				a.out4[outboundKey4{dst: kb, sport: sport}]++
			}
		case unix.AF_INET6:
			a.out.States[state]++
			var kb [18]byte
			copy(kb[:16], payload[24:40])
			copy(kb[16:], payload[6:8])
			if a.counts6 == nil {
				a.counts6 = make(map[[18]byte]int, 16)
			}
			a.counts6[kb]++
			if trackCandidate {
				if a.out6 == nil {
					a.out6 = make(map[outboundKey6]int, 8)
				}
				a.out6[outboundKey6{dst: kb, sport: sport}]++
			}
		}
	})
	return done, err
}

func (a *diagCensusAcc) flush() {
	for k, n := range a.counts4 {
		a.out.PerTuple[string(k[:])] += n
	}
	for k, n := range a.counts6 {
		a.out.PerTuple[string(k[:])] += n
	}
	if !a.track {
		return
	}
	for k, n := range a.out4 {
		if !a.out.ListenPorts[k.sport] {
			a.out.OutboundPerTuple[string(k.dst[:])] += n
		}
	}
	for k, n := range a.out6 {
		if !a.out.ListenPorts[k.sport] {
			a.out.OutboundPerTuple[string(k.dst[:])] += n
		}
	}
}

func parseDiagCensus(buf []byte, out *TCPCensus) (bool, error) {
	return parseDiagCensusWithRange(buf, out, 0, 0)
}

func parseDiagCensusWithRange(buf []byte, out *TCPCensus, loPort, hiPort uint16) (bool, error) {
	acc := newDiagCensusAcc(out, loPort, hiPort)
	done, err := acc.parseBatch(buf)
	acc.flush()
	return done, err
}

// DiagEndpoint renders a census PerTuple key (raw daddr bytes +
// big-endian dport) as "a.b.c.d:port" / "[v6]:port" — byte-for-byte
// the string the old /proc/net/tcp rem_address column decode
// produced (hexSockAddr): the 4-byte path reverses nothing because
// idiag_dst already carries network order, and net.IP's 16-byte
// String() applies the same v4-mapped unpadding the /proc word
// unshuffle fed. A malformed key stays raw — never a fabricated
// endpoint.
func DiagEndpoint(key string) string {
	port := 0
	switch len(key) {
	case 6:
		port = int(binary.BigEndian.Uint16([]byte(key[4:6])))
		return net.IP(key[:4]).String() + ":" + strconv.Itoa(port)
	case 18:
		port = int(binary.BigEndian.Uint16([]byte(key[16:18])))
		// net.IP.String's v4-mapped unpadding is the pinned output
		// contract here (filefd sockstat consumers match the bare
		// quad inside brackets) — v6String's preserved ::ffff:
		// prefix is only for parseListenAddrs, whose output feeds
		// address parsing that needs the real family marker.
		return "[" + net.IP(key[:16]).String() + "]:" + strconv.Itoa(port)
	}
	return key
}

// v6String renders a 16-byte IPv6 endpoint preserving the v4-mapped
// prefix — net.IP.String unmaps ::ffff:a.b.c.d to the bare dotted
// quad, which inside "[...]" brackets produces the malformed
// "[127.0.0.53]:53" instead of "[::ffff:127.0.0.53]:53". To4 on a
// 16-byte IP is non-nil exactly for the mapped form, so the check
// doubles as the discriminator.
func v6String(b []byte) string {
	if ip4 := net.IP(b).To4(); ip4 != nil {
		return "::ffff:" + ip4.String()
	}
	return net.IP(b).String()
}

// diagSendto wraps unix.Sendto with EINTR retry so signal delivery during a
// blocking netlink send does not abort a dump or destroy sequence.
func diagSendto(fd int, p []byte, flags int, to unix.Sockaddr) error {
	return retryEINTR(func() error {
		return unix.Sendto(fd, p, flags, to)
	})
}

func retryEINTR(fn func() error) error {
	for {
		err := fn()
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// diagSock opens a bound NETLINK_SOCK_DIAG socket with 5s send and receive
// timeouts so neither sendto nor recvfrom can block indefinitely.
func diagSock() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return -1, fmt.Errorf("sock_diag socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("sock_diag bind: %w", err)
	}
	tv := unix.NsecToTimeval(5 * time.Second.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("sock_diag sndtimeo: %w", err)
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("sock_diag rcvtimeo: %w", err)
	}
	return fd, nil
}

// diagRequest builds the nlmsghdr+inet_diag_req_v2 dump/destroy
// payload shared by both phases: 16-byte header + 64-byte request.
// msgType selects the operation — SOCK_DIAG_BY_FAMILY for dumps,
// SOCK_DESTROY for kills; flags carry NLM_F_DUMP on dumps (a bare
// request is a single-socket lookup by sockid, which answers
// ENOENT for an all-zero id) and NLM_F_ACK on destroys.
func diagRequest(seq uint32, family uint8, states uint32,
	id *[sockidLen]byte, msgType, flags uint16) []byte {
	return diagRequestProto(seq, family, unix.IPPROTO_TCP, states,
		id, msgType, flags)
}

func diagRequestProto(seq uint32, family uint8, proto uint8, states uint32,
	id *[sockidLen]byte, msgType, flags uint16) []byte {
	req := make([]byte, 16+diagReqV2)
	binary.LittleEndian.PutUint32(req[0:], uint32(16+diagReqV2)) // nlmsg_len
	binary.LittleEndian.PutUint16(req[4:], msgType)
	binary.LittleEndian.PutUint16(req[6:], flags)
	binary.LittleEndian.PutUint32(req[8:], seq)
	req[16] = family
	req[17] = proto
	binary.LittleEndian.PutUint32(req[20:], states) // idiag_states
	if id != nil {
		copy(req[24:24+sockidLen], id[:]) // idiag_sockid
	}
	return req
}
