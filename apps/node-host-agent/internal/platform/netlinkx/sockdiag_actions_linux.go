//go:build linux

// sockdiag_actions_linux.go — NETLINK_SOCK_DIAG destroy and listener-census
// operations (DestroyListenersOnPort, DestroyStuckSynSent, ListenAddrs) split
// out of sockdiag_linux.go.
package netlinkx

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"

	"golang.org/x/sys/unix"
)

// --- SOCK_DESTROY: the `ss -K` replacement --------------------
//
// inet_diag_req_v2 wire layout (linux/include/uapi/linux/
// inet_diag.h): sdiag_family/protocol/ext/pad (4) + idiag_states
// (4) + idiag_sockid (48) = 56, sent inside the 64-byte request
// buffer the dump path already uses. inet_diag_msg carries the same
// 48-byte sockid at payload offset 4; idiag_state sits at offset 1,
// idiag_sport (big-endian) at sockid+0 and idiag_dport (always 0
// for listeners) at sockid+2.

const (
	tcpStateSynSent   = 2  // TCP_SYN_SENT — the stuck-connect state P0.3 reaps
	tcpStateFinWait1  = 4  // TCP_FIN_WAIT1
	tcpStateFinWait2  = 5  // TCP_FIN_WAIT2
	tcpStateCloseWait = 8  // TCP_CLOSE_WAIT
	tcpStateLastAck   = 9  // TCP_LAST_ACK
	tcpStateListen    = 10 // TCP_LISTEN in include/net/tcp_states.h
	tcpStateClosing   = 11 // TCP_CLOSING
	sockidLen         = 48 // sizeof(struct inet_diag_sockid)

	// connectedTCPStateMask covers connected TCP socket states while
	// explicitly excluding TCP_LISTEN (which rejects SOCK_DESTROY with EOPNOTSUPP).
	connectedTCPStateMask = (1 << tcpStateEstablished) |
		(1 << tcpStateFinWait1) |
		(1 << tcpStateFinWait2) |
		(1 << tcpStateCloseWait) |
		(1 << tcpStateClosing) |
		(1 << tcpStateLastAck)
)

// sockMatch is one socket the destroy phase will kill: the address
// family, the idiag_retrans counter (SYN_SENT retransmit count —
// the wedge evidence), and the 48-byte idiag_sockid copied out of
// the dump.
type sockMatch struct {
	family  uint8
	retrans uint8
	id      [sockidLen]byte
}

// DestroyListenersOnPort kills every TCP LISTEN socket bound to
// port in pid's netns — the in-process `ss -K` listener helper.
// Note: Linux kernels reject SOCK_DESTROY on TCP_LISTEN sockets with
// EOPNOTSUPP; callers needing connected-socket teardown use
// DestroyConnectedBySport instead.
// Returns the number of sockets destroyed; a socket that vanished between
// dump and destroy is not an error (the kernel simply matches nothing).
func DestroyListenersOnPort(pid int, port uint16) (int, error) {
	var killed int
	err := InNetNS(pid, func() error {
		var err error
		killed, err = destroyListeners(port)
		return err
	})
	return killed, err
}

// DestroyConnectedBySport kills connected TCP sockets (ESTABLISHED,
// CLOSE_WAIT, FIN_WAIT1, FIN_WAIT2, CLOSING, LAST_ACK — explicitly excluding
// TCP_LISTEN) with source port sport in pid's netns, matching `ss -K sport = :<port>`.
func DestroyConnectedBySport(pid int, sport uint16) (int, error) {
	var killed int
	err := InNetNS(pid, func() error {
		var err error
		killed, err = destroyConnectedBySport(sport)
		return err
	})
	return killed, err
}

// DestroyStuckSynSent kills TCP sockets wedged in SYN_SENT in pid's
// netns — the ephemeral-port guard's half of P0.3. Only sockets
// whose idiag_retrans (byte offset 3 of inet_diag_msg) reaches
// minRetrans count as wedged: a fresh SYN_SENT is a normal
// in-flight connect the kernel's own retransmit timer will resolve,
// while retrans >= 4 means the peer is unreachable and the socket
// pins an ephemeral port for minutes. maxKills bounds the destroy
// storm per call. Same dump→sockid→SOCK_DESTROY sequence as
// destroyListeners, filtered to TCP_SYN_SENT on both families.
// Returns the number of sockets destroyed.
func DestroyStuckSynSent(pid int, minRetrans uint8, maxKills int) (int, error) {
	var killed int
	err := InNetNS(pid, func() error {
		var err error
		killed, err = destroyByState(tcpStateSynSent, minRetrans, maxKills)
		return err
	})
	return killed, err
}

// destroyByState dumps the TCP table filtered to one idiag state
// and SOCK_DESTROYs every sockid it finds whose idiag_retrans
// reaches minRetrans — the generalized form of destroyListeners
// (which is the LISTEN special case with a port filter). Runs
// inside the caller's (already-scoped) netns.
func destroyByState(state uint8, minRetrans uint8,
	maxKills int) (int, error) {
	var matches []sockMatch
	stateMask := uint32(1) << state
	if err := withSockDiagRetry(diagSock, func(fd int, buf []byte) error {
		matches = matches[:0]
		sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
		seq := uint32(0)
		for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
			seq++
			dumpSeq := seq
			if err := unix.Sendto(fd, diagRequest(dumpSeq, family, stateMask, nil,
				unix.SOCK_DIAG_BY_FAMILY, unix.NLM_F_REQUEST|unix.NLM_F_DUMP),
				0, sa); err != nil {
				return fmt.Errorf("sock_diag send %d: %w", family, err)
			}
			if err := diagRecvLoop(fd, buf, fmt.Sprintf("sock_diag recv %d", family), func(b []byte) (bool, error) {
				return collectStateSocketsWithSeq(b, dumpSeq, family, state, &matches)
			}); err != nil {
				if family == unix.AF_INET6 && noInet6Family(err) {
					continue
				}
				return err
			}
		}
		return nil
	}); err != nil {
		return 0, err
	}

	// Only wedged sockets die: idiag_retrans >= minRetrans, capped
	// at maxKills per call so one cycle cannot storm the kernel.
	return destroyMatchedSockets(diagSock, wedgedSynSent(matches, minRetrans, maxKills))
}

func destroyMatchedSockets(openSock func() (int, error), targets []sockMatch) (int, error) {
	if len(targets) == 0 {
		return 0, nil
	}
	fd, err := openSock()
	if err != nil {
		return 0, err
	}
	defer func() {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}()
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	bufp := diagBufPool.Get().(*[]byte)
	defer diagBufPool.Put(bufp)
	buf := *bufp

	killed := 0
	var firstErr error
	for i, m := range targets {
		if fd < 0 {
			var oerr error
			fd, oerr = openSock()
			if oerr != nil {
				fd = -1
				if firstErr == nil {
					firstErr = oerr
				}
				return killed, firstErr
			}
		}
		seq := uint32(100 + i)
		req := diagRequest(seq, m.family, 0xFFF, &m.id,
			unix.SOCK_DESTROY, unix.NLM_F_REQUEST|unix.NLM_F_ACK)
		if serr := unix.Sendto(fd, req, 0, sa); serr != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("sock_diag destroy send: %w", serr)
			}
			_ = unix.Close(fd)
			fd = -1
			continue
		}
		var destroyed bool
		if rerr := diagRecvLoop(fd, buf, "sock_diag destroy recv", diagAckStepWithSeq(seq, &destroyed)); rerr != nil {
			if firstErr == nil {
				firstErr = rerr
			}
			_ = unix.Close(fd)
			fd = -1
			continue
		}
		if destroyed {
			killed++
		}
	}
	return killed, firstErr
}

// wedgedSynSent selects the sockids eligible for SOCK_DESTROY:
// idiag_retrans >= minRetrans (fresh in-flight connects stay
// alive — the kernel's own retransmit timer resolves them) and at
// most maxKills picks so one cycle cannot storm the kernel.
func wedgedSynSent(matches []sockMatch, minRetrans uint8,
	maxKills int) []sockMatch {
	var out []sockMatch
	for _, m := range matches {
		if m.retrans < minRetrans || len(out) >= maxKills {
			continue
		}
		out = append(out, m)
	}
	return out
}

// collectStateSockets folds one dump batch into matches — every
// socket whose idiag_state equals state (the kernel-side
// idiag_states filter already narrowed the reply, so this is a
// belt-and-suspenders recheck). done=true on NLMSG_DONE.
func collectStateSockets(buf []byte, family uint8, state uint8,
	matches *[]sockMatch) (bool, error) {
	return collectStateSocketsWithSeq(buf, 0, family, state, matches)
}

func collectStateSocketsWithSeq(buf []byte, expectedSeq uint32, family uint8, state uint8,
	matches *[]sockMatch) (bool, error) {
	_, done, err := walkNLMsgs(buf, expectedSeq, false, func(payload []byte) {
		if len(payload) < 4+sockidLen {
			return
		}
		if payload[0] == family && payload[1] == state {
			var m sockMatch
			m.family = payload[0]
			// idiag_retrans sits at inet_diag_msg offset 3 —
			// the SYN_SENT retransmit counter the wedge filter
			// keys on.
			m.retrans = payload[3]
			copy(m.id[:], payload[4:4+sockidLen])
			*matches = append(*matches, m)
		}
	})
	return done, err
}

// destroyListeners runs the dump+destroy sequence inside the
// caller's (already-scoped) netns.
func destroyListeners(port uint16) (int, error) {
	return destroyPortSockets(1<<tcpStateListen, func(b []byte, expectedSeq uint32, family uint8, matches *[]sockMatch) (bool, error) {
		return collectPortSocketsWithSeq(b, expectedSeq, family, 1<<tcpStateListen, port, matches)
	})
}

func destroyConnectedBySport(sport uint16) (int, error) {
	return destroyPortSockets(connectedTCPStateMask, func(b []byte, expectedSeq uint32, family uint8, matches *[]sockMatch) (bool, error) {
		return collectPortSocketsWithSeq(b, expectedSeq, family, connectedTCPStateMask, sport, matches)
	})
}

func destroyPortSockets(stateMask uint32, collect func([]byte, uint32, uint8, *[]sockMatch) (bool, error)) (int, error) {
	var matches []sockMatch
	if err := withSockDiagRetry(diagSock, func(fd int, buf []byte) error {
		matches = matches[:0]
		sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
		seq := uint32(0)
		for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
			seq++
			dumpSeq := seq
			if err := unix.Sendto(fd, diagRequest(dumpSeq, family, stateMask, nil,
				unix.SOCK_DIAG_BY_FAMILY, unix.NLM_F_REQUEST|unix.NLM_F_DUMP),
				0, sa); err != nil {
				return fmt.Errorf("sock_diag send %d: %w", family, err)
			}
			if err := diagRecvLoop(fd, buf, fmt.Sprintf("sock_diag recv %d", family), func(b []byte) (bool, error) {
				return collect(b, dumpSeq, family, &matches)
			}); err != nil {
				if family == unix.AF_INET6 && noInet6Family(err) {
					continue // kernel has no IPv6 — nothing v6 to kill
				}
				return err
			}
		}
		return nil
	}); err != nil {
		return 0, err
	}

	return destroyMatchedSockets(diagSock, matches)
}

// collectPortSockets folds one recv batch of the dump into matches
// for sockets whose idiag_state passes stateMask and idiag_sport equals port.
func collectPortSockets(buf []byte, family uint8, stateMask uint32, port uint16, matches *[]sockMatch) (bool, error) {
	return collectPortSocketsWithSeq(buf, 0, family, stateMask, port, matches)
}

func collectPortSocketsWithSeq(buf []byte, expectedSeq uint32, family uint8, stateMask uint32, port uint16, matches *[]sockMatch) (bool, error) {
	_, done, err := walkNLMsgs(buf, expectedSeq, false, func(payload []byte) {
		if len(payload) < 4+sockidLen {
			return
		}
		state := payload[1]
		if payload[0] == family && state < 32 && (stateMask&(1<<state)) != 0 &&
			binary.BigEndian.Uint16(payload[4:6]) == port {
			var m sockMatch
			m.family = payload[0]
			copy(m.id[:], payload[4:4+sockidLen])
			*matches = append(*matches, m)
		}
	})
	return done, err
}

// collectPortListeners folds one recv batch of the dump into
// matches — LISTEN-state TCP sockets whose idiag_sport equals port.
// Returns done=true on NLMSG_DONE (same contract as parseDiagMsgs).
func collectPortListeners(buf []byte, family uint8, port uint16, matches *[]sockMatch) (bool, error) {
	return collectPortSockets(buf, family, 1<<tcpStateListen, port, matches)
}

// collectPortConnected folds one recv batch of the dump into matches —
// connected TCP sockets (excluding TCP_LISTEN) whose idiag_sport equals sport.
func collectPortConnected(buf []byte, family uint8, sport uint16, matches *[]sockMatch) (bool, error) {
	return collectPortSockets(buf, family, connectedTCPStateMask, sport, matches)
}

// diagAckStep keeps seq-wildcard behavior for unit tests over raw byte fixtures.
func diagAckStep(destroyed *bool) func([]byte) (bool, error) {
	return diagAckStepWithSeq(0, destroyed)
}

// diagAckStepWithSeq builds a diagRecvLoop callback that verifies msgSeq == expectedSeq
// when expectedSeq != 0 and continues until NLMSG_ERROR (including ENOENT) or NLMSG_DONE.
func diagAckStepWithSeq(expectedSeq uint32, destroyed *bool) func([]byte) (bool, error) {
	return func(b []byte) (bool, error) {
		d, done, derr := parseDiagAckDoneWithSeq(b, expectedSeq)
		if derr != nil {
			return true, derr
		}
		if !done {
			return false, nil
		}
		*destroyed = d
		return true, nil
	}
}

// parseDiagAck reads one destroy-phase reply: NLMSG_ERROR with a
// negative errno is a real failure EXCEPT ENOENT — the kernel
// answers ENOENT for a sockid that no longer exists, which is
// idempotent (destroyed=false, err=nil) so callers do not count an
// already-vanished socket in killed++. Anything else (ACK, DONE)
// reports destroyed=done, err=nil.
func parseDiagAck(buf []byte) (destroyed bool, err error) {
	destroyed, _, err = parseDiagAckDoneWithSeq(buf, 0)
	return destroyed, err
}

func parseDiagAckDoneWithSeq(buf []byte, expectedSeq uint32) (destroyed bool, done bool, err error) {
	_, done, err = walkNLMsgs(buf, expectedSeq, true, nil)
	if errors.Is(err, unix.ENOENT) {
		return false, true, nil
	}
	if err != nil {
		return false, true, err
	}
	return done, done, nil
}

// --- listener census: the `ss -lntu` replacement --------------------------

// ListenAddrs is the in-process `ss -lntu` for checks that only
// need "is this endpoint bound here" — no ss binary, no fork.
func ListenAddrs(pid int) (map[string]struct{}, error) {
	out := map[string]struct{}{}
	err := InNetNS(pid, func() error { return listenAddrsDump(out) })
	return out, err
}

func listenAddrsDump(out map[string]struct{}) error {
	return withSockDiagRetry(diagSock, func(fd int, buf []byte) error {
		clear(out)
		sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
		seq := uint32(30)
		for _, spec := range []struct {
			family uint8
			proto  uint8
		}{
			{unix.AF_INET, unix.IPPROTO_TCP},
			{unix.AF_INET, unix.IPPROTO_UDP},
			{unix.AF_INET6, unix.IPPROTO_TCP},
			{unix.AF_INET6, unix.IPPROTO_UDP},
		} {
			seq++
			states := uint32(1) << tcpStateListen
			if spec.proto == unix.IPPROTO_UDP {
				states = uint32(0xFFF) &^ (uint32(1) << 1 /* TCP_ESTABLISHED */)
			}
			if err := unix.Sendto(fd, diagRequestProto(seq, spec.family,
				spec.proto, states, nil,
				unix.SOCK_DIAG_BY_FAMILY, unix.NLM_F_REQUEST|unix.NLM_F_DUMP),
				0, sa); err != nil {
				return fmt.Errorf("sock_diag send %d/%d: %w",
					spec.family, spec.proto, err)
			}
			dumpSeq := seq
			if err := diagRecvLoop(fd, buf,
				fmt.Sprintf("sock_diag recv %d/%d", spec.family, spec.proto),
				func(b []byte) (bool, error) {
					return parseListenAddrs(b, dumpSeq, spec.proto, out)
				}); err != nil {
				if spec.family == unix.AF_INET6 && noInet6Family(err) {
					continue // kernel has no IPv6 — not an error
				}
				return err
			}
		}
		return nil
	})
}

// parseListenAddrs folds one dump batch into out — TCP rows only
// in TCP_LISTEN, UDP rows any state with a bound local port —
// and returns the terminating dump seq like parseDiagCensus.
func parseListenAddrs(buf []byte, expectedSeq uint32, proto uint8,
	out map[string]struct{}) (bool, error) {
	_, done, err := walkNLMsgs(buf, expectedSeq, false, func(payload []byte) {
		if len(payload) < diagMsg {
			return
		}
		family := payload[0]
		if family != unix.AF_INET && family != unix.AF_INET6 {
			return
		}
		if proto == unix.IPPROTO_TCP && payload[1] != tcpStateListen {
			return
		}
		sport := binary.BigEndian.Uint16(payload[4:6])
		if sport == 0 {
			return
		}
		port := strconv.Itoa(int(sport))
		switch family {
		case unix.AF_INET:
			out[net.IP(payload[8:12]).String()+":"+port] = struct{}{}
		case unix.AF_INET6:
			out["["+v6String(payload[8:24])+"]:"+port] = struct{}{}
		}
	})
	return done, err
}
