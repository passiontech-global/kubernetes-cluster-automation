//go:build linux

package netlinkx

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestParseSockstatV4(t *testing.T) {
	raw := `sockets: used 974
TCP: inuse 121 orphan 0 tw 121 alloc 668 mem 245
UDP: inuse 6 mem 1023
RAW: inuse 0
FRAG: inuse 0 memory 0
`
	s, err := parseSockstatV4(raw)
	if err != nil {
		t.Fatalf("parseSockstatV4: %v", err)
	}
	if s.SocketsUsed != 974 || s.TCP.Inuse != 121 || s.TCP.TimeWait != 121 ||
		s.TCP.Alloc != 668 || s.TCP.Mem != 245 || s.UDP.Inuse != 6 || s.UDP.Mem != 1023 {
		t.Fatalf("unexpected parse: %+v", s)
	}
}

func TestParseSockstatV6(t *testing.T) {
	raw := `TCP6: inuse 68
UDP6: inuse 3
RAW6: inuse 1
FRAG6: inuse 0 memory 0
`
	s, err := parseSockstatV6(raw)
	if err != nil {
		t.Fatalf("parseSockstatV6: %v", err)
	}
	if s.TCPInuse != 68 || s.UDPInuse != 3 || s.RawInuse != 1 {
		t.Fatalf("unexpected parse: %+v", s)
	}
}

// TestSockstatLive reads the test process's own /proc view —
// the file always exists on Linux and the test binary itself
// holds sockets, so the parse must produce sane aggregates.
func TestSockstatLive(t *testing.T) {
	v4, v6, err := Sockstat(os.Getpid()) // own ns is always stat-able
	if err != nil {
		t.Skipf("sockstat unavailable: %v", err)
	}
	if v4.SocketsUsed < 0 || v4.TCP.Inuse < 0 || v6.TCPInuse < 0 {
		t.Fatalf("negative counts: %+v %+v", v4, v6)
	}
}

// TestTCPTablesLive creates real TCP sockets in the current netns
// (a listener plus an established pair) and asserts the 1-pass diag
// census counts them — exercises the whole nlmsghdr/inet_diag_msg
// parse against the live kernel, not a fixture.
func TestTCPTablesLive(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback: %v", err)
	}
	defer ln.Close()

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Skipf("dial: %v", err)
	}
	defer conn.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	var srv net.Conn
	select {
	case srv = <-accepted:
		defer srv.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("accept timeout")
	}

	census, err := TCPTables(os.Getpid())
	if err != nil {
		t.Fatalf("TCPTables: %v", err)
	}
	// 1 = TCP_ESTABLISHED. The listener is LISTEN(10); the pair is
	// ESTABLISHED — assert at least the established count grew.
	if census.States[1] < 2 {
		t.Fatalf("expected >=2 ESTABLISHED sockets, got %v", census.States)
	}
	if census.States[10] < 1 {
		t.Fatalf("expected >=1 LISTEN socket, got %v", census.States)
	}
	// The established pair's remote endpoint (127.0.0.1:<port>) must
	// be in the per-tuple table and render through DiagEndpoint.
	found := false
	for key := range census.PerTuple {
		if end := DiagEndpoint(key); strings.HasPrefix(end, "127.0.0.1:") {
			found = true
		}
	}
	if !found {
		t.Fatalf("loopback endpoint missing from PerTuple: %v", census.PerTuple)
	}
}

// TestInNetNSRunsFN exercises both branches of the ns compare —
// same-netns dev box runs fn directly; a container hits the
// setns/restore path. Either way fn must execute exactly once.
func TestInNetNSRunsFN(t *testing.T) {
	ran := 0
	if err := InNetNS(os.Getpid(), func() error { ran++; return nil }); err != nil {
		t.Fatalf("InNetNS: %v", err)
	}
	if ran != 1 {
		t.Fatalf("fn ran %d times", ran)
	}
}

func TestParseDiagCensusMultiBatchAndMixedFamilies(t *testing.T) {
	mkV4 := func(ip [4]byte, port uint16, state uint8) []byte {
		m := inetDiagMsg(unix.AF_INET, state, 12345, port)
		copy(m[16+24:16+28], ip[:])
		return m
	}
	mkV6 := func(ip [16]byte, port uint16, state uint8) []byte {
		m := inetDiagMsg(unix.AF_INET6, state, 12345, port)
		copy(m[16+24:16+40], ip[:])
		return m
	}

	// Build an IPv6 address whose trailing 12 bytes + port are all 0, plus an
	// IPv4 address sharing the first 4 bytes + port 0: 6-byte vs 18-byte keys
	// must never collide.
	v4IP := [4]byte{10, 0, 0, 1}
	v6ZeroTail := [16]byte{10, 0, 0, 1}

	var trunc [16 + 10]byte
	binary.LittleEndian.PutUint32(trunc[0:4], uint32(len(trunc)))
	trunc[4] = 20 // non-DONE/ERROR type, short payload

	var batch1 []byte
	batch1 = append(batch1, mkV4(v4IP, 0, 1)...)
	batch1 = append(batch1, mkV6(v6ZeroTail, 0, 1)...)
	batch1 = append(batch1, trunc[:]...)

	var batch2 []byte
	batch2 = append(batch2, mkV4(v4IP, 0, 1)...)
	batch2 = append(batch2, mkV4([4]byte{192, 168, 1, 2}, 443, 2)...)
	batch2 = append(batch2, mkV6(v6ZeroTail, 0, 1)...)

	out := TCPCensus{States: map[uint8]int{}, PerTuple: map[string]int{}}
	done1, err := parseDiagCensus(batch1, &out)
	if err != nil || done1 {
		t.Fatalf("batch1=(%v,%v) want (false,nil)", done1, err)
	}
	done2, err := parseDiagCensus(batch2, &out)
	if err != nil || done2 {
		t.Fatalf("batch2=(%v,%v) want (false,nil)", done2, err)
	}

	if out.States[1] != 4 || out.States[2] != 1 {
		t.Fatalf("States=%v want {1:4, 2:1}", out.States)
	}
	if len(out.PerTuple) != 3 {
		t.Fatalf("PerTuple len=%d (%v) want 3 distinct endpoints", len(out.PerTuple), out.PerTuple)
	}

	gotEndpoints := map[string]int{}
	for k, n := range out.PerTuple {
		gotEndpoints[DiagEndpoint(k)] += n
	}
	if gotEndpoints["10.0.0.1:0"] != 2 {
		t.Fatalf("v4 10.0.0.1:0 count=%d want 2", gotEndpoints["10.0.0.1:0"])
	}
	if gotEndpoints["[a00:1::]:0"] != 2 {
		t.Fatalf("v6 [a00:1::]:0 count=%d want 2 (endpoints=%v)", gotEndpoints["[a00:1::]:0"], gotEndpoints)
	}
	if gotEndpoints["192.168.1.2:443"] != 1 {
		t.Fatalf("v4 192.168.1.2:443 count=%d want 1", gotEndpoints["192.168.1.2:443"])
	}
}

func TestRouteGetViaAndFlushNeighbors(t *testing.T) {
	pid := os.Getpid()
	if gw, err := RouteGetVia(pid, net.ParseIP("127.0.0.1"), 0); err != nil || gw != nil {
		t.Fatalf("RouteGetVia(127.0.0.1) = (%v, %v), want (nil, nil)", gw, err)
	}
	if _, err := RouteGetVia(pid, nil, 0); err == nil {
		t.Fatal("RouteGetVia(nil) expected error")
	}
	if _, err := FlushNeighbors(pid, false, "bogus"); err == nil {
		t.Fatal("FlushNeighbors(bogus) expected error")
	}
	for state, wantBit := range map[string]int{
		"failed":    netlink.NUD_FAILED,
		"stale":     netlink.NUD_STALE,
		"reachable": netlink.NUD_REACHABLE,
	} {
		if got, ok := nudStateBit(state); !ok || got != wantBit {
			t.Fatalf("nudStateBit(%q) = (%#x, %v), want (%#x, true)", state, got, ok, wantBit)
		}
	}
	// Non-root test runners cannot delete live host ARP entries if a
	// NUD_FAILED entry currently exists; EPERM proves the netlink
	// NeighList+NeighDel path ran without forking `ip`.
	if _, err := FlushNeighbors(pid, false, "failed"); err != nil && !errors.Is(err, unix.EPERM) {
		t.Fatalf("FlushNeighbors(failed): unexpected err = %v", err)
	}
}

func TestThreadSelfNetNSAndConcurrentSameNetNS(t *testing.T) {
	// Verify thread-self netns helpers work and concurrent SameNetNS + InNetNS
	// calls succeed without locking the test goroutine OS thread (H1).
	st, err := statThreadSelfNetNS()
	if err != nil || st == nil {
		t.Fatalf("statThreadSelfNetNS = (%v, %v)", st, err)
	}
	f, err := openThreadSelfNetNS()
	if err != nil {
		t.Fatalf("openThreadSelfNetNS: %v", err)
	}
	_ = f.Close()

	pid := os.Getpid()
	errs := make(chan error, 16)
	for range 8 {
		go func() {
			same, err := SameNetNS(pid)
			if err != nil {
				errs <- err
				return
			}
			if !same {
				errs <- errors.New("SameNetNS(self) = false")
				return
			}
			errs <- InNetNS(pid, func() error { return nil })
		}()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent netns call failed: %v", err)
		}
	}
}

func TestParseDiagCensusWithRangeFiltersInboundAndListenPorts(t *testing.T) {
	mkV4 := func(ip [4]byte, sport, dport uint16, state uint8) []byte {
		m := inetDiagMsg(unix.AF_INET, state, sport, dport)
		copy(m[16+24:16+28], ip[:])
		return m
	}

	var batch []byte
	// Listen on 443 and 40000 (inside ephemeral range).
	batch = append(batch, mkV4([4]byte{0, 0, 0, 0}, 443, 0, tcpStateListen)...)
	batch = append(batch, mkV4([4]byte{0, 0, 0, 0}, 40000, 0, tcpStateListen)...)
	// 5 inbound connections on sport=443 -> must be excluded from OutboundPerTuple.
	for i := range 5 {
		batch = append(batch, mkV4([4]byte{10, 0, 0, 1}, 443, uint16(50000+i), tcpStateEstablished)...)
	}
	// 2 inbound connections on sport=40000 (a LISTEN port inside [32768, 60999]) -> excluded.
	batch = append(batch, mkV4([4]byte{10, 0, 0, 2}, 40000, 51000, tcpStateEstablished)...)
	batch = append(batch, mkV4([4]byte{10, 0, 0, 2}, 40000, 51000, tcpStateEstablished)...)
	// 3 outbound connections with ephemeral sport=45000..45002 to 10.0.0.9:8080 -> included.
	for i := range 3 {
		batch = append(batch, mkV4([4]byte{10, 0, 0, 9}, uint16(45000+i), 8080, tcpStateEstablished)...)
	}

	out := TCPCensus{
		States:           map[uint8]int{},
		PerTuple:         map[string]int{},
		ListenPorts:      map[uint16]bool{},
		OutboundPerTuple: map[string]int{},
	}
	if _, err := parseDiagCensusWithRange(batch, &out, 32768, 60999); err != nil {
		t.Fatalf("parseDiagCensusWithRange: %v", err)
	}
	if !out.ListenPorts[443] || !out.ListenPorts[40000] {
		t.Fatalf("ListenPorts=%v want 443 and 40000 populated from 0xFFF dump", out.ListenPorts)
	}
	if len(out.OutboundPerTuple) != 1 {
		t.Fatalf("OutboundPerTuple len = %d (%v), want 1 (only outbound 10.0.0.9:8080)", len(out.OutboundPerTuple), out.OutboundPerTuple)
	}
	for k, n := range out.OutboundPerTuple {
		if ep := DiagEndpoint(k); ep != "10.0.0.9:8080" || n != 3 {
			t.Fatalf("OutboundPerTuple[%q]=%d, want 10.0.0.9:8080=3", ep, n)
		}
	}
}

func TestDiagCensusAccDelayedListenAcrossBatches(t *testing.T) {
	mkV4 := func(ip [4]byte, sport, dport uint16, state uint8) []byte {
		m := inetDiagMsg(unix.AF_INET, state, sport, dport)
		copy(m[16+24:16+28], ip[:])
		return m
	}
	mkV6 := func(ip [16]byte, sport, dport uint16, state uint8) []byte {
		m := inetDiagMsg(unix.AF_INET6, state, sport, dport)
		copy(m[16+24:16+40], ip[:])
		return m
	}

	var batch1, batch2 []byte
	// Batch 1 (IPv4): ESTABLISHED connections with sport 40000 and 45000 hitting the SAME dst.
	batch1 = append(batch1, mkV4([4]byte{10, 0, 0, 9}, 40000, 8080, tcpStateEstablished)...)
	batch1 = append(batch1, mkV4([4]byte{10, 0, 0, 9}, 45000, 8080, tcpStateEstablished)...)
	// Batch 2 (IPv6, arrived later): LISTEN socket on port 40000.
	batch2 = append(batch2, mkV6([16]byte{}, 40000, 0, tcpStateListen)...)

	var out TCPCensus
	acc := newDiagCensusAcc(&out, 32768, 60999)
	if _, err := acc.parseBatch(batch1); err != nil {
		t.Fatalf("batch1: %v", err)
	}
	if _, err := acc.parseBatch(batch2); err != nil {
		t.Fatalf("batch2: %v", err)
	}
	acc.flush()

	if !out.ListenPorts[40000] {
		t.Fatalf("ListenPorts=%v missing 40000", out.ListenPorts)
	}
	if len(out.OutboundPerTuple) != 1 {
		t.Fatalf("OutboundPerTuple=%v want 1 entry", out.OutboundPerTuple)
	}
	for k, n := range out.OutboundPerTuple {
		if ep := DiagEndpoint(k); ep != "10.0.0.9:8080" || n != 1 {
			t.Fatalf("OutboundPerTuple[%q]=%d, want 10.0.0.9:8080=1 (sport 40000 must be filtered post-dump)", ep, n)
		}
	}
}

func TestSameNetNS1CacheRetriesErrorsAndCachesSuccess(t *testing.T) {
	var c sameNetNS1Cache
	calls := 0
	if _, err := c.get(func() (bool, error) {
		calls++
		return false, unix.EMFILE
	}); !errors.Is(err, unix.EMFILE) {
		t.Fatalf("first probe err = %v, want EMFILE", err)
	}
	got, err := c.get(func() (bool, error) {
		calls++
		return true, nil
	})
	if err != nil || !got || calls != 2 {
		t.Fatalf("second probe = (%v, %v, calls=%d), want (true, nil, 2)", got, err, calls)
	}
	got, err = c.get(func() (bool, error) {
		calls++
		return false, errors.New("should not re-probe")
	})
	if err != nil || !got || calls != 2 {
		t.Fatalf("cached probe = (%v, %v, calls=%d), want (true, nil, 2)", got, err, calls)
	}
}

func TestRetryDumpInterruptedAndWalkNLMsgsIntr(t *testing.T) {
	attempts := 0
	val, err := retryDumpInterrupted(func() (int, error) {
		attempts++
		if attempts < 3 {
			return 0, netlink.ErrDumpInterrupted
		}
		return 42, nil
	})
	if err != nil || val != 42 || attempts != 3 {
		t.Fatalf("retryDumpInterrupted = (%d, %v, attempts=%d), want (42, nil, 3)", val, err, attempts)
	}

	attempts = 0
	_, err = retryDumpInterrupted(func() (int, error) {
		attempts++
		return 0, netlink.ErrDumpInterrupted
	})
	if !errors.Is(err, netlink.ErrDumpInterrupted) || attempts != maxDumpInterruptedAttempts {
		t.Fatalf("exhausted retryDumpInterrupted = (%v, attempts=%d), want (ErrDumpInterrupted, %d)", err, attempts, maxDumpInterruptedAttempts)
	}

	// Synthetic NLM_F_DUMP_INTR packet must surface netlink.ErrDumpInterrupted.
	msg := inetDiagMsg(unix.AF_INET, tcpStateListen, 8080, 0)
	binary.LittleEndian.PutUint16(msg[6:8], unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR)
	var out TCPCensus
	if _, perr := parseDiagCensus(msg, &out); !errors.Is(perr, netlink.ErrDumpInterrupted) {
		t.Fatalf("parseDiagCensus(NLM_F_DUMP_INTR) = %v, want ErrDumpInterrupted", perr)
	}

	// withSockDiagRetry must close interrupted fd, reopen, and succeed on retry.
	var opened, closed []int
	var cleanupW []int
	t.Cleanup(func() {
		for _, fd := range cleanupW {
			_ = unix.Close(fd)
		}
	})
	openSock := func() (int, error) {
		var p [2]int
		if err := unix.Pipe(p[:]); err != nil {
			return -1, err
		}
		opened = append(opened, p[0])
		cleanupW = append(cleanupW, p[1])
		return p[0], nil
	}
	tryCount := 0
	err = withSockDiagRetry(openSock, func(fd int, _ []byte) error {
		tryCount++
		if tryCount == 1 {
			closed = append(closed, fd)
			return netlink.ErrDumpInterrupted
		}
		return nil
	})
	if err != nil || tryCount != 2 || len(opened) != 2 {
		t.Fatalf("withSockDiagRetry = (%v, tries=%d, opened=%d), want (nil, 2, 2)", err, tryCount, len(opened))
	}
	if _, ferr := unix.FcntlInt(uintptr(closed[0]), unix.F_GETFD, 0); !errors.Is(ferr, unix.EBADF) {
		t.Fatalf("interrupted fd %d was not closed before retry", closed[0])
	}
}
