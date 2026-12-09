//go:build linux

package netlinkx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

func TestParseConntrackNetlinkMsgFixtures(t *testing.T) {
	// Realistic kernel ctnetlink UDP DNAT ASSURED payload (including CTA_STATUS,
	// CTA_MARK, CTA_ID, CTA_ZONE, counters).
	udpDNATRaw := []byte{
		// nfgenmsg: AF_INET(2), NFNETLINK_V0(0), res_id=0
		2, 0, 0, 0,
		// CTA_TUPLE_ORIG (nested)
		52, 0, 1, 128,
		// CTA_TUPLE_IP (nested)
		20, 0, 1, 128,
		8, 0, 1, 0, 10, 244, 1, 5, // CTA_IP_V4_SRC 10.244.1.5
		8, 0, 2, 0, 10, 96, 0, 10, // CTA_IP_V4_DST 10.96.0.10
		// CTA_TUPLE_PROTO (nested)
		28, 0, 2, 128,
		5, 0, 1, 0, 17, 0, 0, 0, // CTA_PROTO_NUM = 17 (UDP)
		6, 0, 2, 0, 178, 110, 0, 0, // CTA_PROTO_SRC_PORT = 45678
		6, 0, 3, 0, 0, 53, 0, 0, // CTA_PROTO_DST_PORT = 53
		// CTA_TUPLE_REPLY (nested)
		52, 0, 2, 128,
		// CTA_TUPLE_IP (nested)
		20, 0, 1, 128,
		8, 0, 1, 0, 10, 244, 1, 20, // CTA_IP_V4_SRC 10.244.1.20 (DNAT backend)
		8, 0, 2, 0, 10, 244, 1, 5, // CTA_IP_V4_DST 10.244.1.5
		// CTA_TUPLE_PROTO (nested)
		28, 0, 2, 128,
		5, 0, 1, 0, 17, 0, 0, 0,
		6, 0, 2, 0, 0, 53, 0, 0,
		6, 0, 3, 0, 178, 110, 0, 0,
		// CTA_STATUS = IPS_CONFIRMED(8)|IPS_SEEN_REPLY(2)|IPS_ASSURED(4)|IPS_DST_NAT(32) = 0x2e
		8, 0, 3, 0, 0, 0, 0, 0x2e,
		// CTA_MARK = 5
		8, 0, 8, 0, 0, 0, 0, 5,
		// CTA_ID = 0x51acfd97
		8, 0, 12, 0, 0x51, 0xac, 0xfd, 0x97,
		// CTA_ZONE = 100
		6, 0, 18, 0, 0, 100, 0, 0,
		// CTA_TIMEOUT = 115
		8, 0, 7, 0, 0, 0, 0, 115,
	}

	flow, err := ParseConntrackNetlinkMsg(udpDNATRaw)
	if err != nil {
		t.Fatalf("ParseConntrackNetlinkMsg(udpDNAT): %v", err)
	}
	if flow.FamilyType != unix.AF_INET || flow.Forward.Protocol != unix.IPPROTO_UDP {
		t.Fatalf("family/proto = %d/%d", flow.FamilyType, flow.Forward.Protocol)
	}
	if !flow.Forward.SrcIP.Equal(net.IPv4(10, 244, 1, 5)) ||
		!flow.Forward.DstIP.Equal(net.IPv4(10, 96, 0, 10)) ||
		flow.Forward.SrcPort != 45678 || flow.Forward.DstPort != 53 {
		t.Fatalf("unexpected forward tuple: %+v", flow.Forward)
	}
	if !flow.Reverse.SrcIP.Equal(net.IPv4(10, 244, 1, 20)) ||
		!flow.Reverse.DstIP.Equal(net.IPv4(10, 244, 1, 5)) ||
		flow.Reverse.SrcPort != 53 || flow.Reverse.DstPort != 45678 {
		t.Fatalf("unexpected reverse tuple: %+v", flow.Reverse)
	}
	if flow.Status != 0x2e || flow.IsUnreplied() || !flow.IsAssured() || !flow.HasSeenReply() {
		t.Fatalf("status=%#x unreplied=%v assured=%v seenReply=%v",
			flow.Status, flow.IsUnreplied(), flow.IsAssured(), flow.HasSeenReply())
	}
	if flow.Mark != 5 || flow.ID != 0x51acfd97 || flow.Zone != 100 || flow.TimeOut != 115 {
		t.Fatalf("metadata mismatch: mark=%d id=%#x zone=%d timeout=%d",
			flow.Mark, flow.ID, flow.Zone, flow.TimeOut)
	}
	if !bytes.Equal(flow.Raw, udpDNATRaw) {
		t.Fatal("Raw payload not preserved")
	}

	// Same message flipped to UNREPLIED (!IPS_SEEN_REPLY && !IPS_ASSURED, IPS_CONFIRMED=8).
	unrepliedRaw := append([]byte(nil), udpDNATRaw...)
	unrepliedRaw[115] = 0x08
	unrepliedFlow, err := ParseConntrackNetlinkMsg(unrepliedRaw)
	if err != nil {
		t.Fatalf("ParseConntrackNetlinkMsg(unreplied): %v", err)
	}
	if !unrepliedFlow.IsUnreplied() || unrepliedFlow.IsAssured() || unrepliedFlow.HasSeenReply() {
		t.Fatalf("expected UNREPLIED status, got %#x", unrepliedFlow.Status)
	}

	// IPv6 UDP DNAT payload.
	src6 := net.ParseIP("fd00:10:244::5").To16()
	svc6 := net.ParseIP("fd00:96::a").To16()
	dst6 := net.ParseIP("fd00:10:244::20").To16()
	v6Raw := []byte{
		unix.AF_INET6, 0, 0, 0,
		// CTA_TUPLE_ORIG (len = 4 + 44 + 28 = 76)
		76, 0, 1, 128,
		// CTA_TUPLE_IP (len = 4 + 20 + 20 = 44)
		44, 0, 1, 128,
	}
	v6Raw = append(v6Raw, 20, 0, 3, 0) // CTA_IP_V6_SRC
	v6Raw = append(v6Raw, src6...)
	v6Raw = append(v6Raw, 20, 0, 4, 0) // CTA_IP_V6_DST
	v6Raw = append(v6Raw, svc6...)
	v6Raw = append(v6Raw,
		28, 0, 2, 128, // CTA_TUPLE_PROTO
		5, 0, 1, 0, 17, 0, 0, 0,
		6, 0, 2, 0, 178, 110, 0, 0,
		6, 0, 3, 0, 0, 53, 0, 0,
		// CTA_TUPLE_REPLY
		76, 0, 2, 128,
		44, 0, 1, 128,
		20, 0, 3, 0,
	)
	v6Raw = append(v6Raw, dst6...)
	v6Raw = append(v6Raw, 20, 0, 4, 0)
	v6Raw = append(v6Raw, src6...)
	v6Raw = append(v6Raw,
		28, 0, 2, 128,
		5, 0, 1, 0, 17, 0, 0, 0,
		6, 0, 2, 0, 0, 53, 0, 0,
		6, 0, 3, 0, 178, 110, 0, 0,
		8, 0, 3, 0, 0, 0, 0, 0x0e, // CTA_STATUS = CONFIRMED|ASSURED|SEEN_REPLY
	)

	v6Flow, err := ParseConntrackNetlinkMsg(v6Raw)
	if err != nil {
		t.Fatalf("ParseConntrackNetlinkMsg(v6): %v", err)
	}
	if v6Flow.FamilyType != unix.AF_INET6 ||
		!v6Flow.Forward.SrcIP.Equal(src6) ||
		!v6Flow.Forward.DstIP.Equal(svc6) ||
		!v6Flow.Reverse.SrcIP.Equal(dst6) ||
		v6Flow.IsUnreplied() || !v6Flow.IsAssured() {
		t.Fatalf("unexpected v6 flow: %+v", v6Flow)
	}

	if _, err := ParseConntrackNetlinkMsg([]byte{2, 0}); err == nil {
		t.Fatal("expected short message error")
	}
	if _, err := ParseConntrackNetlinkMsg([]byte{2, 0, 0, 0, 2, 0, 1, 0}); err == nil {
		t.Fatal("expected invalid attr len error")
	}
}

func TestConntrackDeleteValidationAndInvalidPid(t *testing.T) {
	if n, err := ConntrackDeleteFlows(-1, nil); err != nil || n != 0 {
		t.Fatalf("ConntrackDeleteFlows(-1, nil) = (%d, %v), want (0, nil)", n, err)
	}
	if _, err := ConntrackList(-1); err == nil {
		t.Fatal("ConntrackList(-1) expected error")
	}
	if _, err := ConntrackDeleteFlows(-1, []ConntrackFlow{{FamilyType: unix.AF_INET}}); err == nil {
		t.Fatal("ConntrackDeleteFlows(-1, 1 flow) expected error")
	}
	if _, err := encodeConntrackDeleteAttrs(&ConntrackFlow{FamilyType: unix.AF_UNSPEC}); err == nil {
		t.Fatal("encodeConntrackDeleteAttrs unsupported family expected error")
	}
	attrs, err := encodeConntrackDeleteAttrs(&ConntrackFlow{
		FamilyType: unix.AF_INET,
		Forward: ConntrackTuple{
			SrcIP:    net.IPv4(10, 0, 0, 1),
			DstIP:    net.IPv4(10, 0, 0, 2),
			SrcPort:  12345,
			DstPort:  53,
			Protocol: unix.IPPROTO_UDP,
		},
		Zone: 7,
		ID:   99,
	})
	if err != nil || len(attrs) != 3 {
		t.Fatalf("encodeConntrackDeleteAttrs = (%d attrs, %v), want (3, nil)", len(attrs), err)
	}
}

func buildTestCtTupleAttr(nestedType int, family uint8, srcIP, dstIP net.IP, proto uint8, sport, dport uint16) *nl.RtAttr {
	outer := nl.NewRtAttr(int(unix.NLA_F_NESTED)|nestedType, nil)
	ipAttr := nl.NewRtAttr(int(unix.NLA_F_NESTED)|nl.CTA_TUPLE_IP, nil)
	if family == unix.AF_INET6 {
		ipAttr.AddChild(nl.NewRtAttr(nl.CTA_IP_V6_SRC, srcIP.To16()))
		ipAttr.AddChild(nl.NewRtAttr(nl.CTA_IP_V6_DST, dstIP.To16()))
	} else {
		ipAttr.AddChild(nl.NewRtAttr(nl.CTA_IP_V4_SRC, srcIP.To4()))
		ipAttr.AddChild(nl.NewRtAttr(nl.CTA_IP_V4_DST, dstIP.To4()))
	}
	outer.AddChild(ipAttr)

	protoAttr := nl.NewRtAttr(int(unix.NLA_F_NESTED)|nl.CTA_TUPLE_PROTO, nil)
	protoAttr.AddChild(nl.NewRtAttr(nl.CTA_PROTO_NUM, []byte{proto}))
	protoAttr.AddChild(nl.NewRtAttr(nl.CTA_PROTO_SRC_PORT, nl.BEUint16Attr(sport)))
	protoAttr.AddChild(nl.NewRtAttr(nl.CTA_PROTO_DST_PORT, nl.BEUint16Attr(dport)))
	outer.AddChild(protoAttr)
	return outer
}

func buildTestCtRawMsg(family, proto uint8, status, id uint32, oSrc, oDst, rSrc, rDst net.IP, sport, dport uint16) []byte {
	out := []byte{family, 0, 0, 0}
	out = append(out, buildTestCtTupleAttr(nl.CTA_TUPLE_ORIG, family, oSrc, oDst, proto, sport, dport).Serialize()...)
	out = append(out, buildTestCtTupleAttr(nl.CTA_TUPLE_REPLY, family, rSrc, rDst, proto, dport, sport).Serialize()...)
	var st [4]byte
	binary.BigEndian.PutUint32(st[:], status)
	out = append(out, nl.NewRtAttr(nl.CTA_STATUS, st[:]).Serialize()...)
	var idB [4]byte
	binary.BigEndian.PutUint32(idB[:], id)
	out = append(out, nl.NewRtAttr(nl.CTA_ID, idB[:]).Serialize()...)
	if proto == unix.IPPROTO_TCP {
		pi := nl.NewRtAttr(int(unix.NLA_F_NESTED)|nl.CTA_PROTOINFO, nil)
		pit := nl.NewRtAttr(int(unix.NLA_F_NESTED)|nl.CTA_PROTOINFO_TCP, nil)
		pit.AddChild(nl.NewRtAttr(nl.CTA_PROTOINFO_TCP_STATE, []byte{3}))
		pi.AddChild(pit)
		out = append(out, pi.Serialize()...)
	}
	return out
}

func realisticCtRawFixtures() [][]byte {
	assured := IPSConfirmed | IPSSeenReply | IPSAssured
	unreplied := IPSConfirmed
	return [][]byte{
		// 1. TCP ESTABLISHED (must be excluded by UDP filter)
		buildTestCtRawMsg(unix.AF_INET, unix.IPPROTO_TCP, assured, 101,
			net.IPv4(10, 244, 1, 5), net.IPv4(10, 96, 0, 10),
			net.IPv4(10, 244, 1, 20), net.IPv4(10, 244, 1, 5), 50001, 443),
		// 2. TCP SYN_SENT UNREPLIED
		buildTestCtRawMsg(unix.AF_INET, unix.IPPROTO_TCP, unreplied, 102,
			net.IPv4(10, 244, 1, 5), net.IPv4(10, 96, 0, 11),
			net.IPv4(10, 96, 0, 11), net.IPv4(10, 244, 1, 5), 50002, 80),
		// 3. UDP ASSURED non-DNAT
		buildTestCtRawMsg(unix.AF_INET, unix.IPPROTO_UDP, assured, 103,
			net.IPv4(195, 201, 10, 5), net.IPv4(195, 201, 10, 6),
			net.IPv4(195, 201, 10, 6), net.IPv4(195, 201, 10, 5), 45670, 45670),
		// 4. UDP ASSURED DNAT IPv4
		buildTestCtRawMsg(unix.AF_INET, unix.IPPROTO_UDP, assured|IPSDstNAT, 104,
			net.IPv4(10, 244, 1, 5), net.IPv4(10, 96, 0, 10),
			net.IPv4(10, 244, 1, 99), net.IPv4(10, 244, 1, 5), 40001, 53),
		// 5. UDP UNREPLIED non-DNAT
		buildTestCtRawMsg(unix.AF_INET, unix.IPPROTO_UDP, unreplied, 105,
			net.IPv4(10, 244, 1, 5), net.IPv4(1, 1, 1, 1),
			net.IPv4(1, 1, 1, 1), net.IPv4(10, 244, 1, 5), 40002, 53),
		// 6. UDP UNREPLIED DNAT IPv6
		buildTestCtRawMsg(unix.AF_INET6, unix.IPPROTO_UDP, unreplied|IPSDstNAT, 106,
			net.ParseIP("fd00:10:244::5"), net.ParseIP("fd00:96::10"),
			net.ParseIP("fd00:10:244::99"), net.ParseIP("fd00:10:244::5"), 40003, 8443),
		// 7. UDP pure SNAT (origDst == replySrc -> NOT DNAT)
		buildTestCtRawMsg(unix.AF_INET, unix.IPPROTO_UDP, assured|IPSSrcNAT, 107,
			net.IPv4(10, 244, 1, 99), net.IPv4(8, 8, 8, 8),
			net.IPv4(8, 8, 8, 8), net.IPv4(195, 201, 10, 5), 40004, 53),
	}
}

func TestParseConntrackNetlinkMsgFiltered_ParityAndZeroAllocsOnReject(t *testing.T) {
	raws := realisticCtRawFixtures()
	filters := []ConntrackFilter{
		{},
		{Proto: unix.IPPROTO_UDP},
		{Proto: unix.IPPROTO_UDP, UnrepliedOnly: true},
		{Proto: unix.IPPROTO_UDP, DNATOnly: true},
		{Proto: unix.IPPROTO_UDP, UnrepliedOnly: true, DNATOnly: true},
	}

	var unfiltered []ConntrackFlow
	for _, raw := range raws {
		fl, err := ParseConntrackNetlinkMsg(raw)
		if err != nil {
			t.Fatalf("ParseConntrackNetlinkMsg: %v", err)
		}
		unfiltered = append(unfiltered, fl)
	}

	matchesFull := func(fl ConntrackFlow, f ConntrackFilter) bool {
		if f.Proto != 0 && fl.Forward.Protocol != f.Proto {
			return false
		}
		if f.UnrepliedOnly && !fl.IsUnreplied() {
			return false
		}
		if f.DNATOnly && fl.Forward.DstIP.Equal(fl.Reverse.SrcIP) {
			return false
		}
		return true
	}

	for _, f := range filters {
		var gotIDs, wantIDs []uint32
		for i, raw := range raws {
			fl, ok, err := ParseConntrackNetlinkMsgFiltered(raw, f)
			if err != nil {
				t.Fatalf("ParseConntrackNetlinkMsgFiltered(%+v): %v", f, err)
			}
			wantOK := matchesFull(unfiltered[i], f)
			if ok != wantOK {
				t.Fatalf("filter %+v flow %d: ok=%v, want %v", f, unfiltered[i].ID, ok, wantOK)
			}
			if ok {
				gotIDs = append(gotIDs, fl.ID)
				if !bytes.Equal(fl.Raw, unfiltered[i].Raw) ||
					!fl.Forward.SrcIP.Equal(unfiltered[i].Forward.SrcIP) ||
					!fl.Forward.DstIP.Equal(unfiltered[i].Forward.DstIP) ||
					!fl.Reverse.SrcIP.Equal(unfiltered[i].Reverse.SrcIP) ||
					fl.Status != unfiltered[i].Status {
					t.Fatalf("filtered flow %d mismatch: got=%+v want=%+v", fl.ID, fl, unfiltered[i])
				}
			}
		}
		for _, fl := range unfiltered {
			if matchesFull(fl, f) {
				wantIDs = append(wantIDs, fl.ID)
			}
		}
		if !slices.Equal(gotIDs, wantIDs) {
			t.Fatalf("filter %+v IDs = %v, want %v", f, gotIDs, wantIDs)
		}
	}

	// Verify rejected non-matching flows allocate 0 bytes (no Raw/net.IP clone).
	tcpRaw := raws[0]
	udpAssuredRaw := raws[2]
	allocTCP := testing.AllocsPerRun(100, func() {
		_, ok, err := ParseConntrackNetlinkMsgFiltered(tcpRaw, ConntrackFilter{Proto: unix.IPPROTO_UDP})
		if err != nil || ok {
			t.Fatalf("unexpected match/err: ok=%v err=%v", ok, err)
		}
	})
	if allocTCP != 0 {
		t.Fatalf("rejected TCP flow allocs = %v, want 0", allocTCP)
	}
	allocNonDNAT := testing.AllocsPerRun(100, func() {
		_, ok, err := ParseConntrackNetlinkMsgFiltered(udpAssuredRaw, ConntrackFilter{Proto: unix.IPPROTO_UDP, DNATOnly: true})
		if err != nil || ok {
			t.Fatalf("unexpected match/err: ok=%v err=%v", ok, err)
		}
	})
	if allocNonDNAT != 0 {
		t.Fatalf("rejected non-DNAT UDP flow allocs = %v, want 0", allocNonDNAT)
	}
	allocAssured := testing.AllocsPerRun(100, func() {
		_, ok, err := ParseConntrackNetlinkMsgFiltered(udpAssuredRaw, ConntrackFilter{Proto: unix.IPPROTO_UDP, UnrepliedOnly: true})
		if err != nil || ok {
			t.Fatalf("unexpected match/err: ok=%v err=%v", ok, err)
		}
	})
	if allocAssured != 0 {
		t.Fatalf("rejected ASSURED UDP flow allocs = %v, want 0", allocAssured)
	}
}

func benchMixedCtDump(n int) [][]byte {
	base := realisticCtRawFixtures()
	out := make([][]byte, 0, n)
	for i := range n {
		// 90% TCP, 10% UDP (mirroring typical cluster nodes).
		if i%10 != 0 {
			out = append(out, base[i%2])
		} else {
			out = append(out, base[2+(i/10)%5])
		}
	}
	return out
}

func BenchmarkConntrackParseMixedTableUnfiltered(b *testing.B) {
	dump := benchMixedCtDump(1000)
	b.ReportAllocs()
	for b.Loop() {
		var matched int
		for _, raw := range dump {
			fl, err := ParseConntrackNetlinkMsg(raw)
			if err != nil {
				b.Fatal(err)
			}
			if fl.Forward.Protocol == unix.IPPROTO_UDP && !fl.Forward.DstIP.Equal(fl.Reverse.SrcIP) {
				matched++
			}
		}
		if matched == 0 {
			b.Fatal("expected matches")
		}
	}
}

type fakeNetfilterHandle struct {
	timeoutErr error
	closed     int
}

func (f *fakeNetfilterHandle) SetSocketTimeout(time.Duration) error { return f.timeoutErr }
func (f *fakeNetfilterHandle) Close()                               { f.closed++ }

type fakeNetfilterSocket struct {
	sendErr error
	recvErr error
	closed  int
}

func (f *fakeNetfilterSocket) SetSendTimeout(*unix.Timeval) error    { return f.sendErr }
func (f *fakeNetfilterSocket) SetReceiveTimeout(*unix.Timeval) error { return f.recvErr }
func (f *fakeNetfilterSocket) Close()                                { f.closed++ }

func TestConntrackInNetNSQuarantineAndTimeoutChecks(t *testing.T) {
	// Restore failure must quarantine the locked OS thread (unlocks == 0) and close handle.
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
	if _, err := openConntrackHandleInNS(42, ops, func() (netfilterHandleOps, error) {
		return fh, nil
	}); err == nil || !strings.Contains(err.Error(), "restore netns") || locks != 1 || unlocks != 0 || fh.closed != 1 {
		t.Fatalf("handle restore fail: err=%v locks=%d unlocks=%d fh.closed=%d", err, locks, unlocks, fh.closed)
	}

	// SetSocketTimeout error must close handle and return error.
	fh2 := &fakeNetfilterHandle{timeoutErr: errors.New("timeout fail")}
	if _, err := openConntrackHandleInNS(1, netnsOps{sameNetNS: func(int) (bool, error) { return true, nil }}, func() (netfilterHandleOps, error) {
		return fh2, nil
	}); err == nil || fh2.closed != 1 {
		t.Fatalf("handle timeout fail: err=%v closed=%d", err, fh2.closed)
	}

	// SetSendTimeout / SetReceiveTimeout errors must close socket and return error.
	fsSend := &fakeNetfilterSocket{sendErr: errors.New("send fail")}
	if _, err := openConntrackSocketInNS(1, netnsOps{sameNetNS: func(int) (bool, error) { return true, nil }}, func() (netfilterSocketOps, error) {
		return fsSend, nil
	}); err == nil || fsSend.closed != 1 {
		t.Fatalf("socket send timeout fail: err=%v closed=%d", err, fsSend.closed)
	}
	fsRecv := &fakeNetfilterSocket{recvErr: errors.New("recv fail")}
	if _, err := openConntrackSocketInNS(1, netnsOps{sameNetNS: func(int) (bool, error) { return true, nil }}, func() (netfilterSocketOps, error) {
		return fsRecv, nil
	}); err == nil || fsRecv.closed != 1 {
		t.Fatalf("socket recv timeout fail: err=%v closed=%d", err, fsRecv.closed)
	}
}

func TestDumpConntrackFamilyFilteredIntoStreaming(t *testing.T) {
	raws := realisticCtRawFixtures()

	t.Run("streams_mixed_v4_v6_and_filters_inline", func(t *testing.T) {
		var out []ConntrackFlow
		// Pre-populate one flow to verify startLen preservation on retry.
		out = append(out, ConntrackFlow{ID: 999})
		var attempts int
		execIter := func(family uint8, fn func([]byte) bool) error {
			attempts++
			if attempts == 1 {
				// Emit a matching row before ErrDumpInterrupted; retry must rewind it.
				_ = fn(raws[5])
				return netlink.ErrDumpInterrupted
			}
			for _, raw := range raws {
				if raw[0] == family {
					if !fn(raw) {
						break
					}
				}
			}
			return nil
		}
		filter := ConntrackFilter{Proto: unix.IPPROTO_UDP, UnrepliedOnly: true, DNATOnly: true}
		if err := dumpConntrackFamilyFilteredInto(execIter, unix.AF_INET6, filter, &out); err != nil {
			t.Fatalf("dumpConntrackFamilyFilteredInto: %v", err)
		}
		if attempts != 2 {
			t.Fatalf("attempts = %d, want 2 after ErrDumpInterrupted", attempts)
		}
		if len(out) != 2 || out[0].ID != 999 || out[1].ID != 106 {
			t.Fatalf("out = %+v, want pre-existing ID 999 + matched ID 106", out)
		}
	})

	t.Run("parse_error_stops_without_retry_and_rewinds", func(t *testing.T) {
		out := []ConntrackFlow{{ID: 888}}
		var attempts int
		var seenAfterBad bool
		execIter := func(_ uint8, fn func([]byte) bool) error {
			attempts++
			if !fn(raws[4]) {
				return nil
			}
			if !fn([]byte{2, 0}) {
				return nil
			}
			seenAfterBad = true
			fn(raws[4])
			return nil
		}
		err := dumpConntrackFamilyFilteredInto(execIter, unix.AF_INET, ConntrackFilter{Proto: unix.IPPROTO_UDP}, &out)
		if err == nil {
			t.Fatal("expected parse error")
		}
		if attempts != 1 || seenAfterBad {
			t.Fatalf("attempts=%d seenAfterBad=%v, want 1/false", attempts, seenAfterBad)
		}
		if len(out) != 1 || out[0].ID != 888 {
			t.Fatalf("out = %+v, want rewind to pre-existing ID 888", out)
		}
	})

	t.Run("zero_allocs_when_streaming_non_matching_flows", func(t *testing.T) {
		var out []ConntrackFlow
		execIter := func(_ uint8, fn func([]byte) bool) error {
			for range 10 {
				if !fn(raws[0]) { // TCP flow rejected by UDP filter
					break
				}
			}
			return nil
		}
		filter := ConntrackFilter{Proto: unix.IPPROTO_UDP}
		allocs := testing.AllocsPerRun(50, func() {
			out = out[:0]
			if err := dumpConntrackFamilyFilteredInto(execIter, unix.AF_INET, filter, &out); err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if len(out) != 0 {
				t.Fatalf("unexpected matches: %d", len(out))
			}
		})
		if allocs > 2 {
			t.Fatalf("streaming non-matching dump allocs = %v, want <=2 (closure/struct only)", allocs)
		}
	})
}
