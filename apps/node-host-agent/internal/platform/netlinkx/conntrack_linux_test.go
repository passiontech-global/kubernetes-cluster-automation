//go:build linux

package netlinkx

import (
	"bytes"
	"net"
	"testing"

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
