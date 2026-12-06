// conntrack_types.go — OS-independent nf_conntrack flow types and kernel
// status flags shared across Linux netlinkx, !linux stubs, and pure
// tuple-selection filters in nethealth.
package netlinkx

import "net"

// Linux kernel nf_conntrack status flags (uapi/linux/netfilter/nf_conntrack_common.h).
const (
	IPSExpected  uint32 = 1 << 0
	IPSSeenReply uint32 = 1 << 1
	IPSAssured   uint32 = 1 << 2
	IPSConfirmed uint32 = 1 << 3
	IPSSrcNAT    uint32 = 1 << 4
	IPSDstNAT    uint32 = 1 << 5
)

// ConntrackTuple is one directional 5-tuple inside an nf_conntrack entry.
type ConntrackTuple struct {
	SrcIP    net.IP
	DstIP    net.IP
	SrcPort  uint16
	DstPort  uint16
	Protocol uint8
	Bytes    uint64
	Packets  uint64
}

// ConntrackFlow represents one nf_conntrack entry including both original and
// reply tuples plus CTA_STATUS flags so pure filters can distinguish UNREPLIED
// (!IPSSeenReply && !IPSAssured) from ASSURED/established flows.
type ConntrackFlow struct {
	FamilyType uint8
	Forward    ConntrackTuple
	Reverse    ConntrackTuple
	Status     uint32
	Mark       uint32
	Zone       uint16
	TimeOut    uint32
	ID         uint32
	TCPState   uint8
	Raw        []byte
}

// ConntrackFilter restricts ctnetlink table parsing so non-matching
// flows are rejected before cloning Raw byte slices or net.IP slices.
type ConntrackFilter struct {
	Proto         uint8 // if != 0, require Forward.Protocol == Proto
	UnrepliedOnly bool  // if true, require !(IPSSeenReply|IPSAssured)
	DNATOnly      bool  // if true, require canonical Forward.DstIP != Reverse.SrcIP
}

// IsUnreplied reports whether no reply packet has ever been seen for this flow
// and the kernel has not marked it ASSURED.
func (f ConntrackFlow) IsUnreplied() bool {
	return f.Status&IPSSeenReply == 0 && f.Status&IPSAssured == 0
}

// IsAssured reports whether the kernel has marked this flow IPS_ASSURED.
func (f ConntrackFlow) IsAssured() bool {
	return f.Status&IPSAssured != 0
}

// HasSeenReply reports whether the kernel has seen reply traffic (IPS_SEEN_REPLY).
func (f ConntrackFlow) HasSeenReply() bool {
	return f.Status&IPSSeenReply != 0
}
