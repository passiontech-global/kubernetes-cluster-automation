//go:build linux

// conntrack_linux.go — NETLINK_NETFILTER conntrack table list/delete wrappers
// in pid's netns, plus pure ctnetlink TLV message decoding that preserves
// CTA_STATUS / CTA_ID alongside original and reply 5-tuples.
package netlinkx

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const conntrackNetlinkTimeout = 5 * time.Second

func conntrackHandle(pid int) (*netlink.Handle, error) {
	same, err := sameNetNSFor(pid)
	if err != nil {
		return nil, err
	}
	if same {
		return netlink.NewHandle(unix.NETLINK_NETFILTER)
	}
	ns, err := netns.GetFromPid(pid)
	if err != nil {
		return nil, fmt.Errorf("open pid %d netns: %w", pid, err)
	}
	defer func() { _ = ns.Close() }()
	h, err := netlink.NewHandleAt(ns, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, fmt.Errorf("netlink netfilter handle in pid %d netns: %w", pid, err)
	}
	return h, nil
}

func withNetfilterHandle(pid int, fn func(*netlink.Handle) error) error {
	h, err := conntrackHandle(pid)
	if err != nil {
		return err
	}
	defer h.Close()
	_ = h.SetSocketTimeout(conntrackNetlinkTimeout)
	return fn(h)
}

func conntrackSocket(pid int) (*nl.NetlinkSocket, error) {
	same, err := sameNetNSFor(pid)
	if err != nil {
		return nil, err
	}
	var s *nl.NetlinkSocket
	if same {
		s, err = nl.GetNetlinkSocketAt(netns.None(), netns.None(), unix.NETLINK_NETFILTER)
	} else {
		var ns netns.NsHandle
		ns, err = netns.GetFromPid(pid)
		if err != nil {
			return nil, fmt.Errorf("open pid %d netns: %w", pid, err)
		}
		defer func() { _ = ns.Close() }()
		s, err = nl.GetNetlinkSocketAt(ns, netns.None(), unix.NETLINK_NETFILTER)
	}
	if err != nil {
		return nil, fmt.Errorf("netlink netfilter socket in pid %d netns: %w", pid, err)
	}
	tv := unix.NsecToTimeval(conntrackNetlinkTimeout.Nanoseconds())
	_ = s.SetSendTimeout(&tv)
	_ = s.SetReceiveTimeout(&tv)
	return s, nil
}

func newConntrackRequest(sh *nl.SocketHandle, msgType uint16, family uint8, flags int) *nl.NetlinkRequest {
	req := &nl.NetlinkRequest{
		NlMsghdr: unix.NlMsghdr{
			Len:   uint32(unix.SizeofNlMsghdr),
			Type:  (uint16(netlink.ConntrackTable) << 8) | msgType,
			Flags: unix.NLM_F_REQUEST | uint16(flags),
		},
		Sockets: map[int]*nl.SocketHandle{
			unix.NETLINK_NETFILTER: sh,
		},
	}
	req.AddData(&nl.Nfgenmsg{
		NfgenFamily: family,
		Version:     nl.NFNETLINK_V0,
		ResId:       0,
	})
	return req
}

// ConntrackTableList delegates to vishvananda/netlink's Handle.ConntrackTableList
// inside pid's network namespace.
func ConntrackTableList(pid int, family netlink.InetFamily) ([]*netlink.ConntrackFlow, error) {
	var flows []*netlink.ConntrackFlow
	err := withNetfilterHandle(pid, func(h *netlink.Handle) error {
		var lerr error
		flows, lerr = h.ConntrackTableList(netlink.ConntrackTable, family)
		return lerr
	})
	return flows, err
}

// ConntrackDeleteFilters delegates to vishvananda/netlink's Handle.ConntrackDeleteFilters
// inside pid's network namespace.
func ConntrackDeleteFilters(pid int, family netlink.InetFamily, filters ...netlink.CustomConntrackFilter) (uint, error) {
	var deleted uint
	err := withNetfilterHandle(pid, func(h *netlink.Handle) error {
		var derr error
		deleted, derr = h.ConntrackDeleteFilters(netlink.ConntrackTable, family, filters...)
		return derr
	})
	return deleted, err
}

// ConntrackList dumps IPv4 and IPv6 nf_conntrack entries inside pid's network
// namespace over NETLINK_NETFILTER, preserving CTA_STATUS / CTA_ID and raw
// attributes for status-aware tuple filtering and exact ID-scoped deletion.
// Retries once if a dump is interrupted by table churn (ErrDumpInterrupted).
func ConntrackList(pid int) ([]ConntrackFlow, error) {
	s, err := conntrackSocket(pid)
	if err != nil {
		return nil, err
	}
	defer s.Close()

	sh := &nl.SocketHandle{Socket: s}
	var out []ConntrackFlow
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		msgs, derr := dumpConntrackFamily(sh, family)
		if derr != nil {
			if family == unix.AF_INET6 && noInet6Family(derr) {
				continue
			}
			return nil, derr
		}
		for _, raw := range msgs {
			flow, perr := ParseConntrackNetlinkMsg(raw)
			if perr != nil {
				return nil, perr
			}
			out = append(out, flow)
		}
	}
	return out, nil
}

func dumpConntrackFamily(sh *nl.SocketHandle, family uint8) ([][]byte, error) {
	for attempt := range 2 {
		req := newConntrackRequest(sh, nl.IPCTNL_MSG_CT_GET, family, unix.NLM_F_DUMP)
		msgs, err := req.Execute(unix.NETLINK_NETFILTER, 0)
		if err == nil {
			return msgs, nil
		}
		if errors.Is(err, netlink.ErrDumpInterrupted) && attempt == 0 {
			continue
		}
		return nil, fmt.Errorf("conntrack dump family %d: %w", family, err)
	}
	return nil, nil
}

// ConntrackDeleteFlows deletes the provided nf_conntrack flows inside pid's
// network namespace over a single NETLINK_NETFILTER socket. ENOENT/ESRCH
// (already expired between dump and delete) are treated as idempotent no-ops;
// deleted counts actual kernel deletions.
func ConntrackDeleteFlows(pid int, flows []ConntrackFlow) (int, error) {
	if len(flows) == 0 {
		return 0, nil
	}
	s, err := conntrackSocket(pid)
	if err != nil {
		return 0, err
	}
	defer s.Close()

	sh := &nl.SocketHandle{Socket: s}
	deleted := 0
	var firstErr error
	for i := range flows {
		f := &flows[i]
		req := newConntrackRequest(sh, nl.IPCTNL_MSG_CT_DELETE, f.FamilyType, unix.NLM_F_ACK)
		if len(f.Raw) > nl.SizeofNfgenmsg {
			req.AddRawData(f.Raw[nl.SizeofNfgenmsg:])
		} else {
			attrs, aerr := encodeConntrackDeleteAttrs(f)
			if aerr != nil {
				if firstErr == nil {
					firstErr = aerr
				}
				continue
			}
			for _, a := range attrs {
				req.AddData(a)
			}
		}
		if _, derr := req.Execute(unix.NETLINK_NETFILTER, 0); derr != nil {
			if errors.Is(derr, unix.ENOENT) || errors.Is(derr, unix.ESRCH) || errors.Is(derr, fs.ErrNotExist) {
				continue
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("conntrack delete flow: %w", derr)
			}
			continue
		}
		deleted++
	}
	return deleted, firstErr
}

func encodeConntrackDeleteAttrs(f *ConntrackFlow) ([]nl.NetlinkRequestData, error) {
	var srcIPFlag, dstIPFlag int
	var srcBytes, dstBytes []byte
	switch f.FamilyType {
	case unix.AF_INET:
		srcIPFlag = nl.CTA_IP_V4_SRC
		dstIPFlag = nl.CTA_IP_V4_DST
		srcBytes = f.Forward.SrcIP.To4()
		dstBytes = f.Forward.DstIP.To4()
	case unix.AF_INET6:
		srcIPFlag = nl.CTA_IP_V6_SRC
		dstIPFlag = nl.CTA_IP_V6_DST
		srcBytes = f.Forward.SrcIP.To16()
		dstBytes = f.Forward.DstIP.To16()
	default:
		return nil, fmt.Errorf("conntrack delete: unsupported family %d", f.FamilyType)
	}
	if len(srcBytes) == 0 || len(dstBytes) == 0 {
		return nil, errors.New("conntrack delete: missing tuple src/dst IP")
	}
	if f.Forward.Protocol == 0 {
		return nil, errors.New("conntrack delete: missing tuple protocol")
	}

	ctTupleOrig := nl.NewRtAttr(int(unix.NLA_F_NESTED)|nl.CTA_TUPLE_ORIG, nil)
	ctTupleIP := nl.NewRtAttr(int(unix.NLA_F_NESTED)|nl.CTA_TUPLE_IP, nil)
	ctTupleIP.AddChild(nl.NewRtAttr(srcIPFlag, srcBytes))
	ctTupleIP.AddChild(nl.NewRtAttr(dstIPFlag, dstBytes))
	ctTupleOrig.AddChild(ctTupleIP)

	ctTupleProto := nl.NewRtAttr(int(unix.NLA_F_NESTED)|nl.CTA_TUPLE_PROTO, nil)
	ctTupleProto.AddChild(nl.NewRtAttr(nl.CTA_PROTO_NUM, []byte{f.Forward.Protocol}))
	switch f.Forward.Protocol {
	case unix.IPPROTO_TCP, unix.IPPROTO_UDP, unix.IPPROTO_DCCP, unix.IPPROTO_SCTP, unix.IPPROTO_UDPLITE:
		ctTupleProto.AddChild(nl.NewRtAttr(nl.CTA_PROTO_SRC_PORT, nl.BEUint16Attr(f.Forward.SrcPort)))
		ctTupleProto.AddChild(nl.NewRtAttr(nl.CTA_PROTO_DST_PORT, nl.BEUint16Attr(f.Forward.DstPort)))
	}
	ctTupleOrig.AddChild(ctTupleProto)

	attrs := []nl.NetlinkRequestData{ctTupleOrig}
	if f.Zone != 0 {
		attrs = append(attrs, nl.NewRtAttr(nl.CTA_ZONE, nl.BEUint16Attr(f.Zone)))
	}
	if f.ID != 0 {
		attrs = append(attrs, nl.NewRtAttr(nl.CTA_ID, nl.BEUint32Attr(f.ID)))
	}
	return attrs, nil
}

// ParseConntrackNetlinkMsg decodes one serialized ctnetlink message
// (nfgenmsg header followed by nfattr TLVs) into ConntrackFlow.
func ParseConntrackNetlinkMsg(data []byte) (ConntrackFlow, error) {
	if len(data) < nl.SizeofNfgenmsg {
		return ConntrackFlow{}, fmt.Errorf("conntrack netlink msg too short (%d bytes)", len(data))
	}
	flow := ConntrackFlow{
		FamilyType: data[0],
		Raw:        slices.Clone(data),
	}
	attrs, err := nl.ParseRouteAttr(data[nl.SizeofNfgenmsg:])
	if err != nil {
		return ConntrackFlow{}, fmt.Errorf("conntrack parse attrs: %w", err)
	}
	for _, a := range attrs {
		attrType := a.Attr.Type & nl.NLA_TYPE_MASK
		switch attrType {
		case nl.CTA_TUPLE_ORIG:
			if err := parseConntrackTuple(a.Value, &flow.Forward); err != nil {
				return ConntrackFlow{}, err
			}
		case nl.CTA_TUPLE_REPLY:
			if err := parseConntrackTuple(a.Value, &flow.Reverse); err != nil {
				return ConntrackFlow{}, err
			}
		case nl.CTA_STATUS:
			if len(a.Value) >= 4 {
				flow.Status = binary.BigEndian.Uint32(a.Value[:4])
			}
		case nl.CTA_MARK:
			if len(a.Value) >= 4 {
				flow.Mark = binary.BigEndian.Uint32(a.Value[:4])
			}
		case nl.CTA_ID:
			if len(a.Value) >= 4 {
				flow.ID = binary.BigEndian.Uint32(a.Value[:4])
			}
		case nl.CTA_TIMEOUT:
			if len(a.Value) >= 4 {
				flow.TimeOut = binary.BigEndian.Uint32(a.Value[:4])
			}
		case nl.CTA_ZONE:
			if len(a.Value) >= 2 {
				flow.Zone = binary.BigEndian.Uint16(a.Value[:2])
			}
		case nl.CTA_COUNTERS_ORIG:
			parseConntrackCounters(a.Value, &flow.Forward)
		case nl.CTA_COUNTERS_REPLY:
			parseConntrackCounters(a.Value, &flow.Reverse)
		case nl.CTA_PROTOINFO:
			flow.TCPState = parseConntrackProtoInfoTCPState(a.Value)
		}
	}
	return flow, nil
}

func parseConntrackTuple(b []byte, tpl *ConntrackTuple) error {
	attrs, err := nl.ParseRouteAttr(b)
	if err != nil {
		return fmt.Errorf("conntrack tuple attrs: %w", err)
	}
	for _, a := range attrs {
		switch a.Attr.Type & nl.NLA_TYPE_MASK {
		case nl.CTA_TUPLE_IP:
			ipAttrs, ierr := nl.ParseRouteAttr(a.Value)
			if ierr != nil {
				return fmt.Errorf("conntrack tuple ip attrs: %w", ierr)
			}
			for _, ia := range ipAttrs {
				switch ia.Attr.Type & nl.NLA_TYPE_MASK {
				case nl.CTA_IP_V4_SRC:
					if len(ia.Value) >= 4 {
						tpl.SrcIP = net.IP(slices.Clone(ia.Value[:4]))
					}
				case nl.CTA_IP_V6_SRC:
					if len(ia.Value) >= 16 {
						tpl.SrcIP = net.IP(slices.Clone(ia.Value[:16]))
					}
				case nl.CTA_IP_V4_DST:
					if len(ia.Value) >= 4 {
						tpl.DstIP = net.IP(slices.Clone(ia.Value[:4]))
					}
				case nl.CTA_IP_V6_DST:
					if len(ia.Value) >= 16 {
						tpl.DstIP = net.IP(slices.Clone(ia.Value[:16]))
					}
				}
			}
		case nl.CTA_TUPLE_PROTO:
			protoAttrs, perr := nl.ParseRouteAttr(a.Value)
			if perr != nil {
				return fmt.Errorf("conntrack tuple proto attrs: %w", perr)
			}
			for _, pa := range protoAttrs {
				switch pa.Attr.Type & nl.NLA_TYPE_MASK {
				case nl.CTA_PROTO_NUM:
					if len(pa.Value) >= 1 {
						tpl.Protocol = pa.Value[0]
					}
				case nl.CTA_PROTO_SRC_PORT:
					if len(pa.Value) >= 2 {
						tpl.SrcPort = binary.BigEndian.Uint16(pa.Value[:2])
					}
				case nl.CTA_PROTO_DST_PORT:
					if len(pa.Value) >= 2 {
						tpl.DstPort = binary.BigEndian.Uint16(pa.Value[:2])
					}
				}
			}
		}
	}
	return nil
}

func parseConntrackCounters(b []byte, tpl *ConntrackTuple) {
	attrs, err := nl.ParseRouteAttr(b)
	if err != nil {
		return
	}
	for _, a := range attrs {
		if len(a.Value) < 8 {
			continue
		}
		switch a.Attr.Type & nl.NLA_TYPE_MASK {
		case nl.CTA_COUNTERS_PACKETS:
			tpl.Packets = binary.BigEndian.Uint64(a.Value[:8])
		case nl.CTA_COUNTERS_BYTES:
			tpl.Bytes = binary.BigEndian.Uint64(a.Value[:8])
		}
	}
}

func parseConntrackProtoInfoTCPState(b []byte) uint8 {
	attrs, err := nl.ParseRouteAttr(b)
	if err != nil {
		return 0
	}
	for _, a := range attrs {
		if a.Attr.Type&nl.NLA_TYPE_MASK != nl.CTA_PROTOINFO_TCP {
			continue
		}
		inner, ierr := nl.ParseRouteAttr(a.Value)
		if ierr != nil {
			return 0
		}
		for _, ia := range inner {
			if ia.Attr.Type&nl.NLA_TYPE_MASK == nl.CTA_PROTOINFO_TCP_STATE && len(ia.Value) >= 1 {
				return ia.Value[0]
			}
		}
	}
	return 0
}
