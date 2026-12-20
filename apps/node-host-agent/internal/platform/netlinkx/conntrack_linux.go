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
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const conntrackNetlinkTimeout = 5 * time.Second

type netfilterHandleOps interface {
	SetSocketTimeout(to time.Duration) error
	Close()
}

type netfilterSocketOps interface {
	SetSendTimeout(to *unix.Timeval) error
	SetReceiveTimeout(to *unix.Timeval) error
	Close()
}

func conntrackHandle(pid int) (*netlink.Handle, error) {
	h, err := openConntrackHandleInNS(pid, defaultNetnsOps(), func() (netfilterHandleOps, error) {
		return netlink.NewHandle(unix.NETLINK_NETFILTER)
	})
	if err != nil {
		return nil, err
	}
	return h.(*netlink.Handle), nil
}

func openConntrackHandleInNS(pid int, nsOps netnsOps, newHandle func() (netfilterHandleOps, error)) (netfilterHandleOps, error) {
	return openTimedHandleInNS(pid, nsOps, conntrackNetlinkTimeout, "netfilter", newHandle)
}

func openTimedHandleInNS(pid int, nsOps netnsOps, timeout time.Duration, family string, newHandle func() (netfilterHandleOps, error)) (netfilterHandleOps, error) {
	var h netfilterHandleOps
	err := inNetNSWith(pid, nsOps, func() error {
		var herr error
		h, herr = newHandle()
		return herr
	})
	if err != nil {
		if h != nil {
			h.Close()
		}
		return nil, fmt.Errorf("netlink %s handle in pid %d netns: %w", family, pid, err)
	}
	if h == nil {
		return nil, fmt.Errorf("netlink %s handle in pid %d netns: nil handle", family, pid)
	}
	if err := h.SetSocketTimeout(timeout); err != nil {
		h.Close()
		return nil, fmt.Errorf("netlink %s set socket timeout: %w", family, err)
	}
	return h, nil
}

func withNetfilterHandle(pid int, fn func(*netlink.Handle) error) error {
	h, err := conntrackHandle(pid)
	if err != nil {
		return err
	}
	defer h.Close()
	return fn(h)
}

func conntrackSocket(pid int) (*nl.NetlinkSocket, error) {
	s, err := openConntrackSocketInNS(pid, defaultNetnsOps(), func() (netfilterSocketOps, error) {
		return nl.GetNetlinkSocketAt(netns.None(), netns.None(), unix.NETLINK_NETFILTER)
	})
	if err != nil {
		return nil, err
	}
	return s.(*nl.NetlinkSocket), nil
}

func openConntrackSocketInNS(pid int, nsOps netnsOps, newSock func() (netfilterSocketOps, error)) (netfilterSocketOps, error) {
	return openTimedSocketInNS(pid, nsOps, conntrackNetlinkTimeout, "netfilter", newSock)
}

func openTimedSocketInNS(pid int, nsOps netnsOps, timeout time.Duration, family string, newSock func() (netfilterSocketOps, error)) (netfilterSocketOps, error) {
	var s netfilterSocketOps
	err := inNetNSWith(pid, nsOps, func() error {
		var serr error
		s, serr = newSock()
		return serr
	})
	if err != nil {
		if s != nil {
			s.Close()
		}
		return nil, fmt.Errorf("netlink %s socket in pid %d netns: %w", family, pid, err)
	}
	if s == nil {
		return nil, fmt.Errorf("netlink %s socket in pid %d netns: nil socket", family, pid)
	}
	tv := unix.NsecToTimeval(timeout.Nanoseconds())
	if err := s.SetSendTimeout(&tv); err != nil {
		s.Close()
		return nil, fmt.Errorf("netlink %s set send timeout: %w", family, err)
	}
	if err := s.SetReceiveTimeout(&tv); err != nil {
		s.Close()
		return nil, fmt.Errorf("netlink %s set receive timeout: %w", family, err)
	}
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
// inside pid's network namespace, retrying on NLM_F_DUMP_INTR.
func ConntrackTableList(pid int, family netlink.InetFamily) ([]*netlink.ConntrackFlow, error) {
	var flows []*netlink.ConntrackFlow
	err := withNetfilterHandle(pid, func(h *netlink.Handle) error {
		var lerr error
		flows, lerr = retryDumpInterrupted(func() ([]*netlink.ConntrackFlow, error) {
			return h.ConntrackTableList(netlink.ConntrackTable, family)
		})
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
	return ConntrackListFiltered(pid, ConntrackFilter{})
}

// ConntrackListFiltered dumps IPv4 and IPv6 nf_conntrack entries inside pid's
// network namespace, streaming each ctnetlink message inline via ExecuteIter and
// filtering BEFORE cloning Raw payloads or net.IP slices (O(1) RAM regardless
// of kernel conntrack table size).
func ConntrackListFiltered(pid int, filter ConntrackFilter) ([]ConntrackFlow, error) {
	s, err := conntrackSocket(pid)
	if err != nil {
		return nil, err
	}
	defer s.Close()

	sh := &nl.SocketHandle{Socket: s}
	execIter := func(family uint8, fn func([]byte) bool) error {
		req := newConntrackRequest(sh, nl.IPCTNL_MSG_CT_GET, family, unix.NLM_F_DUMP)
		return req.ExecuteIter(unix.NETLINK_NETFILTER, 0, fn)
	}
	var out []ConntrackFlow
	for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
		if derr := dumpConntrackFamilyFilteredInto(execIter, family, filter, &out); derr != nil {
			if family == unix.AF_INET6 && noInet6Family(derr) {
				continue
			}
			return nil, derr
		}
	}
	return out, nil
}

func dumpConntrackFamilyFilteredInto(
	execIter func(family uint8, fn func([]byte) bool) error,
	family uint8,
	filter ConntrackFilter,
	dst *[]ConntrackFlow,
) error {
	startLen := len(*dst)
	var parseErr error
	_, err := retryDumpInterrupted(func() (struct{}, error) {
		*dst = (*dst)[:startLen]
		parseErr = nil
		err := execIter(family, func(raw []byte) bool {
			flow, matched, perr := ParseConntrackNetlinkMsgFiltered(raw, filter)
			if perr != nil {
				parseErr = perr
				return false
			}
			if matched {
				*dst = append(*dst, flow)
			}
			return true
		})
		if parseErr != nil {
			return struct{}{}, parseErr
		}
		return struct{}{}, err
	})
	if err != nil {
		*dst = (*dst)[:startLen]
		if parseErr != nil {
			return parseErr
		}
		return fmt.Errorf("conntrack dump family %d: %w", family, err)
	}
	return nil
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
	flow, _, err := ParseConntrackNetlinkMsgFiltered(data, ConntrackFilter{})
	return flow, err
}

// ParseConntrackNetlinkMsgFiltered decodes one serialized ctnetlink message
// when it satisfies filter. Protocol, UNREPLIED status, and DNAT (Forward.DstIP
// != Reverse.SrcIP) checks execute on raw TLV slices with zero heap allocations
// before cloning Raw or net.IP slices.
func ParseConntrackNetlinkMsgFiltered(data []byte, filter ConntrackFilter) (ConntrackFlow, bool, error) {
	if len(data) < nl.SizeofNfgenmsg {
		return ConntrackFlow{}, false, fmt.Errorf("conntrack netlink msg too short (%d bytes)", len(data))
	}
	body := data[nl.SizeofNfgenmsg:]
	if filter != (ConntrackFilter{}) {
		matched, err := matchConntrackFilter(body, filter)
		if err != nil {
			return ConntrackFlow{}, false, fmt.Errorf("conntrack parse attrs: %w", err)
		}
		if !matched {
			return ConntrackFlow{}, false, nil
		}
	}
	flow := ConntrackFlow{
		FamilyType: data[0],
		Raw:        slices.Clone(data),
	}
	if err := walkNLAttrs(body, func(attrType uint16, val []byte) error {
		switch attrType {
		case nl.CTA_TUPLE_ORIG:
			return parseConntrackTuple(val, &flow.Forward)
		case nl.CTA_TUPLE_REPLY:
			return parseConntrackTuple(val, &flow.Reverse)
		case nl.CTA_STATUS:
			if len(val) >= 4 {
				flow.Status = binary.BigEndian.Uint32(val[:4])
			}
		case nl.CTA_MARK:
			if len(val) >= 4 {
				flow.Mark = binary.BigEndian.Uint32(val[:4])
			}
		case nl.CTA_ID:
			if len(val) >= 4 {
				flow.ID = binary.BigEndian.Uint32(val[:4])
			}
		case nl.CTA_TIMEOUT:
			if len(val) >= 4 {
				flow.TimeOut = binary.BigEndian.Uint32(val[:4])
			}
		case nl.CTA_ZONE:
			if len(val) >= 2 {
				flow.Zone = binary.BigEndian.Uint16(val[:2])
			}
		case nl.CTA_COUNTERS_ORIG:
			parseConntrackCounters(val, &flow.Forward)
		case nl.CTA_COUNTERS_REPLY:
			parseConntrackCounters(val, &flow.Reverse)
		case nl.CTA_PROTOINFO:
			flow.TCPState = parseConntrackProtoInfoTCPState(val)
		}
		return nil
	}); err != nil {
		return ConntrackFlow{}, false, fmt.Errorf("conntrack parse attrs: %w", err)
	}
	return flow, true, nil
}

func walkNLAttrs(b []byte, fn func(attrType uint16, val []byte) error) error {
	for len(b) >= unix.SizeofRtAttr {
		attrLen := int(binary.NativeEndian.Uint16(b[0:2]))
		attrType := binary.NativeEndian.Uint16(b[2:4])
		if attrLen < unix.SizeofRtAttr || attrLen > len(b) {
			return unix.EINVAL
		}
		if err := fn(attrType&nl.NLA_TYPE_MASK, b[unix.SizeofRtAttr:attrLen]); err != nil {
			return err
		}
		alen := (attrLen + unix.RTA_ALIGNTO - 1) &^ (unix.RTA_ALIGNTO - 1)
		if alen >= len(b) {
			break
		}
		b = b[alen:]
	}
	return nil
}

func matchConntrackFilter(b []byte, filter ConntrackFilter) (bool, error) {
	var (
		proto      uint8
		haveProto  bool
		origDst    netip.Addr
		okOrigDst  bool
		replySrc   netip.Addr
		okReplySrc bool
	)
	for len(b) >= unix.SizeofRtAttr {
		attrLen := int(binary.NativeEndian.Uint16(b[0:2]))
		attrType := binary.NativeEndian.Uint16(b[2:4]) & nl.NLA_TYPE_MASK
		if attrLen < unix.SizeofRtAttr || attrLen > len(b) {
			return false, unix.EINVAL
		}
		val := b[unix.SizeofRtAttr:attrLen]
		switch attrType {
		case nl.CTA_TUPLE_ORIG:
			p, okP, dst, okD, err := scanConntrackTupleFilter(val, filter.Proto != 0, filter.DNATOnly, true)
			if err != nil {
				return false, err
			}
			if okP {
				proto = p
				haveProto = true
				if filter.Proto != 0 && proto != filter.Proto {
					return false, nil
				}
			}
			if okD {
				origDst = dst
				okOrigDst = true
			}
		case nl.CTA_TUPLE_REPLY:
			if filter.DNATOnly {
				_, _, src, okS, err := scanConntrackTupleFilter(val, false, true, false)
				if err != nil {
					return false, err
				}
				if okS {
					replySrc = src
					okReplySrc = true
				}
			}
		case nl.CTA_STATUS:
			if filter.UnrepliedOnly && len(val) >= 4 {
				status := binary.BigEndian.Uint32(val[:4])
				if status&(IPSSeenReply|IPSAssured) != 0 {
					return false, nil
				}
			}
		}
		alen := (attrLen + unix.RTA_ALIGNTO - 1) &^ (unix.RTA_ALIGNTO - 1)
		if alen >= len(b) {
			break
		}
		b = b[alen:]
	}
	if filter.Proto != 0 && (!haveProto || proto != filter.Proto) {
		return false, nil
	}
	if filter.DNATOnly && (!okOrigDst || !okReplySrc || origDst.Unmap() == replySrc.Unmap()) {
		return false, nil
	}
	return true, nil
}

func scanConntrackTupleFilter(b []byte, wantProto, wantIP, wantDst bool) (proto uint8, okProto bool, ip netip.Addr, okIP bool, err error) {
	for len(b) >= unix.SizeofRtAttr {
		attrLen := int(binary.NativeEndian.Uint16(b[0:2]))
		attrType := binary.NativeEndian.Uint16(b[2:4]) & nl.NLA_TYPE_MASK
		if attrLen < unix.SizeofRtAttr || attrLen > len(b) {
			return 0, false, netip.Addr{}, false, unix.EINVAL
		}
		val := b[unix.SizeofRtAttr:attrLen]
		switch attrType {
		case nl.CTA_TUPLE_IP:
			if wantIP {
				for ib := val; len(ib) >= unix.SizeofRtAttr; {
					iLen := int(binary.NativeEndian.Uint16(ib[0:2]))
					iType := binary.NativeEndian.Uint16(ib[2:4]) & nl.NLA_TYPE_MASK
					if iLen < unix.SizeofRtAttr || iLen > len(ib) {
						return 0, false, netip.Addr{}, false, unix.EINVAL
					}
					iv := ib[unix.SizeofRtAttr:iLen]
					if wantDst {
						switch iType {
						case nl.CTA_IP_V4_DST:
							if len(iv) >= 4 {
								ip, okIP = netip.AddrFromSlice(iv[:4])
							}
						case nl.CTA_IP_V6_DST:
							if len(iv) >= 16 {
								ip, okIP = netip.AddrFromSlice(iv[:16])
							}
						}
					} else {
						switch iType {
						case nl.CTA_IP_V4_SRC:
							if len(iv) >= 4 {
								ip, okIP = netip.AddrFromSlice(iv[:4])
							}
						case nl.CTA_IP_V6_SRC:
							if len(iv) >= 16 {
								ip, okIP = netip.AddrFromSlice(iv[:16])
							}
						}
					}
					ialen := (iLen + unix.RTA_ALIGNTO - 1) &^ (unix.RTA_ALIGNTO - 1)
					if ialen >= len(ib) {
						break
					}
					ib = ib[ialen:]
				}
			}
		case nl.CTA_TUPLE_PROTO:
			if wantProto {
				for pb := val; len(pb) >= unix.SizeofRtAttr; {
					pLen := int(binary.NativeEndian.Uint16(pb[0:2]))
					pType := binary.NativeEndian.Uint16(pb[2:4]) & nl.NLA_TYPE_MASK
					if pLen < unix.SizeofRtAttr || pLen > len(pb) {
						return 0, false, netip.Addr{}, false, unix.EINVAL
					}
					if pType == nl.CTA_PROTO_NUM && pLen-unix.SizeofRtAttr >= 1 {
						proto = pb[unix.SizeofRtAttr]
						okProto = true
					}
					palen := (pLen + unix.RTA_ALIGNTO - 1) &^ (unix.RTA_ALIGNTO - 1)
					if palen >= len(pb) {
						break
					}
					pb = pb[palen:]
				}
			}
		}
		alen := (attrLen + unix.RTA_ALIGNTO - 1) &^ (unix.RTA_ALIGNTO - 1)
		if alen >= len(b) {
			break
		}
		b = b[alen:]
	}
	return proto, okProto, ip, okIP, nil
}

func parseConntrackTuple(b []byte, tpl *ConntrackTuple) error {
	return walkNLAttrs(b, func(attrType uint16, val []byte) error {
		switch attrType {
		case nl.CTA_TUPLE_IP:
			if err := walkNLAttrs(val, func(iType uint16, iv []byte) error {
				switch iType {
				case nl.CTA_IP_V4_SRC:
					if len(iv) >= 4 {
						tpl.SrcIP = net.IP(slices.Clone(iv[:4]))
					}
				case nl.CTA_IP_V6_SRC:
					if len(iv) >= 16 {
						tpl.SrcIP = net.IP(slices.Clone(iv[:16]))
					}
				case nl.CTA_IP_V4_DST:
					if len(iv) >= 4 {
						tpl.DstIP = net.IP(slices.Clone(iv[:4]))
					}
				case nl.CTA_IP_V6_DST:
					if len(iv) >= 16 {
						tpl.DstIP = net.IP(slices.Clone(iv[:16]))
					}
				}
				return nil
			}); err != nil {
				return fmt.Errorf("conntrack tuple ip attrs: %w", err)
			}
		case nl.CTA_TUPLE_PROTO:
			if err := walkNLAttrs(val, func(pType uint16, pv []byte) error {
				switch pType {
				case nl.CTA_PROTO_NUM:
					if len(pv) >= 1 {
						tpl.Protocol = pv[0]
					}
				case nl.CTA_PROTO_SRC_PORT:
					if len(pv) >= 2 {
						tpl.SrcPort = binary.BigEndian.Uint16(pv[:2])
					}
				case nl.CTA_PROTO_DST_PORT:
					if len(pv) >= 2 {
						tpl.DstPort = binary.BigEndian.Uint16(pv[:2])
					}
				}
				return nil
			}); err != nil {
				return fmt.Errorf("conntrack tuple proto attrs: %w", err)
			}
		}
		return nil
	})
}

func parseConntrackCounters(b []byte, tpl *ConntrackTuple) {
	_ = walkNLAttrs(b, func(attrType uint16, val []byte) error {
		if len(val) < 8 {
			return nil
		}
		switch attrType {
		case nl.CTA_COUNTERS_PACKETS:
			tpl.Packets = binary.BigEndian.Uint64(val[:8])
		case nl.CTA_COUNTERS_BYTES:
			tpl.Bytes = binary.BigEndian.Uint64(val[:8])
		}
		return nil
	})
}

func parseConntrackProtoInfoTCPState(b []byte) uint8 {
	var state uint8
	_ = walkNLAttrs(b, func(attrType uint16, val []byte) error {
		if attrType != nl.CTA_PROTOINFO_TCP {
			return nil
		}
		_ = walkNLAttrs(val, func(iType uint16, iv []byte) error {
			if iType == nl.CTA_PROTOINFO_TCP_STATE && len(iv) >= 1 {
				state = iv[0]
			}
			return nil
		})
		return nil
	})
	return state
}
