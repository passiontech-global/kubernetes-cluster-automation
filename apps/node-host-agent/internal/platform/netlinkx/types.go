// types.go — the sockstat aggregate shapes shared by the linux
// reader and the !linux stub (netlinkx_other.go).
package netlinkx

import (
	"net"
	"time"
)

// ConnectedUDPSocket is one connected UDP socket returned by DumpConnectedUDP.
type ConnectedUDPSocket struct {
	Family  uint8
	SrcIP   net.IP
	SrcPort uint16
	DstIP   net.IP
	DstPort uint16
	ID      [48]byte // verbatim idiag_sockid for SOCK_DESTROY
}

// UDPSocketTarget identifies one connected UDP socket for batched SOCK_DESTROY.
type UDPSocketTarget struct {
	Family uint8
	ID     [48]byte
}

// UDPDestroyResult is the per-target outcome of DestroyUDPSockets.
type UDPDestroyResult struct {
	Destroyed bool
	Err       error
}

// ProtoCounters is one /proc/net/sockstat protocol row. Absent
// key/value pairs stay 0 — same convention as procfs.ConntrackStat
// (the kernel omits fields it does not count).
type ProtoCounters struct {
	Inuse    int
	Orphan   int
	TimeWait int // `tw` — the only per-state count sockstat carries
	Alloc    int
	Mem      int
}

// SockstatV4 is /proc/<pid>/net/sockstat — IPv4 socket aggregates.
type SockstatV4 struct {
	SocketsUsed int
	TCP         ProtoCounters
	UDP         ProtoCounters
	RawInuse    int
	FragInuse   int
	FragMem     int
}

// SockstatV6 is /proc/<pid>/net/sockstat6 — the v6 file carries
// only `inuse` per protocol, no timewait/orphan detail.
type SockstatV6 struct {
	TCPInuse  int
	UDPInuse  int
	RawInuse  int
	FragInuse int
	FragMem   int
}

// TCPCensus is one 1-pass NETLINK_SOCK_DIAG read — both halves the
// per-cycle connection-table evidence used to pull from separate
// transports (the per-family state dumps + the /proc/net/tcp{,6}
// text scan):
//
//   - States: idiag_state → socket count across IPv4+IPv6 (the
//     kernel ids 1=ESTABLISHED .. 12=TIME_WAIT, tcp_states.h).
//   - PerTuple: daddr+BE-dport (raw bytes) → socket count — the
//     per-remote-endpoint hot-spot table; DiagEndpoint renders a
//     key for emission.
//
// An error return leaves both maps zeroed: inconclusive, never a
// fabricated zero census.
type TCPCensus struct {
	States           map[uint8]int
	PerTuple         map[string]int
	ListenPorts      map[uint16]bool
	OutboundPerTuple map[string]int
}

// WGPeer is one peer returned by a read-only WireGuard generic-netlink
// dump (WG_CMD_GET_DEVICE) inside the target network namespace.
type WGPeer struct {
	PublicKey           string
	Endpoint            string
	AllowedIPs          []net.IPNet
	LastHandshake       time.Time
	RxBytes             uint64
	TxBytes             uint64
	PersistentKeepalive uint16
}

// MainRoute is one read-only IPv4 RTN_UNICAST route entry resolved with
// its outgoing interface name and routing table ID (from RT_TABLE_MAIN or
// non-reserved tables carrying dev wireguard.cali, excluding lo and all
// other kernel reserved tables).
type MainRoute struct {
	Dst   net.IPNet
	Dev   string
	Via   net.IP
	Src   net.IP
	Proto int
	Table int
}
