//go:build !linux

// netlinkx_other.go — non-Linux stub: the agent only ships on
// Linux (DaemonSet + standalone systemd); this keeps `go test`
// usable on dev machines, matching the pagecache/dbus stub
// convention.
package netlinkx

import (
	"errors"
	"net"

	"github.com/vishvananda/netlink"
)

var errNotLinux = errors.New("netlinkx: host netlink is linux-only")

// SameNetNS always fails off Linux — there is no /proc netns.
func SameNetNS(int) (bool, error) { return false, errNotLinux }

// InNetNS refuses off Linux.
func InNetNS(int, func() error) error { return errNotLinux }

// Rules refuses off Linux.
func Rules(int) ([]netlink.Rule, error) { return nil, errNotLinux }

// RulesV4 refuses off Linux.
func RulesV4(int) ([]netlink.Rule, error) { return nil, errNotLinux }

// LinkAddrs refuses off Linux.
func LinkAddrs(int, string) ([]netlink.Addr, error) { return nil, errNotLinux }

// LinkDel refuses off Linux.
func LinkDel(int, string) error { return errNotLinux }

// LinkSetTxQLen refuses off Linux.
func LinkSetTxQLen(int, string, int) error { return errNotLinux }

// Sockstat reads refuse off Linux.
func Sockstat(int) (SockstatV4, SockstatV6, error) {
	return SockstatV4{}, SockstatV6{}, errNotLinux
}

// TCPTables refuses off Linux.
func TCPTables(int) (TCPCensus, error) { return TCPCensus{}, errNotLinux }

// TCPTablesWithPortRange refuses off Linux.
func TCPTablesWithPortRange(int, uint16, uint16) (TCPCensus, error) { return TCPCensus{}, errNotLinux }

// DestroyListenersOnPort refuses off Linux.
func DestroyListenersOnPort(int, uint16) (int, error) { return 0, errNotLinux }

// DestroyConnectedBySport refuses off Linux.
func DestroyConnectedBySport(int, uint16) (int, error) { return 0, errNotLinux }

// DestroyStuckSynSent refuses off Linux.
func DestroyStuckSynSent(int, uint8, int) (int, error) {
	return 0, errNotLinux
}

// ListenAddrs refuses off Linux.
func ListenAddrs(int) (map[string]struct{}, error) { return nil, errNotLinux }

// RouteGetVia refuses off Linux.
func RouteGetVia(int, net.IP, uint32) (net.IP, error) { return nil, errNotLinux }

// FlushNeighbors refuses off Linux.
func FlushNeighbors(int, bool, string) (int, error) { return 0, errNotLinux }

// LinkExists refuses off Linux.
func LinkExists(int, string) (bool, error) { return false, errNotLinux }

// LinkIndex refuses off Linux.
func LinkIndex(int, string) (int, error) { return 0, errNotLinux }

// Routes refuses off Linux.
func Routes(int) ([]netlink.Route, error) { return nil, errNotLinux }

// RuleAdd refuses off Linux.
func RuleAdd(int, netlink.Rule) error { return errNotLinux }

// RuleDel refuses off Linux.
func RuleDel(int, netlink.Rule) error { return errNotLinux }

// RouteDelHost refuses off Linux.
func RouteDelHost(int, net.IP, int) error { return errNotLinux }

// RouteReplaceDefault refuses off Linux.
func RouteReplaceDefault(int, string, net.IP, int) error { return errNotLinux }

// RouteFlushTable refuses off Linux.
func RouteFlushTable(int, int) error { return errNotLinux }

// RouteTablesForDev refuses off Linux.
func RouteTablesForDev(int, string) ([]int, error) { return nil, errNotLinux }
