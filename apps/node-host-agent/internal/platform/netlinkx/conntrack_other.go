//go:build !linux

// conntrack_other.go — non-Linux stubs for netfilter conntrack list/delete.
package netlinkx

import "github.com/vishvananda/netlink"

// ConntrackTableList refuses off Linux.
func ConntrackTableList(int, netlink.InetFamily) ([]*netlink.ConntrackFlow, error) {
	return nil, errNotLinux
}

// ConntrackDeleteFilters refuses off Linux.
func ConntrackDeleteFilters(int, netlink.InetFamily, ...netlink.CustomConntrackFilter) (uint, error) {
	return 0, errNotLinux
}

// ConntrackList refuses off Linux.
func ConntrackList(int) ([]ConntrackFlow, error) {
	return nil, errNotLinux
}

// ConntrackListFiltered refuses off Linux.
func ConntrackListFiltered(int, ConntrackFilter) ([]ConntrackFlow, error) {
	return nil, errNotLinux
}

// ConntrackDeleteFlows refuses off Linux.
func ConntrackDeleteFlows(int, []ConntrackFlow) (int, error) {
	return 0, errNotLinux
}
