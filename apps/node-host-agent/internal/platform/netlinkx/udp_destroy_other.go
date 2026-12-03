//go:build !linux

// udp_destroy_other.go — non-Linux stubs for connected UDP dump/destroy.
package netlinkx

// DumpConnectedUDP refuses off Linux.
func DumpConnectedUDP(int) ([]ConnectedUDPSocket, error) {
	return nil, errNotLinux
}

// DumpConnectedAndBoundUDP refuses off Linux.
func DumpConnectedAndBoundUDP(int) ([]ConnectedUDPSocket, map[uint16]bool, error) {
	return nil, nil, errNotLinux
}

// DumpTCPAndUDP refuses off Linux.
func DumpTCPAndUDP(int) (TCPCensus, error, []ConnectedUDPSocket, map[uint16]bool, error) {
	return TCPCensus{}, errNotLinux, nil, nil, errNotLinux
}

// DumpTCPAndUDPWithPortRange refuses off Linux.
func DumpTCPAndUDPWithPortRange(int, uint16, uint16) (TCPCensus, error, []ConnectedUDPSocket, map[uint16]bool, error) {
	return TCPCensus{}, errNotLinux, nil, nil, errNotLinux
}

// DestroyUDPSocket refuses off Linux. destroyed is always false.
func DestroyUDPSocket(int, uint8, [48]byte) (bool, error) {
	return false, errNotLinux
}

// DestroyUDPSockets refuses off Linux.
func DestroyUDPSockets(int, []UDPSocketTarget) ([]UDPDestroyResult, error) {
	return nil, errNotLinux
}

// UDPBoundPorts refuses off Linux.
func UDPBoundPorts(int) (map[uint16]bool, error) { return nil, errNotLinux }
