// route_ops_linux_test.go — tests guarding Linux kernel reserved routing tables
// (unspec, compat, default, main, local) against flush or overwrite.
package netlinkx

import (
	"net"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReservedRouteTablesRefused(t *testing.T) {
	reserved := []int{
		unix.RT_TABLE_UNSPEC,  // 0
		unix.RT_TABLE_COMPAT,  // 252
		unix.RT_TABLE_DEFAULT, // 253
		unix.RT_TABLE_MAIN,    // 254
		unix.RT_TABLE_LOCAL,   // 255
		-1,
	}
	for _, tbl := range reserved {
		if !IsReservedRouteTable(tbl) {
			t.Fatalf("IsReservedRouteTable(%d) = false, want true", tbl)
		}
		if err := RouteFlushTable(1, tbl); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("RouteFlushTable(1, %d) = %v, want refusal error", tbl, err)
		}
		if err := RouteReplaceDefault(1, "neb1", net.ParseIP("10.0.0.1"), tbl); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("RouteReplaceDefault(1, %d) = %v, want refusal error", tbl, err)
		}
	}
	for _, custom := range []int{100, 101, 251, 256, 1000} {
		if IsReservedRouteTable(custom) {
			t.Fatalf("IsReservedRouteTable(%d) = true, want false", custom)
		}
	}
}
