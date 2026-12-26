package netlinkx

import (
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestRouteReplaceCIDRDevRefusesProtectedTargets(t *testing.T) {
	_, defaultNet, _ := net.ParseCIDR("0.0.0.0/0")
	_, podNet, _ := net.ParseCIDR("10.242.12.0/24")
	_, v6Net, _ := net.ParseCIDR("fd00::/120")

	cases := []struct {
		name string
		dst  *net.IPNet
		dev  string
	}{
		{"empty dev", podNet, ""},
		{"loopback dev", podNet, "lo"},
		{"nil dst", nil, "neb1"},
		{"default route", defaultNet, "neb1"},
		{"ipv6 dst", v6Net, "neb1"},
	}
	for _, tc := range cases {
		if err := RouteReplaceCIDRDev(1, tc.dst, tc.dev); err == nil || (!strings.Contains(err.Error(), "refusing") && !strings.Contains(err.Error(), "invalid")) {
			t.Errorf("%s: RouteReplaceCIDRDev(%v, %q) = %v, want refusal", tc.name, tc.dst, tc.dev, err)
		}
	}

	fake := &fakeRouteHandle{
		links: map[string]netlink.Link{
			"neb1": fakeRouteLink{attrs: netlink.LinkAttrs{Index: 9, Name: "neb1"}},
		},
	}
	sess := &RouteSession{h: fake}
	if err := sess.RouteReplaceCIDRDev(podNet, "neb1"); err != nil {
		t.Fatalf("RouteReplaceCIDRDev(10.242.12.0/24, neb1): %v", err)
	}
	if len(fake.replRoutes) != 1 || fake.replRoutes[0].Table != unix.RT_TABLE_MAIN || fake.replRoutes[0].Dst.String() != "10.242.12.0/24" || fake.replRoutes[0].Protocol != PodCIDRRouteProto {
		t.Fatalf("unexpected replaced routes: %+v", fake.replRoutes)
	}
}

func TestRouteSyncOwnedCIDRDevPrunesStaleAndPreservesForeign(t *testing.T) {
	_, keepNet, _ := net.ParseCIDR("10.242.12.0/24")
	_, staleNet, _ := net.ParseCIDR("10.242.13.0/24")
	_, addNet, _ := net.ParseCIDR("10.242.14.0/24")
	_, foreignNet, _ := net.ParseCIDR("10.99.0.0/16")

	fake := &fakeRouteHandle{
		links: map[string]netlink.Link{
			"neb1": fakeRouteLink{attrs: netlink.LinkAttrs{Index: 9, Name: "neb1"}},
		},
		routes: []netlink.Route{
			{Table: unix.RT_TABLE_MAIN, LinkIndex: 9, Dst: keepNet, Protocol: PodCIDRRouteProto},
			{Table: unix.RT_TABLE_MAIN, LinkIndex: 9, Dst: staleNet, Protocol: PodCIDRRouteProto},
			{Table: unix.RT_TABLE_MAIN, LinkIndex: 9, Dst: foreignNet, Protocol: unix.RTPROT_STATIC},
		},
	}
	sess := &RouteSession{h: fake}
	if err := sess.RouteSyncOwnedCIDRDev([]*net.IPNet{keepNet, addNet}, "neb1"); err != nil {
		t.Fatalf("RouteSyncOwnedCIDRDev: %v", err)
	}
	if len(fake.replRoutes) != 2 {
		t.Fatalf("replRoutes = %+v, want 2", fake.replRoutes)
	}
	if len(fake.delRoutes) != 1 || fake.delRoutes[0].Dst.String() != "10.242.13.0/24" {
		t.Fatalf("delRoutes = %+v, want only stale 10.242.13.0/24", fake.delRoutes)
	}

	fake.replRoutes = nil
	fake.delRoutes = nil
	if err := sess.RouteSyncOwnedCIDRDev(nil, "neb1"); err != nil {
		t.Fatalf("RouteSyncOwnedCIDRDev(nil): %v", err)
	}
	if len(fake.delRoutes) != 2 {
		t.Fatalf("rollback delRoutes = %+v, want 2 owned routes (leaving foreign intact)", fake.delRoutes)
	}
	for _, dr := range fake.delRoutes {
		if dr.Dst.String() == "10.99.0.0/16" {
			t.Fatalf("deleted unrelated static route: %+v", fake.delRoutes)
		}
	}
}
