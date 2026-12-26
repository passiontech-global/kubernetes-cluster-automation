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
	if len(fake.replRoutes) != 1 || fake.replRoutes[0].Table != unix.RT_TABLE_MAIN || fake.replRoutes[0].Dst.String() != "10.242.12.0/24" {
		t.Fatalf("unexpected replaced routes: %+v", fake.replRoutes)
	}
}
