// route_ops_cidr_test.go — realistic-fixture tests for RouteReplaceCIDRDev
// and RouteSyncOwnedCIDRDev boundary guards (reserved CIDR refusal,
// canonicalization, and non-owned route protection in RT_TABLE_MAIN).
package netlinkx

import (
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func mustParseCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	ip, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", s, err)
	}
	// Preserve caller's unmasked host IP to exercise canonicalization.
	return &net.IPNet{IP: ip, Mask: ipNet.Mask}
}

func TestRouteReplaceCIDRDevGuardsReservedAndCanonicalizes(t *testing.T) {
	refused := []struct {
		name string
		dst  *net.IPNet
		dev  string
	}{
		{"loopback dev", mustParseCIDR(t, "10.244.1.0/24"), "lo"},
		{"empty dev", mustParseCIDR(t, "10.244.1.0/24"), ""},
		{"default /0", &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}, "neb1"},
		{"unspecified 0/8", mustParseCIDR(t, "0.1.2.0/24"), "neb1"},
		{"loopback 127/8", mustParseCIDR(t, "127.0.0.0/8"), "neb1"},
		{"loopback subset", mustParseCIDR(t, "127.0.1.0/24"), "neb1"},
		{"link-local 169.254/16", mustParseCIDR(t, "169.254.20.0/24"), "neb1"},
		{"multicast 224/4", mustParseCIDR(t, "224.0.0.0/24"), "neb1"},
		{"reserved 240/4", mustParseCIDR(t, "240.0.1.0/24"), "neb1"},
		{"superset 0.0.0.0/1 overlapping reserved", mustParseCIDR(t, "0.0.0.0/1"), "neb1"},
		{"superset 126.0.0.0/7 overlapping loopback", mustParseCIDR(t, "126.0.0.0/7"), "neb1"},
	}
	for _, tc := range refused {
		if _, err := validateRouteReplaceCIDRDev(tc.dst, tc.dev); err == nil {
			t.Errorf("%s: validateRouteReplaceCIDRDev = nil, want refusal", tc.name)
		}
		if err := RouteReplaceCIDRDev(1, tc.dst, tc.dev); err == nil {
			t.Errorf("%s: RouteReplaceCIDRDev = nil, want refusal", tc.name)
		}
	}

	// Non-canonical caller CIDR (10.244.2.5/24) must canonicalize to 10.244.2.0/24.
	canon, err := validateRouteReplaceCIDRDev(mustParseCIDR(t, "10.244.2.5/24"), "neb1")
	if err != nil {
		t.Fatalf("valid CIDR rejected: %v", err)
	}
	if canon.String() != "10.244.2.0/24" {
		t.Fatalf("canonicalized CIDR = %q, want 10.244.2.0/24", canon.String())
	}
}

func TestRouteSyncOwnedCIDRDevCanonicalAndRefusesForeignRoutes(t *testing.T) {
	_, foreignPodNet, _ := net.ParseCIDR("10.244.1.0/24")
	_, staleOwnedNet, _ := net.ParseCIDR("10.244.99.0/24")
	_, keptOwnedNet, _ := net.ParseCIDR("10.244.2.0/24")

	fh := &fakeRouteHandle{
		links: map[string]netlink.Link{"neb1": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 42, Name: "neb1"}}},
		routes: []netlink.Route{
			// Foreign CNI/kernel route in main table: MUST NOT be overwritten or deleted.
			{Table: unix.RT_TABLE_MAIN, LinkIndex: 7, Dst: foreignPodNet, Protocol: unix.RTPROT_KERNEL},
			// Already-installed owned route matching non-canonical input 10.244.2.5/24: MUST NOT be deleted.
			{Table: unix.RT_TABLE_MAIN, LinkIndex: 42, Dst: keptOwnedNet, Protocol: PodCIDRRouteProto},
			// Stale owned route: MUST be deleted.
			{Table: unix.RT_TABLE_MAIN, LinkIndex: 42, Dst: staleOwnedNet, Protocol: PodCIDRRouteProto},
		},
	}
	sess, err := openRouteSessionWith(1, netnsOps{
		sameNetNS: func(int) (bool, error) { return true, nil },
	}, func() (routeHandleOps, error) { return fh, nil })
	if err != nil {
		t.Fatalf("openRouteSessionWith: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// Include a colliding foreign CIDR (10.244.1.0/24), a non-canonical existing
	// owned CIDR (10.244.2.5/24), and a brand-new owned CIDR (10.244.3.7/24).
	err = sess.RouteSyncOwnedCIDRDev([]*net.IPNet{
		mustParseCIDR(t, "10.244.1.0/24"),
		mustParseCIDR(t, "10.244.2.5/24"),
		mustParseCIDR(t, "10.244.3.7/24"),
	}, "neb1")
	if err == nil || !strings.Contains(err.Error(), "refusing to overwrite non-owned route 10.244.1.0/24") {
		t.Fatalf("RouteSyncOwnedCIDRDev err = %v, want foreign-route refusal", err)
	}

	// Verify foreign route 10.244.1.0/24 was NOT replaced, while 10.244.2.0/24
	// and 10.244.3.0/24 were replaced with canonical CIDRs.
	gotReplaced := map[string]bool{}
	for _, r := range fh.replRoutes {
		if r.Dst.String() == "10.244.1.0/24" {
			t.Fatalf("foreign non-owned route 10.244.1.0/24 was overwritten!")
		}
		if r.Protocol != PodCIDRRouteProto {
			t.Fatalf("replaced route %s has proto %d, want %d", r.Dst, r.Protocol, PodCIDRRouteProto)
		}
		gotReplaced[r.Dst.String()] = true
	}
	if !gotReplaced["10.244.2.0/24"] || !gotReplaced["10.244.3.0/24"] {
		t.Fatalf("replaced = %v, want canonical 10.244.2.0/24 and 10.244.3.0/24", gotReplaced)
	}

	// Verify ONLY stale owned 10.244.99.0/24 was deleted (NOT 10.244.2.0/24, NOT 10.244.1.0/24).
	if len(fh.delRoutes) != 1 || fh.delRoutes[0].Dst.String() != "10.244.99.0/24" {
		t.Fatalf("delRoutes = %+v, want only [10.244.99.0/24]", fh.delRoutes)
	}
}
