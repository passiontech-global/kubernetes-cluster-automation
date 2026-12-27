// routeguard_podcidr_test.go — realistic-fixture tests ensuring
// NetlinkRouteGuard models and restores T2.3 proto-199 peer pod_cidr routes
// in RT_TABLE_MAIN from both topology and rendered nebula-up.sh.
package nethealth

import (
	"net"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
)

func TestComputeNebulaRestorePlanPodCIDRRoutes(t *testing.T) {
	_, existingPodNet, _ := net.ParseCIDR("10.244.1.0/24")
	_, foreignPodNet, _ := net.ParseCIDR("10.244.2.0/24")

	desired := NebulaRestoreSpec{
		Dev:            "neb1",
		DevIfIndex:     11,
		PubTable:       100,
		MarkTable:      101,
		Overlay:        "nebula",
		PubIP:          "198.51.100.10",
		NodeIP:         "172.29.0.10",
		MarkerBase:     "172.29.0",
		DirectTCPPorts: []int{}, // focus on pod_cidr
		PodCIDRRoutes:  []string{"10.244.1.0/24", "10.244.2.0/24"},
	}

	// Current kernel state has pub/mark defaults, fwmark/marker/pub rules,
	// 10.244.1.0/24 with proto 199, and 10.244.2.0/24 MISSING proto 199
	// (only an unrelated proto 2 route exists or deleted).
	currentRoutes := []netlink.Route{
		{Table: 100, LinkIndex: 11, Src: net.ParseIP("198.51.100.10").To4()},
		{Table: 101, LinkIndex: 11, Src: net.ParseIP("172.29.0.10").To4()},
		{Table: unix.RT_TABLE_MAIN, LinkIndex: 11, Dst: existingPodNet, Protocol: netlinkx.PodCIDRRouteProto},
		{Table: unix.RT_TABLE_MAIN, LinkIndex: 3, Dst: foreignPodNet, Protocol: unix.RTPROT_KERNEL},
	}
	_, markerNet, _ := net.ParseCIDR("172.29.0.0/24")
	rFw := newIPv4PolicyRule(routeGuardPrefFwmark, unix.RT_TABLE_MAIN)
	rFw.Mark = 0x1000
	rMark := newIPv4PolicyRule(routeGuardPrefMarker, 101)
	rMark.Dst = markerNet
	rPub := newIPv4PolicyRule(routeGuardPrefPub, 100)
	rPub.Dst = markerNet
	currentRules := []netlink.Rule{rFw, rMark, rPub}

	plan := ComputeNebulaRestorePlan(currentRoutes, currentRules, desired)
	if plan.IsEmpty() {
		t.Fatal("expected non-empty plan when proto-199 10.244.2.0/24 is missing")
	}
	if len(plan.PodCIDRRoutesToAdd) != 1 || plan.PodCIDRRoutesToAdd[0].String() != "10.244.2.0/24" {
		t.Fatalf("PodCIDRRoutesToAdd = %v, want [10.244.2.0/24]", plan.PodCIDRRoutesToAdd)
	}
	if len(plan.WantPodCIDRRoutes) != 2 {
		t.Fatalf("WantPodCIDRRoutes len = %d, want 2", len(plan.WantPodCIDRRoutes))
	}

	// Once 10.244.2.0/24 proto-199 dev neb1 is present, plan must converge empty.
	currentRoutes = append(currentRoutes, netlink.Route{
		Table: unix.RT_TABLE_MAIN, LinkIndex: 11, Dst: foreignPodNet, Protocol: netlinkx.PodCIDRRouteProto,
	})
	converged := ComputeNebulaRestorePlan(currentRoutes, currentRules, desired)
	if !converged.IsEmpty() {
		t.Fatalf("expected converged empty plan, got %+v", converged)
	}
}

func TestParseRenderedNebulaUpScriptExtractsPodCIDRRoutes(t *testing.T) {
	script := `#!/bin/sh
DEV=neb1
PUB=100
MARK=101
ip route replace default dev $DEV src 198.51.100.10 table $PUB
case "$NODE_IP" in
  172.29.0.*) ;;
esac
  ip route replace 10.244.1.0/24 dev $DEV proto 199
  ip route replace 10.244.2.0/24 dev $DEV proto 199
`
	spec, ok, err := parseRenderedNebulaUpScript(script, "nebula", "172.29.0.10", []int{22}, nil)
	if err != nil || !ok {
		t.Fatalf("parseRenderedNebulaUpScript = (%+v, %v, %v)", spec, ok, err)
	}
	if len(spec.PodCIDRRoutes) != 2 || spec.PodCIDRRoutes[0] != "10.244.1.0/24" || spec.PodCIDRRoutes[1] != "10.244.2.0/24" {
		t.Fatalf("PodCIDRRoutes = %v, want [10.244.1.0/24 10.244.2.0/24]", spec.PodCIDRRoutes)
	}
}

func TestRestoreRouteGuardNetlinkSyncsMissingPodCIDR(t *testing.T) {
	var syncedDsts []string
	var syncedDev string
	_, markerNet, _ := net.ParseCIDR("172.29.0.0/24")
	rFw := newIPv4PolicyRule(routeGuardPrefFwmark, unix.RT_TABLE_MAIN)
	rFw.Mark = 0x1000
	rMark := newIPv4PolicyRule(routeGuardPrefMarker, 101)
	rMark.Dst = markerNet
	rPub := newIPv4PolicyRule(routeGuardPrefPub, 100)
	rPub.Dst = markerNet

	nh, err := New(Config{
		Base: subframe.Base{WatchdogStateDir: t.TempDir()},
		routesFn: func(int) ([]netlink.Route, error) {
			return []netlink.Route{
				{Table: 100, LinkIndex: 11, Src: net.ParseIP("198.51.100.10").To4()},
				{Table: 101, LinkIndex: 11, Src: net.ParseIP("172.29.0.10").To4()},
			}, nil
		},
		rulesFn: func(int) ([]netlink.Rule, error) {
			return []netlink.Rule{rFw, rMark, rPub}, nil
		},
		linkIndexFn: func(int, string) (int, error) { return 11, nil },
		routeSyncOwnedCIDRDevFn: func(_ int, dsts []*net.IPNet, dev string) error {
			syncedDev = dev
			for _, d := range dsts {
				syncedDsts = append(syncedDsts, d.String())
			}
			return nil
		},
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	nh.restoreRouteGuardNetlink(NebulaRestoreSpec{
		Dev:            "neb1",
		PubTable:       100,
		MarkTable:      101,
		Overlay:        "nebula",
		PubIP:          "198.51.100.10",
		NodeIP:         "172.29.0.10",
		MarkerBase:     "172.29.0",
		DirectTCPPorts: []int{},
		PodCIDRRoutes:  []string{"10.244.2.0/24"},
	})
	if syncedDev != "neb1" || len(syncedDsts) != 1 || syncedDsts[0] != "10.244.2.0/24" {
		t.Fatalf("synced = (dev=%q dsts=%v), want (neb1, [10.244.2.0/24])", syncedDev, syncedDsts)
	}
}
