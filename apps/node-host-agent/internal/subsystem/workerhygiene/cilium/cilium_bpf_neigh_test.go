// cilium_bpf_neigh_test.go — realistic-fixture unit tests for the W17-P1-5
// L1 stale eBPF neighbor MAC blackhole guard: real `cilium-dbg bpf neigh list`
// output + mock netlink.Neigh fixtures, strict lo/non-NUD_REACHABLE exclusion,
// 2-cycle observe vs 3-cycle targeted `cilium-dbg bpf neigh delete`, cooldown,
// CycleHoldLocalAction, and dry-run.
package cilium_test

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/vishvananda/netlink"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/cilium"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const realCiliumBPFNeighListOutput = `IP ADDRESS          MAC ADDRESS         INTERFACE
10.0.0.1            aa:bb:cc:dd:ee:01   (0)
172.29.0.1          aa:bb:cc:dd:ee:99   (0)
127.0.0.1           00:00:00:00:00:00   (1)
fe80::1             aa:bb:cc:dd:ee:02   (0)
`

func macMust(s string) net.HardwareAddr {
	hw, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return hw
}

func TestParseAndDiffCiliumBPFNeighList(t *testing.T) {
	entries, ok := cilium.ParseCiliumBPFNeighList(realCiliumBPFNeighListOutput)
	if !ok {
		t.Fatal("expected ok=true for valid cilium-dbg bpf neigh list output")
	}
	if len(entries) != 2 {
		t.Fatalf("parsed %d entries, want 2 (loopback/zero-MAC/link-local skipped): %+v", len(entries), entries)
	}

	ifaceByIdx := map[int]string{
		1: "lo",
		2: "eth0",
	}
	kernelNeighs := []netlink.Neigh{
		// lo entry with different MAC must NEVER be included.
		{
			LinkIndex:    1,
			IP:           net.ParseIP("10.0.0.1"),
			HardwareAddr: macMust("ff:ff:ff:ff:ff:01"),
			State:        netlink.NUD_REACHABLE,
		},
		// NUD_STALE entry must NOT be treated as authoritative.
		{
			LinkIndex:    2,
			IP:           net.ParseIP("fe80::1"),
			HardwareAddr: macMust("ff:ff:ff:ff:ff:02"),
			State:        netlink.NUD_STALE,
		},
		// NUD_REACHABLE matching MAC -> clean.
		{
			LinkIndex:    2,
			IP:           net.ParseIP("10.0.0.1"),
			HardwareAddr: macMust("aa:bb:cc:dd:ee:01"),
			State:        netlink.NUD_REACHABLE,
		},
		// NUD_REACHABLE differing MAC on eth0 -> mismatch!
		{
			LinkIndex:    2,
			IP:           net.ParseIP("172.29.0.1"),
			HardwareAddr: macMust("11:22:33:44:55:66"),
			State:        netlink.NUD_REACHABLE,
		},
	}

	kmacs := cilium.KernelReachableMACs(kernelNeighs, ifaceByIdx)
	if _, hasFE80 := kmacs[netip.MustParseAddr("fe80::1")]; hasFE80 {
		t.Fatal("NUD_STALE neighbor must not be treated as NUD_REACHABLE")
	}
	if got := kmacs[netip.MustParseAddr("10.0.0.1")]; got != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("10.0.0.1 kernel MAC = %q, want eth0 MAC (lo must be ignored)", got)
	}

	// nil ifaceByIdx and unknown LinkIndex must fail closed.
	if nilMap := cilium.KernelReachableMACs(kernelNeighs, nil); len(nilMap) != 0 {
		t.Fatalf("nil ifaceByIdx must fail closed, got %+v", nilMap)
	}
	unknownIdx := []netlink.Neigh{{
		LinkIndex:    99,
		IP:           net.ParseIP("172.29.0.1"),
		HardwareAddr: macMust("11:22:33:44:55:66"),
		State:        netlink.NUD_REACHABLE,
	}}
	if unkMap := cilium.KernelReachableMACs(unknownIdx, ifaceByIdx); len(unkMap) != 0 {
		t.Fatalf("unknown LinkIndex must fail closed, got %+v", unkMap)
	}

	mismatches := cilium.DiffBPFNeighAgainstKernel(entries, kmacs)
	if len(mismatches) != 1 || mismatches[0].IP != netip.MustParseAddr("172.29.0.1") ||
		mismatches[0].BPFMAC != "aa:bb:cc:dd:ee:99" || mismatches[0].KernelMAC != "11:22:33:44:55:66" {
		t.Fatalf("unexpected mismatches: %+v", mismatches)
	}
}

func TestCiliumBPFNeighObserveAt2AndDeleteAt3WithGates(t *testing.T) {
	ifaceByIdx := map[int]string{1: "lo", 2: "eth0"}
	kernelNeighs := []netlink.Neigh{
		{
			LinkIndex:    2,
			IP:           net.ParseIP("10.0.0.1"),
			HardwareAddr: macMust("aa:bb:cc:dd:ee:01"),
			State:        netlink.NUD_REACHABLE,
		},
		{
			LinkIndex:    2,
			IP:           net.ParseIP("172.29.0.1"),
			HardwareAddr: macMust("11:22:33:44:55:66"),
			State:        netlink.NUD_REACHABLE,
		},
	}

	t.Run("2-cycle observe vs 3-cycle targeted delete + cooldown", func(t *testing.T) {
		e := fixture(t)
		e.MkCiliumTask(t, 9801)
		e.H.Cfg.Seams.Host.HostNeighListFn = func(int) ([]netlink.Neigh, map[int]string, error) {
			return kernelNeighs, ifaceByIdx, nil
		}
		e.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) {
			return realCiliumBPFNeighListOutput, nil
		}
		var deletes [][]string
		e.H.Cfg.Seams.Ctr.Exec = func(_ context.Context, argv ...string) error {
			deletes = append(deletes, argv)
			return nil
		}

		chk := wdepstest.Check[*cilium.CiliumBPFNeighCheck](e.H, wdeps.CheckCiliumBPFNeigh)
		cycle := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}

		// Cycle 1: suspect only -> no event, no delete.
		chk.Run(t.Context(), cycle)
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCiliumBPFNeigh, "detect")); got != 0 {
			t.Fatalf("cycle 1 detect = %v, want 0", got)
		}
		if len(deletes) != 0 {
			t.Fatalf("cycle 1 must not delete, got %v", deletes)
		}

		// Cycle 2: observe -> Warning Event + detect, still NO delete.
		chk.Run(t.Context(), cycle)
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCiliumBPFNeigh, "detect")); got != 1 {
			t.Fatalf("cycle 2 detect = %v, want 1", got)
		}
		if len(deletes) != 0 {
			t.Fatalf("cycle 2 must observe only (delete requires >=3 cycles), got %v", deletes)
		}
		evs, err := e.CS.EventsV1().Events(e.H.Cfg.Host.EventNamespace).List(t.Context(), metav1.ListOptions{})
		if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != "CiliumBPFNeighStaleMAC" {
			t.Fatalf("expected 1 CiliumBPFNeighStaleMAC Warning event, got %+v (err=%v)", evs.Items, err)
		}

		// Cycle 3: targeted `cilium-dbg bpf neigh delete 172.29.0.1`!
		chk.Run(t.Context(), cycle)
		if len(deletes) != 1 {
			t.Fatalf("cycle 3 deletes = %d, want 1 (%v)", len(deletes), deletes)
		}
		joined := strings.Join(deletes[0], " ")
		if !strings.Contains(joined, "cilium-dbg bpf neigh delete 172.29.0.1") {
			t.Fatalf("unexpected delete argv: %q", joined)
		}
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCiliumBPFNeigh, "bpf_neigh_delete")); got != 1 {
			t.Fatalf("bpf_neigh_delete = %v, want 1", got)
		}

		// Re-trigger 3 cycles inside 30m cooldown -> cooldown blocks second delete.
		e.Now = e.Now.Add(5 * time.Minute)
		chk.Run(t.Context(), cycle)
		chk.Run(t.Context(), cycle)
		chk.Run(t.Context(), cycle)
		if len(deletes) != 1 {
			t.Fatalf("cooldown must block repeat delete inside 30m, got %v", deletes)
		}
	})

	t.Run("CycleHoldLocalAction and DryRun suppress delete", func(t *testing.T) {
		e := fixture(t)
		e.MkCiliumTask(t, 9802)
		e.H.Cfg.Seams.Host.HostNeighListFn = func(int) ([]netlink.Neigh, map[int]string, error) {
			return kernelNeighs, ifaceByIdx, nil
		}
		e.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) {
			return realCiliumBPFNeighListOutput, nil
		}
		var deletes [][]string
		e.H.Cfg.Seams.Ctr.Exec = func(_ context.Context, argv ...string) error {
			deletes = append(deletes, argv)
			return nil
		}
		e.H.Cfg.Coord = &nodecoord.Coord{
			GetAnnos: func(context.Context) (map[string]string, error) {
				return map[string]string{
					nodecond.AnnoClusterMaintenanceUntil: e.Now.Add(time.Hour).UTC().Format(time.RFC3339),
				}, nil
			},
		}

		chk := wdepstest.Check[*cilium.CiliumBPFNeighCheck](e.H, wdeps.CheckCiliumBPFNeigh)
		cycle := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}
		chk.Run(t.Context(), cycle)
		chk.Run(t.Context(), cycle)
		chk.Run(t.Context(), cycle)
		if len(deletes) != 0 {
			t.Fatalf("maintenance hold must block delete, got %v", deletes)
		}

		// Clear hold, enable dry-run -> logs dryrun_delete, zero exec deletes.
		e.H.Cfg.Coord = nil
		e.H.Cfg.Cilium.BPFNeighDryRun = true
		chk.Run(t.Context(), cycle)
		if len(deletes) != 0 {
			t.Fatalf("dry-run must block delete, got %v", deletes)
		}
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCiliumBPFNeigh, "dryrun_delete")); got != 1 {
			t.Fatalf("dryrun_delete = %v, want 1", got)
		}
	})
}

func TestCiliumBPFNeighExcludesDualNICLinkLocalAndConflictingMultiNIC(t *testing.T) {
	e := fixture(t)
	e.MkCiliumTask(t, 9803)

	// Dual-NIC host where fe80::1 is NUD_REACHABLE with distinct MACs on eth0
	// and eth1, and 10.0.0.99 has conflicting reachable MACs across two NICs.
	ifaceByIdx := map[int]string{1: "lo", 2: "eth0", 3: "eth1"}
	kernelNeighs := []netlink.Neigh{
		{
			LinkIndex:    2,
			IP:           net.ParseIP("fe80::1"),
			HardwareAddr: macMust("aa:bb:cc:dd:ee:02"),
			State:        netlink.NUD_REACHABLE,
		},
		{
			LinkIndex:    3,
			IP:           net.ParseIP("fe80::1"),
			HardwareAddr: macMust("11:22:33:44:55:02"),
			State:        netlink.NUD_REACHABLE,
		},
		{
			LinkIndex:    2,
			IP:           net.ParseIP("10.0.0.99"),
			HardwareAddr: macMust("aa:bb:cc:dd:ee:99"),
			State:        netlink.NUD_REACHABLE,
		},
		{
			LinkIndex:    3,
			IP:           net.ParseIP("10.0.0.99"),
			HardwareAddr: macMust("11:22:33:44:55:99"),
			State:        netlink.NUD_REACHABLE,
		},
	}

	const dualNICBPFOut = `IP ADDRESS          MAC ADDRESS         INTERFACE
fe80::1%eth0        aa:bb:cc:dd:ee:02   (0)
fe80::1             11:22:33:44:55:02   (0)
10.0.0.99           aa:bb:cc:dd:ee:99   (0)
`
	entries, ok := cilium.ParseCiliumBPFNeighList(dualNICBPFOut)
	if !ok {
		t.Fatal("expected ok=true for dual-NIC BPF neigh output")
	}
	for _, ent := range entries {
		if ent.IP.IsLinkLocalUnicast() || ent.IP.IsLinkLocalMulticast() {
			t.Fatalf("link-local entry leaked through ParseCiliumBPFNeighList: %+v", ent)
		}
	}
	kmacs := cilium.KernelReachableMACs(kernelNeighs, ifaceByIdx)
	if _, hasFE80 := kmacs[netip.MustParseAddr("fe80::1")]; hasFE80 {
		t.Fatal("link-local fe80::1 must be excluded from KernelReachableMACs")
	}
	if _, hasAmbig := kmacs[netip.MustParseAddr("10.0.0.99")]; hasAmbig {
		t.Fatal("conflicting multi-NIC 10.0.0.99 must be excluded from KernelReachableMACs")
	}

	e.H.Cfg.Seams.Host.HostNeighListFn = func(int) ([]netlink.Neigh, map[int]string, error) {
		return kernelNeighs, ifaceByIdx, nil
	}
	e.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) {
		return dualNICBPFOut, nil
	}
	var deletes [][]string
	e.H.Cfg.Seams.Ctr.Exec = func(_ context.Context, argv ...string) error {
		deletes = append(deletes, argv)
		return nil
	}

	chk := wdepstest.Check[*cilium.CiliumBPFNeighCheck](e.H, wdeps.CheckCiliumBPFNeigh)
	cycle := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}
	for range 4 {
		chk.Run(t.Context(), cycle)
	}
	if len(deletes) != 0 {
		t.Fatalf("dual-NIC link-local / ambiguous entries triggered false deletes: %v", deletes)
	}
	if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCiliumBPFNeigh, "detect")); got != 0 {
		t.Fatalf("detect = %v, want 0 for dual-NIC link-local/ambiguous entries", got)
	}
}
