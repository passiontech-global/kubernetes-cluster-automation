package nethealth

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func w7Flow(
	id uint32,
	family uint8,
	proto uint8,
	status uint32,
	origSrc, origDst string, origSport, origDport uint16,
	repSrc, repDst string, repSport, repDport uint16,
) netlinkx.ConntrackFlow {
	return netlinkx.ConntrackFlow{
		FamilyType: family,
		Status:     status,
		ID:         id,
		Forward: netlinkx.ConntrackTuple{
			SrcIP:    net.ParseIP(origSrc),
			DstIP:    net.ParseIP(origDst),
			SrcPort:  origSport,
			DstPort:  origDport,
			Protocol: proto,
		},
		Reverse: netlinkx.ConntrackTuple{
			SrcIP:    net.ParseIP(repSrc),
			DstIP:    net.ParseIP(repDst),
			SrcPort:  repSport,
			DstPort:  repDport,
			Protocol: proto,
		},
	}
}

func realisticConntrackTable() []netlinkx.ConntrackFlow {
	established := netlinkx.IPSConfirmed | netlinkx.IPSSeenReply | netlinkx.IPSAssured
	unreplied := netlinkx.IPSConfirmed

	return []netlinkx.ConntrackFlow{
		// 1. IPv4 UDP DNAT to dead pod 10.244.1.99 (ASSURED).
		w7Flow(1, unix.AF_INET, unix.IPPROTO_UDP, established|netlinkx.IPSDstNAT,
			"10.244.1.5", "10.96.0.10", 40001, 53,
			"10.244.1.99", "10.244.1.5", 5353, 40001),
		// 2. IPv6 UDP DNAT to dead pod fd00:10:244::99 (UNREPLIED).
		w7Flow(2, unix.AF_INET6, unix.IPPROTO_UDP, unreplied|netlinkx.IPSDstNAT,
			"fd00:10:244::5", "fd00:96::10", 40002, 8443,
			"fd00:10:244::99", "fd00:10:244::5", 8443, 40002),
		// 3. IPv4 UDP DNAT to LIVE pod 10.244.1.10 (must be protected).
		w7Flow(3, unix.AF_INET, unix.IPPROTO_UDP, established|netlinkx.IPSDstNAT,
			"10.244.1.5", "10.96.0.10", 40003, 53,
			"10.244.1.10", "10.244.1.5", 5353, 40003),
		// 4. IPv4 UDP pure SNAT (origDst == replySrc == 8.8.8.8, NOT DNAT).
		w7Flow(4, unix.AF_INET, unix.IPPROTO_UDP, established|netlinkx.IPSSrcNAT,
			"10.244.1.99", "8.8.8.8", 40004, 53,
			"8.8.8.8", "195.201.10.5", 53, 40004),
		// 5. IPv4 UDP UNREPLIED to external DNS port 53.
		w7Flow(5, unix.AF_INET, unix.IPPROTO_UDP, unreplied,
			"10.244.1.5", "1.1.1.1", 40005, 53,
			"1.1.1.1", "10.244.1.5", 53, 40005),
		// 6. IPv4 UDP UNREPLIED non-53 flow (e.g. stale ephemeral UDP).
		w7Flow(6, unix.AF_INET, unix.IPPROTO_UDP, unreplied,
			"10.244.1.5", "198.51.100.7", 40006, 9999,
			"198.51.100.7", "10.244.1.5", 9999, 40006),
		// 7. Nebula UDP/45670 ASSURED flow outbound to isolated peer 195.201.10.6.
		w7Flow(7, unix.AF_INET, unix.IPPROTO_UDP, established,
			"195.201.10.5", "195.201.10.6", 45670, 45670,
			"195.201.10.6", "195.201.10.5", 45670, 45670),
		// 8. Nebula UDP/45670 ASSURED flow inbound from isolated peer 195.201.10.6.
		w7Flow(8, unix.AF_INET, unix.IPPROTO_UDP, established,
			"195.201.10.6", "195.201.10.5", 51111, 45670,
			"195.201.10.5", "195.201.10.6", 45670, 51111),
		// 9. Nebula UDP/45670 ASSURED flow with HEALTHY peer 195.201.10.8 (must be spared by peer filter).
		w7Flow(9, unix.AF_INET, unix.IPPROTO_UDP, established,
			"195.201.10.5", "195.201.10.8", 45670, 45670,
			"195.201.10.8", "195.201.10.5", 45670, 45670),
		// 10. TCP ESTABLISHED DNAT to dead pod (wrong proto — never touched by UDP filters).
		w7Flow(10, unix.AF_INET, unix.IPPROTO_TCP, established|netlinkx.IPSDstNAT,
			"10.244.1.5", "10.96.0.10", 50001, 53,
			"10.244.1.99", "10.244.1.5", 5353, 50001),
		// 11. TCP ESTABLISHED SSH (protected non-target flow).
		w7Flow(11, unix.AF_INET, unix.IPPROTO_TCP, established,
			"10.0.0.2", "195.201.10.5", 54321, 22,
			"195.201.10.5", "10.0.0.2", 22, 54321),
		// 12. IPv6 WireGuard UDP/51820 ASSURED flow (must survive UNREPLIED/DNS/Nebula filters).
		w7Flow(12, unix.AF_INET6, unix.IPPROTO_UDP, established,
			"fd00:1::5", "fd00:1::9", 51820, 51820,
			"fd00:1::9", "fd00:1::5", 51820, 51820),
	}
}

func flowIDs(flows []netlinkx.ConntrackFlow) []uint32 {
	out := make([]uint32, len(flows))
	for i, f := range flows {
		out[i] = f.ID
	}
	return out
}

func TestSelectPressureFlows_PureFilters(t *testing.T) {
	table := realisticConntrackTable()

	// All UDP (never selects TCP flows 10, 11).
	allUDP := SelectPressureFlows(table, PressureFlowFilter{Proto: unix.IPPROTO_UDP})
	if got, want := flowIDs(allUDP), []uint32{1, 2, 3, 4, 5, 6, 7, 8, 9, 12}; !slices.Equal(got, want) {
		t.Fatalf("allUDP IDs = %v want %v", got, want)
	}

	// DNS udp/53 (IPv4 only here: flows 1, 3, 4, 5; spares TCP/53 flow 10 and Nebula/WireGuard).
	dnsUDP := SelectPressureFlows(table, PressureFlowFilter{Proto: unix.IPPROTO_UDP, DstPort: 53})
	if got, want := flowIDs(dnsUDP), []uint32{1, 3, 4, 5}; !slices.Equal(got, want) {
		t.Fatalf("dnsUDP IDs = %v want %v", got, want)
	}

	// UNREPLIED UDP only (spares ALL ASSURED flows 1, 3, 4, 7, 8, 9, 12 + TCP flows 10, 11).
	unrepliedAll := SelectPressureFlows(table, PressureFlowFilter{Proto: unix.IPPROTO_UDP, UnrepliedOnly: true})
	if got, want := flowIDs(unrepliedAll), []uint32{2, 5, 6}; !slices.Equal(got, want) {
		t.Fatalf("unrepliedAll IDs = %v want %v", got, want)
	}

	// UNREPLIED DNS udp/53 only.
	unrepliedDNS := SelectPressureFlows(table, PressureFlowFilter{Proto: unix.IPPROTO_UDP, DstPort: 53, UnrepliedOnly: true})
	if got, want := flowIDs(unrepliedDNS), []uint32{5}; !slices.Equal(got, want) {
		t.Fatalf("unrepliedDNS IDs = %v want %v", got, want)
	}

	// Peer Nebula udp/45670 (must match both outbound id=7 and inbound id=8, sparing healthy peer id=9).
	peerFlows := SelectPressureFlows(table, PressureFlowFilter{
		Proto:   unix.IPPROTO_UDP,
		DstPort: 45670,
		PeerIPs: []net.IP{net.ParseIP("195.201.10.6")},
	})
	if got, want := flowIDs(peerFlows), []uint32{7, 8}; !slices.Equal(got, want) {
		t.Fatalf("peerFlows IDs = %v want %v", got, want)
	}
}

func TestSelectDeadPodUDPFlows_IPv4IPv6AndDNATSafety(t *testing.T) {
	table := realisticConntrackTable()

	targets := ExtractUDPConntrackDNATTargets(table)
	for _, want := range []string{"10.244.1.99", "fd00:10:244::99", "10.244.1.10"} {
		if !targets[want] {
			t.Fatalf("ExtractUDPConntrackDNATTargets missing %s: %v", want, targets)
		}
	}
	if targets["8.8.8.8"] {
		t.Fatalf("pure SNAT flow 8.8.8.8 leaked into DNAT targets: %v", targets)
	}

	// Select dead pod IPs (IPv4 + IPv6 + IPv4-mapped input normalization):
	// Must select ONLY flows 1 and 2 — sparing live pod (3), SNAT from dead pod IP (4),
	// TCP DNAT to dead pod (10), Nebula/WireGuard/TCP (7..12).
	selected := SelectDeadPodUDPFlows(table, []string{"::ffff:10.244.1.99", "fd00:10:244::99"})
	if got, want := flowIDs(selected), []uint32{1, 2}; !slices.Equal(got, want) {
		t.Fatalf("SelectDeadPodUDPFlows IDs = %v want %v", got, want)
	}
}

func TestConntrackNetlink_CanaryFlushModesAndFallback(t *testing.T) {
	t.Run("toggle ON drives netlinkx for all pressure and peer flushes without CLI exec", func(t *testing.T) {
		t.Setenv(envnames.EnvNetlinkConntrack, "true")
		envCfg := ConfigFromEnv(EnvDeps{})
		if !envCfg.NetlinkConntrack {
			t.Fatal("EnvNetlinkConntrack=true failed to parse")
		}

		e := fixture(t, &watchdogconf.Config{
			NebulaPort:       45670,
			NetlinkConntrack: "on",
		})
		e.n.cfg.NetlinkConntrack = true

		table := realisticConntrackTable()
		var deletedBatches [][]uint32
		e.n.cfg.conntrackListFn = func(int, netlinkx.ConntrackFilter) ([]netlinkx.ConntrackFlow, error) {
			return slices.Clone(table), nil
		}
		e.n.cfg.conntrackDeleteFn = func(_ int, flows []netlinkx.ConntrackFlow) (int, error) {
			deletedBatches = append(deletedBatches, flowIDs(flows))
			return len(flows), nil
		}

		ctx := context.Background()
		// 1. UNREPLIED flush: :53 batch first ([5]), then non-53 UNREPLIED ([2, 6]).
		e.n.flushUnrepliedUDPConntrack(ctx, checkCT)
		if len(deletedBatches) != 2 || !slices.Equal(deletedBatches[0], []uint32{5}) || !slices.Equal(deletedBatches[1], []uint32{2, 6}) {
			t.Fatalf("unreplied batches = %v want [[5] [2 6]]", deletedBatches)
		}
		// 2. DNS flush: [1, 3, 4, 5].
		deletedBatches = nil
		e.n.flushStaleUDPConntrack(ctx, checkCT)
		if len(deletedBatches) != 1 || !slices.Equal(deletedBatches[0], []uint32{1, 3, 4, 5}) {
			t.Fatalf("dns flush batch = %v want [[1 3 4 5]]", deletedBatches)
		}
		// 3. Peer Nebula flush: [7, 8] only (sparing healthy peer 9).
		deletedBatches = nil
		e.n.flushPeerNebulaConntrack(ctx, checkCT, "195.201.10.6")
		if len(deletedBatches) != 1 || !slices.Equal(deletedBatches[0], []uint32{7, 8}) {
			t.Fatalf("peer flush batch = %v want [[7 8]]", deletedBatches)
		}
		// 4. All-UDP flush: [1..9, 12] (sparing TCP 10, 11).
		deletedBatches = nil
		e.n.flushStaleUDPConntrackAll(ctx, checkCT)
		if len(deletedBatches) != 1 || !slices.Equal(deletedBatches[0], []uint32{1, 2, 3, 4, 5, 6, 7, 8, 9, 12}) {
			t.Fatalf("all-UDP flush batch = %v", deletedBatches)
		}

		if len(e.host.Cmds()) != 0 {
			t.Fatalf("netlink conntrack canary ran CLI commands: %v", e.host.Cmds())
		}
		for _, action := range []string{"flush_unreplied", "flush", "flush_peer", "flush_udp"} {
			if got := promtest.ToFloat64(e.n.actions.WithLabelValues(checkCT, action)); got <= 0 {
				t.Fatalf("missing metric increment for action=%q", action)
			}
		}
	})

	t.Run("WD_NETLINK_CONNTRACK=off vetoes env toggle and falls back to conntrack CLI", func(t *testing.T) {
		e := fixture(t, &watchdogconf.Config{NetlinkConntrack: "off"})
		e.n.cfg.NetlinkConntrack = true
		e.n.cfg.conntrackListFn = func(int, netlinkx.ConntrackFilter) ([]netlinkx.ConntrackFlow, error) {
			return nil, errors.New("netlink must not run when WD_NETLINK_CONNTRACK=off")
		}
		e.n.flushStaleUDPConntrack(context.Background(), checkCT)
		if !e.host.Ran("conntrack -D -p udp --dport 53") {
			t.Fatalf("expected conntrack CLI fallback when vetoed, cmds=%v", e.host.Cmds())
		}
	})

	t.Run("unreplied flush skips delete when all flows are ASSURED", func(t *testing.T) {
		e := fixture(t, &watchdogconf.Config{NetlinkConntrack: "on"})
		e.n.cfg.conntrackListFn = func(int, netlinkx.ConntrackFilter) ([]netlinkx.ConntrackFlow, error) {
			return []netlinkx.ConntrackFlow{
				w7Flow(1, unix.AF_INET, unix.IPPROTO_UDP, netlinkx.IPSConfirmed|netlinkx.IPSSeenReply|netlinkx.IPSAssured,
					"10.244.1.5", "1.1.1.1", 40001, 53,
					"1.1.1.1", "10.244.1.5", 53, 40001),
			}, nil
		}
		deleteCalls := 0
		e.n.cfg.conntrackDeleteFn = func(_ int, flows []netlinkx.ConntrackFlow) (int, error) {
			deleteCalls++
			return len(flows), nil
		}
		e.n.flushUnrepliedUDPConntrack(context.Background(), checkCT)
		if deleteCalls != 0 {
			t.Fatalf("deleteCalls = %d want 0 when only ASSURED flows exist", deleteCalls)
		}
	})
}

func TestDeadPodUDPConntrackDNAT_NetlinkCanary(t *testing.T) {
	e := fixture(t, &watchdogconf.Config{NetlinkConntrack: "on"})
	e.n.cfg.ConntrackDeadPodUDPFlush = true
	// Plant an unrelated table file to prove netlink mode reads ctnetlink, not files/CLI.
	e.n.cfg.ConntrackTableFile = filepath.Join(t.TempDir(), "should-not-read")

	cs := testutil.FakeKube(
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
			Spec:       corev1.NodeSpec{PodCIDRs: []string{"10.244.0.0/16", "fd00:10:244::/64"}},
			Status: corev1.NodeStatus{
				Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.244.9.9"}},
			},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "live-pod", Namespace: "default"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.1.10"},
		},
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{Name: "ep-live", Namespace: "default"},
			Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"10.244.1.30"}}},
		},
	)
	e.n.cfg.Client = cs

	flows := append(realisticConntrackTable(),
		// EndpointSlice pod must ALSO be spared even though Pod object isn't listed.
		w7Flow(20, unix.AF_INET, unix.IPPROTO_UDP, netlinkx.IPSConfirmed|netlinkx.IPSSeenReply|netlinkx.IPSDstNAT,
			"10.244.1.5", "10.96.0.20", 40020, 5353,
			"10.244.1.30", "10.244.1.5", 5353, 40020),
	)
	var deletedIDs []uint32
	e.n.cfg.conntrackListFn = func(int, netlinkx.ConntrackFilter) ([]netlinkx.ConntrackFlow, error) {
		return slices.Clone(flows), nil
	}
	e.n.cfg.conntrackDeleteFn = func(_ int, batch []netlinkx.ConntrackFlow) (int, error) {
		for _, f := range batch {
			deletedIDs = append(deletedIDs, f.ID)
		}
		return len(batch), nil
	}

	// Cycle 1: streak=1 (confirming, no delete yet).
	e.n.checkDeadPodUDPConntrackDNAT(context.Background())
	if len(deletedIDs) != 0 {
		t.Fatalf("cycle 1 deleted prematurely: %v", deletedIDs)
	}

	// Cycle 2: streak=2 -> deletes ONLY dead IPv4 pod (id=1) & dead IPv6 pod (id=2).
	e.n.checkDeadPodUDPConntrackDNAT(context.Background())
	slices.Sort(deletedIDs)
	if !slices.Equal(deletedIDs, []uint32{1, 2}) {
		t.Fatalf("deleted flow IDs = %v want [1 2] (sparing live pod 3, SNAT 4, TCP 10, EndpointSlice 20)", deletedIDs)
	}
	if len(e.host.Cmds()) != 0 {
		t.Fatalf("dead-pod netlink canary invoked CLI commands: %v", e.host.Cmds())
	}
	if got := promtest.ToFloat64(e.n.actions.WithLabelValues(checkCT, "flush_dead_pod")); got != 2 {
		t.Fatalf("flush_dead_pod = %v want 2", got)
	}
	logs := logLines(t, e)
	if !strings.Contains(logs, "ACTION: flushed dead-pod udp conntrack DNAT entries for 10.244.1.99") ||
		!strings.Contains(logs, "ACTION: flushed dead-pod udp conntrack DNAT entries for fd00:10:244::99") {
		t.Fatalf("missing dead-pod action logs:\n%s", logs)
	}
}

func TestConntrackNetlink_RatioAndDropSpikeUseNetlinkWhenEnabled(t *testing.T) {
	t.Run("high table ratio drives unreplied netlink flush", func(t *testing.T) {
		e := fixture(t, &watchdogconf.Config{NetlinkConntrack: "on"})
		e.n.cfg.ConntrackStatFile = filepath.Join(filepath.Dir(e.ctcount), "nf_conntrack_stat")
		// High ratio (0.95) triggers flushUnrepliedUDPConntrack via checkConntrack.
		testutil.WriteFile(t, e.ctcount, "9500\n")
		testutil.WriteFile(t, e.ctmax, "10000\n")
		testutil.WriteFile(t, e.n.cfg.ConntrackStatFile,
			"entries  searched found new invalid ignore delete delete_list insert insert_failed drop early_drop icmp_error expect_new expect_create expect_delete search_restart\n"+
				"00000000 0        0     0   0       0      0      0           0      0             0    0          0          0          0             0             0\n")

		var deleted []uint32
		e.n.cfg.conntrackListFn = func(int, netlinkx.ConntrackFilter) ([]netlinkx.ConntrackFlow, error) {
			return realisticConntrackTable(), nil
		}
		e.n.cfg.conntrackDeleteFn = func(_ int, flows []netlinkx.ConntrackFlow) (int, error) {
			for _, f := range flows {
				deleted = append(deleted, f.ID)
			}
			return len(flows), nil
		}

		e.n.Cycle(context.Background())

		if e.host.Ran("conntrack") {
			t.Fatalf("Cycle with NetlinkConntrack=on ran conntrack CLI: %v", e.host.Cmds())
		}
		if !stateExists(e, latchdefs.LatchConntrackPressure) {
			t.Fatal("expected conntrack pressure latch to arm at 95%")
		}
		slices.Sort(deleted)
		if !slices.Equal(deleted, []uint32{2, 5, 6}) {
			t.Fatalf("Cycle deleted IDs = %v want [2 5 6]", deleted)
		}
	})

	t.Run("drop spike drives all-UDP netlink flush and error path logs safely", func(t *testing.T) {
		e := fixture(t, &watchdogconf.Config{NetlinkConntrack: "on"})
		e.n.cfg.ConntrackStatFile = filepath.Join(filepath.Dir(e.ctcount), "nf_conntrack_stat")
		testutil.WriteFile(t, e.ctcount, "1000\n")
		testutil.WriteFile(t, e.ctmax, "10000\n")
		// Seed baseline drop=0, then spike drop=80 (>= conntrackDropSpike 50) on cycle 2.
		testutil.WriteFile(t, e.n.cfg.ConntrackStatFile,
			"entries  searched found new invalid ignore delete delete_list insert insert_failed drop early_drop icmp_error expect_new expect_create expect_delete search_restart\n"+
				"00000000 0        0     0   0       0      0      0           0      0             0    0          0          0          0             0             0\n")
		e.n.Cycle(context.Background())

		var deleted []uint32
		e.n.cfg.conntrackListFn = func(int, netlinkx.ConntrackFilter) ([]netlinkx.ConntrackFlow, error) {
			return realisticConntrackTable(), nil
		}
		e.n.cfg.conntrackDeleteFn = func(_ int, flows []netlinkx.ConntrackFlow) (int, error) {
			for _, f := range flows {
				deleted = append(deleted, f.ID)
			}
			return len(flows), nil
		}
		testutil.WriteFile(t, e.n.cfg.ConntrackStatFile,
			"entries  searched found new invalid ignore delete delete_list insert insert_failed drop early_drop icmp_error expect_new expect_create expect_delete search_restart\n"+
				"00000000 0        0     0   0       0      0      0           0      0             80   0          0          0          0             0             0\n")
		e.n.Cycle(context.Background())

		if e.host.Ran("conntrack") {
			t.Fatalf("drop spike with NetlinkConntrack=on ran conntrack CLI: %v", e.host.Cmds())
		}
		slices.Sort(deleted)
		if !slices.Equal(deleted, []uint32{1, 2, 3, 4, 5, 6, 7, 8, 9, 12}) {
			t.Fatalf("drop spike deleted IDs = %v want UDP flows [1..9, 12]", deleted)
		}

		// List failure must skip without metric increment or panic.
		eErr := fixture(t, &watchdogconf.Config{NetlinkConntrack: "on"})
		eErr.n.cfg.conntrackListFn = func(int, netlinkx.ConntrackFilter) ([]netlinkx.ConntrackFlow, error) {
			return nil, errors.New("netlink EPERM")
		}
		eErr.n.flushStaleUDPConntrackAll(context.Background(), checkCT)
		if got := promtest.ToFloat64(eErr.n.actions.WithLabelValues(checkCT, "flush_udp")); got != 0 {
			t.Fatalf("flush_udp = %v want 0 on netlink list error", got)
		}
		if !strings.Contains(logLines(t, eErr), "netlink EPERM") {
			t.Fatalf("expected error log on netlink list failure:\n%s", logLines(t, eErr))
		}
	})
}

func TestCheckConntrack_SharesSingleDumpPerCycleAcrossSubChecks(t *testing.T) {
	e := fixture(t, &watchdogconf.Config{NetlinkConntrack: "on"})
	e.n.cfg.ConntrackDeadPodUDPFlush = true
	e.n.cfg.ConntrackStatFile = filepath.Join(filepath.Dir(e.ctcount), "nf_conntrack_stat")
	e.n.cfg.Client = testutil.FakeKube(
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
			Spec:       corev1.NodeSpec{PodCIDRs: []string{"10.244.0.0/16", "fd00:10:244::/64"}},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "live-pod", Namespace: "default"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.1.10"},
		},
	)

	// Cycle 1: baseline stats, ratio=0.95 (high -> unreplied flush + dead-pod DNAT streak=1).
	testutil.WriteFile(t, e.ctcount, "9500\n")
	testutil.WriteFile(t, e.ctmax, "10000\n")
	testutil.WriteFile(t, e.n.cfg.ConntrackStatFile,
		"entries  searched found new invalid ignore delete delete_list insert insert_failed drop early_drop icmp_error expect_new expect_create expect_delete search_restart\n"+
			"00000000 0        0     0   0       0      0      0           0      0             0    0          0          0          0             0             0\n")

	var listCalls int
	var gotFilters []netlinkx.ConntrackFilter
	var deletedIDs []uint32
	e.n.cfg.conntrackListFn = func(_ int, filter netlinkx.ConntrackFilter) ([]netlinkx.ConntrackFlow, error) {
		listCalls++
		gotFilters = append(gotFilters, filter)
		return realisticConntrackTable(), nil
	}
	e.n.cfg.conntrackDeleteFn = func(_ int, flows []netlinkx.ConntrackFlow) (int, error) {
		for _, f := range flows {
			deletedIDs = append(deletedIDs, f.ID)
		}
		return len(flows), nil
	}

	e.n.checkConntrack(context.Background())
	if listCalls != 1 {
		t.Fatalf("cycle 1 conntrackListFn calls = %d, want 1", listCalls)
	}
	if gotFilters[0] != (netlinkx.ConntrackFilter{Proto: unix.IPPROTO_UDP}) {
		t.Fatalf("cycle 1 filter = %+v, want {Proto: UDP}", gotFilters[0])
	}
	slices.Sort(deletedIDs)
	if !slices.Equal(deletedIDs, []uint32{2, 5, 6}) {
		t.Fatalf("cycle 1 deleted = %v, want [2 5 6]", deletedIDs)
	}
	// Evicted unreplied flow 2 (fd00:10:244::99) should NOT stay tracked by deadPodDNATStreak,
	// whereas ASSURED dead-pod flow 1 (10.244.1.99) should have streak=1.
	if e.n.deadPodDNATStreak["fd00:10:244::99"] != 0 || e.n.deadPodDNATStreak["10.244.1.99"] != 1 {
		t.Fatalf("deadPodDNATStreak = %v, want 10.244.1.99=1 and fd00:10:244::99 absent", e.n.deadPodDNATStreak)
	}

	// Cycle 2: ratio drops to 0.50, insert_failed +20 AND drop +80 (triggers drop spike + dead-pod flush).
	// Unreplied cooldown is active, drop spike runs all-UDP flush, dead-pod reuses the SAME dump!
	listCalls = 0
	gotFilters = nil
	deletedIDs = nil
	testutil.WriteFile(t, e.ctcount, "5000\n")
	testutil.WriteFile(t, e.n.cfg.ConntrackStatFile,
		"entries  searched found new invalid ignore delete delete_list insert insert_failed drop early_drop icmp_error expect_new expect_create expect_delete search_restart\n"+
			"00000000 0        0     0   0       0      0      0           0      14            50   0          0          0          0             0             0\n")

	e.n.checkConntrack(context.Background())
	if listCalls != 1 {
		t.Fatalf("cycle 2 conntrackListFn calls = %d, want 1", listCalls)
	}

	// Cycle 3: normal cycle (only dead-pod check active) must request {Proto: UDP, DNATOnly: true}.
	listCalls = 0
	gotFilters = nil
	e.n.checkConntrack(context.Background())
	if listCalls != 1 || gotFilters[0] != (netlinkx.ConntrackFilter{Proto: unix.IPPROTO_UDP, DNATOnly: true}) {
		t.Fatalf("cycle 3 calls=%d filters=%+v, want 1 call with Proto=UDP,DNATOnly=true", listCalls, gotFilters)
	}
}

func TestCheckConntrack_DeadPodMultipleIPsDeletesEachFlowOnceAndInvalidatesOnPartialErr(t *testing.T) {
	e := fixture(t, &watchdogconf.Config{NetlinkConntrack: "on"})
	e.n.cfg.ConntrackDeadPodUDPFlush = true
	e.n.cfg.ConntrackStatFile = filepath.Join(filepath.Dir(e.ctcount), "nf_conntrack_stat")
	e.n.cfg.Client = testutil.FakeKube(
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
			Spec:       corev1.NodeSpec{PodCIDRs: []string{"10.244.0.0/16"}},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "live-pod", Namespace: "default"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.1.10"},
		},
	)
	testutil.WriteFile(t, e.ctcount, "100\n")
	testutil.WriteFile(t, e.ctmax, "10000\n")
	testutil.WriteFile(t, e.n.cfg.ConntrackStatFile,
		"entries  searched found new invalid ignore delete delete_list insert insert_failed drop early_drop icmp_error expect_new expect_create expect_delete search_restart\n"+
			"00000000 0        0     0   0       0      0      0           0      0             0    0          0          0          0             0             0\n")

	established := netlinkx.IPSConfirmed | netlinkx.IPSSeenReply | netlinkx.IPSAssured
	deadFlows := func() []netlinkx.ConntrackFlow {
		return []netlinkx.ConntrackFlow{
			w7Flow(11, unix.AF_INET, unix.IPPROTO_UDP, established|netlinkx.IPSDstNAT,
				"10.244.1.5", "10.96.0.10", 40011, 53,
				"10.244.1.98", "10.244.1.5", 5353, 40011),
			w7Flow(12, unix.AF_INET, unix.IPPROTO_UDP, established|netlinkx.IPSDstNAT,
				"10.244.1.5", "10.96.0.10", 40012, 53,
				"10.244.1.99", "10.244.1.5", 5353, 40012),
		}
	}

	var listCalls int
	var deletedIDs []uint32
	e.n.cfg.conntrackListFn = func(int, netlinkx.ConntrackFilter) ([]netlinkx.ConntrackFlow, error) {
		listCalls++
		return deadFlows(), nil
	}
	e.n.cfg.conntrackDeleteFn = func(_ int, flows []netlinkx.ConntrackFlow) (int, error) {
		for _, f := range flows {
			deletedIDs = append(deletedIDs, f.ID)
		}
		return len(flows), nil
	}

	// Cycle 1 reaches streak=1 (confirm=2); Cycle 2 flushes BOTH dead pod IPs inside one checkConntrack cycle.
	e.n.checkConntrack(context.Background())
	if len(deletedIDs) != 0 {
		t.Fatalf("cycle 1 deleted unexpectedly: %v", deletedIDs)
	}
	e.n.checkConntrack(context.Background())
	if len(deletedIDs) != 2 {
		t.Fatalf("cycle 2 deleted %v (len=%d), want exactly 2 unique deletes (slice aliasing check)",
			deletedIDs, len(deletedIDs))
	}
	slices.Sort(deletedIDs)
	if !slices.Equal(deletedIDs, []uint32{11, 12}) {
		t.Fatalf("cycle 2 deleted IDs = %v, want [11 12]", deletedIDs)
	}

	// Partial delete failure (deleted > 0 && err != nil) must invalidate ctCycle.
	listCalls = 0
	e.n.ctCycle = &conntrackCycleCache{}
	flows, err := e.n.listConntrack(1, netlinkx.ConntrackFilter{Proto: unix.IPPROTO_UDP, DNATOnly: true})
	if err != nil || len(flows) != 2 || listCalls != 1 {
		t.Fatalf("initial listConntrack = (len=%d, calls=%d, err=%v)", len(flows), listCalls, err)
	}
	e.n.cfg.conntrackDeleteFn = func(int, []netlinkx.ConntrackFlow) (int, error) {
		return 1, errors.New("partial netlink delete error")
	}
	deleted, derr := e.n.deleteSelectedConntrack(1, flows[:1])
	if derr == nil || deleted != 1 {
		t.Fatalf("deleteSelectedConntrack = (%d, %v), want (1, err)", deleted, derr)
	}
	if e.n.ctCycle.loaded || e.n.ctCycle.flows != nil {
		t.Fatalf("expected ctCycle invalidated on partial delete failure, got %+v", e.n.ctCycle)
	}
	if _, err := e.n.listConntrack(1, netlinkx.ConntrackFilter{Proto: unix.IPPROTO_UDP, DNATOnly: true}); err != nil {
		t.Fatal(err)
	}
	if listCalls != 2 {
		t.Fatalf("listCalls after partial-delete invalidation = %d, want 2", listCalls)
	}
}
