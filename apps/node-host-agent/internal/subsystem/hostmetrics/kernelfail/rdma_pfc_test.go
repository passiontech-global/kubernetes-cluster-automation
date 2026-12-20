// rdma_pfc_test.go — Wave 19 (#9) RoCEv2 ECN/CNP hw_counters & IEEE 802.1Qbb
// netdev ethtool PFC pause-storm tests (including backward clock-jump clamp
// and graceful skip when ethtool stats are unsupported).
package kernelfail

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func seedRDMAPort(t *testing.T, ibDir, hca, port, iface string, xmitData, cnp, ecn string) string {
	t.Helper()
	p := filepath.Join(ibDir, hca, "ports", port)
	testutil.WriteFile(t, filepath.Join(p, "state"), "4: ACTIVE\n")
	testutil.WriteFile(t, filepath.Join(p, "phys_state"), "5: LinkUp\n")
	testutil.WriteFile(t, filepath.Join(p, "rate"), "200 Gb/sec (4X HDR)\n")
	testutil.WriteFile(t, filepath.Join(p, "counters", "port_xmit_data"), xmitData+"\n")
	testutil.WriteFile(t, filepath.Join(p, "hw_counters", "rp_cnp_handled"), cnp+"\n")
	testutil.WriteFile(t, filepath.Join(p, "hw_counters", "np_ecn_marked_roce_packets"), ecn+"\n")
	if iface != "" {
		testutil.WriteFile(t, filepath.Join(p, "gid_attrs", "ndevs", "0"), iface+"\n")
	}
	return p
}

func TestRDMAEthtoolPFCPauseStormAndClockJumpClamp(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ibDir := filepath.Join(root, "sys", "class", "infiniband")
	textDir := filepath.Join(root, "textfile")
	logFile := filepath.Join(root, "watchdog.log")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clk := timex.NewCell(func() time.Time { return now })

	p := seedRDMAPort(t, ibDir, "mlx5_0", "1", "ens3f0np0", "100000", "10", "5")
	pfcStats := "NIC statistics:\n  rx_prio3_pause: 100\n  tx_prio3_pause: 50\n"

	r := New(Deps{
		StateDir:         stateDir,
		HostRoot:         root,
		TextfileDir:      textDir,
		SysInfiniBandDir: ibDir,
		Clock:            clk,
		Store:            hoststate.New(stateDir, logFile, clk.Now, nil),
		RunHostCmd: func(_ context.Context, argv ...string) (string, error) {
			if len(argv) == 3 && argv[0] == "ethtool" && argv[1] == "-S" && argv[2] == "ens3f0np0" {
				return pfcStats, nil
			}
			return "", errors.New("unexpected cmd")
		},
	})

	ctx := context.Background()
	// Tick 0: baseline.
	r.updateRDMAFabricCtx(ctx)

	// Tick 1: pause surge (+500) with flat xmit_data (+0) — streak 1 (not confirmed yet).
	now = now.Add(30 * time.Second)
	pfcStats = "NIC statistics:\n  rx_prio3_pause: 600\n  tx_prio3_pause: 50\n"
	r.updateRDMAFabricCtx(ctx)
	if r.rdma.pfcStormStreak["mlx5_0/1"] != 1 {
		t.Fatalf("expected pfcStormStreak=1, got %d", r.rdma.pfcStormStreak["mlx5_0/1"])
	}

	// Backward clock jump resets streak and re-baselines cleanly.
	now = now.Add(-60 * time.Second)
	pfcStats = "NIC statistics:\n  rx_prio3_pause: 1200\n  tx_prio3_pause: 50\n"
	r.updateRDMAFabricCtx(ctx)
	if r.rdma.pfcStormStreak["mlx5_0/1"] != 0 {
		t.Fatalf("backward clock jump must reset pfcStormStreak, got %d", r.rdma.pfcStormStreak["mlx5_0/1"])
	}

	// Two consecutive forward surge ticks with flat xmit_data confirm pfc_pause_storm.
	now = now.Add(30 * time.Second)
	pfcStats = "NIC statistics:\n  rx_prio3_pause: 2000\n  tx_prio3_pause: 50\n"
	r.updateRDMAFabricCtx(ctx)
	now = now.Add(30 * time.Second)
	pfcStats = "NIC statistics:\n  rx_prio3_pause: 2800\n  tx_prio3_pause: 50\n"
	r.updateRDMAFabricCtx(ctx)
	if r.rdma.pfcStormStreak["mlx5_0/1"] != 2 {
		t.Fatalf("expected pfcStormStreak=2, got %d", r.rdma.pfcStormStreak["mlx5_0/1"])
	}
	promBytes, err := os.ReadFile(filepath.Join(textDir, rdmaPFCPromFile))
	if err != nil {
		t.Fatalf("read rdma pfc prom: %v", err)
	}
	if !strings.Contains(string(promBytes), `node_host_agent_rdma_pfc_pause_storm{port="mlx5_0/1"} 1`) {
		t.Fatalf("expected pfc_pause_storm=1 in prom:\n%s", string(promBytes))
	}

	// Sustained across rdmaDegradedWindow latches LatchRDMAFabricDegraded.
	now = now.Add(rdmaDegradedWindow)
	pfcStats = "NIC statistics:\n  rx_prio3_pause: 3600\n  tx_prio3_pause: 50\n"
	r.updateRDMAFabricCtx(ctx)
	if !r.deps.Store.Exists(latchdefs.LatchRDMAFabricDegraded) {
		t.Fatal("expected LatchRDMAFabricDegraded to latch on sustained PFC pause storm")
	}

	// Forwarding progress resumes (xmit_data grows) -> storm streak clears.
	now = now.Add(30 * time.Second)
	testutil.WriteFile(t, filepath.Join(p, "counters", "port_xmit_data"), "200000\n")
	pfcStats = "NIC statistics:\n  rx_prio3_pause: 4000\n  tx_prio3_pause: 50\n"
	r.updateRDMAFabricCtx(ctx)
	if r.rdma.pfcStormStreak["mlx5_0/1"] != 0 {
		t.Fatalf("xmit_data progress must clear pfcStormStreak, got %d", r.rdma.pfcStormStreak["mlx5_0/1"])
	}
}

func TestRDMARoCEECNCNPStormWithUnsupportedEthtoolGracefulSkip(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ibDir := filepath.Join(root, "sys", "class", "infiniband")
	textDir := filepath.Join(root, "textfile")
	logFile := filepath.Join(root, "watchdog.log")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clk := timex.NewCell(func() time.Time { return now })

	p := seedRDMAPort(t, ibDir, "mlx5_1", "1", "eth1", "1000", "0", "0")
	ethtoolCalls := 0
	r := New(Deps{
		StateDir:         stateDir,
		HostRoot:         root,
		TextfileDir:      textDir,
		SysInfiniBandDir: ibDir,
		Clock:            clk,
		Store:            hoststate.New(stateDir, logFile, clk.Now, nil),
		RunHostCmd: func(_ context.Context, argv ...string) (string, error) {
			ethtoolCalls++
			return "no stats available", errors.New("exit status 94")
		},
	})

	ctx := context.Background()
	r.updateRDMAFabricCtx(ctx)
	now = now.Add(30 * time.Second)
	testutil.WriteFile(t, filepath.Join(p, "hw_counters", "rp_cnp_handled"), "2000\n")
	r.updateRDMAFabricCtx(ctx)
	now = now.Add(30 * time.Second)
	testutil.WriteFile(t, filepath.Join(p, "hw_counters", "rp_cnp_handled"), "4500\n")
	r.updateRDMAFabricCtx(ctx)

	if ethtoolCalls != 1 {
		t.Fatalf("unsupported ethtool should be negatively cached, got %d calls", ethtoolCalls)
	}
	if r.rdma.ecnCNPStreak["mlx5_1/1"] != 2 {
		t.Fatalf("expected ecnCNPStreak=2, got %d", r.rdma.ecnCNPStreak["mlx5_1/1"])
	}
}

// assertOpenMetricsContiguousFamilies checks OpenMetrics / node_exporter
// textfile-collector invariants: each metric family has at most one # HELP and
// one # TYPE header, and all samples for a family appear contiguously with zero
// interleaving across families.
func assertOpenMetricsContiguousFamilies(t *testing.T, body string) map[string]int {
	t.Helper()
	finished := map[string]bool{}
	seenHelp := map[string]bool{}
	seenType := map[string]bool{}
	sampleCounts := map[string]int{}
	curFamily := ""

	for line := range strings.SplitSeq(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "# HELP "):
			fields := strings.Fields(line)
			if len(fields) < 4 {
				t.Fatalf("malformed HELP line: %q", line)
			}
			fam := fields[2]
			if seenHelp[fam] {
				t.Fatalf("duplicate # HELP for %s:\n%s", fam, body)
			}
			if curFamily != "" && curFamily != fam {
				finished[curFamily] = true
			}
			if finished[fam] {
				t.Fatalf("interleaved family %s reappeared after closing:\n%s", fam, body)
			}
			seenHelp[fam] = true
			curFamily = fam
		case strings.HasPrefix(line, "# TYPE "):
			fields := strings.Fields(line)
			if len(fields) != 4 {
				t.Fatalf("malformed TYPE line: %q", line)
			}
			fam := fields[2]
			if seenType[fam] {
				t.Fatalf("duplicate # TYPE for %s:\n%s", fam, body)
			}
			if curFamily != "" && curFamily != fam {
				finished[curFamily] = true
			}
			if finished[fam] {
				t.Fatalf("interleaved # TYPE for %s:\n%s", fam, body)
			}
			seenType[fam] = true
			curFamily = fam
		case strings.HasPrefix(line, "#"):
			continue
		default:
			fam := line
			if idx := strings.IndexAny(fam, "{ "); idx > 0 {
				fam = fam[:idx]
			}
			if !seenType[fam] {
				t.Fatalf("sample for %s appeared before # TYPE:\n%s", fam, body)
			}
			if curFamily != fam {
				t.Fatalf("interleaved sample for %s while inside family %s:\n%s", fam, curFamily, body)
			}
			sampleCounts[fam]++
		}
	}
	return sampleCounts
}

func TestRDMAPFCMultiHCAOpenMetricsContiguousAndClearsStaleProm(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ibDir := filepath.Join(root, "sys", "class", "infiniband")
	textDir := filepath.Join(root, "textfile")
	logFile := filepath.Join(root, "watchdog.log")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clk := timex.NewCell(func() time.Time { return now })

	p0 := seedRDMAPort(t, ibDir, "mlx5_0", "1", "ens3f0np0", "100000", "10", "5")
	p1 := seedRDMAPort(t, ibDir, "mlx5_1", "1", "ens4f0np0", "100000", "20", "15")

	statsByIface := map[string]string{
		"ens3f0np0": "NIC statistics:\n  rx_prio3_pause: 100\n",
		"ens4f0np0": "NIC statistics:\n  rx_prio3_pause: 200\n",
	}
	r := New(Deps{
		StateDir:         stateDir,
		HostRoot:         root,
		TextfileDir:      textDir,
		SysInfiniBandDir: ibDir,
		Clock:            clk,
		Store:            hoststate.New(stateDir, logFile, clk.Now, nil),
		RunHostCmd: func(_ context.Context, argv ...string) (string, error) {
			if len(argv) == 3 && argv[0] == "ethtool" && argv[1] == "-S" {
				if out, ok := statsByIface[argv[2]]; ok {
					return out, nil
				}
			}
			return "", errors.New("unexpected cmd")
		},
	})

	ctx := context.Background()
	// Tick 0: baseline.
	r.updateRDMAFabricCtx(ctx)

	// Tick 1 & Tick 2: PFC pause surge on both HCAs with flat xmit_data.
	for _, delta := range []int{500, 1000} {
		now = now.Add(30 * time.Second)
		testutil.WriteFile(t, filepath.Join(p0, "hw_counters", "rp_cnp_handled"), "50\n")
		testutil.WriteFile(t, filepath.Join(p1, "hw_counters", "rp_cnp_handled"), "80\n")
		statsByIface["ens3f0np0"] = "NIC statistics:\n  rx_prio3_pause: " + string(rune('0'+delta/500)) + "600\n"
		statsByIface["ens4f0np0"] = "NIC statistics:\n  rx_prio3_pause: " + string(rune('0'+delta/500)) + "700\n"
		r.updateRDMAFabricCtx(ctx)
	}

	promPath := filepath.Join(textDir, rdmaPFCPromFile)
	promBytes, err := os.ReadFile(promPath)
	if err != nil {
		t.Fatalf("read multi-HCA prom: %v", err)
	}
	counts := assertOpenMetricsContiguousFamilies(t, string(promBytes))
	for _, fam := range []string{
		"node_host_agent_rdma_roce_cnp_handled_delta",
		"node_host_agent_rdma_roce_ecn_marked_delta",
		"node_host_agent_rdma_pfc_pause_delta",
		"node_host_agent_rdma_pfc_pause_storm",
	} {
		if counts[fam] != 2 {
			t.Fatalf("family %s sample count = %d, want 2:\n%s", fam, counts[fam], string(promBytes))
		}
	}
	if !strings.Contains(string(promBytes), `node_host_agent_rdma_pfc_pause_storm{port="mlx5_0/1"} 1`) ||
		!strings.Contains(string(promBytes), `node_host_agent_rdma_pfc_pause_storm{port="mlx5_1/1"} 1`) {
		t.Fatalf("expected both HCAs in pfc_pause_storm=1:\n%s", string(promBytes))
	}

	// Bring both ports DOWN -> len(pfcSamples) == 0 must clear/remove stale .prom
	// so rdma_pfc_pause_storm 1 never pins forever.
	now = now.Add(30 * time.Second)
	testutil.WriteFile(t, filepath.Join(p0, "state"), "1: DOWN\n")
	testutil.WriteFile(t, filepath.Join(p0, "phys_state"), "2: Polling\n")
	testutil.WriteFile(t, filepath.Join(p1, "state"), "1: DOWN\n")
	testutil.WriteFile(t, filepath.Join(p1, "phys_state"), "2: Polling\n")
	r.updateRDMAFabricCtx(ctx)

	if data, rerr := os.ReadFile(promPath); rerr == nil && strings.Contains(string(data), "node_host_agent_rdma_pfc_pause_storm") {
		t.Fatalf("stale pfc_pause_storm remained pinned after ports went down:\n%s", string(data))
	}
}
