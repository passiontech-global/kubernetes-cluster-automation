// audit_and_wave3_test.go — regression tests for Wave 1 kernelfail audit fixes
// (neighbor double-flush, HoldLocalAction on neighbor & bpf_jit_limit,
// persisted kernel-modules baseline across restarts, ethtool -S rate-limiting)
// and Wave 3 P2 #5 NIC IRQ/softnet/softirq/RSS/ksoftirqd skew detection.
package kernelfail

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestNeighborBumpClearsPendingNoDoubleFlush(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })
	f.deps.NeighFlushGuard = true
	f.deps.NeighFlushEvictStale = true
	f.deps.NeighFlushEvictNudFailed = true

	// Build a realistic neighbor sysctl dir + ARP table with 100 entries against
	// gc_thresh3=1024 (fill ~9.7%, well below 85% flush ratio). When a kmsg
	// overflow arrives, bumpNeighborGC doubles gc_thresh3 -> 2048 and flushes
	// nud=failed; clearing local pending=false prevents maybeFlushNeighbor from
	// immediately flushing nud=stale and burning the 30m flush budget.
	v4Dir := filepath.Join(f.deps.ProcRoot, "sys", "net", "ipv4", "neigh", "default")
	writePrefailFile(t, filepath.Join(v4Dir, "gc_thresh1"), "128\n")
	writePrefailFile(t, filepath.Join(v4Dir, "gc_thresh2"), "512\n")
	writePrefailFile(t, filepath.Join(v4Dir, "gc_thresh3"), "1024\n")
	arpPath := filepath.Join(f.deps.ProcRoot, "1", "net", "arp")
	var arp strings.Builder
	arp.WriteString("IP address       HW type     Flags       HW address            Mask     Device\n")
	for i := range 100 {
		fmt.Fprintf(&arp, "10.0.0.%d  0x1  0x2  00:11:22:33:44:55  *  eth0\n", i+1)
	}
	writePrefailFile(t, arpPath, arp.String())

	var flushes []string
	f.deps.NeighFlushFn = func(_ context.Context, ipv6 bool, nud string) error {
		if !ipv6 {
			flushes = append(flushes, nud)
		}
		return nil
	}
	f.deps.HostRoot = "/"
	r := New(f.deps)
	r.noteNeighborOverflow("neighbour: arp_cache: neighbor table overflow!")
	r.updateNeighborTable(context.Background())

	// Only bumpNeighborGC's nud=failed flush should have run; nud=stale must NOT have run.
	for _, n := range flushes {
		if n == "stale" {
			t.Fatalf("maybeFlushNeighbor double-flushed nud=stale immediately after bumpNeighborGC: flushes=%v", flushes)
		}
	}
	if _, err := os.Stat(r.statePath("last-neigh-flush-ipv4")); !os.IsNotExist(err) {
		t.Fatal("last-neigh-flush-ipv4 30m budget was burned immediately after bumpNeighborGC")
	}
	got3, ok := neighGCThresh(v4Dir, "gc_thresh3")
	if !ok || got3 != 2048 {
		t.Fatalf("gc_thresh3=%d ok=%v, want 2048", got3, ok)
	}
}

func TestNeighborAndEBPFRespectHoldLocalAction(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })
	f.deps.HostRoot = "/"
	f.deps.NeighFlushGuard = true
	f.deps.NeighFlushEvictStale = true
	f.deps.NeighFlushEvictNudFailed = true

	held := true
	f.deps.Coord = &nodecoord.Coord{
		Now: func() time.Time { return now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			if held {
				return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
			}
			return map[string]string{}, nil
		},
	}

	// Neighbor fixture at 90% fill (900/1000).
	v4Dir := filepath.Join(f.deps.ProcRoot, "sys", "net", "ipv4", "neigh", "default")
	writePrefailFile(t, filepath.Join(v4Dir, "gc_thresh1"), "128\n")
	writePrefailFile(t, filepath.Join(v4Dir, "gc_thresh2"), "512\n")
	writePrefailFile(t, filepath.Join(v4Dir, "gc_thresh3"), "1000\n")
	arpPath := filepath.Join(f.deps.ProcRoot, "1", "net", "arp")
	var arp strings.Builder
	arp.WriteString("IP address       HW type     Flags       HW address            Mask     Device\n")
	for i := range 900 {
		fmt.Fprintf(&arp, "10.0.%d.%d  0x1  0x2  00:11:22:33:44:55  *  eth0\n", i/250, (i%250)+1)
	}
	writePrefailFile(t, arpPath, arp.String())

	// eBPF JIT fixture: 16 GiB RAM, limit 128 MiB, alloc 110 MiB (>80%).
	writePrefailFile(t, filepath.Join(f.deps.ProcRoot, "meminfo"), "MemTotal:       16777216 kB\n")
	jitFile := filepath.Join(f.deps.ProcRoot, "sys", "net", "core", "bpf_jit_limit")
	writePrefailFile(t, jitFile, fmt.Sprintf("%d\n", 128<<20))
	writePrefailFile(t, filepath.Join(f.deps.ProcRoot, "vmallocinfo"),
		fmt.Sprintf("0xffff0000-0xffff1000 %d bpf_jit_alloc_exec+0x0/0x10 pages=1\n", 110<<20))

	flushed := 0
	f.deps.NeighFlushFn = func(_ context.Context, _ bool, _ string) error {
		flushed++
		return nil
	}

	r := New(f.deps)
	// Run 3 ticks while HoldLocalAction is active.
	for range 3 {
		r.updateNeighborTable(context.Background())
		r.updateEBPFPressure(context.Background())
	}

	if flushed != 0 {
		t.Fatalf("neighbor flushed %d times despite HoldLocalAction", flushed)
	}
	if got3, _ := neighGCThresh(v4Dir, "gc_thresh3"); got3 != 1000 {
		t.Fatalf("gc_thresh3 mutated to %d despite HoldLocalAction", got3)
	}
	if gotJIT, _ := ReadBPFJITLimit(f.deps.ProcRoot); gotJIT != 128<<20 {
		t.Fatalf("bpf_jit_limit mutated to %d despite HoldLocalAction", gotJIT)
	}

	// Clear hold -> mutations succeed immediately (budgets were not burned).
	held = false
	now = now.Add(nodecoord.CacheTTL + time.Second)
	r.updateNeighborTable(context.Background())
	r.updateEBPFPressure(context.Background())
	if got3, _ := neighGCThresh(v4Dir, "gc_thresh3"); got3 != 2000 {
		t.Fatalf("gc_thresh3=%d after hold cleared, want 2000", got3)
	}
	if gotJIT, _ := ReadBPFJITLimit(f.deps.ProcRoot); gotJIT != 256<<20 {
		t.Fatalf("bpf_jit_limit=%d after hold cleared, want %d", gotJIT, 256<<20)
	}
}

func TestKernelModulesPersistedBaselineSurvivesRestart(t *testing.T) {
	f := kfixture(t)
	bootFile := filepath.Join(f.deps.ProcRoot, "sys", "kernel", "random", "boot_id")
	writePrefailFile(t, bootFile, "boot-uuid-1\n")
	modFile := filepath.Join(f.deps.ProcRoot, "modules")
	writePrefailFile(t, modFile, "wireguard 262144 0 - Live 0xffffffffc0100000 (O)\n")

	r1 := New(f.deps)
	r1.updateKernelModules()
	if f.deps.Store.Exists(latchdefs.LatchUnexpectedKernelModule) {
		t.Fatal("initial boot baseline must not latch")
	}

	// Rogue module loaded after boot.
	writePrefailFile(t, modFile,
		"wireguard 262144 0 - Live 0xffffffffc0100000 (O)\n"+
			"rootkit_mod 4096 0 - Live 0xffffffffc0400000 (OE)\n")
	r1.updateKernelModules()
	if !f.deps.Store.Exists(latchdefs.LatchUnexpectedKernelModule) {
		t.Fatal("expected LatchUnexpectedKernelModule for rootkit_mod")
	}

	// Simulate agent restart in the SAME boot (new Runner over the same StateDir).
	// It must NOT absorb rootkit_mod into a fresh baseline!
	r2 := New(f.deps)
	r2.updateKernelModules()
	if !f.deps.Store.Exists(latchdefs.LatchUnexpectedKernelModule) {
		t.Fatal("agent restart absorbed rogue module into baseline and cleared latch")
	}

	// Simulate real reboot (new boot_id): baseline re-captures cleanly.
	writePrefailFile(t, bootFile, "boot-uuid-2\n")
	writePrefailFile(t, modFile, "wireguard 262144 0 - Live 0xffffffffc0100000 (O)\n")
	r3 := New(f.deps)
	r3.updateKernelModules()
	if f.deps.Store.Exists(latchdefs.LatchUnexpectedKernelModule) {
		t.Fatal("clean post-reboot baseline should clear latch")
	}
}

func TestThermalUpdateConcurrentReadsRaceFree(t *testing.T) {
	f := kfixture(t)
	cpuDir := filepath.Join(f.deps.HostRoot, "sys", "devices", "system", "cpu", "cpu0", "cpufreq")
	writePrefailFile(t, filepath.Join(cpuDir, "cpuinfo_max_freq"), "3000000\n")
	writePrefailFile(t, filepath.Join(cpuDir, "scaling_cur_freq"), "2700000\n")
	writePrefailFile(t, filepath.Join(cpuDir, "scaling_max_freq"), "3000000\n")
	writePrefailFile(t, filepath.Join(cpuDir, "scaling_governor"), "performance\n")
	r := New(f.deps)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 10 {
			r.updateThermal()
		}
	}()
	go func() {
		defer wg.Done()
		for range 20 {
			_ = r.LatestThermal()
		}
	}()
	wg.Wait()
	if !r.LatestThermal().Sampled {
		t.Fatal("expected sampled thermal snapshot")
	}
}

func TestNICEthtoolStatsRateLimited(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	nf.setCounters(t, 1, 0, 0)

	var statCalls int
	f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
		if len(argv) >= 2 && argv[0] == "ethtool" && argv[1] == "-S" {
			statCalls++
			return "NIC statistics:\n     rx_missed_errors: 0\n     rx_no_buffer_count: 0\n", nil
		}
		return "", execErrNotSupported()
	}

	// T0, +30s, +60s, +90s: only 1 `ethtool -S` fork within 2m interval.
	f.r.updateNICHealthCtx(context.Background())
	nf.now = nf.now.Add(30 * time.Second)
	f.r.updateNICHealthCtx(context.Background())
	nf.now = nf.now.Add(30 * time.Second)
	f.r.updateNICHealthCtx(context.Background())
	nf.now = nf.now.Add(30 * time.Second)
	f.r.updateNICHealthCtx(context.Background())
	if statCalls != 1 {
		t.Fatalf("ethtool -S calls within 2m window = %d, want 1", statCalls)
	}

	// Past ethtoolStatsPollInterval (2m): polls again.
	nf.now = nf.now.Add(ethtoolStatsPollInterval)
	f.r.updateNICHealthCtx(context.Background())
	if statCalls != 2 {
		t.Fatalf("ethtool -S calls after 2m interval = %d, want 2", statCalls)
	}
}

func execErrNotSupported() error {
	return fmt.Errorf("Operation not supported")
}

func TestNICIRQSoftnetSkewAndRSSCollapseObserveOnly(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	nf.setCounters(t, 1, 0, 0)
	textDir := t.TempDir()
	f.r.deps.TextfileDir = textDir

	procRoot := f.r.deps.ProcRoot
	intPath := filepath.Join(procRoot, "interrupts")
	softnetPath := filepath.Join(procRoot, "net", "softnet_stat")
	statPath := filepath.Join(procRoot, "stat")
	ksoft0Stat := filepath.Join(procRoot, "14", "stat")
	ksoft1Stat := filepath.Join(procRoot, "15", "stat")

	var ethtoolLCalls int
	var sawMutateEthtool bool
	f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
		if len(argv) >= 2 && argv[0] == "ethtool" {
			switch argv[1] {
			case "-L":
				sawMutateEthtool = true
				return "", fmt.Errorf("forbidden ethtool -L mutation")
			case "-l":
				ethtoolLCalls++
				return "Channel parameters for eth0:\n" +
					"Pre-set maximums:\n" +
					"RX:\t\t0\nTX:\t\t0\nOther:\t\t0\nCombined:\t8\n" +
					"Current hardware settings:\n" +
					"RX:\t\t0\nTX:\t\t0\nOther:\t\t0\nCombined:\t1\n", nil
			case "-S":
				return "NIC statistics:\n     rx_missed_errors: 0\n     rx_no_buffer_count: 0\n", nil
			}
		}
		return "", nil
	}

	writeTick := func(step uint64) {
		// 4-core host: CPU0 absorbs 900 IRQs per tick while CPU1..3 get 30 each -> 90.9% skew.
		writePrefailFile(t, intPath, fmt.Sprintf(
			"           CPU0       CPU1       CPU2       CPU3\n"+
				" 42:      %5d      %5d      %5d      %5d   IR-PCI-MSI 524288-edge      eth0-TxRx-0\n"+
				" 43:       1000       1000       1000       1000   IR-PCI-MSI 524289-edge      nvme0q1\n",
			1000+step*900, 1000+step*30, 1000+step*30, 1000+step*30))
		// softnet_stat: CPU0 drops/squeezes 100/tick, CPU1..3 drop 5/tick -> ~87% skew.
		writePrefailFile(t, softnetPath, fmt.Sprintf(
			"00010000 %08x %08x 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n"+
				"00010000 %08x %08x 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n"+
				"00010000 %08x %08x 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n"+
				"00010000 %08x %08x 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n",
			step*80, step*20,
			step*4, step*1,
			step*4, step*1,
			step*4, step*1))
		// /proc/stat: CPU0 softirq is 800 of 1000 jiffies per tick (80%).
		writePrefailFile(t, statPath, fmt.Sprintf(
			"cpu  1000 0 1000 1000 0 0 1000 0 0 0\n"+
				"cpu0 %d 0 %d %d 0 0 %d 0 0 0\n"+
				"cpu1 %d 0 %d %d 0 0 %d 0 0 0\n"+
				"cpu2 %d 0 %d %d 0 0 %d 0 0 0\n"+
				"cpu3 %d 0 %d %d 0 0 %d 0 0 0\n",
			100+step*100, 100+step*50, 100+step*50, 100+step*800,
			100+step*100, 100+step*50, 100+step*830, 100+step*20,
			100+step*100, 100+step*50, 100+step*830, 100+step*20,
			100+step*100, 100+step*50, 100+step*830, 100+step*20))
		// ksoftirqd/0 burns 2700 ticks per 30s (90% of 1 core at 100 Hz); ksoftirqd/1 burns 30 ticks (1%).
		writePrefailFile(t, ksoft0Stat, fmt.Sprintf(
			"14 (ksoftirqd/0) S 2 0 0 0 -1 0 0 0 0 0 0 %d 0 0 20 0 1 0 100 0 0\n", 1000+step*2700))
		writePrefailFile(t, ksoft1Stat, fmt.Sprintf(
			"15 (ksoftirqd/1) S 2 0 0 0 -1 0 0 0 0 0 0 %d 0 0 20 0 1 0 101 0 0\n", 1000+step*30))
	}

	// Tick 0 (baseline) + 3 skewed ticks (30s apart) -> streak reaches 3.
	for step := range uint64(4) {
		if step > 0 {
			nf.now = nf.now.Add(30 * time.Second)
		}
		writeTick(step)
		f.r.updateNICHealthCtx(context.Background())
	}

	if sawMutateEthtool {
		t.Fatal("observe-only NIC skew check invoked forbidden `ethtool -L`")
	}
	if ethtoolLCalls != 1 {
		t.Fatalf("ethtool -l calls = %d across 4 ticks within 10m, want 1 (cached)", ethtoolLCalls)
	}
	snap := f.r.LatestNICSkew()
	if !snap.Sampled || !snap.IRQSkewReadable || snap.NumCPUs != 4 {
		t.Fatalf("unexpected NICSkewSnapshot: %+v", snap)
	}
	wantIRQSkew := 900.0 / 990.0
	if math.Abs(snap.IRQSkewRatio-wantIRQSkew) > 0.01 || snap.IRQHotCPU != 0 {
		t.Fatalf("IRQSkewRatio=%.4f hotCPU=%d, want ~%.4f cpu=0", snap.IRQSkewRatio, snap.IRQHotCPU, wantIRQSkew)
	}
	if !snap.SoftnetSkewReady || snap.SoftnetSkewRatio <= 0.70 {
		t.Fatalf("SoftnetSkewReady=%v ratio=%.4f, want >0.70", snap.SoftnetSkewReady, snap.SoftnetSkewRatio)
	}
	if !snap.SoftirqReadable || math.Abs(snap.MaxSoftirqRatio-0.80) > 0.01 {
		t.Fatalf("MaxSoftirqRatio=%.4f readable=%v, want ~0.80", snap.MaxSoftirqRatio, snap.SoftirqReadable)
	}
	if !snap.ChannelsReadable || !snap.RSSQueueCollapsed || snap.CurCombinedChans != 1 || snap.MaxCombinedChans != 8 {
		t.Fatalf("unexpected RSS channel state: %+v", snap)
	}
	if !snap.KsoftirqdReadable || math.Abs(snap.KsoftirqdMaxRatio-0.90) > 0.01 || snap.KsoftirqdHotCPU != 0 {
		t.Fatalf("KsoftirqdMaxRatio=%.4f hotCPU=%d, want ~0.90 cpu=0", snap.KsoftirqdMaxRatio, snap.KsoftirqdHotCPU)
	}
	if snap.SkewStreak != 3 || snap.KsoftirqdStreak != 3 {
		t.Fatalf("streaks = (skew=%d, ksoftirqd=%d), want (3, 3)", snap.SkewStreak, snap.KsoftirqdStreak)
	}
	// Strictly observe-only: HostNetworkProblems must NOT latch from IRQ skew alone.
	if nicLatchSet(f.r) {
		t.Fatal("observe-only NIC IRQ skew armed HostNetworkProblems latch")
	}
	// NIC skew metrics MUST NOT be emitted into node-agent-nic-health.prom
	// (hostmetrics/collect_nic_skew.go is the single emitter for both :9115/metrics
	// and standalone node-watchdog.prom; duplicating them breaks node_exporter textfile scrape).
	if promBytes, err := os.ReadFile(filepath.Join(textDir, nicHealthPromName)); err == nil {
		promStr := string(promBytes)
		for _, forbidden := range []string{
			"node_host_agent_nic_irq_cpu_skew_ratio",
			"node_host_agent_nic_rss_queue_collapsed",
			"node_host_agent_ksoftirqd_cpu_max_ratio",
		} {
			if strings.Contains(promStr, forbidden) {
				t.Fatalf("duplicate skew metric %q must not appear in %s:\n%s", forbidden, nicHealthPromName, promStr)
			}
		}
	}
}

func TestNICDeviceIDsVirtioAndParentPCI(t *testing.T) {
	t.Run("virtio_net_matches_virtio_irqs_and_parent_pci_without_prefix_collision", func(t *testing.T) {
		root := t.TempDir()
		pciDev := filepath.Join(root, "sys", "devices", "pci0000:00", "0000:00:03.0", "virtio1")
		if err := os.MkdirAll(pciDev, 0o755); err != nil {
			t.Fatal(err)
		}
		sysNet := filepath.Join(root, "sys", "class", "net")
		if err := os.MkdirAll(filepath.Join(sysNet, "ens3"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(pciDev, filepath.Join(sysNet, "ens3", "device")); err != nil {
			t.Fatal(err)
		}

		ids := nicDeviceIDs(sysNet, "ens3")
		if len(ids) < 2 || ids[0] != "virtio1" || ids[1] != "0000:00:03.0" {
			t.Fatalf("nicDeviceIDs = %v, want [virtio1 0000:00:03.0]", ids)
		}
		if got := nicPCISlot(sysNet, "ens3"); got != "virtio1" {
			t.Fatalf("nicPCISlot = %q, want virtio1", got)
		}

		interrupts := "" +
			"           CPU0       CPU1\n" +
			" 24:        500         50   PCI-MSI 49153-edge      virtio1-input.0\n" +
			" 25:        100        900   PCI-MSI 49154-edge      virtio10-input.0\n" +
			" 26:         40         10   PCI-MSI 49155-edge      0000:00:03.0-misc\n"
		perCPU, n, ok := parseProcInterruptsForIDs(interrupts, "ens3", ids)
		if !ok || n != 2 {
			t.Fatalf("parseProcInterruptsForIDs ok=%v n=%d", ok, n)
		}
		// Should sum IRQ 24 (virtio1-input.0) + IRQ 26 (parent PCI 0000:00:03.0),
		// and NOT include IRQ 25 (virtio10-input.0).
		if perCPU[0] != 540 || perCPU[1] != 60 {
			t.Fatalf("perCPU = %v, want [540 60]", perCPU)
		}
	})

	t.Run("ethtool_S_unsupported_does_not_block_ethtool_l_and_ksoftirqd_rediscovery_persists", func(t *testing.T) {
		f := kfixture(t)
		nf := seedNICFixture(t, f)
		nf.setCounters(t, 1, 0, 0)
		f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
			if len(argv) >= 2 && argv[0] == "ethtool" && argv[1] == "-S" {
				return "no stats available", os.ErrInvalid
			}
			if len(argv) >= 2 && argv[0] == "ethtool" && argv[1] == "-l" {
				return "Channel parameters for eth0:\nPre-set maximums:\nCombined:\t4\nCurrent hardware settings:\nCombined:\t1\n", nil
			}
			return "", nil
		}
		// Seed initial ksoftirqd PID 14 for cpu0, then replace it with PID 24
		// inside ksoftirqdPIDRefreshInterval so cache invalidates & rediscovers.
		procDir := f.r.deps.ProcRoot
		if err := os.MkdirAll(filepath.Join(procDir, "14"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(procDir, "14", "stat"),
			[]byte("14 (ksoftirqd/0) S 2 0 0 0 -1 69238880 0 0 0 0 10 20 0 0 20 0 1 0 100 0 0\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		f.r.updateNICHealthCtx(context.Background())
		snap := f.r.LatestNICSkew()
		if !snap.ChannelsReadable || !snap.RSSQueueCollapsed {
			t.Fatalf("ethtool -l was blocked by ethtool -S unsupported: %+v", snap)
		}

		// Replace ksoftirqd/0 PID 14 -> PID 24 within 30s (< ksoftirqdPIDRefreshInterval).
		_ = os.RemoveAll(filepath.Join(procDir, "14"))
		if err := os.MkdirAll(filepath.Join(procDir, "24"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(procDir, "24", "stat"),
			[]byte("24 (ksoftirqd/0) S 2 0 0 0 -1 69238880 0 0 0 0 15 25 0 0 20 0 1 0 200 0 0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		nf.now = nf.now.Add(30 * time.Second)
		f.r.updateNICHealthCtx(context.Background())
		f.r.nicSkew.mu.Lock()
		gotPID := f.r.nicSkew.ksoftirqdPIDs[0].pid
		f.r.nicSkew.mu.Unlock()
		if gotPID != "24" {
			t.Fatalf("rediscovered ksoftirqd/0 PID not persisted: got %q, want \"24\"", gotPID)
		}
	})
}

func TestNICSkewMinDeltaFloorsHotCPUResetIndependentWrapAndProcStatGuest(t *testing.T) {
	t.Run("below_floor_emits_zero_and_hot_cpu_change_resets_streak", func(t *testing.T) {
		f := kfixture(t)
		nf := seedNICFixture(t, f)
		nf.setCounters(t, 1, 0, 0)
		procRoot := f.r.deps.ProcRoot
		intPath := filepath.Join(procRoot, "interrupts")
		softnetPath := filepath.Join(procRoot, "net", "softnet_stat")

		writeInts := func(c0, c1, c2, c3 uint64) {
			writePrefailFile(t, intPath, fmt.Sprintf(
				"           CPU0       CPU1       CPU2       CPU3\n"+
					" 42:      %5d      %5d      %5d      %5d   IR-PCI-MSI 524288-edge      eth0-TxRx-0\n",
				c0, c1, c2, c3))
		}
		writeSoftnet := func(drops, squeezes [4]uint64) {
			writePrefailFile(t, softnetPath, fmt.Sprintf(
				"00010000 %08x %08x 00000000\n"+
					"00010000 %08x %08x 00000000\n"+
					"00010000 %08x %08x 00000000\n"+
					"00010000 %08x %08x 00000000\n",
				drops[0], squeezes[0], drops[1], squeezes[1], drops[2], squeezes[2], drops[3], squeezes[3]))
		}

		// Tick 0: baseline.
		writeInts(1000, 1000, 1000, 1000)
		writeSoftnet([4]uint64{10, 10, 10, 10}, [4]uint64{10, 10, 10, 10})
		f.r.updateNICHealthCtx(context.Background())

		// Tick 1: single event below floor (10 IRQs < 100, 1 squeeze < 10) -> ratios MUST emit 0, streak=0!
		nf.now = nf.now.Add(30 * time.Second)
		writeInts(1010, 1000, 1000, 1000)
		writeSoftnet([4]uint64{10, 10, 10, 10}, [4]uint64{11, 10, 10, 10})
		f.r.updateNICHealthCtx(context.Background())
		snap := f.r.LatestNICSkew()
		if !snap.IRQSkewReadable || snap.IRQSkewRatio != 0 {
			t.Fatalf("below-floor IRQ skew = (readable=%v ratio=%v), want (true, 0)", snap.IRQSkewReadable, snap.IRQSkewRatio)
		}
		if !snap.SoftnetSkewReady || snap.SoftnetSkewRatio != 0 {
			t.Fatalf("below-floor softnet skew = (ready=%v ratio=%v), want (true, 0)", snap.SoftnetSkewReady, snap.SoftnetSkewRatio)
		}
		if snap.SkewStreak != 0 {
			t.Fatalf("below-floor SkewStreak = %d, want 0", snap.SkewStreak)
		}

		// Tick 2: IRQ skew ALONE without softnet/softirq/ksoftirqd pressure keeps
		// the gauge unconditional (IRQSkewRatio > 0.70) while SkewStreak stays 0.
		nf.now = nf.now.Add(30 * time.Second)
		writeInts(1510, 1000, 1000, 1000)
		f.r.updateNICHealthCtx(context.Background())
		snap = f.r.LatestNICSkew()
		if !snap.IRQSkewReadable || snap.IRQSkewRatio <= 0.70 {
			t.Fatalf("IRQ skew alone must still populate gauge: readable=%v ratio=%v", snap.IRQSkewReadable, snap.IRQSkewRatio)
		}
		if snap.SkewStreak != 0 {
			t.Fatalf("IRQ skew without softnet/softirq/ksoftirqd pressure must not bump SkewStreak: got %d, want 0", snap.SkewStreak)
		}

		// Tick 3: skewed on CPU 0 (>=100 IRQs) WITH softnet pressure -> streak=1.
		nf.now = nf.now.Add(30 * time.Second)
		writeInts(2010, 1000, 1000, 1000)
		writeSoftnet([4]uint64{10, 10, 10, 10}, [4]uint64{31, 10, 10, 10})
		f.r.updateNICHealthCtx(context.Background())
		if got := f.r.LatestNICSkew().SkewStreak; got != 1 {
			t.Fatalf("CPU0 tick 1 SkewStreak = %d, want 1", got)
		}

		// Tick 4: skewed on CPU 0 again with softnet pressure -> streak=2.
		nf.now = nf.now.Add(30 * time.Second)
		writeInts(2510, 1000, 1000, 1000)
		writeSoftnet([4]uint64{10, 10, 10, 10}, [4]uint64{51, 10, 10, 10})
		f.r.updateNICHealthCtx(context.Background())
		if got := f.r.LatestNICSkew().SkewStreak; got != 2 {
			t.Fatalf("CPU0 tick 2 SkewStreak = %d, want 2", got)
		}

		// Tick 5: hot CPU switches to CPU 1 with softnet pressure -> streak MUST reset to 1 (not increment to 3)!
		nf.now = nf.now.Add(30 * time.Second)
		writeInts(2510, 1500, 1000, 1000)
		writeSoftnet([4]uint64{10, 10, 10, 10}, [4]uint64{51, 30, 10, 10})
		f.r.updateNICHealthCtx(context.Background())
		if got := f.r.LatestNICSkew().SkewStreak; got != 1 {
			t.Fatalf("hotCPU change did not reset SkewStreak: got %d, want 1", got)
		}

		// Independent softnet wrap: dropped resets (100 -> 0) while time_squeeze rises (+20 on CPU 2).
		// Computing counterDelta independently preserves the +20 squeeze delta (ratio = 1.0 on CPU 2).
		nf.now = nf.now.Add(30 * time.Second)
		writeSoftnet([4]uint64{100, 10, 100, 10}, [4]uint64{11, 10, 10, 10})
		f.r.updateNICHealthCtx(context.Background())
		nf.now = nf.now.Add(30 * time.Second)
		writeSoftnet([4]uint64{100, 10, 0, 10}, [4]uint64{11, 10, 30, 10})
		f.r.updateNICHealthCtx(context.Background())
		snap = f.r.LatestNICSkew()
		if !snap.SoftnetSkewReady || math.Abs(snap.SoftnetSkewRatio-1.0) > 0.01 || snap.SoftnetHotCPU != 2 {
			t.Fatalf("independent softnet delta wrap failed: ready=%v ratio=%v hotCPU=%d",
				snap.SoftnetSkewReady, snap.SoftnetSkewRatio, snap.SoftnetHotCPU)
		}
	})

	t.Run("proc_stat_excludes_guest_and_guest_nice_from_total", func(t *testing.T) {
		// user=500 (already includes guest=400), nice=100 (includes guest_nice=50),
		// system=100, idle=200, iowait=0, irq=0, softirq=100, steal=0 -> real total = 1000 (not 1450!).
		data := "cpu  500 100 100 200 0 0 100 0 400 50\n" +
			"cpu0 500 100 100 200 0 0 100 0 400 50\n"
		si, tot, ok := parseProcStatPerCPUSoftirq(data)
		if !ok || len(si) != 1 || si[0] != 100 || tot[0] != 1000 {
			t.Fatalf("parseProcStatPerCPUSoftirq = (si=%v tot=%v ok=%v), want ([100], [1000], true)", si, tot, ok)
		}
	})
}
