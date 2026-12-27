// nic_health_test.go — physical-NIC health coverage: the default-
// route uplink pick (virtual-iface exclusion, metric ordering), the
// carrier/CRC/TX-timeout window signatures, the two-clean-window
// exit hold and the inconclusive-input rule.
package kernelfail

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

// nicFixture lays out the route table + sysfs counters under the
// kfixture roots and returns the paths tests rewrite per tick.
type nicFixture struct {
	route   string
	carrier string
	crc     string
	frame   string
	now     time.Time
}

func seedNICFixture(t *testing.T, f *fixture) *nicFixture {
	t.Helper()
	// r.deps (post-New) carries the defaulted SysClassNetDir /
	// RouteFile — f.deps is the pre-New copy and leaves them empty.
	nf := &nicFixture{
		route:   f.r.deps.RouteFile,
		carrier: filepath.Join(f.r.deps.SysClassNetDir, "eth0", "carrier_changes"),
		crc:     filepath.Join(f.r.deps.SysClassNetDir, "eth0", "statistics", "rx_crc_errors"),
		frame:   filepath.Join(f.r.deps.SysClassNetDir, "eth0", "statistics", "rx_frame_errors"),
		now:     time.Now(),
	}
	for _, p := range []string{nf.route, nf.carrier, nf.crc, nf.frame} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A real uplink has a sysfs device link (a bond master uses a
	// bonding dir instead) — updateNICHealth requires one of the
	// two before a signature may arm the latch.
	writePrefailFile(t, filepath.Join(f.r.deps.SysClassNetDir, "eth0", "device"), "")
	// Default route via eth0 (metric 100); a lower-metric virtual
	// default route must lose to the physical one.
	writePrefailFile(t, nf.route,
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"+
			"cali12345\t00000000\t010011AC\t0003\t0\t0\t50\t00000000\t0\t0\t0\n"+
			"eth0\t00000000\t010011AC\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"+
			"eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n")
	f.deps.Clock.Set(func() time.Time { return nf.now })
	return nf
}

// setNICCounters rewrites the eth0 counter files for the next tick.
func (nf *nicFixture) setCounters(t *testing.T, carrier, crc, frame uint64) {
	t.Helper()
	writePrefailFile(t, nf.carrier, fmt.Sprintf("%d\n", carrier))
	writePrefailFile(t, nf.crc, fmt.Sprintf("%d\n", crc))
	writePrefailFile(t, nf.frame, fmt.Sprintf("%d\n", frame))
}

// advance moves the fixture clock forward and runs one tick.
func (nf *nicFixture) advance(t *testing.T, f *fixture, d time.Duration) {
	t.Helper()
	nf.now = nf.now.Add(d)
	f.r.updateNICHealth()
}

func nicLatchSet(r *Runner) bool {
	_, err := os.Stat(r.deps.Store.Path(latchdefs.LatchHostNetworkProblems))
	return err == nil
}

func TestPhysicalUplinkIfacePicksPhysicalDefault(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	if got := physicalUplinkIface(nf.route); got != "eth0" {
		t.Fatalf("uplink=%q want eth0 (cali12345 is virtual despite lower metric)", got)
	}
}

func TestPhysicalUplinkIfaceMetricOrder(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	writePrefailFile(t, nf.route,
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"+
			"eth1\t00000000\t010011AC\t0003\t0\t0\t50\t00000000\t0\t0\t0\n"+
			"eth0\t00000000\t010011AC\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
	if got := physicalUplinkIface(nf.route); got != "eth1" {
		t.Fatalf("uplink=%q want eth1 (lowest metric)", got)
	}
	// No default route at all → inconclusive.
	writePrefailFile(t, nf.route,
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"+
			"eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n")
	if got := physicalUplinkIface(nf.route); got != "" {
		t.Fatalf("uplink=%q want empty (no default route)", got)
	}
}

func TestIsVirtualIface(t *testing.T) {
	for name, want := range map[string]bool{
		"eth0": false, "ens18": false, "eno1": false,
		"lo": true, "cali12345": true, "cilium_host": true,
		"lxc123": true, "veth456": true, "neb1": true, "wg0": true,
		"docker0": true, "cni0": true, "virbr0": true,
		"flannel.1": true, "tailscale0": true, "": true,
	} {
		if got := isVirtualIface(name); got != want {
			t.Fatalf("isVirtualIface(%q)=%v want %v", name, got, want)
		}
	}
}

func TestNICCarrierFlapLatches(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	nf.setCounters(t, 100, 0, 0)
	f.r.updateNICHealth() // baseline sample
	nf.advance(t, f, 6*time.Minute)
	// carrier_changes +5 over the trailing 5m (>= threshold 4).
	nf.setCounters(t, 105, 0, 0)
	f.r.updateNICHealth()
	if !nicLatchSet(f.r) {
		t.Fatal("carrier flap did not arm state-host-network-problems")
	}
	// Two clean 5m windows later the latch must Exit.
	nf.advance(t, f, 6*time.Minute) // now-lastSig = 6m — still held
	if !nicLatchSet(f.r) {
		t.Fatal("latch exited before the two-clean-window hold")
	}
	nf.advance(t, f, 5*time.Minute) // now-lastSig = 11m — release
	if nicLatchSet(f.r) {
		t.Fatal("latch held past the clean hold")
	}
}

func TestNICSubThresholdStaysClean(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	nf.setCounters(t, 100, 0, 0)
	f.r.updateNICHealth()
	nf.advance(t, f, 6*time.Minute)
	nf.setCounters(t, 103, 0, 0) // +3 < threshold 4
	f.r.updateNICHealth()
	if nicLatchSet(f.r) {
		t.Fatal("sub-threshold carrier delta armed the latch")
	}
}

func TestNICTXTimeoutSignature(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	nf.setCounters(t, 100, 0, 0)
	f.r.updateNICHealth()
	// Two watchdog timeouts on eth0 within 10m (threshold 2).
	f.r.noteNetdevTxTimeout("NETDEV WATCHDOG: eth0 (eth0): transmit queue 0 timed out")
	f.r.noteNetdevTxTimeout("NETDEV WATCHDOG: eth0 (eth0): transmit queue 0 timed out")
	// A timeout on a DIFFERENT iface must not count.
	f.r.noteNetdevTxTimeout("NETDEV WATCHDOG: wg0 (wg0): transmit queue 0 timed out")
	f.r.updateNICHealth()
	if !nicLatchSet(f.r) {
		t.Fatal("2 TX timeouts on the uplink did not arm the latch")
	}
}

func TestNICCRErrorsNeedTwoWindows(t *testing.T) {
	// Sub-threshold in BOTH windows — 30 errors per 5m never reaches
	// the 50 threshold, so no latch even though the total is 60.
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	nf.setCounters(t, 100, 0, 0)
	f.r.updateNICHealth() // t0
	nf.advance(t, f, 5*time.Minute)
	nf.setCounters(t, 100, 30, 0) // +30 in window 1
	f.r.updateNICHealth()
	nf.advance(t, f, 5*time.Minute)
	nf.setCounters(t, 100, 60, 0) // +30 in window 2
	f.r.updateNICHealth()
	if nicLatchSet(f.r) {
		t.Fatal("sub-threshold CRC deltas armed the latch")
	}

	// Sustained: +60 in EACH of two consecutive 5m windows.
	f2 := kfixture(t)
	nf2 := seedNICFixture(t, f2)
	nf2.setCounters(t, 100, 0, 0)
	f2.r.updateNICHealth() // t0
	nf2.advance(t, f2, 5*time.Minute)
	nf2.setCounters(t, 100, 60, 0) // +60 window 1
	f2.r.updateNICHealth()
	if nicLatchSet(f2.r) {
		t.Fatal("single clean-then-dirty window armed the latch early")
	}
	nf2.advance(t, f2, 5*time.Minute)
	nf2.setCounters(t, 100, 120, 0) // +60 window 2
	f2.r.updateNICHealth()
	if !nicLatchSet(f2.r) {
		t.Fatal("sustained CRC errors did not arm the latch")
	}

	// One burst then quiet — the second window stays clean, so the
	// signature must NOT fire.
	f3 := kfixture(t)
	nf3 := seedNICFixture(t, f3)
	nf3.setCounters(t, 100, 0, 0)
	f3.r.updateNICHealth()
	nf3.advance(t, f3, 5*time.Minute)
	nf3.setCounters(t, 100, 120, 0) // +120 window 1
	f3.r.updateNICHealth()
	nf3.advance(t, f3, 5*time.Minute)
	nf3.setCounters(t, 100, 120, 0) // +0 window 2
	f3.r.updateNICHealth()
	if nicLatchSet(f3.r) {
		t.Fatal("single-window CRC burst armed the latch")
	}
}

func TestNICInconclusiveNeverMovesLatch(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	nf.setCounters(t, 100, 0, 0)
	f.r.updateNICHealth()
	// Remove the route table — no physical uplink → inconclusive.
	if err := os.Remove(nf.route); err != nil {
		t.Fatal(err)
	}
	// Even with a pending TX signature the latch must not arm.
	f.r.noteNetdevTxTimeout("NETDEV WATCHDOG: eth0 (eth0): transmit queue 0 timed out")
	f.r.noteNetdevTxTimeout("NETDEV WATCHDOG: eth0 (eth0): transmit queue 0 timed out")
	f.r.updateNICHealth()
	if nicLatchSet(f.r) {
		t.Fatal("missing route table armed the latch")
	}
	// Restore and let the events count.
	writePrefailFile(t, nf.route,
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"+
			"eth0\t00000000\t010011AC\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
	f.r.updateNICHealth()
	if !nicLatchSet(f.r) {
		t.Fatal("restored route did not evaluate pending TX timeouts")
	}
}

func TestNICCounterResetDoesNotFabricateDelta(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	nf.setCounters(t, 1000, 0, 0)
	f.r.updateNICHealth()
	nf.advance(t, f, 6*time.Minute)
	// Counters reset (iface re-created) — a negative delta must not
	// read as a flap.
	nf.setCounters(t, 2, 0, 0)
	f.r.updateNICHealth()
	if nicLatchSet(f.r) {
		t.Fatal("counter reset fabricated a carrier flap")
	}
}

// TestPhysicalUplinkIfaceRejectsSplitTunnel is the P0-14 regression:
// VPN/Liqo split-tunnel routes advertise 0.0.0.0/1 (Destination
// 00000000, Mask 00000080) — they must never steal the physical
// uplink pick, and a down route (no RTF_UP) is not an uplink.
func TestPhysicalUplinkIfaceRejectsSplitTunnel(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	writePrefailFile(t, nf.route,
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"+
			// Split-tunnel half-routes on a physical-named iface —
			// lower metric than the real default, wrong mask.
			"eth9\t00000000\t010011AC\t0003\t0\t0\t10\t00000080\t0\t0\t0\n"+
			"eth9\t80000000\t010011AC\t0003\t0\t0\t10\t00000080\t0\t0\t0\n"+
			// A DOWN default route — flags 0000 lacks RTF_UP.
			"eth8\t00000000\t010011AC\t0000\t0\t0\t5\t00000000\t0\t0\t0\n"+
			// The real uplink.
			"eth0\t00000000\t010011AC\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
	if got := physicalUplinkIface(nf.route); got != "eth0" {
		t.Fatalf("uplink=%q want eth0 — split-tunnel mask/down routes must not win", got)
	}
	// ONLY split-tunnel routes → inconclusive, never a latch.
	writePrefailFile(t, nf.route,
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"+
			"tun0\t00000000\t010011AC\t0003\t0\t0\t10\t00000080\t0\t0\t0\n")
	if got := physicalUplinkIface(nf.route); got != "" {
		t.Fatalf("uplink=%q want empty — no true default route", got)
	}
}

// TestNICHasPhysicalSysfs pins the OR rule: either a device symlink
// (physical NIC) or a bonding dir (bond master, device-less by
// design) is enough; neither means inconclusive.
func TestNICHasPhysicalSysfs(t *testing.T) {
	root := t.TempDir()
	if nicHasPhysicalSysfs(root, "veth0") {
		t.Fatal("virtual iface with no sysfs entry reported physical")
	}
	writePrefailFile(t, filepath.Join(root, "eth0", "device"), "")
	if !nicHasPhysicalSysfs(root, "eth0") {
		t.Fatal("device entry not accepted as physical sysfs backing")
	}
	if err := os.MkdirAll(filepath.Join(root, "bond0", "bonding"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !nicHasPhysicalSysfs(root, "bond0") {
		t.Fatal("bonding dir not accepted as physical sysfs backing")
	}
}

// TestNICNoSysfsDeviceNeverLatches is the virtual-iface regression:
// /proc/net/route alone is not proof of a physical uplink. Without
// the sysfs device/bonding backing, even a huge carrier flap must
// stay inconclusive instead of arming state-host-network-problems.
func TestNICNoSysfsDeviceNeverLatches(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	if err := os.Remove(filepath.Join(f.r.deps.SysClassNetDir, "eth0", "device")); err != nil {
		t.Fatal(err)
	}
	nf.setCounters(t, 100, 0, 0)
	f.r.updateNICHealth()
	nf.advance(t, f, 6*time.Minute)
	nf.setCounters(t, 200, 0, 0) // +100, far past the flap threshold
	f.r.updateNICHealth()
	if nicLatchSet(f.r) {
		t.Fatal("iface without sysfs device/bonding armed the NIC latch")
	}
}

// TestNICBondingMasterLatches proves the other arm of the OR: a
// device-less bond master is still a valid physical uplink and a
// real flap on it must latch.
func TestNICBondingMasterLatches(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	ifaceDir := filepath.Join(f.r.deps.SysClassNetDir, "eth0")
	if err := os.Remove(filepath.Join(ifaceDir, "device")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ifaceDir, "bonding"), 0o755); err != nil {
		t.Fatal(err)
	}
	nf.setCounters(t, 100, 0, 0)
	f.r.updateNICHealth()
	nf.advance(t, f, 6*time.Minute)
	nf.setCounters(t, 105, 0, 0)
	f.r.updateNICHealth()
	if !nicLatchSet(f.r) {
		t.Fatal("bond master with a real carrier flap did not latch")
	}
}

func TestNICCleanHoldTouchesHeldMtime(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	nf.now = time.Unix(1760000000, 0)
	nf.setCounters(t, 100, 0, 0)
	f.r.updateNICHealth()
	nf.advance(t, f, 6*time.Minute)
	nf.setCounters(t, 105, 0, 0)
	f.r.updateNICHealth()
	if !nicLatchSet(f.r) {
		t.Fatal("carrier flap did not arm latch")
	}

	// Age the latch > LatchTouchMinInterval (and test clean-hold < nicCleanHold
	// while nic.lastSig is already set, plus !nicCovered / lastSig.IsZero() branches).
	latchFile := f.r.deps.Store.Path(latchdefs.LatchHostNetworkProblems)
	old := nf.now.Add(-48 * time.Hour)
	if err := os.Chtimes(latchFile, old, old); err != nil {
		t.Fatal(err)
	}
	// Clean tick inside nicCleanHold (6m < 10m).
	nf.advance(t, f, 6*time.Minute)
	if !nicLatchSet(f.r) {
		t.Fatal("latch exited early during clean hold")
	}
	fi, err := os.Stat(latchFile)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.ModTime().Equal(nf.now) {
		t.Fatalf("clean-hold mtime = %v, want %v", fi.ModTime(), nf.now)
	}

	// Also verify !nicCovered branch after simulated restart (fresh Runner with
	// held latch aged > LatchTouchMinInterval).
	r2 := New(f.deps)
	nf.now = nf.now.Add(2 * time.Hour)
	old2 := nf.now.Add(-48 * time.Hour)
	if err := os.Chtimes(latchFile, old2, old2); err != nil {
		t.Fatal(err)
	}
	r2.updateNICHealth()
	fi2, err := os.Stat(latchFile)
	if err != nil {
		t.Fatal(err)
	}
	if !fi2.ModTime().Equal(nf.now) {
		t.Fatalf("post-restart !nicCovered mtime = %v, want %v", fi2.ModTime(), nf.now)
	}
}

func TestNICHealthSoftnetAndEthtoolRingTelemetry(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	nf.setCounters(t, 1, 0, 0)
	textDir := t.TempDir()
	f.r.deps.TextfileDir = textDir

	softnetPath := filepath.Join(f.r.deps.ProcRoot, "net", "softnet_stat")
	writePrefailFile(t, softnetPath,
		"00010000 00000005 00000010 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n")

	var missed uint64 = 100
	var noBuf uint64 = 20
	f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
		if len(argv) == 3 && argv[0] == "ethtool" && argv[1] == "-S" && argv[2] == "eth0" {
			return fmt.Sprintf("NIC statistics:\n     rx_missed_errors: %d\n     rx_no_buffer_count: %d\n", missed, noBuf), nil
		}
		return "", nil
	}

	// Baseline tick + 5m delta jump -> HostNetworkProblems + textfile gauges.
	f.r.updateNICHealth()
	nf.now = nf.now.Add(5 * time.Minute)
	missed += 15
	noBuf += 5
	writePrefailFile(t, softnetPath,
		"00020000 00000085 00000020 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n")
	f.r.updateNICHealth()

	if !f.r.deps.Store.Exists(latchdefs.LatchHostNetworkProblems) {
		t.Fatal("expected LatchHostNetworkProblems on ethtool rx ring drop delta >=10")
	}
	promBytes, err := os.ReadFile(filepath.Join(textDir, nicHealthPromName))
	if err != nil {
		t.Fatalf("read nic telemetry prom: %v", err)
	}
	s := string(promBytes)
	if !strings.Contains(s, "node_host_agent_nic_softnet_dropped_delta 128") ||
		!strings.Contains(s, "node_host_agent_nic_ring_drops_delta{iface=\"eth0\"} 20") {
		t.Fatalf("unexpected nic telemetry prom:\n%s", s)
	}
	if strings.Contains(s, "# HELP node_host_agent_nic_rx_missed_errors{") ||
		strings.Contains(s, "# TYPE node_host_agent_nic_rx_missed_errors{") ||
		!strings.Contains(s, "# HELP node_host_agent_nic_rx_missed_errors ") {
		t.Fatalf("invalid HELP/TYPE header with label set in prom:\n%s", s)
	}

	// Softnet dropped surge >= 100 for 3 ticks feeds NetstackDropPressure.
	for i := 0; i < 4; i++ {
		val := fmt.Sprintf("%08x", 0x100*i)
		writePrefailFile(t, softnetPath,
			"00030000 "+val+" 00000010 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n")
		f.r.updateNetstackDropPressure()
	}
	if !f.r.deps.Store.Exists(latchdefs.LatchNetstackDropPressure) {
		t.Fatal("expected LatchNetstackDropPressure on softnet_stat drop surge")
	}
}

func TestNICRingDropsSkipsMixedSourceAndMissingBaseline(t *testing.T) {
	f := kfixture(t)
	nf := seedNICFixture(t, f)
	nf.setCounters(t, 1, 0, 0)

	// Sysfs fallback has historical rx_missed_errors=0 while ethtool reports rx_no_buffer_count=50.
	// T0: ethtool fails -> sysfs fallback (0, source=sysfs).
	// T1 (+5m): ethtool succeeds (0 + 50, source=ethtool) -> must NOT fabricate +50 delta!
	sysMissed := filepath.Join(f.r.deps.SysClassNetDir, "eth0", "statistics", "rx_missed_errors")
	writePrefailFile(t, sysMissed, "0\n")

	var ethtoolOK bool
	f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
		if len(argv) == 3 && argv[0] == "ethtool" && argv[1] == "-S" {
			if !ethtoolOK {
				return "", fmt.Errorf("transient ethtool timeout")
			}
			return "NIC statistics:\n     rx_missed_errors: 0\n     rx_no_buffer_count: 50\n", nil
		}
		return "", nil
	}

	f.r.updateNICHealth()
	nf.now = nf.now.Add(5 * time.Minute)
	ethtoolOK = true
	f.r.updateNICHealth()
	if f.r.deps.Store.Exists(latchdefs.LatchHostNetworkProblems) {
		t.Fatal("mixed sysfs->ethtool ring drop baseline falsely latched HostNetworkProblems")
	}
}

func TestNICEthtoolNegativeCacheAndCtxPropagation(t *testing.T) {
	t.Run("missing binary negative-cached across 30s ticks", func(t *testing.T) {
		f := kfixture(t)
		nf := seedNICFixture(t, f)
		nf.setCounters(t, 1, 0, 0)
		var calls int
		f.r.deps.RunHostCmd = func(ctx context.Context, argv ...string) (string, error) {
			if len(argv) >= 1 && argv[0] == "ethtool" {
				calls++
				if _, ok := ctx.Deadline(); !ok {
					t.Errorf("expected bounded ctx deadline in ethtool call")
				}
				return "", exec.ErrNotFound
			}
			return "", nil
		}
		f.r.updateNICHealthCtx(context.Background())
		nf.now = nf.now.Add(30 * time.Second)
		f.r.updateNICHealthCtx(context.Background())
		nf.now = nf.now.Add(30 * time.Second)
		f.r.updateNICHealthCtx(context.Background())
		if calls != 1 {
			t.Fatalf("expected 1 ethtool probe during negative-cache window, got %d", calls)
		}
		// After TTL expires, re-probe once.
		nf.now = nf.now.Add(ethtoolNegCacheTTL)
		f.r.updateNICHealthCtx(context.Background())
		if calls != 2 {
			t.Fatalf("expected re-probe after negative-cache TTL, got %d", calls)
		}
	})

	t.Run("unsupported NIC negative-cached and respects parent ctx cancellation", func(t *testing.T) {
		f := kfixture(t)
		nf := seedNICFixture(t, f)
		nf.setCounters(t, 1, 0, 0)
		var callsS, callsL int
		var sawCanceled bool
		f.r.deps.RunHostCmd = func(ctx context.Context, argv ...string) (string, error) {
			if len(argv) >= 2 && argv[0] == "ethtool" {
				switch argv[1] {
				case "-S":
					callsS++
				case "-l":
					callsL++
				}
				if ctx.Err() != nil {
					sawCanceled = true
					return "", ctx.Err()
				}
				return "no stats available\n", fmt.Errorf("exit status 94")
			}
			return "", nil
		}
		cctx, cancel := context.WithCancel(context.Background())
		cancel()
		f.r.updateNICHealthCtx(cctx)
		if !sawCanceled {
			t.Fatal("parent ctx cancellation did not propagate into ethtool call")
		}
		// Now run with live ctx returning unsupported -> cached separately for -S and -l on next tick.
		f.r.updateNICHealthCtx(context.Background())
		nf.now = nf.now.Add(30 * time.Second)
		f.r.updateNICHealthCtx(context.Background())
		if callsS != 2 {
			t.Fatalf("expected 2 ethtool -S calls (1 canceled + 1 unsupported cached), got %d", callsS)
		}
		if callsL != 1 {
			t.Fatalf("expected 1 ethtool -l call (1 unsupported cached independently of -S), got %d", callsL)
		}
	})
}
