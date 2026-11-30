package kernelfail

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestNeedsProactiveCompaction(t *testing.T) {
	dir := t.TempDir()
	buddy := filepath.Join(dir, "buddyinfo")
	mem := filepath.Join(dir, "meminfo")

	writeMem := func(totalKB, availKB uint64) {
		testutil.WriteFile(t, mem, fmt.Sprintf("MemTotal:       %d kB\nMemFree:        100000 kB\nMemAvailable:   %d kB\n", totalKB, availKB))
	}

	// 1. Missing files -> false.
	if ok, _ := NeedsProactiveCompaction(buddy, mem); ok {
		t.Fatal("expected false on missing files")
	}

	// 2. Normal zone order >= 4 exhausted AND MemAvailable 25% (> 15%) -> true.
	writeMem(1000000, 250000)
	testutil.WriteFile(t, buddy,
		"Node 0, zone      DMA      1      0      0      0      2      1      1      0      1      1      3\n"+
			"Node 0, zone    DMA32   1234    567    234     89     12      3      1      0      0      0      0\n"+
			"Node 0, zone   Normal  12345   6789   1234    100      0      0      0      0      0      0      0\n")
	if ok, detail := NeedsProactiveCompaction(buddy, mem); !ok || !strings.Contains(detail, "zone=Normal") {
		t.Fatalf("expected (true, zone=Normal), got (%v, %q)", ok, detail)
	}

	// 3. MemAvailable exactly 15% (not > 15%) -> false.
	writeMem(1000000, 150000)
	if ok, _ := NeedsProactiveCompaction(buddy, mem); ok {
		t.Fatal("expected false when MemAvailable == 15%")
	}

	// 4. Normal zone has 1 block at order 4 -> false even if DMA has 0 at order >= 4.
	writeMem(1000000, 400000)
	testutil.WriteFile(t, buddy,
		"Node 0, zone      DMA      1      0      0      0      0      0      0      0      0      0      0\n"+
			"Node 0, zone   Normal  12345   6789   1234    100      1      0      0      0      0      0      0\n")
	if ok, _ := NeedsProactiveCompaction(buddy, mem); ok {
		t.Fatal("expected false when Normal zone has order-4 free block")
	}

	// 5. Multi-NUMA: Node 0 Normal healthy, Node 1 Normal fragmented -> true.
	testutil.WriteFile(t, buddy,
		"Node 0, zone   Normal  100 100 100 100 10 5 1 0 0 0 0\n"+
			"Node 1, zone   Normal  500 200  50  10  0 0 0 0 0 0 0\n")
	if ok, detail := NeedsProactiveCompaction(buddy, mem); !ok || !strings.Contains(detail, "node=1") {
		t.Fatalf("expected (true, node=1), got (%v, %q)", ok, detail)
	}
}

func netstatBody(overflows, drops, synRetrans uint64) string {
	return fmt.Sprintf("TcpExt: SyncookiesSent ListenOverflows ListenDrops TCPSynRetrans TCPTimeouts\n"+
		"TcpExt: 0 %d %d %d 0\n", overflows, drops, synRetrans)
}

func netstackLatchExists(f *fixture) bool {
	_, err := os.Stat(f.r.deps.Store.Path(latchdefs.LatchNetstackDropPressure))
	return err == nil
}

func TestNetstackDropPressureLatchAndHysteresis(t *testing.T) {
	f := kfixture(t)
	netstat := f.r.deps.NetstatFile

	// Tick 1: baseline seed with huge cumulative counters -> must NOT latch.
	testutil.WriteFile(t, netstat, netstatBody(5000, 5000, 50000))
	f.r.updateNetstackDropPressure()
	if netstackLatchExists(f) {
		t.Fatal("latched on baseline seed")
	}

	// Tick 2 & 3: ListenDrops surge +12 per tick (>= 10), not yet 3 ticks.
	testutil.WriteFile(t, netstat, netstatBody(5000, 5012, 50000))
	f.r.updateNetstackDropPressure()
	testutil.WriteFile(t, netstat, netstatBody(5000, 5024, 50000))
	f.r.updateNetstackDropPressure()
	if netstackLatchExists(f) {
		t.Fatal("latched before 3 consecutive surge ticks")
	}

	// Tick 4: 3rd surge tick (via TCPSynRetrans +120 >= 100) -> enters latch!
	testutil.WriteFile(t, netstat, netstatBody(5000, 5024, 50120))
	f.r.updateNetstackDropPressure()
	if !netstackLatchExists(f) {
		t.Fatal("expected netstack-drop-pressure latch after 3 surge ticks")
	}
	log := testutil.ReadFile(t, f.log)
	if !strings.Contains(log, latchdefs.StateEnterPrefix+latchdefs.LatchNetstackDropPressure) {
		t.Fatalf("missing STATE-ENTER log:\n%s", log)
	}

	// Hysteresis band: ListenOverflows +5 (>= 2 clear, < 10 surge) -> latch stays held.
	testutil.WriteFile(t, netstat, netstatBody(5005, 5024, 50120))
	f.r.updateNetstackDropPressure()
	if !netstackLatchExists(f) {
		t.Fatal("latch cleared inside hysteresis band")
	}

	// Clean ticks (deltas 0): 1st tick keeps latch, 2nd clears it.
	f.r.updateNetstackDropPressure()
	if !netstackLatchExists(f) {
		t.Fatal("latch cleared after only 1 clean tick")
	}
	f.r.updateNetstackDropPressure()
	if netstackLatchExists(f) {
		t.Fatal("latch stayed after 2 consecutive clean ticks")
	}
	log = testutil.ReadFile(t, f.log)
	if !strings.Contains(log, latchdefs.StateExitPrefix+latchdefs.LatchNetstackDropPressure) {
		t.Fatalf("missing STATE-EXIT log:\n%s", log)
	}
}

func TestNetstackCounterWrapAndMissingInconclusive(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })
	netstat := f.r.deps.NetstatFile

	testutil.WriteFile(t, netstat, netstatBody(100, 100, 100))
	f.r.updateNetstackDropPressure() // baseline

	// Counter regression -> delta 0, no surge.
	testutil.WriteFile(t, netstat, netstatBody(1, 1, 1))
	f.r.updateNetstackDropPressure()
	if netstackLatchExists(f) {
		t.Fatal("latched on counter wrap/regression")
	}

	// Arm via 3 ListenOverflows surges (+15 each).
	for i := 1; i <= 3; i++ {
		testutil.WriteFile(t, netstat, netstatBody(uint64(1+15*i), 1, 1))
		f.r.updateNetstackDropPressure()
	}
	if !netstackLatchExists(f) {
		t.Fatal("expected latch after 3 ListenOverflows surges")
	}

	// Unreadable/missing netstat must NOT clear active latch; reappearing reseeds cleanly.
	if err := os.Remove(netstat); err != nil {
		t.Fatal(err)
	}
	f.r.updateNetstackDropPressure()
	f.r.updateNetstackDropPressure()
	if !netstackLatchExists(f) {
		t.Fatal("missing netstat cleared active latch")
	}
	testutil.WriteFile(t, netstat, netstatBody(99999, 99999, 99999))
	f.r.updateNetstackDropPressure() // reseeds baseline without surging
}
