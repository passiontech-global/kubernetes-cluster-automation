package kernelfail

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

func TestSwapThrashZeroSwapCleanNoOp(t *testing.T) {
	f := kfixture(t)
	writePrefailFile(t, filepath.Join(f.deps.ProcRoot, "meminfo"),
		"MemTotal:       16384000 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n")
	writePrefailFile(t, filepath.Join(f.deps.ProcRoot, "vmstat"),
		"pswpin 100000\npswpout 100000\n")

	r := New(f.deps)
	latchFile := filepath.Join(f.deps.StateDir, latchdefs.LatchFilePrefix+latchdefs.LatchSwapThrashing)
	for i := 0; i < 4; i++ {
		r.updateSwapThrash()
	}
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("SwapTotal=0 falsely latched SwapThrashing")
	}
}

func TestSwapThrashSustainedThreeTicksAndRecovery(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })

	memPath := filepath.Join(f.deps.ProcRoot, "meminfo")
	vmPath := filepath.Join(f.deps.ProcRoot, "vmstat")
	// SwapFree = 40% (< 50%).
	writePrefailFile(t, memPath,
		"MemTotal:       16384000 kB\nSwapTotal:       1000000 kB\nSwapFree:         400000 kB\n")
	writePrefailFile(t, vmPath, "pswpin 0\npswpout 0\n")

	r := New(f.deps)
	latchFile := filepath.Join(f.deps.StateDir, latchdefs.LatchFilePrefix+latchdefs.LatchSwapThrashing)

	// Baseline tick 0.
	r.updateSwapThrash()

	// Ticks 1 & 2 at +10s each with 25,000 pages/tick (2,500 pages/s >= 2,000): not yet latched.
	var pIn, pOut uint64
	for i := 1; i <= 2; i++ {
		now = now.Add(10 * time.Second)
		pIn += 15000
		pOut += 10000
		writePrefailFile(t, vmPath, fmt.Sprintf("pswpin %d\npswpout %d\n", pIn, pOut))
		r.updateSwapThrash()
		if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
			t.Fatalf("latched SwapThrashing after %d thrash ticks, want 3", i)
		}
	}

	// Tick 3: enters LatchSwapThrashing.
	now = now.Add(10 * time.Second)
	pIn += 15000
	pOut += 10000
	writePrefailFile(t, vmPath, fmt.Sprintf("pswpin %d\npswpout %d\n", pIn, pOut))
	r.updateSwapThrash()
	if _, err := os.Stat(latchFile); err != nil {
		t.Fatalf("expected LatchSwapThrashing after 3 thrash ticks: %v", err)
	}

	// Rate drops below 2000 pages/s -> exits cleanly.
	now = now.Add(10 * time.Second)
	pIn += 100
	writePrefailFile(t, vmPath, fmt.Sprintf("pswpin %d\npswpout %d\n", pIn, pOut))
	r.updateSwapThrash()
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("expected LatchSwapThrashing to exit when paging rate subsided")
	}

	// High paging rate with SwapFree >= 50% (60%) must NOT latch.
	writePrefailFile(t, memPath,
		"MemTotal:       16384000 kB\nSwapTotal:       1000000 kB\nSwapFree:         600000 kB\n")
	for i := 0; i < 3; i++ {
		now = now.Add(10 * time.Second)
		pIn += 30000
		writePrefailFile(t, vmPath, fmt.Sprintf("pswpin %d\npswpout %d\n", pIn, pOut))
		r.updateSwapThrash()
	}
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("SwapFree >= 50% falsely latched SwapThrashing")
	}
}
