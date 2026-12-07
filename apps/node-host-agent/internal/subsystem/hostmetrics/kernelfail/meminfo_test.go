package kernelfail

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestRefreshSharesSingleProcMeminfoRead(t *testing.T) {
	f := kfixture(t)
	memPath := filepath.Join(f.deps.ProcRoot, "meminfo")
	writePrefailFile(t, memPath,
		"MemTotal:        8388608 kB\n"+
			"MemAvailable:    4194304 kB\n"+
			"SwapTotal:       1048576 kB\n"+
			"SwapFree:         524288 kB\n"+
			"HardwareCorrupted:    16 kB\n")

	r := New(f.deps)
	r.Refresh(context.Background())

	if r.meminfoTickCached || r.meminfoTickValid {
		t.Fatal("expected meminfoTick flags cleared after Refresh")
	}
	// Verify hardware health used HardwareCorrupted=16 kB.
	if !hwLatchSet(r, "hardware-corrupted") {
		t.Fatal("expected hardware-corrupted latch from single meminfo read")
	}

	// Verify caching within a tick: once readProcMeminfo populates the tick cache,
	// removing /proc/meminfo does not affect subsequent consumers in the same tick.
	r.meminfoTickValid = false
	r.meminfoTickCached = true
	defer func() {
		r.meminfoTickCached = false
		r.meminfoTickValid = false
	}()
	first := r.readProcMeminfo()
	if err := os.Remove(memPath); err != nil {
		t.Fatal(err)
	}
	second := r.readProcMeminfo()
	if !second.hasMemTotal || second.memTotalKB != first.memTotalKB ||
		!second.hasSwapTotal || second.swapTotalKB != 1048576 ||
		!second.hasHWCorrupted || second.hardwareCorruptedKB != 16 {
		t.Fatalf("cached meminfo mismatch: first=%+v second=%+v", first, second)
	}
}
