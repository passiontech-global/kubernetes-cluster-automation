package procfs

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestStatfsUsageClamping(t *testing.T) {
	if _, ok := StatfsUsage(unix.Statfs_t{}); ok {
		t.Fatal("expected ok=false when Blocks == 0")
	}

	// Bfree and Bavail exceeding Blocks must clamp without uint64 underflow or negative ratios.
	m, ok := StatfsUsage(unix.Statfs_t{
		Blocks: 100,
		Bfree:  150,
		Bavail: 200,
		Bsize:  4096,
		Files:  100,
		Ffree:  150,
	})
	if !ok {
		t.Fatal("expected ok=true")
	}
	if m.UsedBytes != 0 || m.UsedRatio != 0 || m.FreeRatio != 1 || m.InodeUsedRatio != 0 || m.MaxUsedRatio != 0 {
		t.Fatalf("unexpected clamped metrics: %+v", m)
	}

	// Normal case: 25% disk used, 80% inodes used.
	m2, ok := StatfsUsage(unix.Statfs_t{
		Blocks: 100,
		Bfree:  80,
		Bavail: 75,
		Bsize:  4096,
		Files:  100,
		Ffree:  20,
	})
	if !ok {
		t.Fatal("expected ok=true")
	}
	if m2.UsedBytes != 20*4096 {
		t.Fatalf("UsedBytes = %d, want %d", m2.UsedBytes, 20*4096)
	}
	if m2.UsedRatio != 0.25 || m2.FreeRatio != 0.75 || m2.InodeUsedRatio != 0.80 || m2.MaxUsedRatio != 0.80 {
		t.Fatalf("unexpected metrics: %+v", m2)
	}
}
