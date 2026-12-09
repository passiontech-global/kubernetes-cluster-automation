package procfs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadMeminfo(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "meminfo")
	raw := `MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:    8192000 kB
SwapTotal:             0 kB
SwapFree:              0 kB
SReclaimable:     512000 kB
SUnreclaim:       256000 kB
PageTables:        64000 kB
SecPageTables:      4000 kB
HardwareCorrupted:    64 kB
MalformedLine:       notanumber kB
`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	mi, err := ReadMeminfo(path)
	if err != nil {
		t.Fatalf("ReadMeminfo: %v", err)
	}
	if !mi.HasMemTotal || mi.MemTotalKB != 16384000 {
		t.Fatalf("MemTotal = (%d, %v), want (16384000, true)", mi.MemTotalKB, mi.HasMemTotal)
	}
	if !mi.HasMemAvailable || mi.MemAvailableKB != 8192000 {
		t.Fatalf("MemAvailable = (%d, %v), want (8192000, true)", mi.MemAvailableKB, mi.HasMemAvailable)
	}
	if !mi.HasSwapTotal || mi.SwapTotalKB != 0 || !mi.HasSwapFree || mi.SwapFreeKB != 0 {
		t.Fatalf("Swap = (%d/%v, %d/%v), want (0/true, 0/true)",
			mi.SwapTotalKB, mi.HasSwapTotal, mi.SwapFreeKB, mi.HasSwapFree)
	}
	if !mi.HasSReclaimable || mi.SReclaimableKB != 512000 || !mi.HasSUnreclaim || mi.SUnreclaimKB != 256000 {
		t.Fatalf("Slab = (%d/%v, %d/%v)", mi.SReclaimableKB, mi.HasSReclaimable, mi.SUnreclaimKB, mi.HasSUnreclaim)
	}
	if !mi.HasPageTables || mi.PageTablesKB != 64000 || !mi.HasSecPageTables || mi.SecPageTablesKB != 4000 {
		t.Fatalf("PageTables = (%d/%v, %d/%v)", mi.PageTablesKB, mi.HasPageTables, mi.SecPageTablesKB, mi.HasSecPageTables)
	}
	if !mi.HasHWCorrupted || mi.HardwareCorruptedKB != 64 {
		t.Fatalf("HardwareCorrupted = (%d, %v), want (64, true)", mi.HardwareCorruptedKB, mi.HasHWCorrupted)
	}

	if _, err := ReadMeminfo(""); err == nil {
		t.Fatal("expected error for empty meminfo path")
	}
	if _, err := ReadMeminfo(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected error for missing meminfo path")
	}
}
