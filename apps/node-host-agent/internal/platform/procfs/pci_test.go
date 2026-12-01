// pci_test.go — tests for shared 10m-cached sysfs PCI GPU + NVSwitch discovery.
package procfs

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func seedPCIEntry(t *testing.T, sysRoot, slot, vendor, class string) string {
	t.Helper()
	devDir := filepath.Join(sysRoot, "devices", "pci0000:00", slot)
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if vendor != "" {
		if err := os.WriteFile(filepath.Join(devDir, "vendor"), []byte(vendor+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if class != "" {
		if err := os.WriteFile(filepath.Join(devDir, "class"), []byte(class+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pciDir := filepath.Join(sysRoot, "bus", "pci", "devices")
	if err := os.MkdirAll(pciDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(devDir, filepath.Join(pciDir, slot)); err != nil {
		t.Fatal(err)
	}
	return pciDir
}

func TestPCICacheDiscoveryAndTTL(t *testing.T) {
	sysRoot := t.TempDir()
	pciDir := seedPCIEntry(t, sysRoot, "0000:01:00.0", "0x10de", "0x030200")
	seedPCIEntry(t, sysRoot, "0000:02:00.0", "0x10de", "0x068000") // NVSwitch
	seedPCIEntry(t, sysRoot, "0000:03:00.0", "0x1002", "0x038000") // AMD GPU
	seedPCIEntry(t, sysRoot, "0000:04:00.0", "0x10de", "0x040300") // Audio ignored

	now := time.Unix(1700000000, 0)
	var cache PCICache
	res, ok := cache.Scan(pciDir, now, true)
	if !ok {
		t.Fatal("Scan failed")
	}
	if !res.HasNVSwitch {
		t.Fatal("expected HasNVSwitch=true")
	}
	if len(res.Devices) != 2 {
		t.Fatalf("devices=%d want 2: %+v", len(res.Devices), res.Devices)
	}
	if !res.Devices[0].IsNVDisplay && !res.Devices[1].IsNVDisplay {
		t.Fatalf("expected one NVIDIA display device: %+v", res.Devices)
	}

	// Backward clock jump invalidates cache and forces a clean rescan.
	res2, ok := cache.Scan(pciDir, now.Add(-time.Minute), true)
	if !ok || !res2.HasNVSwitch || len(res2.Devices) != 2 {
		t.Fatalf("backward clock rescan = %+v ok=%v", res2, ok)
	}
}
