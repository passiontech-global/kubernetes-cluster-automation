// pci.go — shared 10m-cached sysfs PCI GPU (NVIDIA 0x10de / AMD 0x1002) and
// NVSwitch (0x0680) discovery under <sys>/bus/pci/devices.
//
// Consolidates the PCI census duplicated across workerhygiene/runtime/gpu_guard,
// hostmetrics/kernelfail/gpu_pcie, and hostmetrics/kernelfail/gpu_fabric so a
// single cached pass supplies display-class GPUs, link-check GPUs, and
// NVSwitch presence without redundant 30s directory walks.
package procfs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// PCIVendorNVIDIA and PCIVendorAMD are the monitored GPU PCI vendors.
	PCIVendorNVIDIA = "0x10de"
	PCIVendorAMD    = "0x1002"

	// PCIClassDisplayPrefix matches VGA/3D/display controller PCI classes (0x03xxxx).
	PCIClassDisplayPrefix = "0x03"
	// PCIClassVGA matches VGA-compatible controllers (0x0300xx).
	PCIClassVGA = "0x0300"
	// PCIClass3D matches 3D controllers (0x0302xx).
	PCIClass3D = "0x0302"
	// PCIClassNVSwitch matches NVIDIA NVSwitch PCI bridge devices (0x0680xx).
	PCIClassNVSwitch = "0x0680"

	// DefaultPCIScanTTL bounds full <sys>/bus/pci/devices walks on steady-state nodes.
	DefaultPCIScanTTL = 10 * time.Minute
)

// PCIDevice represents one discovered NVIDIA or AMD GPU PCI function.
type PCIDevice struct {
	Name        string // PCI slot name (e.g. 0000:01:00.0)
	DevPath     string // <sys>/bus/pci/devices/<name>
	Vendor      string // normalized lowercase vendor ID ("0x10de" / "0x1002")
	IsNVDisplay bool   // true for 0x10de display-class (0x0300/0x0302)
}

// PCIScanResult holds GPU PCI functions and NVSwitch presence from one scan.
type PCIScanResult struct {
	Devices     []PCIDevice
	HasNVSwitch bool
}

// PCICache caches <sys>/bus/pci/devices scans for TTL (default 10m).
// Callers own synchronization (ticker goroutine).
type PCICache struct {
	// TTL overrides DefaultPCIScanTTL when > 0.
	TTL time.Duration
	// StrictReads fails the scan if reading vendor/class hits a non-ENOENT error (e.g. EACCES).
	StrictReads bool
	// InvalidateZeroOnDirMtime re-scans a cached 0-device dir when pciDir's mtime changes.
	InvalidateZeroOnDirMtime bool
	// ZeroOnly caches only 0-device scans (when allowZeroCache is true); non-zero
	// GPU scans always re-read sysfs so permission/hot-unplug faults surface immediately.
	ZeroOnly bool

	scannedAt time.Time
	dir       string
	dirMtime  time.Time
	result    PCIScanResult
	ok        bool
}

// OK reports whether the cache currently holds a valid scan result.
func (c *PCICache) OK() bool { return c.ok }

// CachedDevices returns the cached GPU PCI devices from the last scan.
func (c *PCICache) CachedDevices() []PCIDevice { return c.result.Devices }

// ZeroCachedAt returns the scan timestamp when a 0-device result is cached, else zero.
func (c *PCICache) ZeroCachedAt() time.Time {
	if c.ok && len(c.result.Devices) == 0 && !c.result.HasNVSwitch {
		return c.scannedAt
	}
	return time.Time{}
}

// Scan returns the cached PCI GPU + NVSwitch census for pciDir, rescanning on
// cache miss, TTL expiry, clock jump, missing cached device paths, or (when
// InvalidateZeroOnDirMtime is set) pciDir mtime changes.
func (c *PCICache) Scan(pciDir string, now time.Time, allowZeroCache bool) (PCIScanResult, bool) {
	ttl := c.TTL
	if ttl <= 0 {
		ttl = DefaultPCIScanTTL
	}
	if c.ok && c.dir == pciDir {
		if age := now.Sub(c.scannedAt); age >= 0 && age < ttl {
			if len(c.result.Devices) == 0 && !c.result.HasNVSwitch {
				if allowZeroCache {
					if !c.InvalidateZeroOnDirMtime {
						return c.result, true
					}
					if st, err := os.Stat(pciDir); err == nil && st.ModTime().Equal(c.dirMtime) {
						return c.result, true
					}
				}
			} else if !c.ZeroOnly {
				allLive := true
				for _, d := range c.result.Devices {
					if _, err := os.Stat(d.DevPath); err != nil {
						allLive = false
						break
					}
				}
				if allLive && len(c.result.Devices) > 0 {
					return c.result, true
				}
				if allLive && c.result.HasNVSwitch {
					if st, err := os.Stat(pciDir); err == nil && st.ModTime().Equal(c.dirMtime) {
						return c.result, true
					}
				}
			}
		}
	}

	res, ok := ScanPCIDevices(pciDir, c.StrictReads)
	if !ok {
		c.scannedAt = time.Time{}
		c.dir = ""
		c.dirMtime = time.Time{}
		c.result = PCIScanResult{}
		c.ok = false
		return PCIScanResult{}, false
	}

	var dirMtime time.Time
	if st, err := os.Stat(pciDir); err == nil {
		dirMtime = st.ModTime()
	}
	c.scannedAt = now
	c.dir = pciDir
	c.dirMtime = dirMtime
	c.result = res
	c.ok = true
	return res, true
}

// ScanPCIDevices walks pciDir (<sys>/bus/pci/devices) once, returning all
// NVIDIA/AMD GPU PCI functions and whether an NVIDIA NVSwitch (0x0680) exists.
func ScanPCIDevices(pciDir string, strictReads bool) (PCIScanResult, bool) {
	ents, err := os.ReadDir(pciDir)
	if err != nil {
		return PCIScanResult{}, false
	}
	var res PCIScanResult
	for _, e := range ents {
		// /sys/bus/pci/devices/* entries are symlinks into /sys/devices.
		if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			continue
		}
		dir := filepath.Join(pciDir, e.Name())
		vendorRaw, err := os.ReadFile(filepath.Join(dir, "vendor"))
		if err != nil {
			if strictReads && !errors.Is(err, os.ErrNotExist) {
				return PCIScanResult{}, false
			}
			continue
		}
		vendor := strings.ToLower(strings.TrimSpace(string(vendorRaw)))
		if vendor != PCIVendorNVIDIA && vendor != PCIVendorAMD {
			continue
		}
		var isNVDisplay bool
		classRaw, err := os.ReadFile(filepath.Join(dir, "class"))
		switch {
		case err == nil:
			cls := strings.ToLower(strings.TrimSpace(string(classRaw)))
			if vendor == PCIVendorNVIDIA && strings.HasPrefix(cls, PCIClassNVSwitch) {
				res.HasNVSwitch = true
				continue
			}
			if !strings.HasPrefix(cls, PCIClassDisplayPrefix) {
				continue
			}
			isNVDisplay = vendor == PCIVendorNVIDIA &&
				(strings.HasPrefix(cls, PCIClassVGA) || strings.HasPrefix(cls, PCIClass3D))
		case errors.Is(err, os.ErrNotExist):
			// Minimal synthetic fixtures may omit class while providing link files.
		default:
			if strictReads {
				return PCIScanResult{}, false
			}
			continue
		}
		res.Devices = append(res.Devices, PCIDevice{
			Name:        e.Name(),
			DevPath:     dir,
			Vendor:      vendor,
			IsNVDisplay: isNVDisplay,
		})
	}
	return res, true
}
