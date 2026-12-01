// gpu_pcie.go — P2.12 GPU PCIe/device-plugin desync + W10-15a GPU PCIe
// link downgrade detector: a sysfs-only GPU census under <HostRoot>/sys
// (NO nvidia-smi, NO rocm-smi, NO driver ioctls, ZERO CLI forks).
//
// P2.12 feeds GPUHardwareError via two acute evidence classes:
//   - "gpu:pcie-unbound" — display-class NVIDIA (0x10de) function with no
//     bound driver symlink.
//   - "gpu:pcie-loss" — live display-class NVIDIA device count below
//     max(GPUExpectedCount, learnedBaseline).
//
// W10-15a monitors NVIDIA (0x10de) and AMD (0x1002) GPU PCIe link speed
// and width via current_link_speed/max_link_speed and
// current_link_width/max_link_width. A width downgrade
// (current_link_width < max_link_width) OR a >= 2-generation speed
// downgrade ((maxGen - currentGen) >= 2) sustained >= 5m sets
// state-gpu-pcie-degraded (GPUPCIeDegraded); recovery clears the latch.
// Zero-cost no-op on nodes with no NVIDIA/AMD GPU PCI devices.
package kernelfail

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	// GPU PCI vendor IDs monitored under <HostRoot>/sys/bus/pci/devices.
	gpuPCIVendorNVIDIA = "0x10de"
	gpuPCIVendorAMD    = "0x1002"
	// gpuPCIClass prefixes the PCI class codes of real GPU functions:
	// 0x0300xx VGA, 0x0302xx 3D controller, 0x0380xx display controller.
	// Audio (0x0403) and USB-C (0x0c03/0x0c80) sibling functions share
	// the GPU vendor ID but are not GPU compute/display functions.
	gpuPCIClassPrefix = "0x03"
	gpuPCIClassVGA    = "0x0300"
	gpuPCIClass3D     = "0x0302"
	// gpuPCIBaselineName is the watchdog-state file holding the
	// max-seen display-class NVIDIA device count.
	gpuPCIBaselineName = "gpu-pcie-baseline"
	// gpuPCIPromName is the textfile drop carrying the live /
	// expected device gauges.
	gpuPCIPromName = "node-agent-gpu-pcie.prom"
	// gpuPCIScanTTL throttles full /sys/bus/pci/devices walks on
	// steady-state nodes (0-GPU CPU-only nodes or GPU nodes whose
	// cached GPU device paths all still stat cleanly).
	gpuPCIScanTTL = 10 * time.Minute
	// gpuPCIDowngradeWindow is the sustained downgrade duration before
	// arming state-gpu-pcie-degraded (W10-15a).
	gpuPCIDowngradeWindow = 5 * time.Minute
	// gpuPCIMinGenDrop is the minimum PCIe generation drop
	// (maxGen - currentGen) treated as degraded.
	gpuPCIMinGenDrop = 2
)

// gpuPCIDevice is one GPU PCI function (NVIDIA or AMD).
type gpuPCIDevice struct {
	name        string // PCI slot name (0000:01:00.0)
	devPath     string // <sys>/bus/pci/devices/<name>
	vendor      string // normalized lowercase vendor ID ("0x10de" / "0x1002")
	isNVDisplay bool   // true for 0x10de display-class (0x0300/0x0302) P2.12 census
}

type gpuPCICache struct {
	scannedAt     time.Time
	hostRoot      string
	devs          []gpuPCIDevice
	ok            bool
	degradedSince time.Time
}

// scanGPUPCIDevices lists display-class NVIDIA PCI functions under
// <HostRoot>/sys/bus/pci/devices — HostRoot-joined like the EDAC
// and sys/class/net globs (pod mode reads /host/sys/..., standalone
// "/" reads /sys/...). /proc/sys is the sysctl tree, NOT sysfs —
// joining under ProcRoot would look for a path that never exists.
// ok=false when the sysfs tree is unreadable — inconclusive,
// never evidence (a missing /sys in a container without host
// sysfs must not fabricate GPU loss).
func (r *Runner) scanGPUPCIDevices() ([]gpuPCIDevice, bool) {
	hostRoot := r.deps.HostRoot
	if hostRoot == "" {
		hostRoot = "/"
	}
	devDir := filepath.Join(hostRoot, "sys", "bus", "pci", "devices")
	ents, err := os.ReadDir(devDir)
	if err != nil {
		return nil, false
	}
	var out []gpuPCIDevice
	for _, e := range ents {
		// /sys/bus/pci/devices/* entries are SYMLINKS into
		// /sys/devices — DirEntry.IsDir() lstats and reports
		// false for them, which would count zero GPUs on every
		// real host. Accept symlinks; the vendor/class reads
		// below follow them.
		if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			continue
		}
		dir := filepath.Join(devDir, e.Name())
		vendorRaw, err := os.ReadFile(filepath.Join(dir, "vendor"))
		if err != nil {
			continue
		}
		vendor := strings.ToLower(strings.TrimSpace(string(vendorRaw)))
		if vendor != gpuPCIVendorNVIDIA && vendor != gpuPCIVendorAMD {
			continue
		}
		var isNVDisplay bool
		classRaw, err := os.ReadFile(filepath.Join(dir, "class"))
		switch {
		case err == nil:
			cls := strings.ToLower(strings.TrimSpace(string(classRaw)))
			if !strings.HasPrefix(cls, gpuPCIClassPrefix) {
				continue
			}
			isNVDisplay = vendor == gpuPCIVendorNVIDIA &&
				(strings.HasPrefix(cls, gpuPCIClassVGA) || strings.HasPrefix(cls, gpuPCIClass3D))
		case errors.Is(err, os.ErrNotExist):
			// Minimal synthetic fixtures may omit class while providing
			// link files; exclude from P2.12 NVIDIA display count.
		default:
			continue
		}
		out = append(out, gpuPCIDevice{
			name:        e.Name(),
			devPath:     dir,
			vendor:      vendor,
			isNVDisplay: isNVDisplay,
		})
	}
	return out, true
}

// gpuPCIDriverBound reports whether the device has a driver bound —
// the kernel exposes it as the "driver" symlink inside the device
// dir. A dangling/missing symlink means unbound.
func gpuPCIDriverBound(dev gpuPCIDevice) bool {
	_, err := os.Readlink(filepath.Join(dev.devPath, "driver"))
	return err == nil
}

// gpuPCIBaseline reads the persisted display-class NVIDIA count —
// 0 with ok=false when no baseline exists yet (first scan seeds it
// without alarming).
func (r *Runner) gpuPCIBaselinePath() string {
	if r.deps.Store == nil || r.deps.Store.Dir == "" {
		return ""
	}
	return filepath.Join(r.deps.Store.Dir, gpuPCIBaselineName)
}

func (r *Runner) gpuPCIBaseline() (int, bool) {
	p := r.gpuPCIBaselinePath()
	if p == "" {
		return 0, false
	}
	// Clean up legacy state-gpu-pcie-baseline left by earlier builds if present.
	if legacy := r.deps.Store.Path(gpuPCIBaselineName); legacy != "" && legacy != p {
		_ = os.Remove(legacy)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// writeGPUPCIbaseline persists the display-class NVIDIA count atomically
// without the state- prefix so collectWatchdog never surfaces it as a latch.
func (r *Runner) writeGPUPCIbaseline(n int) {
	p := r.gpuPCIBaselinePath()
	if p == "" {
		return
	}
	_ = fsx.WriteFileAtomicNoSync(p, strconv.Itoa(n)+"\n")
}

func (r *Runner) scanGPUPCIDevicesCached(allowZeroCache bool) ([]gpuPCIDevice, bool) {
	now := time.Now()
	if r.deps.Clock != nil {
		now = r.deps.Clock.Now()
	}
	hostRoot := r.deps.HostRoot
	if hostRoot == "" {
		hostRoot = "/"
	}
	if r.gpuPCI.ok && r.gpuPCI.hostRoot == hostRoot {
		if age := now.Sub(r.gpuPCI.scannedAt); age >= 0 && age < gpuPCIScanTTL {
			if len(r.gpuPCI.devs) == 0 {
				if allowZeroCache {
					return nil, true
				}
			} else {
				allLive := true
				for _, d := range r.gpuPCI.devs {
					if _, err := os.Stat(d.devPath); err != nil {
						allLive = false
						break
					}
				}
				if allLive {
					return r.gpuPCI.devs, true
				}
			}
		}
	}
	devs, ok := r.scanGPUPCIDevices()
	if ok {
		r.gpuPCI.scannedAt = now
		r.gpuPCI.hostRoot = hostRoot
		r.gpuPCI.devs = devs
		r.gpuPCI.ok = true
	} else {
		r.gpuPCI.scannedAt = time.Time{}
		r.gpuPCI.hostRoot = ""
		r.gpuPCI.devs = nil
		r.gpuPCI.ok = false
	}
	return devs, ok
}

// updateGPUPCIe runs the sysfs census once per latch tick, feeds
// the NVIDIA GPU-prefixed acute evidence classes (must run BEFORE
// updateHardwareHealth so fresh stamps enter the acute map), and
// evaluates W10-15a GPU PCIe link downgrades across NVIDIA and AMD GPUs.
func (r *Runner) updateGPUPCIe() {
	if r.deps.GPUGuardMode == envx.ModeOff {
		return
	}
	baseline, hasBaseline := r.gpuPCIBaseline()
	allowZeroCache := r.deps.GPUExpectedCount == 0 && (!hasBaseline || baseline == 0)
	devs, ok := r.scanGPUPCIDevicesCached(allowZeroCache)
	if !ok {
		r.touchHeldLatch(latchdefs.LatchGPUPCIeDegraded)
		return // inconclusive — contribute nothing
	}

	var nvDevs []gpuPCIDevice
	var unbound []string
	for _, d := range devs {
		if !d.isNVDisplay {
			continue
		}
		nvDevs = append(nvDevs, d)
		if !gpuPCIDriverBound(d) {
			unbound = append(unbound, d.name)
		}
	}
	live := len(nvDevs)

	// Unbound display functions — driver crash / refused bind.
	if len(unbound) > 0 {
		r.hwNoteAcute("gpu:pcie-unbound",
			"NVIDIA PCIe function(s) present with no driver bound: "+
				strings.Join(unbound, ","))
	}

	// Device-count baseline — max-seen ever, persisted so an agent
	// restart can't forget a GPU that died while it was down; a
	// HIGHER count re-baselines upward (hot-add is not loss).
	switch {
	case !hasBaseline:
		r.writeGPUPCIbaseline(live)
		baseline = live
	case live > baseline:
		r.writeGPUPCIbaseline(live)
		baseline = live
	}

	// Loss verdict: live below max(GPUExpectedCount, baseline) —
	// the operator-declared count wins over the learned one so a
	// node imaged with fewer GPUs than spec still alarms.
	expected := baseline
	if r.deps.GPUExpectedCount > expected {
		expected = r.deps.GPUExpectedCount
	}
	if live < expected {
		r.hwNoteAcute("gpu:pcie-loss",
			fmt.Sprintf("NVIDIA display-class PCIe devices below "+
				"expected: live=%d expected=%d (baseline=%d, configured=%d)",
				live, expected, baseline, r.deps.GPUExpectedCount))
	}
	r.writeGPUPCIProm(live, expected)
	r.updateGPUPCIeLinkHealth(devs)
}

// updateGPUPCIeLinkHealth evaluates current vs max PCIe link speed and width
// across NVIDIA (0x10de) and AMD (0x1002) GPUs. Sustained width drop or
// >=2-generation speed drop for >=5m sets state-gpu-pcie-degraded; recovery
// clears the latch.
func (r *Runner) updateGPUPCIeLinkHealth(devs []gpuPCIDevice) {
	now := time.Now()
	if r.deps.Clock != nil {
		now = r.deps.Clock.Now()
	}
	if len(devs) == 0 {
		r.gpuPCI.degradedSince = time.Time{}
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchGPUPCIeDegraded, nil)
		}
		return
	}

	var degraded []string
	readableCount := 0
	for _, d := range devs {
		ev, isDeg, readable := inspectGPUPCIeLink(d)
		if readable {
			readableCount++
		}
		if isDeg {
			degraded = append(degraded, ev)
		}
	}

	switch {
	case len(degraded) > 0:
		if r.gpuPCI.degradedSince.IsZero() || now.Before(r.gpuPCI.degradedSince) {
			r.gpuPCI.degradedSince = now
		}
		if now.Sub(r.gpuPCI.degradedSince) >= gpuPCIDowngradeWindow {
			if r.deps.Store != nil {
				latchName := latchdefs.LatchFilePrefix + latchdefs.LatchGPUPCIeDegraded
				latchPath := r.statePath(latchName)
				if r.deps.Store.Dir != "" {
					latchPath = r.deps.Store.Path(latchdefs.LatchGPUPCIeDegraded)
				}
				r.ensureStateLatch(latchPath, latchName, strings.Join(degraded, "; "))
			}
		} else {
			r.touchHeldLatch(latchdefs.LatchGPUPCIeDegraded)
		}
	case readableCount == len(devs):
		r.gpuPCI.degradedSince = time.Time{}
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchGPUPCIeDegraded, nil)
		}
	default:
		// At least one GPU had unreadable/unknown link attributes; preserve state.
		r.touchHeldLatch(latchdefs.LatchGPUPCIeDegraded)
	}
}

func inspectGPUPCIeLink(d gpuPCIDevice) (evidence string, degraded, readable bool) {
	curGen, curSpeed, curGenOK := readPCIeLinkSpeedGen(filepath.Join(d.devPath, "current_link_speed"))
	maxGen, maxSpeed, maxGenOK := readPCIeLinkSpeedGen(filepath.Join(d.devPath, "max_link_speed"))
	curWidth, curWidthOK := readPCIeLinkWidth(filepath.Join(d.devPath, "current_link_width"))
	maxWidth, maxWidthOK := readPCIeLinkWidth(filepath.Join(d.devPath, "max_link_width"))

	widthReadable := curWidthOK && maxWidthOK
	speedReadable := curGenOK && maxGenOK
	readable = widthReadable || speedReadable
	if !readable {
		return "", false, false
	}

	widthDegraded := widthReadable && curWidth < maxWidth
	speedDegraded := speedReadable && (maxGen-curGen) >= gpuPCIMinGenDrop
	if !widthDegraded && !speedDegraded {
		return "", false, true
	}

	curStr := formatPCIeLinkSide(curGen, curSpeed, curGenOK, curWidth, curWidthOK)
	maxStr := formatPCIeLinkSide(maxGen, maxSpeed, maxGenOK, maxWidth, maxWidthOK)
	return fmt.Sprintf("%s(vendor=%s,cur=%s,max=%s)", d.name, d.vendor, curStr, maxStr), true, true
}

func formatPCIeLinkSide(gen int, rate string, genOK bool, width int, widthOK bool) string {
	switch {
	case genOK && widthOK:
		return fmt.Sprintf("Gen%d(%s)x%d", gen, rate, width)
	case genOK:
		return fmt.Sprintf("Gen%d(%s)", gen, rate)
	case widthOK:
		return fmt.Sprintf("x%d", width)
	default:
		return "unknown"
	}
}

func readPCIeLinkSpeedGen(path string) (gen int, rateLabel string, ok bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, "", false
	}
	return parsePCIeLinkSpeedGen(string(data))
}

func parsePCIeLinkSpeedGen(raw string) (gen int, rateLabel string, ok bool) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return 0, "", false
	}
	numStr := strings.TrimSuffix(strings.ToUpper(fields[0]), "GT/S")
	gtps, err := strconv.ParseFloat(numStr, 64)
	if err != nil {
		return 0, "", false
	}
	switch gtps {
	case 2.5:
		return 1, "2.5 GT/s", true
	case 5.0:
		return 2, "5.0 GT/s", true
	case 8.0:
		return 3, "8.0 GT/s", true
	case 16.0:
		return 4, "16.0 GT/s", true
	case 32.0:
		return 5, "32.0 GT/s", true
	case 64.0:
		return 6, "64.0 GT/s", true
	default:
		return 0, "", false
	}
}

func readPCIeLinkWidth(path string) (int, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	return parsePCIeLinkWidth(string(data))
}

func parsePCIeLinkWidth(raw string) (int, bool) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "x")
	w, err := strconv.Atoi(s)
	if err != nil || w <= 0 || w == 255 || w > 32 {
		return 0, false
	}
	return w, true
}

// writeGPUPCIProm renders node_agent_gpu_pcie_devices_live /
// node_agent_gpu_pcie_devices_expected into the node-exporter
// textfile dir — the scrape-side view of the same census the latch
// consumes (writeStealEntropyProm's rules: only on a successful
// scan, WriteLogged so a bad mount can't spam the watchdog tail).
func (r *Runner) writeGPUPCIProm(live, expected int) {
	var b promfile.Builder
	b.Gauge("node_agent_gpu_pcie_devices_live",
		"Display-class NVIDIA PCI functions with a live sysfs entry (vendor 0x10de, class 0x0300/0x0302).",
		float64(live))
	b.Gauge("node_agent_gpu_pcie_devices_expected",
		"Expected display-class NVIDIA PCI functions — max(learned max-seen baseline, NODE_HOST_AGENT_GPU_EXPECTED_COUNT).",
		float64(expected))
	dir := r.textfileDir()
	_ = promfile.WriteLogged(dir, gpuPCIPromName,
		[]byte(b.String()), func(dir, _ string, err error) {
			logger().Warn("hostmetrics: gpu-pcie textfile install failed",
				"dir", dir, "error", err)
		})
}
