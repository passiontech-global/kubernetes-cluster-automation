// gpu_fabric.go — 12B.1 GPU fabric health & thermal throttling detector
// (GPUFabricDegraded).
//
// Presence-gated: only runs when NVIDIA/AMD GPU PCI devices exist
// (zero work on CPU-only nodes even when nvidia-fabricmanager.service
// is pre-installed in a golden image).
// Checks:
//  1. nvidia-fabricmanager.service systemd health — strictly gated on
//     GPU PCI devices AND NVSwitch (0x0680) presence AND unit
//     enabled/failed state (auto-restarts behind L1 HoldLocalAction +
//     30m cooldown).
//  2. GPU thermal throttling via pure-Go sysfs hwmon reads (or injectable
//     GPUFabricThermalFn seam).
//
// Latches state-gpu-fabric-degraded when fabricmanager is down or sustained
// GPU thermal throttling is observed; clears with 2-tick hysteresis.
package kernelfail

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

const (
	gpuFabricManagerUnit     = "nvidia-fabricmanager.service"
	gpuFabricRestartCooldown = 30 * time.Minute
	gpuFabricThermalTicks    = 2
	gpuFabricClearTicks      = 2
)

type gpuFabricState struct {
	thermalTicks int
	cleanTicks   int
}

func (r *Runner) updateGPUFabric(ctx context.Context) {
	devs, ok := r.scanGPUPCIDevicesCached(true)
	if !ok {
		devs = nil
	}
	// Presence gate: no GPU PCI devices -> immediate no-op (even if
	// nvidia-fabricmanager.service is pre-baked in a golden image).
	if len(devs) == 0 {
		r.gpuFabric.thermalTicks = 0
		r.gpuFabric.cleanTicks = 0
		return
	}

	hostRoot := r.deps.HostRoot
	if hostRoot == "" {
		hostRoot = "/"
	}

	var reasons []string
	fmDegraded := false

	// Fabricmanager is only required on GPU nodes with NVSwitch (0x0680),
	// and an intentionally disabled+inactive unit must never latch/restart.
	if hasNVSwitchDevice(hostRoot) && r.fabricManagerUnitExists(ctx, hostRoot, true) && r.deps.Systemd != nil {
		active, err := r.deps.Systemd.Active(ctx, gpuFabricManagerUnit)
		if err == nil && !active {
			enabled, eerr := r.deps.Systemd.Enabled(ctx, gpuFabricManagerUnit)
			if (eerr == nil && enabled) || r.deps.Systemd.ServiceState(ctx, gpuFabricManagerUnit) == "failed" {
				fmDegraded = true
				reasons = append(reasons, gpuFabricManagerUnit+" inactive/failed")
				r.maybeRestartFabricManager(ctx)
			}
		}
	}

	thermalThrottled := false
	throttled, detail, tok := r.readGPUFabricThermal(ctx, devs)
	if tok && throttled {
		r.gpuFabric.thermalTicks++
		if r.gpuFabric.thermalTicks >= gpuFabricThermalTicks {
			thermalThrottled = true
			reasons = append(reasons, detail)
		}
	} else if tok {
		r.gpuFabric.thermalTicks = 0
	}

	latchName := latchdefs.LatchFilePrefix + latchdefs.LatchGPUFabricDegraded
	latchPath := r.statePath(latchName)

	if fmDegraded || thermalThrottled {
		r.gpuFabric.cleanTicks = 0
		r.ensureStateLatch(latchPath, latchName, strings.Join(reasons, "; "))
		return
	}
	if r.gpuFabric.thermalTicks > 0 {
		r.touchHeldLatch(latchdefs.LatchGPUFabricDegraded)
		return
	}

	r.gpuFabric.cleanTicks++
	if r.gpuFabric.cleanTicks >= gpuFabricClearTicks {
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchGPUFabricDegraded, nil)
		}
		r.gpuFabric.cleanTicks = 0
	} else {
		r.touchHeldLatch(latchdefs.LatchGPUFabricDegraded)
	}
}

func (r *Runner) fabricManagerUnitExists(ctx context.Context, hostRoot string, hasGPUs bool) bool {
	if r.deps.GPUFabricUnitExistsFn != nil {
		return r.deps.GPUFabricUnitExistsFn(ctx)
	}
	for _, rel := range []string{
		filepath.Join("etc", "systemd", "system", gpuFabricManagerUnit),
		filepath.Join("lib", "systemd", "system", gpuFabricManagerUnit),
		filepath.Join("usr", "lib", "systemd", "system", gpuFabricManagerUnit),
	} {
		if _, err := os.Stat(filepath.Join(hostRoot, rel)); err == nil {
			return true
		}
	}
	if hasGPUs && r.deps.Systemd != nil {
		exists, err := r.deps.Systemd.Exists(ctx, gpuFabricManagerUnit)
		return err == nil && exists
	}
	return false
}

func (r *Runner) maybeRestartFabricManager(ctx context.Context) {
	if r.deps.Coord != nil && r.deps.Coord.HoldLocalAction(ctx) {
		if r.deps.Store != nil {
			r.deps.Store.AppendLog("cleanup: gpu-fabric restart " + gpuFabricManagerUnit + " held — cluster maintenance in progress")
		}
		return
	}
	if r.deps.Store == nil || !r.deps.Store.RateTrySpend("last-nvidia-fabricmanager-restart", gpuFabricRestartCooldown) {
		return
	}
	if r.deps.Coord != nil {
		_ = r.deps.Coord.StampLocalRemediation(ctx)
	}
	if err := r.deps.Systemd.Restart(ctx, gpuFabricManagerUnit); err != nil {
		r.deps.Store.AppendLog(fmt.Sprintf("suspect: gpu-fabric restart %s failed: %v", gpuFabricManagerUnit, err))
		return
	}
	r.deps.Store.AppendLog("ACTION: gpu-fabric restarted " + gpuFabricManagerUnit + " (inactive/failed)")
}

func hasNVSwitchDevice(hostRoot string) bool {
	devDir := filepath.Join(hostRoot, "sys", "bus", "pci", "devices")
	ents, err := os.ReadDir(devDir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			continue
		}
		dir := filepath.Join(devDir, e.Name())
		v := strings.ToLower(readTrimmedSysfs(filepath.Join(dir, "vendor")))
		if v != gpuPCIVendorNVIDIA {
			continue
		}
		cls := strings.ToLower(readTrimmedSysfs(filepath.Join(dir, "class")))
		// NVSwitch exposes PCI bridge class 0x0680xx.
		if strings.HasPrefix(cls, "0x0680") {
			return true
		}
	}
	return false
}

func (r *Runner) readGPUFabricThermal(ctx context.Context, devs []gpuPCIDevice) (throttled bool, detail string, ok bool) {
	if r.deps.GPUFabricThermalFn != nil {
		return r.deps.GPUFabricThermalFn(ctx, devs)
	}
	readable := false
	for _, dev := range devs {
		hwmonDir := filepath.Join(dev.devPath, "hwmon")
		ents, err := os.ReadDir(hwmonDir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
				continue
			}
			mon := filepath.Join(hwmonDir, e.Name())
			if cur, cok := readUintSysfsFile(filepath.Join(mon, "temp1_input")); cok {
				readable = true
				if crit, crok := readUintSysfsFile(filepath.Join(mon, "temp1_crit")); crok && crit > 0 && cur >= crit {
					return true, fmt.Sprintf("%s hwmon temp=%dmC >= crit=%dmC", dev.name, cur, crit), true
				}
				if tmax, mok := readUintSysfsFile(filepath.Join(mon, "temp1_max")); mok && tmax > 0 && cur >= tmax {
					return true, fmt.Sprintf("%s hwmon temp=%dmC >= max=%dmC", dev.name, cur, tmax), true
				}
			}
			if th, tok := readUintSysfsFile(filepath.Join(mon, "thermal_throttle")); tok {
				readable = true
				if th > 0 {
					return true, fmt.Sprintf("%s hwmon thermal_throttle=%d", dev.name, th), true
				}
			}
		}
	}
	return false, "", readable
}
