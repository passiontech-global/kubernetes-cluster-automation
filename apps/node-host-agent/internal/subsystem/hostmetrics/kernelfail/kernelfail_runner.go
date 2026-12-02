// kernelfail_runner.go — Runner construction, Refresh cycle orchestration,
// Close, and default host command/kmsg path seams split out of kernelfail.go.
package kernelfail

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kmsg"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// defaultTickInterval is the latch ticker cadence the warp detector
// assumes when Deps.TickInterval is unset — the parent wires the
// real LatchInterval; the constant only covers bare-New tests.
const defaultTickInterval = 30 * time.Second

// warpDelta resolves the Deps seam — nil field → the real
// wall-minus-monotonic computation.
func (d Deps) warpDelta(now, prev time.Time) time.Duration {
	if d.WarpDelta != nil {
		return d.WarpDelta(now, prev)
	}
	return warpDelta(now, prev)
}

// New applies the seam defaults and returns the engine.
func New(d Deps) *Runner {
	hadRunHostCmd := d.RunHostCmd != nil
	if d.RunHostCmd == nil {
		d.RunHostCmd = defaultRunHostCmd(d.HostRoot)
	}
	if d.NeighFlushFn == nil && !hadRunHostCmd {
		runCmd := d.RunHostCmd
		d.NeighFlushFn = func(ctx context.Context, ipv6 bool, nud string) error {
			if _, err := netlinkx.FlushNeighbors(1, ipv6, nud); err == nil {
				return nil
			}
			ipFlag := "-4"
			if ipv6 {
				ipFlag = "-6"
			}
			_, err := runCmd(ctx, "ip", ipFlag, "neigh", "flush", "nud", nud)
			return err
		}
	}
	if d.KmsgDevicePaths == nil {
		d.KmsgDevicePaths = defaultKmsgDevicePaths
	}
	if d.TickInterval <= 0 {
		d.TickInterval = defaultTickInterval
	}
	if d.Ext4ErrorsGlob == "" {
		d.Ext4ErrorsGlob = filepath.Join(d.HostRoot, defaultExt4ErrorsGlob)
	}
	if d.NVMeSmartGlob == "" {
		d.NVMeSmartGlob = filepath.Join(d.HostRoot, defaultNVMeSmartGlob)
	}
	if d.EDACGlob == "" {
		d.EDACGlob = filepath.Join(d.HostRoot, defaultEDACGlob)
	}
	if d.SysClassNetDir == "" {
		d.SysClassNetDir = filepath.Join(d.HostRoot, defaultSysClassNetDir)
	}
	if d.SysCPUDir == "" {
		d.SysCPUDir = filepath.Join(d.HostRoot, "sys", "devices", "system", "cpu")
	}
	if d.DevMapperDir == "" {
		d.DevMapperDir = filepath.Join(d.HostRoot, "/dev/mapper")
	}
	if d.SysBlockDir == "" {
		d.SysBlockDir = filepath.Join(d.HostRoot, "/sys/block")
	}
	if d.ZFSModuleDir == "" {
		d.ZFSModuleDir = filepath.Join(d.HostRoot, "/sys/module/zfs")
	}
	if d.CgroupRoot == "" {
		d.CgroupRoot = filepath.Join(d.HostRoot, "sys", "fs", "cgroup")
	}
	if d.SysInfiniBandDir == "" {
		d.SysInfiniBandDir = filepath.Join(d.HostRoot, "sys", "class", "infiniband")
	}
	if d.SysISCSISessionDir == "" {
		d.SysISCSISessionDir = filepath.Join(d.HostRoot, "sys", "class", "iscsi_session")
	}
	if d.SysNVMeDir == "" {
		d.SysNVMeDir = filepath.Join(d.HostRoot, "sys", "class", "nvme")
	}
	if d.CPUThermalThrottleWindow <= 0 {
		d.CPUThermalThrottleWindow = DefaultCPUThermalThrottleWindow
	}
	if d.CPUThermalFreqMinRatio <= 0 || d.CPUThermalFreqMinRatio > 1 {
		d.CPUThermalFreqMinRatio = DefaultCPUThermalFreqMinRatio
	}
	procRoot := d.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	if d.RouteFile == "" {
		d.RouteFile = filepath.Join(procRoot, "1", "net", "route")
	}
	if d.NeighIPv4Dir == "" {
		d.NeighIPv4Dir = filepath.Join(procRoot, "sys", "net", "ipv4", "neigh", "default")
	}
	if d.NeighIPv6Dir == "" {
		d.NeighIPv6Dir = filepath.Join(procRoot, "sys", "net", "ipv6", "neigh", "default")
	}
	if d.NeighIPv4Table == "" {
		d.NeighIPv4Table = filepath.Join(procRoot, "1", "net", "arp")
	}
	if d.NeighIPv6Stats == "" {
		d.NeighIPv6Stats = filepath.Join(procRoot, "1", "net", "stat", "ndisc_cache")
	}
	if d.NeighIPv4Stats == "" {
		d.NeighIPv4Stats = filepath.Join(procRoot, "1", "net", "stat", "arp_cache")
	}
	if d.NetstatFile == "" {
		d.NetstatFile = filepath.Join(procRoot, "1", "net", "netstat")
	}
	if d.ProcMDStatFile == "" {
		d.ProcMDStatFile = filepath.Join(procRoot, "mdstat")
	}
	if d.NetstackListenDropsSurge <= 0 {
		d.NetstackListenDropsSurge = DefaultNetstackListenDropsSurge
	}
	if d.NetstackSynRetransSurge <= 0 {
		d.NetstackSynRetransSurge = DefaultNetstackSynRetransSurge
	}
	if d.NeighGCThresh1Ceiling <= 0 {
		d.NeighGCThresh1Ceiling = DefaultNeighGCThresh1Ceiling
	}
	if d.NeighGCThresh2Ceiling <= 0 {
		d.NeighGCThresh2Ceiling = DefaultNeighGCThresh2Ceiling
	}
	if d.NeighGCThresh3Ceiling <= 0 {
		d.NeighGCThresh3Ceiling = DefaultNeighGCThresh3Ceiling
	}
	if d.NeighFlushCooldown <= 0 {
		d.NeighFlushCooldown = DefaultNeighFlushCooldown
	}
	if d.NeighFlushArpCeiling <= 0 {
		d.NeighFlushArpCeiling = DefaultNeighFlushCeiling
	}
	if d.NeighFlushNdiscCeiling <= 0 {
		d.NeighFlushNdiscCeiling = DefaultNeighFlushCeiling
	}
	if d.NICCarrierFlapThreshold <= 0 {
		d.NICCarrierFlapThreshold = DefaultNICCarrierFlapThreshold
	}
	if d.NICTxTimeoutThreshold <= 0 {
		d.NICTxTimeoutThreshold = DefaultNICTxTimeoutThreshold
	}
	if d.NICCRErrorThreshold <= 0 {
		d.NICCRErrorThreshold = DefaultNICCRErrorThreshold
	}
	if d.EBPFProgsMax <= 0 {
		d.EBPFProgsMax = DefaultEBPFProgsMax
	}
	if d.EBPFMapsMax <= 0 {
		d.EBPFMapsMax = DefaultEBPFMapsMax
	}
	if d.Clock == nil {
		d.Clock = timex.NewCell(nil)
	}
	if d.Store == nil && d.StateDir != "" {
		d.Store = hoststate.New(d.StateDir, "", nil, nil)
	}
	r := &Runner{deps: d}
	r.loadHwEvidence()
	return r
}

// Refresh runs the deep-failure latch-maintenance block once — preserving
// check execution ordering.
func (r *Runner) Refresh(ctx context.Context) {
	r.checkKernelDmesg(ctx)
	r.updatePidFDPressure()
	r.updateStealEntropy()
	r.checkClockSkew(ctx)
	r.checkClockWarp()
	r.updateFSReadonlyEvidence()
	r.updateDiskPreFailEvidence(ctx)
	r.updateGPUPCIe()
	r.updateHardwareHealth()
	r.updateNeighborTable(ctx)
	r.updateNICHealth()
	r.updateEBPFPressure()
	r.updateKernelDrift(ctx)
	r.updateThermal()
	r.updateNetstackDropPressure()
	r.updateStorageThinPoolPressure(ctx)
	r.updateSystemSliceOOMPressure()
	r.updateRDMAFabric()
	r.updateGPUFabric(ctx)
	r.updateStorageFabricAndRAID()
	r.updateKernelModules()
	r.updateSwapThrash()
}

// Close releases the /dev/kmsg fd the session holds.
func (r *Runner) Close() {
	r.closeKMSSession(&r.kscan)
}

func defaultRunHostCmd(hostRoot string) func(ctx context.Context, argv ...string) (string, error) {
	runner := hostexec.New(hostexec.Config{HostRoot: hostRoot,
		ScrubSystemdEnv: true})
	return func(ctx context.Context, argv ...string) (string, error) {
		if len(argv) == 0 {
			return "", errors.New("kernelfail: empty host argv")
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return runner.ExecCombined(cctx, hostexec.NSAll, argv[0], argv[1:]...)
	}
}

func defaultKmsgDevicePaths(hostRoot string) []string {
	return kmsg.DevicePaths("/dev/kmsg", hostRoot)
}
