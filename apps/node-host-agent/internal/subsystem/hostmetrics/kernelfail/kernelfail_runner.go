// kernelfail_runner.go — Runner construction, Refresh cycle orchestration,
// Close, and default host command/kmsg path seams split out of kernelfail.go.
package kernelfail

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kmsg"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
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

// applyDefaults fills every unset seam and threshold default on Deps.
func (d *Deps) applyDefaults() {
	hadRunHostCmd := d.RunHostCmd != nil
	if d.RunHostCmd == nil {
		d.RunHostCmd = DefaultRunHostCmd(d.HostRoot)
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
		d.KmsgDevicePaths = DefaultKmsgDevicePaths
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
	if d.SysRBDDevicesDir == "" {
		d.SysRBDDevicesDir = filepath.Join(d.HostRoot, "sys", "bus", "rbd", "devices")
	}
	if d.KubeletPodsDir == "" {
		d.KubeletPodsDir = filepath.Join(d.HostRoot, "var", "lib", "kubelet", "pods")
	}
	if d.OrphanRBDMinAge <= 0 {
		d.OrphanRBDMinAge = DefaultOrphanRBDMinAge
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
		d.ProcRoot = procRoot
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
	if d.MountinfoFile == "" {
		d.MountinfoFile = filepath.Join(procRoot, "1", "mountinfo")
	}
	if d.ConntrackHashsizeFile == "" {
		d.ConntrackHashsizeFile = filepath.Join(d.HostRoot, "sys", "module", "nf_conntrack", "parameters", "hashsize")
	}
	if d.ConntrackBucketsFile == "" {
		d.ConntrackBucketsFile = filepath.Join(procRoot, "sys", "net", "netfilter", "nf_conntrack_buckets")
	}
	if d.IPVSFile == "" {
		d.IPVSFile = filepath.Join(procRoot, "1", "net", "ip_vs")
	}
	if d.IPVSConnReuseModeFile == "" {
		d.IPVSConnReuseModeFile = filepath.Join(procRoot, "sys", "net", "ipv4", "vs", "conn_reuse_mode")
	}
	if d.KernelOSReleaseFile == "" {
		d.KernelOSReleaseFile = filepath.Join(procRoot, "sys", "kernel", "osrelease")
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
	if d.MaxMapCountFloor <= 0 {
		d.MaxMapCountFloor = DefaultMaxMapCountFloor
	}
	if d.Clock == nil {
		d.Clock = timex.NewCell(nil)
	}
	if d.StatfsFn == nil {
		d.StatfsFn = unix.Statfs
	}
	if d.Store == nil && d.StateDir != "" {
		d.Store = hoststate.New(d.StateDir, "", nil, nil)
	}
}

// New applies the seam defaults and returns the engine.
func New(d Deps) *Runner {
	d.applyDefaults()
	r := &Runner{deps: d}
	r.initGroups()
	r.loadHwEvidence()
	return r
}

func (r *Runner) initGroups() {
	r.groups = []subframe.Group{{
		Entries: []subframe.Entry{
			{Name: "kernel-dmesg", Run: r.checkKernelDmesg},
			{Name: "pid-fd-pressure", Run: func(context.Context) { r.updatePidFDPressure() }},
			{Name: "steal-entropy", Run: func(context.Context) { r.updateStealEntropy() }},
			{Name: "clock-skew", Run: r.checkClockSkew},
			{Name: "clock-warp", Run: func(context.Context) { r.checkClockWarp() }},
			{Name: "fs-readonly", Run: func(context.Context) { r.updateFSReadonlyEvidence() }},
			{Name: "disk-prefail", Run: r.updateDiskPreFailEvidence},
			{Name: "gpu-pcie", Run: func(context.Context) { r.updateGPUPCIe() }},
			{Name: "hardware-health", Run: func(context.Context) { r.updateHardwareHealth() }},
			{Name: "neighbor-table", Run: r.updateNeighborTable},
			{Name: "nic-health", Run: func(ctx context.Context) { r.updateNICHealthCtx(ctx) }},
			{Name: "ebpf-pressure", Run: r.updateEBPFPressure},
			{Name: "kernel-drift", Run: r.updateKernelDrift},
			{Name: "thermal", Run: func(context.Context) { r.updateThermal() }},
			{Name: "netstack-drop-pressure", Run: func(context.Context) { r.updateNetstackDropPressure() }},
			{Name: "storage-thin-pool", Run: r.updateStorageThinPoolPressure},
			{Name: "system-slice-oom", Run: func(context.Context) { r.updateSystemSliceOOMPressure() }},
			{Name: "rdma-fabric", Run: r.updateRDMAFabricCtx},
			{Name: "gpu-fabric", Run: r.updateGPUFabric},
			{Name: "storage-fabric", Run: r.updateStorageFabricAndRAID},
			{Name: "kernel-modules", Run: func(context.Context) { r.updateKernelModules() }},
			{Name: "swap-thrash", Run: func(context.Context) { r.updateSwapThrash() }},
			{Name: "xfs-fragmentation", Run: r.updateXFSFragmentation},
			{Name: "hung-tasks", Run: r.updateHungTasks},
			{Name: "writeback-oom-drift", Run: func(context.Context) { r.updateWritebackAndOOMDrift() }},
		},
	}}
}

// Refresh runs the deep-failure latch-maintenance block once — preserving
// check execution ordering and WD_SIG_* gates through subframe.Dispatch.
func (r *Runner) Refresh(ctx context.Context) {
	if len(r.groups) == 0 {
		r.initGroups()
	}
	r.statTickValid = false
	r.statTickCached = true
	r.meminfoTickValid = false
	r.meminfoTickCached = true
	defer func() {
		r.statTickCached = false
		r.statTickValid = false
		r.meminfoTickCached = false
		r.meminfoTickValid = false
	}()
	wd, sigOn := subframe.SignalGate(r.deps.Watchdog, r.deps.WatchdogSrc)
	r.deps.Watchdog = wd
	subframe.Dispatch(ctx, sigOn, nil, r.groups)
}

// Close releases the /dev/kmsg fd the session holds.
func (r *Runner) Close() {
	r.closeKMSSession(&r.kscan)
}

// DefaultRunHostCmd builds the default host-command executor for hostRoot.
// Production gets a hostexec.Runner entering every host PID-1 namespace;
// HostRoot "/" (standalone) runs unwrapped.
func DefaultRunHostCmd(hostRoot string) func(ctx context.Context, argv ...string) (string, error) {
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

// DefaultKmsgDevicePaths returns the /dev/kmsg candidates ordered primary-first.
func DefaultKmsgDevicePaths(hostRoot string) []string {
	return kmsg.DevicePaths("/dev/kmsg", hostRoot)
}
