// Package kernelfail is the kernel deep-failure engine the
// hostmetrics latch ticker drives. It lives in a subpackage because
// it produces NO prometheus series — every check below writes the
// watchdog state-dir contract (state-* latches, evidence markers,
// counter files) or the node-exporter textfile channel, so the
// scrape-time Collector stays free of file-contract machinery.
// Split out of hostmetrics — the workerhygiene wdeps precedent.
//
// The contract the checks implement:
//
//   - kernel-dmesg checkKernelDmesg (kmsg.go): /dev/kmsg drain (dmesg -T
//     fallback) classifying filesystem/block errors, nf_conntrack
//     table-full drops and host-level OOM kills into stateDir
//     evidence markers. workerhygiene consumes the OOM markers for
//     the SystemOOMVictim node event; kmsg.go owns the latches +
//     counters.
//   - pid-fd-pressure updatePidFDPressure (pidfd.go): pid/thread/fd
//     utilization ratios → state-pid-fd-pressure
//     (KernelResourceExhaustion) + the node_agent_*_utilization_ratio
//     textfile gauges (the node_agent metric channel — same convention the
//     controllerhygiene textfile channel uses; a new prometheus desc
//     would mean a domainTable row in the parent's domains.go, the
//     textfile channel needs no registry change).
//   - clock-skew checkClockSkew (clockskew.go): chronyc tracking
//     (adjtimex offset fallback) → state-clock-skew
//     (ClockSkewDetected) + a rate-limited `chronyc makestep`.
//   - fs-readonly updateFSReadonlyEvidence (fsreadonly.go): ro
//     ext4/xfs/btrfs mounts under the PVC provisioner roots parsed
//     out of /proc/<pid>/mounts → state-fs-readonly
//     (FilesystemReadOnly) ahead of statfs.
//   - cpu-steal-guard + kernel-entropy-check (steal_entropy.go):
//     /proc/stat steal-column delta → state-cpu-steal-pressure
//     (CPUStealPressure) + the node_agent_cpu_steal_ratio /
//     node_agent_kernel_entropy_avail_bits textfile gauges.
//   - hardware-health updateHardwareHealth (hardware.go):
//     /proc/meminfo HardwareCorrupted + EDAC ue/ce counters + the
//     kmsg acute signatures (uncorrected MCE, PCIe AER fatal,
//     >=3 NVMe controller resets/10m, NVIDIA fatal Xid) →
//     state-hardware-corrupted / state-gpu-hardware-error.
//   - neighbor-table updateNeighborTable (neighbor.go): ARP/NDISC
//     fill vs gc_thresh3 (or a kmsg "neighbor table overflow") →
//     rate-limited gc_thresh{1,2,3} doubling + `ip neigh flush nud
//     failed`.
//   - nic-health updateNICHealth (nic_health.go): the physical
//     default-route iface's carrier_changes / rx_crc+rx_frame
//     counters and NETDEV WATCHDOG TX timeouts over sliding windows
//     → state-host-network-problems.
//
// Every new latch ensureStateLatch installs also lands a
// "STATE-ENTER: <name> (<evidence>)" line in the shared watchdog
// log via the Store — nodereporter's events.go tails that file and
// maps the line onto a Kubernetes Event.
package kernelfail

import (
	"context"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/escalate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/systemd"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// Deps is everything the engine needs from the hostmetrics
// Collector — the exported Config fields it reads, the shared
// hoststate.Store and clock cell, and the three seams that used to
// be package-level test stubs. The seams cross as fields (late-
// bound closures the parent wires in New) so both packages' test
// suites keep their stub points: hostmetrics stubs its own
// runHostCmd/kmsgDevicePaths vars exactly as pre-split, and this
// package's tests set the Deps fields directly.
type Deps struct {
	// StateDir is the watchdog state dir — latch, marker and
	// counter files land here (the l.c.cfg.WatchdogStateDir half of
	// the old statePath join).
	StateDir string
	// ProcRoot is the host /proc — boot_id, the pid sweep, loadavg,
	// /proc/1/mounts and /proc/stat all read under it.
	ProcRoot string
	// HostRoot prefixes the kmsg device fallback and the
	// node-exporter textfile dir.
	HostRoot string
	// TextfileDir overrides promfile.TextfileDir(HostRoot) when non-empty.
	TextfileDir string
	// ConntrackMaxFile is the nf_conntrack_max sysctl the
	// table-full bump doubles.
	ConntrackMaxFile string
	// FileNRFile is /proc/sys/fs/file-nr — the fd half of the
	// pid/thread/fd pressure ratios.
	FileNRFile string
	// OpenEBSLocalDir is the LocalPV hostPath root — one of the PVC
	// provisioner roots the ro-mount evidence scans.
	OpenEBSLocalDir string

	// Ext4ErrorsGlob globs the per-filesystem ext4 error counters
	// (roadmap A5) — /sys/fs/ext4/<dev>/errors_count, the
	// superblock-resident count that survives agent restarts AND
	// remounts; > 0 means the kernel logged metadata errors on that
	// filesystem at some point. Empty → the default glob
	// HostRoot-joined (pod mode reads /host/sys/...).
	Ext4ErrorsGlob string
	// NVMeSmartGlob globs the NVMe controller SMART sysfs pages —
	// /sys/class/nvme/nvme*/smart_log, the packed nvme_smart_log
	// struct where mainline kernels ship it (vendor kernels do; the
	// missing-attribute case falls back to `nvme smart-log` via
	// RunHostCmd). Empty → the default glob HostRoot-joined.
	NVMeSmartGlob string

	// EDACGlob globs the EDAC memory-controller dirs
	// ("/sys/devices/system/edac/mc/mc*") — hardware.go reads
	// ue_count/ce_count under each. Empty → the HostRoot-joined
	// default; zero matches = no EDAC (VM passthrough), fail-safe.
	EDACGlob string
	// SysClassNetDir is the host /sys/class/net — nic_health.go
	// reads <iface>/carrier_changes and
	// <iface>/statistics/{rx_crc_errors,rx_frame_errors} under it.
	// Empty → the HostRoot-joined default.
	SysClassNetDir string
	// RouteFile is the host default-route table nic_health.go picks
	// the physical uplink iface from. Empty → "/proc/1/net/route".
	RouteFile string
	// NeighIPv4Dir/NeighIPv6Dir are the host-netns neighbor sysctl
	// dirs holding gc_thresh{1,2,3} — neighbor.go reads the current
	// triplet and writes the doubled one in thresh3→thresh2→thresh1
	// order (the kernel EINVALs any write that breaks
	// thresh1 <= thresh2 <= thresh3). Empty → ProcRoot-joined
	// "sys/net/<fam>/neigh/default" (hostPID makes /proc the host's
	// and the DaemonSet is hostNetwork, so the writes land in the
	// host netns; standalone "/" reads the same way).
	NeighIPv4Dir string
	NeighIPv6Dir string
	// NeighIPv4Table/NeighIPv6Stats are the host-netns
	// neighbor-table views neighbor.go counts entries from:
	// /proc/1/net/arp (one line per IPv4 entry) and
	// /proc/1/net/stat/ndisc_cache (the "entries" column carries the
	// IPv6 neighbor count). Empty → ProcRoot-joined "1/net/...".
	NeighIPv4Table string
	NeighIPv6Stats string
	// NeighIPv4Stats is the IPv4 ARP overflow-counter view —
	// /proc/1/net/stat/arp_cache carries the same
	// entries/table_fulls columns as ndisc_cache, giving the v4
	// family the table_fulls delta evidence v6 already had.
	// Empty → ProcRoot-joined "1/net/stat/arp_cache".
	NeighIPv4Stats string
	// NeighGCThresh{1,2,3}Ceiling cap the neighbor-table bump — the
	// triplet doubles per 30m spend up to these. <=0 → defaults
	// 16384/65536/131072 (the kernel's 1:4:8 ratio scaled for P0.4
	// dense-cluster churn).
	NeighGCThresh1Ceiling int
	NeighGCThresh2Ceiling int
	NeighGCThresh3Ceiling int
	// NeighFlush* are the P0.4 flush-guard knobs (neighbor.go's
	// maybeFlushNeighbor): NeighFlushGuard enables the per-family
	// nud-state eviction + NeighborTablePressure latch; the
	// Evict* trio selects which NUD states `ip neigh flush` drops
	// (reachable defaults OFF — it evicts live neighbors);
	// NeighFlushCooldown rate-limits the flush per family;
	// NeighFlush{Arp,Ndisc}Ceiling override the family's gc_thresh3
	// cap (<=0 → NeighGCThresh3Ceiling); NeighFlushTableFulls gates
	// the ndisc_cache table_fulls delta as overflow evidence.
	NeighFlushGuard          bool
	NeighFlushEvictStale     bool
	NeighFlushEvictNudFailed bool
	NeighFlushEvictReachable bool
	NeighFlushCooldown       time.Duration
	NeighFlushArpCeiling     int
	NeighFlushNdiscCeiling   int
	NeighFlushTableFulls     bool
	// NICCarrierFlapThreshold is the carrier_changes delta per 5m
	// window that arms HostNetworkProblems; NICTxTimeoutThreshold
	// the NETDEV WATCHDOG TX-timeout count per 10m; NICCRErrorThreshold
	// the rx_crc+rx_frame delta required in EACH of two consecutive
	// 5m windows. <=0 → defaults 4/2/50.
	NICCarrierFlapThreshold int
	NICTxTimeoutThreshold   int
	NICCRErrorThreshold     int

	// GPUGuardMode gates the gpu_pcie.go sysfs census — ModeOff
	// makes it fully dormant; ModeAuto (the zero value) and
	// ModeOn run the same cheap scan. GPUExpectedCount is the
	// operator-declared NVIDIA device total (0 = learn from the
	// max-seen baseline only); the pcie-loss verdict fires when
	// live < max(GPUExpectedCount, baseline).
	GPUGuardMode     envx.Mode
	GPUExpectedCount int

	// Wave-3 #10: eBPF resource leak latch. EBPFSnapshot reuses the
	// collector's cached fd-link sweep at zero extra I/O cost. scanAt is
	// the cache stamp: the latch streak advances only when a genuinely
	// new sweep produced the numbers, not when a faster ticker re-reads
	// the same 60s snapshot (Wave-5 P0).
	EBPFSnapshot    func() (progs, maps int, scanned bool, scanAt time.Time)
	EBPFJITSnapshot func() (allocBytes, limitBytes uint64, ok bool, scanAt time.Time, err error)
	EBPFProgsMax    int
	EBPFMapsMax     int
	// ProcCount reuses the Collector's cached /proc PID count when available.
	ProcCount func() (int, bool)
	// Wave 19 (#6): DaemonOOMScores reuses the Collector's cached /proc scan
	// to observe critical daemon oom_score_adj without an extra /proc walk.
	DaemonOOMScores func() map[string]int

	// Wave-4 #9: host kernel drift (THP + rp_filter) auto-heal gate
	// and target THP posture. THPEnabled / THPDefrag override VarsDir
	// (host_thp_enabled / host_thp_defrag) and compiled defaults when
	// non-empty; empty leaves VarsDir -> DefaultTHP* resolution active.
	KernelDriftHeal  bool
	THPEnabled       string
	THPDefrag        string
	VarsDir          string
	NodeName         string
	MaxMapCountFloor int64

	// Wave-9 #16A: CPU thermal throttling / frequency-pinning guard.
	// SysCPUDir defaults to <HostRoot>/sys/devices/system/cpu.
	SysCPUDir                string
	CPUThermalThrottleWindow time.Duration
	CPUThermalFreqMinRatio   float64

	// Wave-9 #16B: NetstackDropPressure latch from /proc/1/net/netstat TcpExt.
	NetstatFile              string
	NetstackListenDropsSurge int
	NetstackSynRetransSurge  int

	// Wave-10 W10-11b: LVM thin-pool & ZFS zpool exhaustion guard.
	// DevMapperDir defaults to <HostRoot>/dev/mapper, SysBlockDir to
	// <HostRoot>/sys/block, and ZFSModuleDir to <HostRoot>/sys/module/zfs.
	DevMapperDir string
	SysBlockDir  string
	ZFSModuleDir string

	// Wave-12 additions: system.slice cgroup v2 OOM pressure, RDMA/IB HCA
	// fabric degradation, and GPU fabricmanager + thermal throttling.
	CgroupRoot            string
	SystemSliceUnits      []string
	SysInfiniBandDir      string
	Coord                 *nodecoord.Coord
	GPUFabricThermalFn    func(ctx context.Context, devs []gpuPCIDevice) (throttled bool, detail string, ok bool)
	GPUFabricUnitExistsFn func(ctx context.Context) bool

	// Wave-13A additions: pure sysfs/procfs block storage fabric (iSCSI/NVMe-oF)
	// and software RAID (/proc/mdstat) detectors.
	SysISCSISessionDir string
	SysNVMeDir         string
	ProcMDStatFile     string

	// Wave-14A additions: kernel modules / reboot-required guard.
	RebootRequiredMaxAge  time.Duration
	KernelReleaseFn       func() (string, error)
	KernelModuleAllowlist []string

	// Wave-15 additions: P1-3 orphan RBD + dm-multipath, P1-4 conntrack hashsize + IPVS conn_reuse_mode.
	MountinfoFile              string
	KubeletPodsDir             string
	SysRBDDevicesDir           string
	OrphanRBDMode              envx.Mode
	OrphanRBDMinAge            time.Duration
	MultipathGuardMode         envx.Mode
	DMSetupStatusFn            func(ctx context.Context) (string, error)
	ConntrackHashsizeGuardMode envx.Mode
	IPVSConnReuseGuardMode     envx.Mode
	ConntrackHashsizeFile      string
	ConntrackBucketsFile       string
	IPVSFile                   string
	IPVSConnReuseModeFile      string
	KernelOSReleaseFile        string

	// TickInterval is the latch ticker's expected cadence — carried
	// into the warp ACTION line's "tick=" evidence text. <=0 →
	// defaultTickInterval.
	TickInterval time.Duration

	// WarpDelta computes the wall-vs-monotonic gap between two tick
	// stamps — the checkClockWarp threshold input. nil → warpDelta.
	// A seam because the public time API cannot synthesize two
	// stamps whose monotonic advance differs from their wall advance
	// (both must come from real clock reads), so a fake clock can
	// only ever produce a zero warp; tests inject controlled gaps
	// through this.
	WarpDelta func(now, prev time.Time) time.Duration

	// Store is the shared watchdog-state contract handle — the
	// state-* latches, last-* rate budgets, counter files and
	// STATE-ENTER watchdog-log appends all go through it so the
	// on-disk format stays the lib.sh parity every subsystem
	// shares.
	Store *hoststate.Store
	// Systemd is the shared D-Bus-preferring host systemd client
	// used to check/restart systemd-timesyncd without forking 3
	// nsenter systemctl processes when D-Bus is available.
	Systemd *systemd.Client
	// Watchdog / WatchdogSrc gate per-check WD_SIG_<NAME> kill switches
	// via subframe.SignalGate when wired.
	Watchdog    *watchdogconf.Config
	WatchdogSrc *watchdogconf.Reloader
	// Clock is the shared timex.Cell — the same pointer the
	// Collector's cfg.Clock carries, so a post-New Clock.Set lands
	// here exactly like the old cfg.Clock.Now() reads did.
	Clock *timex.Cell
	// Escalate is the optional S4 webhook escalation client.
	Escalate *escalate.Client

	// StatfsFn reads fs usage for mount free-space checks (e.g. XFS
	// fragmentation early warning). Nil defaults to unix.Statfs.
	StatfsFn func(string, *unix.Statfs_t) error
	// StatfsTimeout bounds a single statfs call (default 2s when <= 0)
	// so a D-state mount cannot wedge the latch runner tick loop.
	StatfsTimeout time.Duration
	// Adjtimex reads kernel clock-sync state for the chronyc
	// fallback — the one Config seam private to the parent
	// package, so it crosses as a bound closure over cfg (late
	// stubs via cfg.adjtimexFn still land).
	Adjtimex func(*unix.Timex) (int, error)
	// RunHostCmd executes a host binary for the deep-failure probes
	// that have no Config seam (chronyc, dmesg, nvme smart-log).
	// Nil selects DefaultRunHostCmd — a hostexec.Runner entering
	// every host PID-1 namespace (nsenter -t 1 -m -u -i -n -p),
	// HostRoot-aware so standalone layouts run unwrapped.
	RunHostCmd func(ctx context.Context, argv ...string) (string, error)
	// NeighFlushFn evicts neighbor-table entries for one family and
	// nud state ("failed"/"stale"/"reachable"). Nil in production
	// defaults to netlinkx.FlushNeighbors with ip neigh flush fallback;
	// tests injecting RunHostCmd keep the CLI path unless overridden.
	NeighFlushFn func(ctx context.Context, ipv6 bool, nud string) error
	// KmsgDevicePaths returns the /dev/kmsg candidates — nil
	// selects DefaultKmsgDevicePaths ("/dev/kmsg" plus the
	// HostRoot variant).
	KmsgDevicePaths func(hostRoot string) []string
}

// Runner is the per-Collector kernel-failure engine. It owns the
// two pieces of cross-tick state the kernelfail checks carry — the kmsg
// tail session + cross-line OOM pairing, and the cpu-steal jiffie
// baseline — which is why New() builds it once on the Collector
// rather than inside the recreated-per-call Latches wrapper: a
// keyed side-map would pin the session (and its /dev/kmsg fd) for
// the process lifetime. Only the latch-ticker goroutine drives the
// Runner, so its state needs no lock beyond stealDelta's own.
type Runner struct {
	deps   Deps
	groups []subframe.Group
	kscan  kernelScanState // kmsg.go — tail session + OOM pairing
	steal  stealDelta      // steal_entropy.go — jiffie baseline
	warp   clockWarpState  // clockskew.go — wall-clock jump detector
	// nvmeCLI is the cached `nvme smart-log` fallback result
	// (diskprefail.go) — the per-controller fork runs at most once
	// per nvmeCLITTL instead of every 30s latch tick. Only the
	// ticker goroutine touches it, like every other Runner field.
	nvmeCLI       []nvmeSmart
	nvmeCLIAt     time.Time
	nvmeCLIFailed bool
	// hw is hardware.go's cross-tick state — the acute kmsg evidence
	// stamps and the NVMe controller-reset streak. The RAM map is a
	// cache of the hw-evidence file in the state dir: mutations
	// persist immediately so an agent restart reloads still-fresh
	// evidence instead of Exiting armed latches on tick one.
	hw hwScanState
	// neigh is neighbor.go's pending-overflow family set — fam name
	// to the kmsg stamp that armed it; nic is nic_health.go's uplink
	// sample ring + TX-timeout stamps. All three are touched only by
	// the latch-ticker goroutine, like every other Runner field.
	neigh map[string]time.Time
	// neighFulls is neighbor.go's per-family table_fulls baseline —
	// the last-seen cumulative counter so only a positive DELTA
	// counts as fresh overflow evidence.
	neighFulls map[string]uint64
	// neighPinned counts each family's consecutive post-flush ticks
	// still >= neighLatchEnterRatio of gc_thresh3 — the latch arms
	// at neighLatchTicks and clears only when every readable family
	// sits below neighLatchExitRatio (P0.4 hysteresis; the per-tick
	// fills ride updateNeighborTable's local map, not Runner state).
	neighPinned         map[string]int
	nic                 nicState
	nicSkew             nicSkewState
	ebpfStreak          int       // Wave-3 #10 consecutive NEW SCANS >= EBPFProgsMax / EBPFMapsMax
	ebpfLastScanAt      time.Time // stamp of the snapshot the streak last consumed (zero = none)
	ebpfJITStreak       int       // Wave-14A consecutive NEW SCANS bpf_jit_alloc_exec >= 80% of bpf_jit_limit
	ebpfJITLastScanAt   time.Time // stamp of the JIT snapshot the streak last consumed (zero = none)
	kernelDriftStreak   int       // Wave-4 #9 consecutive ticks with THP or rp_filter drift
	thpVars             thpVarsCache
	gpuPCI              gpuPCICache
	timesyncHealthyAt   time.Time
	timesyncAttemptedAt time.Time
	statTickCached      bool
	statTickValid       bool
	statTickSample      procStatSample
	meminfoTickCached   bool
	meminfoTickValid    bool
	meminfoTickSample   meminfoSample
	thermal             thermalState
	netstack            netstackState
	thinPool            thinPoolState
	sysSliceOOM         systemSliceOOMState
	rdma                rdmaState
	gpuFabric           gpuFabricState
	storageFabric       storageFabricState
	orphanRBD           orphanRBDState
	csiRO               csiReadonlyState
	kmods               kernelModulesState
	swapThrash          swapThrashState
	xfsFrag             xfsFragState
	hungTasks           hungTaskState
	writebackOOM        writebackOOMState
}
