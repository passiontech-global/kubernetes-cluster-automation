// deps.go — the check-facing dependency surface. Deps is everything
// a Check reaches through its injected pointer: the live config
// (seams re-stubbed by tests post-New), the procfs view, the
// hoststate store, the journal-blindness tracker, the prometheus
// vecs, the mutable state genuinely shared BETWEEN checks (or poked
// by name from tests), and the node_agent_* textfile series the
// guards write and the Cycle-end writer reads.
//
// This is the shared half of the workerhygiene per-domain split:
// every domain package (kubelet, pods, ctr, cilium, guards, runtime)
// gets the same *Deps — there is deliberately ONE deps type, not
// per-domain projections, because the shared-state class below is
// what actually couples the checks (the cilium family shares
// CiliumAgentKilled, the streak counters are a documented test
// surface, and the textfile writer reads several domains' series
// fields). All fields are exported: parent-package tests promote
// them through the embedded *Deps as h.<Field>.
package wdeps

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/journalwatch"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
)

// Series is the node_agent_* textfile surface: the fields the six
// runtime-resource guards (runtime package) write each cycle —
// gauges refreshed, counters accumulated in-agent — and
// WriteNodeAgentPromTextfile reads at end of Cycle. Its only
// cross-check reader is that one writer, so it gets its own type:
// embedded by value so the check/test field contract
// (d.CgroupDyingDescendants, h.CgroupDyingDescendants in tests)
// still promotes — the boundary says who OWNS each field without
// churning call sites.
type Series struct {
	CgroupDyingDescendants int64   // max nr_dying_descendants seen
	CgroupReclaimRuns      int64   // drop_caches+memory.reclaim runs
	SystemdSessionsTotal   int64   // logind session files seen
	SystemdSessionsStale   int64   // closing/abandoned sessions >2h
	SystemdDbusLatencySec  float64 // timed systemctl is-system-running
	SystemdSessionsReaped  int64   // loginctl terminate-session count
	OverlayFSStaleMounts   int64   // stale-overlay pod detections
	DiskIOUtilRatio        float64 // max whole-disk io_ticks util
	DiskWriteAwaitMs       float64 // per-write await across whole disks
	IOPSIFullAvg60         float64 // /proc/pressure/io full avg60
	IOPSIFullAvg300        float64 // /proc/pressure/io full avg300
	IOThrottledProcs       int64   // pids reniced+ioniced to idle
	ConntrackLiberalFixes  int64   // nf_conntrack_tcp_be_liberal writes
	UnlinkedOpenFileBytes  int64   // deleted-but-open regular-file bytes held
	UnlinkedOpenFileCount  int64   // deleted-but-open regular files (deduped)
	KubepodsSwapUsedBytes  int64   // kubepods.slice memory.swap.current
	// KubeletPLEGLastSeenAgeSec is the age the check derives from
	// kubelet_pleg_last_seen_seconds — a Unix timestamp of the last
	// PLEG activity, not an age itself — against the host clock;
	// KubeletPLEGDiscardEvents is the cumulative
	// kubelet_pleg_discard_events counter.
	KubeletPLEGLastSeenAgeSec float64
	KubeletPLEGDiscardEvents  int64
	// PodCgroupMemoryThrottled counts pod cgroups caught in
	// memory.high throttle (cgroup-pod-throttle), PodCgroupPIDsMaxUtilRatio is
	// the worst pids.current/pids.max across pod cgroups.
	PodCgroupMemoryThrottled  int64
	PodCgroupPIDsMaxUtilRatio float64
	// KubeletStorageOperationErrors is the
	// storage_operation_errors_total counter passthrough (disk-slow-io)
	// — summed across the volume_plugin/operation labels of the
	// kubelet :10250/metrics scrape.
	KubeletStorageOperationErrors int64
	// ContainerSubprocessOOM counts living-dead
	// container subprocess OOM kills (subproc-oom), SATokenMinTTLSec is
	// the worst projected SA-token TTL observed (sa-token-ttl, -1 when
	// no token was measured), LocalPVQuotaThrottled counts pods
	// deprioritized for LocalPV over-quota usage (localpv-quota),
	// MemoryCompactionRuns counts vm.compact_memory triggers
	// (kernel-pressure) and the RunTmpfs pair reports the /run tmpfs fill
	// and the guard's cleanup runs (run-tmpfs).
	ContainerSubprocessOOM int64
	SATokenMinTTLSec       float64
	SATokenTTLMeasured     bool
	LocalPVQuotaThrottled  int64
	MemoryCompactionRuns   int64
	// Wave 19 (#9 & #1): observe-only idle GPU orphan device holders and
	// Cilium socket-LB pod-termination posture drift.
	GPUIdleOrphanHolders      int64
	CiliumSocketLBNoTerminate int64
	RunTmpfsUsedRatio         float64
	RunTmpfsCleanups          int64
	// DevShmUsedRatio is the /dev/shm tmpfs fill ratio the dev-shm
	// guard measures each cycle (devshm-fill-guard) — surfaced as
	// node_agent_dev_shm_used_ratio.
	DevShmUsedRatio float64
	// CtrMetaDBBytes is the containerd meta.db (bbolt store) size
	// the ctr-meta guard stats each cycle (containerd-meta-guard) — surfaced as
	// node_agent_ctr_metadb_bytes; bloat past ~256MiB slows every
	// containerd metadata op.
	CtrMetaDBBytes int64
	// PageTablesBytes is PageTables+SecPageTables from meminfo in
	// bytes — surfaced as node_agent_pagetables_bytes (pagetables-memory-guard); a
	// monotonic climb is a mapping/pagetable leak signature.
	PageTablesBytes int64
	// DentryUnusedCount is /proc/sys/fs/dentry-state nr_unused —
	// surfaced as node_agent_dentry_unused_count (selfheal-alert-coverage); the
	// negative-dentry reclaim gate reads it every meminfo cycle.
	DentryUnusedCount int64
	// CtrMetaProbeLatencySec is the wall time of the lightweight
	// `k0s ctr namespaces ls -q` metadata probe — surfaced as
	// node_agent_ctr_meta_probe_latency_seconds (selfheal-alert-coverage); a bbolt
	// freelist-fragmented meta.db shows up here long before it
	// shows up as task failures.
	CtrMetaProbeLatencySec float64
	// The kernel-net-shim-hygiene family: kernel socket/softnet drop
	// counters from /proc/net/{netstat,softnet_stat} (accumulating
	// kernel counters, not deltas) plus the containerd-shim RSS
	// measurements.
	KernelListenDrops           int64 // TcpExt ListenDrops
	KernelSoftnetDrops          int64 // softnet_stat dropped, all CPUs
	KernelSoftnetTimeSqueeze    int64 // softnet_stat time_squeeze, all CPUs
	ContainerdShimMaxRSSBytes   int64 // worst containerd-shim-runc-v2 RSS
	ContainerdShimTotalRSSBytes int64 // sum across all shims
	// PipeBlockedProcs counts the pod processes past the pipe-write
	// persist window this cycle (pipe-write-freeze): the main
	// process of a container wedged in TASK_INTERRUPTIBLE
	// pipe_write — the stdout/stderr 64KB pipe deadlock, the
	// "ghost pod" whose tcpSocket probes keep answering SYN-ACK
	// while the app is frozen. Surfaced as
	// node_agent_container_pipe_blocked.
	PipeBlockedProcs int64
	// IPTablesLegacyLeakedRules is the netfilter-guard's count of
	// real "-A " rules in iptables-legacy-save — nonzero on an
	// iptables-nft host means legacy rules leaked into the kernel
	// (the split-brain the guard exists to surface). Surfaced as
	// node_agent_iptables_legacy_leaked_rules.
	IPTablesLegacyLeakedRules int64
	// Wave-3 series.
	UDPStaleDestroyed     int64
	MountTableUtilRatio   float64
	MountMaxSharedPeers   int64
	LoopDevicesReaped     int64
	PodCgroupCPUThrottled int64
	VMAMaxUtilRatio       float64
	PodDNSResolvOverflow  int64
	// Wave-4 series.
	CiliumFQDNPressure int64
	SystemdOOMDKills   int64
	NetworkMountHung   []NetworkMountHungEntry
	NetworkMountStale  []NetworkMountStaleEntry
}

// NetworkMountHungEntry is one confirmed hung network/FUSE mount sample
// emitted as node_agent_network_mount_hung{mountpoint,fstype} 1.
type NetworkMountHungEntry struct {
	Mountpoint string
	FSType     string
}

// NetworkMountStaleEntry is one confirmed stale (ESTALE/ENOTCONN) network
// or FUSE mount sample emitted as
// node_agent_network_mount_stale{mountpoint,fstype,pod_uid} 1.
type NetworkMountStaleEntry struct {
	Mountpoint string
	FSType     string
	PodUID     string
}

// Deps is the shared state every Check consumes — the split's
// answer to the old `h *Hygiene` back-ref. Check structs hold a
// `d *Deps` and read config/proc/state/metrics through it, never
// touching the orchestrator. Hygiene embeds *Deps so the same
// fields also resolve as h.<Field> — the test contract
// (e.h.CiliumAgentKilled, h.<check>.Fails, h.Cfg.Seams re-stubs,
// h.<series field> reads) keeps compiling.
//
// Three ownership classes live here:
//
//   - Injected seams — Cfg, Proc, State, JournalReads and the
//     prometheus vecs: built/registered in New, consumed by checks,
//     re-stubbed by tests through Cfg.Seams.
//   - Cross-check shared state — fields more than one check (or a
//     check plus Cycle orchestration) genuinely shares:
//     TaskMapBuilds, CiliumAgentKilled (cilium family → envoy), and
//     the OrphanHostPath gauges. Per-component streak counters do
//     NOT live here — each Check (and the kubelet Feeder) owns its
//     own Fails/WdFails field.
//   - Textfile series surface — the embedded Series struct: the
//     node_agent_* values with exactly one writer family (the
//     runtime-resource guards) and one reader (the Cycle-end
//     textfile writer).
type Deps struct {
	Cfg Config
	// Proc is the /proc view bound to Cfg.ProcRoot — the shared
	// platform/procfs helpers (pid listing, cmdline/environ/stat
	// reads, liveness) the checks all go through.
	Proc procfs.FS

	// State is the shared hoststate.Store for the watchdog state-dir
	// contract (state-* latches, last-* rate budgets, installed/
	// last-run heartbeat, watchdog log appends). Its clock is the
	// bound method value over Cfg.Seams.Host.Clock (a shared
	// timex.Cell) so post-construction Clock.Set stubs still apply;
	// its RateTrySpend mutex serialises the
	// feeder-vs-Cycle check+spend pairs the old rateMu guarded
	// (TOCTOU double-restart on the shared last-* budgets).
	State *hoststate.Store

	// JournalReads is the journal-unreadable accounting — every
	// journal read (k0sworker snapshot + A5 probes) is classified
	// into it; the tracker fires the state-journal-unreadable latch
	// on persistent blindness while journal storage exists.
	JournalReads journalwatch.Tracker

	// Series — the node_agent_* textfile surface (see the type
	// doc). Embedded, not named, so guards keep writing
	// d.<Field> and tests keep reading h.<Field>.
	Series

	// TaskMapBuilds counts BuildTaskMap invocations — cross-check by
	// construction (tasksOnce shares one build per Cycle between the
	// teardown, stall and dns checks) and a test surface.
	TaskMapBuilds int

	// CiliumAgentKilled is shared between the cilium check family
	// and the envoy check: KillCiliumAgent sets it (the agent kill
	// can come from the cilium, cilium-init or wg-peers check —
	// whichever wins the shared last-cilium-restart budget first),
	// and the envoy check restarts cilium-envoy the same cycle so
	// its xDS listener can't hold a stale socket across the agent
	// restart. Cycle resets it before the checks run.
	CiliumAgentKilled bool
	// CiliumEnvoyKilled is set when restartEnvoyAfterAgentKill bounces
	// cilium-envoy after CiliumEnvoyCheck already ran this cycle, so
	// CiliumEnvoyCheck resets its xDS baseline and failure streaks on
	// the next cycle instead of inheriting the dead container's state.
	CiliumEnvoyKilled bool

	// orphan-hostpath gauge values — shared between OrphanHPCheck
	// (writes them each cycle) and WriteNodeAgentPromTextfile
	// (reads them at end of Cycle); tests poke them too.
	OrphanHostPathBytes int64
	OrphanHostPathDirs  int

	// WLayerPodBytes / WLayerOffenderBytes — populated by WritableLayerCheck
	// and linked into DiskBloatCheck pre-eviction scoring so top writable-layer
	// offenders are prioritized cleanly.
	WLayerPodBytes      map[string]int64
	WLayerOffenderBytes map[string]int64

	Cycles          *prometheus.CounterVec // check, result
	Actions         *prometheus.CounterVec // check, action
	CiliumAllocated prometheus.Gauge       // cilium IPAM allocated IPs (38)
	CiliumLeaked    prometheus.Gauge       // allocated − in-use (38)
	// CtrIngestsCleaned counts ingest dirs removed by the A3 GC.
	CtrIngestsCleaned prometheus.Counter
	// CtrDetachedSnapshotsReaped counts detached Active containerd snapshots removed by ctr-detached-snapshot-gc.
	CtrDetachedSnapshotsReaped prometheus.Counter
	// Preemptive / periodic containerd image GC observability.
	ImageGCLastSuccessTimestamp prometheus.Gauge
	ImageGCCandidates           prometheus.Gauge
	ImageGCRemovedTotal         *prometheus.CounterVec // reason="watermark|periodic"
	ImageGCErrorsTotal          *prometheus.CounterVec // stage="images|containers|rm"
	// Wave-7 self-healing guards — Prometheus gauges registered on /metrics.
	CgroupMemoryHighThrottledPods prometheus.Gauge // pods experiencing silent memory.high throttling
	OrphanSnapshotBytes           prometheus.Gauge // bytes held by orphaned containerd overlayfs snapshots
	OrphanSnapshotCount           prometheus.Gauge // count of orphaned containerd overlayfs snapshots
	// Wave-8 self-healing guards — Prometheus gauges registered on /metrics.
	CSIGlobalMountStaleCount prometheus.Gauge // count of confirmed stale CSI globalmounts
	// Wave-12 self-healing guards — Prometheus gauges registered on /metrics.
	ContainerEphemeralBloatBytes     *prometheus.GaugeVec // top-offender bytes by (namespace, pod, container)
	ContainerEphemeralBloatOffenders prometheus.Gauge     // count of (namespace, pod, container) entries above threshold
	// Wave-13A self-healing guards — Prometheus gauges registered on /metrics.
	CgroupFrozenWedgedPods     prometheus.Gauge     // Running non-Terminating pods with cgroup.freeze wedge
	PodCgroupPidsPressureRatio *prometheus.GaugeVec // top pids.current/pids.max ratio by (namespace, pod, container)
	// Wave-15 self-healing guards — Prometheus gauges registered on /metrics.
	PodEmptyDirMemoryBytes *prometheus.GaugeVec // top-10 emptyDir {medium: Memory} tmpfs usage by (namespace, pod, volume)
	// P1-6 Cilium KPR stale-backend detector (detect-only).
	CiliumKPRStaleBackend *prometheus.GaugeVec // 1 while Cilium KPR holds stale backend IPs by (namespace, service)
	// Calico Felix silent watch-stall & wireguard/cross-node dataplane detectors.
	CalicoRouteStalledPods    prometheus.Gauge       // non-hostNetwork Pods >=2m with PodIP missing /32 cali* main route
	CalicoWGPeerStalled       *prometheus.GaugeVec   // 1 when a Ready peer's wireguard.cali tunnel shows zombie flow by (node, peer)
	CalicoRouteStallActive    *prometheus.GaugeVec   // 1 when confirmed Calico route stall active by (node, kind="local_host|cross_node_cidr")
	CalicoRestartLockDeferred *prometheus.CounterVec // count of calico-node self-heals deferred by Lease mutex / peer readiness by (node)
	// W17-P2-9 containerd bloat & orphan-shim observability (observe-only).
	CtrDetachedSnapshotsCount       prometheus.Gauge
	CtrDetachedSnapshotsBytes       prometheus.Gauge
	CtrUnreferencedBlobsCount       prometheus.Gauge
	CtrUnreferencedBlobsBytes       prometheus.Gauge
	CtrOrphanShimsCount             prometheus.Gauge
	CtrShimRSSGrowthRateBytesPerSec prometheus.Gauge
	// W20-10 nftables bloat & systemd-journald suppression blindness (observe-only).
	NftablesRulesTotal         prometheus.Gauge
	NftablesSetElementsTotal   prometheus.Gauge
	JournaldSuppressedMessages *prometheus.CounterVec // unit
	// Wave 3 (2026 incidents) observe-only posture & livelock metrics.
	KubeletShutdownInhibitMismatch prometheus.Gauge
	CgroupMemoryMaxLivelockPods    prometheus.Gauge
	KubepodsMemoryMinRatio         prometheus.Gauge
	ContainerdDeprecationCount     prometheus.Gauge
	RegistryMirrorFallbackTotal    *prometheus.CounterVec // mirror
	KubeletEventedPLEGDegraded     prometheus.Gauge
	RuntimeClassMissingHandlers    prometheus.Gauge
	BridgeHairpinDisabledPorts     prometheus.Gauge
	HostResolvLoopRisk             prometheus.Gauge

	taskCfgMu    sync.Mutex
	taskCfgCache map[string]cachedTaskConfig
}

// ProcFDEntry records one open descriptor name + readlink target from /proc/<pid>/fd.
type ProcFDEntry struct {
	FDName string
	Target string
}

// ProcFDSnapshot caches /proc/*/fd ReadDir + Readlink across runtime guards
// within a single cycle (OPT-3).
type ProcFDSnapshot struct {
	ByPID        map[int][]ProcFDEntry
	NonGoneByPID map[int]bool
	NonGone      bool
	OK           bool
}

// CycleProcFDs returns the cycle's /proc/<pid>/fd snapshot, memoized onto e
// when e.MemoPodCgroup is enabled (Hygiene.Cycle); hand-built test CycleEnvs
// always scan fresh.
func (d *Deps) CycleProcFDs(e *CycleEnv) ProcFDSnapshot {
	if e != nil && e.MemoPodCgroup && e.procFDsDone {
		return e.procFDs
	}
	pids, pidsOK := d.CyclePIDs(e)
	snap := d.scanProcFDs(pids, pidsOK)
	if e != nil && e.MemoPodCgroup {
		e.procFDs = snap
		e.procFDsDone = true
	}
	return snap
}

// CPUPSIOverloaded reads <ProcRoot>/pressure/cpu `some avg60` (memoized onto
// CycleEnv when MemoPodCgroup is enabled) and reports whether it meets or
// exceeds Pressure.CPUPSIBackoffAvg60 (default 40.0). Missing/unreadable files
// return (0, false) so non-PSI hosts/tests never defer erroneously.
func (d *Deps) CPUPSIOverloaded(e *CycleEnv) (avg60 float64, overloaded bool) {
	if d == nil {
		return 0, false
	}
	thresh := d.Cfg.Pressure.CPUPSIBackoffAvg60
	if thresh <= 0 {
		thresh = defaultCPUPSIBackoffAvg60
	}
	if e != nil && e.MemoPodCgroup && e.cpuPSIDone {
		return e.cpuPSIAvg60, e.cpuPSIOK && e.cpuPSIAvg60 >= thresh
	}
	procRoot := d.Cfg.ProcRoot
	if procRoot == "" {
		return 0, false
	}
	val, ok := readCPUPSISomeAvg60(filepath.Join(procRoot, "pressure", "cpu"))
	if e != nil && e.MemoPodCgroup {
		e.cpuPSIDone = true
		e.cpuPSIOK = ok
		e.cpuPSIAvg60 = val
	}
	return val, ok && val >= thresh
}

func readCPUPSISomeAvg60(path string) (float64, bool) {
	b, err := os.ReadFile(path) // #nosec G304 -- procfs path rooted under configured ProcRoot
	if err != nil {
		return 0, false
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "some" {
			continue
		}
		for _, kv := range fields[1:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || k != "avg60" {
				continue
			}
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return 0, false
			}
			return f, true
		}
	}
	return 0, false
}

// FreshProcFDs performs an uncached /proc/<pid>/fd scan bypassing CycleEnv
// memoization, used immediately before destructive unmount/unmap actions.
func (d *Deps) FreshProcFDs(e *CycleEnv) ProcFDSnapshot {
	pids, pidsOK := d.FreshPIDs(e)
	return d.scanProcFDs(pids, pidsOK)
}

func (d *Deps) scanProcFDs(pids []int, pidsOK bool) ProcFDSnapshot {
	if !pidsOK {
		return ProcFDSnapshot{OK: false}
	}
	snap := ProcFDSnapshot{
		ByPID:        make(map[int][]ProcFDEntry, len(pids)),
		NonGoneByPID: make(map[int]bool),
		OK:           true,
	}
	for _, pid := range pids {
		fdDir := d.Proc.File(pid, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			if !procfs.IsGone(err) {
				snap.NonGone = true
				snap.NonGoneByPID[pid] = true
			}
			continue
		}
		entries := make([]ProcFDEntry, 0, len(fds))
		for _, fd := range fds {
			target, lerr := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if lerr != nil {
				if !procfs.IsGone(lerr) {
					snap.NonGone = true
					snap.NonGoneByPID[pid] = true
				}
				continue
			}
			entries = append(entries, ProcFDEntry{
				FDName: fd.Name(),
				Target: target,
			})
		}
		snap.ByPID[pid] = entries
	}
	return snap
}

// WriteSysctl writes a sysctl/sysfs/cgroup control file using the shared
// SysctlWriter with PID-1 /proc/1/root and nsenter fallback.
func (d *Deps) WriteSysctl(ctx context.Context, targetPath, value string) error {
	var runCmd func(context.Context, ...string) (string, error)
	if d.Cfg.Seams.Host.HostExecFn != nil {
		runCmd = func(cctx context.Context, argv ...string) (string, error) {
			if len(argv) == 0 {
				return "", errors.New("workerhygiene: empty sysctl argv")
			}
			return d.Cfg.Seams.Host.HostExecFn(cctx, hostexec.DefaultTimeout, argv[0], argv[1:]...)
		}
	}
	return (hostexec.SysctlWriter{
		HostRoot:   d.Cfg.HostRoot,
		ProcRoot:   d.Cfg.ProcRoot,
		RunHostCmd: runCmd,
	}).Write(ctx, targetPath, value)
}

// ErrNoHostExec is returned by LazyUmount when Config.HostExec is nil.
var ErrNoHostExec = errors.New("workerhygiene: no hostexec runner configured")

// LazyUmount executes `umount -l -- <target>` in all host PID-1 namespaces.
func (d *Deps) LazyUmount(ctx context.Context, target string) (string, error) {
	if d.Cfg.HostExec == nil {
		return "", ErrNoHostExec
	}
	return d.Cfg.HostExec.Exec(ctx, hostexec.NSAll, "umount", "-l", "--", target)
}
