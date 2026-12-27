// check.go — the Check contract the parent orchestrator dispatches
// and every domain check implements, plus the check-name table: the
// prometheus `check` label values AND the WD_SIG_<NAME> kill-switch
// keys. The names are byte-identical to the pre-split constants —
// they are the one canonical definition; parent aliases exist only
// for the test surface.
package wdeps

import (
	"context"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
)

// Check names — prometheus `check` label + log context + WD_SIG key.
const (
	CheckTeardown    = "pod-teardown"
	CheckKonn        = "konnectivity"
	CheckDNS         = "dns-resolv"
	CheckStall       = "kubelet-stall"
	CheckWatch       = "kubelet-watch-wedge"
	CheckCtrTasks    = "ctr-tasks"
	CheckCilium      = "cilium"
	CheckCiliumInit  = "cilium-init-stuck"
	CheckCtrImages   = "ctr-image-healer"   // 37
	CheckCiliumIPAM  = "cilium-ipam"        // 38
	CheckKubeletWd   = "kubelet-watchdog"   // T15 feeder + remediate
	CheckSyncloop    = "kubelet-syncloop"   // A4 PLEG probe
	CheckCtrSock     = "containerd-sock"    // A4 socket hang probe
	CheckIngestGC    = "ctr-ingest-gc"      // 39 (A3)
	CheckZombieStorm = "zombie-storm"       // A2
	CheckJournald    = "journald-integrity" // A5
	CheckCiliumEnvoy = "cilium-envoy"       // B1
	CheckCiliumMTU   = "cilium-mtu"         // B4
	CheckCiliumWG    = "cilium-wg-peers"    // cilium-wg-peer-gc
	CheckDiskBloat   = "disk-bloat"
	// Disk side-guards — each its own check so WD_SIG_<NAME> and
	// cycles{check,result} can gate/report them independently.
	CheckRunTmpfs      = "run-tmpfs-guard"
	CheckDevShm        = "dev-shm"
	CheckLocalPVQuota  = "localpv-quota"
	CheckCoredumpGC    = "coredump-gc"
	CheckWritableLayer = "writable-layer-scan"
	CheckDState        = "d-state-storm"
	CheckPipeWrite     = "pipe-write-freeze" // container stdout 64KB pipe deadlock detector (A1)
	CheckSysScopes     = "systemd-scopes"
	CheckCiliumLRP     = "cilium-lrp-dns" // envoy-xds-lrp
	CheckSpegel        = "spegel-mirror"
	CheckCalico        = "calico-hygiene"
	CheckCiliumBPF     = "cilium-bpf-maps" // mesh-net-guards (inside CheckCilium)
	CheckPSIThrash     = "psi-memory-thrash"
	CheckCNINetns      = "cni-netns-gc"    // orphan /run/netns/cni-* reaper
	CheckCtrMeta       = "containerd-meta" // meta-db-corruption meta.db corruption + orphan shims
	CheckHostOOM       = "host-oom"        // kernel-dmesg SystemOOMVictim event + metric
	CheckOrphanHP      = "orphan-hostpath" // orphan-hostpath orphaned pvc-* hostPath dirs
	// Runtime-resource guards (runtime package).
	CheckCgroupDying       = "cgroup-dying-reclaim"        // nr_dying_descendants reclaim
	CheckSystemdSessions   = "systemd-session-hygiene"     // logind session janitor
	CheckOverlayFSStale    = "overlayfs-stale-mount"       // ESTALE/lowerdir image healer
	CheckIOPressure        = "io-pressure-throttler"       // diskstats + PSI io throttler
	CheckConntrackLiberal  = "conntrack-tcp-liberal-guard" // neb1 be_liberal fixer
	CheckClockJump         = "clock-jump-session-healer"   // konn pod recreate after step
	CheckUnlinkedOpenFiles = "unlinked-open-files"         // deleted-but-open fd space guard
	CheckCgroupSwap        = "cgroup-swap-leak"            // kubepods memory.swap leak cap
	CheckCgroupThrottle    = "cgroup-pod-throttle"         // cgroup-pod-throttle pod memory.high + pids.max
	CheckSubprocOOM        = "container-subproc-oom"       // subproc-oom living-dead OOM detector
	CheckSATokenTTL        = "sa-token-ttl"                // sa-token-ttl projected SA token expiry guard
	CheckKernelNetShim     = "kernel-net-shim-hygiene"     // kernel drops + containerd shim RSS guard
	CheckMountinfo         = "mountinfo-hygiene"           // mountinfo bloat + orphan mount reaper
	// Self-healing wave (appended after the pre-existing checks —
	// order is load-bearing).
	CheckInotifyHygiene = "inotify-pressure-hygiene" // inotify instance/watch pressure + runaway-pod evictor
	CheckOrphanPodVols  = "orphan-pod-volumes"       // orphaned kubelet pod volume dirs

	// Wave-2 self-healing guards — appended at the tail so the 50
	// existing check labels (metric `check` values + WD_SIG keys)
	// keep their dispatch order.
	CheckEphemeralPorts = "ephemeral-port-pressure" // P0.3 netlink sock-diag port/ CLOSE_WAIT guard
	CheckHungRunc       = "hung-runc-reaper"        // P1.5 hung OCI runtime reaper
	CheckCSIGuard       = "csi-registration-guard"  // P1.6 CSI plugins_registry healer
	CheckGPUGuard       = "gpu-pcie-guard"          // P2.12 GPU PCIe/device-plugin desync guard
	CheckNetfilterGuard = "netfilter-guard"         // P2.11 xtables lock + hung cmd guard

	// Wave-3 self-healing guards — appended at the tail so the existing
	// check labels keep their dispatch order.
	CheckUDPStale = "udp-stale-socket" // #3 connected-UDP dead-backend socket destroyer

	// Wave-4 self-healing guards — appended at the tail so the existing
	// check labels keep their dispatch order.
	CheckKubeletCert      = "kubelet-cert"       // #4 worker kubelet serving cert expiry & :10250 reload drift
	CheckCiliumFQDN       = "cilium-fqdn"        // #5A Cilium toFQDNs DNS-proxy & endpoint regen guard (detect-only)
	CheckSystemdOOMD      = "systemd-oomd"       // #9 systemd-oomd pod/k0s slice kill guard (detect-only)
	CheckNetworkMountHung = "network-mount-hung" // #10 hung NFS/CIFS/FUSE/CephFS mount statfs subprocess guard

	// Wave-7 self-healing guards — appended at the tail so existing
	// check labels keep their dispatch order.
	CheckCgroupMemoryHighThrottle  = "cgroup-memory-high-throttle" // cgroup v2 memory.high silent throttle detector
	CheckOrphanContainerdSnapshots = "containerd-orphan-snapshots" // orphaned containerd overlayfs snapshot leak detector

	// Wave-8 self-healing guards — appended at the tail so existing
	// check labels keep their dispatch order.
	CheckCSIGlobalMount = "csi-stale-globalmount" // stale CSI globalmount without active pods or containerd tasks

	// Tail check — preemptive imagefs GC above 78% watermark before kubelet eviction (92%).
	CheckPreemptiveImageGC = "imagefs-preemptive-gc"

	// Wave-12 self-healing guards — appended at the tail so existing
	// check labels keep their dispatch order.
	CheckCtrSnapshotter = "containerd-snapshotter-wedged" // external proxy snapshotter socket/gRPC hang detector
	CheckEphemeralBloat = "container-ephemeral-bloat"     // pressure-gated container log + overlayfs upperdir bloat detector

	// Wave-13A self-healing guards — appended at the tail so existing
	// check labels keep their dispatch order.
	CheckCgroupPidsFreeze = "cgroup-pids-freeze" // cgroup v2 pod freeze wedge & pids.max fork-bomb guard

	// Wave-14A self-healing guards — appended at the tail so existing
	// check labels keep their dispatch order.
	CheckWorkloadIdentityProxy = "workload-identity-proxy" // local EKS/GKE workload identity metadata proxy probe

	// Wave-15 self-healing guards — appended at the tail so existing
	// check labels keep their dispatch order.
	CheckDaemonFDPressure = "daemon-fd-pressure" // P0-5 daemon open-FD ratio & containerd meta.db bloat guard
	CheckEmptyDirMemory   = "emptydir-memory"    // P2-1 per-pod emptyDir {medium: Memory} tmpfs statfs guard

	// Wave 5 self-healing guards — appended strictly at the tail.
	CheckKubeletCheckpoint = "kubelet-checkpoint" // P1-1 cpu_manager_state/memory_manager_state checkpoint mismatch guard
	CheckCiliumKPRStale    = "cilium-kpr-stale"   // P1-6 Cilium KPR critical Service stale-backend guard

	// Wave 6 self-healing guards — appended strictly at the tail.
	CheckOrphanRBDUnmap = "orphan-rbd-unmap" // P2-2 guarded opt-in orphan kernel RBD unmap

	// Phase 3 self-healing guards — appended strictly at the tail.
	CheckCiliumCTFlush = "cilium-ct-flush" // S3 L3-authorized Cilium BPF conntrack flush
	// P14: opt-in runaway-stateless pod PID/inotify shedder.
	CheckKernelResourceShed = "kernel-resource-shed"

	// W17-P1-5: Cilium ipcache eviction detector & stale eBPF neighbor MAC guard.
	CheckCiliumIPCache  = "cilium-ipcache"
	CheckCiliumBPFNeigh = "cilium-bpf-neigh"

	// W17-P2-9: containerd detached snapshots, unreferenced blobs, and orphan shim/RSS slope observer.
	CheckCtrBloatObserve = "ctr-bloat-observe"

	// Opt-in conservative preemptive GC for detached Active containerd snapshots.
	CheckCtrDetachedSnapshotGC = "ctr-detached-snapshot-gc"

	// Wave 19 (#1): observe-only Cilium runtime socket-LB / CT posture check.
	CheckCiliumConfigObserve = "cilium-config-observe"

	// Wave 3 (2026 incidents) observe-only checks — appended strictly at the tail.
	CheckKubeletShutdownInhibit  = "kubelet-shutdown-inhibit"   // P1 #4 GracefulNodeShutdown / logind InhibitDelayMaxSec mismatch
	CheckCgroupMemoryMaxLivelock = "cgroup-memory-max-livelock" // P2 #6 cgroup v2 memory.max direct-reclaim livelock + memory.min ratio
	CheckCtrUpgradeReadiness     = "ctr-upgrade-readiness"      // P2 #8 containerd 2.x config/deprecations + hosts.toml mirror fallback
	CheckKubeletEventedPLEG      = "kubelet-evented-pleg"       // P3 #9 EventedPLEG stream desync metrics/journal audit
	CheckCtrRuntimeClass         = "ctr-runtimeclass"           // P3 #9 RuntimeClass handler availability audit
	CheckKubeletHairpin          = "kubelet-hairpin-mode"       // P3 #13 bridge brport/hairpin_mode sysfs audit
	CheckHostResolvLoop          = "host-resolv-loop"           // P3 #14 host /etc/resolv.conf 127.0.0.53 vs kubelet resolvConf audit
)

// CycleEnv is the per-cycle shared context Cycle hands to every
// Check: the node-pod LIST + apiserver reachability verdict, the
// k0sworker active gate (WD_REQUIRES: k0sworker — a worker that is
// intentionally down skips every check), and the lazy
// once-per-cycle snapshots the checks share — the containerd task
// map, the /proc pid sweep and the k0sworker journal window — so
// each stays built at most once per cycle, only when a check
// actually pulls it. All fields are read-only to the checks; the
// once-funcs are idempotent.
type CycleEnv struct {
	Pods            []corev1.Pod
	APIOK           bool
	WorkerActive    bool
	SystemdProbeErr bool
	TasksOnce       func() (map[string][]CtrTask, bool)
	PidsOnce        func() []int
	// PidsOK reports whether the preceding PidsOnce call's underlying
	// Proc.PIDs() succeeded (false = Proc.PIDs() returned an error,
	// distinct from a genuinely empty /proc returning nil, nil). Callers
	// must invoke PidsOnce() before reading PidsOK(). Nil in hand-built
	// envs → callers treat PidsOnce as error-free.
	PidsOK      func() bool
	JournalOnce func() string
	// JournalOK reports whether the preceding JournalOnce call's
	// underlying JournalFn succeeded (false on ClassFailed or
	// ClassFilesGone; true on ClassOK or ClassEmpty). Nil in
	// hand-built envs → callers treat JournalOnce as error-free.
	JournalOK func() bool
	// StatsOnce memoizes the per-pid /proc/<pid>/stat parse for the
	// whole cycle — ZombieStormCheck and DstateCheck each used to
	// read+parse every pid's stat back-to-back. The map holds only
	// successfully parsed stats; a missing pid reads as the same
	// ok=false the direct Stat call gave. Nil in hand-built envs →
	// checks fall back to per-pid d.Proc.Stat.
	StatsOnce func() map[int]procfs.Stat
	// MountinfoOnce memoizes reading Cfg.MountinfoFile per cycle so
	// mountinfo-hygiene, writable-layer-scan, disk-bloat, and
	// orphan-pod-volumes share one read. Nil in hand-built envs →
	// Deps.ReadMountinfo falls back to an uncached os.ReadFile.
	MountinfoOnce func() ([]byte, error)
	// CiliumHealthzOnce memoizes GET /v1/healthz over the cilium
	// socket per cycle so cilium-ipam, cilium-envoy, and
	// cilium-wg-peers share one socket probe. Nil in hand-built envs →
	// Deps.CiliumHealthz falls back to an uncached UnixGet.
	CiliumHealthzOnce func(context.Context) ([]byte, error)
	// CiliumEndpointOnce memoizes GET /v1/endpoint across cilium-* checks
	// in a cycle (cilium-init, cilium-ipam-reap, cilium-fqdn: 3 -> 1).
	CiliumEndpointOnce func(context.Context) ([]byte, error)
	// CiliumServiceOnce memoizes GET /v1/service across cilium-* checks
	// in a cycle (cilium-lrp, cilium-kpr-stale: 2 -> 1).
	CiliumServiceOnce func(context.Context) ([]byte, error)
	// LeasesOnce memoizes `k0s ctr -n k8s.io leases ls` per cycle so
	// ctr-ingest-gc and containerd-orphan-snapshots share one exec.
	// Nil in hand-built envs → Deps.CycleLeases falls back to Ctr.Leases.
	LeasesOnce func(context.Context) ([]CtrLease, error)
	// WalkOnce memoizes WalkBytes per cycle — the disk-bloat scan
	// and the writable-layer scan walk the same snapshot/pod-volume
	// dirs in one cycle; the cache makes the IO-bounded walk run at
	// most once per path per cycle. Nil in tests → direct walks.
	// PRODUCTION leaves this nil: Cycle refreshes no closure here,
	// and the memoization + per-cycle entry budget live in
	// Deps.WalkBudgeted (walkCache/walkSpent below) next to
	// WalkBytes. A non-nil WalkOnce is the unit-test stub path —
	// WalkBudgeted delegates to it verbatim, bypassing the budget.
	WalkOnce func(root string) (total int64, truncated bool)

	// walkCache and walkSpent back Deps.WalkBudgeted: per-root
	// memoized sizings and the cumulative entries walked this
	// cycle against wdeps.MaxBloatScanEntries. Unexported — every
	// consumer goes through WalkBudgeted; hand-built envs start
	// zeroed and the cache map is created lazily on first use.
	walkCache map[string]walkResult
	walkSpent int

	podByUID map[string]*corev1.Pod

	mountEntries      []MountEntry
	mountLines        int
	mountParsed       bool
	snapshotUpperDirs []string
	snapshotMountIDs  map[string]string
	snapshotMountDone bool

	leases     []CtrLease
	leasesErr  error
	leasesDone bool

	// MemoPodCgroup enables per-cycle caching in MemoPodSliceDirs and
	// MemoPodCgroupMem (set by Hygiene.Cycle; false in hand-built test
	// CycleEnvs that reuse one struct across multiple simulated cycles).
	MemoPodCgroup bool
	// MemoHold lazily memoizes HoldLocalAction and HoldEmergencyHeal per
	// cycle so multiple checks and remediation loops avoid repeated Nodes().Get.
	MemoHold          bool
	holdLocalDone     bool
	holdLocalVal      bool
	holdEmergencyDone bool
	holdEmergencyVal  bool
	// MemoPV lazily memoizes cluster-wide PersistentVolumes and
	// PersistentVolumeClaims lists (RV="0") across checks in a cycle.
	MemoPV       bool
	pvListDone   bool
	pvList       []corev1.PersistentVolume
	pvcListDone  bool
	pvcList      []corev1.PersistentVolumeClaim
	podSliceDirs map[string]podSliceDirResult
	podCgroupMem map[string]PodCgroupMemSample

	// NetnsDiagCache memoizes UDP sock_diag dumps captured during
	// EphemeralPortsCheck's combined TCP+UDP InNetNS pass so UDPStaleCheck
	// avoids a second InNetNS per pod netns in the same 60s cycle.
	NetnsDiagCache map[string]NetnsUDPDiag

	procFDs     ProcFDSnapshot
	procFDsDone bool
	cpuPSIDone  bool
	cpuPSIOK    bool
	cpuPSIAvg60 float64
}

// NetnsUDPDiag holds one pod netns's UDP sock_diag result from a shared
// DumpTCPAndUDP pass.
type NetnsUDPDiag struct {
	Socks []netlinkx.ConnectedUDPSocket
	Bound map[uint16]bool
	Err   error
}

type podSliceDirResult struct {
	dirs []string
	err  error
}

// PodCgroupMemSample holds one pod slice dir's per-cycle memory.pressure
// and memory.events scan shared between CgroupThrottleCheck and
// CgroupMemoryHighThrottleCheck.
type PodCgroupMemSample struct {
	PSI        procfs.PSIMemoryStats
	PSIOK      bool
	High       int64
	HasHigh    bool
	Max        int64
	HasMax     bool
	OOMKill    int64
	HasOOMKill bool
	EventsOK   bool
	EventsErr  error
}

// MemoPodSliceDirs returns cached pod slice dirs under kubepods if already
// scanned this cycle (when e.MemoPodCgroup is true), otherwise invokes scan.
func (e *CycleEnv) MemoPodSliceDirs(kubepods string, scan func(string) ([]string, error)) ([]string, error) {
	if e == nil || !e.MemoPodCgroup {
		return scan(kubepods)
	}
	if e.podSliceDirs != nil {
		if r, ok := e.podSliceDirs[kubepods]; ok {
			return r.dirs, r.err
		}
	}
	dirs, err := scan(kubepods)
	if e.podSliceDirs == nil {
		e.podSliceDirs = map[string]podSliceDirResult{}
	}
	e.podSliceDirs[kubepods] = podSliceDirResult{dirs: dirs, err: err}
	return dirs, err
}

// MemoPodCgroupMem returns cached memory.pressure + memory.events reads
// for a pod slice dir (when e.MemoPodCgroup is true), scanning at most once per cycle.
func (e *CycleEnv) MemoPodCgroupMem(dir string, scan func(string) PodCgroupMemSample) PodCgroupMemSample {
	if e == nil || !e.MemoPodCgroup {
		return scan(dir)
	}
	if e.podCgroupMem != nil {
		if s, ok := e.podCgroupMem[dir]; ok {
			return s
		}
	}
	s := scan(dir)
	if e.podCgroupMem == nil {
		e.podCgroupMem = map[string]PodCgroupMemSample{}
	}
	e.podCgroupMem[dir] = s
	return s
}

// MountEntry is one pre-parsed line from /proc/1/mountinfo shared across
// mountinfo-hygiene, loop_hygiene, shim_mount_wedge, disk_bloat,
// orphan_pod_volumes, and network_mount_hung within one cycle.
type MountEntry struct {
	HasMount     bool
	Root         string
	Mountpoint   string
	SharedGroups []string
	HasSep       bool
	FSType       string
	Source       string
	SuperOpts    string
}

// PodByUID returns a lazy-cached map from pod UID string to *corev1.Pod
// over e.Pods.
func (e *CycleEnv) PodByUID() map[string]*corev1.Pod {
	if e.podByUID == nil {
		e.podByUID = make(map[string]*corev1.Pod, len(e.Pods))
		for i := range e.Pods {
			e.podByUID[string(e.Pods[i].UID)] = &e.Pods[i]
		}
	}
	return e.podByUID
}

// Check is one hygiene probe+remedy pair. Name() is the prometheus
// `check` label AND the WD_SIG_<NAME> kill-switch key — it must
// equal the Check* constant the counters/logs already use so latch
// names, metric label values and log lines stay identical. Run
// executes one round: implementations reach the shared seams
// (kube client, procfs view, state store, metrics, cfg knobs)
// through their *Deps (deps.go — the check-facing dependency
// surface) and own their own streak/latch bookkeeping.
type Check interface {
	Name() string
	Run(ctx context.Context, e *CycleEnv)
}
