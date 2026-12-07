// Package nodecond is the single source of truth for every
// NodeCondition name the node stack writes or consumes — the
// node-host-agent (nodereporter) spells them, the
// node-automation-controller consumes them, and the classification
// lists below pin which group each name belongs to so the two apps
// can no longer drift apart.
//
// The constants are untyped strings: they assign directly to a
// corev1.NodeConditionType at the call sites without this package
// importing k8s.io/api — libs/hostkit stays stdlib-only (depguard).
//
// Where the controller's legacy spellings diverged from the names
// the agent actually emits, the AGENT spelling won — only the
// agent-spelled constants exist here:
//
//	SystemdSessionLeak → SystemdSessionBloat
//	ConntrackExhausted → ConntrackPressure
//	JournaldWedged     → JournaldUnreadable
//	ControlPlaneFrozen → ControlPlaneCertReloadStale
package nodecond

import (
	"cmp"
	"slices"
)

// Latch-backed NodeConditions — each maps 1:1 to a state-<name>
// latch the node-host-agent writes (internal/latchdefs) and the
// nodereporter reflects onto Node.Status.Conditions with a fresh
// LastHeartbeatTime every cycle. CiliumMTUDrift and CiliumWGStale
// are the newest members: their workerhygiene latches
// (state-cilium-mtu-drift, state-cilium-wg-peer-wipe) are also
// reflected as conditions so the cluster-side consumers see them.
const (
	// hostmetrics — PSI/load/fs/clock-source collectors.
	NodeOverloaded           = "NodeOverloaded"           // PSI hysteresis load latch
	FilesystemReadOnly       = "FilesystemReadOnly"       // statfs ST_RDONLY + state-fs-readonly evidence
	KernelKeysPressure       = "KernelKeysPressure"       // kernel keyring quota guard
	CPUStealPressure         = "CPUStealPressure"         // hypervisor steal-time guard
	ClocksourceUnstable      = "ClocksourceUnstable"      // clocksource drift/instability guard
	MemoryPSIThrashing       = "MemoryPSIThrashing"       // memory PSI full avg60 thrash
	KernelResourceExhaustion = "KernelResourceExhaustion" // pid/fd table exhaustion (pid-fd-pressure latch)
	KernelPageAllocFailure   = "KernelPageAllocFailure"   // kernel page-allocation failure records (page-alloc-failure latch)
	DiskPreFail              = "DiskPreFail"              // ext4 metadata errors or NVMe SMART pre-fail indicators (disk-prefail latch)
	HardwareCorrupted        = "HardwareCorrupted"        // ECC/EDAC memory poison, fatal MCE, or PCIe/NVMe reset loop (hardware-corrupted latch)
	GPUHardwareError         = "GPUHardwareError"         // NVIDIA GPU fatal Xid or nvidia-uvm driver hang (gpu-hardware-error latch)

	// workerhygiene/kernelfail — the self-healing wave-2 pressure
	// and wedge latches.
	EphemeralPortPressure = "EphemeralPortPressure" // P0.3: 4-tuple ephemeral port or CLOSE_WAIT socket exhaustion
	NeighborTablePressure = "NeighborTablePressure" // P0.4: ARP/NDISC neighbor table pinned past ceiling after flush
	NetfilterLockWedged   = "NetfilterLockWedged"   // P2.11: /run/xtables.lock held across cycles
	CSIRegistrationWedged = "CSIRegistrationWedged" // P1.6: kubelet plugins_registry / CSINode desynced from live CSI node pod

	// workerhygiene — container/CNI/runtime hygiene checks.
	CiliumAgentDown        = "CiliumAgentDown"        // cilium-agent healthz down
	CiliumInitStuck        = "CiliumInitStuck"        // cilium endpoints stuck in init
	CiliumEnvoyDown        = "CiliumEnvoyDown"        // cilium-envoy /ready down
	CiliumIPAMExhausted    = "CiliumIPAMExhausted"    // cilium IPAM pool exhausted
	CiliumBPFMapPressure   = "CiliumBPFMapPressure"   // critical BPF maps above 90% capacity
	CiliumMTUDrift         = "CiliumMTUDrift"         // cilium MTU drift across the overlay
	CiliumWGStale          = "CiliumWGStale"          // stale wireguard peer state wiped
	SpegelMirrorDegraded   = "SpegelMirrorDegraded"   // spegel P2P mirror pod not Ready
	CalicoVethLeak         = "CalicoVethLeak"         // cali* veth leak (CNI DEL missed)
	CalicoFelixDown        = "CalicoFelixDown"        // calico-felix readiness down
	ConntrackPressure      = "ConntrackPressure"      // nf_conntrack table at pressure
	KernelSlabLeak         = "KernelSlabLeak"         // unreclaimable slab above threshold
	CgroupDyingLeak        = "CgroupDyingLeak"        // cgroup v2 dying descendants leak
	SystemdSessionBloat    = "SystemdSessionBloat"    // abandoned logind session scopes
	SystemdUnresponsive    = "SystemdUnresponsive"    // PID1 frozen — manager socket unanswered (systemd-unresponsive latch)
	KubeletPLEGUnhealthy   = "KubeletPLEGUnhealthy"   // PLEG relist latency/lag degrading
	DiskSlowIO             = "DiskSlowIO"             // disk write await + io PSI gray failure
	KernelNetShimDegraded  = "KernelNetShimDegraded"  // socket/softnet drops, shim RSS breach
	KubeletRuntimeStall    = "KubeletRuntimeStall"    // phantom-pods runtime wedge (+syncloop/healthz/watch alts)
	KubeletWatchWedge      = "KubeletWatchWedge"      // kubelet pod-assignment watch wedge
	PodTeardownWedged      = "PodTeardownWedged"      // long-Terminating pod with leftover task
	DNSResolvStale         = "DnsResolvStale"         // DNS pod resolv.conf drifted from host
	JournaldUnreadable     = "JournaldUnreadable"     // journalwatch blindness latch
	KonnectivityIPMismatch = "KonnectivityIPMismatch" // konnectivity-agent stale-identifier guard (pod-teardown)
	CiliumEnvoyXDSReject   = "CiliumEnvoyXDSReject"   // cilium-envoy xDS update_rejected streak
	DiskBloatRunaway       = "DiskBloatRunaway"       // disk-bloat runaway detector
	InotifyPressure        = "InotifyPressure"        // inotify instances/watches exhausted past sysctl ceiling (inotify-pressure latch)

	// nethealth — DNS/overlay/nebula/fail2ban/clock guards.
	DNSFallbackActive   = "DnsFallbackActive"   // /etc/hosts pin fallback engaged
	NebulaIsolated      = "NebulaIsolated"      // nebula overlay partitioned
	NebulaDegraded      = "NebulaDegraded"      // nebula relay/latency degraded
	Fail2banDown        = "Fail2banDown"        // fail2ban service down
	ClockUnsynchronized = "ClockUnsynchronized" // kernel clock undisciplined (no sync source)
	NebulaPMTUBlackhole = "NebulaPMTUBlackhole" // DF probes blackhole on the overlay
	ClockSkewDetected   = "ClockSkewDetected"   // synced but >2s off the NTP source
	NebulaMTUBlackhole  = "NebulaMTUBlackhole"  // routeguard NM4 DF-probe MTU blackhole
	NebulaSlowpath      = "NebulaSlowpath"      // nebula dataplane relay/latency degraded
	NebulaSiteedge      = "NebulaSiteedge"      // nebula site-edge peers degraded

	// controllerhygiene — control-plane guards on the node daemons.
	ControlPlaneCertReloadStale = "ControlPlaneCertReloadStale" // cert reload markers stale
	KubeconfigCertExpiring      = "KubeconfigCertExpiring"      // node-daemon kubeconfig cert nearing notAfter
	// ApiserverWatchCacheWedged is the sig13 apiserver watch-cache
	// wedge latch (state-apiserver-cache-wedged) surfaced as a
	// condition: the apiserver serves stale watch-cache data while
	// etcd's revision advances — cluster-side heals (the
	// coredns-stale-watchdog) defer pod churn on a fresh True.
	ApiserverWatchCacheWedged = "ApiserverWatchCacheWedged"

	// nodereporter's own probes.
	WatchdogStale = "WatchdogStale" // node-watchdog last-run older than 20 min

	// workerhygiene D-state/kmsg hang class — D-state storm plus the
	// kernel soft-lockup/RCU-stall evidence latches.
	KernelHungTasks = "KernelHungTasks"

	// Wave-3 self-healing additions.
	MountTablePressure   = "MountTablePressure"   // #4: /proc/1/mountinfo vs fs.mount-max or shared peer-group storm
	EBPFResourcePressure = "EBPFResourcePressure" // #10: kernel eBPF prog/map/bpffs-pin leak past ceiling
	EtcdQuorumDegraded   = "EtcdQuorumDegraded"   // #8: embedded etcd CORRUPT alarm, stuck learner, or WAL fsync storm

	// Wave-4 self-healing additions.
	CondWorkerKubeletCertExpiring = "WorkerKubeletCertExpiring" // #4: kubelet serving cert <14d or live :10250 reload drift (worker-kubelet-cert-expiring latch)
	CondHostKernelDrift           = "HostKernelDrift"           // #9: persistent THP or CNI/overlay rp_filter sysctl drift (host-kernel-drift latch)
	CondSystemdOOMDKill           = "SystemdOOMDKill"           // #9: systemd-oomd pod/k0s slice kill within 30m (systemd-oomd-kill latch)
	CondNetworkMountHung          = "NetworkMountHung"          // #10: NFS/CIFS/FUSE/CephFS mount statfs probe hung (network-mount-hung latch)
	CondNodeLocalDNSNoTrackDrift  = "NodeLocalDNSNoTrackDrift"  // #12: NodeLocalDNS iptables raw NOTRACK rule missing on 169.254.20.10:53 (nodelocaldns-notrack-drift latch)

	// Wave-5 self-healing additions.
	CondK8s135ReadinessDrift = "K8s135ReadinessDrift" // K5: cgroup v2 & kubelet/k0s 1.35+ upgrade readiness drift (k8s135-readiness-drift latch)
	CondKMSv2Unhealthy       = "KMSv2Unhealthy"       // K10: KMSv2 encryption plugin socket or /healthz/kms-provider-* unhealthy (kmsv2-unhealthy latch)

	// Wave-7 self-healing additions.
	CgroupMemoryHighThrottle = "CgroupMemoryHighThrottle" // cgroup v2 memory.high silent throttling + memory PSI pressure (cgroup-memory-high-throttle latch)

	// Wave-8 self-healing additions.
	CondCSIStaleGlobalMount = "CSIStaleGlobalMount" // stale CSI globalmount without live pods/ctr tasks (csi-stale-globalmount latch)

	// Wave-9 self-healing additions.
	CPUThermalThrottled  = "CPUThermalThrottled"  // sustained CPU thermal throttling or frequency pinning (cpu-thermal-throttled latch)
	NetstackDropPressure = "NetstackDropPressure" // sustained netstat ListenDrops/ListenOverflows/TCPSynRetrans surge (netstack-drop-pressure latch)

	// Wave-10 self-healing additions.
	CNIInterfaceReclaimed   = "CNIInterfaceReclaimed"   // systemd-networkd reload/reexec reclaimed cilium_host/cilium_net carrier/IP (cni-interface-reclaimed latch)
	StorageThinPoolPressure = "StorageThinPoolPressure" // LVM thin-pool data/metadata or ZFS zpool capacity threshold breached (storage-thinpool-pressure latch)

	// Wave-11 self-healing additions.
	GPUPCIeDegraded = "GPUPCIeDegraded" // NVIDIA/AMD GPU PCIe link width or >=2-gen speed downgrade sustained >=5m (gpu-pcie-degraded latch)

	// Wave-12 self-healing additions.
	ContainerdSnapshotterWedged = "ContainerdSnapshotterWedged" // external containerd proxy snapshotter socket/gRPC hung >=3 cycles (containerd-snapshotter-wedged latch)
	ContainerEphemeralBloat     = "ContainerEphemeralBloat"     // pod log or overlayfs upperdir bloat past threshold under disk pressure (container-ephemeral-bloat latch)
	SystemSliceOOMPressure      = "SystemSliceOOMPressure"      // cgroup v2 system.slice kubelet/containerd/k0sworker oom_kill delta or sustained high pressure (system-slice-oom-pressure latch)
	RDMAFabricDegraded          = "RDMAFabricDegraded"          // InfiniBand/RDMA HCA port link or error degradation sustained >=5m (rdma-fabric-degraded latch)
	GPUFabricDegraded           = "GPUFabricDegraded"           // nvidia-fabricmanager unhealthy or GPU thermal throttling (gpu-fabric-degraded latch)

	// Wave-13A self-healing additions.
	StorageFabricDegraded = "StorageFabricDegraded" // iSCSI/NVMe-oF session failed or wedged >=5m (storage-fabric-degraded latch)
	RAIDArrayDegraded     = "RAIDArrayDegraded"     // /proc/mdstat degraded or failed RAID member (raid-array-degraded latch)
	CgroupFrozenWedge     = "CgroupFrozenWedge"     // Running non-Terminating pod cgroup.freeze==1 >=2 cycles (cgroup-frozen-wedge latch)
	PodCgroupPidsPressure = "PodCgroupPidsPressure" // pod cgroup pids.current >= 90% of pids.max (pod-cgroup-pids-pressure latch)

	// Wave-14A self-healing additions.
	KernelModulesMissing          = "KernelModulesMissing"          // /lib/modules/<uname-r>/modules.dep missing >=2 ticks (kernel-modules-missing latch)
	NodeRebootRequired            = "NodeRebootRequired"            // /var/run/reboot-required aged >=7d (node-reboot-required latch)
	SwapThrashing                 = "SwapThrashing"                 // sustained swap thrash >=2000 pages/s & SwapFree <50% >=3 ticks (swap-thrashing latch)
	WorkloadIdentityProxyDegraded = "WorkloadIdentityProxyDegraded" // local WI metadata proxy failing >=3 ticks (workload-identity-proxy-degraded latch)

	// Wave-15 (P0-5) self-healing additions.
	CondDaemonFDPressure = "DaemonFDPressure" // daemon open-FD ratio >=85%/75% or containerd meta.db >1GiB >=15m (daemon-fd-pressure latch)

	// Phase 3 self-healing additions.
	GPURowRemapPending = "GPURowRemapPending" // NVIDIA Xid 63 / ECC row-remap pending reboot/cordon (gpu-row-remap-pending latch)

	// Wave 4-6 self-healing additions (promoted to HeartbeatSweptNames).
	NetworkMountStale         = "NetworkMountStale"         // stale (ESTALE/ENOTCONN) network/FUSE mount (network-mount-stale latch)
	KubeletCheckpointMismatch = "KubeletCheckpointMismatch" // kubelet cpu_manager_state/memory_manager_state mismatch (kubelet-checkpoint-mismatch latch)
	CNIDataplaneConflict      = "CNIDataplaneConflict"      // orphan kube-proxy iptables/nftables/IPVS alongside Cilium KPR (cni-dataplane-conflict latch)
	XFSFragmentationPressure  = "XFSFragmentationPressure"  // XFS mounts with insufficient contiguous free-space extents (xfs-fragmentation-pressure latch)
)

// Node/Pod annotation keys carrying the L1 ↔ L3 cooperative
// remediation protocol (node-host-agent ↔ node-automation-controller).
// The cluster side stamps AnnoClusterMaintenanceUntil while a
// cluster-wide operation (Autopilot upgrade, kured drain, Medik8s
// fencing) owns the node; the agent caches it ~30s and pauses local
// service restarts and pod deletion for the window. The agent stamps
// AnnoLocalRemediationUntil (+3m) before restarting a node-local
// service and AnnoLastPodHealedAt after bouncing an infra pod, so the
// cluster side defers remote eviction while L1 self-heals first.
// Untyped strings for the same depguard reason as the conditions.
const (
	AnnoClusterMaintenanceUntil = "passiontech.dev/cluster-maintenance-until"
	AnnoLocalRemediationUntil   = "passiontech.dev/local-remediation-until"
	AnnoLastPodHealedAt         = "passiontech.dev/last-pod-healed-at"
	AnnoCiliumCTFlushUntil      = "passiontech.dev/cilium-ct-flush-until"
)

// CondLocalRemediation is the NodeCondition node-host-agent writes
// through the nodes/status subresource while L1 self-heals — the
// RBAC-safe Node→Cluster signal (the ClusterRole grants
// nodes/status patch but NOT nodes metadata patch). The condition
// self-expires via LastHeartbeatTime: the cluster side only trusts
// it while the heartbeat is fresh (< ~3m), so a crashed agent
// cannot freeze remote remediation. NOT in HeartbeatSweptNames —
// nodereporter does not own or re-stamp it; the controller's
// node-condition-sweeper garbage-collects the stale True once the
// heartbeat has been frozen past its episode TTL.
const CondLocalRemediation = "LocalRemediationInProgress"

// SpotTerminationPending is the non-latch-backed NodeCondition written
// and cleared on demand by the agent's spot-IMDS watcher through
// nodes/status when a cloud spot/preemption interruption notice is
// active. NOT in HeartbeatSweptNames — spot_imds.go manages it directly
// and spot-termination-coord-guard checks its freshness.
const SpotTerminationPending = "SpotTerminationPending"

// Monitor- and kubelet-owned NodeConditions — not latch-backed.
// KernelDeadlock and ReadonlyFilesystem are the NPD monitor ports
// the nodereporter evaluates from kmsg signatures and the host
// mount table; InodePressure is kubelet-native (nodefs/imagefs
// inode exhaustion) and since inode-pressure also agent-latched (hostmetrics'
// state-inode-pressure maps onto the same name); the four network
// spellings are the NPD network-monitor condition names the
// controller's partition/storm-gate consumers act on (no agent
// emitter in this repo; both singular and plural upstream
// spellings are live in the cluster).
const (
	KernelDeadlock     = "KernelDeadlock"     // PERMANENT: hung-task/soft-lockup/RCU-stall, latches True for the agent lifetime
	ReadonlyFilesystem = "ReadonlyFilesystem" // watched mountpoints mounted read-only
	InodePressure      = "InodePressure"      // kubelet-native inode exhaustion + agent inode-pressure latch (inode-pressure)
	// HostNetworkProblems is BOTH the NPD host-network monitor spelling
	// AND — since the kernelfail NIC-health guard — an agent-latched
	// condition (host-network-problems latch off physical carrier flap /
	// CRC / TX-timeout evidence), so it sits in HeartbeatSweptNames.
	HostNetworkProblems    = "HostNetworkProblems"    // NPD host network monitor + agent NIC-health latch
	ClusterNetworkProblems = "ClusterNetworkProblems" // NPD cluster network monitor
	HostNetworkProblem     = "HostNetworkProblem"     // singular upstream spelling, still live
	ClusterNetworkProblem  = "ClusterNetworkProblem"  // singular upstream spelling, still live
)

// Exported condition classification slices — derived in init() from
// condCatalog below so every condition's heartbeat and reaction-list
// memberships live in one declarative table while preserving exact
// element ordering.
var (
	// HeartbeatSweptNames is every NodeCondition the nodereporter owns
	// and re-stamps LastHeartbeatTime on each cycle while alive: all 95
	// agent-managed/latch-backed conditions plus ReadonlyFilesystem (96 total; the NPD
	// mount monitor rides the same heartbeat patch). InodePressure is in since
	// inode-pressure: the hostmetrics inode-pressure latch sets/clears it and
	// kubelet itself never emits a condition of this type, so a frozen
	// heartbeat on it can only be a dead reporter's zombie. Deliberately
	// NOT here: KernelDeadlock — the permanent latch that never
	// reconciles back to False, so a frozen heartbeat on it is
	// meaningless. The controller's node-condition-sweeper sweeps
	// exactly this set: True here with a frozen LastHeartbeatTime is a
	// zombie from a dead reporter.
	HeartbeatSweptNames []string

	// HangPreCordonNames are the hang-class conditions node-hang-
	// precordon acts on — a sustained True cordons the node (spec.
	// unschedulable) so new pods stay off the dying node ahead of the
	// NHC reboot. The clock conditions are deliberately NOT here: they
	// carry their own longer fuse and live in ClockSkewPreCordonNames.
	// InodePressure stays in the set (an inode storm starves the node
	// the same way a latch would); since inode-pressure it is also in
	// HeartbeatSweptNames (agent-latched). The precordon gates on
	// LastTransitionTime, not the heartbeat.
	HangPreCordonNames []string

	// ClockSkewPreCordonNames are the clock-health conditions on the
	// precordon's longer fuse — ClockUnsynchronized (chrony has no
	// sync source), ClockSkewDetected (synchronized but >2s off), and
	// ClocksourceUnstable (clocksource-unstable: the underlying clocksource itself is
	// drifting/unstable — with it, the other two fire and the node's
	// whole timebase is untrustworthy, so it precordons on the same
	// longer fuse).
	ClockSkewPreCordonNames []string

	// DiskPreFailPreCordonNames is the pre-fail disk condition on its
	// own longer fuse — an ext4 metadata error or NVMe SMART pre-fail
	// indicator means the disk may still be serving, so the node gets
	// 15 minutes of corroboration (vs the 2m hang fuse) before the
	// precordon acts. Separate list for the same reason
	// ClockSkewPreCordonNames exists: the fuse differs.
	DiskPreFailPreCordonNames []string

	// NetworkMountHungPreCordonNames is the hung network/FUSE mount
	// condition on its own 5-minute fuse — NFS/CIFS/FUSE/CephFS probes
	// need time to distinguish a transient server blip from a wedged
	// mount before the precordon isolates the node. Separate list for
	// the same reason ClockSkewPreCordonNames and
	// DiskPreFailPreCordonNames exist: the fuse differs (5m vs 2m/10m/15m).
	NetworkMountHungPreCordonNames []string

	// NodeOverloadedPreCordonNames is the PSI hysteresis load condition
	// on its own 15-minute fuse — transient load spikes clear quickly,
	// whereas a sustained NodeOverloaded condition needs pre-cordon and
	// guarded stateless pod shedding until load subsides and auto-uncordon
	// restores scheduling. Separate list for the same reason
	// DiskPreFailPreCordonNames and NetworkMountHungPreCordonNames exist.
	NodeOverloadedPreCordonNames []string

	// ThinPoolPreCordonNames is the storage thin-pool / ZFS pool exhaustion
	// condition on its own 5-minute fuse — LVM thin-pool or ZFS capacity
	// exhaustion stalls all container/LocalPV I/O, so the node is cordoned
	// after 5m of sustained pressure before workloads wedge on ENOSPC.
	ThinPoolPreCordonNames []string

	// StorageFabricPreCordonNames is the storage fabric degradation condition
	// on its own 5-minute fuse — sustained iSCSI/NVMe-oF session failure
	// stalls block volume I/O on the affected worker, so the node is
	// cordoned after 5m (guarded fleet-wide against SAN outages).
	StorageFabricPreCordonNames []string

	// StormGateNames are the node-unhealthy conditions the
	// descheduler-storm-gate treats as "rebalancing is actively
	// harmful": while any is True (or a storm taint sits on the node)
	// the gate suppresses descheduler evictions so the descheduler
	// doesn't pile more pods onto a dying node. Includes the
	// kubelet-native MemoryPressure/DiskPressure/NetworkUnavailable,
	// the NPD network spellings, and the foreign CiliumLRPDegraded
	// (no emitter in this repo — kept because the gate must keep
	// honoring it). CiliumBPFMapPressure joins per plan: BPF-map
	// pressure degrades the CNI data path the same class as the other
	// Cilium* latches.
	StormGateNames []string

	// PartitionNames are the network-partition conditions the
	// partition-pod-evictor acts on: a node True on any of these for
	// past the grace window gets its namespace-listed pods evicted to
	// healthy peers (rate-limited, quorum-guarded).
	PartitionNames []string
)

// condSpec declares one NodeCondition's heartbeat ownership and reaction-list
// memberships. Positive *Order values pin the exact element order within lists
// whose historical order differs from condCatalog's primary sweep order.
type condSpec struct {
	name             string
	heartbeatSwept   bool
	hangOrder        int
	clockSkew        bool
	diskPreFail      bool
	networkMountHung bool
	nodeOverloaded   bool
	thinPool         bool
	storageFabric    bool
	stormOrder       int
	partitionOrder   int
}

// condCatalog is the single declarative table backing every condition
// classification slice and heartbeatSweptSet.
var condCatalog = []condSpec{
	{name: NodeOverloaded, heartbeatSwept: true, nodeOverloaded: true, stormOrder: 64},
	{name: WatchdogStale, heartbeatSwept: true, stormOrder: 4},
	{name: CiliumAgentDown, heartbeatSwept: true, hangOrder: 13, stormOrder: 30},
	{name: CiliumInitStuck, heartbeatSwept: true, hangOrder: 14, stormOrder: 31},
	{name: KubeletRuntimeStall, heartbeatSwept: true, hangOrder: 5, stormOrder: 1},
	{name: DNSFallbackActive, heartbeatSwept: true},
	{name: DNSResolvStale, heartbeatSwept: true},
	{name: PodTeardownWedged, heartbeatSwept: true, hangOrder: 7, stormOrder: 3},
	{name: KubeletWatchWedge, heartbeatSwept: true, hangOrder: 6, stormOrder: 2},
	{name: JournaldUnreadable, heartbeatSwept: true, stormOrder: 37},
	{name: FilesystemReadOnly, heartbeatSwept: true, hangOrder: 2, stormOrder: 12},
	{name: KernelHungTasks, heartbeatSwept: true, hangOrder: 1, stormOrder: 16},
	{name: NebulaIsolated, heartbeatSwept: true, hangOrder: 17, stormOrder: 13, partitionOrder: 5},
	{name: NebulaDegraded, heartbeatSwept: true, stormOrder: 14},
	{name: CiliumEnvoyDown, heartbeatSwept: true, hangOrder: 15, stormOrder: 32},
	{name: CiliumIPAMExhausted, heartbeatSwept: true, hangOrder: 26, stormOrder: 21},
	{name: CiliumBPFMapPressure, heartbeatSwept: true, stormOrder: 22},
	{name: CiliumMTUDrift, heartbeatSwept: true, stormOrder: 35},
	{name: CiliumWGStale, heartbeatSwept: true, stormOrder: 33},
	{name: SpegelMirrorDegraded, heartbeatSwept: true},
	{name: CalicoVethLeak, heartbeatSwept: true},
	{name: CalicoFelixDown, heartbeatSwept: true, hangOrder: 16, stormOrder: 20},
	{name: Fail2banDown, heartbeatSwept: true},
	{name: ConntrackPressure, heartbeatSwept: true, stormOrder: 36},
	{name: KernelKeysPressure, heartbeatSwept: true},
	{name: ControlPlaneCertReloadStale, heartbeatSwept: true, stormOrder: 38},
	{name: MemoryPSIThrashing, heartbeatSwept: true, hangOrder: 9, stormOrder: 24},
	{name: ClockUnsynchronized, heartbeatSwept: true, clockSkew: true, stormOrder: 18},
	{name: KernelSlabLeak, heartbeatSwept: true, hangOrder: 10, stormOrder: 17},
	{name: NebulaPMTUBlackhole, heartbeatSwept: true, stormOrder: 15, partitionOrder: 6},
	{name: KernelResourceExhaustion, heartbeatSwept: true, hangOrder: 11, stormOrder: 26},
	{name: ClockSkewDetected, heartbeatSwept: true, clockSkew: true, stormOrder: 19},
	{name: KubeconfigCertExpiring, heartbeatSwept: true},
	{name: CPUStealPressure, heartbeatSwept: true},
	{name: CgroupDyingLeak, heartbeatSwept: true, hangOrder: 12, stormOrder: 25},
	{name: SystemdSessionBloat, heartbeatSwept: true, stormOrder: 28},
	{name: SystemdUnresponsive, heartbeatSwept: true, hangOrder: 22, stormOrder: 29},
	{name: KubeletPLEGUnhealthy, heartbeatSwept: true, hangOrder: 18, stormOrder: 27},
	{name: DiskSlowIO, heartbeatSwept: true, hangOrder: 19, stormOrder: 39},
	{name: KernelNetShimDegraded, heartbeatSwept: true, stormOrder: 41},
	{name: ClocksourceUnstable, heartbeatSwept: true, clockSkew: true, stormOrder: 40},
	{name: InodePressure, heartbeatSwept: true, hangOrder: 8, stormOrder: 23},
	{name: ReadonlyFilesystem, heartbeatSwept: true, hangOrder: 3, stormOrder: 42},
	{name: KonnectivityIPMismatch, heartbeatSwept: true},
	{name: CiliumEnvoyXDSReject, heartbeatSwept: true, stormOrder: 46},
	{name: DiskBloatRunaway, heartbeatSwept: true, hangOrder: 21, stormOrder: 45},
	{name: NebulaMTUBlackhole, heartbeatSwept: true, stormOrder: 49, partitionOrder: 7},
	{name: NebulaSlowpath, heartbeatSwept: true, stormOrder: 47},
	{name: NebulaSiteedge, heartbeatSwept: true, stormOrder: 48},
	{name: KernelPageAllocFailure, heartbeatSwept: true, hangOrder: 20, stormOrder: 44},
	{name: ApiserverWatchCacheWedged, heartbeatSwept: true},
	{name: DiskPreFail, heartbeatSwept: true, diskPreFail: true, stormOrder: 50},
	{name: HardwareCorrupted, heartbeatSwept: true, hangOrder: 23, stormOrder: 51},
	{name: GPUHardwareError, heartbeatSwept: true, hangOrder: 24, stormOrder: 52},
	{name: InotifyPressure, heartbeatSwept: true, hangOrder: 25, stormOrder: 53},
	{name: HostNetworkProblems, heartbeatSwept: true, stormOrder: 5, partitionOrder: 1},
	{name: EphemeralPortPressure, heartbeatSwept: true, hangOrder: 27, stormOrder: 54},
	{name: NeighborTablePressure, heartbeatSwept: true, hangOrder: 28, stormOrder: 55},
	{name: NetfilterLockWedged, heartbeatSwept: true, hangOrder: 29, stormOrder: 56},
	{name: CSIRegistrationWedged, heartbeatSwept: true, hangOrder: 30, stormOrder: 57},
	{name: MountTablePressure, heartbeatSwept: true, hangOrder: 31, stormOrder: 58},
	{name: EBPFResourcePressure, heartbeatSwept: true, stormOrder: 59},
	{name: EtcdQuorumDegraded, heartbeatSwept: true, stormOrder: 60},
	{name: CondWorkerKubeletCertExpiring, heartbeatSwept: true},
	{name: CondHostKernelDrift, heartbeatSwept: true},
	{name: CondSystemdOOMDKill, heartbeatSwept: true, stormOrder: 61},
	{name: CondNetworkMountHung, heartbeatSwept: true, networkMountHung: true, stormOrder: 62},
	{name: CondNodeLocalDNSNoTrackDrift, heartbeatSwept: true},
	{name: CondK8s135ReadinessDrift, heartbeatSwept: true},
	{name: CondKMSv2Unhealthy, heartbeatSwept: true, stormOrder: 63},
	{name: CgroupMemoryHighThrottle, heartbeatSwept: true, stormOrder: 65},
	{name: CondCSIStaleGlobalMount, heartbeatSwept: true, stormOrder: 66},
	{name: CPUThermalThrottled, heartbeatSwept: true, stormOrder: 67},
	{name: NetstackDropPressure, heartbeatSwept: true, stormOrder: 68},
	{name: CNIInterfaceReclaimed, heartbeatSwept: true, stormOrder: 69},
	{name: StorageThinPoolPressure, heartbeatSwept: true, thinPool: true, stormOrder: 70},
	{name: GPUPCIeDegraded, heartbeatSwept: true, stormOrder: 71},
	{name: ContainerdSnapshotterWedged, heartbeatSwept: true, hangOrder: 32, stormOrder: 72},
	{name: ContainerEphemeralBloat, heartbeatSwept: true, stormOrder: 73},
	{name: SystemSliceOOMPressure, heartbeatSwept: true, stormOrder: 74},
	{name: RDMAFabricDegraded, heartbeatSwept: true, stormOrder: 75},
	{name: GPUFabricDegraded, heartbeatSwept: true, stormOrder: 76},
	{name: StorageFabricDegraded, heartbeatSwept: true, storageFabric: true, stormOrder: 77},
	{name: RAIDArrayDegraded, heartbeatSwept: true, stormOrder: 78},
	{name: CgroupFrozenWedge, heartbeatSwept: true, stormOrder: 79},
	{name: PodCgroupPidsPressure, heartbeatSwept: true, stormOrder: 80},
	{name: KernelModulesMissing, heartbeatSwept: true, hangOrder: 33, stormOrder: 81},
	{name: NodeRebootRequired, heartbeatSwept: true},
	{name: SwapThrashing, heartbeatSwept: true, stormOrder: 82},
	{name: WorkloadIdentityProxyDegraded, heartbeatSwept: true},
	{name: CondDaemonFDPressure, heartbeatSwept: true, hangOrder: 34, stormOrder: 83},
	{name: KernelDeadlock, hangOrder: 4, stormOrder: 43},
	{name: ClusterNetworkProblems, stormOrder: 6, partitionOrder: 2},
	{name: HostNetworkProblem, stormOrder: 7, partitionOrder: 3},
	{name: ClusterNetworkProblem, stormOrder: 8, partitionOrder: 4},
	{name: "MemoryPressure", stormOrder: 9},
	{name: "DiskPressure", stormOrder: 10},
	{name: "NetworkUnavailable", stormOrder: 11},
	{name: "CiliumLRPDegraded", stormOrder: 34},
	{name: CondLocalRemediation},
	{name: SpotTerminationPending},
	{name: GPURowRemapPending, heartbeatSwept: true, stormOrder: 84},
	{name: NetworkMountStale, heartbeatSwept: true},
	{name: KubeletCheckpointMismatch, heartbeatSwept: true},
	{name: CNIDataplaneConflict, heartbeatSwept: true},
	{name: XFSFragmentationPressure, heartbeatSwept: true},
}

func collectOrdered(specs []condSpec, orderFn func(condSpec) int) []string {
	type entry struct {
		order int
		name  string
	}
	var items []entry
	for _, s := range specs {
		if ord := orderFn(s); ord > 0 {
			items = append(items, entry{order: ord, name: s.name})
		}
	}
	slices.SortStableFunc(items, func(a, b entry) int {
		return cmp.Compare(a.order, b.order)
	})
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.name
	}
	return out
}

func init() {
	heartbeatSweptSet = make(map[string]struct{}, len(condCatalog))
	for _, s := range condCatalog {
		if s.heartbeatSwept {
			HeartbeatSweptNames = append(HeartbeatSweptNames, s.name)
			heartbeatSweptSet[s.name] = struct{}{}
		}
		if s.clockSkew {
			ClockSkewPreCordonNames = append(ClockSkewPreCordonNames, s.name)
		}
		if s.diskPreFail {
			DiskPreFailPreCordonNames = append(DiskPreFailPreCordonNames, s.name)
		}
		if s.networkMountHung {
			NetworkMountHungPreCordonNames = append(NetworkMountHungPreCordonNames, s.name)
		}
		if s.nodeOverloaded {
			NodeOverloadedPreCordonNames = append(NodeOverloadedPreCordonNames, s.name)
		}
		if s.thinPool {
			ThinPoolPreCordonNames = append(ThinPoolPreCordonNames, s.name)
		}
		if s.storageFabric {
			StorageFabricPreCordonNames = append(StorageFabricPreCordonNames, s.name)
		}
	}
	HangPreCordonNames = collectOrdered(condCatalog, func(s condSpec) int { return s.hangOrder })
	StormGateNames = collectOrdered(condCatalog, func(s condSpec) int { return s.stormOrder })
	PartitionNames = collectOrdered(condCatalog, func(s condSpec) int { return s.partitionOrder })
}
