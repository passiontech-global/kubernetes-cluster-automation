// latches.go — the canonical registry of state-<name> latch names.
//
// The latch names were previously bare literals scattered across
// ~8 packages, with the janitor keeping a hand-maintained copy of
// the set for its known/unknown reap classification and
// nodereporter another for its condition table. They live here now
// — internal/latchdefs, a pure data leaf — so a new latch is
// registered once at the name's definition site and every consumer
// (writers, readers, the reaper, the condition mapper) shares it.
//
// protocol.go extends this leaf with the watchdog-log LINE protocol
// — the shared line prefixes, remediation/evidence tokens and the
// derived matchers the filelog rules build from them — so emitter
// wording and Event-rule wording can no longer drift apart.
//
// Layering: latchdefs is an app-level leaf below internal/platform.
// The hoststate Store (which implements the on-disk file contract
// for these names) imports this package for its shared-owner
// validation, and every subsystem imports it for the Latch* name
// constants — neither direction pulls anything but stdlib in here.
//
// On-disk contract: state-<name>, content = epoch of entry. The
// names below are byte-identical to the literals they replace —
// this is a code consolidation, not a contract change.
package latchdefs

import (
	"strings"
	"time"
)

// LatchFilePrefix is the filename half every latch shares —
// "state-"+<name>.
const LatchFilePrefix = "state-"

// LatchTouchMinInterval is the minimum mtime age before a held
// latch's touch-refresh fires os.Chtimes — the janitor's reap
// threshold is 24h, so refreshing every cycle (~30s) was ~2,800
// needless utimensat calls/day per latched check; 15min keeps a
// live episode miles inside the reap window at ~96 touches/day.
const LatchTouchMinInterval = 15 * time.Minute

// Latch name constants — the <name> half of state-<name>, one per
// latch an enabled check can currently produce, grouped by owning
// subsystem (the Owner column of LatchDefs). The parameterized
// families end in "-" and match by prefix.
const (
	// workerhygiene — the hygiene checks produce most of the
	// latches in the dir.
	LatchPodTeardownWedged           = "pod-teardown-wedged"      // 36
	LatchKonnectivityIPMismatch      = "konnectivity-ip-mismatch" // 30
	LatchDNSResolvStale              = "dns-resolv-stale"         // 33
	LatchKubeletRuntimeStall         = "kubelet-runtime-stall"    // 05
	LatchKubeletWatchWedge           = "kubelet-watch-wedge"      // 06
	LatchKubeletHealthzDown          = "kubelet-healthz-down"     // T15 remediate
	LatchKubeletSyncloopDown         = "kubelet-syncloop-down"    // A4
	LatchContainerdSockDown          = "containerd-sock-down"     // A4
	LatchCiliumAgentDown             = "cilium-agent-down"        // 32
	LatchCiliumInitStuck             = "cilium-init-stuck"        // 35
	LatchCiliumIPAMExhausted         = "cilium-ipam-exhausted"    // 38
	LatchCiliumEnvoyDown             = "cilium-envoy-down"        // B1
	LatchCiliumEnvoyXDSReject        = "cilium-envoy-xds-reject"  // envoy-xds-lrp
	LatchCiliumMTUDrift              = "cilium-mtu-drift"         // B4
	LatchCiliumBPFMapPressure        = "cilium-bpf-map-pressure"  // mesh-net-guards
	LatchCiliumWGPeerWipe            = "cilium-wg-peer-wipe"      // cilium-wg-peer-gc
	LatchDiskBloat                   = "disk-bloat"
	LatchZombieStorm                 = "zombie-storm" // A2
	LatchDStateStorm                 = "d-state-storm"
	LatchSpegelMirrorDegraded        = "spegel-mirror-degraded"          // spegel-mirror
	LatchCalicoVethLeak              = "calico-veth-leak"                // calico-hygiene
	LatchCalicoFelixDown             = "calico-felix-down"               // calico-hygiene
	LatchCalicoWireGuardStalled      = "calico-wireguard-stalled"        // calico-hygiene
	LatchCalicoCrossNodeRouteMissing = "calico-cross-node-route-missing" // calico-hygiene
	LatchPSIMemoryThrash             = "psi-memory-thrash"
	LatchKernelSlabLeak              = "kernel-slab-leak"
	LatchContainerdCorrupt           = "containerd-corrupt"    // meta-db-corruption
	LatchCgroupDyingLeak             = "cgroup-dying-leak"     // cgroup-dying-reclaim
	LatchSystemdSessionBloat         = "systemd-session-bloat" // systemd-session-hygiene
	// LatchSystemdUnresponsive is the PID1-frozen latch — the same
	// check's is-system-running probe burned its whole budget with
	// no answer (a SIGQUIT-frozen init stops servicing the manager
	// socket while kubelet keeps the node Ready). Harder evidence
	// than session-bloat's slow-D-Bus arm.
	LatchSystemdUnresponsive  = "systemd-unresponsive"   // systemd-session-hygiene
	LatchKubeletPLEGUnhealthy = "kubelet-pleg-unhealthy" // kubelet-syncloop PLEG metrics
	LatchDiskSlowIO           = "disk-slow-io"           // disk-slow-io io-pressure gray failure
	// LatchInotifyPressure is the inotify-pressure-hygiene latch —
	// inotify instances/watches pinned past the (already
	// auto-raised) sysctl ceiling for two consecutive cycles, the
	// point where only evicting the runaway holder frees fds.
	LatchInotifyPressure = "inotify-pressure" // inotify-pressure-hygiene
	// LatchKernelNetShim is the kernel-net-shim-hygiene degradation
	// latch — sustained kernel socket/softnet drop growth or a
	// containerd-shim RSS breach (individual 200MiB / total 1.5GiB).
	LatchKernelNetShim = "kernel-net-shim-degraded"
	// LatchJournalUnreadable is the blindness latch the shared
	// journalwatch tracker sets — produced by BOTH hygienes'
	// journal-read accounting (workerhygiene journald.go,
	// controllerhygiene journal.go).
	LatchJournalUnreadable = "journal-unreadable" // A5
	// LatchCgroupMemoryHighThrottle is the Wave-7 cgroup v2 silent
	// memory.high throttling latch — workerhygiene's
	// cgroup-memory-high-throttle check raises it when pod slices suffer
	// growing memory.events:high deltas plus memory PSI without OOMKill.
	LatchCgroupMemoryHighThrottle = "cgroup-memory-high-throttle"
	// LatchCiliumIPAMPrefix is the cilium IPAM latch family (38)
	// — LatchCiliumIPAMExhausted is the member the checks
	// currently mint; the prefix stays registered so a renamed
	// family member is never classified unknown.
	LatchCiliumIPAMPrefix = "cilium-ipam-"

	// nethealth — the DNS/overlay/nebula/fail2ban modules.
	LatchDNSFallback         = "dns-fallback"          // 20
	LatchNebulaIsolated      = "nebula-isolated"       // 13
	LatchNebulaDegraded      = "nebula-degraded"       // 13
	LatchNebulaSlowpath      = "nebula-slowpath"       // 13
	LatchNebulaSiteedge      = "nebula-siteedge"       // 13
	LatchFail2banDown        = "fail2ban-down"         // 50
	LatchClockUnsync         = "clock-unsync"          // H1
	LatchConntrackPressure   = "conntrack-pressure"    // H2
	LatchNebulaPMTUBlackhole = "nebula-pmtu-blackhole" // overlay-mtu-guard
	LatchNebulaMTUBlackhole  = "nebula-mtu-blackhole"  // routeguard NM4

	// controllerhygiene — the control-plane guards.
	LatchAPIServerCacheStale    = "apiserver-cache-stale"    // sig13
	LatchAPIServerCacheWedged   = "apiserver-cache-wedged"   // sig13
	LatchKineBackendUnreachable = "kine-backend-unreachable" // sig13
	LatchKinePoolRunaway        = "kine-pool-runaway"
	LatchKineTTLDead            = "kine-ttl-dead"
	LatchKineTTLLoop            = "kine-ttl-loop"
	LatchKineDown               = "kine-down"
	LatchK0sControllerOOMLoop   = "k0scontroller-oom-loop"
	LatchCPComponentFrozen      = "cp-component-frozen"      // cp-freeze-heal
	LatchCPCertReloadStale      = "cp-cert-reload-stale"     // pki-cert-drift
	LatchKubeconfigCertExpiring = "kubeconfig-cert-expiring" // kubeconfig-cert-expiry
	// LatchCCMLeaseLoss latches when k0scontroller's embedded CCM repeatedly fails
	// to renew kube-system/cloud-controller-manager leader lease within Window.
	// Event-only (nodereporter emits CCMLeaseLossRestartLoop; no NodeCondition / SNR).
	LatchCCMLeaseLoss = "ccm-lease-loss"

	// nodereporter — the kernel monitor's permanent-class evidence
	// latches, Entered on a soft-lockup / RCU-stall kmsg signature
	// and never Exited by the reporter (the janitor's max-age
	// reaper clears them once the signature stops recurring).
	LatchKernelSoftLockup = "kernel-softlockup"
	LatchKernelRCUStall   = "kernel-rcu-stall"

	// hostmetrics — the latch ticker's file-contract latches.
	LatchNodeOverloaded     = "node-overloaded"      // PSI hysteresis
	LatchFilesystemReadonly = "filesystem-readonly"  // statfs ST_RDONLY evidence
	LatchNebulaCertExpiring = "nebula-cert-expiring" // 13 cert parse
	LatchKernelKeysPressure = "kernel-keys-pressure"
	// LatchInodePressure is the inode-pressure filesystem inode-pressure latch —
	// hostmetrics' inode-usage hysteresis over the statfs targets
	// (enter at >=95% inode usage on any mount, clear only when every
	// monitored mount is back to <=90%).
	LatchInodePressure    = "inode-pressure" // inode-pressure fs inode hysteresis
	LatchFSReadonly       = "fs-readonly"    // updateFSReadonlyEvidence/checkKernelDmesg
	LatchPIDFDPressure    = "pid-fd-pressure"
	LatchClockSkew        = "clock-skew"
	LatchCPUStealPressure = "cpu-steal-pressure" // cpu-steal-guard
	// LatchPageAllocFailure is the kernel-pressure fragmentation latch:
	// hostmetrics' kmsg drain Enters it on "page allocation
	// failure: order:[1-9]"; workerhygiene consumes it to trigger
	// /proc/sys/vm/compact_memory (cooldown-owned there) and Exits
	// it after compacting.
	LatchPageAllocFailure = "page-alloc-failure" // kernel-pressure
	// LatchDiskPreFail is the kernelfail disk pre-fail latch
	// (roadmap A5): ext4 errors_count > 0 or an NVMe SMART early
	// indicator (critical_warning != 0, media_errors > 0,
	// percentage_used > 90) — the death-bed warning days before
	// FilesystemReadOnly, while the LocalPV data can still be
	// evacuated. Surfaces as the DiskPreFail NodeCondition
	// (conditions.go) so node-hang-precordon's 15m fuse can cordon
	// the node ahead of the read-only transition.
	LatchDiskPreFail = "disk-pre-fail" // updateDiskPreFailEvidence
	// LatchHardwareCorrupted is the kernelfail hardware-corruption
	// latch: ECC/EDAC uncorrectable errors, fatal/uncorrected MCE,
	// PCIe AER fatal or a repeated NVMe controller reset — memory
	// the kernel already poisoned or a bus that keeps resetting.
	// Surfaces as HardwareCorrupted (2m precordon fuse).
	LatchHardwareCorrupted = "hardware-corrupted" // updateHardwareHealth
	// LatchGPUHardwareError is the kernelfail GPU latch: a fatal
	// NVIDIA Xid (48/74/79/94/95/119/120) or an nvidia-uvm driver
	// hang — dormant on hosts with no NVIDIA device. Surfaces as
	// GPUHardwareError (2m precordon fuse).
	LatchGPUHardwareError = "gpu-hardware-error" // updateHardwareHealth
	// LatchHostNetworkProblems is the kernelfail physical-NIC latch:
	// carrier flapping, CRC/frame errors or NETDEV WATCHDOG TX
	// timeouts on the primary uplink — the hardware half of the
	// NPD host-network spelling (the agent now owns it, so the
	// condition rides the heartbeat sweep). Surfaces as
	// HostNetworkProblems.
	LatchHostNetworkProblems = "host-network-problems" // updateNICHealth
	// LatchClocksourceUnstable is the clocksource evidence latch — the
	// kernel marked its clocksource unstable (kmsg signature) or
	// hostmetrics found the current clocksource drifted off tsc/
	// kvm-clock (the collector's non-TSC gauge).
	LatchClocksourceUnstable = "clocksource-unstable" // hostmetrics clocksource guard

	// apiprober — the per-backend stale family; the suffix is the
	// backend IP with dots dashed (shell ${beh//./-}), minted per
	// target at write time.
	LatchAPIServerBackendStalePrefix = "apiserver-backend-stale-"

	// workerhygiene/kernelfail — wave-2 self-healing latches.
	LatchEphemeralPortPressure = "ephemeral-port-pressure" // P0.3 workerhygiene
	LatchCSIRegistrationWedged = "csi-registration-wedged" // P1.6 workerhygiene
	LatchNetfilterLocked       = "netfilter-locked"        // P2.11 workerhygiene
	LatchNeighborPressure      = "neighbor-pressure"       // P0.4 hostmetrics

	// Wave-3 self-healing latches.
	LatchMountTablePressure = "mount-table-pressure"   // #4 workerhygiene mount-max & shared peer-group storm
	LatchEBPFPressure       = "ebpf-resource-pressure" // #10 hostmetrics eBPF prog/map leak
	LatchEtcdQuorumDegraded = "etcd-quorum-degraded"   // #8 controllerhygiene embedded etcd quorum/learner/fsync

	// Wave-4 self-healing latches.
	LatchWorkerKubeletCertExpiring = "worker-kubelet-cert-expiring" // #4 workerhygiene kubelet serving cert expiry & :10250 reload drift
	LatchHostKernelDrift           = "host-kernel-drift"            // #9 hostmetrics persistent THP & rp_filter sysctl drift
	LatchSystemdOOMDKill           = "systemd-oomd-kill"            // #9 workerhygiene systemd-oomd pod/k0s slice kill within 30m
	LatchNetworkMountHung          = "network-mount-hung"           // #10 workerhygiene hung NFS/CIFS/FUSE/CephFS mount statfs probe
	LatchNodeLocalDNSNoTrackDrift  = "nodelocaldns-notrack-drift"   // #12 nethealth NodeLocalDNS raw NOTRACK iptables rule drift

	// Wave-5 self-healing latches.
	LatchK8s135ReadinessDrift = "k8s135-readiness-drift" // K5 hostmetrics cgroup v2 & kubelet/k0s 1.35+ readiness audit
	LatchKMSv2Unhealthy       = "kmsv2-unhealthy"        // K10 controllerhygiene KMSv2 encryption socket & healthz guard

	// Wave-8 self-healing latches.
	LatchCSIStaleGlobalMount = "csi-stale-globalmount" // #2 workerhygiene stale CSI globalmount without live pods/tasks

	// Wave-9 self-healing latches.
	LatchCPUThermalThrottled  = "cpu-thermal-throttled"  // #16A hostmetrics sustained CPU thermal throttling / frequency pinning
	LatchNetstackDropPressure = "netstack-drop-pressure" // #16B hostmetrics sustained netstat ListenDrops/ListenOverflows/TCPSynRetrans surge

	// Wave-10 self-healing latches.
	LatchCNIInterfaceReclaimed   = "cni-interface-reclaimed"   // W10-6 nethealth systemd-networkd CNI interface reclaim
	LatchStorageThinPoolPressure = "storage-thinpool-pressure" // W10-11b hostmetrics LVM thin-pool / ZFS zpool capacity pressure

	// Wave-11 self-healing latches.
	LatchGPUPCIeDegraded = "gpu-pcie-degraded" // W10-15a hostmetrics NVIDIA/AMD GPU PCIe link width or >=2-gen speed downgrade sustained >=5m

	// Wave-12 self-healing latches.
	LatchContainerdSnapshotterWedged = "containerd-snapshotter-wedged" // 12A.1 workerhygiene external proxy snapshotter socket/gRPC wedged >=3 cycles
	LatchContainerEphemeralBloat     = "container-ephemeral-bloat"     // 12A.2 workerhygiene pod log or overlayfs upperdir bloat past threshold under disk pressure
	LatchSystemSliceOOMPressure      = "system-slice-oom-pressure"     // 12A.6 hostmetrics cgroup v2 system.slice oom_kill delta or sustained high pressure
	LatchRDMAFabricDegraded          = "rdma-fabric-degraded"          // 12B.1 hostmetrics InfiniBand/RDMA HCA link or error degradation sustained >=5m
	LatchGPUFabricDegraded           = "gpu-fabric-degraded"           // 12B.1 hostmetrics nvidia-fabricmanager unhealthy or GPU thermal throttling

	// Wave-13A self-healing latches.
	LatchStorageFabricDegraded = "storage-fabric-degraded"  // 13A.4 hostmetrics iSCSI/NVMe-oF session failed or wedged >=5m
	LatchRAIDArrayDegraded     = "raid-array-degraded"      // 13A.4 hostmetrics /proc/mdstat degraded or failed RAID member
	LatchCgroupFrozenWedge     = "cgroup-frozen-wedge"      // 13A.5 workerhygiene Running non-Terminating pod cgroup.freeze==1 >=2 cycles
	LatchPodCgroupPidsPressure = "pod-cgroup-pids-pressure" // 13A.5 workerhygiene pod cgroup pids.current >= 90% of pids.max >=2 cycles

	// Wave-14A self-healing latches.
	LatchKernelModulesMissing          = "kernel-modules-missing"           // 14A.1 hostmetrics /lib/modules/<uname-r>/modules.dep missing >=2 ticks
	LatchUnexpectedKernelModule        = "unexpected-kernel-module"         // P16 hostmetrics unexpected (O)/(E) module in /proc/modules (observe-only)
	LatchNodeRebootRequired            = "node-reboot-required"             // 14A.1 hostmetrics /var/run/reboot-required aged >=7d
	LatchSwapThrashing                 = "swap-thrashing"                   // 14A.1 hostmetrics sustained swap thrashing >=2000 pages/s & SwapFree <50% >=3 ticks
	LatchWorkloadIdentityProxyDegraded = "workload-identity-proxy-degraded" // 14A.1 workerhygiene local WI metadata proxy failing >=3 ticks

	// Wave-15 self-healing latches.
	LatchDaemonFDPressure = "daemon-fd-pressure" // P0-5 workerhygiene daemon open-FD ratio >=85%/75% or containerd meta.db >1GiB >=15m

	// Wave-16 / P0-2 self-healing latches.
	LatchNetworkMountStale = "network-mount-stale" // P0-2 workerhygiene NFS/CephFS ESTALE or FUSE ENOTCONN statfs probe >=2 cycles

	// P0-4 controllerhygiene event-only latch (no NodeCondition / SNR fencing):
	// front-proxy-client.crt fails cryptographic verification against front-proxy-ca.crt.
	LatchFrontProxyCADrift = "front-proxy-ca-drift"

	// Wave 5 self-healing latches.
	LatchKubeletCheckpointMismatch = "kubelet-checkpoint-mismatch" // P1-1 kubelet cpu/memory_manager_state checkpoint mismatch >=2 cycles
	LatchCNIDataplaneConflict      = "cni-dataplane-conflict"      // P1-2 orphan kube-proxy iptables/nft/ipvs rules alongside Cilium KPR

	// Wave 6 self-healing latches.
	LatchXFSFragmentationPressure = "xfs-fragmentation-pressure" // P2-1 XFS tiny-extent ratio >=85% & free <35% across 2 30m samples

	// Phase 3 self-healing latches.
	LatchGPURowRemapPending = "gpu-row-remap-pending" // NVIDIA Xid 63 / ECC row-remap pending reboot/cordon
)

// LatchDef is one registry entry: the latch's <name> suffix, the
// subsystem that produces it, and whether the name is a
// parameterized family (Prefix: match by strings.HasPrefix — the
// suffix is minted per target at write time, e.g.
// state-apiserver-backend-stale-<ip-dashed>). BootScoped marks
// latches tied to the current kernel boot (non-exiting kmsg latches,
// process/kernel-state hang signals, or cooldown-pinned kernel
// evidence) that must be cleared when the host OS reboots (boot_id
// changes) instead of waiting for janitor's 24h max-age reap.
type LatchDef struct {
	Name       string // the <name> half of state-<name>
	Owner      string // owning subsystem
	Prefix     bool   // parameterized family — suffix minted per target
	BootScoped bool   // cleared on host OS reboot (new kernel boot_id)
	// Owners lists every producer id that may hold the latch
	// simultaneously through Store.EnterFrom/Store.ExitFrom —
	// non-nil only for shared latches. latchdefs is the leaf both
	// producers import, so the declared ids are the contract the
	// calls must match (store.go's ExitFrom seeds a synthetic hold
	// set from this list for owner-less legacy files).
	Owners []string
}

// LatchDefs is every state-<name> latch an enabled check can
// currently produce — the registry the janitor's known/unknown reap
// classification consults (it used to maintain a hand-copied map of
// exactly this set):
//
//	workerhygiene (stateEnter callers):
//	  pod-teardown-wedged (36), konnectivity-ip-mismatch (30),
//	  dns-resolv-stale (33), kubelet-runtime-stall (05),
//	  kubelet-watch-wedge (06), cilium-agent-down (32),
//	  cilium-init-stuck (35), kubelet-healthz-down (T15 remediate),
//	  kubelet-syncloop-down / containerd-sock-down (A4),
//	  cilium-envoy-down (B1), cilium-mtu-drift (B4),
//	  zombie-storm (A2), d-state-storm (d-state-storm),
//	  cilium-envoy-xds-reject (envoy-xds-lrp), spegel-mirror-degraded (spegel-mirror),
//	  calico-veth-leak / calico-felix-down (calico-hygiene),
//	  cilium-bpf-map-pressure (mesh-net-guards), psi-memory-thrash (psi-memory-thrash),
//	  kernel-slab-leak (kernel-slab-leak)
//	nethealth: dns-fallback (20), nebula-isolated/-degraded/-slowpath/
//	  -siteedge (13), fail2ban-down (50), clock-unsync (H1),
//	  conntrack-pressure (H2), nebula-pmtu-blackhole (overlay-mtu-guard)
//	controllerhygiene: apiserver-cache-stale/-wedged (sig13),
//	  kine-backend-unreachable, kine-pool-runaway, kine-ttl-dead,
//	  kine-ttl-loop, k0scontroller-oom-loop, cp-cert-reload-stale (pki-cert-drift),
//	  cp-component-frozen (cp-freeze-heal)
//	controllerhygiene + workerhygiene (shared journalwatch tracker):
//	  journal-unreadable
//	hostmetrics: node-overloaded (PSI hysteresis), filesystem-readonly,
//	  nebula-cert-expiring, kernel-keys-pressure (kernel-keys-pressure),
//	  inode-pressure (inode-pressure)
var LatchDefs = []LatchDef{
	// workerhygiene — pod-teardown-wedged is the shared latch:
	// pods.PodTeardownCheck holds it for stuck Terminating pods,
	// ctr.CtrTasksCheck for unkillable D/Z orphan shims, and
	// ctr.MountinfoCheck (shim_mount_wedge) for EBUSY shim-pinned
	// pod mounts. The ids match wdeps.CheckTeardown/wdeps.CheckCtrTasks/
	// wdeps.CheckMountinfo.
	{Name: LatchPodTeardownWedged, Owner: "workerhygiene",
		Owners: []string{"pod-teardown", "ctr-tasks", "mountinfo-hygiene"}},
	{Name: LatchKonnectivityIPMismatch, Owner: "workerhygiene"},
	{Name: LatchDNSResolvStale, Owner: "workerhygiene"},
	{Name: LatchKubeletRuntimeStall, Owner: "workerhygiene"},
	{Name: LatchKubeletWatchWedge, Owner: "workerhygiene"},
	{Name: LatchKubeletHealthzDown, Owner: "workerhygiene"},
	{Name: LatchKubeletSyncloopDown, Owner: "workerhygiene"},
	{Name: LatchContainerdSockDown, Owner: "workerhygiene"},
	{Name: LatchCiliumAgentDown, Owner: "workerhygiene"},
	{Name: LatchCiliumInitStuck, Owner: "workerhygiene"},
	{Name: LatchCiliumIPAMExhausted, Owner: "workerhygiene"},
	{Name: LatchCiliumEnvoyDown, Owner: "workerhygiene"},
	{Name: LatchCiliumEnvoyXDSReject, Owner: "workerhygiene"},
	{Name: LatchCiliumMTUDrift, Owner: "workerhygiene"},
	{Name: LatchCiliumBPFMapPressure, Owner: "workerhygiene"},
	{Name: LatchCiliumWGPeerWipe, Owner: "workerhygiene"},
	{Name: LatchDiskBloat, Owner: "workerhygiene"},
	{Name: LatchZombieStorm, Owner: "workerhygiene", BootScoped: true},
	{Name: LatchDStateStorm, Owner: "workerhygiene", BootScoped: true},
	{Name: LatchSpegelMirrorDegraded, Owner: "workerhygiene"},
	{Name: LatchCalicoVethLeak, Owner: "workerhygiene"},
	{Name: LatchCalicoFelixDown, Owner: "workerhygiene"},
	{Name: LatchCalicoWireGuardStalled, Owner: "workerhygiene"},
	{Name: LatchCalicoCrossNodeRouteMissing, Owner: "workerhygiene"},
	{Name: LatchPSIMemoryThrash, Owner: "workerhygiene"},
	{Name: LatchKernelSlabLeak, Owner: "workerhygiene"},
	{Name: LatchContainerdCorrupt, Owner: "workerhygiene"},
	{Name: LatchCgroupDyingLeak, Owner: "workerhygiene"},
	{Name: LatchSystemdSessionBloat, Owner: "workerhygiene"},
	{Name: LatchSystemdUnresponsive, Owner: "workerhygiene"},
	{Name: LatchKubeletPLEGUnhealthy, Owner: "workerhygiene"},
	{Name: LatchDiskSlowIO, Owner: "workerhygiene"},
	{Name: LatchKernelNetShim, Owner: "workerhygiene"},
	{Name: LatchInotifyPressure, Owner: "workerhygiene"},
	// workerhygiene + controllerhygiene drive the SAME blindness
	// episode through Store.EnterFrom/ExitFrom: each failing journal
	// read registers its subsystem's hold, so one hygiene's healthy
	// read can never delete the latch the other is still failing
	// under. The ids must byte-match the owner consts the two wiring
	// files pass (journalwatch.OwnerWorkerHygiene /
	// journalwatch.OwnerControllerHygiene) — pinned by a journalwatch
	// test.
	{Name: LatchJournalUnreadable, Owner: "workerhygiene+controllerhygiene",
		Owners: []string{"workerhygiene", "controllerhygiene"}},
	{Name: LatchCiliumIPAMPrefix, Owner: "workerhygiene", Prefix: true},

	// nethealth
	{Name: LatchDNSFallback, Owner: "nethealth"},
	{Name: LatchNebulaIsolated, Owner: "nethealth"},
	{Name: LatchNebulaDegraded, Owner: "nethealth"},
	{Name: LatchNebulaSlowpath, Owner: "nethealth"},
	{Name: LatchNebulaSiteedge, Owner: "nethealth"},
	{Name: LatchFail2banDown, Owner: "nethealth"},
	{Name: LatchClockUnsync, Owner: "nethealth"},
	{Name: LatchConntrackPressure, Owner: "nethealth"},
	{Name: LatchNebulaPMTUBlackhole, Owner: "nethealth"},
	{Name: LatchNebulaMTUBlackhole, Owner: "nethealth"},

	// controllerhygiene
	{Name: LatchAPIServerCacheStale, Owner: "controllerhygiene"},
	{Name: LatchAPIServerCacheWedged, Owner: "controllerhygiene"},
	{Name: LatchKineBackendUnreachable, Owner: "controllerhygiene"},
	{Name: LatchKinePoolRunaway, Owner: "controllerhygiene"},
	{Name: LatchKineTTLDead, Owner: "controllerhygiene"},
	{Name: LatchKineTTLLoop, Owner: "controllerhygiene"},
	{Name: LatchKineDown, Owner: "controllerhygiene"},
	{Name: LatchK0sControllerOOMLoop, Owner: "controllerhygiene"},
	{Name: LatchCPComponentFrozen, Owner: "controllerhygiene"},
	{Name: LatchCPCertReloadStale, Owner: "controllerhygiene"},
	{Name: LatchKubeconfigCertExpiring, Owner: "controllerhygiene"},
	{Name: LatchCCMLeaseLoss, Owner: "controllerhygiene"},

	// nodereporter
	{Name: LatchKernelSoftLockup, Owner: "nodereporter", BootScoped: true},
	{Name: LatchKernelRCUStall, Owner: "nodereporter", BootScoped: true},

	// hostmetrics
	{Name: LatchNodeOverloaded, Owner: "hostmetrics"},
	{Name: LatchFilesystemReadonly, Owner: "hostmetrics", BootScoped: true},
	{Name: LatchNebulaCertExpiring, Owner: "hostmetrics"},
	{Name: LatchKernelKeysPressure, Owner: "hostmetrics"},
	{Name: LatchFSReadonly, Owner: "hostmetrics", BootScoped: true},
	{Name: LatchPIDFDPressure, Owner: "hostmetrics"},
	{Name: LatchClockSkew, Owner: "hostmetrics"},
	{Name: LatchCPUStealPressure, Owner: "hostmetrics"},
	{Name: LatchInodePressure, Owner: "hostmetrics"},
	{Name: LatchPageAllocFailure, Owner: "hostmetrics", BootScoped: true},
	{Name: LatchDiskPreFail, Owner: "hostmetrics"},
	{Name: LatchHardwareCorrupted, Owner: "hostmetrics"},
	{Name: LatchGPUHardwareError, Owner: "hostmetrics", BootScoped: true},
	{Name: LatchHostNetworkProblems, Owner: "hostmetrics", BootScoped: true},
	{Name: LatchClocksourceUnstable, Owner: "hostmetrics", BootScoped: true},
	// workerhygiene — wave-2 self-healing guards.
	{Name: LatchEphemeralPortPressure, Owner: "workerhygiene"},
	{Name: LatchCSIRegistrationWedged, Owner: "workerhygiene"},
	{Name: LatchNetfilterLocked, Owner: "workerhygiene"},
	// hostmetrics — the neighbor-table post-flush pressure latch
	// (kernelfail neighbor.go upgrade).
	{Name: LatchNeighborPressure, Owner: "hostmetrics"},

	// Wave-3 self-healing latches.
	{Name: LatchMountTablePressure, Owner: "workerhygiene"},
	{Name: LatchEBPFPressure, Owner: "hostmetrics"},
	{Name: LatchEtcdQuorumDegraded, Owner: "controllerhygiene"},

	// Wave-4 self-healing latches.
	{Name: LatchWorkerKubeletCertExpiring, Owner: "workerhygiene"},
	{Name: LatchHostKernelDrift, Owner: "hostmetrics"},
	{Name: LatchSystemdOOMDKill, Owner: "workerhygiene"},
	{Name: LatchNetworkMountHung, Owner: "workerhygiene"},
	{Name: LatchNodeLocalDNSNoTrackDrift, Owner: "nethealth"},

	// Wave-5 self-healing latches.
	{Name: LatchK8s135ReadinessDrift, Owner: "hostmetrics"},
	{Name: LatchKMSv2Unhealthy, Owner: "controllerhygiene"},

	// Wave-7 self-healing latches.
	{Name: LatchCgroupMemoryHighThrottle, Owner: "workerhygiene"},

	// Wave-8 self-healing latches.
	{Name: LatchCSIStaleGlobalMount, Owner: "workerhygiene"},

	// Wave-9 self-healing latches.
	{Name: LatchCPUThermalThrottled, Owner: "hostmetrics"},
	{Name: LatchNetstackDropPressure, Owner: "hostmetrics"},

	// Wave-10 self-healing latches.
	{Name: LatchCNIInterfaceReclaimed, Owner: "nethealth"},
	{Name: LatchStorageThinPoolPressure, Owner: "hostmetrics"},

	// Wave-11 self-healing latches.
	{Name: LatchGPUPCIeDegraded, Owner: "hostmetrics"},

	// Wave-12 self-healing latches.
	{Name: LatchContainerdSnapshotterWedged, Owner: "workerhygiene"},
	{Name: LatchContainerEphemeralBloat, Owner: "workerhygiene"},
	{Name: LatchSystemSliceOOMPressure, Owner: "hostmetrics"},
	{Name: LatchRDMAFabricDegraded, Owner: "hostmetrics"},
	{Name: LatchGPUFabricDegraded, Owner: "hostmetrics"},

	// Wave-13A self-healing latches.
	{Name: LatchStorageFabricDegraded, Owner: "hostmetrics"},
	{Name: LatchRAIDArrayDegraded, Owner: "hostmetrics"},
	{Name: LatchCgroupFrozenWedge, Owner: "workerhygiene"},
	{Name: LatchPodCgroupPidsPressure, Owner: "workerhygiene"},

	// Wave-14A self-healing latches.
	{Name: LatchKernelModulesMissing, Owner: "hostmetrics"},
	{Name: LatchUnexpectedKernelModule, Owner: "hostmetrics", BootScoped: true},
	{Name: LatchNodeRebootRequired, Owner: "hostmetrics"},
	{Name: LatchSwapThrashing, Owner: "hostmetrics"},
	{Name: LatchWorkloadIdentityProxyDegraded, Owner: "workerhygiene"},

	// Wave-15 self-healing latches.
	{Name: LatchDaemonFDPressure, Owner: "workerhygiene"},

	// Wave-16 / P0-2 self-healing latches.
	{Name: LatchNetworkMountStale, Owner: "workerhygiene"},

	// P0-4 front-proxy trust chain drift (event-only controllerhygiene).
	{Name: LatchFrontProxyCADrift, Owner: "controllerhygiene"},

	// Wave 5 self-healing latches.
	{Name: LatchKubeletCheckpointMismatch, Owner: "workerhygiene"},
	{Name: LatchCNIDataplaneConflict, Owner: "nethealth"},

	// Wave 6 self-healing latches.
	{Name: LatchXFSFragmentationPressure, Owner: "hostmetrics"},

	// apiprober
	{Name: LatchAPIServerBackendStalePrefix, Owner: "apiprober", Prefix: true},

	// Phase 3 self-healing latches.
	{Name: LatchGPURowRemapPending, Owner: "hostmetrics", BootScoped: true},
}

// SharedOwners returns the declared multi-owner producer ids for a
// latch — nil for every single-producer latch.
func SharedOwners(name string) []string {
	for _, d := range LatchDefs {
		if d.Name == name {
			return d.Owners
		}
	}
	return nil
}

// KnownLatchName reports whether a state-<?> suffix is in the
// registry of currently-producible latch names — an exact match on
// a LatchDef name, or a prefix match on a parameterized family.
func KnownLatchName(suffix string) bool {
	for _, d := range LatchDefs {
		if d.Prefix {
			if strings.HasPrefix(suffix, d.Name) {
				return true
			}
			continue
		}
		if suffix == d.Name {
			return true
		}
	}
	return false
}

// BootScopedLatches returns the latch names marked BootScoped in
// LatchDefs — non-exiting or kernel-boot-scoped latches that must be
// cleared when the host OS reboots (boot_id changes).
func BootScopedLatches() []string {
	var out []string
	for _, d := range LatchDefs {
		if d.BootScoped && !d.Prefix {
			out = append(out, d.Name)
		}
	}
	return out
}
