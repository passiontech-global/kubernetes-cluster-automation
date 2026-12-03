// conditions.go — latch → NodeCondition surface registry.
//
// A latch may surface as a NodeCondition in nodereporter's
// node.status.conditions output. This file is the single source of
// truth for that mapping: which nodecond type a latch drives, the
// OK/proble reason+message strings, and the alternate state-* latch
// names that share the condition (multi-source conditions like
// KubeletRuntimeStall, which several watchdog modules feed).
//
// nodereporter projects this table into its rendered-condition order
// (conditionOrder in nodereporter/conditions.go) — adding a latch
// with a condition surface is ONE edit here, not a parallel row in
// nodereporter. The K8s Event surface (nodereporter/events.go
// logRules) is a separate contract keyed on ACTION log lines and
// event reasons — it does not consume these strings.
//
// NOT every latch has a condition surface: purely-internal latches
// (infra flags, pressure sub-detectors feeding a shared condition,
// cadence-only markers) are absent from CondDefs on purpose. The
// converse holds too — nodereporter's conditionOrder must name every
// CondDefs key exactly once (enforced by test).
//
// latchdefs imports only stdlib and libs/hostkit/nodecond (the shared
// NodeCondition name SSOT) — it never imports k8s.io/api or any other
// package inside node-host-agent.
package latchdefs

import "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"

// CondDef is the latch→NodeCondition projection metadata for one
// latch. The strings mirror the historical NPD JSON contract —
// reason/message values are operator-facing and must not drift.
type CondDef struct {
	// Type is the nodecond condition name this latch drives
	// (e.g. nodecond.NodeOverloaded) — referenced directly from
	// libs/hostkit/nodecond as the single source of truth.
	Type string

	// DefaultReason is the reason reported while the condition is OK.
	DefaultReason string
	// DefaultMessage is the OK-state message.
	DefaultMessage string
	// ProblemReason is the reason reported while the latch is set.
	ProblemReason string

	// Alts are the OTHER latch names feeding this condition (the
	// condition is OK only when the latch AND all alts are clear).
	// Nil means the latch's own state-* file is the only evidence.
	Alts []string

	// AutoEnterEvent instructs nodereporter/events_rules.go to
	// auto-generate a standard Warning logRule matching
	// StateEnterRe(latch, Alts...) with reason=Type.
	AutoEnterEvent bool

	// AutoExitEvent instructs nodereporter/events_rules.go to
	// auto-generate a standard Normal exitLogRule matching
	// StateExitRe(latch) with reason=DefaultReason.
	AutoExitEvent bool
}

// CondDefs maps a state-* latch name (a Latch* const value) to its
// NodeCondition surface. Keys are the same strings LatchDefs carries
// — kept as plain string keys so the table stays data, not code.
// Order inside the map is irrelevant: nodereporter's conditionOrder
// fixes the rendered order. Wave-4+ definitions live in
// conditions_waves.go so each file stays well under 600 LOC.
var CondDefs = mergeCondDefs(baseCondDefs, waveCondDefs)

func mergeCondDefs(maps ...map[string]CondDef) map[string]CondDef {
	n := 0
	for _, m := range maps {
		n += len(m)
	}
	out := make(map[string]CondDef, n)
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

var baseCondDefs = map[string]CondDef{
	LatchNodeOverloaded: {
		Type:           nodecond.NodeOverloaded,
		DefaultReason:  "NodeLoadNormal",
		DefaultMessage: "node not overloaded (load15 <= 4xCPU)",
		ProblemReason:  "NodeOverloadedDetected",
	},
	LatchCiliumAgentDown: {
		Type:           nodecond.CiliumAgentDown,
		DefaultReason:  "CiliumAgentUp",
		DefaultMessage: "cilium-agent healthz OK",
		ProblemReason:  "CiliumAgentDownDetected",
	},
	LatchCiliumInitStuck: {
		Type:           nodecond.CiliumInitStuck,
		DefaultReason:  "CiliumEndpointsReady",
		DefaultMessage: "no cilium endpoint stuck in init (informer healthy)",
		ProblemReason:  "CiliumInitStuckDetected",
	},
	// BUG-H4: the PLEG/syncloop freeze, the hung containerd socket,
	// the kubelet watch-stream wedge and the containerd meta.db
	// corruption latch are runtime stalls too — every latch must
	// light the condition so the existing NHC
	// k0sworker-remediate-exhausted rule keeps working.
	LatchKubeletRuntimeStall: {
		Type:           nodecond.KubeletRuntimeStall,
		DefaultReason:  "KubeletRuntimeOk",
		DefaultMessage: "no phantom-pods wedge (ctr alive, tasks > 0)",
		ProblemReason:  "KubeletRuntimeStallDetected",
		Alts: []string{
			LatchKubeletHealthzDown,
			LatchKubeletSyncloopDown,
			LatchContainerdSockDown,
			LatchKubeletWatchWedge,
			LatchContainerdCorrupt,
		},
	},
	LatchDNSFallback: {
		Type:           nodecond.DNSFallbackActive,
		DefaultReason:  "DnsDirectOk",
		DefaultMessage: "DNS via resolv.conf healthy, no /etc/hosts pin",
		ProblemReason:  "DnsFallbackEngaged",
	},
	LatchDNSResolvStale: {
		Type:           nodecond.DNSResolvStale,
		DefaultReason:  "DnsResolvFresh",
		DefaultMessage: "DNS pods (nld/coredns) resolv.conf matches host",
		ProblemReason:  "DnsResolvStaleDetected",
	},
	LatchPodTeardownWedged: {
		Type:           nodecond.PodTeardownWedged,
		DefaultReason:  "PodTeardownOk",
		DefaultMessage: "no long-Terminating pod with leftover task",
		ProblemReason:  "PodTeardownWedgedDetected",
	},
	LatchKubeletWatchWedge: {
		Type:           nodecond.KubeletWatchWedge,
		DefaultReason:  "KubeletWatchOk",
		DefaultMessage: "kubelet receives pod assignment normally (no unseen pod)",
		ProblemReason:  "KubeletWatchWedgeDetected",
	},
	LatchJournalUnreadable: {
		Type:           nodecond.JournaldUnreadable,
		DefaultReason:  "JournaldReadable",
		DefaultMessage: "journald journal reads return entries",
		ProblemReason:  "JournaldUnreadableDetected",
		AutoEnterEvent: true,
	},
	LatchFilesystemReadonly: {
		Type:           nodecond.FilesystemReadOnly,
		DefaultReason:  "FilesystemReadWrite",
		DefaultMessage: "all probed filesystems are read-write",
		ProblemReason:  "FilesystemReadOnlyDetected",
		Alts:           []string{LatchFSReadonly},
		AutoEnterEvent: true,
	},
	LatchDStateStorm: {
		Type:           nodecond.KernelHungTasks,
		DefaultReason:  "KernelTasksRunOk",
		DefaultMessage: "no D-state task storm (uninterruptible sleep below threshold)",
		ProblemReason:  "KernelHungTasksDetected",
		Alts:           []string{LatchKernelSoftLockup, LatchKernelRCUStall},
	},
	LatchNebulaIsolated: {
		Type:           nodecond.NebulaIsolated,
		DefaultReason:  "NebulaMeshHealthy",
		DefaultMessage: "all nebula peers handshake normally",
		ProblemReason:  "NebulaIsolatedDetected",
	},
	LatchNebulaDegraded: {
		Type:           nodecond.NebulaDegraded,
		DefaultReason:  "NebulaDataplaneOk",
		DefaultMessage: "nebula dataplane healthy (no relay/latency degradation)",
		ProblemReason:  "NebulaDegradedDetected",
		AutoEnterEvent: true,
	},
	LatchCiliumEnvoyDown: {
		Type:           nodecond.CiliumEnvoyDown,
		DefaultReason:  "CiliumEnvoyReady",
		DefaultMessage: "cilium-envoy admin /ready OK",
		ProblemReason:  "CiliumEnvoyDownDetected",
		AutoEnterEvent: true,
	},
	LatchCiliumIPAMExhausted: {
		Type:           nodecond.CiliumIPAMExhausted,
		DefaultReason:  "CiliumIPAMOk",
		DefaultMessage: "cilium IPAM pool has headroom (no address leak)",
		ProblemReason:  "CiliumIPAMExhaustedDetected",
	},
	LatchCiliumBPFMapPressure: {
		Type:           nodecond.CiliumBPFMapPressure,
		DefaultReason:  "CiliumBPFMapsOk",
		DefaultMessage: "critical cilium BPF maps below 90% capacity",
		ProblemReason:  "CiliumBPFMapPressureDetected",
		AutoEnterEvent: true,
	},
	LatchSpegelMirrorDegraded: {
		Type:           nodecond.SpegelMirrorDegraded,
		DefaultReason:  "SpegelMirrorReady",
		DefaultMessage: "spegel P2P mirror pod Ready",
		ProblemReason:  "SpegelMirrorDegradedDetected",
		AutoEnterEvent: true,
	},
	LatchCalicoVethLeak: {
		Type:           nodecond.CalicoVethLeak,
		DefaultReason:  "CalicoVethCountOk",
		DefaultMessage: "cali* veth count matches pod count (no CNI DEL leak)",
		ProblemReason:  "CalicoVethLeakDetected",
		AutoEnterEvent: true,
	},
	LatchCalicoFelixDown: {
		Type:           nodecond.CalicoFelixDown,
		DefaultReason:  "CalicoFelixReady",
		DefaultMessage: "calico felix :9099 readiness OK",
		ProblemReason:  "CalicoFelixDownDetected",
		AutoEnterEvent: true,
	},
	LatchFail2banDown: {
		Type:           nodecond.Fail2banDown,
		DefaultReason:  "Fail2banActive",
		DefaultMessage: "fail2ban service installed and active",
		ProblemReason:  "Fail2banDownDetected",
		AutoEnterEvent: true,
	},
	LatchConntrackPressure: {
		Type:           nodecond.ConntrackPressure,
		DefaultReason:  "ConntrackNormal",
		DefaultMessage: "nf_conntrack table below pressure threshold",
		ProblemReason:  "ConntrackPressureDetected",
	},
	LatchKernelKeysPressure: {
		Type:           nodecond.KernelKeysPressure,
		DefaultReason:  "KernelKeysNormal",
		DefaultMessage: "kernel keyring quota below pressure threshold",
		ProblemReason:  "KernelKeysPressureDetected",
		AutoEnterEvent: true,
	},
	LatchCPCertReloadStale: {
		Type:           nodecond.ControlPlaneCertReloadStale,
		DefaultReason:  "ControlPlaneCertReloadFresh",
		DefaultMessage: "control-plane cert reload markers fresh",
		ProblemReason:  "ControlPlaneCertReloadStaleDetected",
		AutoEnterEvent: true,
	},
	LatchPSIMemoryThrash: {
		Type:           nodecond.MemoryPSIThrashing,
		DefaultReason:  "MemoryPSINormal",
		DefaultMessage: "memory PSI full avg60 <= 25% or free memory >= 8%",
		ProblemReason:  "MemoryPSIThrashingDetected",
	},
	LatchClockUnsync: {
		Type:           nodecond.ClockUnsynchronized,
		DefaultReason:  "ClockSynchronized",
		DefaultMessage: "kernel clock disciplined (adjtimex synced, esterror <= 500ms)",
		ProblemReason:  "ClockUnsynchronizedDetected",
	},
	LatchKernelSlabLeak: {
		Type:           nodecond.KernelSlabLeak,
		DefaultReason:  "KernelSlabNormal",
		DefaultMessage: "unreclaimable kernel slab below pressure threshold",
		ProblemReason:  "KernelSlabLeakDetected",
		AutoEnterEvent: true,
	},
	LatchNebulaPMTUBlackhole: {
		Type:           nodecond.NebulaPMTUBlackhole,
		DefaultReason:  "NebulaPMTUOk",
		DefaultMessage: "nebula overlay passes DF probes at probe size",
		ProblemReason:  "NebulaPMTUBlackholeDetected",
		AutoEnterEvent: true,
	},
	LatchPIDFDPressure: {
		Type:           nodecond.KernelResourceExhaustion,
		DefaultReason:  "KernelResourcesNormal",
		DefaultMessage: "kernel threads/pids and fd table below exhaustion threshold",
		ProblemReason:  "KernelResourceExhaustionDetected",
		AutoEnterEvent: true,
	},
	LatchClockSkew: {
		Type:           nodecond.ClockSkewDetected,
		DefaultReason:  "ClockSkewOk",
		DefaultMessage: "clock offset within 2.0s of NTP source",
		ProblemReason:  "ClockSkewDetected",
		AutoEnterEvent: true,
	},
	LatchKubeconfigCertExpiring: {
		Type:           nodecond.KubeconfigCertExpiring,
		DefaultReason:  "KubeconfigCertValid",
		DefaultMessage: "kubeconfig client certificates valid beyond the expiry horizon",
		ProblemReason:  "KubeconfigCertExpiringDetected",
		AutoEnterEvent: true,
	},
	LatchCPUStealPressure: {
		Type:           nodecond.CPUStealPressure,
		DefaultReason:  "CPUStealNormal",
		DefaultMessage: "hypervisor CPU steal below pressure threshold",
		ProblemReason:  "CPUStealPressureDetected",
		AutoEnterEvent: true,
	},
	LatchCgroupDyingLeak: {
		Type:           nodecond.CgroupDyingLeak,
		DefaultReason:  "CgroupDyingNormal",
		DefaultMessage: "cgroup dying descendants below pressure threshold",
		ProblemReason:  "CgroupDyingLeakDetected",
		AutoEnterEvent: true,
	},
	LatchSystemdSessionBloat: {
		Type:           nodecond.SystemdSessionBloat,
		DefaultReason:  "SystemdSessionsNormal",
		DefaultMessage: "logind session count and D-Bus latency healthy",
		ProblemReason:  "SystemdSessionBloatDetected",
		AutoEnterEvent: true,
	},
	LatchSystemdUnresponsive: {
		Type:           nodecond.SystemdUnresponsive,
		DefaultReason:  "SystemdResponsive",
		DefaultMessage: "systemd PID1 answering manager probes",
		ProblemReason:  "SystemdUnresponsiveDetected",
		AutoEnterEvent: true,
	},
	LatchKubeletPLEGUnhealthy: {
		Type:           nodecond.KubeletPLEGUnhealthy,
		DefaultReason:  "KubeletPLEGHealthy",
		DefaultMessage: "kubelet PLEG relist latency and last-seen lag healthy",
		ProblemReason:  "KubeletPLEGUnhealthyDetected",
		AutoEnterEvent: true,
	},
	LatchDiskSlowIO: {
		Type:           nodecond.DiskSlowIO,
		DefaultReason:  "DiskIONormal",
		DefaultMessage: "disk write await and io PSI within normal bounds",
		ProblemReason:  "DiskSlowIODetected",
		AutoEnterEvent: true,
	},
	LatchKernelNetShim: {
		Type:           nodecond.KernelNetShimDegraded,
		DefaultReason:  "KernelNetShimNormal",
		DefaultMessage: "kernel socket/softnet drop rates and containerd-shim RSS within normal bounds",
		ProblemReason:  "KernelNetShimDegradedDetected",
		AutoEnterEvent: true,
	},
	LatchClocksourceUnstable: {
		Type:           nodecond.ClocksourceUnstable,
		DefaultReason:  "ClocksourceStable",
		DefaultMessage: "kernel clocksource stable (tsc/kvm-clock, no instability records)",
		ProblemReason:  "ClocksourceUnstableDetected",
		AutoEnterEvent: true,
	},
	LatchCiliumMTUDrift: {
		Type:           nodecond.CiliumMTUDrift,
		DefaultReason:  "CiliumMTUAligned",
		DefaultMessage: "cilium datapath MTU matches nebula overlay (no drift)",
		ProblemReason:  "CiliumMTUDriftDetected",
	},
	LatchCiliumWGPeerWipe: {
		Type:           nodecond.CiliumWGStale,
		DefaultReason:  "CiliumWGPeersOk",
		DefaultMessage: "cilium_wg0 live peers match expected encryption peers (no stale state)",
		ProblemReason:  "CiliumWGStaleDetected",
	},
	LatchInodePressure: {
		Type:           nodecond.InodePressure,
		DefaultReason:  "FilesystemInodesHealthy",
		DefaultMessage: "all monitored filesystems below inode-pressure thresholds",
		ProblemReason:  "FilesystemInodesExhausted",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchKonnectivityIPMismatch: {
		Type:           nodecond.KonnectivityIPMismatch,
		DefaultReason:  "KonnectivityIPOk",
		DefaultMessage: "konnectivity-agent identifiers match node IPs",
		ProblemReason:  "KonnectivityIPMismatchDetected",
	},
	LatchCiliumEnvoyXDSReject: {
		Type:           nodecond.CiliumEnvoyXDSReject,
		DefaultReason:  "CiliumEnvoyXDSOk",
		DefaultMessage: "cilium-envoy xDS updates accepted (no update_rejected deltas)",
		ProblemReason:  "CiliumEnvoyXDSRejectDetected",
	},
	LatchDiskBloat: {
		Type:           nodecond.DiskBloatRunaway,
		DefaultReason:  "DiskBloatNormal",
		DefaultMessage: "no target above the disk-bloat watermark",
		ProblemReason:  "DiskBloatRunawayDetected",
	},
	LatchNebulaMTUBlackhole: {
		Type:           nodecond.NebulaMTUBlackhole,
		DefaultReason:  "NebulaMTUOk",
		DefaultMessage: "nebula overlay passes DF probes at full size",
		ProblemReason:  "NebulaMTUBlackholeDetected",
	},
	LatchNebulaSlowpath: {
		Type:           nodecond.NebulaSlowpath,
		DefaultReason:  "NebulaFastpathOk",
		DefaultMessage: "nebula dataplane on fast paths within latency bounds",
		ProblemReason:  "NebulaSlowpathDetected",
	},
	LatchNebulaSiteedge: {
		Type:           nodecond.NebulaSiteedge,
		DefaultReason:  "NebulaSiteedgeOk",
		DefaultMessage: "nebula site-edge peers reachable",
		ProblemReason:  "NebulaSiteedgeDetected",
	},
	LatchPageAllocFailure: {
		Type:           nodecond.KernelPageAllocFailure,
		DefaultReason:  "KernelPageAllocOk",
		DefaultMessage: "no kernel page-allocation failure records",
		ProblemReason:  "KernelPageAllocFailureDetected",
	},
	LatchAPIServerCacheWedged: {
		Type:           nodecond.ApiserverWatchCacheWedged,
		DefaultReason:  "APIServerWatchCacheOk",
		DefaultMessage: "apiserver watch-cache tracks etcd revision",
		ProblemReason:  "APIServerWatchCacheWedged",
		AutoEnterEvent: true,
	},
	// --- self-healing wave: hardware/disk/NIC/inotify surfaces ---
	LatchDiskPreFail: {
		Type:           nodecond.DiskPreFail,
		DefaultReason:  "DiskHealthy",
		DefaultMessage: "no ext4 metadata errors or NVMe SMART pre-fail indicators",
		ProblemReason:  "DiskPreFailDetected",
		AutoEnterEvent: true,
	},
	LatchHardwareCorrupted: {
		Type:           nodecond.HardwareCorrupted,
		DefaultReason:  "HardwareHealthy",
		DefaultMessage: "no ECC/EDAC uncorrectable errors, fatal MCE, or PCIe/NVMe reset loop",
		ProblemReason:  "HardwareCorruptedDetected",
		AutoEnterEvent: true,
	},
	LatchGPUHardwareError: {
		Type:           nodecond.GPUHardwareError,
		DefaultReason:  "GPUHealthy",
		DefaultMessage: "no NVIDIA GPU fatal Xid or nvidia-uvm driver hang",
		ProblemReason:  "GPUHardwareErrorDetected",
		AutoEnterEvent: true,
	},
	LatchHostNetworkProblems: {
		Type:           nodecond.HostNetworkProblems,
		DefaultReason:  "HostNetworkHealthy",
		DefaultMessage: "primary physical NIC stable (no carrier flap, CRC/frame errors, or TX timeouts)",
		ProblemReason:  "HostNetworkProblemsDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchInotifyPressure: {
		Type:           nodecond.InotifyPressure,
		DefaultReason:  "InotifyNormal",
		DefaultMessage: "inotify instances and watches below the sysctl ceiling",
		ProblemReason:  "InotifyPressureDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- wave-2 self-healing wave ---
	LatchEphemeralPortPressure: {
		Type:           nodecond.EphemeralPortPressure,
		DefaultReason:  "EphemeralPortsNormal",
		DefaultMessage: "ephemeral port tuple ratio and CLOSE_WAIT below pressure thresholds",
		ProblemReason:  "EphemeralPortPressureDetected",
		AutoEnterEvent: true,
	},
	LatchNeighborPressure: {
		Type:           nodecond.NeighborTablePressure,
		DefaultReason:  "NeighborTableNormal",
		DefaultMessage: "ARP/NDISC neighbor tables below pressure ceiling after flush",
		ProblemReason:  "NeighborTablePressureDetected",
		AutoEnterEvent: true,
	},
	LatchNetfilterLocked: {
		Type:           nodecond.NetfilterLockWedged,
		DefaultReason:  "NetfilterLockFree",
		DefaultMessage: "/run/xtables.lock not held across hygiene cycles",
		ProblemReason:  "NetfilterLockWedgedDetected",
		AutoEnterEvent: true,
	},
	LatchCSIRegistrationWedged: {
		Type:           nodecond.CSIRegistrationWedged,
		DefaultReason:  "CSIRegistrationOk",
		DefaultMessage: "CSI node plugin registration matches kubelet plugins_registry / CSINode",
		ProblemReason:  "CSIRegistrationWedgedDetected",
		AutoEnterEvent: true,
	},
	// --- wave-3 self-healing wave ---
	LatchMountTablePressure: {
		Type:           nodecond.MountTablePressure,
		DefaultReason:  "MountTableNormal",
		DefaultMessage: "mount table utilization and shared peer-group fan-out within bounds",
		ProblemReason:  "MountTablePressureDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchEBPFPressure: {
		Type:           nodecond.EBPFResourcePressure,
		DefaultReason:  "EBPFResourcesNormal",
		DefaultMessage: "kernel eBPF prog and map counts below ceiling",
		ProblemReason:  "EBPFResourcePressureDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchEtcdQuorumDegraded: {
		Type:           nodecond.EtcdQuorumDegraded,
		DefaultReason:  "EtcdQuorumHealthy",
		DefaultMessage: "embedded etcd healthy (no CORRUPT alarm, stuck learner, or WAL fsync storm)",
		ProblemReason:  "EtcdQuorumDegradedDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
}
