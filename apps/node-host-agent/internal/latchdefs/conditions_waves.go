// conditions_waves.go — Wave-4+ latch → NodeCondition definitions
// merged into CondDefs in conditions.go.
package latchdefs

import "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"

// CondNetworkMountStale names the P0-2 stale network/FUSE mount condition
// (defined here while libs/hostkit/nodecond is outside the module boundary).
const CondNetworkMountStale = "NetworkMountStale"

// Wave 5/6 condition names defined inside apps/node-host-agent while
// libs/hostkit/nodecond stays outside Wave 5/6 module ownership.
const (
	CondKubeletCheckpointMismatch = "KubeletCheckpointMismatch"
	CondCNIDataplaneConflict      = "CNIDataplaneConflict"
	CondXFSFragmentationPressure  = "XFSFragmentationPressure"
)

var waveCondDefs = map[string]CondDef{
	// --- wave-4 self-healing wave ---
	LatchWorkerKubeletCertExpiring: {
		Type:           nodecond.CondWorkerKubeletCertExpiring,
		DefaultReason:  "WorkerKubeletCertValid",
		DefaultMessage: "worker kubelet serving certificate valid beyond expiry horizon and matches :10250",
		ProblemReason:  "WorkerKubeletCertExpiringDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchHostKernelDrift: {
		Type:           nodecond.CondHostKernelDrift,
		DefaultReason:  "HostKernelNormal",
		DefaultMessage: "transparent hugepages and rp_filter sysctls match target kernel posture",
		ProblemReason:  "HostKernelDriftDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchSystemdOOMDKill: {
		Type:           nodecond.CondSystemdOOMDKill,
		DefaultReason:  "SystemdOOMDHealthy",
		DefaultMessage: "no recent systemd-oomd pod or k0s slice kills",
		ProblemReason:  "SystemdOOMDKillDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchNetworkMountHung: {
		Type:           nodecond.CondNetworkMountHung,
		DefaultReason:  "NetworkMountsHealthy",
		DefaultMessage: "all probed network and FUSE mounts responsive",
		ProblemReason:  "NetworkMountHungDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchNodeLocalDNSNoTrackDrift: {
		Type:           nodecond.CondNodeLocalDNSNoTrackDrift,
		DefaultReason:  "NodeLocalDNSNoTrackOk",
		DefaultMessage: "NodeLocalDNS raw NOTRACK iptables rules present on 169.254.20.10:53",
		ProblemReason:  "NodeLocalDNSNoTrackDriftDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- wave-5 self-healing wave ---
	LatchK8s135ReadinessDrift: {
		Type:           nodecond.CondK8s135ReadinessDrift,
		DefaultReason:  "K8s135ReadinessOk",
		DefaultMessage: "cgroup v2 and kubelet/k0s configuration ready for Kubernetes 1.35+",
		ProblemReason:  "K8s135ReadinessDriftDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchKMSv2Unhealthy: {
		Type:           nodecond.CondKMSv2Unhealthy,
		DefaultReason:  "KMSv2Healthy",
		DefaultMessage: "KMSv2 encryption provider socket and /healthz/kms-provider-* probes healthy",
		ProblemReason:  "KMSv2UnhealthyDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- wave-7 self-healing wave ---
	LatchCgroupMemoryHighThrottle: {
		Type:           nodecond.CgroupMemoryHighThrottle,
		DefaultReason:  "CgroupMemoryHighNormal",
		DefaultMessage: "no pod cgroup silently throttling on memory.high without OOMKill",
		ProblemReason:  "CgroupMemoryHighThrottleDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- wave-8 self-healing wave ---
	LatchCSIStaleGlobalMount: {
		Type:           nodecond.CondCSIStaleGlobalMount,
		DefaultReason:  "CSIGlobalMountsHealthy",
		DefaultMessage: "all mounted CSI globalmounts referenced by active pods or containerd tasks",
		ProblemReason:  "CSIStaleGlobalMountDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- wave-9 self-healing wave ---
	LatchCPUThermalThrottled: {
		Type:           nodecond.CPUThermalThrottled,
		DefaultReason:  "CPUThermalNormal",
		DefaultMessage: "CPU frequency and thermal throttling within normal bounds",
		ProblemReason:  "CPUThermalThrottledDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchNetstackDropPressure: {
		Type:           nodecond.NetstackDropPressure,
		DefaultReason:  "NetstackDropsNormal",
		DefaultMessage: "kernel TCP ListenDrops, ListenOverflows, and SynRetrans rates within normal bounds",
		ProblemReason:  "NetstackDropPressureDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- wave-10 self-healing wave ---
	LatchCNIInterfaceReclaimed: {
		Type:           nodecond.CNIInterfaceReclaimed,
		DefaultReason:  "CNIInterfacesHealthy",
		DefaultMessage: "cilium_host/cilium_net carrier and addresses intact",
		ProblemReason:  "CNIInterfaceReclaimedDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchStorageThinPoolPressure: {
		Type:           nodecond.StorageThinPoolPressure,
		DefaultReason:  "StorageThinPoolHealthy",
		DefaultMessage: "LVM thin-pools and ZFS pools below pressure thresholds",
		ProblemReason:  "StorageThinPoolPressureDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- wave-11 self-healing wave ---
	LatchGPUPCIeDegraded: {
		Type:           nodecond.GPUPCIeDegraded,
		DefaultReason:  "GPUPCIeHealthy",
		DefaultMessage: "GPU PCIe link speed and width at expected capabilities",
		ProblemReason:  "GPUPCIeDegradedDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- wave-12 self-healing wave ---
	LatchContainerdSnapshotterWedged: {
		Type:           nodecond.ContainerdSnapshotterWedged,
		DefaultReason:  "ContainerdSnapshotterHealthy",
		DefaultMessage: "external containerd proxy snapshotter sockets responsive",
		ProblemReason:  "ContainerdSnapshotterWedgedDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchContainerEphemeralBloat: {
		Type:           nodecond.ContainerEphemeralBloat,
		DefaultReason:  "ContainerEphemeralNormal",
		DefaultMessage: "container logs and writable layers within ephemeral storage thresholds",
		ProblemReason:  "ContainerEphemeralBloatDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchSystemSliceOOMPressure: {
		Type:           nodecond.SystemSliceOOMPressure,
		DefaultReason:  "SystemSliceMemoryHealthy",
		DefaultMessage: "system.slice k0s/kubelet/containerd units free of OOM kills and sustained high memory pressure",
		ProblemReason:  "SystemSliceOOMPressureDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchRDMAFabricDegraded: {
		Type:           nodecond.RDMAFabricDegraded,
		DefaultReason:  "RDMAFabricHealthy",
		DefaultMessage: "InfiniBand/RDMA HCA ports active with no sustained link or error degradation",
		ProblemReason:  "RDMAFabricDegradedDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchGPUFabricDegraded: {
		Type:           nodecond.GPUFabricDegraded,
		DefaultReason:  "GPUFabricHealthy",
		DefaultMessage: "GPU fabric manager service and GPU thermals within normal bounds",
		ProblemReason:  "GPUFabricDegradedDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- wave-13A self-healing wave ---
	LatchStorageFabricDegraded: {
		Type:           nodecond.StorageFabricDegraded,
		DefaultReason:  "StorageFabricHealthy",
		DefaultMessage: "iSCSI and NVMe-oF storage fabric sessions healthy",
		ProblemReason:  "StorageFabricDegradedDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchRAIDArrayDegraded: {
		Type:           nodecond.RAIDArrayDegraded,
		DefaultReason:  "RAIDArraysHealthy",
		DefaultMessage: "software RAID arrays healthy (/proc/mdstat)",
		ProblemReason:  "RAIDArrayDegradedDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchCgroupFrozenWedge: {
		Type:           nodecond.CgroupFrozenWedge,
		DefaultReason:  "CgroupFreezeNormal",
		DefaultMessage: "no Running pod cgroup unexpectedly frozen",
		ProblemReason:  "CgroupFrozenWedgeDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchPodCgroupPidsPressure: {
		Type:           nodecond.PodCgroupPidsPressure,
		DefaultReason:  "PodCgroupPidsNormal",
		DefaultMessage: "pod cgroup pids utilization below 90% of pids.max",
		ProblemReason:  "PodCgroupPidsPressureDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- wave-14A self-healing wave ---
	LatchKernelModulesMissing: {
		Type:           nodecond.KernelModulesMissing,
		DefaultReason:  "KernelModulesPresent",
		DefaultMessage: "kernel modules.dep present for running kernel",
		ProblemReason:  "KernelModulesMissingDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchNodeRebootRequired: {
		Type:           nodecond.NodeRebootRequired,
		DefaultReason:  "NodeRebootNotRequired",
		DefaultMessage: "no aged /var/run/reboot-required marker",
		ProblemReason:  "NodeRebootRequiredDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchSwapThrashing: {
		Type:           nodecond.SwapThrashing,
		DefaultReason:  "SwapActivityNormal",
		DefaultMessage: "swap paging rate and usage within healthy bounds",
		ProblemReason:  "SwapThrashingDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchWorkloadIdentityProxyDegraded: {
		Type:           nodecond.WorkloadIdentityProxyDegraded,
		DefaultReason:  "WorkloadIdentityProxyHealthy",
		DefaultMessage: "local workload identity metadata proxy responsive",
		ProblemReason:  "WorkloadIdentityProxyDegradedDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- wave-15 self-healing wave ---
	LatchDaemonFDPressure: {
		Type:           nodecond.CondDaemonFDPressure,
		DefaultReason:  "DaemonFDHealthy",
		DefaultMessage: "watched daemon open-FD ratios below 85% and containerd meta.db healthy",
		ProblemReason:  "DaemonFDPressureDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- wave-16 / P0-2 self-healing wave ---
	LatchNetworkMountStale: {
		Type:           CondNetworkMountStale,
		DefaultReason:  "NetworkMountsNotStale",
		DefaultMessage: "no probed network or FUSE mounts returning ESTALE/ENOTCONN",
		ProblemReason:  "NetworkMountStaleDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- Wave 5 self-healing guards ---
	LatchKubeletCheckpointMismatch: {
		Type:           CondKubeletCheckpointMismatch,
		DefaultReason:  "KubeletCheckpointValid",
		DefaultMessage: "kubelet cpu_manager_state and memory_manager_state match host hardware",
		ProblemReason:  "KubeletCheckpointMismatchDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	LatchCNIDataplaneConflict: {
		Type:           CondCNIDataplaneConflict,
		DefaultReason:  "CNIDataplaneClean",
		DefaultMessage: "no conflicting orphan kube-proxy iptables, nftables, or IPVS state alongside Cilium KPR",
		ProblemReason:  "CNIDataplaneConflictDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- Wave 6 self-healing guards ---
	LatchXFSFragmentationPressure: {
		Type:           CondXFSFragmentationPressure,
		DefaultReason:  "XFSFragmentationNormal",
		DefaultMessage: "XFS mounts have sufficient contiguous free-space extents",
		ProblemReason:  "XFSFragmentationPressureDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
	// --- Phase 3 self-healing guards ---
	LatchGPURowRemapPending: {
		Type:           nodecond.GPURowRemapPending,
		DefaultReason:  "GPURowRemapHealthy",
		DefaultMessage: "no NVIDIA GPU ECC row-remap pending reboot",
		ProblemReason:  "GPURowRemapPendingDetected",
		AutoEnterEvent: true,
		AutoExitEvent:  true,
	},
}
