// conditions_waves.go — Wave-4+ latch → NodeCondition definitions
// merged into CondDefs in conditions.go.
package latchdefs

var waveCondDefs = map[string]CondDef{
	// --- wave-4 self-healing wave ---
	LatchWorkerKubeletCertExpiring: {
		Type:           "WorkerKubeletCertExpiring",
		DefaultReason:  "WorkerKubeletCertValid",
		DefaultMessage: "worker kubelet serving certificate valid beyond expiry horizon and matches :10250",
		ProblemReason:  "WorkerKubeletCertExpiringDetected",
	},
	LatchHostKernelDrift: {
		Type:           "HostKernelDrift",
		DefaultReason:  "HostKernelNormal",
		DefaultMessage: "transparent hugepages and rp_filter sysctls match target kernel posture",
		ProblemReason:  "HostKernelDriftDetected",
	},
	LatchSystemdOOMDKill: {
		Type:           "SystemdOOMDKill",
		DefaultReason:  "SystemdOOMDHealthy",
		DefaultMessage: "no recent systemd-oomd pod or k0s slice kills",
		ProblemReason:  "SystemdOOMDKillDetected",
	},
	LatchNetworkMountHung: {
		Type:           "NetworkMountHung",
		DefaultReason:  "NetworkMountsHealthy",
		DefaultMessage: "all probed network and FUSE mounts responsive",
		ProblemReason:  "NetworkMountHungDetected",
	},
	LatchNodeLocalDNSNoTrackDrift: {
		Type:           "NodeLocalDNSNoTrackDrift",
		DefaultReason:  "NodeLocalDNSNoTrackOk",
		DefaultMessage: "NodeLocalDNS raw NOTRACK iptables rules present on 169.254.20.10:53",
		ProblemReason:  "NodeLocalDNSNoTrackDriftDetected",
	},
	// --- wave-5 self-healing wave ---
	LatchK8s135ReadinessDrift: {
		Type:           "K8s135ReadinessDrift",
		DefaultReason:  "K8s135ReadinessOk",
		DefaultMessage: "cgroup v2 and kubelet/k0s configuration ready for Kubernetes 1.35+",
		ProblemReason:  "K8s135ReadinessDriftDetected",
	},
	LatchKMSv2Unhealthy: {
		Type:           "KMSv2Unhealthy",
		DefaultReason:  "KMSv2Healthy",
		DefaultMessage: "KMSv2 encryption provider socket and /healthz/kms-provider-* probes healthy",
		ProblemReason:  "KMSv2UnhealthyDetected",
	},
	// --- wave-7 self-healing wave ---
	LatchCgroupMemoryHighThrottle: {
		Type:           "CgroupMemoryHighThrottle",
		DefaultReason:  "CgroupMemoryHighNormal",
		DefaultMessage: "no pod cgroup silently throttling on memory.high without OOMKill",
		ProblemReason:  "CgroupMemoryHighThrottleDetected",
	},
	// --- wave-8 self-healing wave ---
	LatchCSIStaleGlobalMount: {
		Type:           "CSIStaleGlobalMount",
		DefaultReason:  "CSIGlobalMountsHealthy",
		DefaultMessage: "all mounted CSI globalmounts referenced by active pods or containerd tasks",
		ProblemReason:  "CSIStaleGlobalMountDetected",
	},
	// --- wave-9 self-healing wave ---
	LatchCPUThermalThrottled: {
		Type:           "CPUThermalThrottled",
		DefaultReason:  "CPUThermalNormal",
		DefaultMessage: "CPU frequency and thermal throttling within normal bounds",
		ProblemReason:  "CPUThermalThrottledDetected",
	},
	LatchNetstackDropPressure: {
		Type:           "NetstackDropPressure",
		DefaultReason:  "NetstackDropsNormal",
		DefaultMessage: "kernel TCP ListenDrops, ListenOverflows, and SynRetrans rates within normal bounds",
		ProblemReason:  "NetstackDropPressureDetected",
	},
	// --- wave-10 self-healing wave ---
	LatchCNIInterfaceReclaimed: {
		Type:           "CNIInterfaceReclaimed",
		DefaultReason:  "CNIInterfacesHealthy",
		DefaultMessage: "cilium_host/cilium_net carrier and addresses intact",
		ProblemReason:  "CNIInterfaceReclaimedDetected",
	},
	LatchStorageThinPoolPressure: {
		Type:           "StorageThinPoolPressure",
		DefaultReason:  "StorageThinPoolHealthy",
		DefaultMessage: "LVM thin-pools and ZFS pools below pressure thresholds",
		ProblemReason:  "StorageThinPoolPressureDetected",
	},
	// --- wave-11 self-healing wave ---
	LatchGPUPCIeDegraded: {
		Type:           "GPUPCIeDegraded",
		DefaultReason:  "GPUPCIeHealthy",
		DefaultMessage: "GPU PCIe link speed and width at expected capabilities",
		ProblemReason:  "GPUPCIeDegradedDetected",
	},
	// --- wave-12 self-healing wave ---
	LatchContainerdSnapshotterWedged: {
		Type:           "ContainerdSnapshotterWedged",
		DefaultReason:  "ContainerdSnapshotterHealthy",
		DefaultMessage: "external containerd proxy snapshotter sockets responsive",
		ProblemReason:  "ContainerdSnapshotterWedgedDetected",
	},
	LatchContainerEphemeralBloat: {
		Type:           "ContainerEphemeralBloat",
		DefaultReason:  "ContainerEphemeralNormal",
		DefaultMessage: "container logs and writable layers within ephemeral storage thresholds",
		ProblemReason:  "ContainerEphemeralBloatDetected",
	},
	LatchSystemSliceOOMPressure: {
		Type:           "SystemSliceOOMPressure",
		DefaultReason:  "SystemSliceMemoryHealthy",
		DefaultMessage: "system.slice k0s/kubelet/containerd units free of OOM kills and sustained high memory pressure",
		ProblemReason:  "SystemSliceOOMPressureDetected",
	},
	LatchRDMAFabricDegraded: {
		Type:           "RDMAFabricDegraded",
		DefaultReason:  "RDMAFabricHealthy",
		DefaultMessage: "InfiniBand/RDMA HCA ports active with no sustained link or error degradation",
		ProblemReason:  "RDMAFabricDegradedDetected",
	},
	LatchGPUFabricDegraded: {
		Type:           "GPUFabricDegraded",
		DefaultReason:  "GPUFabricHealthy",
		DefaultMessage: "GPU fabric manager service and GPU thermals within normal bounds",
		ProblemReason:  "GPUFabricDegradedDetected",
	},
	// --- wave-13A self-healing wave ---
	LatchStorageFabricDegraded: {
		Type:           "StorageFabricDegraded",
		DefaultReason:  "StorageFabricHealthy",
		DefaultMessage: "iSCSI and NVMe-oF storage fabric sessions healthy",
		ProblemReason:  "StorageFabricDegradedDetected",
	},
	LatchRAIDArrayDegraded: {
		Type:           "RAIDArrayDegraded",
		DefaultReason:  "RAIDArraysHealthy",
		DefaultMessage: "software RAID arrays healthy (/proc/mdstat)",
		ProblemReason:  "RAIDArrayDegradedDetected",
	},
	LatchCgroupFrozenWedge: {
		Type:           "CgroupFrozenWedge",
		DefaultReason:  "CgroupFreezeNormal",
		DefaultMessage: "no Running pod cgroup unexpectedly frozen",
		ProblemReason:  "CgroupFrozenWedgeDetected",
	},
	LatchPodCgroupPidsPressure: {
		Type:           "PodCgroupPidsPressure",
		DefaultReason:  "PodCgroupPidsNormal",
		DefaultMessage: "pod cgroup pids utilization below 90% of pids.max",
		ProblemReason:  "PodCgroupPidsPressureDetected",
	},
	// --- wave-14A self-healing wave ---
	LatchKernelModulesMissing: {
		Type:           "KernelModulesMissing",
		DefaultReason:  "KernelModulesPresent",
		DefaultMessage: "kernel modules.dep present for running kernel",
		ProblemReason:  "KernelModulesMissingDetected",
	},
	LatchNodeRebootRequired: {
		Type:           "NodeRebootRequired",
		DefaultReason:  "NodeRebootNotRequired",
		DefaultMessage: "no aged /var/run/reboot-required marker",
		ProblemReason:  "NodeRebootRequiredDetected",
	},
	LatchSwapThrashing: {
		Type:           "SwapThrashing",
		DefaultReason:  "SwapActivityNormal",
		DefaultMessage: "swap paging rate and usage within healthy bounds",
		ProblemReason:  "SwapThrashingDetected",
	},
	LatchWorkloadIdentityProxyDegraded: {
		Type:           "WorkloadIdentityProxyDegraded",
		DefaultReason:  "WorkloadIdentityProxyHealthy",
		DefaultMessage: "local workload identity metadata proxy responsive",
		ProblemReason:  "WorkloadIdentityProxyDegradedDetected",
	},
}
