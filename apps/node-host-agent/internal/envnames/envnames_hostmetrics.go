// envnames_hostmetrics.go — the hostmetrics subsystem's env
// contract: the collector's procfs/sysfs/k0s path knobs and the
// latch-ticker cadence. EnvTextfileInterval (the standalone
// textfile writer cadence) lives in envnames.go — cmd/agent reads
// it, not the collector.
package envnames

const (
	EnvLatchInterval            = "NODE_HOST_AGENT_LATCH_INTERVAL"
	EnvPsiFile                  = "NODE_HOST_AGENT_PSI_FILE"
	EnvSysClassNet              = "NODE_HOST_AGENT_SYS_CLASS_NET"
	EnvArpTableFile             = "NODE_HOST_AGENT_ARP_TABLE_FILE"
	EnvHostRouteFile            = "NODE_HOST_AGENT_HOST_ROUTE_FILE"
	EnvConntrackStatFile        = "NODE_HOST_AGENT_CONNTRACK_STAT_FILE"
	EnvClocksourceCurrentFile   = "NODE_HOST_AGENT_CLOCKSOURCE_CURRENT_FILE"
	EnvClocksourceAvailableFile = "NODE_HOST_AGENT_CLOCKSOURCE_AVAILABLE_FILE"
	EnvCgroupMemUnits           = "NODE_HOST_AGENT_CGROUP_MEM_UNITS"
	EnvFilesystemTargets        = "NODE_HOST_AGENT_FILESYSTEM_TARGETS"
	EnvKeyUsersFile             = "NODE_HOST_AGENT_KEY_USERS_FILE"
	EnvK0sUnit                  = "NODE_HOST_AGENT_K0S_UNIT"
	EnvK0sConfig                = "NODE_HOST_AGENT_K0S_CONFIG"
	EnvK0sExpectedKcmArgs       = "NODE_HOST_AGENT_K0S_EXPECTED_KCM_ARGS"
	EnvNebulaIface              = "NODE_HOST_AGENT_NEBULA_IFACE"
	EnvNebulaCert               = "NODE_HOST_AGENT_NEBULA_CERT"
	EnvWatchdogLogFile          = "NODE_HOST_AGENT_WATCHDOG_LOG_FILE"
	EnvCPUDeliveredInterval     = "NODE_HOST_AGENT_CPU_DELIVERED_INTERVAL"
	EnvLocalPVScanInterval      = "NODE_HOST_AGENT_LOCALPV_SCAN_INTERVAL"

	// Neighbor-table self-heal ceilings (kernelfail neighbor.go): the
	// gc_thresh{1,2,3} triplet doubles per 30m spend up to these caps.
	EnvNeighGCThresh1Ceiling = "NODE_HOST_AGENT_NEIGH_GC_THRESH1_CEILING"
	EnvNeighGCThresh2Ceiling = "NODE_HOST_AGENT_NEIGH_GC_THRESH2_CEILING"
	EnvNeighGCThresh3Ceiling = "NODE_HOST_AGENT_NEIGH_GC_THRESH3_CEILING"
	// Physical-NIC flap thresholds (kernelfail nic_health.go):
	// carrier_changes delta per 5m window, NETDEV WATCHDOG TX
	// timeouts per 10m, and the rx_crc+rx_frame delta required in
	// EACH of two consecutive 5m windows.
	EnvNICCarrierFlapThreshold = "NODE_HOST_AGENT_NIC_CARRIER_FLAP_THRESHOLD"
	EnvNICTxTimeoutThreshold   = "NODE_HOST_AGENT_NIC_TX_TIMEOUT_THRESHOLD"
	EnvNICCRErrorThreshold     = "NODE_HOST_AGENT_NIC_CRC_ERROR_THRESHOLD"

	// P0.4 neighbor-table pressure (kernelfail neighbor.go wave-2):
	// the flush guard that evicts nud-failed/stale entries and latches
	// NeighborTablePressure when the table stays pinned past the
	// sysctl ceiling.
	EnvNeighborFlushGuardEnabled   = "NODE_HOST_AGENT_NEIGHBOR_FLUSH_GUARD_ENABLED"
	EnvNeighborFlushEvictStale     = "NODE_HOST_AGENT_NEIGHBOR_FLUSH_EVICT_STALE"
	EnvNeighborFlushEvictNudFailed = "NODE_HOST_AGENT_NEIGHBOR_FLUSH_EVICT_NUD_FAILED"
	EnvNeighborFlushEvictReachable = "NODE_HOST_AGENT_NEIGHBOR_FLUSH_EVICT_REACHABLE"
	EnvNeighborFlushCooldownMin    = "NODE_HOST_AGENT_NEIGHBOR_FLUSH_COOLDOWN_MIN"
	EnvNeighborFlushArpCeiling     = "NODE_HOST_AGENT_NEIGHBOR_FLUSH_ARP_CEILING"
	EnvNeighborFlushNdiscCeiling   = "NODE_HOST_AGENT_NEIGHBOR_FLUSH_NDISC_CEILING"
	EnvNeighborFlushTableFulls     = "NODE_HOST_AGENT_NEIGHBOR_FLUSH_TABLE_FULLS"

	// P2.12 GPU PCIe census (kernelfail gpu_pcie.go): the operator-
	// declared NVIDIA device total the pcie-loss verdict compares
	// against (0 = learn-from-hardware baseline only). The mode
	// knob itself is EnvGPUGuardMode in envnames_workerhygiene.go —
	// one env contract shared by both subsystems.
	EnvGPUExpectedCount = "NODE_HOST_AGENT_GPU_EXPECTED_COUNT"

	// Wave-3 #10: kernel eBPF prog/map resource leak latch ceilings.
	EnvEBPFProgsMax = "NODE_HOST_AGENT_EBPF_PROGS_MAX"
	EnvEBPFMapsMax  = "NODE_HOST_AGENT_EBPF_MAPS_MAX"

	// Wave-4 #9: host kernel drift (THP + rp_filter) auto-heal gate.
	// The THP target knobs themselves (EnvTHPEnabled, EnvTHPDefrag)
	// live in envnames_hostconfig.go — one env contract shared by
	// both subsystems.
	EnvKernelDriftHeal = "NODE_HOST_AGENT_KERNEL_DRIFT_HEAL"

	// Wave-9 #16A: CPU thermal throttling / frequency-pinning guard.
	EnvCPUThermalThrottleWindow = "NODE_HOST_AGENT_CPU_THERMAL_THROTTLE_WINDOW"
	EnvCPUThermalFreqMinRatio   = "NODE_HOST_AGENT_CPU_THERMAL_FREQ_MIN_RATIO"

	// Wave-9 #16B: Proactive memory fragmentation compaction guard and
	// netstack drop-pressure surge thresholds.
	EnvProactiveMemoryCompact   = "NODE_HOST_AGENT_PROACTIVE_MEMORY_COMPACT"
	EnvNetstackListenDropsSurge = "NODE_HOST_AGENT_NETSTACK_LISTEN_DROPS_SURGE"
	EnvNetstackSynRetransSurge  = "NODE_HOST_AGENT_NETSTACK_SYN_RETRANS_SURGE"

	// Wave-14A: /var/run/reboot-required max age before LatchNodeRebootRequired arms.
	EnvRebootRequiredMaxAge = "NODE_HOST_AGENT_REBOOT_REQUIRED_MAX_AGE"

	// Wave-15 guards: P0-2 kubelet config posture, P1-3 orphan RBD + dm-multipath,
	// P1-4 conntrack hashsize ratio (+ opt-in grow) & IPVS conn_reuse_mode.
	EnvKubeletPostureEnabled         = "NODE_HOST_AGENT_KUBELET_POSTURE_ENABLED"
	EnvOrphanRBDEnabled              = "NODE_HOST_AGENT_ORPHAN_RBD_ENABLED"
	EnvOrphanRBDMinAge               = "NODE_HOST_AGENT_ORPHAN_RBD_MIN_AGE"
	EnvMultipathGuardEnabled         = "NODE_HOST_AGENT_MULTIPATH_GUARD_ENABLED"
	EnvConntrackHashsizeGuardEnabled = "NODE_HOST_AGENT_CONNTRACK_HASHSIZE_GUARD_ENABLED"
	EnvConntrackHashsizeGrowEnabled  = "NODE_HOST_AGENT_CONNTRACK_HASHSIZE_GROW_ENABLED"
	EnvIPVSConnReuseGuardEnabled     = "NODE_HOST_AGENT_IPVS_CONN_REUSE_GUARD_ENABLED"

	// P16 optional comma-separated allowlist for out-of-tree (O)/(E) kernel modules
	// in /proc/modules (strictly observe-only).
	EnvKernelModuleAllowlist = "NODE_HOST_AGENT_KERNEL_MODULE_ALLOWLIST"

	// W17-P2-1 raise-only floor for vm.max_map_count in hostmetrics kernel_drift guard.
	EnvVMMaxMapCountFloor = "NODE_HOST_AGENT_VM_MAX_MAP_COUNT_FLOOR"
)
