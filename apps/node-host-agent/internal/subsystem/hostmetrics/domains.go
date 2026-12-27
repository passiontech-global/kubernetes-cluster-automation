// domains.go — the ordered scrape-domain registry (workerhygiene
// check.go parity): ONE table that Describe(), Collect() and the
// node-watchdog.prom textfile writer all derive from. Table order is
// the scrape emission order — load-bearing like the check order over
// there (prometheus sorts families at Gather time, but collectAll's
// slice order and any in-process channel consumer observe this
// sequence, so preserve the historical domain order when adding rows).
//
// Adding a domain used to mean a collect_<domain>.go file PLUS one
// row in collectors() AND one row in descTable — two parallel lists
// that could silently drift apart (a described family with no
// emitter, or an emitted series the textfile writer couldn't name).
// Now a domain is ONE row here: the emit entry point plus every
// series family it can produce.
//
// The textfile-only channels (node_agent_*_utilization_ratio in
// kernelfail/pidfd.go, the steal/entropy gauges in
// kernelfail/steal_entropy.go) are deliberately NOT rows: they ride
// promfile.Builder on the latch ticker, not the
// prometheus.Collector path, so they never had a desc to register.
package hostmetrics

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
)

// scrapeCtx carries the probe results Collect computes once per
// scrape and shares across domains — psiAvg60 (the same value the
// node-overloaded latch hysteresis just acted on), the parsed nebula
// cert days (folded into BOTH the watchdog-state latch bookkeeping
// and the days-left gauge) and the per-mount statfs answers the
// filesystem + fs-bytes domains read (scrapeFSProbes — one statfs
// per mount per scrape across their overlapping target lists).
// Passing them through the entry point keeps the values per-scrape —
// a Collector field would race under concurrent Collect.
type scrapeCtx struct {
	avg60    float64
	psiOK    bool
	certDays int64
	certOK   bool
	// fs holds one answer per probed mount — the keys are the mount
	// paths of FilesystemTargets ∪ FSBytesTargets.
	fs map[string]fsProbe
	// localpv holds per-PVC dir byte sums from the background/fresh walk.
	localpv map[string]int64
	// Background-refreshed 60s walk snapshots (offloaded from /metrics Collect).
	procs          map[string]procScan
	procsOK        bool
	scopes         float64
	scopesOK       bool
	tcpCensus      netlinkx.TCPCensus
	tcpCensusOK    bool
	tcpCensusFresh bool
	inotify        inotifySnapshotData
	ebpf           ebpfSnapshotData
	memMin         memoryMinSnapshot
	epollNS        epollUserNSSnapshot
}

// SAPubHashHelp is the canonical # HELP text for node_k0s_sa_pub_fingerprint_hash,
// shared with controllerhygiene/pki so node_exporter textfiles never disagree
// (pki/help_parity_test.go pins the parity).
const SAPubHashHelp = "SHA-256 fingerprint of the k0s ServiceAccount signer public key (sa.pub)."

// FrontProxyCAHashHelp is the canonical # HELP text for
// node_k0s_front_proxy_ca_fingerprint_hash, shared with controllerhygiene/pki.
const FrontProxyCAHashHelp = "SHA-256 fingerprint of the k0s front-proxy CA certificate (front-proxy-ca.crt)."

// descMeta carries one exported series family — the desc Describe()
// serves plus the textfile writer's fqName/HELP short form (a
// Metric's Desc does not expose the name programmatically; the full
// help sentence lives on the desc's NewDesc call).
type descMeta struct {
	desc *prometheus.Desc
	name string
	help string
}

// domainEntry is one row of the scrape-domain table — a metric
// domain: the emit entry point plus the series families it can
// emit, in Describe order.
//
// emit is the common shape (the domain reads its sources and pushes
// metrics). emitCtx is for the domains that fold in the shared
// per-scrape probe results (watchdog, nebula-cert, psi, filesystem,
// fs-bytes) — exactly one of the two is set.
type domainEntry struct {
	name     string
	emit     func(*Collector, chan<- prometheus.Metric)
	emitCtx  func(*Collector, chan<- prometheus.Metric, scrapeCtx)
	families []descMeta
}

// run dispatches the domain — emitCtx rows get the scrape-shared
// probe results, plain emit rows read everything themselves.
func (d domainEntry) run(c *Collector, ch chan<- prometheus.Metric,
	sc scrapeCtx) {
	if d.emitCtx != nil {
		d.emitCtx(c, ch, sc)
		return
	}
	d.emit(c, ch)
}

// domainTable is THE scrape-domain registry — one row per metric
// domain, in emission order. Describe() flattens the families, the
// textfile writer names series through descMetaTable, Collect()
// walks run(). Domains with a scrape-side cache close over it via
// the Collector receiver — the cache stays a Collector field next
// to the collect_<domain>.go file that owns it.
var domainTable = []domainEntry{
	{name: "watchdog",
		emitCtx: (*Collector).collectWatchdog,
		families: []descMeta{
			{descWatchdog, "node_host_agent_watchdog_state",
				"node-watchdog state-* latch present (1) or previously seen and cleared (0)."},
			{descWatchdogLegacy, "node_watchdog_state",
				"Signal currently active on node-watchdog (1 = state file exists)."},
		}},
	{name: "nebula",
		emit: (*Collector).collectNebula,
		families: []descMeta{
			{descNebUp, "node_host_agent_nebula_interface_up",
				"Nebula interface operstate is up (emitted only when the interface exists)."},
			{descNebRoute, "node_host_agent_nebula_route_present",
				"A host route via the Nebula interface exists (emitted only when the interface exists)."},
		}},
	{name: "nebula-cert",
		emitCtx: (*Collector).collectNebulaCert,
		families: []descMeta{
			{descNebCertDays, "node_host_agent_nebula_cert_days_left",
				"Days until the nebula host certificate notAfter (emitted only when the cert parses)."},
		}},
	{name: "k0s-drift",
		emit: (*Collector).collectK0sDrift,
		families: []descMeta{
			{descK0sDrift, "node_k0s_config_drift",
				"/etc/k0s/k0s.yaml drifted vs expected config (1=drift)."},
		}},
	{name: "psi",
		emitCtx: (*Collector).collectPSI,
		families: []descMeta{
			{descPSI, "node_watchdog_psi_cpu_some_avg60",
				"PSI cpu some avg60 — share of time runnable tasks stalled (runner's overload signal)."},
		}},
	{name: "cpu-delivered",
		emit: (*Collector).collectCPUDelivered,
		families: []descMeta{
			{descCPURatio, "node_cpu_delivered_ratio",
				"Share of 1 vCPU actually delivered by the hypervisor — busy-loop probe (~0.3 cpu-s, 1.0 = no steal)."},
			{descCPUWall, "node_cpu_delivered_probe_wall_seconds",
				"Wall-clock the cpu-delivered probe ran — abnormal growth = the probe itself stalled."},
		}},
	{name: "fail2ban",
		emit: (*Collector).collectFail2ban,
		families: []descMeta{
			{descF2B, "node_fail2ban_banned_ips",
				"Currently banned IPs per fail2ban jail (emitted only when the banned file exists)."},
		}},
	{name: "egress-relay",
		emit: (*Collector).collectEgressRelay,
		families: []descMeta{
			{descEgressRelay, "node_overlay_egress_relay_active",
				"Egress target currently routed via the overlay relay (1) or direct underlay (0)."},
			{descEgressRelayLegacy, "node_watchdog_egress_relay",
				"Egress target currently routed via overlay relay (1) or direct (0)."},
		}},
	{name: "clock",
		emit: (*Collector).collectClock,
		families: []descMeta{
			{descClockUnsync, "node_host_agent_clock_unsynchronized",
				"Kernel clock reports STA_UNSYNC via adjtimex (1 = not synchronized)."},
			{descClockEstErr, "node_host_agent_clock_estimated_error_seconds",
				"adjtimex Timex.Esterror exported as seconds."},
		}},
	{name: "clocksource",
		emit: (*Collector).collectClocksource,
		families: []descMeta{
			{descClocksourceNonTSC, "node_host_agent_clocksource_non_tsc",
				"Kernel clocksource drifted off a fast vDSO-capable clock (current not tsc/kvm-clock despite one available, or hpet/acpi_pm/jiffies active)."},
		}},
	{name: "conntrack",
		emit: (*Collector).collectConntrack,
		families: []descMeta{
			{descCtEntries, "node_host_agent_conntrack_entries",
				"nf_conntrack_count — conntrack table entries currently tracked."},
			{descCtLimit, "node_host_agent_conntrack_limit",
				"nf_conntrack_max — conntrack table capacity."},
			{descCtRatio, "node_host_agent_conntrack_used_ratio",
				"Conntrack table fill ratio (entries/limit)."},
			{descCtInsertFail, "node_host_agent_conntrack_insert_failed_total",
				"insert_failed column sum over all CPU rows of nf_conntrack stats."},
			{descCtDrops, "node_host_agent_conntrack_drops_total",
				"drop column sum over all CPU rows of nf_conntrack stats."},
			{descCtStatInsertFail, "node_nf_conntrack_stat_insert_failed_total",
				"insert_failed column sum (node_exporter nf_conntrack naming)."},
			{descCtStatDrop, "node_nf_conntrack_stat_drop_total",
				"drop + early_drop column sums (node_exporter nf_conntrack naming)."},
			{descCtSearchRestarts, "node_host_agent_conntrack_search_restarts_total",
				"search_restart column sum over all CPU rows of nf_conntrack stats."},
			{descCtInvalid, "node_host_agent_conntrack_invalid_total",
				"invalid column sum over all CPU rows of nf_conntrack stats."},
			{descCtBuckets, "node_host_agent_conntrack_buckets",
				"nf_conntrack hash table bucket count (hashsize)."},
			{descCtMaxToBucketsRatio, "node_host_agent_conntrack_max_to_buckets_ratio",
				"Ratio of nf_conntrack_max to hashsize buckets."},
			{descCtHashsizeDrift, "node_host_agent_conntrack_hashsize_drift",
				"1 when nf_conntrack_max / buckets exceeds 8; 0 otherwise."},
			{descIPVSConnReuseRisk, "node_host_agent_ipvs_conn_reuse_risk",
				"Active IPVS conn_reuse_mode posture risk (1 = risky)."},
		}},
	{name: "filesystem",
		emitCtx: (*Collector).collectFilesystem,
		families: []descMeta{
			{descFSInodesTotal, "node_host_agent_filesystem_inodes_total",
				"Total inodes on the probed mount (statfs Files)."},
			{descFSInodesFree, "node_host_agent_filesystem_inodes_free",
				"Free inodes on the probed mount (statfs Ffree)."},
			{descFSInodesRatio, "node_host_agent_filesystem_inodes_used_ratio",
				"Used-inode share of the probed mount."},
			{descFSProbeStalled, "node_host_agent_filesystem_probe_stalled",
				"statfs probe of this mount exceeded the deadline (1 = hung mount)."},
			{descFSReadonly, "node_host_agent_filesystem_readonly",
				"Probed mount reports ST_RDONLY via statfs (1 = filesystem remounted read-only)."},
		}},
	{name: "filefd",
		emit: (*Collector).collectFileFD,
		families: []descMeta{
			{descFileFDAlloc, "node_host_agent_filefd_allocated",
				"file-nr field 0 — file handles currently allocated."},
			{descFileFDMax, "node_host_agent_filefd_maximum",
				"file-nr field 2 — file handle limit."},
			{descFileFDRatio, "node_host_agent_filefd_used_ratio",
				"file-nr allocated/maximum."},
			{descMountinfoEntries, "node_host_agent_mountinfo_entries_count",
				"Line count of /proc/1/mountinfo — host mount table entries."},
			{descAIOAllocated, "node_host_agent_aio_allocated",
				"aio-nr — AIO requests currently in flight."},
			{descAIOMaximum, "node_host_agent_aio_maximum",
				"aio-max-nr — AIO table limit."},
			{descAIORatio, "node_host_agent_aio_used_ratio",
				"aio-nr / aio-max-nr."},
			{descMaxUserNS, "node_host_agent_max_user_namespaces",
				"user.max_user_namespaces — userns creation ceiling."},
		}},
	{name: "sockstat",
		emitCtx: (*Collector).collectSockstat,
		families: []descMeta{
			{descSockTCPInuse, "node_host_agent_sockstat_tcp_inuse",
				"sockstat TCP inuse — TCP sockets in use."},
			{descSockTCPOrphan, "node_host_agent_sockstat_tcp_orphan",
				"sockstat TCP orphan — orphaned TCP connections."},
			{descSockTCPTW, "node_host_agent_sockstat_tcp_tw",
				"sockstat TCP tw — TCP sockets in TIME_WAIT."},
			{descSockUsed, "node_host_agent_sockstat_sockets_used",
				"sockstat 'sockets: used' — total sockets in use."},
			{descSockTCPCW, "node_host_agent_sockstat_tcp_close_wait",
				"sockstat TCP close_wait."},
			{descEphemeralPortSat, "node_sockstat_ephemeral_port_saturation_ratio",
				"sockstat TCP inuse+tw over the ip_local_port_range width."},
			{descTCPCloseWaitSocks, "node_tcp_close_wait_sockets",
				"Sockets in TCP_CLOSE_WAIT across /proc/1/net/tcp{,6}."},
			{descTCPPerTupleMax, "node_host_agent_tcp_per_tuple_max_sockets",
				"Max sockets to one (dstIP,dstPort) — tuple hot-spot."},
			{descTCPPerTupleHot, "node_host_agent_tcp_per_tuple_sockets",
				"Sockets per hot (dstIP,dstPort) endpoint past the 40k threshold (bounded series)."},
			{descSockTCPState, "node_host_agent_sockstat_tcp_state_sockets",
				"TCP sockets per kernel state from the NETLINK_SOCK_DIAG dump."},
		}},
	{name: "pki-certs",
		emit: (*Collector).collectPKICerts,
		families: []descMeta{
			{descPKIDays, "node_host_agent_pki_cert_days_left",
				"Days until the earliest notAfter of the on-disk PKI cert at this path."},
			{descSAPubHash, "node_k0s_sa_pub_fingerprint_hash", SAPubHashHelp},
			{descFrontProxyCAHash, "node_k0s_front_proxy_ca_fingerprint_hash", FrontProxyCAHashHelp},
		}},
	{name: "inotify",
		emitCtx: (*Collector).collectInotify,
		families: []descMeta{
			{descInotifyInst, "node_host_agent_inotify_instances_used_ratio",
				"inotify fds in use / max_user_instances."},
			{descInotifyWatches, "node_host_agent_inotify_watches_used_ratio",
				"inotify watches in use / max_user_watches."},
		}},
	{name: "zombies",
		emitCtx: (*Collector).collectZombies,
		families: []descMeta{
			{descZombies, "node_host_agent_processes_zombie_count",
				"Processes in state Z under the host proc root."},
			{descDState, "node_host_agent_dstate_processes",
				"Processes in state D (uninterruptible sleep) under the host proc root."},
		}},
	{name: "cgroup-pids",
		emit: (*Collector).collectCgroupPids,
		families: []descMeta{
			{descCgroupPids, "node_host_agent_cgroup_pids_used_ratio",
				"pids.current / pids.max of the slice."},
		}},
	{name: "mtu-drift",
		emit: (*Collector).collectMTUDrift,
		families: []descMeta{
			{descMTUDrift, "node_host_agent_mtu_drift",
				"cilium datapath MTU exceeds the nebula overlay MTU (1 = drift)."},
		}},
	{name: "memory-io",
		emit: (*Collector).collectMemoryIO,
		families: []descMeta{
			{descPSIMemSome, "node_host_agent_psi_memory_some_avg60",
				"PSI memory some avg60 — share of time any task stalled on memory reclaim."},
			{descPSIMemFull, "node_host_agent_psi_memory_full_avg60",
				"PSI memory full avg60 — share of time all tasks stalled on memory reclaim."},
			{descPSIIOSome, "node_host_agent_psi_io_some_avg60",
				"PSI io some avg60 — share of time any task stalled on block IO."},
			{descPSIIOFull, "node_host_agent_psi_io_full_avg60",
				"PSI io full avg60 — share of time all tasks stalled on block IO."},
			{descPSWPIn, "node_host_agent_vmstat_pswpin_total",
				"/proc/vmstat pswpin — cumulative pages swapped in."},
			{descPSWPOut, "node_host_agent_vmstat_pswpout_total",
				"/proc/vmstat pswpout — cumulative pages swapped out."},
		}},
	{name: "systemd-scopes",
		emitCtx: (*Collector).collectSystemdScopes,
		families: []descMeta{
			{descSystemdScopes, "node_host_agent_systemd_scopes_count",
				"cri-containerd-*.scope dirs under the kubepods cgroup slice."},
		}},
	{name: "arp",
		emit: (*Collector).collectARP,
		families: []descMeta{
			{descARPEntries, "node_host_agent_arp_entries",
				"Entries in the ARP neighbour table."},
		}},
	{name: "cgroup-mem-events",
		emit: (*Collector).collectCgroupMemEvents,
		families: []descMeta{
			{descCgMemHigh, "node_host_agent_cgroup_memory_high_events_total",
				"memory.events high of the unit — direct-reclaim throttling."},
			{descCgMemOOMKill, "node_host_agent_cgroup_memory_oom_kill_events_total",
				"memory.events oom_kill of the unit."},
			{descCgMemOOMGroupKill, "node_host_agent_cgroup_memory_oom_group_kill_events_total",
				"memory.events oom_group_kill of the unit — whole-cgroup OOM kills."},
		}},
	{name: "kernel-keys",
		emit: (*Collector).collectKernelKeys,
		families: []descMeta{
			{descKernelKeys, "node_host_agent_kernel_keys_used_ratio",
				"Highest per-UID keyring fill ratio from /proc/key-users."},
		}},
	{name: "localpv",
		emitCtx: (*Collector).collectLocalPVUsage,
		families: []descMeta{
			{descLocalPVDirBytes, "node_host_agent_localpv_dir_bytes",
				"Bytes under the OpenEBS LocalPV pvc-* volume dir."},
		}},
	{name: "netstat-snmp",
		emit: (*Collector).collectNetstatSNMP,
		families: []descMeta{
			{descNetstatListenOverflows, "node_host_agent_netstat_tcp_listen_overflows_total",
				"TcpExt ListenOverflows — SYNs dropped on a full accept queue."},
			{descNetstatListenDrops, "node_host_agent_netstat_tcp_listen_drops_total",
				"TcpExt ListenDrops — connections dropped from a full listen backlog."},
			{descNetstatSynRetrans, "node_host_agent_netstat_tcp_syn_retrans_total",
				"TcpExt TCPSynRetrans — retransmitted SYNs."},
			{descNetstatTCPTimeouts, "node_host_agent_netstat_tcp_timeouts_total",
				"TcpExt TCPTimeouts — connections that timed out."},
			{descNetstatTWOverflow, "node_host_agent_netstat_tcp_tw_overflow_total",
				"TcpExt TCPTimeWaitOverflow — TIME_WAIT dropped past tcp_max_tw_buckets."},
			{descSNMPReasmFails, "node_host_agent_snmp_ip_reasm_fails_total",
				"Ip ReasmFails — IP fragment reassembly failures."},
			{descSNMPRcvbufErrors, "node_host_agent_snmp_udp_rcvbuf_errors_total",
				"Udp RcvbufErrors — UDP datagrams dropped on a full receive buffer."},
		}},
	{name: "daemon-fd",
		emitCtx: (*Collector).collectDaemonFD,
		families: []descMeta{
			{descDaemonFDRatio, "node_host_agent_daemon_fd_used_ratio",
				"Open fds / RLIMIT_NOFILE(soft) of the worst-off matching process per daemon."},
		}},
	{name: "containerd-metadb",
		emit: (*Collector).collectContainerdMetaDB,
		families: []descMeta{
			{descContainerdMetaDB, "node_host_agent_containerd_metadb_bytes",
				"Size of the containerd bbolt metadata db."},
		}},
	{name: "k0scontroller-children",
		emit: (*Collector).collectK0sChildrenRSS,
		families: []descMeta{
			{descK0sChildrenRSS, "node_host_agent_k0scontroller_children_rss_bytes",
				"RSS bytes per child process of k0scontroller.service."},
		}},
	{name: "fs-bytes",
		emitCtx: (*Collector).collectFSBytes,
		families: []descMeta{
			{descFSBytesRatio, "node_host_agent_filesystem_bytes_used_ratio",
				"Used-block share of the probed mount (1 - Bavail/Blocks via statfs)."},
		}},
	{name: "ebpf",
		emitCtx: (*Collector).collectEBPF,
		families: []descMeta{
			{descEBPFProgs, "node_host_agent_ebpf_programs_count",
				"Unique eBPF prog_id referenced by proc fdinfo plus bpffs pins."},
			{descEBPFMaps, "node_host_agent_ebpf_maps_count",
				"Unique eBPF map_id referenced by proc fdinfo plus bpffs pins."},
			{descEBPFJITAllocBytes, "node_host_agent_ebpf_jit_alloc_bytes",
				"Sum of bpf_jit_alloc_exec bytes from /proc/vmallocinfo."},
			{descEBPFJITLimitBytes, "node_host_agent_ebpf_jit_limit_bytes",
				"Kernel net.core.bpf_jit_limit sysctl ceiling in bytes."},
		}},
	{name: "k8s135-readiness",
		emit: (*Collector).collectK8s135Readiness,
		families: []descMeta{
			{descK8s135ReadinessDrift, "node_host_agent_k8s135_readiness_drift",
				"Kubernetes 1.35+ upgrade readiness drift finding (1 = drift)."},
		}},
	{name: "thermal",
		emit: (*Collector).collectThermal,
		families: []descMeta{
			{descCPUAvgFreqRatio, "node_host_agent_cpu_freq_ratio",
				"Average scaling_cur_freq / cpuinfo_max_freq across online CPUs."},
			{descCPUMinFreqRatio, "node_host_agent_cpu_min_freq_ratio",
				"Minimum scaling_cur_freq / cpuinfo_max_freq across online CPUs."},
			{descCPUThermalThrottleEvents, "node_host_agent_cpu_thermal_throttle_events_total",
				"Sum of sysfs thermal_throttle/*_throttle_count across CPUs."},
		}},
	{name: "storage-thinpool",
		emit: (*Collector).collectThinPool,
		families: []descMeta{
			{descThinPoolDataPercent, "node_host_agent_storage_thinpool_data_percent",
				"LVM thin-pool data utilization percentage (0-100)."},
			{descThinPoolMetadataPercent, "node_host_agent_storage_thinpool_metadata_percent",
				"LVM thin-pool metadata utilization percentage (0-100)."},
			{descZFSPoolCapacityPercent, "node_host_agent_zfs_pool_capacity_percent",
				"ZFS zpool capacity utilization percentage (0-100)."},
		}},
	{name: "kubelet-posture",
		emit: (*Collector).collectKubeletPosture,
		families: []descMeta{
			{descKubeletPostureDrift, "node_host_agent_kubelet_config_posture_drift",
				"Kubelet config posture risk finding (1 = drift; omitted when clean or config absent)."},
		}},
	{name: "storage-rbd",
		emit: (*Collector).collectOrphanRBD,
		families: []descMeta{
			{descOrphanRBDDevices, "node_host_agent_orphan_rbd_devices",
				"Mapped /sys/bus/rbd/devices/* entries unmounted and unreferenced >=30m."},
		}},
	{name: "storage-csi",
		emit: (*Collector).collectReadonlyCSIVolumes,
		families: []descMeta{
			{descCSIVolumeReadonly, "node_host_agent_csi_volume_readonly",
				"Isolated CSI PVC mount observed read-only for >=2 consecutive cycles while host rootfs and kubelet dir remain rw."},
		}},
	{name: "storage-xfs",
		emit: (*Collector).collectXFSFragmentation,
		families: []descMeta{
			{descXFSFragRatio, "node_host_agent_xfs_free_fragmentation_ratio",
				"Fraction of XFS free blocks in extent buckets <8 blocks when >=85% fragmented and <35% free across 2 consecutive 30m samples."},
		}},
	{name: "system-daemon-cpu",
		emit: (*Collector).collectSystemDaemonCPU,
		families: []descMeta{
			{descSystemDaemonCPURatio, "node_agent_system_daemon_cpu_ratio",
				"CPU utilization ratio in cores (1.0 = 100% of 1 CPU core) for key node system daemons computed in background refresh."},
		}},
	{name: "daemon-oom-writeback",
		emitCtx: (*Collector).collectDaemonOOMWriteback,
		families: []descMeta{
			{descDaemonOOMScoreAdj, "node_host_agent_daemon_oom_score_adj",
				"Worst (highest) /proc/<pid>/oom_score_adj observed for critical node daemons."},
			{descMeminfoDirtyBytes, "node_host_agent_meminfo_dirty_bytes",
				"Kernel dirty page-cache bytes from /proc/meminfo (Dirty)."},
			{descMeminfoWritebackBytes, "node_host_agent_meminfo_writeback_bytes",
				"Kernel pages actively under writeback in bytes from /proc/meminfo (Writeback)."},
			{descWritebackPostureDrift, "node_host_agent_writeback_posture_drift",
				"1 when MemTotal >= 32GiB with vm.dirty_bytes == 0 and vm.dirty_ratio >= 15."},
		}},
	{name: "security-profiles",
		emit: (*Collector).collectSecurityProfiles,
		families: []descMeta{
			{descLocalhostProfileMissing, "node_host_agent_localhost_profile_missing",
				"Expected Localhost seccomp or AppArmor security profile is missing, corrupt, or unloaded (1 = missing/drift, 0 = healthy)."},
		}},
	{name: "kernel-reboot",
		emit: (*Collector).collectKernelReboot,
		families: []descMeta{
			{descKernelRebootPending, "node_host_agent_kernel_reboot_pending",
				"1 when a host reboot is pending (/var/run/reboot-required exists or running uname -r differs from a newer /boot/vmlinuz-*), else 0."},
		}},
	{name: "nic-irq-skew",
		emit: (*Collector).collectNICSkew,
		families: []descMeta{
			{descNICIRQCPUSkewRatio, "node_host_agent_nic_irq_cpu_skew_ratio",
				"Max single-CPU share of primary physical NIC IRQ deltas from /proc/interrupts (observe-only)."},
			{descNICSoftnetCPUSkewRatio, "node_host_agent_nic_softnet_cpu_skew_ratio",
				"Max single-CPU share of /proc/net/softnet_stat dropped+time_squeeze deltas (observe-only)."},
			{descNICCPUSoftirqMaxRatio, "node_host_agent_nic_cpu_softirq_max_ratio",
				"Max per-CPU softirq fraction from /proc/stat (observe-only)."},
			{descNICRSSQueueCollapsed, "node_host_agent_nic_rss_queue_collapsed",
				"1 when ethtool -l reports a multi-queue primary NIC collapsed to 1 active channel (observe-only)."},
			{descKsoftirqdCPUMaxRatio, "node_host_agent_ksoftirqd_cpu_max_ratio",
				"Highest single-core ksoftirqd/N CPU utilization ratio (0..1; observe-only)."},
		}},
	{name: "cgroup-memory-min",
		emitCtx: (*Collector).collectCgroupMemoryMin,
		families: []descMeta{
			{descKubepodsMemoryMinBytes, "node_host_agent_cgroup_kubepods_memory_min_bytes",
				"Effective node-wide sum of cgroup v2 memory.min across kubepods.slice in bytes (observe-only)."},
			{descKubepodsMemoryMinRatio, "node_host_agent_cgroup_kubepods_memory_min_ratio",
				"Ratio of kubepods.slice effective memory.min bytes to host MemTotal (observe-only)."},
			{descKubepodsMemoryMinOvercommit, "node_host_agent_cgroup_kubepods_memory_min_overcommit",
				"1 when kubepods.slice effective memory.min exceeds 80% of host MemTotal, else 0 (observe-only)."},
		}},
	{name: "epoll-userns",
		emitCtx: (*Collector).collectEpollUserNS,
		families: []descMeta{
			{descEpollMaxWatches, "node_host_agent_epoll_max_user_watches",
				"/proc/sys/fs/epoll/max_user_watches — kernel per-UID epoll watch ceiling (observe-only)."},
			{descEpollWatchesMaxUID, "node_host_agent_epoll_watches_max_uid",
				"Highest per-UID active epoll watches across /proc/*/fdinfo/* (observe-only)."},
			{descEpollWatchesUsedRatio, "node_host_agent_epoll_watches_used_ratio",
				"Highest per-UID active epoll watches divided by fs.epoll.max_user_watches (observe-only)."},
			{descUserNSActive, "node_host_agent_user_namespaces_active",
				"Count of unique user namespaces observed across /proc/*/ns/user (observe-only)."},
			{descUserNSUsedRatio, "node_host_agent_user_namespaces_used_ratio",
				"Active unique user namespaces divided by user.max_user_namespaces (observe-only)."},
		}},
}

// descMetaTable maps each desc to its textfile fqName/help — a
// prometheus.Metric carries the Desc but the fqName is only
// reachable through Desc.String(), so the writer keeps its own
// lookup keyed off the same domainTable Describe() serves.
var descMetaTable = func() map[*prometheus.Desc]descMeta {
	n := 0
	for _, d := range domainTable {
		n += len(d.families)
	}
	m := make(map[*prometheus.Desc]descMeta, n)
	for _, d := range domainTable {
		for _, f := range d.families {
			m[f.desc] = f
		}
	}
	return m
}()

// Describe implements prometheus.Collector — every family every
// domain can emit, in table order.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range domainTable {
		for _, f := range d.families {
			ch <- f.desc
		}
	}
}
