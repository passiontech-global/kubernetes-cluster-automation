// textfile.go — the node_agent_* textfile surface: the dir
// resolution, the once-per-cycle writer (the ONLY reader of the
// embedded Series + OrphanHostPath gauges + the hostmetrics kmsg
// markers), and the two generic host-side helpers several domains
// share (bounded dir-size walk, small marker file read, statfs
// watermark probe).
package wdeps

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

// maxBloatWalkEntries is the walk cap per scanned dir — the walk
// must never become its own IO problem on the disk that is already
// full.
const maxBloatWalkEntries = 10000

// orphanHostPathDiskHigh is the ST2 removal gate — empty/.deleted
// remnants are only reclaimed when the backing filesystem is above
// 80% used (the plan's disk-pressure qualifier).
const orphanHostPathDiskHigh = 0.80

// WalkBytes sums regular-file sizes under root. The walk is bounded:
// after maxBloatWalkEntries entries it stops and reports
// truncated=true — the total is then a lower bound (a tree that
// huge is bloat by definition, but the walk must never become its
// own IO problem on the disk that is already full). Shared: the
// disk-bloat, orphan-hostpath and localpv-quota checks walk with
// it — always through WalkBudgeted, which reports the entry count
// into the per-cycle budget. entries counts EVERY visited entry
// (dirs included, root itself first), cap hit included.
func (d *Deps) WalkBytes(root string) (total int64, entries int, truncated bool) {
	budget := maxBloatWalkEntries
	total, truncated, _ = fsx.WalkBytesBounded(root, &budget, maxBloatWalkEntries)
	entries = maxBloatWalkEntries - budget
	return total, entries, truncated
}

// MaxBloatScanEntries is the per-cycle cumulative entry budget
// WalkBudgeted enforces across every bloat walk. The per-root cap
// (maxBloatWalkEntries) alone cannot bound a scan that walks
// THOUSANDS of roots: nonprod ran 2809 containerd snapshot fs/
// trees at up to 10k entries each, and the kernel dentry/inode
// slab the walk farm charged to the agent's own memcg (~480MB)
// drove the pod into its 512Mi memory.max — an OOMKill every
// ~40min. 100k entries is orders of magnitude under that while
// still sizing any plausible tree set; a scan past the budget
// fails toward "no data" (skipped roots report 0, truncated=true)
// and every consumer treats a truncated total as no evidence.
// Var, not const, only so tests can shrink it — production never
// mutates it.
var MaxBloatScanEntries = 100000

// walkResult is one memoized WalkBudgeted sizing in the per-cycle
// cache CycleEnv carries for it.
type walkResult struct {
	total     int64
	truncated bool
}

// WalkBudgeted sizes root for one cycle: memoized per root on e so
// the disk-bloat scan, the writable-layer scan, the orphan-hostpath
// scan and the localpv-quota scan share one sizing of the same
// tree, and charged against the MaxBloatScanEntries budget so a
// farm of walkable roots can never compound into unbounded IO,
// slab or GC churn. The budget is per CYCLE (e), so each cycle
// restarts with a fresh allowance; per-root bounding stays in
// WalkBytes. Callers must go through here, never WalkBytes
// directly, or they skip both the memoization and the budget.
//
// e == nil (no cycle context) walks directly and unbounded — the
// same contract the pre-budget code had for its one non-cycle
// caller; a hand-built env with WalkOnce set (unit-test stubs)
// delegates to the stub unchanged.
func (d *Deps) WalkBudgeted(e *CycleEnv, root string) (total int64, truncated bool) {
	if e == nil {
		total, _, truncated = d.WalkBytes(root)
		return total, truncated
	}
	if e.WalkOnce != nil {
		return e.WalkOnce(root)
	}
	if e.walkCache == nil {
		e.walkCache = make(map[string]walkResult)
	}
	if r, ok := e.walkCache[root]; ok {
		return r.total, r.truncated
	}
	rem := MaxBloatScanEntries - e.walkSpent
	if rem <= 0 {
		// Budget exhausted: skip the walk, cache the skip so later
		// callers of the same root are map hits, and report no data —
		// every threshold comparison then fails toward no action.
		e.walkCache[root] = walkResult{truncated: true}
		return 0, true
	}
	budget := rem
	total, truncated, _ = fsx.WalkBytesBounded(root, &budget, maxBloatWalkEntries)
	e.walkSpent += rem - budget
	e.walkCache[root] = walkResult{total: total, truncated: truncated}
	return total, truncated
}

// DiskUsageRatio returns the unprivileged block-usage ratio (0..1) for dir
// via StatfsFn, saturating when Bavail > Blocks (btrfs/XFS). Returns (0, false)
// when statfs fails or reports zero blocks.
func (d *Deps) DiskUsageRatio(dir string) (float64, bool) {
	var st unix.Statfs_t
	if err := d.Cfg.Seams.Host.StatfsFn(dir, &st); err != nil {
		return 0, false
	}
	u, ok := procfs.StatfsUsage(st)
	if !ok {
		return 0, false
	}
	return u.UsedRatio, true
}

// DiskMaxUsageRatio returns the worst of block usage and inode usage (0..1)
// for dir via StatfsFn.
func (d *Deps) DiskMaxUsageRatio(dir string) (float64, bool) {
	var st unix.Statfs_t
	if err := d.Cfg.Seams.Host.StatfsFn(dir, &st); err != nil {
		return 0, false
	}
	u, ok := procfs.StatfsUsage(st)
	if !ok {
		return 0, false
	}
	return u.MaxUsedRatio, true
}

// DiskUsageAboveWatermark reports whether the filesystem holding dir is above
// the ST2 removal watermark — statfs through the injectable seam.
func (d *Deps) DiskUsageAboveWatermark(dir string) bool {
	used, ok := d.DiskUsageRatio(dir)
	return ok && used > orphanHostPathDiskHigh
}

// PromTextfileDir resolves the node-exporter textfile drop dir —
// NODE_HOST_AGENT_TEXTFILE_DIR (wired into Config.TextfileDir from
// hostctx) when set, else <K0sDataDir's parent>/node-exporter/
// textfile, i.e. <hostRoot>/var/lib/node-exporter/textfile in both
// pod and standalone layouts.
func (d *Deps) PromTextfileDir() string {
	return subframe.TextfilePromDir(d.Cfg.TextfileDir, d.Cfg.K0sDataDir)
}

// WriteNodeAgentPromTextfile emits the node_agent_* series once per cycle:
// host_oom_kills_total + conntrack_drops_detected_total read the
// hostmetrics kmsg markers (cumulative — monotonic across restarts),
// orphan_hostpath_{bytes,dirs} carry this cycle's ST2 measurement.
// promfile.Write stages + renames with payload/dir fsyncs — the
// collector must never read a partial file (the other nine
// textfile writers take the same path).
func (d *Deps) WriteNodeAgentPromTextfile() {
	dir := d.PromTextfileDir()
	fail := func(err error) {
		d.State.AppendLog(fmt.Sprintf(
			"suspect: node-agent prom textfile unwritable (dir=%s): %v", dir, err))
	}
	var b promfile.Builder
	// Builder has no counter helper — a counter family is its
	// header plus a bare `name v` sample line.
	counter := func(name, help string, v int64) {
		b.HeaderType(name, help, "counter")
		b.Line(fmt.Sprintf("%s %d", name, v))
	}
	if v, err := strconv.ParseInt(strings.TrimSpace(
		ReadSmallFile(d.Cfg.Host.OOMCountFile)), 10, 64); err == nil {
		counter("node_agent_host_oom_kills_total",
			"Host-level OOM kills observed by the kernel dmesg scanner (outside /kubepods or host daemons).", v)
	} else {
		counter("node_agent_host_oom_kills_total",
			"Host-level OOM kills observed by the kernel dmesg scanner (outside /kubepods or host daemons).", 0)
	}
	if v, err := strconv.ParseInt(strings.TrimSpace(
		ReadSmallFile(d.Cfg.Host.ConntrackDropsFile)), 10, 64); err == nil {
		counter("node_agent_conntrack_drops_detected_total",
			"nf_conntrack table-full records observed by the kernel dmesg scanner.", v)
	} else {
		counter("node_agent_conntrack_drops_detected_total",
			"nf_conntrack table-full records observed by the kernel dmesg scanner.", 0)
	}
	b.Gauge("node_agent_orphan_hostpath_bytes",
		"Bytes held by orphaned pvc-* hostPath dirs whose PV is gone.",
		float64(d.OrphanHostPathBytes))
	b.Gauge("node_agent_orphan_hostpath_dirs",
		"Orphaned pvc-* hostPath dirs whose PV is gone from the apiserver.",
		float64(d.OrphanHostPathDirs))
	// Runtime-resource guard series — the checks refresh these
	// fields each cycle (counters accumulate in-agent). Read via
	// d.Series explicitly: the embedded struct is the ownership
	// boundary, and this writer is its only reader.
	b.Gauge("node_agent_cgroup_dying_descendants",
		"nr_dying_descendants on the cgroup-v2 root / kubepods.slice (max of the two).",
		float64(d.Series.CgroupDyingDescendants))
	counter("node_agent_cgroup_reclaim_runs_total",
		"drop_caches + memory.reclaim reclaim runs for the cgroup-dying-leak guard.",
		d.Series.CgroupReclaimRuns)
	b.Gauge("node_agent_systemd_sessions_total",
		"logind session state files under /run/systemd/sessions.",
		float64(d.Series.SystemdSessionsTotal))
	b.Gauge("node_agent_systemd_abandoned_sessions",
		"logind sessions in STATE=closing/abandoned older than 2h.",
		float64(d.Series.SystemdSessionsStale))
	b.Gauge("node_agent_systemd_dbus_latency_seconds",
		"Wall time of `systemctl is-system-running` — the D-Bus round trip.",
		d.Series.SystemdDbusLatencySec)
	counter("node_agent_systemd_sessions_reaped_total",
		"loginctl terminate-session calls issued by the session janitor.",
		d.Series.SystemdSessionsReaped)
	counter("node_agent_overlayfs_stale_mounts_total",
		"Stale-overlay (ESTALE/missing lowerdir) pod detections on this node.",
		d.Series.OverlayFSStaleMounts)
	b.Gauge("node_agent_disk_io_util_ratio",
		"Whole-disk io_ticks utilization, max across devices, per cycle delta.",
		d.Series.DiskIOUtilRatio)
	b.Gauge("node_agent_disk_write_await_ms",
		"Average write await in ms across whole disks, per cycle delta.",
		d.Series.DiskWriteAwaitMs)
	b.Gauge("node_agent_io_psi_full_avg60",
		"/proc/pressure/io full avg60 (percent of wall time all tasks stalled on IO).",
		d.Series.IOPSIFullAvg60)
	b.Gauge("node_agent_io_psi_full_avg300",
		"/proc/pressure/io full avg300 (percent of wall time all tasks stalled on IO).",
		d.Series.IOPSIFullAvg300)
	counter("node_agent_io_throttled_procs_total",
		"Background IO-heavy processes deprioritized (renice +19 + ionice idle).",
		d.Series.IOThrottledProcs)
	counter("node_agent_conntrack_liberal_fixes_total",
		"nf_conntrack_tcp_be_liberal 0→1 fixes written on neb1 nodes.",
		d.Series.ConntrackLiberalFixes)
	b.Gauge("node_agent_unlinked_open_file_bytes",
		"Bytes held by deleted-but-open regular files under /proc/*/fd (deduped by dev,ino).",
		float64(d.Series.UnlinkedOpenFileBytes))
	b.Gauge("node_agent_unlinked_open_files_count",
		"Deleted-but-open regular files >=64MiB held under /proc/*/fd.",
		float64(d.Series.UnlinkedOpenFileCount))
	b.Gauge("node_agent_kubepods_swap_used_bytes",
		"memory.swap.current of kubepods.slice — pod swap-out in progress.",
		float64(d.Series.KubepodsSwapUsedBytes))
	b.Gauge("node_agent_kubelet_pleg_last_seen_age_seconds",
		"Age of the kubelet_pleg_last_seen_seconds timestamp — seconds since PLEG was last active.",
		d.Series.KubeletPLEGLastSeenAgeSec)
	counter("node_agent_kubelet_pleg_discard_events_total",
		"kubelet_pleg_discard_events counter passthrough — PLEG events dropped under backlog.",
		d.Series.KubeletPLEGDiscardEvents)
	counter("node_agent_pod_cgroup_memory_throttled",
		"Pod cgroups with memory.pressure full avg60 >40% and rising memory.events high while node PSI is quiet — memory.high throttle without OOM (cgroup-pod-throttle).",
		d.Series.PodCgroupMemoryThrottled)
	b.Gauge("node_cgroup_pids_utilization_max_ratio",
		"Max pids.current/pids.max ratio across kubepods pod cgroups — near 1 means fork() denials are next.",
		d.Series.PodCgroupPIDsMaxUtilRatio)
	counter("node_kubelet_storage_operation_errors_total",
		"storage_operation_errors_total summed over volume_plugin/operation labels from the kubelet :10250/metrics scrape (disk-slow-io).",
		d.Series.KubeletStorageOperationErrors)
	// Guard series — the subproc-OOM, SA-token, LocalPV-quota,
	// memory-compaction and /run tmpfs guards refresh these fields
	// each cycle (deps.go Series owns the contract).
	counter("node_agent_container_subprocess_oom_total",
		"Container subprocess OOM kills where container PID 1 survived (living-dead) — subproc-oom.",
		d.Series.ContainerSubprocessOOM)
	const saTokenTTLHelp = "Lowest projected service-account token TTL observed across Running pods (omitted when none measured) — sa-token-ttl."
	if d.Series.SATokenTTLMeasured {
		b.Gauge("node_agent_sa_token_min_ttl_seconds",
			saTokenTTLHelp,
			d.Series.SATokenMinTTLSec)
	} else {
		b.Header("node_agent_sa_token_min_ttl_seconds", saTokenTTLHelp)
	}
	counter("node_agent_localpv_quota_throttled_total",
		"Pods deprioritized (renice+ionice+io.weight) for LocalPV usage >1.5x PV capacity under disk pressure — localpv-quota.",
		d.Series.LocalPVQuotaThrottled)
	counter("node_agent_memory_compaction_runs_total",
		"vm.compact_memory writes triggered by the page-alloc-failure latch — kernel-pressure.",
		d.Series.MemoryCompactionRuns)
	b.Gauge("node_agent_run_tmpfs_used_ratio",
		"/run tmpfs fill ratio, max of bytes and inode usage — run-tmpfs.",
		d.Series.RunTmpfsUsedRatio)
	counter("node_agent_run_tmpfs_cleanups_total",
		"journal vacuum + orphan .tmp sweeps run by the /run tmpfs guard — run-tmpfs.",
		d.Series.RunTmpfsCleanups)
	b.Gauge("node_agent_dev_shm_used_ratio",
		"/dev/shm tmpfs fill ratio, max of bytes and inode usage — dev-shm.",
		d.Series.DevShmUsedRatio)
	b.Gauge("node_agent_ctr_metadb_bytes",
		"containerd meta.db (bbolt store) size in bytes — ctr-meta.",
		float64(d.Series.CtrMetaDBBytes))
	b.Gauge("node_agent_pagetables_bytes",
		"PageTables+SecPageTables kernel memory in bytes — psi-memory-thrash.",
		float64(d.Series.PageTablesBytes))
	b.Gauge("node_agent_dentry_unused_count",
		"Unused dentries in the kernel dentry slab (/proc/sys/fs/dentry-state nr_unused) — negative-dentry pressure.",
		float64(d.Series.DentryUnusedCount))
	b.Gauge("node_agent_ctr_meta_probe_latency_seconds",
		"Wall time of the lightweight containerd UNIX-socket metadata probe — bbolt freelist fragmentation shows up here first.",
		d.Series.CtrMetaProbeLatencySec)
	// kernel-net-shim-hygiene series — kernel socket/softnet drop
	// counters (raw accumulating values straight out of /proc) and
	// the containerd shim RSS measurements.
	counter("node_agent_kernel_listen_drops_total",
		"TcpExt ListenDrops — accept-queue overflows on kernel sockets — kernel-net-shim-hygiene.",
		d.Series.KernelListenDrops)
	counter("node_agent_kernel_softnet_drops_total",
		"Sum of per-CPU softnet_stat dropped columns — kernel-net-shim-hygiene.",
		d.Series.KernelSoftnetDrops)
	counter("node_agent_kernel_softnet_time_squeeze_total",
		"Sum of per-CPU softnet_stat time_squeeze columns — kernel-net-shim-hygiene.",
		d.Series.KernelSoftnetTimeSqueeze)
	b.Gauge("node_agent_containerd_shim_max_rss_bytes",
		"Largest containerd-shim-runc-v2 VmRSS on the node — kernel-net-shim-hygiene.",
		float64(d.Series.ContainerdShimMaxRSSBytes))
	b.Gauge("node_agent_containerd_shim_total_rss_bytes",
		"Total containerd-shim-runc-v2 VmRSS on the node — kernel-net-shim-hygiene.",
		float64(d.Series.ContainerdShimTotalRSSBytes))
	// pipe-write-freeze series — pod processes wedged in
	// TASK_INTERRUPTIBLE pipe_write (the stdout/stderr 64KB pipe
	// deadlock whose tcpSocket probes keep answering on a frozen
	// app).
	b.Gauge("node_agent_container_pipe_blocked",
		"Pod processes stuck in pipe_write (state S) past the persist window — container stdout pipe freeze, pipe-write-freeze.",
		float64(d.Series.PipeBlockedProcs))
	b.Gauge("node_agent_iptables_legacy_leaked_rules",
		"Real \"-A \" rules counted by iptables-legacy-save while /proc/1/net/ip_tables_names is non-empty — iptables-nft/legacy split-brain leakage, netfilter-guard.",
		float64(d.Series.IPTablesLegacyLeakedRules))
	// Wave-3 self-healing series.
	counter("node_agent_udp_stale_sockets_destroyed_total",
		"Connected UDP sockets pointing at dead cluster endpoints destroyed via SOCK_DESTROY.",
		d.Series.UDPStaleDestroyed)
	b.Gauge("node_agent_mount_table_utilization_ratio",
		"Current /proc/1/mountinfo entry count divided by fs.mount-max.",
		d.Series.MountTableUtilRatio)
	b.Gauge("node_agent_mount_max_shared_peers",
		"Largest shared:<group_id> peer count in /proc/1/mountinfo.",
		float64(d.Series.MountMaxSharedPeers))
	counter("node_agent_loop_devices_reaped_total",
		"Orphan /dev/loop* devices with deleted backing files detached via LOOP_CLR_FD.",
		d.Series.LoopDevicesReaped)
	counter("node_agent_pod_cgroup_cpu_throttled_total",
		"Pod cgroup slices experiencing severe CPU CFS throttling while host CPU idle >= 40%.",
		d.Series.PodCgroupCPUThrottled)
	b.Gauge("node_agent_vma_max_utilization_ratio",
		"Worst per-PID VMA count divided by vm.max_map_count across top-5 VmSize processes.",
		d.Series.VMAMaxUtilRatio)
	b.Gauge("node_agent_pod_dns_resolv_overflow",
		"Running pods on this node whose /etc/resolv.conf exceeds glibc MAXNS/MAXDNSRCH limits.",
		float64(d.Series.PodDNSResolvOverflow))
	// Wave-4 self-healing series.
	b.Gauge("node_agent_cilium_fqdn_pressure",
		"1 when Cilium endpoints are stuck waiting-to-regenerate or toFQDNs GC deletions surge (detect-only).",
		float64(d.Series.CiliumFQDNPressure))
	counter("node_agent_systemd_oomd_kills_total",
		"Pod or k0s slice kills by systemd-oomd observed in journald.",
		d.Series.SystemdOOMDKills)
	const mountHungHelp = "1 for each network or FUSE mountpoint whose statfs probe hung for >= 2 consecutive cycles."
	if len(d.Series.NetworkMountHung) == 0 {
		b.Header("node_agent_network_mount_hung", mountHungHelp)
	} else {
		mounts := slices.Clone(d.Series.NetworkMountHung)
		slices.SortFunc(mounts, func(a, b NetworkMountHungEntry) int {
			if cmp := strings.Compare(a.Mountpoint, b.Mountpoint); cmp != 0 {
				return cmp
			}
			return strings.Compare(a.FSType, b.FSType)
		})
		for _, m := range mounts {
			labels := fmt.Sprintf(`mountpoint="%s",fstype="%s"`,
				promfile.EscapeLabelValue(m.Mountpoint),
				promfile.EscapeLabelValue(m.FSType))
			b.GaugeLabels("node_agent_network_mount_hung", mountHungHelp, labels, 1)
		}
	}
	const mountStaleHelp = "1 for each network or FUSE mountpoint whose statfs probe returned ESTALE or ENOTCONN for >= 2 consecutive cycles."
	if len(d.Series.NetworkMountStale) == 0 {
		b.Header("node_agent_network_mount_stale", mountStaleHelp)
	} else {
		mounts := slices.Clone(d.Series.NetworkMountStale)
		slices.SortFunc(mounts, func(a, b NetworkMountStaleEntry) int {
			if cmp := strings.Compare(a.Mountpoint, b.Mountpoint); cmp != 0 {
				return cmp
			}
			if cmp := strings.Compare(a.FSType, b.FSType); cmp != 0 {
				return cmp
			}
			return strings.Compare(a.PodUID, b.PodUID)
		})
		for _, m := range mounts {
			labels := fmt.Sprintf(`mountpoint="%s",fstype="%s",pod_uid="%s"`,
				promfile.EscapeLabelValue(m.Mountpoint),
				promfile.EscapeLabelValue(m.FSType),
				promfile.EscapeLabelValue(m.PodUID))
			b.GaugeLabels("node_agent_network_mount_stale", mountStaleHelp, labels, 1)
		}
	}
	// Wave 19 (#9 & #1): observe-only idle GPU orphan holders and Cilium socket-LB posture.
	b.Gauge("node_host_agent_gpu_idle_orphan_device_holders",
		"Non-system host processes holding open /dev/nvidia[0-9]+ descriptors while zero GPU pods are scheduled on this node (observe-only).",
		float64(d.Series.GPUIdleOrphanHolders))
	b.Gauge("node_host_agent_cilium_socket_lb_no_pod_terminate",
		"1 when Cilium runtime config enables bpf-lb-sock without sockops/socket-LB pod connection termination (observe-only).",
		float64(d.Series.CiliumSocketLBNoTerminate))
	if err := promfile.Write(dir, "node-agent-hygiene.prom",
		[]byte(b.String())); err != nil {
		fail(err)
	}
}

// ReadSmallFile reads a marker file, capped — the kmsg markers are
// tiny; a runaway file must not be slurped whole.
func ReadSmallFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	b, _ := io.ReadAll(io.LimitReader(f, 4096))
	return string(b)
}
