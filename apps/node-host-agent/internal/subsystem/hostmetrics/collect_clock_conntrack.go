// collect_clock_conntrack.go — H1 clock sync (adjtimex) and the
// conntrack/ARP neighbour-table pressure signals (H2, conntrack-arp-pressure).
// Split out of hostmetrics.go.
package hostmetrics

import (
	"os"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hostmetrics/kernelfail"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	// H2 conntrack table sources.
	defaultConntrackCountFile = "/proc/sys/net/netfilter/nf_conntrack_count"
	defaultConntrackMaxFile   = "/proc/sys/net/netfilter/nf_conntrack_max"
	// telemetry sources: conntrack per-CPU stats + ARP table —
	// /proc/1/net/ so the reads land in the HOST net namespace
	// under hostPID:true (the pod's own /proc/net view would
	// report the pod sandbox's conntrack/ARP tables instead).
	defaultConntrackStatFile = "/proc/1/net/stat/nf_conntrack"
	defaultARPTableFile      = "/proc/1/net/arp"
	// Clocksource sources (sysfs clocksource0).
	defaultClocksourceCurrentFile   = "/sys/devices/system/clocksource/clocksource0/current_clocksource"
	defaultClocksourceAvailableFile = "/sys/devices/system/clocksource/clocksource0/available_clocksource"
)

// --- H1: clock sync (adjtimex) ---

// The gray-failure descs all carry the node label so a federated
// store can attribute them back to the agent host.
var (
	descClockUnsync = prometheus.NewDesc(
		"node_host_agent_clock_unsynchronized",
		"Kernel clock reports STA_UNSYNC via adjtimex (1 = not synchronized; emitted only when the syscall succeeds).",
		[]string{"node"}, nil)
	descClockEstErr = prometheus.NewDesc(
		"node_host_agent_clock_estimated_error_seconds",
		"adjtimex Timex.Esterror exported as seconds — the kernel's own bound on clock error.",
		[]string{"node"}, nil)
)

// collectClock emits the clock-sync gauges only when adjtimex
// succeeds — an absent series means the syscall failed
// (inconclusive), never a fake "synchronized" 0.
func (c *Collector) collectClock(ch chan<- prometheus.Metric) {
	var tx unix.Timex
	if _, err := c.cfg.adjtimexFn(&tx); err != nil {
		return
	}
	unsync := 0.0
	if tx.Status&unix.STA_UNSYNC != 0 {
		unsync = 1
	}
	ch <- prometheus.MustNewConstMetric(descClockUnsync,
		prometheus.GaugeValue, unsync, c.cfg.NodeName)
	// Timex.Esterror is microseconds — export seconds.
	ch <- prometheus.MustNewConstMetric(descClockEstErr,
		prometheus.GaugeValue, float64(tx.Esterror)/1e6, c.cfg.NodeName)
}

// --- Clocksource health ---

var descClocksourceNonTSC = prometheus.NewDesc(
	"node_host_agent_clocksource_non_tsc",
	"Kernel clocksource drifted off a fast vDSO-capable clock (1 = current is not tsc/kvm-clock despite one being available, or a slow fallback like hpet/acpi_pm/jiffies is active).",
	[]string{"node", "clocksource"}, nil)

// slowClocksources are the known-degraded fallback clocks — active
// use of one when a fast clock exists (or even when available
// unreadable) is the gray-failure signal. jiffies is listed because
// an active jiffies clocksource means the kernel never probed any
// hardware clock at all.
var slowClocksources = map[string]bool{
	"hpet": true, "acpi_pm": true, "jiffies": true,
}

// fastClocksources are the healthy vDSO-capable clocks — tsc on bare
// metal, kvm-clock on KVM guests. The drift gauge stays 0 only while
// one of these is active.
var fastClocksources = map[string]bool{
	"tsc": true, "kvm-clock": true,
}

// collectClocksource emits node_host_agent_clocksource_non_tsc and,
// when drifted, restores kvm-clock: on kernels where the
// hypervisor offers kvm-clock, an hpet/acpi_pm current_clocksource
// means the pvclock vDSO mapping was lost (host suspend/migration)
// — writing "kvm-clock" back re-arms the fast vDSO path. Idempotent:
// the write happens only when the drift condition holds.
func (c *Collector) collectClocksource(ch chan<- prometheus.Metric) {
	curB, err := os.ReadFile(c.cfg.ClocksourceCurrentFile)
	if err != nil {
		return // inconclusive — absent series, no fake 0
	}
	current := strings.TrimSpace(string(curB))
	availB, availErr := os.ReadFile(c.cfg.ClocksourceAvailableFile)

	var degraded bool
	if availErr == nil {
		available := map[string]bool{}
		for f := range strings.FieldsSeq(string(availB)) {
			available[f] = true
		}
		// Degraded only when a fast clock the hardware COULD offer
		// is not the active one — an arch without tsc/kvm-clock in
		// available (bare metal without invariant TSC, some ARM)
		// stays 0, never a false positive, and an active kvm-clock
		// (the desired clock on KVM guests) is healthy too.
		degraded = !fastClocksources[current] &&
			(available["tsc"] || available["kvm-clock"])
		// The kvm-clock restore WRITE lives in reconcileHostWrites
		// (host_writes.go) on the 30s latch tick — Collect is
		// read-only so scrapes can't stamp sysctl writes.
	} else {
		// available unreadable: fall back to the current-clock name
		// alone — an active hpet/acpi_pm/jiffies is degraded; tsc or
		// anything unknown stays 0.
		degraded = slowClocksources[current]
	}
	v := 0.0
	if degraded {
		v = 1
	}
	ch <- prometheus.MustNewConstMetric(descClocksourceNonTSC,
		prometheus.GaugeValue, v, c.cfg.NodeName, current)
}

// --- H2: conntrack table pressure ---

var (
	descCtEntries = prometheus.NewDesc(
		"node_host_agent_conntrack_entries",
		"nf_conntrack_count — conntrack table entries currently tracked.",
		[]string{"node"}, nil)
	descCtLimit = prometheus.NewDesc(
		"node_host_agent_conntrack_limit",
		"nf_conntrack_max — conntrack table capacity.",
		[]string{"node"}, nil)
	descCtRatio = prometheus.NewDesc(
		"node_host_agent_conntrack_used_ratio",
		"Conntrack table fill ratio (entries/limit; emitted only when both files parse and limit > 0).",
		[]string{"node"}, nil)
	// conntrack-arp-pressure conntrack per-CPU stat counters + ARP table fill.
	descCtInsertFail = prometheus.NewDesc(
		"node_host_agent_conntrack_insert_failed_total",
		"Sum of the insert_failed column across all CPU rows of /proc/net/stat/nf_conntrack (UDP tuple-collision drops).",
		[]string{"node"}, nil)
	descCtDrops = prometheus.NewDesc(
		"node_host_agent_conntrack_drops_total",
		"Sum of the drop column across all CPU rows of /proc/net/stat/nf_conntrack.",
		[]string{"node"}, nil)
	// conntrack-port-pressure: the same counters under the node_exporter
	// nf_conntrack collector names — dashboards/alerts written for
	// node_exporter's conntrack module then port over without
	// translation. drop folds in early_drop: both count packets the
	// table refused (early_drop is the LRU eviction that still
	// loses the flow). CounterValue like the host_agent twins —
	// cumulative kernel counters.
	descCtStatInsertFail = prometheus.NewDesc(
		"node_nf_conntrack_stat_insert_failed_total",
		"Sum of the insert_failed column across all CPU rows of /proc/net/stat/nf_conntrack.",
		[]string{"node"}, nil)
	descCtStatDrop = prometheus.NewDesc(
		"node_nf_conntrack_stat_drop_total",
		"Sum of the drop + early_drop columns across all CPU rows of /proc/net/stat/nf_conntrack.",
		[]string{"node"}, nil)
	// Conntrack health: search_restart grows when a conntrack lookup has to
	// restart because the entry moved between buckets (hash-chain
	// contention under NAT-heavy workloads); invalid counts protocol
	// checks that rejected a packet's conntrack state.
	descCtSearchRestarts = prometheus.NewDesc(
		"node_host_agent_conntrack_search_restarts_total",
		"Sum of the search_restart column across all CPU rows of /proc/net/stat/nf_conntrack.",
		[]string{"node"}, nil)
	descCtInvalid = prometheus.NewDesc(
		"node_host_agent_conntrack_invalid_total",
		"Sum of the invalid column across all CPU rows of /proc/net/stat/nf_conntrack.",
		[]string{"node"}, nil)
	// P1-4 conntrack hashsize ratio & IPVS conn_reuse_mode posture metrics.
	descCtBuckets = prometheus.NewDesc(
		"node_host_agent_conntrack_buckets",
		"nf_conntrack hash table bucket count (hashsize).",
		[]string{"node"}, nil)
	descCtMaxToBucketsRatio = prometheus.NewDesc(
		"node_host_agent_conntrack_max_to_buckets_ratio",
		"Ratio of nf_conntrack_max to hashsize buckets (>8 indicates hash-chain contention drift).",
		[]string{"node"}, nil)
	descCtHashsizeDrift = prometheus.NewDesc(
		"node_host_agent_conntrack_hashsize_drift",
		"1 when nf_conntrack_max / buckets exceeds 8; 0 otherwise.",
		[]string{"node"}, nil)
	descIPVSConnReuseRisk = prometheus.NewDesc(
		"node_host_agent_ipvs_conn_reuse_risk",
		"Active IPVS conn_reuse_mode posture risk (1 = risky; reason is ipvs_conn_reuse_dead_pod_risk or ipvs_conn_reuse_syn_drop_risk).",
		[]string{"node", "reason"}, nil)
)

// collectConntrack emits entries/limit each only when its own file
// parses (a node without the conntrack module has no files → absent
// series, not a fake 0) and the ratio only when both parsed and the
// limit is non-zero.
func (c *Collector) collectConntrack(ch chan<- prometheus.Metric) {
	count, countOK := fsx.ReadUintFile(c.cfg.ConntrackCountFile)
	limit, limitOK := fsx.ReadUintFile(c.cfg.ConntrackMaxFile)
	if countOK {
		ch <- prometheus.MustNewConstMetric(descCtEntries,
			prometheus.GaugeValue, float64(count), c.cfg.NodeName)
	}
	if limitOK {
		ch <- prometheus.MustNewConstMetric(descCtLimit,
			prometheus.GaugeValue, float64(limit), c.cfg.NodeName)
	}
	if countOK && limitOK && limit > 0 {
		ch <- prometheus.MustNewConstMetric(descCtRatio,
			prometheus.GaugeValue,
			float64(count)/float64(limit), c.cfg.NodeName)
	}
	// conntrack-arp-pressure: the per-CPU stat counters — insert_failed grows on the
	// UDP source-port tuple collision (A+AAAA race) long before the
	// table fills; drop counts the packets conntrack refused. Both
	// are cumulative kernel counters → CounterValue. (The parse is
	// the shared procfs.ReadConntrackStat — formerly this file's own
	// conntrackStatCounters twin.)
	if st, ok := procfs.ReadConntrackStat(c.cfg.ConntrackStatFile); ok {
		if st.HasInsertFailed {
			ch <- prometheus.MustNewConstMetric(descCtInsertFail,
				prometheus.CounterValue, float64(st.InsertFailed), c.cfg.NodeName)
			ch <- prometheus.MustNewConstMetric(descCtStatInsertFail,
				prometheus.CounterValue, float64(st.InsertFailed), c.cfg.NodeName)
		}
		// The legacy drops series stays strictly drop-column — a
		// kernel exposing only early_drop must not fabricate a 0
		// here; the node_exporter-named twin folds both columns.
		if st.HasDrop {
			ch <- prometheus.MustNewConstMetric(descCtDrops,
				prometheus.CounterValue, float64(st.Drop), c.cfg.NodeName)
		}
		drops, dropOK := st.Drop, st.HasDrop
		if st.HasEarlyDrop {
			drops, dropOK = drops+st.EarlyDrop, true
		}
		if dropOK {
			ch <- prometheus.MustNewConstMetric(descCtStatDrop,
				prometheus.CounterValue, float64(drops), c.cfg.NodeName)
		}
		// Hash-chain contention and invalid-state counters —
		// each emitted only when its own column exists (an older
		// kernel missing the column → absent series, no fake 0).
		if st.HasSearchRestart {
			ch <- prometheus.MustNewConstMetric(descCtSearchRestarts,
				prometheus.CounterValue, float64(st.SearchRestart), c.cfg.NodeName)
		}
		if st.HasInvalid {
			ch <- prometheus.MustNewConstMetric(descCtInvalid,
				prometheus.CounterValue, float64(st.Invalid), c.cfg.NodeName)
		}
	}

	// P1-4: nf_conntrack hashsize / buckets ratio & drift.
	buckets, bucketsOK := c.readConntrackBuckets()
	if bucketsOK {
		ch <- prometheus.MustNewConstMetric(descCtBuckets,
			prometheus.GaugeValue, float64(buckets), c.cfg.NodeName)
		if limitOK && buckets > 0 {
			ratio := float64(limit) / float64(buckets)
			ch <- prometheus.MustNewConstMetric(descCtMaxToBucketsRatio,
				prometheus.GaugeValue, ratio, c.cfg.NodeName)
			if c.cfg.ConntrackHashsizeGuardMode != envx.ModeOff {
				drift := 0.0
				if limit/buckets > 8 {
					drift = 1.0
				}
				ch <- prometheus.MustNewConstMetric(descCtHashsizeDrift,
					prometheus.GaugeValue, drift, c.cfg.NodeName)
			}
		}
	}

	// P1-4: IPVS conn_reuse_mode posture guard (strictly detect-only).
	if c.cfg.IPVSConnReuseGuardMode != envx.ModeOff && netlinkx.HasActiveIPVSServices(c.cfg.IPVSFile) {
		if mode, ok := fsx.ReadUintFile(c.cfg.IPVSConnReuseModeFile); ok {
			switch mode {
			case 0:
				ch <- prometheus.MustNewConstMetric(descIPVSConnReuseRisk,
					prometheus.GaugeValue, 1, c.cfg.NodeName, "ipvs_conn_reuse_dead_pod_risk")
			case 1:
				if rel := c.readKernelRelease(); rel != "" && kernelfail.KernelVersionBelow(rel, 5, 9) {
					ch <- prometheus.MustNewConstMetric(descIPVSConnReuseRisk,
						prometheus.GaugeValue, 1, c.cfg.NodeName, "ipvs_conn_reuse_syn_drop_risk")
				}
			}
		}
	}
}

func (c *Collector) readConntrackBuckets() (uint64, bool) {
	if b, ok := fsx.ReadUintFile(c.cfg.ConntrackHashsizeFile); ok {
		return b, true
	}
	return fsx.ReadUintFile(c.cfg.ConntrackBucketsFile)
}

func (c *Collector) readKernelRelease() string {
	if c.cfg.KernelReleaseFn != nil {
		if rel, err := c.cfg.KernelReleaseFn(); err == nil && rel != "" {
			return strings.TrimSpace(rel)
		}
	}
	if c.cfg.KernelOSReleaseFile != "" {
		if b, err := os.ReadFile(c.cfg.KernelOSReleaseFile); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return ""
	}
	return strings.TrimSpace(unix.ByteSliceToString(uts.Release[:]))
}

var descARPEntries = prometheus.NewDesc(
	"node_host_agent_arp_entries",
	"Entries in /proc/net/arp — ARP neighbour-table fill vs gc_thresh headroom.",
	[]string{"node"}, nil)

// collectARP counts /proc/net/arp entry rows (header skipped) — the
// ARP neighbour-table fill half of conntrack-arp-pressure (gc_thresh overflow drops
// outbound packets while every other signal stays green). Emits
// only when the file reads.
func (c *Collector) collectARP(ch chan<- prometheus.Metric) {
	entries, ok := procfs.ReadARPTable(c.cfg.ARPTableFile)
	if !ok {
		return
	}
	ch <- prometheus.MustNewConstMetric(descARPEntries,
		prometheus.GaugeValue, float64(len(entries)), c.cfg.NodeName)
}
