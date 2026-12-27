package guards

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	psiEvictInterval = 15 * time.Minute // last-psi-evict budget
	// Slab-leak guard thresholds (SUnreclaim/MemTotal
	// enter/clear hysteresis + the drop_caches budget).
	slabLeakEnterRatio     = 0.35
	slabLeakClearRatio     = 0.25
	slabDropCachesInterval = time.Hour
	// selfheal-alert-coverage negative-dentry reclaim thresholds:
	// /proc/sys/fs/dentry-state nr_unused can balloon to 2M-11M+ even on
	// nodes with plenty of MemAvailable (>15%), fragmenting the buddy
	// allocator until high-order allocations fail (KernelPageAllocFailure
	// order:5 on cilium-agent). Reclaim proactively via drop_caches=2 when:
	//   - legacy low-memory pressure: nr_unused > 1.5M && SReclaimable > 3 GiB && MemAvailable < 15%, OR
	//   - proactive defrag high-water: nr_unused > 2.5M (regardless of MemAvailable/SReclaimable), OR
	//   - proactive slab bloat: nr_unused > 1.5M && SReclaimable > 2 GiB (regardless of MemAvailable).
	// The 30m budget keeps a permanently dentry-heavy node from write-looping the sysctl.
	dentryUnusedMin          = 1_500_000
	dentryUnusedHighWater    = 2_500_000
	dentryReclaimMinKB       = 3 * 1024 * 1024 // 3 GiB of SReclaimable (low-MemAvailable path)
	dentryProactiveReclaimKB = 2 * 1024 * 1024 // 2 GiB of SReclaimable (proactive defrag path)
	dentryMemAvailRatio      = 0.15
	dentryDropInterval       = 30 * time.Minute
)

// psiMemoryFullAvg60 parses <ProcRoot>/pressure/memory — the
// `full avg60=` value of the memory pressure stall (percent). PSI
// files look like:
//
//	some avg10=1.23 avg60=4.56 avg300=0.78 total=12345
//	full avg10=0.89 avg60=26.10 avg300=0.54 total=6789
//
// ok=false when the file is unreadable or carries no full avg60
// (PSI disabled on this kernel — the whole check is then dormant).
func psiMemoryFullAvg60(d *wdeps.Deps) (float64, bool) {
	avg60, _, ok := procfs.ParsePSIFull(filepath.Join(d.Cfg.ProcRoot, "pressure", "memory"))
	return avg60, ok
}

// memInfo holds the <ProcRoot>/meminfo fields the memory checks
// consume — all values in kB as reported by the kernel.
type memInfo struct {
	totalKB      int64
	availKB      int64
	slabUnrecKB  int64 // SUnreclaim — slab the kernel cannot reclaim
	slabRecKB    int64 // SReclaimable — dentries/inodes the kernel CAN reclaim (selfheal-alert-coverage)
	pageTablesKB int64 // PageTables + SecPageTables (pagetables-memory-guard)
	parsed       bool  // at least MemTotal + MemAvailable seen
}

// readMeminfo parses <ProcRoot>/meminfo once for every consumer —
// MemTotal/MemAvailable drive the free-ratio floor, SUnreclaim the
// kernel-slab-leak slab-leak guard. ok=false semantics live on the callers:
// a missing MemTotal or MemAvailable means "unreadable".
func readMeminfo(d *wdeps.Deps) memInfo {
	var m memInfo
	mi, err := procfs.ReadMeminfo(filepath.Join(d.Cfg.ProcRoot, "meminfo"))
	if err != nil || !mi.HasMemTotal || !mi.HasMemAvailable || mi.MemTotalKB == 0 {
		return m
	}
	m.totalKB = int64(mi.MemTotalKB)
	m.availKB = int64(mi.MemAvailableKB)
	m.slabUnrecKB = int64(mi.SUnreclaimKB)
	m.slabRecKB = int64(mi.SReclaimableKB)
	m.pageTablesKB = int64(mi.PageTablesKB + mi.SecPageTablesKB)
	m.parsed = true
	return m
}

// guardKernelSlabLeak is the kernel-slab-leak kernel slab-leak guard: while
// SUnreclaim/MemTotal sits above slabLeakEnterRatio the
// state-kernel-slab-leak latch is held and a 1h-budgeted
// drop_caches write ("2" — dentries+inodes) tries to hand the
// reclaimable share back. The latch is the PSI evictor's circuit
// breaker — a kernel leaking unreclaimable slab is a kernel bug,
// not a pod-size problem, and evicting workloads cannot fix it.
// Hysteresis: enter >0.35, clear <=0.25; between the two the latch
// (and its drop-caches cadence) simply persists. Returns true while
// the latch is held.
func guardKernelSlabLeak(d *wdeps.Deps, m memInfo) bool {
	return guardKernelSlabLeakCtx(context.Background(), d, m)
}

func guardKernelSlabLeakCtx(ctx context.Context, d *wdeps.Deps, m memInfo) bool {
	// pagetables-memory-guard: PageTables/SecPageTables count toward the kernel-memory
	// numerator — they are unreclaimable-by-drop_caches kernel memory
	// like SUnreclaim, and a pagetable leak must trip the same latch.
	kernelKB := m.slabUnrecKB + m.pageTablesKB
	ratio := float64(kernelKB) / float64(m.totalKB)
	latched := d.State.Exists(latchdefs.LatchKernelSlabLeak)
	switch {
	case ratio > slabLeakEnterRatio:
		latched = true
	case ratio <= slabLeakClearRatio:
		if latched {
			d.State.Exit(latchdefs.LatchKernelSlabLeak, nil)
		}
		latched = false
	}
	if !latched {
		return false
	}
	// EnterFresh refreshes the latch mtime every cycle it is held —
	// the janitor's 24h reap must not retire a live condition.
	if d.State.EnterFresh(latchdefs.LatchKernelSlabLeak,
		fmt.Sprintf("sunreclaim_ratio=%.3f", ratio)) {
		// NPD contract parity: the ACTION line announces the
		// latch entry (nodereporter maps STATE-ENTER too).
		d.State.AppendLog(fmt.Sprintf(
			latchdefs.ActionEntryPrefix(latchdefs.LatchKernelSlabLeak)+
				"sunreclaim_ratio=%.3f sunreclaim_kb=%d pagetables_kb=%d memtotal_kb=%d",
			ratio, m.slabUnrecKB, m.pageTablesKB, m.totalKB))
	}
	if d.State.RateTrySpend("last-slab-drop-caches", slabDropCachesInterval) {
		dropKernelCachesCtx(ctx, d)
	}
	return true
}

// dropKernelCaches writes "2" to <ProcRoot>/sys/vm/drop_caches —
// frees dentries/inodes/slab caches. Best-effort: a write failure
// is logged suspect and never counted as an action — the budget
// marker is already spent either way (rate_spend parity).
func dropKernelCaches(d *wdeps.Deps) {
	dropKernelCachesCtx(context.Background(), d)
}

func dropKernelCachesCtx(ctx context.Context, d *wdeps.Deps) {
	p := filepath.Join(d.Cfg.ProcRoot, "sys", "vm", "drop_caches")
	if err := d.WriteSysctl(ctx, p, "2\n"); err != nil {
		d.State.AppendLog(fmt.Sprintf(
			"suspect: kernel-slab-leak drop_caches write %s failed: %v",
			p, err))
		return
	}
	d.State.AppendLog("ACTION: kernel-slab-leak wrote 2 to sys/vm/drop_caches")
	d.Actions.WithLabelValues(wdeps.CheckPSIThrash, "drop_caches").Inc()
}

// dentryStateUnused reads <ProcRoot>/sys/fs/dentry-state field 2
// (nr_unused — dentries the kernel has already unlinked but not yet
// reclaimed). Delegates to the shared wdeps helper.
func dentryStateUnused(d *wdeps.Deps) int64 {
	return wdeps.DentryStateUnused(d.Cfg.ProcRoot)
}

// guardNegativeDentry is the selfheal-alert-coverage negative-dentry SLAB reclaim: churn
// workloads (build pods, log shippers, volume mounts) leave millions
// of unlinked dentries/inodes sitting in reclaimable slab. Even when
// MemAvailable is still healthy (>15%), millions of unused dentries
// fragment the buddy allocator and trigger high-order page allocation
// failures. Reclaim triggers on a 30m budget via drop_caches=2 (frees
// dentries and inodes, NOT pagecache, so no re-read storm) when either:
//   - legacy low-memory pressure: nr_unused > 1.5M && SReclaimable > 3GiB && MemAvailable < 15%
//   - proactive defrag: nr_unused > 2.5M (any MemAvailable/SReclaimable), or
//     nr_unused > 1.5M && SReclaimable > 2GiB (any MemAvailable).
//
// The gauge (node_agent_dentry_unused_count) publishes EVERY
// readable cycle — the alert watches the pressure even when the
// reclaim gate stays shut. A missing dentry-state (non-Linux test
// host, odd kernel) leaves the last value, never a fake 0.
func guardNegativeDentry(d *wdeps.Deps, m memInfo) {
	guardNegativeDentryCtx(context.Background(), d, m)
}

func guardNegativeDentryCtx(ctx context.Context, d *wdeps.Deps, m memInfo) {
	n := dentryStateUnused(d)
	if n < 0 {
		return
	}
	d.Series.DentryUnusedCount = n
	availRatio := float64(m.availKB) / float64(m.totalKB)
	lowMemPressure := n > dentryUnusedMin &&
		m.slabRecKB > dentryReclaimMinKB &&
		availRatio < dentryMemAvailRatio
	proactiveDefrag := n > dentryUnusedHighWater ||
		(n > dentryUnusedMin && m.slabRecKB > dentryProactiveReclaimKB)
	if !lowMemPressure && !proactiveDefrag {
		return
	}
	if !d.State.RateTrySpend("last-dentry-drop-caches", dentryDropInterval) {
		return
	}
	p := filepath.Join(d.Cfg.ProcRoot, "sys", "vm", "drop_caches")
	if err := d.WriteSysctl(ctx, p, "2\n"); err != nil {
		d.State.AppendLog(fmt.Sprintf(
			"suspect: negative-dentry drop_caches write %s failed: %v",
			p, err))
		return
	}
	d.State.AppendLog(fmt.Sprintf(
		"ACTION: negative-dentry wrote 2 to sys/vm/drop_caches — nr_unused=%d sreclaimable_kb=%d memavail_ratio=%.3f",
		n, m.slabRecKB, availRatio))
	d.Actions.WithLabelValues(wdeps.CheckPSIThrash, "dentry_drop_caches").Inc()
}

// podCgroupRel returns the pod's cgroup-v2 path relative to
// CgroupRoot — the /proc/<pid>/cgroup `0::` line walked up to and
// including the pod<uid> component (kubepods-*.slice naming embeds
// the uid with underscores). memory.current on THAT cgroup is the
// pod's real footprint: it counts every container plus pod
// overhead exactly once, where summing /proc VmRSS per pid
// double-counts CoW-shared pages. "" when the line or component is
// absent (v1 hierarchy, non-pod cgroup).
func podCgroupRel(d *wdeps.Deps, pid int, uid string) string {
	data, err := os.ReadFile(d.Proc.File(pid, "cgroup"))
	if err != nil {
		return ""
	}
	want := "pod" + strings.ReplaceAll(uid, "-", "_")
	for line := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(line, "0::") {
			continue
		}
		rel := strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line, "0::")), "/")
		parts := strings.Split(rel, "/")
		for i, p := range parts {
			if strings.Contains(p, want) {
				return strings.Join(parts[:i+1], "/")
			}
		}
	}
	return ""
}

// podMemoryCurrent reads the pod cgroup's memory.current — the
// kernel-accounted byte total for the whole pod, immune to the CoW
// double-counting a VmRSS sum suffers. 0 when the cgroup file is
// unreadable or unparsable — callers treat 0 as "below the floor",
// never evicting on inconclusive memory evidence.
func podMemoryCurrent(d *wdeps.Deps, rel string) int64 {
	if rel == "" {
		return 0
	}
	p, err := procfs.JoinConfinedHostPath(d.Cfg.Runtime.CgroupRoot, filepath.Join(rel, "memory.current"))
	if err != nil {
		return 0
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// PSIThrashCheck is the psi-memory-thrash memory-thrash evictor as a Check; it
// owns the thrash streak (ex-Hygiene.psiThrashFails).
type PSIThrashCheck struct {
	d     *wdeps.Deps
	fails int
}

// Name returns the check label / WD_SIG key.
func (c *PSIThrashCheck) Name() string { return wdeps.CheckPSIThrash }

// Run executes one psi-memory-thrash round.
func (c *PSIThrashCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckPSIThrash) {
		return
	}
	avg60, psiOK := psiMemoryFullAvg60(c.d)
	m := readMeminfo(c.d)
	if !m.parsed {
		// meminfo unreadable — inconclusive, keep streak/latch
		// exactly like a failed probe (a transient read error must
		// not clear a live latch).
		c.d.CycleResult(wdeps.CheckPSIThrash, "abort")
		return
	}
	// pagetables-memory-guard: publish the page-table footprint for
	// node_agent_pagetables_bytes — set before the PSI early-outs so
	// the series stays live on PSI-less kernels too.
	c.d.PageTablesBytes = m.pageTablesKB * 1024
	// kernel-slab-leak: the slab-leak guard runs on EVERY readable-meminfo
	// cycle — its latch is this check's eviction circuit breaker,
	// and it must arm even on kernels without PSI or while PSI is
	// quiet (a kernel slab leak is a kernel problem, not a PSI one).
	slabLeaking := guardKernelSlabLeakCtx(ctx, c.d, m)
	// selfheal-alert-coverage: the negative-dentry reclaim rides the same readable-
	// meminfo gate — it needs SReclaimable + MemAvailable, and a
	// kernel without PSI still has dentries worth dropping.
	guardNegativeDentryCtx(ctx, c.d, m)
	if !psiOK {
		// PSI disabled on this kernel — the whole thrash check is
		// dormant, but the slab guard above still evaluated.
		c.d.CycleResult(wdeps.CheckPSIThrash, "abort")
		return
	}
	free := float64(m.availKB) / float64(m.totalKB)
	earlyRatio := c.d.Cfg.Pressure.PSIEarlyMemAvailRatio
	thrash := avg60 > c.d.Cfg.Pressure.PSIFullAvg60 &&
		(free < c.d.Cfg.Pressure.MemFreeMinRatio ||
			(c.d.Cfg.Pressure.PSIEarlyEvictEnabled && earlyRatio > 0 && free <= earlyRatio))
	if !thrash {
		if avg60 > c.d.Cfg.Pressure.PSIFullAvg60 && earlyRatio > 0 && free <= earlyRatio {
			c.d.State.SuspectLog("psi-memory-early-warning", fmt.Sprintf(
				"suspect: psi-memory-thrash early warning psi_full_avg60=%.1f mem_avail=%.3f <= early_threshold=%.3f",
				avg60, free, earlyRatio), 15*time.Minute)
		}
		c.fails = 0
		c.d.State.Exit(latchdefs.LatchPSIMemoryThrash, nil)
		c.d.CycleResult(wdeps.CheckPSIThrash, "ok")
		return
	}
	if c.d.StreakPending(&c.fails, fmt.Sprintf(
		"suspect: psi-memory-thrash psi_full_avg60=%.1f mem_free=%.3f",
		avg60, free)) {
		c.d.CycleResult(wdeps.CheckPSIThrash, "ok")
		return
	}
	if c.d.State.EnterFresh(latchdefs.LatchPSIMemoryThrash,
		fmt.Sprintf("psi_full_avg60=%.1f mem_free=%.3f", avg60, free)) {
		// NPD contract: nodereporter maps this line to the
		// NodeMemoryPSIThrashing Event + problem_counter — logged
		// once per latch entry (wdeps.CheckCiliumMTU parity).
		c.d.State.AppendLog(fmt.Sprintf(
			latchdefs.ActionEntryPrefix(latchdefs.LatchPSIMemoryThrash)+
				"psi_full_avg60=%.1f mem_free=%.3f fails=%d",
			avg60, free, c.fails))
	}
	if !e.APIOK {
		c.d.State.AppendLog("suspect: psi-memory-thrash but API unreachable — skip pod evict")
		c.d.CycleResult(wdeps.CheckPSIThrash, "ok")
		return
	}
	if slabLeaking {
		// The kernel is leaking unreclaimable slab — evicting a
		// pod cannot fix that and would only remove capacity the
		// node needs to recover. drop_caches owns the reclaim;
		// the latch stays so the condition remains visible.
		c.d.State.AppendLog("suspect: psi-memory-thrash pod evict suppressed - kernel-slab-leak latched")
		c.d.CycleResult(wdeps.CheckPSIThrash, "ok")
		return
	}
	pids, pidsOK := c.d.CyclePIDs(e)
	if !pidsOK {
		c.d.CycleResult(wdeps.CheckPSIThrash, "inconclusive")
		return
	}
	candidates := rankedRSSPods(c.d, e.Pods, pids)
	if len(candidates) == 0 {
		// No eligible victim above the memory floor — latch only;
		// the kernel OOM verdict then stands (nothing ours worth
		// giving it).
		c.d.CycleResult(wdeps.CheckPSIThrash, "ok")
		return
	}
	if c.d.Cfg.Client == nil {
		c.d.State.AppendLog("suspect: psi-memory-thrash pod evict skipped — kubernetes client nil")
		c.d.CycleResult(wdeps.CheckPSIThrash, "abort")
		return
	}
	// L1↔L3 hold: check maintenance BEFORE attempting eviction so a
	// drain does not burn last-psi-evict.
	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.AppendLog("cleanup: psi-memory-thrash evict held — " +
			"cluster maintenance in progress")
		c.d.CycleResult(wdeps.CheckPSIThrash, "ok")
		return
	}
	if !c.d.State.RateOK("last-psi-evict", psiEvictInterval) {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: psi-memory-thrash victim %s/%s mem=%d - in evict cooldown (<15m), skip",
			candidates[0].pod.Namespace, candidates[0].pod.Name, candidates[0].mem))
		c.d.CycleResult(wdeps.CheckPSIThrash, "ok")
		return
	}
	// Walk ranked candidates: skip HTTP 429 (PDB-blocked) victims so a
	// PDB-protected top consumer never starves eviction of #2, and spend
	// the 15m cooldown ONLY on eviction success.
	for _, cand := range candidates {
		ev := kubeutil.EvictPodV1(cand.pod)
		err := c.d.Cfg.Client.PolicyV1().Evictions(cand.pod.Namespace).Evict(ctx, ev)
		if err == nil {
			c.d.State.RateSpend("last-psi-evict")
			c.d.State.AppendLog(fmt.Sprintf(
				"ACTION: psi-memory-thrash evicted pod %s/%s - mem=%d bytes, psi_full_avg60=%.1f mem_free=%.3f",
				cand.pod.Namespace, cand.pod.Name, cand.mem, avg60, free))
			c.d.Actions.WithLabelValues(wdeps.CheckPSIThrash, "pod_evict").Inc()
			break
		}
		if apierrors.IsTooManyRequests(err) {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: psi-memory-thrash evict %s/%s blocked by PDB (429): %v — trying next candidate",
				cand.pod.Namespace, cand.pod.Name, err))
			continue
		}
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: psi-memory-thrash evict %s/%s failed: %v",
			cand.pod.Namespace, cand.pod.Name, err))
		break
	}
	c.d.CycleResult(wdeps.CheckPSIThrash, "ok")
}
