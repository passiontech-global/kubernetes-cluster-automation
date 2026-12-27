// cgroup_memory_max_livelock.go — Wave 3 P2 #6 (global #14) cgroup v2
// memory.max file-backed page-cache direct-reclaim livelock & memory.min
// overcommit guard (wdeps.CheckCgroupMemoryMaxLivelock).
//
// Detects pod cgroups under kubepods.slice stuck in direct reclaim at
// memory.max without triggering OOMKill (memory.events:max growth +
// memory.pressure full avg60 > 40% + oom_kill unchanged for >= 5m), and
// observes sum(pod memory.min) / node MemTotal (> 80% risks kswapd starvation).
//
// Strictly observe-only by default; optional opt-in PDB-safe pod eviction
// behind NODE_HOST_AGENT_MEMORY_MAX_LIVELOCK_EVICT_ENABLED=true is restricted
// to multi-replica Deployment (ReplicaSet-owned) pods with >= 1 Ready sibling
// on a 30m cooldown and respects CycleHoldLocalAction.
package runtime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	memMaxLivelockPSIFullAvg60   = 40.0
	memMaxLivelockSustainWindow  = 5 * time.Minute
	memMaxLivelockEventCooldown  = 30 * time.Minute
	memMaxLivelockEventPrefix    = "last-memmax-livelock-event-"
	memMaxLivelockEvictCooldown  = 30 * time.Minute
	memMaxLivelockEvictBudgetKey = "last-memmax-livelock-evict"
	memMinOvercommitWarnRatio    = 0.80
	memMinMaxWalkDirs            = 8192
)

type memMaxSample struct {
	maxEvents   int64
	oomKill     int64
	since       time.Time
	initialized bool
}

// CgroupMemoryMaxLivelockCheck detects sustained cgroup v2 memory.max
// direct-reclaim livelocks and kubepods.slice memory.min overcommit.
type CgroupMemoryMaxLivelockCheck struct {
	d     *wdeps.Deps
	state map[string]memMaxSample
}

// NewCgroupMemoryMaxLivelock builds the Wave 3 memory.max direct-reclaim livelock check.
func NewCgroupMemoryMaxLivelock(d *wdeps.Deps) *CgroupMemoryMaxLivelockCheck {
	return &CgroupMemoryMaxLivelockCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *CgroupMemoryMaxLivelockCheck) Name() string {
	return wdeps.CheckCgroupMemoryMaxLivelock
}

// Run evaluates one cgroup-memory-max-livelock pass across kubepods.slice.
func (c *CgroupMemoryMaxLivelockCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCgroupMemoryMaxLivelock) {
		return
	}
	c.d.State.PruneExpiredBudgets(memMaxLivelockEventPrefix, memMaxLivelockEventCooldown)
	kubepods := filepath.Join(c.d.Cfg.Runtime.CgroupRoot, "kubepods.slice")
	if _, err := os.Stat(kubepods); err != nil {
		c.d.CycleResult(wdeps.CheckCgroupMemoryMaxLivelock, "abort")
		return
	}
	dirs, err := e.MemoPodSliceDirs(kubepods, podSliceDirsChecked)
	if err != nil {
		c.d.CycleResult(wdeps.CheckCgroupMemoryMaxLivelock, "abort")
		return
	}
	if c.state == nil {
		c.state = map[string]memMaxSample{}
	}

	now := c.d.Cfg.Seams.Host.Clock.Now()
	seen := make(map[string]bool, len(dirs))
	var livelockUIDs []string

	for _, dir := range dirs {
		seen[dir] = true
		samp := e.MemoPodCgroupMem(dir, scanPodCgroupMem)
		if samp.EventsErr != nil || !samp.HasMax || !samp.PSIOK {
			continue
		}
		prev := c.state[dir]
		if !prev.initialized {
			c.state[dir] = memMaxSample{
				maxEvents:   samp.Max,
				oomKill:     samp.OOMKill,
				initialized: true,
			}
			continue
		}

		maxGrew := samp.Max > prev.maxEvents
		oomUnchanged := samp.OOMKill == prev.oomKill
		psiHigh := samp.PSI.FullAvg60 > memMaxLivelockPSIFullAvg60
		livelocking := maxGrew && oomUnchanged && psiHigh

		next := memMaxSample{
			maxEvents:   samp.Max,
			oomKill:     samp.OOMKill,
			initialized: true,
		}
		if livelocking {
			if prev.since.IsZero() {
				next.since = now
			} else {
				next.since = prev.since
			}
			if now.Sub(next.since) >= memMaxLivelockSustainWindow {
				if uid := podUIDFromSlice(dir); uid != "" {
					livelockUIDs = append(livelockUIDs, uid)
				}
			}
		}
		c.state[dir] = next
	}
	for dir := range c.state {
		if !seen[dir] {
			delete(c.state, dir)
		}
	}

	c.observeMemoryMinOvercommit(kubepods)

	if c.d.CgroupMemoryMaxLivelockPods != nil {
		c.d.CgroupMemoryMaxLivelockPods.Set(float64(len(livelockUIDs)))
	}
	if len(livelockUIDs) == 0 {
		c.d.CycleResult(wdeps.CheckCgroupMemoryMaxLivelock, "ok")
		return
	}

	msg := fmt.Sprintf("cgroup v2 memory.max direct-reclaim livelock sustained >=5m on %d pod(s) (sample uid=%s)",
		len(livelockUIDs), livelockUIDs[0])
	c.d.State.SuspectLog(wdeps.CheckCgroupMemoryMaxLivelock, "suspect: "+msg, memMaxLivelockEventCooldown)
	logger().Warn(msg)
	c.d.Actions.WithLabelValues(wdeps.CheckCgroupMemoryMaxLivelock, "detect").Inc()

	if e != nil && e.APIOK {
		podByUID := e.PodByUID()
		for _, uid := range livelockUIDs {
			pod := podByUID[uid]
			if pod == nil {
				continue
			}
			if c.d.Cfg.Client != nil &&
				c.d.State.RateTrySpend(memMaxLivelockEventPrefix+uid, memMaxLivelockEventCooldown) {
				_ = c.d.EmitPodEvent(ctx, pod, "memmax-livelock", "PodMemoryDirectReclaimLivelock",
					"pod cgroup v2 memory.max direct-reclaim livelock sustained >=5m (PSI full avg60 > 40%, oom_kill unchanged)")
			}
		}
		if c.d.Cfg.Runtime.MemoryMaxLivelockEvictEnabled {
			c.tryEvictLivelockedPod(ctx, e, livelockUIDs)
		}
	}

	c.d.CycleResult(wdeps.CheckCgroupMemoryMaxLivelock, "ok")
}

func (c *CgroupMemoryMaxLivelockCheck) observeMemoryMinOvercommit(kubepods string) {
	mi, err := procfs.ReadMeminfo(filepath.Join(c.d.Cfg.ProcRoot, "meminfo"))
	if err != nil || !mi.HasMemTotal || mi.MemTotalKB == 0 {
		return
	}
	memTotalBytes := mi.MemTotalKB * 1024
	budget := memMinMaxWalkDirs
	totalMemMinBytes, readable, truncated := walkKubepodsMemoryMin(kubepods, memTotalBytes, &budget)
	if !readable || truncated {
		return
	}
	ratio := float64(totalMemMinBytes) / float64(memTotalBytes)
	if ratio > memMinOvercommitWarnRatio {
		msg := fmt.Sprintf("kubepods.slice effective memory.min=%d bytes exceeds %.0f%% of MemTotal (ratio=%.2f) — kswapd starvation risk",
			totalMemMinBytes, memMinOvercommitWarnRatio*100, ratio)
		c.d.State.SuspectLog(wdeps.CheckCgroupMemoryMaxLivelock+"-memmin", "suspect: "+msg, memMaxLivelockEventCooldown)
		logger().Warn(msg)
	}
}

func (c *CgroupMemoryMaxLivelockCheck) tryEvictLivelockedPod(ctx context.Context, e *wdeps.CycleEnv, livelockUIDs []string) {
	if c.d.Cfg.Client == nil || c.d.CycleHoldLocalAction(ctx, e) {
		return
	}
	if !c.d.State.RateOK(memMaxLivelockEvictBudgetKey, memMaxLivelockEvictCooldown) {
		return
	}
	podByUID := e.PodByUID()
	for _, uid := range livelockUIDs {
		pod := podByUID[uid]
		if pod == nil {
			continue
		}
		if !wdeps.CanEvictPod(pod, wdeps.EvictPolicy{
			RequireController: true,
			RejectMirror:      true,
			RejectPVC:         true,
		}) {
			continue
		}
		rsName := replicaSetOwnerName(pod)
		if rsName == "" {
			continue // strictly multi-replica Deployment (ReplicaSet-owned) pods only
		}
		if !c.hasReadySibling(ctx, pod, rsName) {
			continue
		}
		if err := c.d.Cfg.Client.PolicyV1().Evictions(pod.Namespace).Evict(ctx, kubeutil.EvictPodV1(pod)); err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: %s evict %s/%s failed: %v",
				wdeps.CheckCgroupMemoryMaxLivelock, pod.Namespace, pod.Name, err))
			continue
		}
		c.d.State.RateSpend(memMaxLivelockEvictBudgetKey)
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: %s evicted Deployment pod %s/%s (memory.max direct-reclaim livelock >=5m, ready sibling verified)",
			wdeps.CheckCgroupMemoryMaxLivelock, pod.Namespace, pod.Name))
		c.d.Actions.WithLabelValues(wdeps.CheckCgroupMemoryMaxLivelock, "pod_evict").Inc()
		return
	}
}

func replicaSetOwnerName(p *corev1.Pod) string {
	for _, ref := range p.OwnerReferences {
		if ref.Kind == "ReplicaSet" && ref.Name != "" {
			return ref.Name
		}
	}
	return ""
}

func (c *CgroupMemoryMaxLivelockCheck) hasReadySibling(ctx context.Context, victim *corev1.Pod, rsName string) bool {
	if c.d.Cfg.Client == nil {
		return false
	}
	list, err := c.d.Cfg.Client.CoreV1().Pods(victim.Namespace).List(ctx, metav1.ListOptions{ResourceVersion: "0"})
	if err != nil {
		return false
	}
	for i := range list.Items {
		other := &list.Items[i]
		if other.UID == victim.UID || other.DeletionTimestamp != nil || other.Status.Phase != corev1.PodRunning {
			continue
		}
		if replicaSetOwnerName(other) == rsName && wdeps.PodReady(other) {
			return true
		}
	}
	return false
}

// readCgroupMemoryMin matches hostmetrics/collect_memory_min.go: parses
// numeric byte values and distinguishes "max" (delegated protection) from
// finite values.
func readCgroupMemoryMin(dir string) (val uint64, isMax, ok bool) {
	b, err := os.ReadFile(filepath.Join(dir, "memory.min")) // #nosec G304 -- cgroup v2 path under CgroupRoot
	if err != nil {
		return 0, false, false
	}
	raw := strings.TrimSpace(string(b))
	if raw == "" {
		return 0, false, false
	}
	if raw == "max" {
		return 0, true, true
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, false, false
	}
	return v, false, true
}

// walkKubepodsMemoryMin mirrors hostmetrics/collect_memory_min.go: recursively
// computes effective cgroup v2 memory.min under dir matching Linux kernel
// clamping semantics:
//   - For finite non-"max" own memory.min: returns min(ownMin, parentCap)
//     directly (0 if ownMin==0), because Linux protects the subtree up to
//     min(ownMin, parentCap) regardless of whether children set memory.min.
//   - For "max" (delegated protection): sums effective child protection clamped
//     to parentCap, returning 0 when there are no child cgroups (avoiding
//     false overcommit warnings on empty max-delegated slices).
//   - Propagates truncated=true if the directory walk budget hits 0.
func walkKubepodsMemoryMin(dir string, parentCap uint64, budget *int) (bytes uint64, readable, truncated bool) {
	if *budget <= 0 {
		return 0, false, true
	}
	*budget--

	ownMin, ownMax, ownOK := readCgroupMemoryMin(dir)
	if ownOK && !ownMax {
		if ownMin == 0 {
			return 0, true, false
		}
		return min(ownMin, parentCap), true, false
	}

	effCap := parentCap
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, false, false
	}
	var childSum uint64
	var anyChildOK bool
	for _, e := range entries {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if *budget <= 0 {
			return 0, false, true
		}
		cMin, cOK, cTrunc := walkKubepodsMemoryMin(filepath.Join(dir, e.Name()), effCap, budget)
		if cTrunc {
			return 0, false, true
		}
		if cOK {
			anyChildOK = true
			if ^uint64(0)-childSum < cMin {
				childSum = ^uint64(0)
			} else {
				childSum += cMin
			}
		}
	}
	if !ownOK && !anyChildOK {
		return 0, false, false
	}
	if !anyChildOK {
		return 0, true, false
	}
	return min(childSum, effCap), true, false
}
