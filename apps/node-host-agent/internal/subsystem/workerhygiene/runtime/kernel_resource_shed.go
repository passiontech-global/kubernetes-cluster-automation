package runtime

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	kernelShedWarnThreshold   = 0.85
	kernelShedEvictThreshold  = 0.90
	kernelShedPodShareMin     = 0.50
	kernelShedSustainDuration = 2 * time.Minute
	kernelShedOwnerCooldown   = 30 * time.Minute
	kernelShedCooldownPrefix  = "kernel-resource-shed-owner-"
)

// KernelResourceShedCheck is the strictly opt-in runaway-stateless pod
// PID/inotify shedder. It stays dormant unless
// NODE_HOST_AGENT_KERNEL_RESOURCE_SHED_ENABLED=true.
type KernelResourceShedCheck struct {
	d                *wdeps.Deps
	pidHighSince     time.Time
	inotifyHighSince time.Time
}

// Name returns wdeps.CheckKernelResourceShed.
func (c *KernelResourceShedCheck) Name() string { return wdeps.CheckKernelResourceShed }

// Run checks host PID and inotify utilization against kernel ceilings and
// UID-evicts a single dominant stateless non-Guaranteed controller-owned pod
// once sustained >85% pressure (>=2m) crosses >90% host utilization.
func (c *KernelResourceShedCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckKernelResourceShed) {
		return
	}
	if !c.d.Cfg.Runtime.KernelResourceShedEnabled {
		c.d.CycleResult(wdeps.CheckKernelResourceShed, "disabled")
		return
	}
	c.d.State.PruneExpiredBudgets(kernelShedCooldownPrefix, kernelShedOwnerCooldown)

	now := c.d.Cfg.Seams.Host.Clock.Now()
	pids, pidsOK := c.d.CyclePIDs(e)

	pidEval := c.evalHostPIDs(e, pids, pidsOK)
	inotifyEval := c.evalHostInotify(e, pids, pidsOK)

	updateSustain(&c.pidHighSince, pidEval.ok, pidEval.ratio, now)
	updateSustain(&c.inotifyHighSince, inotifyEval.ok, inotifyEval.ratio, now)

	if !pidEval.ok && !inotifyEval.ok {
		c.d.CycleResult(wdeps.CheckKernelResourceShed, "inconclusive")
		return
	}

	var triggered *shedAxisEval
	if pidEval.ok && pidEval.ratio > kernelShedEvictThreshold &&
		!c.pidHighSince.IsZero() && now.Sub(c.pidHighSince) >= kernelShedSustainDuration {
		triggered = &pidEval
	}
	if inotifyEval.ok && inotifyEval.ratio > kernelShedEvictThreshold &&
		!c.inotifyHighSince.IsZero() && now.Sub(c.inotifyHighSince) >= kernelShedSustainDuration {
		if triggered == nil || inotifyEval.ratio > triggered.ratio {
			triggered = &inotifyEval
		}
	}
	if triggered == nil {
		c.d.CycleResult(wdeps.CheckKernelResourceShed, "ok")
		return
	}

	if e == nil || !e.APIOK || c.d.Cfg.Client == nil {
		c.d.CycleResult(wdeps.CheckKernelResourceShed, "inconclusive")
		return
	}

	c.maybeEvictDominantPod(ctx, e, *triggered)
	c.d.CycleResult(wdeps.CheckKernelResourceShed, "ok")
}

func updateSustain(since *time.Time, ok bool, ratio float64, now time.Time) {
	if !ok {
		return
	}
	if ratio > kernelShedWarnThreshold {
		if since.IsZero() {
			*since = now
		}
		return
	}
	*since = time.Time{}
}

type shedAxisEval struct {
	axis      string
	ok        bool
	hostUsed  int64
	hostLimit int64
	ratio     float64
	byPodUID  map[string]int64
}

func (c *KernelResourceShedCheck) evalHostPIDs(e *wdeps.CycleEnv, pids []int, pidsOK bool) shedAxisEval {
	pidMax, ok := readInotifySysctl(filepath.Join(c.d.Cfg.ProcRoot, "sys", "kernel", "pid_max"))
	if !ok || pidMax <= 0 {
		return shedAxisEval{axis: "pids"}
	}
	byPod := map[string]int64{}
	var podSum int64

	kubepods := filepath.Join(c.d.Cfg.Runtime.CgroupRoot, "kubepods.slice")
	if dirs, err := e.MemoPodSliceDirs(kubepods, podSliceDirsChecked); err == nil {
		for _, podDir := range dirs {
			uid := podUIDFromSlice(podDir)
			if uid == "" {
				continue
			}
			if cur, ok := readInotifySysctl(filepath.Join(podDir, "pids.current")); ok && cur >= 0 {
				byPod[uid] += cur
				podSum += cur
			}
		}
	}
	if len(byPod) == 0 && pidsOK {
		for _, pid := range pids {
			if uid, has := wdeps.PodUIDForPID(c.d, pid); has && uid != "" {
				byPod[uid]++
				podSum++
			}
		}
	}

	rootCur, _ := readInotifySysctl(filepath.Join(c.d.Cfg.Runtime.CgroupRoot, "pids.current"))
	hostUsed := max(rootCur, podSum)
	if pidsOK {
		hostUsed = max(hostUsed, int64(len(pids)))
	}
	if hostUsed <= 0 && !pidsOK {
		return shedAxisEval{axis: "pids"}
	}
	return shedAxisEval{
		axis:      "pids",
		ok:        true,
		hostUsed:  hostUsed,
		hostLimit: pidMax,
		ratio:     float64(hostUsed) / float64(pidMax),
		byPodUID:  byPod,
	}
}

func (c *KernelResourceShedCheck) evalHostInotify(e *wdeps.CycleEnv, pids []int, pidsOK bool) shedAxisEval {
	if !pidsOK {
		return shedAxisEval{axis: "inotify"}
	}
	inotifyDir := filepath.Join(c.d.Cfg.ProcRoot, "sys", "fs", "inotify")
	instMax, okI := readInotifySysctl(filepath.Join(inotifyDir, "max_user_instances"))
	watchMax, okW := readInotifySysctl(filepath.Join(inotifyDir, "max_user_watches"))
	if !okI && !okW {
		return shedAxisEval{axis: "inotify"}
	}

	var nowFn func() time.Time
	if c.d.Cfg.Seams.Host.Clock != nil {
		nowFn = c.d.Cfg.Seams.Host.Clock.Now
	}
	snap := procfs.SharedFDCache(c.d.Cfg.ProcRoot, nowFn).Snapshot(inotifyFDTTL)
	if snap == nil || !snap.ProcOK || snap.Partial {
		snap = c.d.Proc.ScanFDs(pids)
		if snap == nil || !snap.ProcOK || snap.Partial {
			return shedAxisEval{axis: "inotify"}
		}
	}

	var allowed map[int]bool
	if e != nil && e.PidsOnce != nil {
		allowed = make(map[int]bool, len(pids))
		for _, pid := range pids {
			allowed[pid] = true
		}
	}

	var totalInst, totalWatch int64
	podInst := map[string]int64{}
	podWatch := map[string]int64{}
	uidCache := map[int]string{}
	for _, entry := range snap.Inotify {
		if allowed != nil && !allowed[entry.PID] {
			continue
		}
		totalInst++
		totalWatch += entry.Watches
		uid, seen := uidCache[entry.PID]
		if !seen {
			if resolved, ok := wdeps.PodUIDForPID(c.d, entry.PID); ok {
				uid = resolved
			}
			uidCache[entry.PID] = uid
		}
		if uid != "" {
			podInst[uid]++
			podWatch[uid] += entry.Watches
		}
	}

	instEval := shedAxisEval{
		axis:      "inotify_instances",
		ok:        okI && instMax > 0,
		hostUsed:  totalInst,
		hostLimit: instMax,
		byPodUID:  podInst,
	}
	if instEval.ok {
		instEval.ratio = float64(totalInst) / float64(instMax)
	}
	watchEval := shedAxisEval{
		axis:      "inotify_watches",
		ok:        okW && watchMax > 0,
		hostUsed:  totalWatch,
		hostLimit: watchMax,
		byPodUID:  podWatch,
	}
	if watchEval.ok {
		watchEval.ratio = float64(totalWatch) / float64(watchMax)
	}

	if watchEval.ok && (!instEval.ok || watchEval.ratio >= instEval.ratio) {
		return watchEval
	}
	return instEval
}

func (c *KernelResourceShedCheck) maybeEvictDominantPod(ctx context.Context, e *wdeps.CycleEnv, eval shedAxisEval) {
	if eval.hostUsed <= 0 || len(eval.byPodUID) == 0 {
		return
	}
	podByUID := e.PodByUID()
	var (
		victim      *corev1.Pod
		victimUsage int64
		victimShare float64
		victimOwner string
	)
	for uid, used := range eval.byPodUID {
		share := float64(used) / float64(eval.hostUsed)
		if share <= kernelShedPodShareMin {
			continue
		}
		pod := podByUID[uid]
		if pod == nil || !eligibleForKernelResourceShed(pod) {
			continue
		}
		if victim == nil || share > victimShare {
			victim = pod
			victimUsage = used
			victimShare = share
			victimOwner = controllerOwnerRateKey(pod)
		}
	}
	if victim == nil {
		return
	}
	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.AppendLog("cleanup: kernel-resource-shed evict held — cluster maintenance in progress")
		return
	}
	rateKey := kernelShedCooldownPrefix + victimOwner
	if !c.d.State.RateTrySpend(rateKey, kernelShedOwnerCooldown) {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: kernel-resource-shed offender %s/%s (%s=%.0f%%) skipped by 30m owner cooldown (%s)",
			victim.Namespace, victim.Name, eval.axis, victimShare*100, victimOwner))
		return
	}

	ev := kubeutil.EvictPodV1(victim)
	if err := c.d.Cfg.Client.PolicyV1().Evictions(victim.Namespace).Evict(ctx, ev); err != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: %s evict %s/%s failed: %v",
			wdeps.CheckKernelResourceShed, victim.Namespace, victim.Name, err))
		return
	}

	note := fmt.Sprintf(
		"Runaway %s offender evicted via opt-in shedder: pod=%s/%s usage=%d/%d host=%.1f%% share=%.1f%% owner=%s",
		eval.axis, victim.Namespace, victim.Name, victimUsage, eval.hostUsed,
		eval.ratio*100, victimShare*100, victimOwner,
	)
	_ = c.d.EmitPodEvent(ctx, victim, "kernel-resource-shed", "KernelResourceShed", note)
	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: %s evicted %s/%s axis=%s usage=%d host=%d/%d (%.1f%% node, %.1f%% share)",
		wdeps.CheckKernelResourceShed, victim.Namespace, victim.Name,
		eval.axis, victimUsage, eval.hostUsed, eval.hostLimit,
		eval.ratio*100, victimShare*100))
	c.d.Actions.WithLabelValues(wdeps.CheckKernelResourceShed, "pod_evict").Inc()
}

func eligibleForKernelResourceShed(pod *corev1.Pod) bool {
	if pod == nil || pod.Status.QOSClass == corev1.PodQOSGuaranteed {
		return false
	}
	return wdeps.CanEvictPod(pod, wdeps.EvictPolicy{
		RequireController: true,
		RejectMirror:      true,
		RejectPVC:         true,
	})
}

func controllerOwnerRateKey(pod *corev1.Pod) string {
	ref := metav1.GetControllerOf(pod)
	if ref == nil {
		return sanitizeRateToken(pod.Namespace + "_" + pod.Name)
	}
	return sanitizeRateToken(pod.Namespace + "_" + ref.Kind + "_" + ref.Name)
}

func sanitizeRateToken(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}
