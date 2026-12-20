// cgroup_pids_freeze.go — Wave 13A.5 per-pod cgroup.freeze wedge and
// pids.max fork-bomb guards (wdeps.CheckCgroupPidsFreeze,
// latchdefs.LatchCgroupFrozenWedge, latchdefs.LatchPodCgroupPidsPressure).
//
// 100% pure cgroup v2 sysfs walk under <CgroupRoot>/kubepods.slice.
// Strictly presence-gated: if cgroup v2 cgroup.controllers or kubepods.slice
// is absent, immediately no-ops. Maps pod/container cgroups onto live node
// pods (e.PodByUID()), skipping Terminating and non-Running pods.
//
// Remediation switches:
//   - EnvCgroupThawEnabled (default true, opt-out with "false"): writes "0"
//     to cgroup.freeze behind HoldLocalAction + per-pod cooldown.
//   - EnvPidsPressureEvictEnabled (false): opt-in evicts non-system, non-mirror
//     offending pods via PolicyV1().Evictions().Evict behind HoldLocalAction +
//     per-pod cooldown + kubeutil.UIDDeleteOptions.
package runtime

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

const (
	cgroupPidsFreezeConfirmCycles = 2
	pidsPressurePctThreshold      = 90
	pidsPressureMaxGaugeSeries    = 10
	cgroupThawCooldownPrefix      = "last-cgroup-thaw-"
	cgroupThawCooldown            = 10 * time.Minute
	pidsEvictCooldownPrefix       = "last-pids-pressure-evict-"
	pidsEvictCooldown             = 15 * time.Minute
	cgroupPidsSuspectCadence      = 30 * time.Minute
)

type frozenPodHit struct {
	pod        *corev1.Pod
	freezeDir  string
	target     string
	selfFrozen bool
}

type pidsOffender struct {
	pod       *corev1.Pod
	namespace string
	podName   string
	container string
	cur       int64
	max       int64
	ratio     float64
}

// CgroupPidsFreezeCheck detects Running non-Terminating pods wedged by
// cgroup.freeze==1 or approaching pids.max fork-bomb exhaustion (>=90%).
type CgroupPidsFreezeCheck struct {
	d             *wdeps.Deps
	freezeStreaks ledger.StreakLedger
	pidsStreaks   ledger.StreakLedger
}

// NewCgroupPidsFreeze builds the Wave-13A cgroup.freeze wedge and pids.max guard.
func NewCgroupPidsFreeze(d *wdeps.Deps) *CgroupPidsFreezeCheck {
	return &CgroupPidsFreezeCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *CgroupPidsFreezeCheck) Name() string { return wdeps.CheckCgroupPidsFreeze }

// Run executes one pure cgroup v2 sysfs walk over kubepods.slice.
func (c *CgroupPidsFreezeCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCgroupPidsFreeze) {
		return
	}
	cgRoot := c.d.Cfg.Runtime.CgroupRoot
	if _, err := os.Stat(filepath.Join(cgRoot, "cgroup.controllers")); err != nil {
		c.handlePresenceFailure(err, "cgroup.controllers")
		return
	}
	kubepods := filepath.Join(cgRoot, "kubepods.slice")
	if _, err := os.Stat(kubepods); err != nil {
		c.handlePresenceFailure(err, "kubepods.slice")
		return
	}
	if e == nil || !e.APIOK {
		c.d.CycleResult(wdeps.CheckCgroupPidsFreeze, "abort")
		return
	}

	dirs, err := e.MemoPodSliceDirs(kubepods, podSliceDirsChecked)
	if err != nil {
		c.d.State.SuspectLog(wdeps.CheckCgroupPidsFreeze+"-read",
			fmt.Sprintf("suspect: %s read %s failed: %v — preserving state",
				wdeps.CheckCgroupPidsFreeze, kubepods, err),
			cgroupPidsSuspectCadence)
		c.d.CycleResult(wdeps.CheckCgroupPidsFreeze, "abort")
		return
	}

	c.d.State.PruneExpiredBudgets(cgroupThawCooldownPrefix, cgroupThawCooldown)
	c.d.State.PruneExpiredBudgets(pidsEvictCooldownPrefix, pidsEvictCooldown)

	podByUID := e.PodByUID()
	consecNeeded := max(c.d.Cfg.ConsecNeeded, cgroupPidsFreezeConfirmCycles)

	seenFreeze := make(map[string]bool, len(dirs))
	seenPids := make(map[string]bool, len(dirs))
	var frozenHits []frozenPodHit
	var pidsOffenders []pidsOffender
	anyInconclusive := false

	for _, podDir := range dirs {
		uid := podUIDFromSlice(podDir)
		pod := podByUID[uid]
		if pod == nil || pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
			continue
		}
		scopes, scopeErr := allScopeDirsChecked(podDir)
		if scopeErr != nil && !os.IsNotExist(scopeErr) {
			anyInconclusive = true
		}

		if hits, inconclusive := c.evalPodFreeze(pod, podDir, scopes, consecNeeded, seenFreeze); inconclusive {
			anyInconclusive = true
			frozenHits = append(frozenHits, hits...)
		} else if len(hits) > 0 {
			frozenHits = append(frozenHits, hits...)
		}

		offs, inconclusive := c.evalPodPids(pod, podDir, scopes, consecNeeded, seenPids)
		if inconclusive {
			anyInconclusive = true
		}
		if len(offs) > 0 {
			pidsOffenders = append(pidsOffenders, offs...)
		}
	}

	c.freezeStreaks.Prune(func(k string) bool { return seenFreeze[k] })
	c.pidsStreaks.Prune(func(k string) bool { return seenPids[k] })

	c.applyFreezeVerdict(ctx, e, frozenHits, anyInconclusive)
	c.applyPidsVerdict(ctx, e, pidsOffenders, anyInconclusive)

	if anyInconclusive && len(frozenHits) == 0 && len(pidsOffenders) == 0 {
		c.d.CycleResult(wdeps.CheckCgroupPidsFreeze, "abort")
		return
	}
	c.d.CycleResult(wdeps.CheckCgroupPidsFreeze, "ok")
}

func (c *CgroupPidsFreezeCheck) handlePresenceFailure(err error, target string) {
	if os.IsNotExist(err) {
		c.resetGauges()
		c.freezeStreaks.Prune(func(string) bool { return false })
		c.pidsStreaks.Prune(func(string) bool { return false })
		c.d.State.ExitClearSuspect(latchdefs.LatchCgroupFrozenWedge)
		c.d.State.ExitClearSuspect(latchdefs.LatchPodCgroupPidsPressure)
		c.d.CycleResult(wdeps.CheckCgroupPidsFreeze, "ok")
		return
	}
	c.d.State.SuspectLog(wdeps.CheckCgroupPidsFreeze+"-stat",
		fmt.Sprintf("suspect: %s stat %s failed: %v", wdeps.CheckCgroupPidsFreeze, target, err),
		cgroupPidsSuspectCadence)
	c.d.CycleResult(wdeps.CheckCgroupPidsFreeze, "abort")
}

func (c *CgroupPidsFreezeCheck) evalPodFreeze(
	pod *corev1.Pod,
	podDir string,
	scopes []string,
	consecNeeded int,
	seen map[string]bool,
) ([]frozenPodHit, bool) {
	frozen, selfFrozen, readErr := readCgroupFrozen(podDir)
	if readErr {
		seen[podDir] = true
		return nil, true
	}
	if frozen {
		seen[podDir] = true
		if c.freezeStreaks.Hit(podDir) >= consecNeeded {
			return []frozenPodHit{{
				pod:        pod,
				freezeDir:  podDir,
				target:     "pod",
				selfFrozen: selfFrozen,
			}}, false
		}
		return nil, false
	}
	seen[podDir] = true
	c.freezeStreaks.Reset(podDir)

	var confirmed []frozenPodHit
	inconclusive := false
	for _, sc := range scopes {
		scFrozen, scSelfFrozen, scErr := readCgroupFrozen(sc)
		if scErr {
			seen[sc] = true
			inconclusive = true
			continue
		}
		seen[sc] = true
		if scFrozen {
			if c.freezeStreaks.Hit(sc) >= consecNeeded {
				confirmed = append(confirmed, frozenPodHit{
					pod:        pod,
					freezeDir:  sc,
					target:     resolveScopeContainerName(pod, sc),
					selfFrozen: scSelfFrozen,
				})
			}
		} else {
			c.freezeStreaks.Reset(sc)
		}
	}
	return confirmed, inconclusive
}

func (c *CgroupPidsFreezeCheck) evalPodPids(
	pod *corev1.Pod,
	podDir string,
	scopes []string,
	consecNeeded int,
	seen map[string]bool,
) ([]pidsOffender, bool) {
	type target struct {
		dir       string
		container string
	}
	targets := make([]target, 0, 1+len(scopes))
	targets = append(targets, target{dir: podDir, container: "pod"})
	for _, sc := range scopes {
		targets = append(targets, target{dir: sc, container: resolveScopeContainerName(pod, sc)})
	}

	var offenders []pidsOffender
	inconclusive := false
	for _, t := range targets {
		pidsMax, maxOK, maxErr := cgroupPidsLimitChecked(filepath.Join(t.dir, "pids.max"))
		pidsCur, curOK, curErr := readCgroupIntChecked(filepath.Join(t.dir, "pids.current"))
		if maxErr || curErr {
			seen[t.dir] = true
			inconclusive = true
			continue
		}
		if !maxOK || !curOK || pidsMax <= 0 || pidsCur < 0 {
			continue
		}
		seen[t.dir] = true
		if isPidsPressure(pidsCur, pidsMax) {
			if c.pidsStreaks.Hit(t.dir) >= consecNeeded {
				offenders = append(offenders, pidsOffender{
					pod:       pod,
					namespace: pod.Namespace,
					podName:   pod.Name,
					container: t.container,
					cur:       pidsCur,
					max:       pidsMax,
					ratio:     float64(pidsCur) / float64(pidsMax),
				})
			}
		} else {
			c.pidsStreaks.Reset(t.dir)
		}
	}
	return offenders, inconclusive
}

func (c *CgroupPidsFreezeCheck) applyFreezeVerdict(ctx context.Context, e *wdeps.CycleEnv, hits []frozenPodHit, inconclusive bool) {
	if c.d.CgroupFrozenWedgedPods != nil {
		podSet := make(map[string]struct{}, len(hits))
		for _, h := range hits {
			podSet[string(h.pod.UID)] = struct{}{}
		}
		c.d.CgroupFrozenWedgedPods.Set(float64(len(podSet)))
	}
	if len(hits) == 0 {
		if !inconclusive {
			c.d.State.ExitClearSuspect(latchdefs.LatchCgroupFrozenWedge)
		}
		return
	}

	names := make([]string, 0, len(hits))
	for _, h := range hits {
		names = append(names, fmt.Sprintf("%s/%s(%s)", h.pod.Namespace, h.pod.Name, h.target))
	}
	detail := "pods=" + strings.Join(names, ",")
	wasLatched := c.d.State.Exists(latchdefs.LatchCgroupFrozenWedge)
	c.d.State.Enter(latchdefs.LatchCgroupFrozenWedge, detail)
	if !wasLatched {
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: %s detected %d frozen wedged Running pod(s) (%s)",
			wdeps.CheckCgroupPidsFreeze, len(hits), detail))
		c.d.Actions.WithLabelValues(wdeps.CheckCgroupPidsFreeze, "detect").Inc()
	}
	c.d.State.SuspectLog(latchdefs.LatchCgroupFrozenWedge,
		fmt.Sprintf("suspect: %s cgroup.freeze wedge %s", wdeps.CheckCgroupPidsFreeze, detail),
		cgroupPidsSuspectCadence)

	if !c.d.Cfg.Runtime.CgroupThawEnabled {
		return
	}
	var thawHits []frozenPodHit
	for _, h := range hits {
		if h.selfFrozen {
			thawHits = append(thawHits, h)
		}
	}
	if len(thawHits) == 0 {
		return
	}
	// Check CycleHoldLocalAction BEFORE spending per-pod cooldown budgets.
	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.AppendLog("cleanup: cgroup-pids-freeze thaw held — cluster maintenance in progress")
		return
	}
	for _, h := range thawHits {
		key := cgroupThawCooldownPrefix + string(h.pod.UID)
		if h.target != "pod" {
			key += "-" + filepath.Base(h.freezeDir)
		}
		if !c.d.State.RateTrySpend(key, cgroupThawCooldown) {
			continue
		}
		freezeFile := filepath.Join(h.freezeDir, "cgroup.freeze")
		if err := writeCgroupFreezeZeroWith(ctx, c.d, freezeFile); err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: %s thaw %s/%s (%s) failed: %v",
				wdeps.CheckCgroupPidsFreeze, h.pod.Namespace, h.pod.Name, freezeFile, err))
			continue
		}
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: %s thawed cgroup.freeze=0 for pod %s/%s target=%s",
			wdeps.CheckCgroupPidsFreeze, h.pod.Namespace, h.pod.Name, h.target))
		c.d.Actions.WithLabelValues(wdeps.CheckCgroupPidsFreeze, "thaw").Inc()
	}
}

func (c *CgroupPidsFreezeCheck) applyPidsVerdict(ctx context.Context, e *wdeps.CycleEnv, offenders []pidsOffender, inconclusive bool) {
	if c.d.PodCgroupPidsPressureRatio != nil {
		c.d.PodCgroupPidsPressureRatio.Reset()
	}
	if len(offenders) == 0 {
		if !inconclusive {
			c.d.State.ExitClearSuspect(latchdefs.LatchPodCgroupPidsPressure)
		}
		return
	}

	slices.SortFunc(offenders, func(a, b pidsOffender) int {
		if c := cmp.Compare(b.ratio, a.ratio); c != 0 {
			return c
		}
		if c := cmp.Compare(a.namespace, b.namespace); c != 0 {
			return c
		}
		if c := cmp.Compare(a.podName, b.podName); c != 0 {
			return c
		}
		return cmp.Compare(a.container, b.container)
	})

	limit := min(len(offenders), pidsPressureMaxGaugeSeries)
	if c.d.PodCgroupPidsPressureRatio != nil {
		for _, o := range offenders[:limit] {
			c.d.PodCgroupPidsPressureRatio.WithLabelValues(
				o.namespace, o.podName, o.container).Set(o.ratio)
		}
	}

	top := offenders[0]
	detail := fmt.Sprintf("top=%s/%s/%s pids=%d/%d (%.1f%%) offenders=%d",
		top.namespace, top.podName, top.container, top.cur, top.max, top.ratio*100, len(offenders))
	wasLatched := c.d.State.Exists(latchdefs.LatchPodCgroupPidsPressure)
	c.d.State.Enter(latchdefs.LatchPodCgroupPidsPressure, detail)
	if !wasLatched {
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: %s detected pod cgroup pids pressure (%s)",
			wdeps.CheckCgroupPidsFreeze, detail))
		c.d.Actions.WithLabelValues(wdeps.CheckCgroupPidsFreeze, "detect").Inc()
	}
	c.d.State.SuspectLog(latchdefs.LatchPodCgroupPidsPressure,
		fmt.Sprintf("suspect: %s pids pressure %s", wdeps.CheckCgroupPidsFreeze, detail),
		cgroupPidsSuspectCadence)

	if !c.d.Cfg.Runtime.PidsPressureEvictEnabled || c.d.Cfg.Client == nil {
		return
	}
	c.evictPidsOffenders(ctx, e, offenders)
}

func (c *CgroupPidsFreezeCheck) evictPidsOffenders(ctx context.Context, e *wdeps.CycleEnv, offenders []pidsOffender) {
	// Never evict kube-system, static/mirror pods, or protected pods; check
	// HoldLocalAction BEFORE spending cooldown budgets.
	var candidates []pidsOffender
	seenUID := make(map[string]bool, len(offenders))
	for _, o := range offenders {
		uid := string(o.pod.UID)
		if seenUID[uid] {
			continue
		}
		seenUID[uid] = true
		if !wdeps.CanEvictPod(o.pod, wdeps.EvictPolicy{
			AllowStatefulOwner: false,
			RequireController:  true,
			RejectMirror:       true,
			RejectPVC:          true,
		}) {
			continue
		}
		candidates = append(candidates, o)
	}
	if len(candidates) == 0 {
		return
	}
	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.AppendLog("cleanup: cgroup-pids-freeze evict held — cluster maintenance in progress")
		return
	}
	for _, o := range candidates {
		key := pidsEvictCooldownPrefix + string(o.pod.UID)
		if !c.d.State.RateTrySpend(key, pidsEvictCooldown) {
			continue
		}
		ev := kubeutil.EvictPodV1(o.pod)
		if err := c.d.Cfg.Client.PolicyV1().Evictions(o.pod.Namespace).Evict(ctx, ev); err != nil {
			if apierrors.IsTooManyRequests(err) {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: %s evict %s/%s deferred by PodDisruptionBudget: %v",
					wdeps.CheckCgroupPidsFreeze, o.pod.Namespace, o.pod.Name, err))
			} else {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: %s evict %s/%s failed: %v",
					wdeps.CheckCgroupPidsFreeze, o.pod.Namespace, o.pod.Name, err))
			}
			continue
		}
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: %s evicted pod %s/%s - cgroup pids pressure %d/%d (%.1f%%)",
			wdeps.CheckCgroupPidsFreeze, o.pod.Namespace, o.pod.Name, o.cur, o.max, o.ratio*100))
		c.d.Actions.WithLabelValues(wdeps.CheckCgroupPidsFreeze, "pod_evict").Inc()
	}
}

func (c *CgroupPidsFreezeCheck) resetGauges() {
	if c.d.CgroupFrozenWedgedPods != nil {
		c.d.CgroupFrozenWedgedPods.Set(0)
	}
	if c.d.PodCgroupPidsPressureRatio != nil {
		c.d.PodCgroupPidsPressureRatio.Reset()
	}
}

func allScopeDirsChecked(podDir string) ([]string, error) {
	entries, err := os.ReadDir(podDir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, en := range entries {
		if !en.IsDir() {
			continue
		}
		if strings.HasSuffix(en.Name(), ".scope") {
			out = append(out, filepath.Join(podDir, en.Name()))
		}
	}
	return out, nil
}

func writeCgroupFreezeZero(path string) error {
	return hostexec.WriteSysctlDirect(path, "0")
}

func writeCgroupFreezeZeroWith(ctx context.Context, d *wdeps.Deps, path string) error {
	podMode := d.Cfg.HostRoot != "" && filepath.Clean(d.Cfg.HostRoot) != "/"
	if !podMode {
		err := writeCgroupFreezeZero(path)
		if err == nil || os.IsNotExist(err) {
			return err
		}
	}
	return d.WriteSysctl(ctx, path, "0")
}

func readCgroupFrozen(dir string) (frozen, selfFrozen, readErr bool) {
	v, hasEv, evErr := readCgroupEventsKeyChecked(filepath.Join(dir, "cgroup.events"), "frozen")
	if evErr {
		return false, false, true
	}
	data, ferr := os.ReadFile(filepath.Join(dir, "cgroup.freeze"))
	if ferr != nil {
		if !os.IsNotExist(ferr) && !hasEv {
			return false, false, true
		}
		return hasEv && v == 1, false, false
	}
	selfFrozen = strings.TrimSpace(string(data)) == "1"
	frozen = (hasEv && v == 1) || selfFrozen
	return frozen, selfFrozen, false
}

func readCgroupEventsKeyChecked(path, key string) (val int64, found, readErr bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false, !os.IsNotExist(err)
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == key {
			v, perr := strconv.ParseInt(f[1], 10, 64)
			if perr == nil {
				return v, true, false
			}
		}
	}
	return 0, false, false
}

func isPidsPressure(cur, max int64) bool {
	if max <= 0 || cur < 0 {
		return false
	}
	if cur <= math.MaxInt64/100 && max <= math.MaxInt64/pidsPressurePctThreshold {
		return cur*100 >= pidsPressurePctThreshold*max
	}
	return float64(cur)/float64(max) >= float64(pidsPressurePctThreshold)/100.0
}

func resolveScopeContainerName(pod *corev1.Pod, scopeDir string) string {
	base := filepath.Base(scopeDir)
	cid := strings.TrimSuffix(base, ".scope")
	for _, prefix := range []string{"cri-containerd-", "crio-", "docker-"} {
		if strings.HasPrefix(cid, prefix) {
			cid = strings.TrimPrefix(cid, prefix)
			break
		}
	}
	if pod != nil && cid != "" {
		suffix := "://" + cid
		for i := range pod.Status.ContainerStatuses {
			if strings.HasSuffix(pod.Status.ContainerStatuses[i].ContainerID, suffix) {
				return pod.Status.ContainerStatuses[i].Name
			}
		}
		for i := range pod.Status.InitContainerStatuses {
			if strings.HasSuffix(pod.Status.InitContainerStatuses[i].ContainerID, suffix) {
				return pod.Status.InitContainerStatuses[i].Name
			}
		}
		for i := range pod.Status.EphemeralContainerStatuses {
			if strings.HasSuffix(pod.Status.EphemeralContainerStatuses[i].ContainerID, suffix) {
				return pod.Status.EphemeralContainerStatuses[i].Name
			}
		}
	}
	if cid == "" {
		return "unknown"
	}
	return cid
}
