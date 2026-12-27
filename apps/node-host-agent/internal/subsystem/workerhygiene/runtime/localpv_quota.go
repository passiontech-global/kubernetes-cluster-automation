// localpv_quota.go — the localpv-quota LocalPV hard-quota
// enforcer check (wdeps.CheckLocalPVQuota): pvc-* dirs over 1.5x
// capacity under disk pressure get their owning pod's tasks
// deprioritized. Promoted out of DiskBloatCheck into its own
// wdeps.Check — per-guard WD_SIG kill switch + cycles series.
package runtime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// --- localpv-quota: LocalPV hard-quota enforcer ---
//
// A pod writing past 1.5x its PV's capacity on an OpenEBS localpv
// hostpath under disk pressure (>80% used) starves every other
// volume on the node — the provisioner has no quota of its own.
// The enforcer measures each pvc-* dir under the provisioner
// roots, resolves the owning pod through the pod LIST's
// volume->PVC->PV chain, and deprioritizes that pod's processes
// (renice +19 + ionice idle + cgroup io.weight=1 when the v2
// interface exists). Throttled pods land in the
// localPVThrottled ledger — one throttle per agent lifetime; the
// deprioritization is sticky until the pod restarts anyway.

// LocalPVQuotaCheck is the localpv-quota enforcer as a Check.
type LocalPVQuotaCheck struct {
	d *wdeps.Deps
	// localPVThrottled is the per-PVC throttle ledger — a pod is
	// deprioritized once per process lifetime (the throttle is
	// sticky until the pod restarts anyway).
	localPVThrottled map[string]bool
}

// NewLocalPVQuota builds the localpv-quota check.
func NewLocalPVQuota(d *wdeps.Deps) *LocalPVQuotaCheck {
	return &LocalPVQuotaCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *LocalPVQuotaCheck) Name() string { return wdeps.CheckLocalPVQuota }

// Run executes one localpv-quota round under its own gate.
func (c *LocalPVQuotaCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckLocalPVQuota) {
		return
	}
	if !c.localPVQuota(ctx, e) {
		c.d.CycleResult(wdeps.CheckLocalPVQuota, "abort")
		return
	}
	c.d.CycleResult(wdeps.CheckLocalPVQuota, "ok")
}

// localPVScanRoots returns the roots the quota scan walks —
// LocalPVQuotaDir when configured, else the ST2 provisioner roots.
func (c *LocalPVQuotaCheck) localPVScanRoots() []string {
	if c.d.Cfg.Disk.LocalPVQuotaDir != "" {
		return []string{c.d.Cfg.Disk.LocalPVQuotaDir}
	}
	return c.d.Cfg.Disk.OrphanHostPathDirs
}

// localPVQuota runs one localpv-quota round: over-quota pvc-* dirs under
// disk pressure get their owning pod's tasks deprioritized and a
// LocalPVQuotaExceeded event emitted.
func (c *LocalPVQuotaCheck) localPVQuota(ctx context.Context, e *wdeps.CycleEnv) bool {
	if !e.APIOK || c.d.Cfg.Client == nil {
		return true // PV/PVC resolution needs the apiserver
	}
	if c.localPVThrottled == nil {
		c.localPVThrottled = map[string]bool{}
	}
	// Disk-first ordering (sweeper parity): the pvc-* dirs decide
	// whether there is anything to measure — no candidates means the
	// cluster-wide PV/PVC lists would be pure API waste.
	var candidates []string
	for _, root := range c.localPVScanRoots() {
		ents, err := os.ReadDir(root)
		if err != nil {
			if !os.IsNotExist(err) {
				return false
			}
			continue
		}
		for _, ent := range ents {
			if ent.IsDir() && strings.HasPrefix(ent.Name(), "pvc-") {
				candidates = append(candidates, filepath.Join(root, ent.Name()))
			}
		}
	}
	present := make(map[string]bool, len(candidates))
	for _, dir := range candidates {
		present[dir] = true
	}
	for dir := range c.localPVThrottled {
		if !present[dir] {
			delete(c.localPVThrottled, dir)
		}
	}
	if len(candidates) == 0 {
		return true // nothing on disk can match a PV — skip the API entirely
	}
	// Disk-pressure gate BEFORE the cluster-wide PV/PVC LISTs: the
	// quota only bites under real disk pressure (over-request-but-
	// plenty-free is a sizing problem, not a node emergency), and on
	// a healthy node — the common case — the two LISTs plus every
	// WalkBytes are pure waste. One statfs per scan root decides it;
	// the memoized verdict is reused per candidate below.
	pressured := map[string]bool{}
	anyPressured := false
	for _, dir := range candidates {
		parent := filepath.Dir(dir)
		if _, seen := pressured[parent]; !seen {
			pressured[parent] = c.d.DiskUsageAboveWatermark(parent)
		}
		if pressured[parent] {
			anyPressured = true
		}
	}
	if !anyPressured {
		return true
	}
	pvs, err := c.d.CyclePVs(ctx, e)
	if err != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: localpv-quota PV list failed: %v — quota scan inconclusive", err))
		return true
	}
	pvCap := map[string]int64{}
	for _, pv := range pvs {
		if q, ok := pv.Spec.Capacity[corev1.ResourceStorage]; ok {
			pvCap[pv.Name] = q.Value()
		}
	}
	// claim->pod map: pod.Spec.Volumes[].PersistentVolumeClaim —
	// resolve each claim to its PV name via a cluster-wide PVC list.
	pvcs, err := c.d.CyclePVCs(ctx, e)
	if err != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: localpv-quota PVC list failed: %v — quota scan inconclusive", err))
		return true
	}
	claimPV := map[string]string{} // "<ns>/<claim>" -> volumeName
	for _, pvc := range pvcs {
		claimPV[pvc.Namespace+"/"+pvc.Name] = pvc.Spec.VolumeName
	}
	podByPV := map[string]*corev1.Pod{}
	for i := range e.Pods {
		p := &e.Pods[i]
		if p.DeletionTimestamp != nil ||
			p.Status.Phase == corev1.PodSucceeded ||
			p.Status.Phase == corev1.PodFailed {
			continue
		}
		for _, v := range p.Spec.Volumes {
			if v.PersistentVolumeClaim == nil {
				continue
			}
			if pv := claimPV[p.Namespace+"/"+
				v.PersistentVolumeClaim.ClaimName]; pv != "" {
				podByPV[pv] = p
			}
		}
	}
	holdChecked := false
	held := false
	tasksIncomplete := false
	for _, dir := range candidates {
		name := filepath.Base(dir)
		cap, ok := pvCap[name]
		if !ok || cap <= 0 || c.localPVThrottled[dir] {
			continue
		}
		// pressured[] was resolved once per scan root above the API
		// calls — an unpressured root skips WalkBytes for every
		// pvc-* dir under it.
		if !pressured[filepath.Dir(dir)] {
			continue
		}
		size, _ := c.d.WalkBudgeted(e, dir)
		if size <= int64(float64(cap)*c.d.Cfg.Disk.LocalPVQuotaRatio) {
			continue
		}
		pod := podByPV[name]
		if pod == nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: localpv-quota %s %dB > %.2gx PV cap (%dB) but no owning pod on this node",
				dir, size, c.d.Cfg.Disk.LocalPVQuotaRatio, cap))
			continue
		}
		if !wdeps.CanEvictPod(pod, wdeps.EvictPolicy{}) {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: localpv-quota pod %s/%s protected by eviction rails - skip throttle",
				pod.Namespace, pod.Name))
			continue
		}
		if !holdChecked {
			holdChecked = true
			held = c.d.CycleHoldLocalAction(ctx, e)
		}
		if held {
			c.d.State.AppendLog(
				"cleanup: localpv-quota throttle held - cluster maintenance in progress")
			continue
		}
		if !c.throttlePVTasks(ctx, e, pod, dir, size, cap) {
			tasksIncomplete = true
		}
	}
	return !tasksIncomplete
}

// throttlePVTasks deprioritizes every live task pid of the pod:
// renice +19 + ionice idle via the shared seams, plus cgroup v2
// io.weight=1 on the pod slice when the interface exists. The
// io.max variant is deliberately NOT written — an absolute byte
// rate has no safe value without device knowledge; io.weight
// achieves the same relative starvation (documented deviation).
func (c *LocalPVQuotaCheck) throttlePVTasks(ctx context.Context,
	e *wdeps.CycleEnv, pod *corev1.Pod, dir string, size, cap int64) bool {

	uid := string(pod.UID)
	tasks, complete := c.d.CycleTasks(e)
	if !complete {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: localpv-quota %s pod %s/%s throttle deferred — ctr task map incomplete",
			dir, pod.Namespace, pod.Name))
		return false
	}
	throttled := 0
	throttledPIDs := map[int]bool{}
	throttlePID := func(pid int, wantComm, wantStart, wantCgroupToken string) {
		if pid <= 0 || throttledPIDs[pid] {
			return
		}
		// Close PID-reuse gap: re-verify (comm, starttime) and cgroup membership
		// before deprioritizing the PID.
		if wantStart != "" {
			curComm, curStart, idOK := c.d.Proc.Identity(pid)
			if !idOK || curStart != wantStart || (wantComm != "" && curComm != wantComm) {
				return
			}
		}
		if wantCgroupToken != "" {
			if _, cgErr := os.Stat(c.d.Proc.File(pid, "cgroup")); cgErr == nil && !c.d.Proc.CgroupContains(pid, wantCgroupToken) {
				return
			}
		}
		throttledPIDs[pid] = true
		if err := c.d.Cfg.Seams.Host.ReniceFn(pid); err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: localpv-quota renice +19 pid=%d failed: %v", pid, err))
		}
		if err := c.d.Cfg.Seams.Host.IoniceIdleFn(pid); err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: localpv-quota ionice -c3 pid=%d failed: %v", pid, err))
		}
		throttled++
	}
	for _, t := range tasks[uid] {
		if !t.Live || t.PID <= 0 {
			continue
		}
		throttlePID(t.PID, t.Comm, t.StartTime, t.ID)
	}
	// cgroup v2 io.weight drop AND cgroup-level process deprioritization:
	// write `1` (lowest weight) on the pod slice + container scopes AND
	// deprioritize all live PIDs in cgroup.procs (not just init.pid).
	uidUnderscore := strings.ReplaceAll(uid, "-", "_")
	kubepods := filepath.Join(c.d.Cfg.Runtime.CgroupRoot, "kubepods.slice")
	for _, podDir := range podSliceDirs(kubepods) {
		if podUIDFromSlice(podDir) != uid {
			continue
		}
		cgDirs := append([]string{podDir}, containerScopeDirs(podDir)...)
		for _, cgDir := range cgDirs {
			wf := filepath.Join(cgDir, "io.weight")
			if _, err := os.Stat(wf); err == nil {
				if werr := c.d.WriteSysctl(ctx, wf, "1"); werr != nil {
					c.d.State.AppendLog(fmt.Sprintf(
						"suspect: localpv-quota io.weight write %s failed: %v", wf, werr))
				}
			}
			if rawProcs, err := os.ReadFile(filepath.Join(cgDir, "cgroup.procs")); err == nil {
				for tok := range strings.FieldsSeq(string(rawProcs)) {
					if pid, perr := strconv.Atoi(tok); perr == nil && pid > 0 {
						throttlePID(pid, "", "", uidUnderscore)
					}
				}
			}
		}
	}
	c.localPVThrottled[dir] = true
	c.d.LocalPVQuotaThrottled++
	c.emitPVQuotaEvent(ctx, pod, dir, size, cap, throttled)
	c.d.Actions.WithLabelValues(wdeps.CheckLocalPVQuota, "localpv_throttle").Inc()
	return true
}

// emitPVQuotaEvent creates the LocalPVQuotaExceeded Warning event
// on the throttled pod.
func (c *LocalPVQuotaCheck) emitPVQuotaEvent(ctx context.Context,
	pod *corev1.Pod, dir string, size, cap int64, throttled int) {
	if err := c.d.EmitPodEvent(ctx, pod, "", "LocalPVQuotaExceeded",
		fmt.Sprintf(
			"localpv dir %s holds %d bytes > %.2gx PV capacity %d bytes under disk pressure — %d tasks deprioritized (ionice idle + renice +19 + io.weight)",
			dir, size, c.d.Cfg.Disk.LocalPVQuotaRatio, cap, throttled)); err != nil {
		return
	}
	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: LocalPVQuotaExceeded — pod %s/%s dir=%s %dB > %.2gx cap %dB, %d tasks deprioritized",
		pod.Namespace, pod.Name, dir, size,
		c.d.Cfg.Disk.LocalPVQuotaRatio, cap, throttled))
}
