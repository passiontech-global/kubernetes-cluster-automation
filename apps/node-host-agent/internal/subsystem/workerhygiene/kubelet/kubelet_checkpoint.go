// kubelet_checkpoint.go — P1-1 kubelet cpu_manager_state and
// memory_manager_state checkpoint mismatch detector and opt-in healer.
//
// When a worker reboots with changed CPU count/topology, NUMA layout, or
// kubelet static/reserved policy, kubelet refuses to start k0sworker.service
// until stale checkpoint state is cleared. This check:
//   - triggers when k0sworker.service is activating/failed or :10250/healthz
//     is down for >= 2 consecutive cycles,
//   - scans the shared k0sworker journal snapshot for exact upstream
//     CPU/MemoryManager checkpoint mismatch signatures,
//   - latches LatchKubeletCheckpointMismatch -> KubeletCheckpointMismatch
//     NodeCondition + Warning Event,
//   - optionally (DEFAULT OFF; requires WD_SIG_KUBELET_CHECKPOINT_HEAL=on or
//     EnvKubeletCheckpointHeal=true, max 1 reset/24h via
//     last-kubelet-checkpoint-reset, respecting HoldLocalAction) atomically
//     backs up offending checkpoint file(s) via fsx to <file>.bak.<epoch>,
//     unlinks the offending file(s), and restarts k0sworker.service ONLY
//     when task snapshot is complete AND 0 live Guaranteed containers exist
//     (verified via TasksOnce() + cgroup cpuset/procs inspection).
package kubelet

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	kubeletCheckpointHealSigName = "kubelet-checkpoint-heal"
	kubeletCheckpointResetBudget = "last-kubelet-checkpoint-reset"
	kubeletCheckpointResetWindow = 24 * time.Hour
	kubeletCheckpointSuspectTTL  = 15 * time.Minute
	kubeletCPUCheckpointFile     = "cpu_manager_state"
	kubeletMemoryCheckpointFile  = "memory_manager_state"
)

var kubeletCheckpointMismatchPatterns = []*regexp.Regexp{
	regexp.MustCompile(`could not restore state from checkpoint`),
	regexp.MustCompile(`configured policy .* differs from state checkpoint`),
	regexp.MustCompile(`the expected machine state is different from the real one`),
	regexp.MustCompile(`Memory states for the NUMA node and resource are different`),
}

// CheckpointCheck detects kubelet CPU/Memory Manager checkpoint mismatch
// loops and performs fail-closed opt-in checkpoint reset when safe.
type CheckpointCheck struct {
	d     *wdeps.Deps
	fails int
}

// NewCheckpoint constructs the P1-1 kubelet checkpoint mismatch guard.
func NewCheckpoint(d *wdeps.Deps) *CheckpointCheck {
	return &CheckpointCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *CheckpointCheck) Name() string { return wdeps.CheckKubeletCheckpoint }

// Run executes one kubelet checkpoint mismatch cycle.
func (c *CheckpointCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if ctx.Err() != nil {
		c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "abort")
		return
	}
	if e != nil && e.SystemdProbeErr {
		// Systemd is wired but probing failed: fail closed.
		c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "gated")
		return
	}

	unitBad := false
	unitIntentionallyStopped := false
	switch {
	case e != nil && e.WorkerActive:
		// workerhygiene Cycle already confirmed k0sworker.service is active.
	case c.d.Cfg.Systemd != nil:
		state := c.d.Cfg.Systemd.ServiceState(ctx, "k0sworker.service")
		switch state {
		case "activating", "failed":
			unitBad = true
		case "inactive", "deactivating", "":
			unitIntentionallyStopped = true
		}
	case e != nil && !e.WorkerActive:
		unitIntentionallyStopped = true
	}

	if unitIntentionallyStopped {
		c.fails = 0
		c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "gated")
		return
	}

	healthzOK := true
	if !unitBad {
		// Single bounded probe per cycle avoids sleeping ProbeAttempts*ProbeGap
		// (4s) a second time after StallCheck; >=2 cycle confirmation already
		// debounces single-cycle blips.
		healthzOK = c.d.ProbeHTTPStatusSeries(ctx, c.d.Cfg.Kubelet.HealthzURL,
			kubeletBearer(c.d), 1, wdeps.ProbeTimeout, 0,
			func(int) (bool, error) { return true, nil }) == nil
	}
	if !unitBad && healthzOK {
		c.fails = 0
		c.d.State.ExitClearSuspect(latchdefs.LatchKubeletCheckpointMismatch)
		c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "ok")
		return
	}

	if c.d.StreakPending(&c.fails,
		"suspect: kubelet-checkpoint worker unhealthy — awaiting confirmation") {
		c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "ok")
		return
	}

	journal, jOK := c.readJournal(ctx, e)
	if !jOK {
		c.d.State.SuspectLog(latchdefs.LatchKubeletCheckpointMismatch+"-journal",
			"suspect: kubelet-checkpoint journal unreadable — inconclusive, failing closed",
			kubeletCheckpointSuspectTTL)
		c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "abort")
		return
	}

	targets, summary := matchCheckpointMismatch(journal)
	if summary == "" {
		c.d.State.ExitClearSuspect(latchdefs.LatchKubeletCheckpointMismatch)
		c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "ok")
		return
	}

	c.d.State.Enter(latchdefs.LatchKubeletCheckpointMismatch, summary)
	c.d.State.SuspectLog(latchdefs.LatchKubeletCheckpointMismatch,
		"suspect: kubelet-checkpoint mismatch detected: "+summary,
		kubeletCheckpointSuspectTTL)

	if !c.healEnabled() {
		c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "ok")
		return
	}

	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.SuspectLog(latchdefs.LatchKubeletCheckpointMismatch+"-hold",
			"suspect: kubelet-checkpoint heal held by maintenance window",
			kubeletCheckpointSuspectTTL)
		c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "ok")
		return
	}
	if !c.d.State.RateOK(kubeletCheckpointResetBudget, kubeletCheckpointResetWindow) {
		c.d.State.SuspectLog(latchdefs.LatchKubeletCheckpointMismatch+"-budget",
			"suspect: kubelet-checkpoint reset budget (1/24h) exhausted — skipping",
			kubeletCheckpointSuspectTTL)
		c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "ok")
		return
	}

	safe, reason := c.zeroLiveGuaranteedContainers(e)
	if !safe {
		c.d.State.SuspectLog(latchdefs.LatchKubeletCheckpointMismatch+"-unsafe",
			"suspect: kubelet-checkpoint heal aborted (fail-closed): "+reason,
			kubeletCheckpointSuspectTTL)
		c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "abort")
		return
	}

	files := c.existingTargetCheckpoints(targets)
	if len(files) == 0 {
		c.d.State.SuspectLog(latchdefs.LatchKubeletCheckpointMismatch+"-missing",
			"suspect: kubelet-checkpoint no target files found in "+c.d.Cfg.Kubelet.KubeletDir,
			kubeletCheckpointSuspectTTL)
		c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "ok")
		return
	}

	type backupPair struct {
		src string
		bak string
	}
	epoch := c.d.Cfg.Seams.Host.Clock.Now().Unix()
	var backedUp []string
	pairs := make([]backupPair, 0, len(files))
	for _, src := range files {
		bak := fmt.Sprintf("%s.bak.%d", src, epoch)
		if err := fsx.CopyFileAtomic(src, bak, 0o600); err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: kubelet-checkpoint backup %s -> %s failed: %v — aborting unlink",
				src, bak, err))
			c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "abort")
			return
		}
		pairs = append(pairs, backupPair{src: src, bak: bak})
		backedUp = append(backedUp, filepath.Base(src)+"->"+filepath.Base(bak))
	}
	var removed []backupPair
	for _, p := range pairs {
		if err := os.Remove(p.src); err != nil && !os.IsNotExist(err) {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: kubelet-checkpoint unlink %s failed: %v — restoring %d already-removed checkpoint(s)",
				p.src, err, len(removed)))
			for _, prev := range removed {
				if rerr := fsx.CopyFileAtomic(prev.bak, prev.src, 0o600); rerr != nil {
					c.d.State.AppendLogWarn(fmt.Sprintf(
						"suspect: kubelet-checkpoint restore %s -> %s failed: %v",
						prev.bak, prev.src, rerr))
				}
			}
			c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "abort")
			return
		}
		removed = append(removed, p)
	}

	c.d.State.RateSpend(kubeletCheckpointResetBudget)
	c.d.Actions.WithLabelValues(wdeps.CheckKubeletCheckpoint, "reset").Inc()
	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: reset kubelet checkpoint (%s) and restarting k0sworker.service — %s",
		strings.Join(backedUp, ", "), summary))

	if err := restartK0sWorkerWithForensics(c.d, ctx, wdeps.CheckKubeletCheckpoint, summary); err != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: kubelet-checkpoint k0sworker restart failed: %v", err))
		c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "abort")
		return
	}
	c.fails = 0
	c.d.CycleResult(wdeps.CheckKubeletCheckpoint, "ok")
}

func (c *CheckpointCheck) healEnabled() bool {
	return c.d.Cfg.Watchdog.OptInActive(
		kubeletCheckpointHealSigName,
		c.d.Cfg.Kubelet.CheckpointHealEnabled,
	)
}

func (c *CheckpointCheck) readJournal(ctx context.Context, e *wdeps.CycleEnv) (string, bool) {
	if e != nil && e.JournalOnce != nil {
		out := e.JournalOnce()
		if e.JournalOK != nil && !e.JournalOK() {
			return "", false
		}
		return out, true
	}
	if c.d.Cfg.Seams.Host.JournalFn != nil {
		out, err := c.d.Cfg.Seams.Host.JournalFn(ctx)
		if err != nil {
			return "", false
		}
		return out, true
	}
	return "", true
}

func matchCheckpointMismatch(journal string) (targets []string, summary string) {
	if journal == "" {
		return nil, ""
	}
	var wantCPU, wantMem, wantBoth bool
	var firstMatch string
	for line := range strings.SplitSeq(journal, "\n") {
		matched := false
		for _, re := range kubeletCheckpointMismatchPatterns {
			if re.MatchString(line) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if firstMatch == "" {
			firstMatch = strings.TrimSpace(line)
		}
		lower := strings.ToLower(line)
		isMem := strings.Contains(lower, "memorymanager") ||
			strings.Contains(lower, "memory_manager") ||
			strings.Contains(lower, "numa node") ||
			strings.Contains(lower, "memory states")
		isCPU := strings.Contains(lower, "cpumanager") ||
			strings.Contains(lower, "cpu_manager")
		switch {
		case isMem && isCPU:
			wantCPU, wantMem = true, true
		case isMem:
			wantMem = true
		case isCPU:
			wantCPU = true
		default:
			wantBoth = true
		}
	}
	if firstMatch == "" {
		return nil, ""
	}
	if wantBoth || (!wantCPU && !wantMem) {
		wantCPU, wantMem = true, true
	}
	if wantCPU {
		targets = append(targets, kubeletCPUCheckpointFile)
	}
	if wantMem {
		targets = append(targets, kubeletMemoryCheckpointFile)
	}
	return targets, firstMatch
}

func (c *CheckpointCheck) existingTargetCheckpoints(names []string) []string {
	dir := c.d.Cfg.Kubelet.KubeletDir
	if dir == "" {
		return nil
	}
	var out []string
	for _, name := range names {
		p := filepath.Join(dir, name)
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (c *CheckpointCheck) zeroLiveGuaranteedContainers(e *wdeps.CycleEnv) (bool, string) {
	var tasks map[string][]wdeps.CtrTask
	var complete bool
	if e != nil && e.TasksOnce != nil {
		tasks, complete = e.TasksOnce()
	} else {
		tasks, complete = c.d.BuildTaskMap()
	}
	if !complete {
		return false, "tasksComplete=false (containerd task snapshot incomplete)"
	}

	for podUID, list := range tasks {
		for _, t := range list {
			if !t.Live {
				continue
			}
			if t.PID <= 0 {
				return false, fmt.Sprintf("live task %s/%s has invalid pid=%d", podUID, t.ID, t.PID)
			}
			cgData, err := os.ReadFile(c.d.Proc.File(t.PID, "cgroup"))
			if err != nil {
				return false, fmt.Sprintf("read %s cgroup failed: %v", c.d.Proc.File(t.PID, "cgroup"), err)
			}
			if isGuaranteedCgroupText(string(cgData)) {
				return false, fmt.Sprintf("live guaranteed container task pod=%s pid=%d id=%.12s", podUID, t.PID, t.ID)
			}
		}
	}

	if c.d.Cfg.Runtime.CgroupRoot != "" {
		if bad, reason := scanCgroupGuaranteedCPUSet(c.d.Cfg.Runtime.CgroupRoot); bad {
			return false, reason
		}
	}
	return true, ""
}

func isGuaranteedCgroupText(text string) bool {
	for line := range strings.SplitSeq(text, "\n") {
		if !strings.Contains(line, "kubepods") {
			continue
		}
		if !strings.Contains(line, "burstable") && !strings.Contains(line, "besteffort") {
			return true
		}
	}
	return false
}

func scanCgroupGuaranteedCPUSet(cgroupRoot string) (bool, string) {
	candidates := []string{
		filepath.Join(cgroupRoot, "kubepods.slice"),
		filepath.Join(cgroupRoot, "kubepods"),
		filepath.Join(cgroupRoot, "cpuset", "kubepods.slice"),
		filepath.Join(cgroupRoot, "cpuset", "kubepods"),
	}
	for _, parent := range candidates {
		entries, err := os.ReadDir(parent)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return true, fmt.Sprintf("read cgroup dir %s failed: %v", parent, err)
		}
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			name := ent.Name()
			if strings.Contains(name, "burstable") || strings.Contains(name, "besteffort") {
				continue
			}
			if !strings.HasPrefix(name, "kubepods-pod") && !strings.HasPrefix(name, "pod") {
				continue
			}
			podDir := filepath.Join(parent, name)
			if busy, why := cgroupSubtreeHasGuaranteedProcs(podDir); busy {
				return true, why
			}
		}
	}
	return false, ""
}

func cgroupSubtreeHasGuaranteedProcs(dir string) (bool, string) {
	dirs := []string{dir}
	if sub, err := os.ReadDir(dir); err == nil {
		for _, ent := range sub {
			if ent.IsDir() {
				dirs = append(dirs, filepath.Join(dir, ent.Name()))
			}
		}
	} else if !os.IsNotExist(err) {
		return true, fmt.Sprintf("read guaranteed cgroup %s failed: %v", dir, err)
	}

	sawProcsFile := false
	hasNonEmptyCPUSet := false
	for _, d := range dirs {
		if procs, err := os.ReadFile(filepath.Join(d, "cgroup.procs")); err == nil {
			sawProcsFile = true
			if len(slices.DeleteFunc(strings.Fields(string(procs)), func(s string) bool { return s == "" })) > 0 {
				return true, "live pid in guaranteed cgroup " + d
			}
		} else if !os.IsNotExist(err) {
			return true, fmt.Sprintf("read %s/cgroup.procs failed: %v", d, err)
		}
		if raw, err := os.ReadFile(filepath.Join(d, "pids.current")); err == nil {
			sawProcsFile = true
			if n, perr := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); perr == nil && n > 0 {
				return true, fmt.Sprintf("pids.current=%d in guaranteed cgroup %s", n, d)
			}
		} else if !os.IsNotExist(err) {
			return true, fmt.Sprintf("read %s/pids.current failed: %v", d, err)
		}
		for _, cpuFile := range []string{"cpuset.cpus.effective", "cpuset.cpus"} {
			if raw, err := os.ReadFile(filepath.Join(d, cpuFile)); err == nil {
				if strings.TrimSpace(string(raw)) != "" {
					hasNonEmptyCPUSet = true
				}
			}
		}
	}
	if !sawProcsFile && hasNonEmptyCPUSet {
		return true, "active cpuset allocation without cgroup.procs in guaranteed cgroup " + dir
	}
	return false, ""
}
