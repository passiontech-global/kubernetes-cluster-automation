// ctr_tasks.go — the 31 ctr-tasks check: wedged containerd task
// dirs and orphan shims, the filesystem port of the shell's
// ctr-based checks (no ctr socket needed in the agent pod). The
// shim-scope machinery it shares with the ctr-meta sweep lives in
// ctr_shims.go; the image healer is ctr_images.go and the ingest GC
// is ctr_ingest_gc.go.
package ctr

import (
	"context"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// podCgroupSubstr scopes the init-kill identity check: a
// container init lives under the kubepods cgroup tree, so a
// pid recycled onto an unrelated host process fails the check
// and is never signalled.
const podCgroupSubstr = "kubepods"

// runtimeKillComm reports whether comm names a containerd runtime
// process the wedged-task sweeps may SIGKILL — shim or runc only.
// /proc stat comm truncates at TASK_COMM_LEN-1 (15 chars), so
// "containerd-shim-runc-v2" surfaces as "containerd-shim": the
// prefix covers all three spellings. A cmdlines-only match is not
// enough — `sh -c '... <task-id> ...'` or a monitor holding the id
// in argv must never eat the signal.
func runtimeKillComm(comm string) bool {
	return comm == "runc" || strings.HasPrefix(comm, "containerd-shim")
}

// commKillable reads /proc/<pid>/stat's comm field and applies the
// runtimeKillComm gate — ok=false (unreadable stat, no comm) means
// "cannot prove it is a runtime process" → do NOT kill.
func (c *CtrTasksCheck) commKillable(pid int) bool {
	st, ok := c.d.Proc.Stat(pid)
	return ok && st.HasComm && runtimeKillComm(st.Comm)
}

// shimReadInconclusive reports whether a /proc/<pid> stat or cmdline read
// failed for a non-ENOENT reason without touching mm-backed cmdline on D/Z
// processes.
func (c *CtrTasksCheck) shimReadInconclusive(pid int) bool {
	st, sok := c.d.Proc.Stat(pid)
	if !sok || len(st.Fields) == 0 {
		return procfs.FileReadNonENOENT(c.d.Proc.File(pid, "stat"))
	}
	if st.Fields[0] == "D" || st.Fields[0] == "Z" || st.Fields[0] == "X" || st.Fields[0] == "x" {
		return false
	}
	return procfs.FileReadNonENOENT(c.d.Proc.File(pid, "cmdline"))
}

// verifyHostRootShim confirms fail-closed that a containerd-shim candidate
// belongs to the host root namespace (never inside a kubepods cgroup) and
// runs as root (real and effective UID 0). Non-ENOENT read errors mark the
// scan inconclusive so sandbox reaping and latch release hold off.
func verifyHostRootShim(d *wdeps.Deps, pid int) (ok, inconclusive bool) {
	cgData, err := os.ReadFile(d.Proc.File(pid, "cgroup"))
	if err != nil {
		return false, !procfs.IsGone(err)
	}
	cg := strings.TrimSpace(string(cgData))
	if cg == "" || strings.Contains(cg, podCgroupSubstr) {
		return false, false
	}
	ruid, euid, err := d.Proc.StatusUIDs(pid)
	if err != nil {
		return false, !procfs.IsGone(err)
	}
	return ruid == 0 && euid == 0, false
}

// CtrTasksCheck cleans wedged containerd task dirs and orphan shims —
// the filesystem port of the shell's ctr-based checks (no ctr socket
// needed in the agent pod):
//
//   - Orphan shim: live containerd-shim-runc-v2 process scoped to THIS
//     containerd (-address names the k0s socket; -address/-namespace
//     absent or foreign → not ours, never touched) whose -id task dir
//     is gone from its namespace's task root AND the sandbox root,
//     proc age >=5m → SIGKILL (cap MaxShimKill/cycle).
//   - Wedged task dir: init.pid unreadable/dead/zombie, OR init alive
//     but log.json missing on a non-sandbox task — confirmed via a
//     wedged-seen-<id> marker persisting >=5m (the marker replaces
//     "dead >=5m": dir age can't distinguish a just-exited init from
//     a real wedge). Confirmed → SIGKILL live init + any process
//     holding the id, then remove the dir (cap MaxCtrTaskClean/cycle).
type CtrTasksCheck struct{ d *wdeps.Deps }

// Name returns the check label / WD_SIG key.
func (c *CtrTasksCheck) Name() string { return wdeps.CheckCtrTasks }

// Run executes one ctr-tasks round.
func (c *CtrTasksCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCtrTasks) {
		return
	}
	entries, err := os.ReadDir(c.d.Cfg.CtrTaskRoot)
	if err != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: ctr task root %s unreadable: %v — ctr-tasks check skipped",
			c.d.Cfg.CtrTaskRoot, err))
		c.d.CycleResult(wdeps.CheckCtrTasks, "abort")
		return
	}
	liveDirs := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() {
			liveDirs[e.Name()] = true
		}
	}
	sbDirs := map[string]bool{}
	if es, err := os.ReadDir(c.d.Cfg.SandboxCtlRoot); err != nil {
		if !os.IsNotExist(err) {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: sandbox ctl root %s unreadable: %v — ctr-tasks check skipped",
				c.d.Cfg.SandboxCtlRoot, err))
			c.d.CycleResult(wdeps.CheckCtrTasks, "abort")
			return
		}
	} else {
		for _, e := range es {
			if e.IsDir() {
				sbDirs[e.Name()] = true
			}
		}
	}
	// Phase B — orphan shims (shell ran this FIRST: a shim whose task
	// dir vanished makes every shim-mediated kill fail forever). The
	// reaper is scoped by -address to the containerd that owns
	// CtrTaskRoot: a second containerd on the same host (host dockerd's
	// moby shims, a concourse worker's own daemon) has task dirs under
	// a DIFFERENT root, so its shims used to all read "orphan" and get
	// SIGKILLed every sweep — cold-restarting every foreign container
	// and saturating the node (NodeOverloaded incident 2026-11).
	nShim := 0
	// shimEscalated records whether phase B escalated any orphan
	// shim into the shared pod-teardown-wedged latch this round —
	// a completed scan with no escalation releases our owner hold
	// (shim reaped or recovered since the last cycle). killCapHit
	// marks an incomplete scan: the kill budget cut the pid walk
	// short, so unexamined shims may still be wedged and the hold
	// must be kept (inconclusive, never a flap).
	shimEscalated := false
	killCapHit := false
	shimScanInconclusive := false
	// cri-sandbox-reaper: every shim id scoped to OUR containerd this round —
	// a sandbox dir whose id a live shim holds is not an orphan,
	// whatever the task-dir scan says.
	shimIDs := map[string]bool{}
	pids, pidsOK := c.d.CyclePIDs(e)
	if !pidsOK {
		c.d.State.AppendLog("suspect: ctr-tasks /proc scan inconclusive — skipped")
		c.d.CycleResult(wdeps.CheckCtrTasks, "inconclusive")
		return
	}
	for _, pid := range pids {
		if nShim >= c.d.Cfg.Ctr.MaxShimKill {
			killCapHit = true
			break
		}
		// Comm pre-filter: only containerd-shim* pids can scope —
		// the prefix matches dzShimScope's own gate, so D/Z-state
		// shims still reach the fd-table fallback while every
		// other pid skips the mm-backed cmdline read. An
		// unidentifiable comm falls through to the old path.
		if comm, known := procCommKnown(e, c.d, pid); known &&
			!strings.HasPrefix(comm, "containerd-shim") {
			continue
		}
		var argv []string
		var origStartTime string
		if st, ok := c.d.Proc.Stat(pid); !ok || len(st.Fields) == 0 {
			if procfs.FileReadNonENOENT(c.d.Proc.File(pid, "stat")) {
				shimScanInconclusive = true
			}
			continue
		} else {
			origStartTime = procfs.StatStartTime(st)
			switch st.Fields[0] {
			case "X", "x":
				continue
			case "D", "Z":
				// Skip mm-backed Cmdline entirely on D/Z tasks.
			default:
				argv = c.d.Proc.Cmdline(pid)
			}
		}
		joined := strings.Join(argv, " ")
		var ns, sid string
		var inScope bool
		switch {
		case strings.Contains(joined, "containerd-shim-runc-v2"):
			ns, sid, inScope = ctrShimScope(c.d, argv)
		case len(argv) == 0:
			// D/Z-state (or raced-exit) procs return no argv —
			// cmdline is mm-backed and the read would hang on
			// mmap_lock. A wedged orphan shim is exactly the case
			// this reaper must still see: comm + the shim's own
			// fd table replace the unreadable cmdline.
			var dzInc bool
			ns, sid, inScope, dzInc = dzShimScopeChecked(c.d, pid)
			if dzInc {
				shimScanInconclusive = true
			} else if !inScope && c.shimReadInconclusive(pid) {
				shimScanInconclusive = true
			}
		}
		if !inScope {
			continue
		}
		shimOK, shimInc := verifyHostRootShim(c.d, pid)
		if shimInc {
			shimScanInconclusive = true
		}
		if !shimOK {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: containerd-shim candidate pid=%d id=%.12s failed host-root verification — skipped",
				pid, sid))
			continue
		}
		shimIDs[sid] = true
		if ns == "k8s.io" {
			if liveDirs[sid] || sbDirs[sid] {
				continue
			}
		} else {
			// Foreign namespace on OUR containerd (e.g. a `ctr -n`
			// task): resolve the dir under the sibling namespace
			// root — only a genuinely missing dir is an orphan.
			if _, err := os.Stat(shimTaskDir(c.d, ns, sid)); err == nil ||
				!os.IsNotExist(err) || sbDirs[sid] {
				continue
			}
		}
		if c.d.ProcAge(pid) < 5*time.Minute {
			continue
		}
		// orphan-sandbox-netns: an orphan shim already wedged in D
		// (uninterruptible) or Z (zombie whose reaper never ran)
		// state cannot be SIGKILLed away — the signal pends inside
		// the kernel or lands on a corpse. Escalate the confirmed
		// orphan into the pod-teardown-wedged latch so the
		// node-level NHC→SNR remediation path sees the wedge
		// (kubelet/containerd teardown is dead by definition).
		// EnterFrom, not Enter: pod-teardown shares this latch and
		// must not clear OUR hold when its own pod scan finds
		// nothing wedged — multi-owner semantics keep the file
		// latched while ANY producer still sees the wedge.
		if state, _, ok := c.d.ProcStatStatePPID(pid); ok &&
			(state == "D" || state == "Z") {
			shimEscalated = true
			c.d.State.EnterFrom(latchdefs.LatchPodTeardownWedged,
				wdeps.CheckCtrTasks, fmt.Sprintf(
					"unkillable-orphan-shim pid=%d id=%.12s state=%s",
					pid, sid, state))
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: ctr-tasks orphan shim pid=%d id=%.12s state=%s — SIGKILL cannot clear it, escalated to pod-teardown-wedged",
				pid, sid, state))
			c.d.Actions.WithLabelValues(wdeps.CheckCtrTasks, "shim_escalate").Inc()
			continue
		}
		if !c.commKillable(pid) {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: orphan shim candidate pid=%d comm not a runtime process — kill refused",
				pid))
			continue
		}
		if c.d.CycleHoldLocalAction(ctx, e) {
			c.d.State.AppendLog(fmt.Sprintf(
				"cleanup: ctr-tasks orphan shim kill pid=%d held — cluster maintenance in progress",
				pid))
			continue
		}
		// Re-verify process identity and starttime immediately before
		// SIGKILL to close the PID-reuse TOCTOU window across HoldLocalAction.
		if curSt, ok := c.d.Proc.Stat(pid); !ok || len(curSt.Fields) == 0 ||
			curSt.Fields[0] == "D" || curSt.Fields[0] == "Z" ||
			curSt.Fields[0] == "X" || curSt.Fields[0] == "x" ||
			(origStartTime != "" && procfs.StatStartTime(curSt) != origStartTime) ||
			!c.commKillable(pid) {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: orphan shim candidate pid=%d identity changed before kill — skipped",
				pid))
			continue
		}
		if curOK, _ := verifyHostRootShim(c.d, pid); !curOK {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: orphan shim candidate pid=%d failed host-root re-check before kill — skipped",
				pid))
			continue
		}
		if err := c.d.Cfg.Seams.Host.KillFn(pid, syscall.SIGKILL); err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: kill orphan shim pid=%d failed: %v", pid, err))
			continue
		}
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: kill orphan shim pid=%d id=%.12s ns=%s - task dir missing",
			pid, sid, ns))
		nShim++
		c.d.Actions.WithLabelValues(wdeps.CheckCtrTasks, "shim_kill").Inc()
	}
	taskReadErr := c.cleanupWedgedTasksAndSandboxes(
		ctx, e, entries, pids, liveDirs, sbDirs, shimIDs,
		shimEscalated, killCapHit, shimScanInconclusive,
	)
	if shimScanInconclusive || taskReadErr {
		c.d.CycleResult(wdeps.CheckCtrTasks, "abort")
		return
	}
	c.d.CycleResult(wdeps.CheckCtrTasks, "ok")
}
