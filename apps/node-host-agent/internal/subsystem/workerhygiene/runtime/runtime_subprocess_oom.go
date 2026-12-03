// runtime_subprocess_oom.go — the container-subproc-oom guard
// (wdeps.CheckSubprocOOM, subproc-oom). The kernel's memcg OOM killer
// picks the LARGEST RSS task in the cgroup — not necessarily the
// container's PID 1. When a subprocess (a worker thread, a forked
// helper) eats the kill while PID 1 survives, kubelet sees the
// container as Running forever: no restart, no backoff, a
// "living dead" container that lost part of its process tree. The
// check watches memory.events:oom_kill per container scope under
// kubepods.slice: when oom_kill advances but the SAME init pid is
// still there after a 60s confirm window, the kill hit a
// subprocess → ContainerSubprocessOOMKilled Warning event on the
// Pod + the node_agent_container_subprocess_oom_total counter.
//
// The sibling counter memory.events:oom_group_kill counts the
// OTHER kill shape — the kernel nuking EVERY task in the container
// cgroup at once (cgroup-v2 group kill: memory.max breached with
// no single reclaimable victim, or oom.group_kill=1 policy). There
// is no "subprocess survived" ambiguity to confirm, so every
// observed increase emits a ContainerCgroupOOMGroupKilled Warning
// event on the Pod with the memory.stat breakdown.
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

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// subprocOOMConfirm is the living-dead confirm window — a
// legitimate PID-1 kill takes the container down inside seconds;
// an init pid still alive 60s after oom_kill advanced proves the
// victim was a subprocess.
const subprocOOMConfirm = 60 * time.Second

// oomScope is the per-container-cgroup observation state: the last
// oom_kill / oom_group_kill counts read, the init pid seen when
// oom_kill last advanced and when, plus the oom_kill generation
// already reported (one event per kill burst, not per cycle).
type oomScope struct {
	oomKill      int64
	oomGroupKill int64
	pid1         int
	pendingAt    time.Time // zero = no pending living-dead verdict
	reported     int64     // oom_kill value the event already covers
}

// SubprocOOMCheck is the subproc-oom living-dead OOM detector as a
// Check. scopes is its delta ledger — per scope-dir last state;
// vanished cgroups are pruned each cycle.
type SubprocOOMCheck struct {
	d      *wdeps.Deps
	scopes map[string]*oomScope
}

// Name returns the check label / WD_SIG key.
func (c *SubprocOOMCheck) Name() string { return wdeps.CheckSubprocOOM }

// containerScopeDirsChecked lists the cri-containerd-*.scope dirs under a
// pod slice — one per container (the pod-sandbox scope is named
// the same way; its pid1 is pause, which the same logic covers).
func containerScopeDirsChecked(podDir string) ([]string, error) {
	entries, err := os.ReadDir(podDir)
	return containerScopeDirsFromEntries(podDir, entries, err)
}

func containerScopeDirsFromEntries(podDir string, entries []os.DirEntry, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	var out []string
	for _, en := range entries {
		name := en.Name()
		if strings.HasPrefix(name, "cri-containerd-") && strings.HasSuffix(name, ".scope") {
			out = append(out, filepath.Join(podDir, name))
		}
	}
	return out, nil
}

func containerScopeDirs(podDir string) []string {
	m, _ := containerScopeDirsChecked(podDir)
	return m
}

// cgroupInitPID returns the first pid in cgroup.procs — the
// container's PID 1 (kernel lists the oldest task first for
// populated cgroups; any member works as the liveness token since
// a real PID-1 kill empties the file within the confirm window —
// but PID 1 specifically is the verdict the event describes).
func cgroupInitPID(scopeDir string) (int, bool) {
	pid, ok, _ := cgroupInitPIDChecked(scopeDir)
	return pid, ok
}

// cgroupInitPIDChecked distinguishes ENOENT/empty cgroup.procs from
// non-ENOENT read errors (e.g. EACCES) so transient permission errors
// never masquerade as a container restart (pid1=0).
func cgroupInitPIDChecked(scopeDir string) (pid int, ok, readErr bool) {
	data, err := os.ReadFile(filepath.Join(scopeDir, "cgroup.procs"))
	if err != nil {
		return 0, false, !os.IsNotExist(err)
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if pid, err := strconv.Atoi(line); err == nil {
			return pid, true, false
		}
	}
	return 0, false, false
}

// oomMemStatMiB reads memory.stat of the container cgroup at OOM
// confirmation time and formats the subproc-oom-breakdown tmpfs breakdown
// "anon=XMiB shmem=YMiB file=ZMiB" (bytes / 1024 / 1024, rounded
// to nearest). A big `shmem` is the tmpfs/emptyDir{medium:Memory}
// fingerprint — the page cache `file` is reclaimable, anon+shmem
// is what the kill actually had to shoot. "" on any read/parse
// failure — the event keeps working without the breakdown.
func oomMemStatMiB(scopeDir string) string {
	data, err := os.ReadFile(filepath.Join(scopeDir, "memory.stat"))
	if err != nil {
		return ""
	}
	vals := map[string]uint64{}
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
			vals[f[0]] = v
		}
	}
	if len(vals) == 0 {
		return ""
	}
	const miB = 1024 * 1024
	mib := func(key string) string {
		return strconv.FormatUint((vals[key]+miB/2)/miB, 10)
	}
	return fmt.Sprintf("anon=%sMiB shmem=%sMiB file=%sMiB",
		mib("anon"), mib("shmem"), mib("file"))
}

// readSubprocOOMEvents reads memory.events once and extracts oom_kill
// and oom_group_kill counters. A non-ENOENT read error reports readErr=true.
func readSubprocOOMEvents(path string) (kill int64, hasKill bool, groupKill int64, readErr bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false, 0, !os.IsNotExist(err)
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		switch f[0] {
		case "oom_kill":
			if v, perr := strconv.ParseInt(f[1], 10, 64); perr == nil {
				kill = v
				hasKill = true
			}
		case "oom_group_kill":
			if v, perr := strconv.ParseInt(f[1], 10, 64); perr == nil {
				groupKill = v
			}
		}
	}
	return kill, hasKill, groupKill, false
}

// Run executes one subproc-oom round.
func (c *SubprocOOMCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckSubprocOOM) {
		return
	}
	kubepods := filepath.Join(c.d.Cfg.Runtime.CgroupRoot, "kubepods.slice")
	if _, err := os.Stat(kubepods); err != nil {
		// cgroup v1 host or no kubepods — dormant (abort parity
		// with cgroup-pod-throttle).
		c.d.CycleResult(wdeps.CheckSubprocOOM, "abort")
		return
	}
	var dirs []string
	var dirEnts map[string]cachedDirRead
	if cached, ok := takePodSliceCache(c.d, kubepods); ok {
		dirs = cached.dirs
		dirEnts = cached.dirEnts
	} else {
		var err error
		dirs, err = podSliceDirsChecked(kubepods)
		if err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: subproc-oom read %s failed: %v — inconclusive, keeping state",
				kubepods, err))
			c.d.CycleResult(wdeps.CheckSubprocOOM, "abort")
			return
		}
	}
	if c.scopes == nil {
		c.scopes = map[string]*oomScope{}
	}
	now := c.d.Cfg.Seams.Host.Clock.Now()
	podByUID := e.PodByUID()
	seen := map[string]bool{}
	var unreadablePods []string
	hadReadErr := false
	for _, podDir := range dirs {
		uid := podUIDFromSlice(podDir)
		var scopes []string
		var serr error
		if dirEnts != nil {
			if cachedDir, ok := dirEnts[podDir]; ok {
				scopes, serr = containerScopeDirsFromEntries(podDir, cachedDir.ents, cachedDir.err)
			} else {
				scopes, serr = containerScopeDirsChecked(podDir)
			}
		} else {
			scopes, serr = containerScopeDirsChecked(podDir)
		}
		if serr != nil {
			if !os.IsNotExist(serr) {
				unreadablePods = append(unreadablePods, podDir)
				hadReadErr = true
			}
			continue
		}
		for _, scope := range scopes {
			seen[scope] = true
			evPath := filepath.Join(scope, "memory.events")
			kill, ok, groupKill, evErr := readSubprocOOMEvents(evPath)
			if !ok {
				if evErr {
					hadReadErr = true
				}
				continue
			}
			pid1, pidOK, pidErr := cgroupInitPIDChecked(scope)
			if pidErr {
				hadReadErr = true
			}
			st := c.scopes[scope]
			if st == nil {
				if pidErr {
					continue // cannot seed pid1 baseline while cgroup.procs is unreadable
				}
				st = &oomScope{oomKill: kill, oomGroupKill: groupKill,
					pid1: pid1}
				c.scopes[scope] = st
				continue // first sighting — no delta to judge
			}
			// Group-kill half — independent of the living-dead
			// verdict below: every observed oom_group_kill
			// increase is a real whole-cgroup kill worth an event
			// (no confirm window — the kill already happened).
			if groupKill > st.oomGroupKill {
				delta := groupKill - st.oomGroupKill
				st.oomGroupKill = groupKill
				c.reportGroupKill(ctx, uid, podByUID[uid], scope,
					groupKill, delta, oomMemStatMiB(scope))
			}
			if pidErr {
				// cgroup.procs failed for a non-ENOENT reason (e.g. EACCES):
				// preserve st.pid1 and st.pendingAt instead of treating
				// pid1=0 as a container restart; record oom_kill advance so
				// the confirm window starts on the kill cycle.
				if kill > st.oomKill {
					st.oomKill = kill
					if st.pendingAt.IsZero() {
						st.pendingAt = now
					}
				}
				continue
			}
			switch {
			case kill > st.oomKill:
				st.oomKill = kill
				if pid1 != st.pid1 {
					// The init pid already changed (or the
					// cgroup went empty — !pidOK reads pid1=0)
					// — the container restarted; the kill was
					// legitimate, not a living-dead. Clear
					// any pending verdict instead of arming a
					// confirm window against the NEW init pid
					// (it would false-positive 60s later).
					st.pid1 = pid1
					st.pendingAt = time.Time{}
					continue
				}
				// Same init pid survived the kill — arm the
				// confirm window once. Repeated kills must
				// not push pendingAt forward forever and
				// postpone the verdict past ConfirmWindow.
				if st.pendingAt.IsZero() {
					st.pendingAt = now
				}
			case st.pendingAt.IsZero():
				// No pending verdict; keep pid1 current for the
				// NEXT delta's restart-vs-survived compare.
				st.pid1 = pid1
			}
			// Confirm: kill observed >=60s ago, init pid alive and
			// UNCHANGED → the victim was a subprocess.
			if !st.pendingAt.IsZero() && pidOK && pid1 == st.pid1 &&
				now.Sub(st.pendingAt) >= subprocOOMConfirm &&
				kill > st.reported {
				if c.report(ctx, e, uid, podByUID[uid], scope, kill, pid1,
					oomMemStatMiB(scope)) {
					st.reported = kill
					st.pendingAt = time.Time{}
				}
			} else if pidOK && pid1 != st.pid1 {
				// init pid changed while pending — the container
				// DID restart; the kill was legitimate.
				st.pendingAt = time.Time{}
				st.pid1 = pid1
			}
		}
	}
	for dir := range c.scopes {
		if !seen[dir] {
			keep := false
			for _, podDir := range unreadablePods {
				if strings.HasPrefix(dir, podDir+string(filepath.Separator)) {
					keep = true
					break
				}
			}
			if !keep {
				delete(c.scopes, dir)
			}
		}
	}
	if hadReadErr {
		c.d.CycleResult(wdeps.CheckSubprocOOM, "abort")
		return
	}
	c.d.CycleResult(wdeps.CheckSubprocOOM, "ok")
}

// report emits the ContainerSubprocessOOMKilled Warning event on
// the owning Pod and bumps the counter — events.v1 shape like the
// SystemOOMVictim emitter. memStat carries the subproc-oom-breakdown memory.stat
// breakdown ("anon=XMiB shmem=YMiB file=ZMiB"), appended to both
// the event note and the log lines when non-empty.
func (c *SubprocOOMCheck) report(ctx context.Context, e *wdeps.CycleEnv, uid string,
	pod *corev1.Pod, scope string, kill int64, pid1 int, memStat string) bool {
	base := filepath.Base(scope)
	if memStat != "" {
		memStat = " mem_stat=" + memStat
	}
	if pod == nil {
		if e == nil || !e.APIOK {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: container-subproc-oom scope=%s pod uid=%s oom_kill=%d pid1=%d%s — pod list inconclusive, event deferred",
				base, uid, kill, pid1, memStat))
			return false
		}
		c.d.ContainerSubprocessOOM++
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: container-subproc-oom scope=%s pod uid=%s oom_kill=%d pid1=%d%s — pod unresolvable, event skipped",
			base, uid, kill, pid1, memStat))
		return true
	}
	if c.d.Cfg.Client == nil {
		c.d.ContainerSubprocessOOM++
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: container-subproc-oom scope=%s pod uid=%s oom_kill=%d pid1=%d%s — pod unresolvable, event skipped",
			base, uid, kill, pid1, memStat))
		return true
	}
	if err := c.d.EmitPodEvent(ctx, pod, "", "ContainerSubprocessOOMKilled",
		fmt.Sprintf(
			"container %s hit memcg oom_kill (total %d) but PID 1 (%d) survived %s — subprocess kill, container left running (living dead)%s",
			base, kill, pid1, subprocOOMConfirm, memStat)); err != nil {
		return false
	}
	c.d.ContainerSubprocessOOM++
	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: ContainerSubprocessOOMKilled — pod %s/%s scope=%s oom_kill=%d pid1=%d%s unchanged after %s",
		pod.Namespace, pod.Name, base, kill, pid1, memStat, subprocOOMConfirm))
	c.d.Actions.WithLabelValues(wdeps.CheckSubprocOOM, "event").Inc()
	return true
}

// reportGroupKill emits the ContainerCgroupOOMGroupKilled Warning
// event on the owning Pod — the whole-cgroup kill counterpart of
// the subproc-oom living-dead event: memory.events oom_group_kill
// counts kills where the kernel terminated EVERY task in the
// container cgroup (memory.max breached with no single reclaimable
// victim, or an oom.group_kill policy). memStat carries the same
// "anon=XMiB shmem=YMiB file=ZMiB" memory.stat breakdown as the
// sibling report — appended to the note and the ACTION line when
// non-empty.
func (c *SubprocOOMCheck) reportGroupKill(ctx context.Context, uid string,
	pod *corev1.Pod, scope string, groupKill, delta int64, memStat string) {
	base := filepath.Base(scope)
	if memStat != "" {
		memStat = " mem_stat=" + memStat
	}
	if pod == nil || c.d.Cfg.Client == nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: container-oom-group-kill scope=%s pod uid=%s oom_group_kill=%d (+%d)%s — pod unresolvable, event skipped",
			base, uid, groupKill, delta, memStat))
		return
	}
	if err := c.d.EmitPodEvent(ctx, pod, "", "ContainerCgroupOOMGroupKilled",
		fmt.Sprintf(
			"container %s hit memcg oom_group_kill (+%d, %d total) — kernel killed the entire container cgroup; pod will restart%s",
			base, delta, groupKill, memStat)); err != nil {
		return
	}
	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: ContainerCgroupOOMGroupKilled — pod %s/%s scope=%s oom_group_kill=%d (+%d)%s",
		pod.Namespace, pod.Name, base, groupKill, delta, memStat))
	c.d.Actions.WithLabelValues(wdeps.CheckSubprocOOM, "group_oom").Inc()
}
