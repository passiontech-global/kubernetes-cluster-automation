// runtime_kernel_net_shim.go — the kernel-net-shim-hygiene guard:
// two gray-failure detectors on one check.
//
//  1. Kernel socket/softnet drops — /proc/net/netstat TcpExt
//     ListenDrops (accept-queue overflows) and the per-CPU
//     /proc/net/softnet_stat dropped + time_squeeze columns are
//     accumulating kernel counters; a monotonic RISE for
//     kernelDropStreakNeeded consecutive cycles means a starved
//     accept queue or a softirq-scheduled RX path (the
//     ksoftirqd-storm class), not a one-off burst. On breach the
//     check latches state-kernel-net-shim-degraded and reads back
//     the two sysctl ceilings (somaxconn, netdev_max_backlog) into
//     the latch evidence so the watchdog line already carries the
//     current tuning.
//  2. containerd-shim RSS — a shim above shimRSSMaxBytes (200MiB)
//     or a total above shimRSSTotalBytes (1.5GiB) is the
//     shim-memory-leak / stuck-task class that otherwise only
//     surfaces at cgroup OOM. The watchdog warning carries the shim
//     PID and its task id (the -id argv) so ops can `ctr tasks` it.
//
// Both halves degrade the SAME latch: a node losing socket drops
// AND leaking shims is one "node degraded" signal, and the latch
// exits only when both halves are clean again.
package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	// kernelDropStreakNeeded is the consecutive-rising-cycle budget
	// — a one-off drop burst is normal; two rising cycles is a
	// starved queue.
	kernelDropStreakNeeded = 2
	// shimRSSMaxBytes trips the latch on a single shim's VmRSS —
	// a healthy containerd-shim-runc-v2 sits at tens of MiB.
	shimRSSMaxBytes = 200 << 20 // 200 MiB
	// shimRSSTotalBytes is the floor for the node-wide shim RSS sum.
	shimRSSTotalBytes = 1536 << 20 // 1.5 GiB
	// shimRSSPerShimBudgetBytes scales the node-wide total budget on
	// high-density workers (>76 pods) so healthy ~13-15 MiB shims do
	// not false-positive (incident 2026-11-27 nonprod worker-06: 117
	// healthy k8s.io shims summed to 1556 MiB with worst=15 MiB).
	shimRSSPerShimBudgetBytes = 20 << 20 // 20 MiB per k8s.io shim
	// k8sContainerdNamespace is the containerd namespace owned by k0s/kubelet.
	k8sContainerdNamespace = "k8s.io"
)

// KernelNetShimCheck is the kernel drop + shim RSS guard. It keeps
// the previous kernel counters + the rising streak in memory — an
// agent restart just re-arms the two-cycle debounce.
type KernelNetShimCheck struct {
	d           *wdeps.Deps
	prevListen  int64
	prevSoftnet int64
	havePrev    bool
	haveNetstat bool
	haveSoftnet bool
	riseStreak  int
}

// Name returns the check label / WD_SIG key.
func (c *KernelNetShimCheck) Name() string { return wdeps.CheckKernelNetShim }

// Run executes one kernel-net-shim-hygiene round.
func (c *KernelNetShimCheck) Run(_ context.Context, e *wdeps.CycleEnv) {
	d := c.d
	if d.Gated(e, wdeps.CheckKernelNetShim) {
		return
	}
	degraded := false
	var evidence []string

	// --- half 1: kernel socket listen drops + softnet drops ---
	listenDrops, listenOvfl, netstatOK, netstatErr := c.tcpExtListenStats()
	softDrops, softSqueeze, softnetOK, softnetErr := c.softnetStats()
	dropInconclusive := netstatErr || softnetErr ||
		(c.haveNetstat && !netstatOK) || (c.haveSoftnet && !softnetOK)
	if netstatOK {
		d.Series.KernelListenDrops = listenDrops
	}
	if softnetOK {
		d.Series.KernelSoftnetDrops = softDrops
		d.Series.KernelSoftnetTimeSqueeze = softSqueeze
	}
	if !dropInconclusive && c.havePrev && (netstatOK || softnetOK) {
		rising := (netstatOK && listenDrops > c.prevListen) ||
			(softnetOK && softDrops > c.prevSoftnet)
		if rising {
			c.riseStreak++
		} else {
			c.riseStreak = 0
		}
	}
	if netstatOK {
		c.prevListen = listenDrops
		c.haveNetstat = true
	}
	if softnetOK {
		c.prevSoftnet = softDrops
		c.haveSoftnet = true
	}
	if !c.havePrev {
		c.havePrev = netstatOK || softnetOK
	}
	if c.riseStreak >= kernelDropStreakNeeded {
		degraded = true
		evidence = append(evidence, fmt.Sprintf(
			"kernel drops rising %d cycles: listen_drops=%d listen_overflows=%d "+
				"softnet_dropped=%d softnet_time_squeeze=%d somaxconn=%s netdev_max_backlog=%s",
			c.riseStreak, listenDrops, listenOvfl, softDrops, softSqueeze,
			readProcInt(d.Cfg.ProcRoot, "sys/net/core/somaxconn"),
			readProcInt(d.Cfg.ProcRoot, "sys/net/core/netdev_max_backlog")))
	}

	// --- half 2: containerd-shim-runc-v2 RSS ---
	pids, pidsOK := d.CyclePIDs(e)
	if !pidsOK {
		d.CycleResult(wdeps.CheckKernelNetShim, "inconclusive")
		return
	}
	var maxRSS, totalRSS int64
	worstPID, worstTask := 0, ""
	k8sShimCount := 0
	nonK8sCount, nonK8sPID := 0, 0
	nonK8sNS, nonK8sTask := "", ""
	var nonK8sRSS int64
	shimInconclusive := false
	for _, pid := range pids {
		ns, task, isShim, readErr := inspectContainerdShim(d, e, pid)
		if readErr {
			shimInconclusive = true
			continue
		}
		if !isShim {
			continue
		}
		rss, rssOK, readErr := shimRSSBytes(d, pid)
		if readErr {
			shimInconclusive = true
			continue
		}
		if !rssOK {
			continue
		}
		if ns != "" && ns != k8sContainerdNamespace {
			inKubepods, exited, cgroupErr := inspectNonK8sShimCgroup(d, pid)
			if cgroupErr {
				shimInconclusive = true
				continue
			}
			if exited {
				continue
			}
			if inKubepods {
				// Embedded containerd runtime inside a Kubernetes pod (e.g.
				// Concourse worker ns=concourse in kubepods.slice): still
				// monitored for per-shim/total RSS leaks and counted in the
				// dynamic totalLimit budget, without triggering rogue-shim.
				k8sShimCount++
			} else {
				nonK8sCount++
				if nonK8sPID == 0 || rss > nonK8sRSS {
					nonK8sPID = pid
					nonK8sNS = ns
					nonK8sTask = task
					nonK8sRSS = rss
				}
			}
		} else {
			k8sShimCount++
		}
		totalRSS += rss
		if rss > maxRSS {
			maxRSS = rss
			worstPID = pid
			worstTask = task
		}
	}
	if !shimInconclusive {
		d.Series.ContainerdShimMaxRSSBytes = maxRSS
		d.Series.ContainerdShimTotalRSSBytes = totalRSS
	}
	if nonK8sCount > 0 {
		degraded = true
		evidence = append(evidence, fmt.Sprintf(
			"non-k8s containerd-shim pid=%d ns=%s task=%s rss=%dMiB (count=%d)",
			nonK8sPID, nonK8sNS, nonK8sTask, nonK8sRSS>>20, nonK8sCount))
		d.State.AppendLogWarn(fmt.Sprintf(
			"kernel-net-shim: rogue non-k8s containerd-shim pid=%d ns=%s task=%s VmRSS=%dMiB (count=%d)",
			nonK8sPID, nonK8sNS, nonK8sTask, nonK8sRSS>>20, nonK8sCount))
	}
	totalLimit := max(shimRSSTotalBytes, int64(k8sShimCount)*shimRSSPerShimBudgetBytes)
	switch {
	case maxRSS > shimRSSMaxBytes:
		degraded = true
		evidence = append(evidence, fmt.Sprintf(
			"shim pid=%d task=%s rss=%dMiB over %dMiB",
			worstPID, worstTask, maxRSS>>20, shimRSSMaxBytes>>20))
		d.State.AppendLogWarn(fmt.Sprintf(
			"kernel-net-shim: containerd-shim pid=%d task=%s VmRSS=%dMiB exceeds %dMiB",
			worstPID, worstTask, maxRSS>>20, shimRSSMaxBytes>>20))
	case totalRSS > totalLimit:
		degraded = true
		evidence = append(evidence, fmt.Sprintf(
			"shim total rss=%dMiB over %dMiB (worst pid=%d task=%s)",
			totalRSS>>20, totalLimit>>20, worstPID, worstTask))
		d.State.AppendLogWarn(fmt.Sprintf(
			"kernel-net-shim: containerd-shim total VmRSS=%dMiB exceeds %dMiB (worst pid=%d task=%s)",
			totalRSS>>20, totalLimit>>20, worstPID, worstTask))
	}

	inconclusive := dropInconclusive || shimInconclusive
	if degraded {
		d.State.Enter(latchdefs.LatchKernelNetShim,
			strings.Join(evidence, "; "))
	} else if !inconclusive {
		d.State.Exit(latchdefs.LatchKernelNetShim, nil)
	}
	if inconclusive {
		d.CycleResult(wdeps.CheckKernelNetShim, "abort")
		return
	}
	d.CycleResult(wdeps.CheckKernelNetShim, "ok")
}

// tcpExtListenStats returns (ListenDrops, ListenOverflows, ok, readErr) from
// <ProcRoot>/1/net/netstat — the file holds alternating "TcpExt:
// <names>" / "TcpExt: <values>" line pairs; each pair maps column
// name to value. init's netns (not <ProcRoot>/net) is what the
// counters describe: /proc/net is the READER's netns — inside the
// DaemonSet pod that is the pod netns, whose drops say nothing about
// the host's accept queues. hostPID makes /proc/1 the host init.
// Absent (ENOENT) returns ok=false, readErr=false; non-ENOENT errors
// return ok=false, readErr=true so callers abort instead of clearing.
func (c *KernelNetShimCheck) tcpExtListenStats() (int64, int64, bool, bool) {
	data, err := os.ReadFile(filepath.Join(c.d.Cfg.ProcRoot, "1", "net", "netstat"))
	if err != nil {
		return 0, 0, false, !os.IsNotExist(err)
	}
	var names []string
	for ln := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 || f[0] != "TcpExt:" {
			continue
		}
		if names == nil {
			names = f[1:]
			continue
		}
		// Value row — pair the columns against the cached names.
		m := map[string]int64{}
		for i, v := range f[1:] {
			if i < len(names) {
				if n, err := strconv.ParseInt(v, 10, 64); err == nil {
					m[names[i]] = n
				}
			}
		}
		drops, dok := m["ListenDrops"]
		ovfl, ook := m["ListenOverflows"]
		if dok || ook {
			return drops, ovfl, true, false
		}
		names = nil // value row consumed; next header re-arms
	}
	return 0, 0, false, false
}

// softnetStats sums /proc/net/softnet_stat across the per-CPU rows:
// column 1 is packets processed, column 2 (index 1) the drop count
// and column 3 (index 2) the time_squeeze count — all hexadecimal.
func (c *KernelNetShimCheck) softnetStats() (int64, int64, bool, bool) {
	data, err := os.ReadFile(filepath.Join(c.d.Cfg.ProcRoot, "net", "softnet_stat"))
	if err != nil {
		return 0, 0, false, !os.IsNotExist(err)
	}
	var drops, squeeze int64
	seen := false
	for ln := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(ln)
		if len(f) < 3 {
			continue
		}
		d, errD := strconv.ParseInt(f[1], 16, 64)
		s, errS := strconv.ParseInt(f[2], 16, 64)
		if errD != nil && errS != nil {
			continue
		}
		if errD == nil {
			drops += d
		}
		if errS == nil {
			squeeze += s
		}
		seen = true
	}
	return drops, squeeze, seen, false
}

// isContainerdShim reports whether the pid's comm (truncated to 15
// bytes "containerd-shim" by TASK_COMM_LEN on Linux) and argv[0]
// basename identify a containerd-shim-runc-v2 process — not a
// cmdline substring (a pod could carry the string in its own argv).
// The comm comes from the cycle's StatsOnce snapshot when present —
// a known non-shim comm skips both the comm-file and cmdline reads;
// an unknown comm falls back to the comm file (fake-proc parity).
func isContainerdShim(d *wdeps.Deps, e *wdeps.CycleEnv, pid int) bool {
	isShim, _ := isContainerdShimChecked(d, e, pid)
	return isShim
}

func shimFileReadNonENOENT(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return !os.IsNotExist(err)
	}
	var b [1]byte
	_, rerr := f.Read(b[:])
	_ = f.Close()
	return rerr != nil && !errors.Is(rerr, io.EOF) && !os.IsNotExist(rerr)
}

func isContainerdShimChecked(d *wdeps.Deps, e *wdeps.CycleEnv, pid int) (isShim, readErr bool) {
	_, _, isShim, readErr = inspectContainerdShim(d, e, pid)
	return isShim, readErr
}

// inspectContainerdShim checks whether pid is a containerd-shim-runc-v2
// process and extracts its (-namespace, -id) metadata in a single Stat +
// Cmdline pass (avoiding redundant /proc/<pid>/{stat,cmdline} reads).
func inspectContainerdShim(d *wdeps.Deps, e *wdeps.CycleEnv, pid int) (ns, task string, isShim, readErr bool) {
	// Fast skip via StatsOnce only when comm is known and NOT a shim.
	// Never trust a cached state ("S") from StatsOnce: live /proc/<pid>/stat
	// must be checked before reading cmdline so D/Z/X transitions never block.
	if e != nil && e.StatsOnce != nil {
		if st, ok := e.StatsOnce()[pid]; ok && st.HasComm {
			if st.Comm != "containerd-shim" && st.Comm != "containerd-shim-runc-v2" {
				return "", "", false, false
			}
		}
	}
	var comm, state string
	known, hasState := false, false
	if st, ok := d.Proc.Stat(pid); ok {
		if len(st.Fields) > 0 {
			state, hasState = st.Fields[0], true
		}
		if st.HasComm {
			comm, known = st.Comm, true
		}
	}
	if !known {
		if shimFileReadNonENOENT(d.Proc.File(pid, "stat")) {
			return "", "", false, true
		}
		data, err := os.ReadFile(d.Proc.File(pid, "comm"))
		if err != nil {
			return "", "", false, !os.IsNotExist(err)
		}
		comm = strings.TrimSpace(string(data))
	}
	if comm != "containerd-shim" && comm != "containerd-shim-runc-v2" {
		return "", "", false, false
	}
	if !hasState && shimFileReadNonENOENT(d.Proc.File(pid, "stat")) {
		return "", "", false, true
	}
	if state == "D" || state == "Z" {
		// D/Z-state cmdline is mm-backed and would hang on mmap_lock.
		return "", "unknown", true, false
	}
	if state == "X" || state == "x" {
		return "", "", false, false
	}
	args := d.Proc.Cmdline(pid)
	if len(args) > 0 && args[0] != "" {
		if filepath.Base(args[0]) != "containerd-shim-runc-v2" {
			return "", "", false, false
		}
		ns, task = parseShimArgs(args)
		return ns, task, true, false
	}
	if st, ok := d.Proc.Stat(pid); ok && len(st.Fields) > 0 {
		if st.Fields[0] == "D" || st.Fields[0] == "Z" {
			return "", "unknown", true, false
		}
		if st.Fields[0] == "X" || st.Fields[0] == "x" {
			return "", "", false, false
		}
	} else if shimFileReadNonENOENT(d.Proc.File(pid, "stat")) {
		return "", "", false, true
	}
	if shimFileReadNonENOENT(d.Proc.File(pid, "cmdline")) {
		return "", "", false, true
	}
	return "", "unknown", true, false
}

func parseShimArgs(args []string) (ns, task string) {
	task = "unknown"
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-namespace" || a == "--namespace":
			if i+1 < len(args) {
				ns = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "-namespace="):
			ns = strings.TrimPrefix(a, "-namespace=")
		case strings.HasPrefix(a, "--namespace="):
			ns = strings.TrimPrefix(a, "--namespace=")
		case a == "-id" || a == "--id":
			if i+1 < len(args) {
				task = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "-id="):
			task = strings.TrimPrefix(a, "-id=")
		case strings.HasPrefix(a, "--id="):
			task = strings.TrimPrefix(a, "--id=")
		}
	}
	return ns, task
}

// inspectNonK8sShimCgroup checks whether a non-k8s.io containerd-shim belongs to
// a Kubernetes pod cgroup (e.g. Concourse worker's embedded containerd running
// inside kubepods.slice). Distinguishes mid-scan process exit (both cgroup and
// stat/comm ENOENT) from host shims or test fixtures that have stat/comm
// without a kubepods cgroup.
func inspectNonK8sShimCgroup(d *wdeps.Deps, pid int) (inKubepods, exited, readErr bool) {
	data, err := os.ReadFile(d.Proc.File(pid, "cgroup"))
	if err == nil {
		return isKubepodsCgroup(string(data)), false, false
	}
	if !os.IsNotExist(err) {
		return false, false, true
	}
	_, statErr := os.Stat(d.Proc.File(pid, "stat"))
	_, commErr := os.Stat(d.Proc.File(pid, "comm"))
	if (statErr != nil && !os.IsNotExist(statErr)) || (commErr != nil && !os.IsNotExist(commErr)) {
		return false, false, true
	}
	if os.IsNotExist(statErr) && os.IsNotExist(commErr) {
		return false, true, false
	}
	return false, false, false
}

// isKubepodsCgroup reports true when any cgroup line's path contains a
// Kubernetes kubepods hierarchy segment (systemd kubepods*.slice or cgroupfs
// kubepods). Matches exact hierarchy segments so spoofed host units such as
// /system.slice/kubepods.service do not qualify.
func isKubepodsCgroup(data string) bool {
	for ln := range strings.SplitSeq(data, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		_, rest, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		_, cgPath, ok := strings.Cut(rest, ":")
		if !ok {
			continue
		}
		for seg := range strings.SplitSeq(cgPath, "/") {
			if isKubepodsSegment(seg) {
				return true
			}
		}
	}
	return false
}

func isKubepodsSegment(seg string) bool {
	switch seg {
	case "kubepods", "kubepods.slice", "kubepods-burstable.slice", "kubepods-besteffort.slice":
		return true
	}
	if !strings.HasSuffix(seg, ".slice") {
		return false
	}
	return strings.HasPrefix(seg, "kubepods-pod") ||
		strings.HasPrefix(seg, "kubepods-burstable-pod") ||
		strings.HasPrefix(seg, "kubepods-besteffort-pod")
}

// shimRSSBytes reads VmRSS out of /proc/<pid>/status — bytes; ok=false
// when the process exited mid-scan or the field is absent; readErr=true
// on non-ENOENT read errors (EACCES/ENOTDIR/EIO) so callers abort
// instead of clobbering gauges or clearing the latch.
func shimRSSBytes(d *wdeps.Deps, pid int) (bytes int64, ok, readErr bool) {
	data, err := os.ReadFile(d.Proc.File(pid, "status"))
	if err != nil {
		return 0, false, !os.IsNotExist(err)
	}
	for ln := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(ln, "VmRSS:") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) >= 2 {
			if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil {
				return kb << 10, true, false
			}
		}
	}
	return 0, false, false
}

// shimTaskMeta pulls the containerd namespace and task id out of the shim argv —
// `containerd-shim-runc-v2 -namespace k8s.io -id <id> -address ...`.
// Skips reading cmdline on D/Z/X states so mmap_lock cannot block the agent.
func shimTaskMeta(d *wdeps.Deps, pid int) (ns, task string) {
	if st, ok := d.Proc.Stat(pid); ok {
		if len(st.Fields) > 0 &&
			(st.Fields[0] == "D" || st.Fields[0] == "Z" || st.Fields[0] == "X" || st.Fields[0] == "x") {
			return "", "unknown"
		}
	} else if shimFileReadNonENOENT(d.Proc.File(pid, "stat")) {
		return "", "unknown"
	}
	return parseShimArgs(d.Proc.Cmdline(pid))
}

// shimTaskID pulls the containerd task id out of the shim argv —
// `containerd-shim-runc-v2 -namespace k8s.io -id <id> -address ...`.
func shimTaskID(d *wdeps.Deps, pid int) string {
	_, task := shimTaskMeta(d, pid)
	return task
}

// readProcInt returns a sysctl file's trimmed contents under
// ProcRoot — "?" when unreadable (evidence only, never an action).
func readProcInt(procRoot, elem string) string {
	data, err := os.ReadFile(filepath.Join(procRoot, elem))
	if err != nil {
		return "?"
	}
	return strings.TrimSpace(string(data))
}
