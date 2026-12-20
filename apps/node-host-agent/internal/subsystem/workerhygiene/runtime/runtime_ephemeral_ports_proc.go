// runtime_ephemeral_ports_proc.go — pure /proc port-range parsing,
// netns representative discovery, CLOSE_WAIT inode scanning, and per-pod
// socket attribution for EphemeralPortsCheck.
// Split out of runtime_ephemeral_ports.go.
package runtime

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// portRangeBounds reads ip_local_port_range ("32768 60999") and returns
// the inclusive port bounds plus usable span. ok=false when unreadable
// or malformed.
func (c *EphemeralPortsCheck) portRangeBounds() (loPort, hiPort uint16, span int, ok bool) {
	data, err := os.ReadFile(filepath.Join(c.d.Cfg.ProcRoot, portRangeRel))
	if err != nil {
		return 0, 0, 0, false
	}
	f := strings.Fields(string(data))
	if len(f) < 2 {
		return 0, 0, 0, false
	}
	lo, err1 := strconv.Atoi(f[0])
	hi, err2 := strconv.Atoi(f[1])
	if err1 != nil || err2 != nil || lo <= 0 || hi > 65535 || hi <= lo {
		return 0, 0, 0, false
	}
	return uint16(lo), uint16(hi), hi - lo + 1, true
}

// portRangeCeiling reads ip_local_port_range ("32768 60999") and
// returns the usable ephemeral span. ok=false when unreadable —
// the ratio evidence is then inconclusive (CLOSE_WAIT absolute
// count still applies).
func (c *EphemeralPortsCheck) portRangeCeiling() (int, bool) {
	_, _, span, ok := c.portRangeBounds()
	return span, ok
}

// netnsReps returns one representative pid per distinct network
// namespace visible in the pid sweep, pid 1 first (the host netns —
// the pre-P0.3 census target). A pod with hostNetwork:false lives
// in its own /proc/<pid>/ns/net, so a pid-1-only sock_diag dump is
// blind to every workload socket — the census MUST fan out across
// netns or CLOSE_WAIT/SYN_SENT evidence silently reads zero on a
// healthy-looking node. Dedup by the net:[inode] link keeps
// hostNetwork pods and processes sharing a netns to one dump.
func (c *EphemeralPortsCheck) netnsReps(pids []int) []int {
	reps, _ := c.netnsRepsChecked(pids)
	return reps
}

func (c *EphemeralPortsCheck) netnsRepsChecked(pids []int) ([]int, bool) {
	entries, nonENOENT := c.netnsRepEntriesChecked(pids)
	reps := make([]int, len(entries))
	for i, ent := range entries {
		reps[i] = ent.pid
	}
	return reps, nonENOENT
}

type netnsRepEntry struct {
	pid  int
	link string
}

func (c *EphemeralPortsCheck) netnsRepEntriesChecked(pids []int) ([]netnsRepEntry, bool) {
	seen := map[string]bool{}
	var reps []netnsRepEntry
	nonENOENT := false
	add := func(pid int) {
		link, err := os.Readlink(c.d.Proc.File(pid, "ns", "net"))
		if err != nil {
			if !procfs.IsGone(err) {
				nonENOENT = true
			}
			return
		}
		if seen[link] {
			return
		}
		seen[link] = true
		reps = append(reps, netnsRepEntry{pid: pid, link: link})
	}
	// pid 1 anchors the host netns even when its ns link is
	// unreadable — TCPTables(1) was the original census target.
	hostLink, err := os.Readlink(c.d.Proc.File(1, "ns", "net"))
	if err == nil {
		seen[hostLink] = true
	} else if !procfs.IsGone(err) {
		nonENOENT = true
	}
	reps = append(reps, netnsRepEntry{pid: 1, link: hostLink})
	for _, pid := range pids {
		if pid == 1 {
			continue
		}
		add(pid)
	}
	return reps, nonENOENT
}

// closeWaitInodes returns the set of socket inodes sitting in
// CLOSE_WAIT across /proc/<rep>/net/tcp + tcp6 for every netns rep
// — the per-pid net view is what makes pod-netns sockets visible
// (plain /proc/net/tcp only shows the agent's own netns). Socket
// inode numbers are kernel-global, so the fd-scan attribution in
// podCloseWait matches regardless of which netns the socket lives
// in. ok=false when a non-ENOENT error occurred and either no netns
// tcp/tcp6 file was readable or no CLOSE_WAIT inodes were observed.
func (c *EphemeralPortsCheck) closeWaitInodes(reps []int) (map[string]bool, bool) {
	out := map[string]bool{}
	nonENOENT := false
	for _, rep := range reps {
		for _, name := range []string{"tcp", "tcp6"} {
			data, err := os.ReadFile(filepath.Join(
				c.d.Proc.File(rep, "net"), name))
			if err != nil {
				if !procfs.IsGone(err) {
					nonENOENT = true
				}
				continue
			}
			for _, line := range strings.Split(string(data), "\n")[1:] {
				f := strings.Fields(line)
				// sl local rem st ... inode is field 9 (0-based):
				// sl(0) local(1) rem(2) st(3) ... inode(9).
				if len(f) < 10 || f[3] != "08" {
					continue
				}
				out[f[9]] = true
			}
		}
	}
	if nonENOENT {
		return out, false
	}
	return out, true
}

// podCloseWait counts CLOSE_WAIT sockets per pod UID by walking
// /proc/<pid>/fd socket links — only pids whose cgroup resolves to
// a pod are scanned (host processes leak too but are never evict
// candidates). ok=false when any /proc/<pid>/fd read failed with
// non-ENOENT so callers preserve port-leak markers.
func (c *EphemeralPortsCheck) podCloseWait(e *wdeps.CycleEnv, inodes map[string]bool,
	pids []int) (map[string]int, bool) {
	out := map[string]int{}
	if len(inodes) == 0 {
		return out, true
	}
	// Deduplicate socket inodes per pod UID so shared inherited sockets across
	// prefork/worker PIDs in the same pod are counted once, not once per FD.
	seenByUID := map[string]map[string]struct{}{}
	record := func(uid, inode string) {
		if !inodes[inode] {
			return
		}
		seen := seenByUID[uid]
		if seen == nil {
			seen = map[string]struct{}{}
			seenByUID[uid] = seen
		}
		if _, dup := seen[inode]; !dup {
			seen[inode] = struct{}{}
			out[uid]++
		}
	}
	nonENOENT := false
	if e != nil && e.MemoPodCgroup {
		snap := c.d.CycleProcFDs(e)
		if !snap.OK || snap.NonGone {
			nonENOENT = true
		}
		for _, pid := range pids {
			uid, ok := wdeps.PodUIDForPID(c.d, pid)
			if !ok {
				continue
			}
			for _, ent := range snap.ByPID[pid] {
				if !strings.HasPrefix(ent.Target, "socket:[") {
					continue
				}
				inode := strings.TrimSuffix(strings.TrimPrefix(ent.Target, "socket:["), "]")
				record(uid, inode)
			}
		}
		if nonENOENT {
			return out, false
		}
		return out, true
	}
	for _, pid := range pids {
		uid, ok := wdeps.PodUIDForPID(c.d, pid)
		if !ok {
			continue
		}
		fds, err := os.ReadDir(c.d.Proc.File(pid, "fd"))
		if err != nil {
			if !procfs.IsGone(err) {
				nonENOENT = true
			}
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(
				c.d.Proc.File(pid, "fd"), fd.Name()))
			if err != nil {
				if !procfs.IsGone(err) {
					nonENOENT = true
				}
				continue
			}
			if !strings.HasPrefix(target, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			record(uid, inode)
		}
	}
	if nonENOENT {
		return out, false
	}
	return out, true
}
