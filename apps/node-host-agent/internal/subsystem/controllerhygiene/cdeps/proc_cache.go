// proc_cache.go — cycle-scoped, D-state-safe /proc cache shared across
// controllerhygiene checks (Wave 2.5 perf + M-19). Eliminates duplicate
// /proc directory walks per 60s cycle while ensuring /proc/<pid>/cmdline
// (which acquires mm->mmap_lock) is never read on D/Z/X/x tasks.
package cdeps

import (
	"slices"
	"strings"
	"sync"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
)

type procCycleEntry struct {
	statLoaded    bool
	stat          procfs.Stat
	statOK        bool
	commLoaded    bool
	comm          string
	commOK        bool
	rootUIDLoaded bool
	rootUID       bool
	cmdLoaded     bool
	cmdline       []string
}

type procCycleCache struct {
	fs         procfs.FS
	mu         sync.Mutex
	pidsLoaded bool
	pids       []int
	entries    map[int]*procCycleEntry
	cgroupHits map[cgroupCacheKey]bool

	apiChecked bool
	apiCmdline []string
	apiOK      bool

	konnChecked bool
	konnPID     int
	konnStart   string
}

type cgroupCacheKey struct {
	pid    int
	substr string
}

func newProcCycleCache(fs procfs.FS) *procCycleCache {
	return &procCycleCache{
		fs:         fs,
		entries:    make(map[int]*procCycleEntry),
		cgroupHits: make(map[cgroupCacheKey]bool),
	}
}

func (c *procCycleCache) sortedPIDs() ([]int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pidsLoaded {
		return c.pids, nil
	}
	pids, err := c.fs.PIDs()
	if err != nil {
		return nil, err
	}
	slices.Sort(pids)
	c.pids = pids
	c.pidsLoaded = true
	return pids, nil
}

func (c *procCycleCache) entry(pid int) *procCycleEntry {
	e, ok := c.entries[pid]
	if !ok {
		e = &procCycleEntry{}
		c.entries[pid] = e
	}
	return e
}

func (c *procCycleCache) stat(pid int) (procfs.Stat, bool) {
	c.mu.Lock()
	e := c.entry(pid)
	if e.statLoaded {
		st, ok := e.stat, e.statOK
		c.mu.Unlock()
		return st, ok
	}
	c.mu.Unlock()

	st, ok := c.fs.Stat(pid)

	c.mu.Lock()
	e = c.entry(pid)
	e.stat = st
	e.statOK = ok
	e.statLoaded = true
	if ok && st.HasComm && !e.commLoaded {
		e.comm = st.Comm
		e.commOK = true
		e.commLoaded = true
	}
	c.mu.Unlock()
	return st, ok
}

func (c *procCycleCache) comm(pid int) (string, bool) {
	st, ok := c.stat(pid)
	if ok && st.HasComm {
		return st.Comm, true
	}
	c.mu.Lock()
	e := c.entry(pid)
	if e.commLoaded {
		cm, cok := e.comm, e.commOK
		c.mu.Unlock()
		return cm, cok
	}
	c.mu.Unlock()

	// Fall back to /proc/<pid>/comm only when stat lacked comm.
	data, err := procfs.ReadRegularBounded(c.fs.File(pid, "comm"), 4096)
	cm, cok := "", false
	if err == nil {
		cm = strings.TrimSpace(string(data))
		cok = true
	}

	c.mu.Lock()
	e = c.entry(pid)
	e.comm = cm
	e.commOK = cok
	e.commLoaded = true
	c.mu.Unlock()
	return cm, cok
}

func (c *procCycleCache) cgroupContains(pid int, substr string) bool {
	key := cgroupCacheKey{pid: pid, substr: substr}
	c.mu.Lock()
	if hit, ok := c.cgroupHits[key]; ok {
		c.mu.Unlock()
		return hit
	}
	c.mu.Unlock()

	hit := c.fs.CgroupContains(pid, substr)

	c.mu.Lock()
	c.cgroupHits[key] = hit
	c.mu.Unlock()
	return hit
}

func (c *procCycleCache) isRootUID(pid int) bool {
	c.mu.Lock()
	e := c.entry(pid)
	if e.rootUIDLoaded {
		ok := e.rootUID
		c.mu.Unlock()
		return ok
	}
	c.mu.Unlock()

	ruid, euid, err := c.fs.StatusUIDs(pid)
	ok := err == nil && ruid == 0 && euid == 0

	c.mu.Lock()
	e = c.entry(pid)
	e.rootUID = ok
	e.rootUIDLoaded = true
	c.mu.Unlock()
	return ok
}

func isStatMMBlocked(st procfs.Stat, ok bool) bool {
	if !ok || len(st.Fields) == 0 {
		return false
	}
	switch st.Fields[0] {
	case "D", "Z", "X", "x":
		return true
	}
	return false
}

func (c *procCycleCache) cmdlineSafe(pid int) []string {
	st, ok := c.stat(pid)
	if isStatMMBlocked(st, ok) {
		return nil
	}
	c.mu.Lock()
	e := c.entry(pid)
	if e.cmdLoaded {
		args := e.cmdline
		c.mu.Unlock()
		return args
	}
	c.mu.Unlock()

	args := c.fs.CmdlineIfUnblocked(pid, st, ok)

	c.mu.Lock()
	e = c.entry(pid)
	e.cmdline = args
	e.cmdLoaded = true
	c.mu.Unlock()
	return args
}

// BeginProcCycle starts a cycle-scoped /proc cache so checks within the same
// Hygiene.Cycle share one sorted PID list and per-PID metadata reads.
func (d *Deps) BeginProcCycle() {
	d.procMu.Lock()
	d.procCache = newProcCycleCache(d.Proc)
	d.procMu.Unlock()
}

// EndProcCycle discards the cycle-scoped /proc cache at the end of Hygiene.Cycle.
func (d *Deps) EndProcCycle() {
	d.procMu.Lock()
	d.procCache = nil
	d.procMu.Unlock()
}

func (d *Deps) activeProcCache() *procCycleCache {
	d.procMu.Lock()
	c := d.procCache
	d.procMu.Unlock()
	if c != nil {
		return c
	}
	return newProcCycleCache(d.Proc)
}

// FindProcByCommInCgroup returns the lowest PID whose comm equals name and
// whose cgroup contains cgroupSubstr, reusing the cycle-scoped /proc cache.
func (d *Deps) FindProcByCommInCgroup(name, cgroupSubstr string) int {
	pid, _ := d.FindProcByCommInCgroupWithStart(name, cgroupSubstr)
	return pid
}

// FindProcByCommInCgroupWithStart returns the lowest matching PID and its
// /proc/<pid>/stat starttime (field 22 / Fields[19]), using the cycle cache.
func (d *Deps) FindProcByCommInCgroupWithStart(name, cgroupSubstr string) (int, string) {
	c := d.activeProcCache()
	pids, err := c.sortedPIDs()
	if err != nil {
		return 0, ""
	}
	for _, pid := range pids {
		if cm, ok := c.comm(pid); ok && cm == name && c.cgroupContains(pid, cgroupSubstr) {
			var startTime string
			if st, sok := c.stat(pid); sok && len(st.Fields) > 19 {
				startTime = st.Fields[19]
			}
			return pid, startTime
		}
	}
	return 0, ""
}

// FindAPIServerPID locates the lowest-PID root-owned kube-apiserver inside
// k0scontroller.service (rejecting kubepods/non-root spoofs), using the cycle
// /proc cache.
func (d *Deps) FindAPIServerPID() int {
	c := d.activeProcCache()
	pids, err := c.sortedPIDs()
	if err != nil {
		return 0
	}
	for _, pid := range pids {
		cm, ok := c.comm(pid)
		if !ok || cm != "kube-apiserver" {
			continue
		}
		if !c.cgroupContains(pid, K0sControllerCgroupSubstr) ||
			c.cgroupContains(pid, "kubepods") ||
			!c.isRootUID(pid) {
			continue
		}
		return pid
	}
	return 0
}

// FindAPIServerCmdline locates the root-owned kube-apiserver inside
// k0scontroller.service using the D-state-safe cycle-scoped /proc cache.
func (d *Deps) FindAPIServerCmdline() ([]string, bool) {
	c := d.activeProcCache()
	c.mu.Lock()
	if c.apiChecked {
		args, ok := c.apiCmdline, c.apiOK
		c.mu.Unlock()
		return args, ok
	}
	c.mu.Unlock()

	var foundArgs []string
	var found bool
	pids, err := c.sortedPIDs()
	if err == nil {
		for _, pid := range pids {
			st, ok := c.stat(pid)
			if !ok || len(st.Fields) == 0 || isStatMMBlocked(st, ok) {
				continue
			}
			if !st.HasComm || st.Comm != "kube-apiserver" {
				continue
			}
			// Anti-spoof: only trust root-owned kube-apiserver inside
			// k0scontroller.service (never a container process).
			if !c.cgroupContains(pid, K0sControllerCgroupSubstr) ||
				c.cgroupContains(pid, "kubepods") ||
				!c.isRootUID(pid) {
				continue
			}
			foundArgs = c.cmdlineSafe(pid)
			found = true
			break
		}
	}

	c.mu.Lock()
	c.apiCmdline = foundArgs
	c.apiOK = found
	c.apiChecked = true
	c.mu.Unlock()
	return foundArgs, found
}

// FindKonnectivityServer locates the lowest-PID konnectivity-server inside
// k0scontroller.service, skipping D/Z/X/x tasks before touching /proc/<pid>/cmdline.
func (d *Deps) FindKonnectivityServer() (int, string) {
	c := d.activeProcCache()
	c.mu.Lock()
	if c.konnChecked {
		pid, start := c.konnPID, c.konnStart
		c.mu.Unlock()
		return pid, start
	}
	c.mu.Unlock()

	var foundPID int
	var foundStart string
	pids, err := c.sortedPIDs()
	if err == nil {
		for _, pid := range pids {
			st, sok := c.stat(pid)
			if !sok || isStatMMBlocked(st, sok) {
				continue
			}
			if st.HasComm && !strings.HasPrefix(st.Comm, "konnectivity-s") {
				continue
			}
			if !c.cgroupContains(pid, K0sControllerCgroupSubstr) {
				continue
			}
			args := c.cmdlineSafe(pid)
			if len(args) == 0 {
				continue
			}
			base := args[0]
			if i := strings.LastIndex(base, "/"); i >= 0 {
				base = base[i+1:]
			}
			if base == "konnectivity-server" {
				foundPID = pid
				if sok && len(st.Fields) > 19 {
					foundStart = st.Fields[19]
				}
				break
			}
		}
	}

	c.mu.Lock()
	c.konnPID = foundPID
	c.konnStart = foundStart
	c.konnChecked = true
	c.mu.Unlock()
	return foundPID, foundStart
}
