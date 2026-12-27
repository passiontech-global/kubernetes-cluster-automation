// collect_procs_scan.go — the ONE /proc/<pid> walk per scan interval
// the per-process collectors share. collect_daemon_fd.go (comm +
// cmdline + fd count per pid) and collect_procs_cgroup.go's zombie /
// D-state counters (stat state char per pid) each used to walk the
// same ProcRoot every scrape — on a busy node that is three+ stats
// and two file reads per pid per scrape for data that moves on
// process-lifecycle timescales, not scrape timescales. The snapshot
// caches the union of both collectors' per-pid reads (stat + comm +
// cmdline-for-k0s + fd-dir count) behind the same mutex+TTL shape as
// the inotify/ebpf sweep caches; limits (per watched daemon) stay at
// consume time — only the handful of matched pids pay it.
package hostmetrics

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// defaultProcScanInterval caches the shared /proc walk — one walk per
// interval serves daemon-fd and zombies/d-state (ebpf/inotify parity:
// a full /proc pass per scrape is too heavy on a busy node).
const defaultProcScanInterval = 60 * time.Second

// procScan is one pid's cheap per-process read set.
type procScan struct {
	state         byte   // stat state char after the last ')' — 0 when unread
	comm          string // /proc/<pid>/comm, trimmed — "" when unread
	cmdline       string // raw cmdline bytes, read only for comm "k0s" / "agent"
	fds           int    // len(/proc/<pid>/fd) — -1 when the dir didn't list
	cpuTicks      uint64 // utime + stime from /proc/<pid>/stat
	startTime     uint64 // starttime from /proc/<pid>/stat
	cpuOK         bool   // true when cpuTicks and startTime parsed cleanly
	oomScoreAdj   int    // /proc/<pid>/oom_score_adj for watched daemons
	oomScoreAdjOK bool   // true when oom_score_adj parsed cleanly
}

// procScanCache holds the last shared sweep. sweeping/done are the
// singleflight: callers arriving while a sweep is in flight join its
// result instead of re-walking /proc (Collect can run concurrently
// across scrapes — one walk must serve all of them).
type procScanCache struct {
	mu      sync.Mutex
	at      time.Time
	scanned bool
	procs   map[string]procScan

	sweeping bool
	done     chan struct{}
}

// procSnapshot returns the cached /proc scan, re-walking at most once
// per defaultProcScanInterval. ok=false only when ProcRoot itself
// didn't list (collectors then emit nothing, pre-cache parity).
func (c *Collector) procSnapshot() (map[string]procScan, bool) {
	procs, _, ok := c.procSnapshotAt()
	return procs, ok
}

// procSnapshotAt returns the cached /proc scan alongside the timestamp
// at which the scan was actually captured, so rate-based consumers
// (like refreshSystemDaemonCPU on a 30s latch tick) can skip unchanged
// 60s-cached snapshots and compute exact dt against the scan time.
func (c *Collector) procSnapshotAt() (map[string]procScan, time.Time, bool) {
	c.proc.mu.Lock()
	if age := c.cfg.Clock.Now().Sub(c.proc.at); c.proc.scanned && age >= 0 && age < defaultProcScanInterval {
		procs, at, ok := c.proc.procs, c.proc.at, c.proc.scanned
		c.proc.mu.Unlock()
		return procs, at, ok
	}
	if c.proc.sweeping {
		// Join the in-flight sweep — one /proc walk serves everyone.
		done := c.proc.done
		c.proc.mu.Unlock()
		<-done
		return c.cachedProcsAt()
	}
	c.proc.sweeping = true
	done := make(chan struct{})
	c.proc.done = done
	c.proc.mu.Unlock()

	var procs map[string]procScan
	var now time.Time
	defer func() {
		c.proc.mu.Lock()
		c.proc.at = now
		c.proc.procs, c.proc.scanned = procs, procs != nil
		c.proc.sweeping = false
		c.proc.done = nil
		c.proc.mu.Unlock()
		close(done)
	}()

	procs = sweepProcs(c.cfg.ProcRoot)
	now = c.cfg.Clock.Now()
	return procs, now, procs != nil
}

// cachedProcs returns the current cache contents — the joined
// callers' tail read after the sweeper landed.
func (c *Collector) cachedProcs() (map[string]procScan, bool) {
	procs, _, ok := c.cachedProcsAt()
	return procs, ok
}

// cachedProcsAt returns the current cache contents and capture timestamp —
// the joined callers' tail read after the sweeper landed.
func (c *Collector) cachedProcsAt() (map[string]procScan, time.Time, bool) {
	c.proc.mu.Lock()
	defer c.proc.mu.Unlock()
	return c.proc.procs, c.proc.at, c.proc.scanned
}

type procScanSnapshot struct {
	procs map[string]procScan
	at    time.Time
	ok    bool
}

func (c *Collector) refreshProcSnapshot() (map[string]procScan, bool) {
	procs, at, ok := c.procSnapshotAt()
	c.procCached.Store(&procScanSnapshot{procs: procs, at: at, ok: ok})
	return procs, ok
}

func (c *Collector) cachedProcSnapshot() (map[string]procScan, bool) {
	snap := c.procCached.Load()
	if snap == nil {
		return nil, false
	}
	return snap.procs, snap.ok
}

// sweepProcs walks ProcRoot once collecting every pid's read set —
// nil when the root doesn't list. Failed per-pid reads degrade that
// pid's fields (0/""/-1), never the walk.
//
// comm AND state both come out of the single /proc/<pid>/stat read —
// comm is the parenthesized field 2, state the first token after the
// LAST ')' — so the /proc/<pid>/comm file read and the strings.Fields
// slice alloc are both gone. The fd-dir ReadDir (the expensive half:
// ~30 entries per pid × ~1,500 pids) runs ONLY for pids whose comm
// is a watched daemon — every other pid's fds field stays -1, which
// collectDaemonFD already treats as "not a candidate".
func sweepProcs(procRoot string) map[string]procScan {
	// Readdirnames + the ASCII-digit gate replaces the ReadDir
	// entry slice + pidDirRe match — no DirEntry allocs, no regex,
	// on the ~1,500-name hot path. /proc numeric entries are all
	// dirs, so the digit check alone is the pid gate.
	d, err := os.Open(procRoot)
	if err != nil {
		return nil
	}
	defer func() { _ = d.Close() }()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return nil
	}
	procs := make(map[string]procScan, len(names))
	for _, name := range names {
		if !isPidDir(name) {
			continue
		}
		dir := filepath.Join(procRoot, name)
		ps := procScan{fds: -1}
		if data, err := os.ReadFile(filepath.Join(dir, "stat")); err == nil {
			ps.state, ps.comm, ps.cpuTicks, ps.startTime, ps.cpuOK = parseStatFields(data)
		}
		if (ps.comm == "k0s" || ps.comm == "agent") &&
			ps.state != 'D' && ps.state != 'Z' && ps.state != 'X' && ps.state != 'x' {
			// Only k0s (worker vs controller) and agent (node-host-agent)
			// need cmdline — non-D/Z/X gate keeps the sweep off mmap_lock.
			if b, rerr := os.ReadFile(filepath.Join(dir, "cmdline")); rerr == nil {
				ps.cmdline = string(b)
			}
		}
		if matchOOMWatchedDaemon(ps) != "" {
			if b, oerr := os.ReadFile(filepath.Join(dir, "oom_score_adj")); oerr == nil {
				if v, perr := strconv.Atoi(string(bytes.TrimSpace(b))); perr == nil {
					ps.oomScoreAdj = v
					ps.oomScoreAdjOK = true
				}
			}
		}
		if !daemonFDComm(ps.comm) || matchDaemon(ps.comm, ps.cmdline) == "" {
			procs[name] = ps
			continue
		}
		if fds, err := os.ReadDir(filepath.Join(dir, "fd")); err == nil {
			ps.fds = len(fds)
		}
		procs[name] = ps
	}
	return procs
}

// isPidDir reports whether a /proc entry name is a numeric pid dir —
// the ASCII-digit gate that replaced the pidDirRe match on the sweep
// hot path.
func isPidDir(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

// daemonFDComm reports whether comm is one of the daemonFDTargets
// comm values — the cheap gate that keeps the fd ReadDir off the
// ~1,490 non-daemon pids. "k0s" covers both worker and controller;
// the argv[1] discriminator runs later in matchDaemon.
func daemonFDComm(comm string) bool {
	for _, d := range daemonFDTargets {
		if comm == d.comm {
			return true
		}
	}
	return false
}

// parseStatHead extracts (state, comm) from a raw /proc/<pid>/stat
// blob with no strings.Fields allocation: comm is the text between
// the FIRST '(' and the LAST ')' (it can itself contain spaces and
// parens), state the first byte after the last ')' + space. ok=false
// halves degrade to zero values — same verdict the Fields parse
// gave callers.
func parseStatHead(data []byte) (state byte, comm string) {
	state, comm, _, _, _ = parseStatFields(data)
	return state, comm
}

func parseStatFields(data []byte) (state byte, comm string, cpuTicks, startTime uint64, cpuOK bool) {
	i := bytes.LastIndexByte(data, ')')
	if i < 0 || i+2 >= len(data) {
		return 0, "", 0, 0, false
	}
	state = data[i+2]
	if open := bytes.IndexByte(data, '('); open >= 0 && open < i {
		comm = string(data[open+1 : i])
	}
	// Fields after ") ": 0=state(3), ..., 11=utime(14), 12=stime(15), ..., 19=starttime(22).
	fields := bytes.Fields(data[i+2:])
	if len(fields) >= 20 {
		utime, errU := strconv.ParseUint(string(fields[11]), 10, 64)
		stime, errS := strconv.ParseUint(string(fields[12]), 10, 64)
		start, errT := strconv.ParseUint(string(fields[19]), 10, 64)
		if errU == nil && errS == nil && errT == nil {
			cpuTicks = utime + stime
			startTime = start
			cpuOK = true
		}
	}
	return state, comm, cpuTicks, startTime, cpuOK
}
