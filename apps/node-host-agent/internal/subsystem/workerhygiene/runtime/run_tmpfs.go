// run_tmpfs.go — disk side-guard promoted out of DiskBloatCheck into
// its own wdeps.Check (wdeps.CheckRunTmpfs): per-guard WD_SIG kill
// switch, cycles{check,result} series and action labels. The
// guard body is unchanged — it always ran on the shared *wdeps.Deps.
package runtime

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

type RunTmpfsCheck struct{ d *wdeps.Deps }

// NewRunTmpfs builds the runTmpfs disk guard check.
func NewRunTmpfs(d *wdeps.Deps) *RunTmpfsCheck { return &RunTmpfsCheck{d: d} }

// Name returns the check label / WD_SIG key.
func (c *RunTmpfsCheck) Name() string { return wdeps.CheckRunTmpfs }

// Run executes one runTmpfs round under its own gate. It owns the
// single CycleResult bump for the cycle — the guard reports whether
// its evidence was conclusive, it never double-counts the frame.
func (c *RunTmpfsCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckRunTmpfs) {
		return
	}
	if !c.runTmpfsGuardWithEnv(ctx, e) {
		c.d.CycleResult(wdeps.CheckRunTmpfs, "inconclusive")
		return
	}
	c.d.CycleResult(wdeps.CheckRunTmpfs, "ok")
}

// --- run-tmpfs: host /run tmpfs guard ---
//
// A full /run tmpfs kills containerd.sock, dbus and every lockfile
// on the host while every probe still answers — the classic
// "node looks healthy, nothing works" outage. The guard statfs's
// the /run mount for both bytes AND inode usage; past 80% on
// either it spends the last-run-tmpfs-clean 15m budget on a
// journal vacuum (--vacuum-size=16M on the host journal dir —
// /run/log/journal is the usual filler) plus a bounded orphan
// .tmp sweep (files older than 2h). The fill ratio itself lands
// on node_agent_run_tmpfs_used_ratio every cycle.

const (
	runTmpfsHighRatio  = 0.80
	runTmpfsCleanEvery = 15 * time.Minute
	runTmpfsMinAge     = 2 * time.Hour
	runTmpfsSweepMax   = 64 // bound one cycle's tmp sweep
)

// runTmpfsGuard executes one run-tmpfs round. It reports whether the
// cycle produced conclusive evidence (false only when the /run root
// device cannot be stat'd — the mount-boundary check is the guard's
// precondition). The caller owns the single CycleResult bump.
func (c *RunTmpfsCheck) runTmpfsGuard(ctx context.Context) bool {
	return c.runTmpfsGuardWithEnv(ctx, nil)
}

func (c *RunTmpfsCheck) runTmpfsGuardWithEnv(ctx context.Context, e *wdeps.CycleEnv) bool {
	used, ok := c.d.DiskMaxUsageRatio(c.d.Cfg.Disk.HostRunDir)
	if !ok {
		return true // unmeasurable — keep the last ratio, never act blind
	}
	c.d.RunTmpfsUsedRatio = used
	if used <= runTmpfsHighRatio {
		return true
	}
	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.SuspectLog("run-tmpfs-hold",
			fmt.Sprintf("suspect: /run at %.0f%% — cluster maintenance hold, skip cleanup", used*100),
			runTmpfsCleanEvery)
		return true
	}
	if !c.d.State.RateTrySpend("last-run-tmpfs-clean", runTmpfsCleanEvery) {
		return true
	}
	cleaned := false
	// (1) journald vacuum — the usual filler. Exec runs
	// nsenter-wrapped to the host namespaces, so JournalVacuumDir
	// is the HOST view (/run/log/journal), not the container's
	// /host/ path.
	if hx := c.d.Cfg.HostExec; hx != nil {
		if _, err := hx.Exec(ctx, hostexec.NSAll, "journalctl",
			"--directory="+c.d.Cfg.Disk.JournalVacuumDir,
			"--vacuum-size=16M"); err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: run-tmpfs journal vacuum %s failed: %v",
				c.d.Cfg.Disk.JournalVacuumDir, err))
		} else {
			cleaned = true
		}
	}
	// (2) orphan .tmp sweep — files older than 2h under /run.
	// Bounded: at most runTmpfsSweepMax removals per cycle. An
	// fd-held file is skipped (runTmpfsFDHeld against the sweep's
	// single /proc/*/fd pass): unlinking it would
	// orphan the writer's inode — no space regained, data lost at
	// close (incident parity with unlinked-open-files).
	now := c.d.Cfg.Seams.Host.Clock.Now()
	removed := 0
	// Mount boundary: /run holds bind-mounted container rootfs trees
	// (containerd's <id>/rootfs under /run/k0s/...) — a stale .tmp
	// name inside a USER POD's rootfs must never be unlinked by the
	// host sweep. find -xdev semantics: any directory whose st_dev
	// differs from the walk root's is a different filesystem —
	// SkipDir prunes it (and everything beneath) outright.
	rootDir := c.d.Cfg.Disk.HostRunDir
	root, rootErr := os.OpenRoot(rootDir)
	if rootErr != nil {
		if cleaned {
			c.recordRunTmpfsClean(used, 0)
		}
		return false
	}
	defer func() { _ = root.Close() }()

	rootDev, rootDevOK := uint64(0), false
	if rootSt, serr := root.Stat("."); serr == nil {
		if rst, ok := rootSt.Sys().(*syscall.Stat_t); ok {
			rootDev, rootDevOK = rst.Dev, true
		}
	}
	if !rootDevOK {
		// Step (1) may already have succeeded: a journal vacuum that
		// really ran must still be logged/counted even though the
		// sweep cannot pass its mount-boundary precondition. Only
		// the cycle VERDICT stays inconclusive — the caller records
		// that exactly once; the cleanup metric/log is independent.
		if cleaned {
			c.recordRunTmpfsClean(used, 0)
		}
		return false
	}
	// The /proc/*/fd pass is built ONCE per sweep, lazily on the
	// first stale .tmp — a busy /run can hold dozens of candidates
	// and the old per-file rescan cost O(candidates × fds) stats.
	// openFDsDone separates "not built yet" from "built, possibly
	// empty/nil" so a failed pass doesn't rescan per file.
	// openFDsOK=false means the pass could not prove what is held
	// open — the sweep then fails CLOSED and removes nothing this
	// cycle (deleting blind could unlink a live spool file).
	var openFDs map[fdID]struct{}
	openFDsDone, openFDsOK := false, true
	_ = fs.WalkDir(root.FS(), ".",
		func(rel string, de fs.DirEntry, err error) error {
			if err != nil {
				return nil //nolint:nilerr // unreadable entries are skipped, never fatal
			}
			if removed >= runTmpfsSweepMax {
				return fs.SkipAll
			}
			if de.IsDir() && rel != "." {
				dfi, derr := de.Info()
				if derr != nil {
					return fs.SkipDir
				}
				if runTmpfsForeignDev(dfi, rootDev, rootDevOK) {
					return fs.SkipDir
				}
				return nil
			}
			if !de.Type().IsRegular() ||
				!strings.HasSuffix(de.Name(), ".tmp") {
				return nil
			}
			fi, ierr := de.Info()
			if ierr != nil || runTmpfsForeignDev(fi, rootDev, rootDevOK) || now.Sub(fi.ModTime()) < runTmpfsMinAge {
				return nil //nolint:nilerr // stat failures or single-file bind mounts skip the entry, never fatal
			}
			if !openFDsDone {
				openFDs, openFDsOK = c.runTmpfsOpenFDsWithEnv(e)
				openFDsDone = true
			}
			if !openFDsOK {
				// The fd census failed — nothing can be proven an
				// orphan. Abort the sweep rather than delete blind.
				return fs.SkipAll
			}
			if runTmpfsFDHeld(fi, openFDs) {
				// SKIP open-fd — removing an fd-held spool file
				// unlinks the name but not the inode: the writer
				// keeps filling an orphan inode (no space regained)
				// and its data vanishes at close, exactly during
				// the ≥80% emergency this sweep serves.
				c.d.State.AppendLog(fmt.Sprintf(
					"SKIP open-fd %s — held open, not an orphan; sweep left it alone",
					filepath.Join(rootDir, rel)))
				return nil
			}
			if rerr := root.Remove(rel); rerr == nil {
				removed++
				cleaned = true
			}
			return nil
		})
	if cleaned {
		c.recordRunTmpfsClean(used, removed)
	}
	return openFDsOK
}

// recordRunTmpfsClean emits the cleanup log + metric for a /run clean
// that actually happened (journal vacuum and/or the orphan sweep).
// One place for both paths so the inconclusive early return cannot
// drift from the normal path's log format or action label.
func (c *RunTmpfsCheck) recordRunTmpfsClean(used float64, removed int) {
	c.d.RunTmpfsCleanups++
	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: run-tmpfs-clean — /run at %.0f%%, journal vacuumed to 16M, %d orphan .tmp removed",
		used*100, removed))
	c.d.Actions.WithLabelValues(wdeps.CheckRunTmpfs, "run_tmpfs_clean").Inc()
}

// fdID is the (dev,ino) identity of an open file — the same
// comparison the old per-candidate probe did, now computed once per
// sweep for the whole /proc/*/fd pass.
type fdID struct {
	dev uint64
	ino uint64
}

// runTmpfsOpenFDs builds the set of (dev,ino) pairs held open by
// ANY process — ONE pass over /proc/<pid>/fd/<n> per sweep instead
// of one per stale .tmp candidate. os.Stat follows each fd's magic
// link to the OPEN file's inode, so no Readlink+Stat(target) pair
// per fd and no path-prefix compare that hardlinks/renames would
// defeat: the (dev,ino) set is the identity. Unreadable /proc/<pid>
// entries are skipped: a process dying mid-scan is normal. The bool
// reports whether the census actually ran — ok=false (proc root
// unreadable) means the sweep must fail CLOSED and remove nothing:
// the old nil-map fail-open deleted .tmp files it could not prove
// were orphaned.
func (c *RunTmpfsCheck) runTmpfsOpenFDs() (map[fdID]struct{}, bool) {
	return c.runTmpfsOpenFDsWithEnv(nil)
}

func (c *RunTmpfsCheck) runTmpfsOpenFDsWithEnv(e *wdeps.CycleEnv) (map[fdID]struct{}, bool) {
	set := make(map[fdID]struct{})
	readOK := 0
	nonENOENT := false
	statFD := func(fdDir, fdName string) {
		// Stat the fd PATH, not its readlink target: the magic
		// link resolves to the file the fd actually holds —
		// including unlinked names whose target path no longer
		// exists (the exact case this guard exists for).
		tfi, serr := os.Stat(filepath.Join(fdDir, fdName))
		if serr != nil {
			if !procfs.IsGone(serr) {
				nonENOENT = true
			}
			return
		}
		if tst, tok := tfi.Sys().(*syscall.Stat_t); tok { // os stat results expose syscall.Stat_t, not unix.Stat_t
			set[fdID{dev: tst.Dev, ino: tst.Ino}] = struct{}{}
		}
	}
	snap := c.d.FreshProcFDs(e)
	if !snap.OK || snap.NonGone {
		return nil, false
	}
	pidCount := len(snap.ByPID)
	type mntnsFilter struct {
		netMounts      []string
		tmpfsMntIDs    map[string]bool
		nonTmpfsMntIDs map[string]bool
	}
	pid1MntNS, pid1MntErr := os.Readlink(c.d.Proc.File(1, "ns", "mnt"))
	pid1Net, pid1Tmpfs, pid1NonTmpfs := c.runTmpfsMountFilters(e)
	pid1Filter := mntnsFilter{
		netMounts:      pid1Net,
		tmpfsMntIDs:    pid1Tmpfs,
		nonTmpfsMntIDs: pid1NonTmpfs,
	}
	mntnsCache := map[string]mntnsFilter{}
	if pid1MntErr == nil && pid1MntNS != "" {
		mntnsCache[pid1MntNS] = pid1Filter
	}
	filterForPID := func(pid int) mntnsFilter {
		if pid == 1 {
			return pid1Filter
		}
		if pid1MntErr != nil || pid1MntNS == "" {
			// Cannot prove whether pid shares PID 1's mount namespace:
			// never apply PID 1's netMounts or mnt_ids to potentially foreign
			// mount namespaces (could drop live container FDs under path collision).
			return mntnsFilter{}
		}
		procMntNS, err := os.Readlink(c.d.Proc.File(pid, "ns", "mnt"))
		if err != nil || procMntNS == "" {
			return mntnsFilter{}
		}
		if f, ok := mntnsCache[procMntNS]; ok {
			return f
		}
		raw, rerr := os.ReadFile(c.d.Proc.File(pid, "mountinfo"))
		if rerr != nil || len(raw) == 0 {
			// Transiently unreadable mountinfo in a foreign mount namespace:
			// fail safe without caching and never apply PID 1's netMounts.
			return mntnsFilter{}
		}
		nm, tm, ntm := parseRunTmpfsMountinfo(raw)
		f := mntnsFilter{netMounts: nm, tmpfsMntIDs: tm, nonTmpfsMntIDs: ntm}
		mntnsCache[procMntNS] = f
		return f
	}
	for pid, entries := range snap.ByPID {
		readOK++
		fdDir := c.d.Proc.File(pid, "fd")
		fdinfoDir := c.d.Proc.File(pid, "fdinfo")
		mf := filterForPID(pid)
		for _, ent := range entries {
			if runTmpfsIsPseudoFDTarget(ent.Target) {
				continue
			}
			// Check mnt_id BEFORE mf.netMounts so a tmpfs overmounted beneath
			// an NFS/FUSE prefix is still statted, and non-tmpfs mounts in
			// this mount namespace are skipped without calling os.Stat.
			// Only fall back to mf.netMounts when mnt_id is absent.
			if mntID, ok := readFDInfoMountID(filepath.Join(fdinfoDir, ent.FDName)); ok {
				if mf.tmpfsMntIDs[mntID] {
					statFD(fdDir, ent.FDName)
					continue
				}
				if mf.nonTmpfsMntIDs[mntID] {
					continue
				}
				// Unknown/detached mnt_id (e.g. host /run FD held across
				// unshare / pivot_root or received via SCM_RIGHTS): fail safe.
				statFD(fdDir, ent.FDName)
				continue
			}
			if !runTmpfsCandidateFDTarget(ent.Target, mf.netMounts) {
				continue
			}
			statFD(fdDir, ent.FDName)
		}
	}
	// Any non-ENOENT fd read error (or every fd dir unreadable) yields an
	// incomplete open-fd set that could falsely unlink a live spool file:
	// fail closed.
	if nonENOENT || (pidCount > 0 && readOK == 0) {
		return nil, false
	}
	return set, true
}

func (c *RunTmpfsCheck) runTmpfsMountFilters(e *wdeps.CycleEnv) (netMounts []string, tmpfsMntIDs, nonTmpfsMntIDs map[string]bool) {
	raw, err := c.d.ReadMountinfo(e)
	if err != nil || len(raw) == 0 {
		return nil, nil, nil
	}
	return parseRunTmpfsMountinfo(raw)
}

func parseRunTmpfsMountinfo(raw []byte) (netMounts []string, tmpfsMntIDs, nonTmpfsMntIDs map[string]bool) {
	tmpfsMntIDs = map[string]bool{}
	nonTmpfsMntIDs = map[string]bool{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 9 {
			continue
		}
		sep := -1
		for i, tok := range f {
			if tok == "-" {
				sep = i
				break
			}
		}
		if sep < 5 || sep+1 >= len(f) {
			continue
		}
		mntID := f[0]
		mp := filepath.Clean(procfs.UnescapeMountPath(f[4]))
		fsType := strings.ToLower(f[sep+1])
		if fsType == "tmpfs" {
			tmpfsMntIDs[mntID] = true
			continue
		}
		nonTmpfsMntIDs[mntID] = true
		if isNetworkOrFUSEFSType(fsType) && mp != "/" && mp != "" {
			netMounts = append(netMounts, mp)
		}
	}
	return netMounts, tmpfsMntIDs, nonTmpfsMntIDs
}

func readFDInfoMountID(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			id := strings.TrimSpace(rest)
			if id != "" {
				return id, true
			}
		}
	}
	return "", false
}

func runTmpfsIsPseudoFDTarget(target string) bool {
	if target == "" {
		return true
	}
	clean := strings.TrimSuffix(target, " (deleted)")
	return strings.HasPrefix(clean, "socket:[") ||
		strings.HasPrefix(clean, "pipe:[") ||
		strings.HasPrefix(clean, "anon_inode:") ||
		strings.HasPrefix(clean, "/dev/") ||
		strings.HasPrefix(clean, "/proc/") ||
		strings.HasPrefix(clean, "/sys/") ||
		strings.HasPrefix(clean, "/memfd:")
}

func runTmpfsCandidateFDTarget(target string, netMounts []string) bool {
	if runTmpfsIsPseudoFDTarget(target) {
		return false
	}
	clean := strings.TrimSuffix(target, " (deleted)")
	for _, mp := range netMounts {
		if clean == mp || strings.HasPrefix(clean, mp+"/") {
			return false
		}
	}
	return true
}

// runTmpfsForeignDev reports whether a walked directory sits on a
// different filesystem than the walk root (find -xdev semantics).
// An unknown root dev or an uncomparable stat both answer false —
// the sweep then behaves exactly like the pre-boundary walk.
func runTmpfsForeignDev(fi os.FileInfo, rootDev uint64, rootDevOK bool) bool {
	if !rootDevOK {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t) // os stat results expose syscall.Stat_t, not unix.Stat_t
	if !ok {
		return false
	}
	return st.Dev != rootDev
}

// runTmpfsFDHeld reports whether the candidate file's (dev,ino) is
// in the sweep's open-fd set — an uncomparable stat fails open like
// the old probe (the caller only reaches here with a built set).
func runTmpfsFDHeld(fi os.FileInfo, open map[fdID]struct{}) bool {
	cst, ok := fi.Sys().(*syscall.Stat_t) // os stat results expose syscall.Stat_t, not unix.Stat_t
	if !ok {
		return false // uncomparable — fail open like the old sweep
	}
	_, held := open[fdID{dev: cst.Dev, ino: cst.Ino}]
	return held
}
