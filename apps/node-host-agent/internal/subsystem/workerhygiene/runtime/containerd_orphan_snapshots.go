// containerd_orphan_snapshots.go — Wave-7 orphaned containerd overlayfs
// snapshot leak detector (wdeps.CheckOrphanContainerdSnapshots).
//
// Compares numeric WLayerSnapshotsDir entries against live mountinfo
// upperdirs/lowerdirs, a stat-verified temp copy of the overlayfs
// snapshotter's bbolt metadata.db (across ALL containerd namespaces,
// avoiding LOCK_EX flock contention with live containerd), active task
// maps, and leases to detect truly orphaned snapshot directories older
// than OrphanSnapshotMinAge and holding >= OrphanSnapshotMinBytes.
//
// Exports Prometheus gauges (node_host_agent_containerd_orphan_snapshot_bytes
// and node_host_agent_containerd_orphan_snapshot_count) and logs a suspect line.
// Deliberately creates no nodecond NodeCondition. Opt-in pruning stays disabled
// by default via NODE_HOST_AGENT_ORPHAN_SNAPSHOT_PRUNE_ENABLED, and when enabled
// requires 2 consecutive sweeps confirming the same orphan ID plus
// HoldLocalAction + cooldown + per-cycle rate budget (fail-closed).
package runtime

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

// Package vars so deterministic tests can exercise age/size thresholds.
var (
	OrphanSnapshotMinAge         = 1 * time.Hour
	OrphanSnapshotMinBytes       = int64(64 << 20)
	OrphanSnapshotMaxMetaDBBytes = int64(256 << 20)
	orphanSnapshotPruneCooldown  = 30 * time.Minute
	orphanSnapshotSuspectGap     = 30 * time.Minute
	orphanSnapshotPruneCap       = 10
)

const (
	metaDBCopyAttempts             = 3 // initial copy + up to 2 retries on mid-copy change
	orphanSnapshotScanInterval     = 15 * time.Minute
	orphanSnapshotPressureInterval = 5 * time.Minute
	orphanSnapshotLargeMetaDBBytes = int64(32 << 20) // >32MiB metadata.db skips 5m pressure fast-copy
	staleMetaDBTempMaxAge          = 10 * time.Minute
)

type metaDBCacheKey struct {
	path      string
	dev       uint64
	ino       uint64
	size      int64
	mtimeNano int64
}

// OrphanContainerdSnapshotsCheck detects (and optionally prunes when enabled)
// orphaned containerd overlayfs snapshot directories on disk.
type OrphanContainerdSnapshotsCheck struct {
	d *wdeps.Deps
	// MetaDBPath optionally overrides the snapshotter metadata.db path
	// (tests); empty defaults to filepath.Join(filepath.Dir(snapRoot), "metadata.db").
	MetaDBPath string
	// MetaDBScratchAvailFn optionally overrides scratch-FS available-bytes statfs
	// checks for unit tests; nil defaults to unix.Statfs.
	MetaDBScratchAvailFn func(string) (uint64, error)
	prevOrphans          map[string]bool
	lastScan             time.Time
	cachedMetaKey        metaDBCacheKey
	cachedMetaIDs        map[string]bool
}

// NewOrphanContainerdSnapshots builds the Wave-7 orphan snapshot leak detector.
func NewOrphanContainerdSnapshots(d *wdeps.Deps) *OrphanContainerdSnapshotsCheck {
	return &OrphanContainerdSnapshotsCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *OrphanContainerdSnapshotsCheck) Name() string {
	return wdeps.CheckOrphanContainerdSnapshots
}

type orphanSnapCandidate struct {
	id    string
	path  string
	bytes int64
}

// Run evaluates one containerd-orphan-snapshots pass.
func (c *OrphanContainerdSnapshotsCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckOrphanContainerdSnapshots) {
		return
	}
	now := c.d.Cfg.Seams.Host.Clock.Now()
	snapRoot := c.d.Cfg.Disk.WLayerSnapshotsDir
	metaPath := c.MetaDBPath
	if metaPath == "" && snapRoot != "" {
		metaPath = filepath.Join(filepath.Dir(filepath.Clean(snapRoot)), "metadata.db")
	}
	// Avoid copying a large (up to 256MiB) metadata.db every 5m when disk is
	// already >80% full: allow the 5m pressure fast-path only when metadata.db
	// is small (<=32MiB) or unchanged from cache.
	due := c.lastScan.IsZero() || now.Sub(c.lastScan) >= orphanSnapshotScanInterval
	pressureDue := !c.lastScan.IsZero() &&
		now.Sub(c.lastScan) >= orphanSnapshotPressureInterval &&
		c.d.DiskUsageAboveWatermark(snapRoot) &&
		c.allowPressureMetaDBCopy(metaPath)
	canPruneFollowup := c.d.Cfg.Disk.OrphanSnapshotPruneEnabled &&
		len(c.prevOrphans) > 0 &&
		c.d.State.RateOK("last-orphan-snapshot-prune", orphanSnapshotPruneCooldown) &&
		!c.d.CycleHoldLocalAction(ctx, e)
	if !due && !pressureDue && !canPruneFollowup {
		c.d.CycleResult(wdeps.CheckOrphanContainerdSnapshots, "ok")
		return
	}
	// Sweep any stale `.nha-snap-meta-*.db` / `nha-snap-meta-*.db` temp files
	// stranded by a prior crash/SIGKILL before starting a new scan.
	metaDir := ""
	if metaPath != "" {
		metaDir = filepath.Dir(metaPath)
	}
	sweepStaleMetaDBTempFiles(now, c.d.Cfg.WatchdogStateDir, metaDir, os.TempDir())
	entries, err := os.ReadDir(snapRoot)
	if err != nil {
		c.prevOrphans = nil
		if os.IsNotExist(err) {
			c.lastScan = now
			c.setGauges(0, 0)
			c.d.CycleResult(wdeps.CheckOrphanContainerdSnapshots, "ok")
			return
		}
		c.d.State.SuspectLog(wdeps.CheckOrphanContainerdSnapshots+"-dir",
			fmt.Sprintf("suspect: %s read %s failed: %v — fail closed",
				wdeps.CheckOrphanContainerdSnapshots, snapRoot, err),
			orphanSnapshotSuspectGap)
		c.d.CycleResult(wdeps.CheckOrphanContainerdSnapshots, "abort")
		return
	}

	var numericDirs []os.DirEntry
	for _, de := range entries {
		if de.IsDir() && isNumericID(de.Name()) {
			numericDirs = append(numericDirs, de)
		}
	}
	if len(numericDirs) == 0 {
		c.lastScan = now
		c.prevOrphans = nil
		c.setGauges(0, 0)
		c.d.CycleResult(wdeps.CheckOrphanContainerdSnapshots, "ok")
		return
	}

	mountEntries, _, merr := c.d.MountinfoEntries(e)
	if merr != nil {
		c.prevOrphans = nil
		c.d.State.SuspectLog(wdeps.CheckOrphanContainerdSnapshots+"-mountinfo",
			fmt.Sprintf("suspect: %s read mountinfo %s failed: %v — fail closed",
				wdeps.CheckOrphanContainerdSnapshots, c.d.Cfg.MountinfoFile, merr),
			orphanSnapshotSuspectGap)
		c.d.CycleResult(wdeps.CheckOrphanContainerdSnapshots, "abort")
		return
	}
	mounted := referencedSnapshotIDs(snapRoot, mountEntries)

	// Filter mountinfo + directory age BEFORE copying metadata.db (up to
	// 256 MiB) or querying containerd tasks/leases: on healthy nodes all
	// snapshots are mounted or fresh, so zero copy occurs.
	var agedUnmounted []string
	for _, de := range numericDirs {
		id := de.Name()
		if mounted[id] {
			continue
		}
		snapDir := filepath.Join(snapRoot, id)
		fi, ferr := os.Stat(snapDir)
		if ferr != nil || now.Sub(fi.ModTime()) < OrphanSnapshotMinAge {
			continue
		}
		agedUnmounted = append(agedUnmounted, id)
	}
	if len(agedUnmounted) == 0 {
		c.lastScan = now
		c.prevOrphans = nil
		c.setGauges(0, 0)
		c.d.CycleResult(wdeps.CheckOrphanContainerdSnapshots, "ok")
		return
	}

	if metaPath == "" {
		metaPath = filepath.Join(filepath.Dir(filepath.Clean(snapRoot)), "metadata.db")
	}
	bboltIDs, berr := c.loadMetaDBSnapshotIDs(metaPath, c.d.Cfg.WatchdogStateDir)
	if berr != nil {
		c.prevOrphans = nil
		c.d.State.SuspectLog(wdeps.CheckOrphanContainerdSnapshots+"-metadb",
			fmt.Sprintf("suspect: %s read metadata.db %s failed: %v — fail closed",
				wdeps.CheckOrphanContainerdSnapshots, metaPath, berr),
			orphanSnapshotSuspectGap)
		c.d.CycleResult(wdeps.CheckOrphanContainerdSnapshots, "abort")
		return
	}

	var preCandidates []string
	for _, id := range agedUnmounted {
		if !bboltIDs[id] {
			preCandidates = append(preCandidates, id)
		}
	}
	if len(preCandidates) == 0 {
		c.lastScan = now
		c.prevOrphans = nil
		c.setGauges(0, 0)
		c.d.CycleResult(wdeps.CheckOrphanContainerdSnapshots, "ok")
		return
	}

	if e != nil && e.TasksOnce != nil {
		if _, complete := e.TasksOnce(); !complete {
			c.prevOrphans = nil
			c.d.State.SuspectLog(wdeps.CheckOrphanContainerdSnapshots+"-tasks",
				fmt.Sprintf("suspect: %s containerd task map incomplete — fail closed",
					wdeps.CheckOrphanContainerdSnapshots),
				orphanSnapshotSuspectGap)
			c.d.CycleResult(wdeps.CheckOrphanContainerdSnapshots, "abort")
			return
		}
	}
	if _, lerr := c.d.CycleLeases(ctx, e); lerr != nil {
		c.prevOrphans = nil
		c.d.State.SuspectLog(wdeps.CheckOrphanContainerdSnapshots+"-leases",
			fmt.Sprintf("suspect: %s read containerd leases failed: %v — fail closed",
				wdeps.CheckOrphanContainerdSnapshots, lerr),
			orphanSnapshotSuspectGap)
		c.d.CycleResult(wdeps.CheckOrphanContainerdSnapshots, "abort")
		return
	}

	var orphans []orphanSnapCandidate
	var totalBytes int64
	for _, id := range preCandidates {
		snapDir := filepath.Join(snapRoot, id)
		size, _ := c.d.WalkBudgeted(e, snapDir)
		if size <= 0 {
			continue
		}
		orphans = append(orphans, orphanSnapCandidate{
			id:    id,
			path:  snapDir,
			bytes: size,
		})
		totalBytes += size
	}

	curOrphans := make(map[string]bool, len(orphans))
	for _, o := range orphans {
		curOrphans[o.id] = true
	}

	if len(orphans) == 0 || totalBytes < OrphanSnapshotMinBytes {
		c.lastScan = now
		c.prevOrphans = nil
		c.setGauges(0, 0)
		c.d.CycleResult(wdeps.CheckOrphanContainerdSnapshots, "ok")
		return
	}

	var confirmed []orphanSnapCandidate
	for _, o := range orphans {
		if c.prevOrphans[o.id] {
			confirmed = append(confirmed, o)
		}
	}
	if c.d.Cfg.Disk.OrphanSnapshotPruneEnabled {
		c.prevOrphans = curOrphans
	} else {
		c.prevOrphans = nil
	}

	c.setGauges(totalBytes, len(orphans))
	ids := make([]string, 0, min(len(orphans), 5))
	for i := range min(len(orphans), 5) {
		ids = append(ids, orphans[i].id)
	}
	c.d.State.SuspectLog(wdeps.CheckOrphanContainerdSnapshots,
		fmt.Sprintf("suspect: %s detected %d orphaned containerd snapshot(s) bytes=%d threshold=%d sample=%s",
			wdeps.CheckOrphanContainerdSnapshots, len(orphans), totalBytes, OrphanSnapshotMinBytes, strings.Join(ids, ",")),
		orphanSnapshotSuspectGap)

	if c.d.Cfg.Disk.OrphanSnapshotPruneEnabled && len(confirmed) > 0 && !c.d.CycleHoldLocalAction(ctx, e) {
		if c.d.State.RateTrySpend("last-orphan-snapshot-prune", orphanSnapshotPruneCooldown) {
			removed, reclaimed, prunedIDs := c.pruneOrphans(snapRoot, confirmed, mounted, bboltIDs)
			for _, id := range prunedIDs {
				delete(c.prevOrphans, id)
			}
			if removed > 0 {
				c.d.State.AppendLog(fmt.Sprintf(
					"ACTION: %s pruned %d orphaned snapshot(s) reclaimed=%d bytes",
					wdeps.CheckOrphanContainerdSnapshots, removed, reclaimed))
				c.d.Actions.WithLabelValues(wdeps.CheckOrphanContainerdSnapshots, "rm_dir").Inc()
				c.setGauges(totalBytes-reclaimed, len(orphans)-removed)
			}
		}
	}
	c.lastScan = now
	c.d.CycleResult(wdeps.CheckOrphanContainerdSnapshots, "ok")
}

func (c *OrphanContainerdSnapshotsCheck) allowPressureMetaDBCopy(metaPath string) bool {
	if metaPath == "" {
		return true
	}
	fi, err := os.Stat(metaPath)
	if err != nil {
		return true
	}
	if fi.Size() <= orphanSnapshotLargeMetaDBBytes {
		return true
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Dev != 0 && st.Ino != 0 {
		key := metaDBCacheKey{
			path:      metaPath,
			dev:       st.Dev,
			ino:       st.Ino,
			size:      fi.Size(),
			mtimeNano: fi.ModTime().UnixNano(),
		}
		if key == c.cachedMetaKey && c.cachedMetaIDs != nil {
			return true
		}
	}
	return false
}

func (c *OrphanContainerdSnapshotsCheck) setGauges(bytes int64, count int) {
	if c.d.OrphanSnapshotBytes != nil {
		c.d.OrphanSnapshotBytes.Set(float64(bytes))
	}
	if c.d.OrphanSnapshotCount != nil {
		c.d.OrphanSnapshotCount.Set(float64(count))
	}
}

func (c *OrphanContainerdSnapshotsCheck) loadMetaDBSnapshotIDs(metaPath, stateDir string) (map[string]bool, error) {
	fi, err := os.Stat(metaPath)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("%s is a directory", metaPath)
	}
	var dev, ino uint64
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		dev = st.Dev
		ino = st.Ino
	}
	key := metaDBCacheKey{
		path:      metaPath,
		dev:       dev,
		ino:       ino,
		size:      fi.Size(),
		mtimeNano: fi.ModTime().UnixNano(),
	}
	if dev != 0 && ino != 0 && key == c.cachedMetaKey && c.cachedMetaIDs != nil {
		return c.cachedMetaIDs, nil
	}
	ids, err := readMetaDBSnapshotIDsWithAvail(metaPath, c.MetaDBScratchAvailFn, stateDir, filepath.Dir(metaPath))
	if err != nil {
		return nil, err
	}
	if dev != 0 && ino != 0 {
		c.cachedMetaKey = key
		c.cachedMetaIDs = ids
	}
	return ids, nil
}

func (c *OrphanContainerdSnapshotsCheck) pruneOrphans(
	snapRoot string,
	orphans []orphanSnapCandidate,
	mounted, bboltIDs map[string]bool,
) (removed int, reclaimed int64, prunedIDs []string) {
	// Re-read mountinfo uncached immediately before deleting snapshot dirs so
	// memoized cycle-start mountinfo cannot hide a newly mounted snapshot.
	data, merr := os.ReadFile(c.d.Cfg.MountinfoFile)
	if merr != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: %s fresh mountinfo read %s failed before prune: %v — fail closed",
			wdeps.CheckOrphanContainerdSnapshots, c.d.Cfg.MountinfoFile, merr))
		return 0, 0, nil
	}
	freshEntries, _ := wdeps.ParseMountinfo(data)
	if len(freshEntries) == 0 {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: %s fresh mountinfo %s parsed 0 mounts before prune — fail closed",
			wdeps.CheckOrphanContainerdSnapshots, c.d.Cfg.MountinfoFile))
		return 0, 0, nil
	}
	freshMounted := referencedSnapshotIDs(snapRoot, freshEntries)

	cleanRoot := filepath.Clean(snapRoot)
	for _, o := range orphans {
		if removed >= orphanSnapshotPruneCap {
			break
		}
		cleanPath := filepath.Clean(o.path)
		if !isNumericID(o.id) || mounted[o.id] || freshMounted[o.id] || bboltIDs[o.id] ||
			filepath.Dir(cleanPath) != cleanRoot || filepath.Base(cleanPath) != o.id {
			continue
		}
		if fi, err := os.Lstat(cleanPath); err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := os.RemoveAll(cleanPath); err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: %s prune %s failed: %v",
				wdeps.CheckOrphanContainerdSnapshots, cleanPath, err))
			continue
		}
		removed++
		reclaimed += o.bytes
		prunedIDs = append(prunedIDs, o.id)
	}
	return removed, reclaimed, prunedIDs
}

func isNumericID(name string) bool {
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

// readMetaDBSnapshotIDs copies containerd's live snapshotter metadata.db
// to a private temp file (with pre/post stat verification so we never open
// the LOCK_EX-flocked live DB and never read a torn mid-commit snapshot),
// opens the copy read-only via bbolt, and collects every live numeric
// snapshot ID across all containerd namespaces (`v1` -> `snapshots` ->
// `<key>` -> `id` uvarint). Fail-closed on any error or corruption.
// sweepStaleMetaDBTempFiles removes leftover `.nha-snap-meta-*.db` /
// `nha-snap-meta-*.db` scratch copies older than staleMetaDBTempMaxAge left
// behind by an earlier process crash or SIGKILL.
func sweepStaleMetaDBTempFiles(now time.Time, dirs ...string) {
	seen := make(map[string]bool, len(dirs))
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		clean := filepath.Clean(dir)
		if seen[clean] {
			continue
		}
		seen[clean] = true
		ents, err := os.ReadDir(clean)
		if err != nil {
			continue
		}
		for _, ent := range ents {
			if ent.IsDir() {
				continue
			}
			name := ent.Name()
			if !(strings.HasPrefix(name, ".nha-snap-meta-") || strings.HasPrefix(name, "nha-snap-meta-")) ||
				!strings.HasSuffix(name, ".db") {
				continue
			}
			fi, ierr := ent.Info()
			if ierr != nil || now.Sub(fi.ModTime()) < staleMetaDBTempMaxAge {
				continue
			}
			_ = os.Remove(filepath.Join(clean, name))
		}
	}
}

func defaultStatfsAvailBytes(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, fmt.Errorf("invalid statfs bsize %d for %s", st.Bsize, dir)
	}
	return st.Bavail * uint64(st.Bsize), nil
}

func createMetaDBScratchFile(minFree uint64, availFn func(string) (uint64, error), scratchDirs ...string) (*os.File, error) {
	if availFn == nil {
		availFn = defaultStatfsAvailBytes
	}
	var lastSpaceErr error
	for _, dir := range scratchDirs {
		if dir == "" {
			continue
		}
		if minFree > 0 {
			avail, err := availFn(dir)
			if err != nil {
				lastSpaceErr = err
				continue
			}
			if avail < minFree {
				lastSpaceErr = fmt.Errorf("scratch dir %s has %d bytes free (< 2x metadata.db %d bytes)", dir, avail, minFree)
				continue
			}
		}
		if f, err := os.CreateTemp(dir, ".nha-snap-meta-*.db"); err == nil {
			return f, nil
		}
	}
	tmpDir := os.TempDir()
	if minFree > 0 {
		avail, err := availFn(tmpDir)
		if err != nil {
			if lastSpaceErr != nil {
				return nil, lastSpaceErr
			}
			return nil, fmt.Errorf("statfs temp dir %s: %w", tmpDir, err)
		}
		if avail < minFree {
			return nil, fmt.Errorf("scratch dir %s has %d bytes free (< 2x metadata.db %d bytes)", tmpDir, avail, minFree)
		}
	}
	return os.CreateTemp("", "nha-snap-meta-*.db")
}

func readMetaDBSnapshotIDsWithAvail(metaPath string, availFn func(string) (uint64, error), scratchDirs ...string) (ids map[string]bool, err error) {
	pre, err := os.Stat(metaPath)
	if err != nil {
		return nil, err
	}
	if pre.IsDir() {
		return nil, fmt.Errorf("%s is a directory", metaPath)
	}
	if OrphanSnapshotMaxMetaDBBytes > 0 && pre.Size() > OrphanSnapshotMaxMetaDBBytes {
		return nil, fmt.Errorf("%s size %d exceeds max %d bytes", metaPath, pre.Size(), OrphanSnapshotMaxMetaDBBytes)
	}

	var minFree uint64
	if pre.Size() > 0 {
		minFree = uint64(pre.Size()) * 2
	}
	tmpFile, err := createMetaDBScratchFile(minFree, availFn, scratchDirs...)
	if err != nil {
		return nil, fmt.Errorf("create temp metadata copy: %w", err)
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer func() { _ = os.Remove(tmpPath) }()

	copied := false
	for range metaDBCopyAttempts {
		if err := copyVerifiedFile(metaPath, tmpPath); err == nil {
			copied = true
			break
		} else if !errors.Is(err, errFileChangedMidCopy) {
			return nil, err
		}
	}
	if !copied {
		return nil, fmt.Errorf("metadata.db changed during %d copy attempts", metaDBCopyAttempts)
	}
	if err := os.Chmod(tmpPath, 0o400); err != nil {
		return nil, fmt.Errorf("chmod temp metadata copy: %w", err)
	}

	defer func() {
		if r := recover(); r != nil {
			ids = nil
			err = fmt.Errorf("corrupt metadata.db panic: %v", r)
		}
	}()

	db, err := bolt.Open(tmpPath, 0o400, &bolt.Options{ReadOnly: true, Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("bbolt open %s: %w", metaPath, err)
	}
	defer func() { _ = db.Close() }()

	out := map[string]bool{}
	err = db.View(func(tx *bolt.Tx) error {
		v1 := tx.Bucket([]byte("v1"))
		if v1 == nil {
			return errors.New("missing v1 bucket")
		}
		snaps := v1.Bucket([]byte("snapshots"))
		if snaps == nil {
			return errors.New("missing snapshots bucket")
		}
		return snaps.ForEach(func(k, v []byte) error {
			if v != nil {
				return fmt.Errorf("unexpected non-bucket snapshot entry %q", k)
			}
			sbkt := snaps.Bucket(k)
			if sbkt == nil {
				return fmt.Errorf("missing snapshot sub-bucket %q", k)
			}
			idBytes := sbkt.Get([]byte("id"))
			if len(idBytes) == 0 {
				return fmt.Errorf("snapshot %q missing id", k)
			}
			id, n := binary.Uvarint(idBytes)
			if n <= 0 || n != len(idBytes) || id == 0 {
				return fmt.Errorf("snapshot %q corrupt id", k)
			}
			out[strconv.FormatUint(id, 10)] = true
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

var errFileChangedMidCopy = errors.New("file changed during copy")

func copyVerifiedFile(srcPath, dstPath string) error {
	pre, err := os.Stat(srcPath)
	if err != nil {
		return err
	}
	if pre.IsDir() {
		return fmt.Errorf("%s is a directory", srcPath)
	}
	if OrphanSnapshotMaxMetaDBBytes > 0 && pre.Size() > OrphanSnapshotMaxMetaDBBytes {
		return fmt.Errorf("%s size %d exceeds max %d bytes", srcPath, pre.Size(), OrphanSnapshotMaxMetaDBBytes)
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	var r io.Reader = src
	if OrphanSnapshotMaxMetaDBBytes > 0 {
		r = io.LimitReader(src, OrphanSnapshotMaxMetaDBBytes+1)
	}
	written, err := io.Copy(dst, r)
	if err != nil {
		_ = dst.Close()
		return err
	}
	if OrphanSnapshotMaxMetaDBBytes > 0 && written > OrphanSnapshotMaxMetaDBBytes {
		_ = dst.Close()
		return fmt.Errorf("%s copy size %d exceeds max %d bytes", srcPath, written, OrphanSnapshotMaxMetaDBBytes)
	}
	if err := dst.Close(); err != nil {
		return err
	}
	post, err := os.Stat(srcPath)
	if err != nil {
		return err
	}
	if !os.SameFile(pre, post) || pre.Size() != post.Size() || !pre.ModTime().Equal(post.ModTime()) {
		return errFileChangedMidCopy
	}
	return nil
}

// referencedSnapshotIDs collects every snapshot directory ID under snapRoot
// referenced by overlayfs upperdir=, lowerdir=, or workdir= options in mountinfo.
func referencedSnapshotIDs(snapRoot string, entries []wdeps.MountEntry) map[string]bool {
	prefixes := []string{
		strings.TrimRight(fsx.HostSidePath(snapRoot), "/") + "/",
		strings.TrimRight(snapRoot, "/") + "/",
	}
	out := map[string]bool{}
	recordPath := func(raw string) {
		p := procfs.UnescapeMountPath(raw)
		for _, pref := range prefixes {
			if rel, ok := strings.CutPrefix(p, pref); ok {
				if id, _, _ := strings.Cut(rel, "/"); id != "" {
					out[id] = true
				}
			}
		}
	}
	for _, ent := range entries {
		if !ent.HasMount || !ent.HasSep {
			continue
		}
		for opt := range strings.SplitSeq(ent.SuperOpts, ",") {
			switch {
			case strings.HasPrefix(opt, "upperdir="):
				recordPath(strings.TrimPrefix(opt, "upperdir="))
			case strings.HasPrefix(opt, "workdir="):
				recordPath(strings.TrimPrefix(opt, "workdir="))
			case strings.HasPrefix(opt, "lowerdir="):
				for part := range strings.SplitSeq(strings.TrimPrefix(opt, "lowerdir="), ":") {
					recordPath(part)
				}
			}
		}
	}
	return out
}
