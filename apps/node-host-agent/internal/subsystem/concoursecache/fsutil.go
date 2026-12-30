// fsutil.go — the du/find equivalents the buckets are built on:
// *os.Root-pinned dir checks (no symlink escape), allocated-block
// disk usage (du -sk semantics), oldest-first candidate listings,
// O_NOFOLLOW unlink/rmdir and the chmod -R u+w walker.
package concoursecache

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const walkHeartbeatStride = 4096

func heartbeatTick(ctx context.Context, visited *int) {
	*visited++
	if *visited&(walkHeartbeatStride-1) == 0 {
		cycle.Heartbeat(ctx)
	}
	if pacer := walkPacerFromContext(ctx); pacer != nil {
		pacer.paceSweep(ctx, *visited)
	}
}

// openDirRootNoSymlink verifies via Lstat + OpenRoot + SameFile that
// dirPath is a real directory (never a symlink) and returns a handle
// pinned to that inode.
func openDirRootNoSymlink(dirPath string) (*os.Root, error) {
	lfi, err := os.Lstat(dirPath)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return nil, fmt.Errorf("%s: not a real directory", dirPath)
	}
	root, err := os.OpenRoot(dirPath)
	if err != nil {
		return nil, err
	}
	rfi, err := root.Stat(".")
	if err != nil || !os.SameFile(lfi, rfi) {
		_ = root.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%s: directory swapped during open", dirPath)
	}
	return root, nil
}

// openSubRootNoSymlink opens rel inside parent without following an
// escaping OR intra-root symlink at rel (Lstat + OpenRoot + SameFile).
func openSubRootNoSymlink(parent *os.Root, rel string) (*os.Root, error) {
	lfi, err := parent.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return nil, fmt.Errorf("%s: not a real directory", rel)
	}
	sub, err := parent.OpenRoot(rel)
	if err != nil {
		return nil, err
	}
	rfi, err := sub.Stat(".")
	if err != nil || !os.SameFile(lfi, rfi) {
		_ = sub.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%s: directory swapped during open", rel)
	}
	return sub, nil
}

func enforceDirPermsRootFD(root *os.Root, rel string, uid, gid int, mode os.FileMode) error {
	return concourse.EnforcePermsRootFD(root, rel, false, uid, gid, mode, nil)
}

func cleanRootRelPath(rel string) (clean, dir, base string, err error) {
	clean = path.Clean(filepath.ToSlash(rel))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", "", "", fmt.Errorf("invalid relative path %q", rel)
	}
	return clean, path.Dir(clean), path.Base(clean), nil
}

func isPermErr(err error) bool {
	return errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) || errors.Is(err, fs.ErrPermission)
}

// unlinkRootNoFollow removes rel inside root without following ANY
// symlink in intermediate components or at the leaf.
func unlinkRootNoFollow(root *os.Root, rel string, flags int) error {
	_, dir, base, err := cleanRootRelPath(rel)
	if err != nil {
		return err
	}
	return concourse.WithNoFollowRootFD(root, dir, false, func(parentFd int, _ *unix.Stat_t) error {
		return unix.Unlinkat(parentFd, base, flags)
	})
}

// dirFDBatch caches O_NOFOLLOW directory file descriptors under one
// pinned *os.Root so repeated unlinkat/openat/fchmod operations inside
// the same parent directory (such as go-build's 00..ff shards or
// trash subtree walks) avoid re-walking root per entry.
type dirFDBatch struct {
	root  *os.Root
	limit int
	fds   map[string]int
	order []string
}

func newDirFDBatch(root *os.Root, limit int) *dirFDBatch {
	if limit <= 0 {
		limit = 64
	}
	return &dirFDBatch{
		root:  root,
		limit: limit,
		fds:   make(map[string]int, min(limit, 32)),
	}
}

func (b *dirFDBatch) close() {
	for _, fd := range b.fds {
		_ = unix.Close(fd)
	}
	b.fds = nil
	b.order = nil
}

func (b *dirFDBatch) evict(dir string) {
	fd, ok := b.fds[dir]
	if ok {
		_ = unix.Close(fd)
		delete(b.fds, dir)
	}
	if idx := slices.Index(b.order, dir); idx >= 0 {
		b.order = slices.Delete(b.order, idx, idx+1)
	}
}

func (b *dirFDBatch) dirFD(dir string) (int, error) {
	clean := path.Clean(filepath.ToSlash(dir))
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return -1, fmt.Errorf("invalid relative path %q", dir)
	}
	if fd, ok := b.fds[clean]; ok {
		return fd, nil
	}
	var dupFD = -1
	err := concourse.WithNoFollowRootFD(b.root, clean, false, func(fd int, _ *unix.Stat_t) error {
		var derr error
		dupFD, derr = unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		return derr
	})
	if err != nil {
		return -1, err
	}
	for len(b.fds) >= b.limit && len(b.order) > 0 {
		oldest := b.order[0]
		b.order = slices.Delete(b.order, 0, 1)
		b.evict(oldest)
	}
	b.fds[clean] = dupFD
	b.order = append(b.order, clean)
	return dupFD, nil
}

func (b *dirFDBatch) unlink(rel string, flags int) error {
	clean, dir, base, err := cleanRootRelPath(rel)
	if err != nil {
		return err
	}
	if flags&unix.AT_REMOVEDIR != 0 {
		// Release any cached descriptor for the directory before rmdir.
		b.evict(clean)
	}
	parentFd, err := b.dirFD(dir)
	if err != nil {
		return err
	}
	return unix.Unlinkat(parentFd, base, flags)
}

func (b *dirFDBatch) chmodDirWritable(dir string) {
	fd, err := b.dirFD(dir)
	if err != nil {
		return
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return
	}
	_ = unix.Fchmod(fd, (st.Mode&0o7777)|0o200)
}

func (b *dirFDBatch) fstatat(rel string) (unix.Stat_t, error) {
	_, dir, base, err := cleanRootRelPath(rel)
	if err != nil {
		return unix.Stat_t{}, err
	}
	parentFd, err := b.dirFD(dir)
	if err != nil {
		return unix.Stat_t{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(parentFd, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return unix.Stat_t{}, err
	}
	return st, nil
}

func (b *dirFDBatch) openNoFollowFile(rel string, fn func(fd int, st *unix.Stat_t) error) error {
	_, dir, base, err := cleanRootRelPath(rel)
	if err != nil {
		return err
	}
	parentFd, err := b.dirFD(dir)
	if err != nil {
		return err
	}
	fd, err := unix.Openat(parentFd, base, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("openat %s (nofollow): %w", rel, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("fstat %s: %w", rel, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return fmt.Errorf("%s: not a regular file", rel)
	}
	if err := fn(fd, &st); err != nil {
		_ = unix.Close(fd)
		return err
	}
	return unix.Close(fd)
}

// cacheFile is one prune candidate: path (root-relative) + mtime + allocated blocks.
type cacheFile struct {
	path    string
	size    int64
	modTime time.Time
}

// dirBlockInfo records a non-symlink directory's relative path and
// allocated blocks so deepest-first empty-dir collapse can subtract
// freed directory blocks without re-walking or re-statting.
type dirBlockInfo struct {
	path   string
	blocks uint64
}

// entryBlocks is the du -sk contribution of one walked entry:
// allocated blocks (st_blocks×512). A sparse file's st.Blocks is 0
// and that is exactly what du counts for it — falling back to
// apparent size here would let one huge sparse file inflate a trim
// accumulator past the size marks in a single step (the totals it is
// compared against are all block-based, so units must never mix).
func entryBlocks(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if st.Blocks <= 0 {
			return 0
		}
		return uint64(st.Blocks) * 512
	}
	if info.Size() <= 0 {
		return 0
	}
	return uint64(info.Size())
}

// diskUsage is du -sk×1024: allocated blocks (st_blocks×512) summed
// over the tree INCLUDING the directories themselves — never apparent
// size, so sparse files measure like du does.
func diskUsage(ctx context.Context, rootPath string) uint64 {
	root, err := openDirRootNoSymlink(rootPath)
	if err != nil {
		return 0
	}
	defer func() { _ = root.Close() }()
	return diskUsageRoot(ctx, root)
}

func diskUsageRoot(ctx context.Context, root *os.Root) uint64 {
	var total uint64
	var visited int
	_ = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
		if err != nil {
			logger().Debug("du: unreadable entry skipped",
				"path", rel, "error", err)
			return nil // unreadable entries are skipped, never fatal
		}
		info, err := d.Info()
		if err != nil {
			logger().Debug("du: unreadable entry skipped",
				"path", rel, "error", err)
			return nil // unreadable entries are skipped, never fatal
		}
		total += entryBlocks(info)
		return nil
	})
	return total
}

// diskUsageSameDevDedupeRoot sums allocated blocks (st_blocks×512)
// under root while staying on expectedDev (skipping mounted overlayfs
// or tmpfs submounts inside active Concourse workdirs) and counting
// each multi-link inode at most once in seenInos.
func diskUsageSameDevDedupeRoot(ctx context.Context, root *os.Root, expectedDev uint64, seenInos map[uint64]struct{}) uint64 {
	var total uint64
	var visited int
	_ = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
		if err != nil {
			logger().Debug("du: unreadable entry skipped",
				"path", rel, "error", err)
			return nil // unreadable entries are skipped, never fatal
		}
		info, err := d.Info()
		if err != nil {
			logger().Debug("du: unreadable entry skipped",
				"path", rel, "error", err)
			return nil // unreadable entries are skipped, never fatal
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			if expectedDev != 0 && st.Dev != expectedDev {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if !d.IsDir() && st.Nlink > 1 && seenInos != nil {
				if _, dup := seenInos[st.Ino]; dup {
					return nil
				}
				seenInos[st.Ino] = struct{}{}
			}
		}
		total += entryBlocks(info)
		return nil
	})
	return total
}

// diskUsageByTopDir is diskUsage plus the per-first-level-component
// split the size caps need — one tree walk instead of a du per
// <key>/<cksum> dir. perDir is keyed by the component NAME under
// root (dirs AND loose files count; the caps only look up dirs).
func diskUsageByTopDir(ctx context.Context, rootPath string) (total uint64, perDir map[string]uint64) {
	root, err := openDirRootNoSymlink(rootPath)
	if err != nil {
		return 0, map[string]uint64{}
	}
	defer func() { _ = root.Close() }()
	return diskUsageByTopDirRoot(ctx, root)
}

func diskUsageByTopDirRoot(ctx context.Context, root *os.Root) (total uint64, perDir map[string]uint64) {
	total, perDir, _ = diskUsageAndTopDirsRoot(ctx, root)
	return total, perDir
}

// diskUsageAndTopDirsRoot computes total + per-top-dir allocated bytes
// and collects non-symlink depth-1 directories sorted oldest-first in a
// single tree walk.
func diskUsageAndTopDirsRoot(ctx context.Context, root *os.Root) (total uint64, perDir map[string]uint64, topDirs []cacheFile) {
	return diskUsageAndFilteredTopDirsRoot(ctx, root, nil)
}

func diskUsageAndFilteredTopDirsRoot(ctx context.Context, root *os.Root, includeTopDir func(string) bool) (total uint64, perDir map[string]uint64, topDirs []cacheFile) {
	perDir = map[string]uint64{}
	var visited int
	_ = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
		if err != nil {
			logger().Debug("du: unreadable entry skipped",
				"path", rel, "error", err)
			return nil // unreadable entries are skipped, never fatal
		}
		info, err := d.Info()
		if err != nil {
			logger().Debug("du: unreadable entry skipped",
				"path", rel, "error", err)
			return nil // unreadable entries are skipped, never fatal
		}
		sz := entryBlocks(info)
		total += sz
		if rel != "." {
			top := rel
			if i := strings.IndexByte(top, '/'); i >= 0 {
				top = top[:i]
			} else if d.IsDir() && d.Type()&fs.ModeSymlink == 0 && (includeTopDir == nil || includeTopDir(rel)) {
				topDirs = append(topDirs, cacheFile{
					path:    rel,
					modTime: info.ModTime(),
				})
			}
			perDir[top] += sz
		}
		return nil
	})
	sortCacheFilesByAge(topDirs)
	return total, perDir, topDirs
}

// diskUsageExceptRoot sums allocated blocks under baseRoot while
// reusing precomputed totals for depth-1 subdirectories present in
// preWalked (e.g. proto/cache and proto/temp already walked during
// age-pruning) instead of re-walking them.
func diskUsageExceptRoot(ctx context.Context, baseRoot *os.Root, preWalked map[string]uint64) uint64 {
	if len(preWalked) == 0 {
		return diskUsageRoot(ctx, baseRoot)
	}
	var total uint64
	if fi, err := baseRoot.Stat("."); err == nil {
		total += entryBlocks(fi)
	}
	entries, err := fs.ReadDir(baseRoot.FS(), ".")
	if err != nil {
		return total
	}
	for _, e := range entries {
		if ctx.Err() != nil {
			return total
		}
		cycle.Heartbeat(ctx)
		if e.IsDir() && e.Type()&fs.ModeSymlink == 0 {
			if pre, ok := preWalked[e.Name()]; ok {
				total += pre
				continue
			}
			if sub, serr := openSubRootNoSymlink(baseRoot, e.Name()); serr == nil {
				total += diskUsageRoot(ctx, sub)
				_ = sub.Close()
				continue
			}
		}
		if info, ierr := e.Info(); ierr == nil {
			total += entryBlocks(info)
		}
	}
	return total
}

func sortCacheFilesByAge(items []cacheFile) {
	slices.SortFunc(items, func(a, b cacheFile) int {
		return cmp.Compare(a.modTime.UnixNano(), b.modTime.UnixNano())
	})
}

// filesByAge lists every regular file under root sorted oldest-first —
// `find -type f -printf '%T@ %s %p\n' | sort -n`. size carries ALLOCATED
// blocks (entryBlocks), not apparent size: the trim accumulators compare
// it against diskUsage totals and the size marks, which are all du-style
// st_blocks×512 — mixing units would let sparse files (huge apparent
// size, tiny footprint) blow the cap math and misreport bytesFreed.
func filesByAge(ctx context.Context, rootPath string) []cacheFile {
	root, err := openDirRootNoSymlink(rootPath)
	if err != nil {
		return nil
	}
	defer func() { _ = root.Close() }()
	return filesByAgeRoot(ctx, root)
}

func filesByAgeRoot(ctx context.Context, root *os.Root) []cacheFile {
	var out []cacheFile
	var visited int
	_ = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
		if err != nil {
			logger().Debug("find: unreadable entry skipped",
				"path", rel, "error", err)
			return nil // unreadable entries are skipped, never fatal
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			out = append(out, cacheFile{
				path:    rel,
				size:    int64(entryBlocks(info)),
				modTime: info.ModTime(),
			})
		}
		return nil
	})
	sortCacheFilesByAge(out)
	return out
}

// topLevelDirsByAge lists first-level dirs sorted oldest-first —
// `find -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' | sort -n`.
func topLevelDirsByAge(rootPath string) []cacheFile {
	root, err := openDirRootNoSymlink(rootPath)
	if err != nil {
		return nil
	}
	defer func() { _ = root.Close() }()
	return topLevelDirsByAgeRoot(root)
}

func topLevelDirsByAgeRoot(root *os.Root) []cacheFile {
	var out []cacheFile
	if entries, err := fs.ReadDir(root.FS(), "."); err == nil {
		for _, e := range entries {
			if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
				continue
			}
			if info, err := e.Info(); err == nil {
				out = append(out, cacheFile{
					path:    e.Name(),
					modTime: info.ModTime(),
				})
			}
		}
	}
	sortCacheFilesByAge(out)
	return out
}

// removeTree is rm -rf for cache trees: a bare RemoveAll first —
// the common writable-tree case needs no chmod walk at all (the old
// makeWritable-everything + RemoveAll walked each tree 3×). Only
// when removal FAILS does it walk once, u+w-ing DIRECTORIES only
// (removal permission lives on the containing dir — a file's own
// mode never matters for rm), then retries RemoveAll once.
func removeTree(targetPath string) error {
	parent, err := openDirRootNoSymlink(filepath.Dir(targetPath))
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	return removeTreeRoot(parent, filepath.Base(targetPath))
}

type subtreeRemoveOpts struct {
	parentDev        uint64
	requireParentDev bool
	allowChmod       bool
	chmodOuterParent bool
	freed            *atomic.Int64
	yieldCount       *int
	yieldFn          func(context.Context, *int) error
	fstatatFn        func(*dirFDBatch, string) (unix.Stat_t, error)
	mountsFile       string
}

func (o subtreeRemoveOpts) yield(ctx context.Context) error {
	if o.yieldCount == nil {
		return nil
	}
	if o.yieldFn != nil {
		return o.yieldFn(ctx, o.yieldCount)
	}
	return yieldEvery(ctx, o.yieldCount)
}

// readHostMountPoints parses mount points from mountsFile (or
// /proc/1/mounts falling back to /proc/self/mounts when unset).
func readHostMountPoints(mountsFile string) ([]string, error) {
	var data []byte
	var err error
	if mountsFile != "" {
		data, err = os.ReadFile(mountsFile)
	} else {
		data, err = os.ReadFile("/proc/1/mounts")
		if err != nil {
			data, err = os.ReadFile("/proc/self/mounts")
		}
	}
	if err != nil {
		return nil, err
	}
	var mounts []string
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		mounts = append(mounts, procfs.UnescapeMountPath(fields[1]))
	}
	return mounts, nil
}

func isStrictSubpath(parent, child string) bool {
	if parent == "/" {
		return strings.HasPrefix(child, "/") && child != "/"
	}
	return strings.HasPrefix(child, parent+"/")
}

// checkSubtreeBindMounts fails closed if any mount point in the host mount
// table sits at or inside root/rel, or at an ancestor strictly between root
// and root/rel — catching same-device bind mounts that share st_dev with the
// parent filesystem.
func checkSubtreeBindMounts(root *os.Root, rel, mountsFile string) error {
	mounts, err := readHostMountPoints(mountsFile)
	if err != nil {
		return fmt.Errorf("%w: cannot read mount table for %s: %w", errCrossDeviceMount, rel, err)
	}
	rootName := root.Name()
	if resolved, rerr := filepath.EvalSymlinks(rootName); rerr == nil && resolved != "" {
		rootName = resolved
	}
	rootClean := filepath.Clean(rootName)
	target := filepath.Clean(filepath.Join(rootClean, filepath.FromSlash(rel)))
	type candPair struct {
		root   string
		target string
	}
	candidates := []candPair{{root: rootClean, target: target}}
	if hostTarget := fsx.HostSidePath(target); hostTarget != target {
		candidates = append(candidates, candPair{
			root:   filepath.Clean(fsx.HostSidePath(rootClean)),
			target: filepath.Clean(hostTarget),
		})
	}
	for _, mp := range mounts {
		cleanMP := filepath.Clean(mp)
		for _, cand := range candidates {
			if cleanMP == cand.target || isStrictSubpath(cand.target, cleanMP) {
				return fmt.Errorf("%w: mountpoint %q inside %s", errCrossDeviceMount, cleanMP, rel)
			}
			if isStrictSubpath(cand.root, cleanMP) && isStrictSubpath(cleanMP, cand.target) {
				return fmt.Errorf("%w: ancestor mountpoint %q above %s", errCrossDeviceMount, cleanMP, rel)
			}
		}
	}
	return nil
}

// removeSubtreeOneFS recursively removes rel under root on a single
// filesystem (failing closed with errCrossDeviceMount whenever any stat
// fails to match st_dev or encounters a cross-device mount boundary).
func removeSubtreeOneFS(ctx context.Context, root *os.Root, rel string, opts subtreeRemoveOpts) error {
	fi, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	expectedOuterDev := opts.parentDev
	if opts.requireParentDev && expectedOuterDev == 0 {
		return fmt.Errorf("%w: fstat parent for %s", errCrossDeviceMount, rel)
	}
	if expectedOuterDev != 0 {
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Dev != expectedOuterDev {
			return fmt.Errorf("%w: %s", errCrossDeviceMount, rel)
		}
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		// Guard against same-device bind mounts at rel or an ancestor strictly
		// between root and rel before unlinking a non-directory child.
		if err := checkSubtreeBindMounts(root, rel, opts.mountsFile); err != nil {
			return err
		}
		if uerr := unlinkRootNoFollow(root, rel, 0); uerr != nil && !errors.Is(uerr, fs.ErrNotExist) {
			return uerr
		}
		if opts.freed != nil {
			opts.freed.Add(int64(entryBlocks(fi)))
		}
		return opts.yield(ctx)
	}

	sub, err := openSubRootNoSymlink(root, rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	rootDev, devOK := rootDevID(sub)
	if !devOK {
		_ = sub.Close()
		return fmt.Errorf("%w: fstat %s", errCrossDeviceMount, rel)
	}
	if expectedOuterDev != 0 && rootDev != expectedOuterDev {
		_ = sub.Close()
		return fmt.Errorf("%w: %s (dev=%d want=%d)", errCrossDeviceMount, rel, rootDev, expectedOuterDev)
	}
	// Guard against same-device bind mounts inside rel that share st_dev.
	if err := checkSubtreeBindMounts(root, rel, opts.mountsFile); err != nil {
		_ = sub.Close()
		return err
	}
	fstatatFn := opts.fstatatFn
	if fstatatFn == nil {
		fstatatFn = func(b *dirFDBatch, p string) (unix.Stat_t, error) {
			return b.fstatat(p)
		}
	}
	batch := newDirFDBatch(sub, 64)
	var dirs []string
	var walkErr error
	var visited int
	_ = fs.WalkDir(sub.FS(), ".", func(subRel string, d fs.DirEntry, werr error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
		if werr != nil {
			if walkErr == nil {
				walkErr = werr
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() && d.Type()&fs.ModeSymlink == 0 {
			if subRel != "." {
				st, serr := fstatatFn(batch, subRel)
				if serr != nil {
					if walkErr == nil {
						walkErr = fmt.Errorf("%w: fstatat %s/%s: %w", errCrossDeviceMount, rel, subRel, serr)
					}
					return fs.SkipDir
				}
				if st.Dev != rootDev {
					if walkErr == nil {
						walkErr = fmt.Errorf("%w: %s/%s (dev=%d want=%d)", errCrossDeviceMount, rel, subRel, st.Dev, rootDev)
					}
					return fs.SkipDir
				}
				dirs = append(dirs, subRel)
				if yerr := opts.yield(ctx); yerr != nil {
					return yerr
				}
			}
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			if errors.Is(ierr, fs.ErrNotExist) {
				return nil
			}
			if walkErr == nil {
				walkErr = ierr
			}
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Dev != rootDev {
			if walkErr == nil {
				walkErr = fmt.Errorf("%w: %s/%s", errCrossDeviceMount, rel, subRel)
			}
			return nil
		}
		uerr := batch.unlink(subRel, 0)
		if opts.allowChmod && isPermErr(uerr) {
			batch.chmodDirWritable(path.Dir(subRel))
			uerr = batch.unlink(subRel, 0)
		}
		if uerr == nil {
			if opts.freed != nil {
				opts.freed.Add(int64(entryBlocks(info)))
			}
		} else if !errors.Is(uerr, fs.ErrNotExist) && walkErr == nil {
			walkErr = uerr
		}
		return opts.yield(ctx)
	})
	for i := len(dirs) - 1; i >= 0; i-- {
		if ctx.Err() != nil {
			batch.close()
			_ = sub.Close()
			return ctx.Err()
		}
		heartbeatTick(ctx, &visited)
		rerr := batch.unlink(dirs[i], unix.AT_REMOVEDIR)
		if opts.allowChmod && isPermErr(rerr) {
			batch.chmodDirWritable(path.Dir(dirs[i]))
			rerr = batch.unlink(dirs[i], unix.AT_REMOVEDIR)
		}
		if rerr != nil && !errors.Is(rerr, fs.ErrNotExist) && walkErr == nil {
			walkErr = rerr
		}
		if yerr := opts.yield(ctx); yerr != nil {
			batch.close()
			_ = sub.Close()
			return yerr
		}
	}
	batch.close()
	_ = sub.Close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if walkErr != nil {
		return walkErr
	}
	if opts.chmodOuterParent {
		return removeEmptyDirAT(root, rel)
	}
	if rerr := unlinkRootNoFollow(root, rel, unix.AT_REMOVEDIR); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
		return rerr
	}
	return nil
}

func removeTreeRootWithStatCtx(ctx context.Context, parent *os.Root, rel string, allowChmod bool, fstatatFn func(*dirFDBatch, string) (unix.Stat_t, error)) error {
	parentDev, ok := rootDevID(parent)
	if !ok {
		return fmt.Errorf("%w: fstat parent for %s", errCrossDeviceMount, rel)
	}
	return removeSubtreeOneFS(ctx, parent, rel, subtreeRemoveOpts{
		parentDev:        parentDev,
		requireParentDev: true,
		allowChmod:       allowChmod,
		fstatatFn:        fstatatFn,
	})
}

func removeTreeRootWithStat(parent *os.Root, rel string, allowChmod bool, fstatatFn func(*dirFDBatch, string) (unix.Stat_t, error)) error {
	return removeTreeRootWithStatCtx(context.Background(), parent, rel, allowChmod, fstatatFn)
}

func removeTreeRootNoChmodCtx(ctx context.Context, parent *os.Root, rel string) error {
	return removeTreeRootWithStatCtx(ctx, parent, rel, false, nil)
}

func removeTreeRootCtx(ctx context.Context, parent *os.Root, rel string) error {
	return removeTreeRootWithStatCtx(ctx, parent, rel, true, nil)
}

func removeTreeRoot(parent *os.Root, rel string) error {
	return removeTreeRootCtx(context.Background(), parent, rel)
}

// makeWritableDirs adds u+w to every DIRECTORY under root on the same
// filesystem — node-deps subdirs can be read-only (bun install chmod a-w),
// which defeats rm. WalkDir over *os.Root never descends into symlinked
// dirs, and chmodDirWritableRootFD checks st_dev and opens each dir via
// O_NOFOLLOW relative to the pinned root so neither escaping/intra-root
// symlinks nor cross-device mounts can ever be followed or chmodded.
func makeWritableDirs(rootPath string) {
	parent, err := openDirRootNoSymlink(filepath.Dir(rootPath))
	if err != nil {
		return
	}
	defer func() { _ = parent.Close() }()
	makeWritableDirsRoot(parent, filepath.Base(rootPath))
}

func makeWritableDirsRoot(parent *os.Root, rel string) {
	parentDev, ok := rootDevID(parent)
	if !ok {
		return
	}
	fi, err := parent.Lstat(rel)
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Dev != parentDev {
		return
	}
	sub, err := openSubRootNoSymlink(parent, rel)
	if err != nil {
		return
	}
	defer func() { _ = sub.Close() }()
	subDev, ok := rootDevID(sub)
	if !ok || subDev != parentDev {
		return
	}
	_ = fs.WalkDir(sub.FS(), ".", func(subRel string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // unreadable entries are skipped, never fatal
		}
		if !d.IsDir() {
			return nil
		}
		if cerr := chmodDirWritableRootFDSameDev(sub, subRel, subDev); errors.Is(cerr, errCrossDeviceMount) {
			return fs.SkipDir
		}
		return nil
	})
}

// chmodDirWritableRootFD adds u+w to a directory WITHOUT re-resolving
// the path or following any symlink (escaping or intra-root) via
// concourse.WithNoFollowRootFD + unix.Fchmod, failing closed on any
// cross-device boundary.
func chmodDirWritableRootFD(root *os.Root, rel string) {
	expectedDev, ok := rootDevID(root)
	if !ok {
		return
	}
	_ = chmodDirWritableRootFDSameDev(root, rel, expectedDev)
}

func chmodDirWritableRootFDSameDev(root *os.Root, rel string, expectedDev uint64) error {
	if expectedDev == 0 {
		return fmt.Errorf("%w: missing device id for %s", errCrossDeviceMount, rel)
	}
	return concourse.WithNoFollowRootFD(root, rel, false, func(fd int, st *unix.Stat_t) error {
		if st.Dev != expectedDev {
			return fmt.Errorf("%w: %s (dev=%d want=%d)", errCrossDeviceMount, rel, st.Dev, expectedDev)
		}
		return unix.Fchmod(fd, (st.Mode&0o7777)|0o200)
	})
}
