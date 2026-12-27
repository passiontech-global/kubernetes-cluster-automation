// prune_bun.go — dedicated TTL + LRU garbage collector for
// <shared-cache>/bun and <shared-cache>/pr/bun (BUN_INSTALL_CACHE_DIR).
//
// Live Bun cache layout:
//   - Unscoped package dirs: <pkg>@<ver>@@@1/
//   - Tarball/git SHA dirs:  @T@sha512-<hash>@@@1/
//   - Scoped package dirs:   @scope/<pkg>@<ver>@@@1/
//   - Companion symlinks:    <pkg>/<ver>@@@1 -> .../bun/<pkg>@<ver>@@@1
//     and @scope/<pkg>/<ver>@@@1 -> .../bun/@scope/<pkg>@<ver>@@@1
//   - Runtime binary:        bun-linux-x64-musl-v1.4.5
//   - Registry metadata:     <hex>.npm
//   - Active staging/exec:   .tmp/ (dir never deleted), .bunx-*/ (<pkg> + .lock)
//
// Because container-path symlinks reference /shared-cache/bun/... which does
// not exist on the host, every filesystem check uses Lstat / O_NOFOLLOW and
// never follows symlinks. Deleting any package dir also removes its companion
// symlink and collapses empty <pkg>/ and @scope/ parent directories.
package concoursecache

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
)

type bunCandidate struct {
	relPath    string
	symlinkRel string
	isFile     bool
	size       int64
	modTime    time.Time
	// inUse: a live node_modules hardlinks files out of this tree, so deleting
	// it would break a running install. LRU skips it entirely.
	inUse bool
}

type bunSymlinkRef struct {
	rel     string
	blocks  uint64
	modTime time.Time
}

func subTotalBytes(total *uint64, delta uint64) {
	if delta >= *total {
		*total = 0
		return
	}
	*total -= delta
}

// bunCompanionSymlinkRel maps an unscoped (<pkg>@<ver>@@@1) or scoped
// (scope="@scope", pkgDirName="<pkg>@<ver>@@@1") cache directory to its
// companion container-path symlink relative to the bun root.
func bunCompanionSymlinkRel(scope, pkgDirName string) string {
	if strings.HasPrefix(pkgDirName, "@T@") {
		return ""
	}
	idx := strings.IndexByte(pkgDirName, '@')
	if idx <= 0 || idx+1 >= len(pkgDirName) {
		return ""
	}
	pkg := pkgDirName[:idx]
	ver := pkgDirName[idx+1:]
	if pkg == "" || ver == "" {
		return ""
	}
	if scope != "" {
		return path.Join(scope, pkg, ver)
	}
	return path.Join(pkg, ver)
}

// bunExpectedTargetRel maps a companion symlink path (<pkg>/<ver>@@@1 or
// @scope/<pkg>/<ver>@@@1) back to the cache package directory it points to.
func bunExpectedTargetRel(symlinkRel string) string {
	parts := strings.Split(symlinkRel, "/")
	switch len(parts) {
	case 2:
		if parts[0] == "" || parts[1] == "" || strings.HasPrefix(parts[0], "@") || strings.HasPrefix(parts[0], ".") {
			return ""
		}
		return parts[0] + "@" + parts[1]
	case 3:
		if !strings.HasPrefix(parts[0], "@") || parts[1] == "" || parts[2] == "" {
			return ""
		}
		return path.Join(parts[0], parts[1]+"@"+parts[2])
	default:
		return ""
	}
}

func isBunTopPkgDir(name string) bool {
	if strings.HasPrefix(name, "@T@") {
		return true
	}
	return !strings.HasPrefix(name, "@") &&
		!strings.HasPrefix(name, ".") &&
		strings.Contains(name, "@")
}

// bunPkgUsageRoot measures allocated blocks inside one cached package tree
// without following symlinks and returns the newest mtime across its entries
// plus whether a live hardlink pins the tree (see the nlink check below).
func bunPkgUsageRoot(ctx context.Context, pkgRoot *os.Root, dirModTime time.Time) (uint64, time.Time, bool) {
	var total uint64
	newest := dirModTime
	var visited int
	linked := false
	_ = fs.WalkDir(pkgRoot.FS(), ".", func(_ string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
		if err != nil {
			return nil //nolint:nilerr // unreadable entries are skipped, never fatal
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil //nolint:nilerr // unreadable entries are skipped, never fatal
		}
		total += entryBlocks(info)
		if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
		// A regular file with nlink > 1 is hard-linked into a live node_modules
		// (bun installs straight out of the cache), so the package is in use.
		// Directories carry nlink > 1 by definition (subdir count) — files only.
		if !linked && !d.IsDir() {
			if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
				linked = true
			}
		}
		return nil
	})
	return total, newest, linked
}

// pruneBunTmpRoot cleans stale leftover entries inside bun/.tmp older than
// lockAge while never deleting .tmp itself.
func (p *Pruner) pruneBunTmpRoot(ctx context.Context, bunRoot *os.Root, lockAge time.Duration, now time.Time) (surviving uint64, deleted int, freed int64) {
	tmpRoot, err := openSubRootNoSymlink(bunRoot, ".tmp")
	if err != nil {
		return 0, 0, 0
	}
	defer func() { _ = tmpRoot.Close() }()

	if fi, serr := tmpRoot.Stat("."); serr == nil {
		surviving += entryBlocks(fi)
	}
	entries, err := fs.ReadDir(tmpRoot.FS(), ".")
	if err != nil {
		return surviving, 0, 0
	}
	for _, e := range entries {
		if ctx.Err() != nil {
			return surviving, deleted, freed
		}
		name := e.Name()
		if e.Type()&fs.ModeSymlink != 0 {
			info, ierr := e.Info()
			if ierr != nil {
				continue
			}
			blocks := entryBlocks(info)
			if now.Sub(info.ModTime()) > lockAge {
				if unlinkRootNoFollow(tmpRoot, name, 0) == nil {
					deleted++
					freed += int64(blocks)
					continue
				}
			}
			surviving += blocks
			continue
		}
		info, ierr := e.Info()
		if ierr != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if info.IsDir() {
			var sz uint64
			if sub, serr := openSubRootNoSymlink(tmpRoot, name); serr == nil {
				sz = diskUsageRoot(ctx, sub)
				_ = sub.Close()
			}
			if now.Sub(info.ModTime()) > lockAge {
				if removeTreeRootCtx(ctx, tmpRoot, name) == nil {
					deleted++
					freed += int64(sz)
					continue
				}
			}
			surviving += sz
			continue
		}
		blocks := entryBlocks(info)
		if now.Sub(info.ModTime()) > lockAge {
			if unlinkRootNoFollow(tmpRoot, name, 0) == nil {
				deleted++
				freed += int64(blocks)
				continue
			}
		}
		surviving += blocks
	}
	return surviving, deleted, freed
}

// pruneBunxDirRoot prunes aged subdirs and orphan *.lock files inside .bunx-*
// while respecting active locks and collecting remaining dirs as LRU candidates.
func (p *Pruner) pruneBunxDirRoot(ctx context.Context, bunRoot *os.Root, dirName string, maxAge, lockAge time.Duration, now time.Time) (surviving uint64, cands []bunCandidate, deleted int, freed int64) {
	bxRoot, err := openSubRootNoSymlink(bunRoot, dirName)
	if err != nil {
		return 0, nil, 0, 0
	}
	defer func() { _ = bxRoot.Close() }()

	if fi, serr := bxRoot.Stat("."); serr == nil {
		surviving += entryBlocks(fi)
	}
	entries, err := fs.ReadDir(bxRoot.FS(), ".")
	if err != nil {
		return surviving, nil, 0, 0
	}

	activeLocks := make(map[string]bool)
	dirExists := make(map[string]bool)
	for _, e := range entries {
		name := e.Name()
		if e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		if e.IsDir() {
			dirExists[name] = true
			continue
		}
		if strings.HasSuffix(name, ".lock") {
			if info, ierr := e.Info(); ierr == nil && now.Sub(info.ModTime()) <= lockAge {
				activeLocks[strings.TrimSuffix(name, ".lock")] = true
			}
		}
	}

	for _, e := range entries {
		if ctx.Err() != nil {
			return surviving, cands, deleted, freed
		}
		if e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		name := e.Name()
		info, ierr := e.Info()
		if ierr != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if !info.IsDir() {
			blocks := entryBlocks(info)
			if strings.HasSuffix(name, ".lock") {
				pkg := strings.TrimSuffix(name, ".lock")
				if !dirExists[pkg] && now.Sub(info.ModTime()) > lockAge {
					if unlinkRootNoFollow(bxRoot, name, 0) == nil {
						deleted++
						freed += int64(blocks)
						continue
					}
				}
				surviving += blocks
				continue
			}
			if now.Sub(info.ModTime()) > maxAge {
				if unlinkRootNoFollow(bxRoot, name, 0) == nil {
					deleted++
					freed += int64(blocks)
					continue
				}
			}
			surviving += blocks
			continue
		}
		var sz uint64
		newest := info.ModTime()
		var inUse bool
		if sub, serr := openSubRootNoSymlink(bxRoot, name); serr == nil {
			sz, newest, inUse = bunPkgUsageRoot(ctx, sub, info.ModTime())
			_ = sub.Close()
		}
		if activeLocks[name] || inUse {
			surviving += sz
			continue
		}
		if now.Sub(newest) > maxAge {
			if removeTreeRootCtx(ctx, bxRoot, name) == nil {
				deleted++
				freed += int64(sz)
				continue
			}
		}
		surviving += sz
		cands = append(cands, bunCandidate{
			relPath: path.Join(dirName, name),
			size:    int64(sz),
			modTime: newest,
		})
	}
	return surviving, cands, deleted, freed
}

func collapseEmptyBunDirs(ctx context.Context, bunRoot *os.Root, emptyDirBlocks map[string]uint64, totalBytes *uint64) uint64 {
	if len(emptyDirBlocks) == 0 || ctx.Err() != nil {
		return 0
	}
	dirs := make([]string, 0, len(emptyDirBlocks))
	for d := range emptyDirBlocks {
		dirs = append(dirs, d)
	}
	slices.SortFunc(dirs, func(a, b string) int {
		da, db := strings.Count(a, "/"), strings.Count(b, "/")
		if c := cmp.Compare(db, da); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	var freed uint64
	for _, d := range dirs {
		if ctx.Err() != nil {
			break
		}
		if unlinkRootNoFollow(bunRoot, d, unix.AT_REMOVEDIR) == nil {
			blk := emptyDirBlocks[d]
			subTotalBytes(totalBytes, blk)
			freed += blk
			delete(emptyDirBlocks, d)
		}
	}
	return freed
}

func collapseEmptyBunAncestors(bunRoot *os.Root, symlinkRel string, emptyDirBlocks map[string]uint64) uint64 {
	if symlinkRel == "" {
		return 0
	}
	var freed uint64
	for dir := path.Dir(symlinkRel); dir != "." && dir != ""; dir = path.Dir(dir) {
		blk, ok := emptyDirBlocks[dir]
		if !ok {
			break
		}
		if unlinkRootNoFollow(bunRoot, dir, unix.AT_REMOVEDIR) != nil {
			break
		}
		freed += blk
		delete(emptyDirBlocks, dir)
	}
	return freed
}

func unlinkBunCompanionSymlink(bunRoot *os.Root, symlinkRel string) (freed uint64) {
	if symlinkRel == "" {
		return 0
	}
	fi, err := bunRoot.Lstat(symlinkRel)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return 0
	}
	blocks := entryBlocks(fi)
	if unlinkRootNoFollow(bunRoot, symlinkRel, 0) == nil {
		return blocks
	}
	return 0
}

// bunInstallLeaseName is the file a build's package installer flock()s for the
// whole length of `bun install`. While the lease is held the bucket is read
// live by the linker — every package it resolved is about to be hard-linked —
// so nlink cannot tell an in-flight package from a stale one and the pruner
// must leave the whole bucket alone. The lock is advisory and released by the
// kernel when the installer exits, so a crashed build never pins the bucket.
const bunInstallLeaseName = ".install-lease"

// bunInstallActive reports whether a build currently holds the install lease.
// A missing/unopenable lease file means no install can be holding it.
func bunInstallActive(bunRoot *os.Root) bool {
	lease, err := bunRoot.OpenFile(bunInstallLeaseName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer func() { _ = lease.Close() }()
	fd := int(lease.Fd())
	var st syscall.Stat_t
	if ferr := syscall.Fstat(fd, &st); ferr != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return false
	}
	if ferr := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); ferr != nil {
		return errors.Is(ferr, syscall.EWOULDBLOCK) || errors.Is(ferr, syscall.EAGAIN)
	}
	_ = syscall.Flock(fd, syscall.LOCK_UN)
	return false
}

func (p *Pruner) pruneBunRoot(ctx context.Context, scRoot *os.Root, cfg Config, doSlowScan bool, log *slog.Logger) (uint64, bool) {
	bunRoot, err := openSubRootNoSymlink(scRoot, "bun")
	if err != nil {
		return 0, false
	}
	defer func() { _ = bunRoot.Close() }()

	// An installer holds the lease while it links out of this bucket; deleting
	// entries then breaks the build instead of reclaiming anything. On slow-scan
	// sweeps, compute size once on the already-open bunRoot and return ok=true
	// so summarizePartitionUsageRoot does not re-walk bun; on fast sweeps skip
	// the walk completely.
	if bunInstallActive(bunRoot) {
		log.Info("bun: install lease held — bucket skipped")
		if !doSlowScan {
			return 0, false
		}
		return diskUsageRoot(ctx, bunRoot), true
	}

	now := p.cfg.Clock.Now()
	graceAge := cfg.BunGraceAge
	if graceAge < 0 {
		graceAge = 0
	}
	// Never let age-out prune entries younger than BunGraceAge (e.g. under
	// DiskCrit where BunMaxAge collapses to 5m while BunGraceAge holds >=15m).
	bunMaxAge := max(cfg.BunMaxAge, graceAge)

	entries, err := fs.ReadDir(bunRoot.FS(), ".")
	if err != nil {
		log.Warn("bun: cannot list dir — skipped", "error", err)
		if fi, serr := bunRoot.Stat("."); serr == nil {
			return entryBlocks(fi), true
		}
		return 0, false
	}

	var totalBytes uint64
	if fi, serr := bunRoot.Stat("."); serr == nil {
		totalBytes += entryBlocks(fi)
	}

	var (
		candidates     []bunCandidate
		bunRuntimes    []bunCandidate
		symlinks       []bunSymlinkRef
		emptyDirBlocks = map[string]uint64{}
		ageDeleted     int
		ageFreed       int64
	)

	inspectSymlinkParentDir := func(parentRoot *os.Root, relDir string, info fs.FileInfo) {
		dirRoot, oerr := openSubRootNoSymlink(parentRoot, path.Base(relDir))
		if oerr != nil {
			totalBytes += entryBlocks(info)
			return
		}
		defer func() { _ = dirRoot.Close() }()

		dirBlk := entryBlocks(info)
		totalBytes += dirBlk
		emptyDirBlocks[relDir] = dirBlk

		subs, rerr := fs.ReadDir(dirRoot.FS(), ".")
		if rerr != nil {
			return
		}
		for _, se := range subs {
			if ctx.Err() != nil {
				return
			}
			sName := se.Name()
			sInfo, ierr := se.Info()
			if ierr != nil {
				continue
			}
			if se.Type()&fs.ModeSymlink != 0 || sInfo.Mode()&os.ModeSymlink != 0 {
				blocks := entryBlocks(sInfo)
				totalBytes += blocks
				symlinks = append(symlinks, bunSymlinkRef{
					rel:     path.Join(relDir, sName),
					blocks:  blocks,
					modTime: sInfo.ModTime(),
				})
				continue
			}
			if sInfo.IsDir() {
				var subSz uint64
				newest := sInfo.ModTime()
				var inUse bool
				if sub, serr := openSubRootNoSymlink(dirRoot, sName); serr == nil {
					subSz, newest, inUse = bunPkgUsageRoot(ctx, sub, sInfo.ModTime())
					_ = sub.Close()
				}
				if !inUse && now.Sub(newest) > bunMaxAge {
					if removeTreeRootCtx(ctx, dirRoot, sName) == nil {
						ageDeleted++
						ageFreed += int64(subSz)
						continue
					}
				}
				totalBytes += subSz
				continue
			}
			blocks := entryBlocks(sInfo)
			if sInfo.Mode().IsRegular() && now.Sub(sInfo.ModTime()) > bunMaxAge {
				if unlinkRootNoFollow(dirRoot, sName, 0) == nil {
					ageDeleted++
					ageFreed += int64(blocks)
					continue
				}
			}
			totalBytes += blocks
		}
	}

	for _, e := range entries {
		if ctx.Err() != nil {
			return 0, false
		}
		cycle.Heartbeat(ctx)
		name := e.Name()
		if e.Type()&fs.ModeSymlink != 0 {
			if info, ierr := e.Info(); ierr == nil {
				totalBytes += entryBlocks(info)
			}
			continue
		}
		info, ierr := e.Info()
		if ierr != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}

		if !info.IsDir() {
			blocks := entryBlocks(info)
			if !info.Mode().IsRegular() {
				totalBytes += blocks
				continue
			}
			if strings.HasPrefix(name, "bun-") {
				totalBytes += blocks
				bunRuntimes = append(bunRuntimes, bunCandidate{
					relPath: name,
					isFile:  true,
					size:    int64(blocks),
					modTime: info.ModTime(),
				})
				continue
			}
			if now.Sub(info.ModTime()) > bunMaxAge {
				if unlinkRootNoFollow(bunRoot, name, 0) == nil {
					ageDeleted++
					ageFreed += int64(blocks)
					continue
				}
			}
			totalBytes += blocks
			candidates = append(candidates, bunCandidate{
				relPath: name,
				isFile:  true,
				size:    int64(blocks),
				modTime: info.ModTime(),
			})
			continue
		}

		switch {
		case name == ".tmp":
			surv, del, freed := p.pruneBunTmpRoot(ctx, bunRoot, cfg.NodeDepsLockAge, now)
			totalBytes += surv
			ageDeleted += del
			ageFreed += freed

		case strings.HasPrefix(name, ".bunx-"):
			surv, bxCands, del, freed := p.pruneBunxDirRoot(ctx, bunRoot, name, bunMaxAge, cfg.NodeDepsLockAge, now)
			totalBytes += surv
			ageDeleted += del
			ageFreed += freed
			candidates = append(candidates, bxCands...)

		case strings.HasPrefix(name, "."):
			if sub, serr := openSubRootNoSymlink(bunRoot, name); serr == nil {
				totalBytes += diskUsageRoot(ctx, sub)
				_ = sub.Close()
			}

		case isBunTopPkgDir(name):
			var pkgBytes uint64
			newest := info.ModTime()
			var inUse bool
			if sub, serr := openSubRootNoSymlink(bunRoot, name); serr == nil {
				pkgBytes, newest, inUse = bunPkgUsageRoot(ctx, sub, info.ModTime())
				_ = sub.Close()
			}
			symRel := bunCompanionSymlinkRel("", name)
			if !inUse && now.Sub(newest) > cfg.BunMaxAge {
				if removeTreeRootCtx(ctx, bunRoot, name) == nil {
					ageDeleted++
					ageFreed += int64(pkgBytes)
					if symBlocks := unlinkBunCompanionSymlink(bunRoot, symRel); symBlocks > 0 {
						subTotalBytes(&totalBytes, symBlocks)
						ageFreed += int64(symBlocks)
					}
					continue
				}
			}
			totalBytes += pkgBytes
			candidates = append(candidates, bunCandidate{
				relPath:    name,
				symlinkRel: symRel,
				size:       int64(pkgBytes),
				modTime:    newest,
				inUse:      inUse,
			})

		case strings.HasPrefix(name, "@"):
			// Scoped container (@scope/) holding <pkg>@<ver>@@@1 and <pkg>/<ver>@@@1.
			scopeRoot, oerr := openSubRootNoSymlink(bunRoot, name)
			if oerr != nil {
				totalBytes += entryBlocks(info)
				continue
			}
			scopeBlk := entryBlocks(info)
			totalBytes += scopeBlk
			emptyDirBlocks[name] = scopeBlk

			scopeEntries, rerr := fs.ReadDir(scopeRoot.FS(), ".")
			if rerr == nil {
				for _, se := range scopeEntries {
					if ctx.Err() != nil {
						_ = scopeRoot.Close()
						return 0, false
					}
					subName := se.Name()
					if se.Type()&fs.ModeSymlink != 0 {
						if sInfo, ierr := se.Info(); ierr == nil {
							totalBytes += entryBlocks(sInfo)
						}
						continue
					}
					sInfo, ierr := se.Info()
					if ierr != nil || sInfo.Mode()&os.ModeSymlink != 0 {
						continue
					}
					if !sInfo.IsDir() {
						blocks := entryBlocks(sInfo)
						if sInfo.Mode().IsRegular() && now.Sub(sInfo.ModTime()) > bunMaxAge {
							if unlinkRootNoFollow(scopeRoot, subName, 0) == nil {
								ageDeleted++
								ageFreed += int64(blocks)
								continue
							}
						}
						totalBytes += blocks
						continue
					}
					if strings.Contains(subName, "@") {
						var pkgBytes uint64
						newest := sInfo.ModTime()
						var inUse bool
						if sub, serr := openSubRootNoSymlink(scopeRoot, subName); serr == nil {
							pkgBytes, newest, inUse = bunPkgUsageRoot(ctx, sub, sInfo.ModTime())
							_ = sub.Close()
						}
						rel := path.Join(name, subName)
						symRel := bunCompanionSymlinkRel(name, subName)
						if !inUse && now.Sub(newest) > bunMaxAge {
							if removeTreeRootCtx(ctx, scopeRoot, subName) == nil {
								ageDeleted++
								ageFreed += int64(pkgBytes)
								if symBlocks := unlinkBunCompanionSymlink(bunRoot, symRel); symBlocks > 0 {
									subTotalBytes(&totalBytes, symBlocks)
									ageFreed += int64(symBlocks)
								}
								continue
							}
						}
						totalBytes += pkgBytes
						candidates = append(candidates, bunCandidate{
							relPath:    rel,
							symlinkRel: symRel,
							size:       int64(pkgBytes),
							modTime:    newest,
							inUse:      inUse,
						})
						continue
					}
					inspectSymlinkParentDir(scopeRoot, path.Join(name, subName), sInfo)
				}
			}
			_ = scopeRoot.Close()

		default:
			inspectSymlinkParentDir(bunRoot, name, info)
		}
	}

	// Preserve the newest bun runtime binary so CI doesn't re-download ~96 MiB every run.
	if len(bunRuntimes) > 1 {
		slices.SortFunc(bunRuntimes, func(a, b bunCandidate) int {
			if c := cmp.Compare(b.modTime.UnixNano(), a.modTime.UnixNano()); c != 0 {
				return c
			}
			return cmp.Compare(b.relPath, a.relPath)
		})
		for _, rt := range bunRuntimes[1:] {
			if now.Sub(rt.modTime) > bunMaxAge {
				if unlinkRootNoFollow(bunRoot, rt.relPath, 0) == nil {
					ageDeleted++
					ageFreed += rt.size
					subTotalBytes(&totalBytes, uint64(rt.size))
					continue
				}
			}
			candidates = append(candidates, rt)
		}
	}

	// Remove dangling companion symlinks whose backing package directory is absent.
	danglingGrace := min(ccCritFloorAge, graceAge)
	for _, sym := range symlinks {
		if ctx.Err() != nil {
			break
		}
		if now.Sub(sym.modTime) <= danglingGrace {
			continue
		}
		expected := bunExpectedTargetRel(sym.rel)
		if expected == "" {
			continue
		}
		if target, rerr := bunRoot.Readlink(sym.rel); rerr != nil ||
			(target != expected && !strings.HasSuffix(target, "/"+expected)) {
			continue
		}
		if _, serr := bunRoot.Lstat(expected); os.IsNotExist(serr) {
			if unlinkRootNoFollow(bunRoot, sym.rel, 0) == nil {
				ageDeleted++
				ageFreed += int64(sym.blocks)
				subTotalBytes(&totalBytes, sym.blocks)
			}
		}
	}

	// Collapse empty parent directories emptied by age pruning or dangling
	// symlinks before checking BunHighMark so ext4 directory blocks do not
	// overcount live bytes entering LRU.
	if collapsed := collapseEmptyBunDirs(ctx, bunRoot, emptyDirBlocks, &totalBytes); collapsed > 0 {
		ageFreed += int64(collapsed)
		if ageDeleted == 0 {
			p.bytesFreed.Add(float64(collapsed))
		}
	}

	if ageDeleted > 0 {
		p.filesDeleted.WithLabelValues("bun").Add(float64(ageDeleted))
		p.bytesFreed.Add(float64(ageFreed))
		log.Info("age prune", "bucket", "bun",
			"entries", ageDeleted, "freedGiB", float64(ageFreed)/(1<<30))
	}
	if ctx.Err() != nil {
		return totalBytes, true
	}

	if cfg.BunHighMark > 0 && int64(totalBytes) > cfg.BunHighMark {
		eligible := make([]bunCandidate, 0, len(candidates))
		var heldInUse int
		for _, cand := range candidates {
			if cand.inUse {
				heldInUse++
				continue
			}
			if now.Sub(cand.modTime) >= graceAge {
				eligible = append(eligible, cand)
			}
		}
		if heldInUse > 0 {
			log.Warn("bun: LRU kept in-use packages (live node_modules hardlinks)",
				"packages", heldInUse)
		}
		slices.SortFunc(eligible, func(a, b bunCandidate) int {
			if c := cmp.Compare(a.modTime.UnixNano(), b.modTime.UnixNano()); c != 0 {
				return c
			}
			return cmp.Compare(a.relPath, b.relPath)
		})
		before := totalBytes
		need := int64(totalBytes) - cfg.BunLowMark
		var acc, lruFreed int64
		var lruDeleted, lruTicks int
		for _, cand := range eligible {
			if ctx.Err() != nil || acc >= need {
				break
			}
			heartbeatTick(ctx, &lruTicks)
			var rerr error
			if cand.isFile {
				rerr = unlinkRootNoFollow(bunRoot, cand.relPath, 0)
			} else {
				rerr = removeTreeRootCtx(ctx, bunRoot, cand.relPath)
			}
			if rerr != nil {
				log.Warn("bun: LRU removal failed", "entry", cand.relPath, "error", rerr)
				continue
			}
			freedBytes := uint64(cand.size)
			if symBlocks := unlinkBunCompanionSymlink(bunRoot, cand.symlinkRel); symBlocks > 0 {
				freedBytes += symBlocks
			}
			freedBytes += collapseEmptyBunAncestors(bunRoot, cand.symlinkRel, emptyDirBlocks)
			acc += int64(freedBytes)
			lruFreed += int64(freedBytes)
			lruDeleted++
			p.filesDeleted.WithLabelValues("bun").Inc()
			p.bytesFreed.Add(float64(freedBytes))
			subTotalBytes(&totalBytes, freedBytes)
		}
		if lruDeleted > 0 {
			log.Info("bun trimmed",
				"entries", lruDeleted,
				"beforeGiB", float64(before)/(1<<30),
				"freedGiB", float64(lruFreed)/(1<<30))
		}
	}

	if collapsed := collapseEmptyBunDirs(ctx, bunRoot, emptyDirBlocks, &totalBytes); collapsed > 0 {
		p.bytesFreed.Add(float64(collapsed))
	}

	return totalBytes, true
}
