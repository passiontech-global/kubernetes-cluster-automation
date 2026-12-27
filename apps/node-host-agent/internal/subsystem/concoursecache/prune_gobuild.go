// prune_gobuild.go — Go build cache ("go-build" / "go-build-<tag>") and
// Go module cache ("go-mod") pruning actuation. Pure classification, index/JSON
// metadata parsing, and directory walk collection live in prune_gobuild_parse.go.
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

// pruneGoBuild bounds every Go build cache under shared-cache: the
// shared "go-build" bucket plus per-job siblings ("go-build-<tag>" —
// ci-tool points phase-isolated GOCACHEs at siblings like
// "go-build-lint-<job>", or gocacheprog L1 caches). All dirs in one
// partition share an aggregate size cap (GoBuildHighMark -> GoBuildLowMark).
func (p *Pruner) pruneGoBuild(ctx context.Context, sc string, cfg Config, log *slog.Logger) {
	scRoot, err := openDirRootNoSymlink(sc)
	if err != nil {
		return
	}
	defer func() { _ = scRoot.Close() }()
	p.pruneGoBuildRoot(ctx, scRoot, cfg, nil, log)
}

func (p *Pruner) pruneGoBuildRoot(ctx context.Context, scRoot *os.Root, cfg Config, walked map[string]uint64, log *slog.Logger) {
	entries, err := fs.ReadDir(scRoot.FS(), ".")
	if err != nil {
		return
	}

	now := p.cfg.Clock.Now()
	var dirs []*goBuildDirState
	defer func() {
		for _, ds := range dirs {
			if ds.root != nil {
				_ = ds.root.Close()
			}
		}
	}()

	var globalCandidates []goBuildCandidate
	var totalSz uint64

	for _, e := range entries {
		if cerr := ctx.Err(); cerr != nil {
			return
		}
		name := e.Name()
		if name != "go-build" && !strings.HasPrefix(name, "go-build-") {
			continue
		}
		if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		dirRoot, err := openSubRootNoSymlink(scRoot, name)
		if err != nil {
			continue
		}
		cycle.Heartbeat(ctx)
		ds, ok := p.walkGoBuildDir(ctx, dirRoot, name, cfg, now, &globalCandidates, len(dirs), log)
		dirs = append(dirs, ds)
		if !ok || ctx.Err() != nil {
			return
		}
		p.reclaimSlab()
		totalSz += ds.sz
	}
	if len(dirs) == 0 || ctx.Err() != nil {
		return
	}

	overAggregateCap := int64(totalSz) > cfg.GoBuildHighMark
	for dirIdx, ds := range dirs {
		if !p.pruneGoBuildDirPass1(ctx, ds, dirIdx, cfg, now, overAggregateCap, &totalSz, &globalCandidates, log) {
			return
		}
	}

	if ctx.Err() != nil {
		return
	}

	if int64(totalSz) > cfg.GoBuildHighMark {
		slices.SortFunc(globalCandidates, func(a, b goBuildCandidate) int {
			return cmp.Compare(a.cf.modTime.UnixNano(), b.cf.modTime.UnixNano())
		})
		need := int64(totalSz) - cfg.GoBuildLowMark
		var acc, freed int64
		var failed int
		var lastErr error
		const maxTrimBatches = 4
		const trimBatchLimit = 16
		trimBatches := make(map[int]*dirFDBatch, maxTrimBatches)
		var trimOrder []int
		defer func() {
			for _, b := range trimBatches {
				b.close()
			}
		}()
		batchFor := func(dirIdx int) *dirFDBatch {
			if b, ok := trimBatches[dirIdx]; ok {
				return b
			}
			for len(trimBatches) >= maxTrimBatches && len(trimOrder) > 0 {
				oldest := trimOrder[0]
				trimOrder = trimOrder[1:]
				if ob, ok := trimBatches[oldest]; ok {
					ob.close()
					delete(trimBatches, oldest)
				}
			}
			b := newDirFDBatch(dirs[dirIdx].root, trimBatchLimit)
			trimBatches[dirIdx] = b
			trimOrder = append(trimOrder, dirIdx)
			return b
		}
		var trimmed int
		for _, cand := range globalCandidates {
			if ctx.Err() != nil || acc >= need {
				break
			}
			heartbeatTick(ctx, &trimmed)
			ds := dirs[cand.dirIdx]
			acc += cand.cf.size
			if err := batchFor(cand.dirIdx).unlink(cand.cf.path, 0); err == nil {
				freed += cand.cf.size
				ds.sz = subSat(ds.sz, cand.cf.size)
				p.filesDeleted.WithLabelValues(canonicalSharedCacheBucket(ds.bucket)).Inc()
				p.bytesFreed.Add(float64(cand.cf.size))
			} else {
				failed++
				lastErr = err
			}
		}
		if failed > 0 {
			log.Warn("go-build trim removals failed",
				"files", failed, "error", lastErr)
		}
		var totalProtected, totalGrace int64
		for _, ds := range dirs {
			totalProtected += ds.protectedBytes
			totalGrace += ds.graceBytes
		}
		if acc < need && totalProtected+totalGrace > 0 {
			log.Warn("go-build size cap unsatisfiable — referenced outputs and in-flight entries retained",
				"protectedGiB", float64(totalProtected)/(1<<30),
				"graceGiB", float64(totalGrace)/(1<<30))
		}
		log.Info("go-build trimmed",
			"dirs", len(dirs),
			"beforeGiB", float64(totalSz)/(1<<30),
			"freedGiB", float64(freed)/(1<<30))
	}

	if walked != nil {
		for _, ds := range dirs {
			walked[ds.bucket] = ds.sz
		}
	}
}

// pruneGoBuildDirPass1 runs ref-aware age pruning for one go-build* directory
// with a scoped dirFDBatch closed via defer so directory FDs never accumulate
// across sibling go-build* caches.
func (p *Pruner) pruneGoBuildDirPass1(ctx context.Context, ds *goBuildDirState, dirIdx int, cfg Config, now time.Time, overAggregateCap bool, totalSz *uint64, globalCandidates *[]goBuildCandidate, log *slog.Logger) bool {
	if ctx.Err() != nil {
		return false
	}
	batch := newDirFDBatch(ds.root, goBuildBatchDirLimit)
	defer batch.close()
	cycle.Heartbeat(ctx)

	// Standard -a/-d ref-aware pruning: fast-path skips reading -a
	// when this dir has no expired -d AND aggregate size is within cap.
	if (ds.hasExpiredData || overAggregateCap) && len(ds.dataFiles) > 0 {
		protected := make(map[string]struct{}, len(ds.indexFiles))
		var indexReadErr error
		for _, ip := range ds.indexFiles {
			if ctx.Err() != nil {
				return false
			}
			dpath, ok, rerr := goBuildReferencedOutputBatch(batch, ip)
			if rerr != nil {
				if !errors.Is(rerr, fs.ErrNotExist) {
					indexReadErr = rerr
					break
				}
				continue
			}
			if ok {
				protected[dpath] = struct{}{}
			}
		}
		if indexReadErr != nil {
			log.Warn("go-build prune: index read error — preserving all -d outputs",
				"bucket", ds.bucket, "error", indexReadErr)
			for _, df := range ds.dataFiles {
				ds.protectedBytes += df.size
			}
		} else {
			for _, df := range ds.dataFiles {
				if ctx.Err() != nil {
					return false
				}
				if _, ok := protected[df.path]; ok {
					ds.protectedBytes += df.size
					continue
				}
				if now.Sub(df.modTime) > cfg.GoBuildMaxAge {
					if rerr := batch.unlink(df.path, 0); rerr == nil {
						ds.ageDeleted++
						ds.ageFreed += df.size
						ds.sz = subSat(ds.sz, df.size)
						*totalSz = subSat(*totalSz, df.size)
					} else {
						ds.ageFailed++
						ds.ageErr = rerr
					}
					continue
				}
				*globalCandidates = append(*globalCandidates, goBuildCandidate{dirIdx: dirIdx, cf: df})
			}
		}
	}

	// gocacheprog L1 ref-aware pruning (ac/ <-> cas/): match the -a/-d fast path
	// by gating JSON decode + ref walk on ds.hasExpiredData || overAggregateCap.
	if (ds.hasExpiredData || overAggregateCap) && (len(ds.acFiles) > 0 || len(ds.casFiles) > 0) {
		protectedCas := make(map[string]struct{}, len(ds.acFiles))
		var acReadErr error
		for _, ac := range ds.acFiles {
			if ctx.Err() != nil {
				return false
			}
			casHex, ok, rerr := gocacheAcCasIDBatch(batch, ac.path)
			if rerr != nil {
				if errors.Is(rerr, fs.ErrNotExist) {
					continue
				}
				// Fail closed on EMFILE/EACCES/EIO: never unlink live ac/ entries
				// or drop CAS protection on I/O errors.
				acReadErr = rerr
				continue
			}
			_, casExists := ds.casPresent[casHex]
			if ok && casExists {
				protectedCas[casHex] = struct{}{}
				if !ac.inGrace {
					*globalCandidates = append(*globalCandidates, goBuildCandidate{dirIdx: dirIdx, cf: ac.cf})
				}
				continue
			}
			if ac.inGrace {
				continue
			}
			// Orphan ac/ entry whose CAS blob is missing (or malformed JSON).
			if rerr := batch.unlink(ac.path, 0); rerr == nil {
				ds.ageDeleted++
				ds.ageFreed += ac.cf.size
				ds.sz = subSat(ds.sz, ac.cf.size)
				*totalSz = subSat(*totalSz, ac.cf.size)
			} else {
				ds.ageFailed++
				ds.ageErr = rerr
			}
		}
		if acReadErr != nil {
			log.Warn("gocacheprog prune: ac/ read error — preserving CAS entries",
				"bucket", ds.bucket, "error", acReadErr)
			for _, cf := range ds.casFiles {
				ds.protectedBytes += cf.size
			}
		} else {
			for _, cf := range ds.casFiles {
				if ctx.Err() != nil {
					return false
				}
				if _, ok := protectedCas[path.Base(cf.path)]; ok {
					ds.protectedBytes += cf.size
					continue
				}
				if now.Sub(cf.modTime) > cfg.GoBuildMaxAge {
					if rerr := batch.unlink(cf.path, 0); rerr == nil {
						ds.ageDeleted++
						ds.ageFreed += cf.size
						ds.sz = subSat(ds.sz, cf.size)
						*totalSz = subSat(*totalSz, cf.size)
					} else {
						ds.ageFailed++
						ds.ageErr = rerr
					}
					continue
				}
				*globalCandidates = append(*globalCandidates, goBuildCandidate{dirIdx: dirIdx, cf: cf})
			}
		}
	}

	if ds.ageDeleted > 0 {
		p.filesDeleted.WithLabelValues(canonicalSharedCacheBucket(ds.bucket)).Add(float64(ds.ageDeleted))
		p.bytesFreed.Add(float64(ds.ageFreed))
		log.Info("age prune", "bucket", ds.bucket,
			"files", ds.ageDeleted, "freedGiB", float64(ds.ageFreed)/(1<<30))
	}
	if ds.ageFailed > 0 {
		log.Warn("age prune removals failed",
			"bucket", ds.bucket, "files", ds.ageFailed, "error", ds.ageErr)
	}
	return true
}

type goModModuleDir struct {
	path     string
	size     int64
	lastUsed time.Time
}

type goModWalkResult struct {
	totalSz       uint64
	cacheFiles    []cacheFile
	moduleDirs    []goModModuleDir
	ancestorDir   []dirBlockInfo
	activeLocks   map[string]struct{}
	atimeAdvances bool
}

func isNoAtimeRoot(root *os.Root) bool {
	if root == nil {
		return false
	}
	f, err := root.Open(".")
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &st); err != nil {
		return false
	}
	return st.Flags&unix.ST_NOATIME != 0
}

func entryLastUsedTimeMode(info os.FileInfo) (time.Time, bool) {
	mtime := info.ModTime()
	var atime, ctime time.Time
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if st.Atim.Sec > 0 || st.Atim.Nsec > 0 {
			atime = time.Unix(st.Atim.Sec, st.Atim.Nsec)
		}
		if st.Ctim.Sec > 0 || st.Ctim.Nsec > 0 {
			ctime = time.Unix(st.Ctim.Sec, st.Ctim.Nsec)
		}
	}
	return entryLastUsedTimeForFS(mtime, atime, ctime)
}

// entryLastUsedTimeForFS computes an entry's last-used timestamp: uses atime
// when it has advanced past mtime (relatime/atime or explicit touch), and
// gracefully falls back to mtime (or ctime when mtime is zero/epoch) on
// noatime filesystems where reads do not advance atime.
func entryLastUsedTimeForFS(mtime, atime, ctime time.Time) (time.Time, bool) {
	if !atime.IsZero() && atime.After(mtime) {
		return atime, true
	}
	if !mtime.IsZero() && mtime.Unix() > 0 {
		return mtime, false
	}
	if !ctime.IsZero() && ctime.Unix() > 0 {
		return ctime, false
	}
	return mtime, false
}

// isGoModModuleDirName reports whether a directory name outside `cache/`
// is an extracted GOMODCACHE module-version tree (`<pkg>@<ver>`).
func isGoModModuleDirName(name string) bool {
	at := strings.IndexByte(name, '@')
	return at > 0 && at+1 < len(name)
}

func goModLockPrefix(rel string) (string, bool) {
	if strings.HasPrefix(rel, "cache/") && strings.HasSuffix(rel, ".lock") {
		return strings.TrimSuffix(rel, ".lock"), true
	}
	return "", false
}

func isGoModActiveLockSibling(rel string, activeLocks map[string]struct{}) bool {
	if len(activeLocks) == 0 || !strings.HasPrefix(rel, "cache/") {
		return false
	}
	ext := path.Ext(rel)
	if ext == "" {
		return false
	}
	_, ok := activeLocks[strings.TrimSuffix(rel, ext)]
	return ok
}

func scanGoModModuleDir(ctx context.Context, goModRoot *os.Root, rel string) (uint64, time.Time, bool, bool) {
	subRoot, err := openSubRootNoSymlink(goModRoot, rel)
	if err != nil {
		return 0, time.Time{}, false, false
	}
	defer func() { _ = subRoot.Close() }()
	var sz uint64
	var fileLastUsed, dirLastUsed time.Time
	hasFiles := false
	atimeAdv := false
	var visited int
	_ = fs.WalkDir(subRoot.FS(), ".", func(_ string, d fs.DirEntry, werr error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
		if werr != nil || d.Type()&fs.ModeSymlink != 0 {
			return nil //nolint:nilerr // unreadable or symlinked entries are skipped, never fatal
		}
		info, ierr := d.Info()
		if ierr != nil || info.Mode()&os.ModeSymlink != 0 {
			return nil //nolint:nilerr // unreadable or symlinked entries are skipped, never fatal
		}
		sz += entryBlocks(info)
		t, adv := entryLastUsedTimeMode(info)
		if adv {
			atimeAdv = true
		}
		if !d.IsDir() && d.Type().IsRegular() {
			hasFiles = true
			if fileLastUsed.IsZero() || t.After(fileLastUsed) {
				fileLastUsed = t
			}
		} else if dirLastUsed.IsZero() || t.After(dirLastUsed) {
			dirLastUsed = t
		}
		return nil
	})
	if ctx.Err() != nil {
		return 0, time.Time{}, false, false
	}
	if hasFiles {
		return sz, fileLastUsed, atimeAdv, true
	}
	return sz, dirLastUsed, atimeAdv, true
}

func walkGoModRoot(ctx context.Context, goModRoot *os.Root, now time.Time, graceAge time.Duration, log *slog.Logger) (goModWalkResult, bool) {
	var res goModWalkResult
	var visited int
	_ = fs.WalkDir(goModRoot.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
		if err != nil {
			log.Debug("go-mod walk: unreadable entry skipped", "path", rel, "error", err)
			return nil //nolint:nilerr // unreadable entries are skipped, never fatal
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return nil //nolint:nilerr // unreadable or symlinked entries are skipped, never fatal
		}
		sz := entryBlocks(info)
		if rel != "." && d.IsDir() {
			inCache := rel == "cache" || strings.HasPrefix(rel, "cache/")
			if !inCache && isGoModModuleDirName(d.Name()) {
				if modSz, lastUsed, adv, ok := scanGoModModuleDir(ctx, goModRoot, rel); ok {
					if adv {
						res.atimeAdvances = true
					}
					res.totalSz += modSz
					res.moduleDirs = append(res.moduleDirs, goModModuleDir{
						path:     rel,
						size:     int64(modSz),
						lastUsed: lastUsed,
					})
				}
				return fs.SkipDir
			}
			res.totalSz += sz
			res.ancestorDir = append(res.ancestorDir, dirBlockInfo{path: rel, blocks: sz})
			return nil
		}
		res.totalSz += sz
		if !d.IsDir() && d.Type().IsRegular() {
			lastUsed, adv := entryLastUsedTimeMode(info)
			if adv {
				res.atimeAdvances = true
			}
			if pfx, isLock := goModLockPrefix(rel); isLock {
				if now.Sub(lastUsed) < graceAge {
					if res.activeLocks == nil {
						res.activeLocks = make(map[string]struct{})
					}
					res.activeLocks[pfx] = struct{}{}
				}
				return nil
			}
			res.cacheFiles = append(res.cacheFiles, cacheFile{
				path:    rel,
				size:    int64(sz),
				modTime: lastUsed,
			})
		}
		return nil
	})
	if ctx.Err() != nil {
		return res, false
	}
	return res, true
}

func sortGoModCacheFiles(files []cacheFile) {
	slices.SortFunc(files, func(a, b cacheFile) int {
		aZip := strings.HasSuffix(a.path, ".zip")
		bZip := strings.HasSuffix(b.path, ".zip")
		if aZip != bZip {
			if aZip {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.modTime.UnixNano(), b.modTime.UnixNano())
	})
}

// pruneGoModRoot runs bounded GC on go-mod when total usage exceeds
// GoModHighMark (default 10 GiB): Phase 1 trims oldest `cache/` artifacts
// (`.zip` archives first, skipping active `.lock` siblings and `< graceAge`);
// Phase 2 removes whole `<mod>@<ver>` directories atomically via
// removeTreeRoot ordered by max(mtime, atime), never unlinking individual
// `.go` files inside an extracted module tree.
func (p *Pruner) pruneGoModRoot(ctx context.Context, scRoot *os.Root, cfg Config, log *slog.Logger) (uint64, bool) {
	goModRoot, err := openSubRootNoSymlink(scRoot, "go-mod")
	if err != nil {
		return 0, false
	}
	defer func() { _ = goModRoot.Close() }()

	now := p.cfg.Clock.Now()
	graceAge := cfg.GoBuildGraceAge
	if graceAge <= 0 {
		graceAge = ccGoBuildGraceAge
	}
	noatime := isNoAtimeRoot(goModRoot)
	res, ok := walkGoModRoot(ctx, goModRoot, now, graceAge, log)
	if !ok {
		return 0, false
	}
	sz := res.totalSz
	if int64(sz) <= cfg.GoModHighMark {
		return sz, true
	}
	if noatime || !res.atimeAdvances {
		log.Debug("go-mod: atime unavailable or not advancing — using mtime/ctime fallback ordering",
			"noatime", noatime)
	}

	need := int64(sz) - cfg.GoModLowMark
	var acc, freed int64
	var filesDeleted, modulesDeleted, failed int
	var lastErr error
	batch := newDirFDBatch(goModRoot, goBuildBatchDirLimit)
	defer batch.close()

	sortGoModCacheFiles(res.cacheFiles)
	for _, f := range res.cacheFiles {
		if ctx.Err() != nil || acc >= need {
			break
		}
		if now.Sub(f.modTime) < graceAge || isGoModActiveLockSibling(f.path, res.activeLocks) {
			continue
		}
		acc += f.size
		uerr := batch.unlink(f.path, 0)
		if isPermErr(uerr) {
			batch.chmodDirWritable(path.Dir(f.path))
			uerr = batch.unlink(f.path, 0)
		}
		if uerr == nil {
			filesDeleted++
			freed += f.size
			p.filesDeleted.WithLabelValues("go-mod").Inc()
			p.bytesFreed.Add(float64(f.size))
		} else {
			failed++
			lastErr = uerr
		}
	}

	if acc < need && ctx.Err() == nil {
		slices.SortFunc(res.moduleDirs, func(a, b goModModuleDir) int {
			return cmp.Compare(a.lastUsed.UnixNano(), b.lastUsed.UnixNano())
		})
		for _, m := range res.moduleDirs {
			if ctx.Err() != nil || acc >= need {
				break
			}
			if now.Sub(m.lastUsed) < graceAge {
				continue
			}
			rerr := removeTreeRootCtx(ctx, goModRoot, m.path)
			if isPermErr(rerr) {
				batch.chmodDirWritable(path.Dir(m.path))
				rerr = removeTreeRootCtx(ctx, goModRoot, m.path)
			}
			if rerr == nil {
				acc += m.size
				freed += m.size
				modulesDeleted++
				p.filesDeleted.WithLabelValues("go-mod").Inc()
				p.bytesFreed.Add(float64(m.size))
			} else {
				failed++
				lastErr = rerr
			}
		}
	}

	surviving := subSat(sz, freed)
	if filesDeleted > 0 || modulesDeleted > 0 {
		freedDirs := p.unlinkEmptyDirBlocksRoot(ctx, goModRoot, "go-mod", res.ancestorDir, log)
		surviving = subSatU64(surviving, freedDirs)
		log.Info("go-mod trimmed",
			"modules", modulesDeleted,
			"files", filesDeleted,
			"beforeGiB", float64(sz)/(1<<30),
			"freedGiB", float64(freed)/(1<<30))
	}
	if failed > 0 {
		log.Warn("go-mod trim removals failed", "files", failed, "error", lastErr)
	}
	return surviving, true
}
