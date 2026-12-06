// prune_gobuild.go — Go build cache ("go-build" / "go-build-<tag>") and
// Go module cache ("go-mod") pruning. Split out of prune.go so each bucket
// family stays concise and under 550 LOC.
package concoursecache

import (
	"cmp"
	"context"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
)

// goBuildIndexLen is the exact record size of a Go build-cache index
// ("-a") entry — cmd/go/internal/cache writes
// "v1 <64-hex actionID> <64-hex outputID> <20-wide size> <20-wide mtime>\n"
// (entrySize = 175). Anything else is a miss to the go command too.
const goBuildIndexLen = 175

// pruneGoBuild bounds every Go build cache under shared-cache: the
// shared "go-build" bucket plus per-job siblings ("go-build-<tag>" —
// ci-tool points phase-isolated GOCACHEs at siblings like
// "go-build-lint-<job>", same layout, same hazards, previously never
// pruned). Each dir gets the same age+size-cap pass.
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
	for _, e := range entries {
		if cerr := ctx.Err(); cerr != nil {
			return
		}
		name := e.Name()
		if name != "go-build" && !strings.HasPrefix(name, "go-build-") {
			continue
		}
		// DirEntry.IsDir is type-bit only — verify via openSubRootNoSymlink
		// so neither an escaping nor an intra-root symlink is followed.
		if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		dirRoot, err := openSubRootNoSymlink(scRoot, name)
		if err != nil {
			continue
		}
		sz, ok := p.pruneGoBuildDirRoot(ctx, dirRoot, name, cfg, log)
		_ = dirRoot.Close()
		if ok && walked != nil {
			walked[name] = sz
		}
		p.reclaimSlab()
	}
}

// goBuildEntryKind classifies a cache file by suffix: "-a" action
// index entries and "-d" output files are the only records whose
// deletion can corrupt a live lookup; everything else (trim.txt,
// README, strays) prunes like an ordinary file.
func goBuildEntryKind(name string) byte {
	if strings.HasSuffix(name, "-a") {
		return 'a'
	}
	if strings.HasSuffix(name, "-d") {
		return 'd'
	}
	return 0
}

// goBuildBatchDirLimit holds "." plus all 256 hex shards ("00".."ff") open
// during a single go-build prune pass so repeated openat/unlinkat calls avoid
// re-walking dirRoot per file.
const goBuildBatchDirLimit = 260

// goBuildReferencedOutputBatch parses a "-a" index record opened with
// O_RDONLY|O_NOFOLLOW|O_NONBLOCK + Fstat S_IFREG check via batch,
// and returns the root-relative "-d" output path it references.
// ok=false for symlinks, FIFOs, directories, or malformed records.
func goBuildReferencedOutputBatch(batch *dirFDBatch, indexRel string) (string, bool) {
	var dpath string
	var ok bool
	if err := batch.openNoFollowFile(indexRel, func(fd int, st *unix.Stat_t) error {
		dpath, ok = parseGoBuildIndexFD(fd, st)
		return nil
	}); err != nil {
		return "", false
	}
	return dpath, ok
}

func parseGoBuildIndexFD(fd int, st *unix.Stat_t) (string, bool) {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", false
	}
	defer hostexec.DropPageCacheFD(fd)
	var buf [goBuildIndexLen + 1]byte
	n := 0
	for n < len(buf) {
		r, rerr := unix.Read(fd, buf[n:])
		if r > 0 {
			n += r
			continue
		}
		if rerr == unix.EINTR {
			continue
		}
		if rerr != nil {
			return "", false
		}
		break
	}
	if n != goBuildIndexLen {
		return "", false
	}
	rec := buf[:goBuildIndexLen]
	if rec[0] != 'v' || rec[1] != '1' || rec[2] != ' ' ||
		rec[67] != ' ' || rec[132] != ' ' || rec[153] != ' ' ||
		rec[174] != '\n' {
		return "", false
	}
	oid := rec[68:132]
	for _, c := range oid {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", false
		}
	}
	return path.Join(string(oid[0:2]), string(oid)+"-d"), true
}

// pruneGoBuildDirRoot runs one pass over a single Go build cache dir:
// files older than GoBuildMaxAge are deleted while surviving entries
// accumulate block disk usage (including directories) and size-trim
// candidates; then if total usage exceeds GoBuildHighMark, oldest
// files are trimmed until <= GoBuildLowMark. Returns surviving
// allocated block bytes and ok=true when the walk finished uncancelled.
func (p *Pruner) pruneGoBuildDirRoot(ctx context.Context, dirRoot *os.Root, bucket string, cfg Config, log *slog.Logger) (uint64, bool) {
	now := p.cfg.Clock.Now()
	batch := newDirFDBatch(dirRoot, goBuildBatchDirLimit)
	defer batch.close()

	var ageDeleted, ageFailed int
	var ageFreed int64
	var ageErr error
	var sz uint64
	var graceBytes int64
	var hasExpiredData bool
	var candidates []cacheFile
	var dataFiles []cacheFile // "-d" outputs — deferred until index refs are known
	var indexFiles []string   // "-a" indexes that survived the age prune

	_ = fs.WalkDir(dirRoot.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			log.Debug("go-build prune: unreadable entry skipped",
				"path", rel, "error", err)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			log.Debug("go-build prune: unreadable entry skipped",
				"path", rel, "error", err)
			return nil
		}
		blocks := entryBlocks(info)
		if !d.IsDir() && d.Type().IsRegular() {
			if now.Sub(info.ModTime()) < ccGoBuildGraceAge {
				if goBuildEntryKind(d.Name()) == 'a' {
					indexFiles = append(indexFiles, rel)
				}
				graceBytes += int64(blocks)
				sz += blocks
				return nil
			}
			cf := cacheFile{path: rel, size: int64(blocks), modTime: info.ModTime()}
			switch goBuildEntryKind(d.Name()) {
			case 'a':
				// Index entries prune like any other file — but only
				// survivors may shield their "-d" outputs this pass.
				if now.Sub(info.ModTime()) > cfg.GoBuildMaxAge {
					if rerr := batch.unlink(rel, 0); rerr == nil {
						ageDeleted++
						ageFreed += int64(blocks)
						return nil
					} else {
						ageFailed++
						ageErr = rerr
					}
				}
				indexFiles = append(indexFiles, rel)
				candidates = append(candidates, cf)
			case 'd':
				if now.Sub(info.ModTime()) > cfg.GoBuildMaxAge {
					hasExpiredData = true
				}
				// Defer: protection depends on surviving index
				// entries, known only after the walk + parse.
				dataFiles = append(dataFiles, cf)
			default:
				if now.Sub(info.ModTime()) > cfg.GoBuildMaxAge {
					if rerr := batch.unlink(rel, 0); rerr == nil {
						ageDeleted++
						ageFreed += int64(blocks)
						return nil
					} else {
						ageFailed++
						ageErr = rerr
					}
				}
				candidates = append(candidates, cf)
			}
		}
		sz += blocks
		return nil
	})

	if ctx.Err() != nil {
		return 0, false
	}
	// Fast path: when no "-d" output exceeds GoBuildMaxAge AND total
	// usage is within GoBuildHighMark, no "-d" entry can be age-pruned
	// or size-trimmed this pass, so skip reading all "-a" index files
	// (avoids pulling thousands of small files into page cache).
	if !hasExpiredData && int64(sz) <= cfg.GoBuildHighMark {
		if ageDeleted > 0 {
			p.filesDeleted.WithLabelValues(bucket).Add(float64(ageDeleted))
			p.bytesFreed.Add(float64(ageFreed))
			log.Info("age prune", "bucket", bucket,
				"files", ageDeleted, "freedGiB", float64(ageFreed)/(1<<30))
		}
		if ageFailed > 0 {
			log.Warn("age prune removals failed",
				"bucket", bucket, "files", ageFailed, "error", ageErr)
		}
		return sz, true
	}

	// Parse surviving index entries -> the set of "-d" outputs still
	// referenced. Only "-a" files that survived the inline age prune
	// protect: a doomed index is already gone, so its outputs are
	// orphans this same pass.
	protected := make(map[string]struct{}, len(indexFiles))
	for _, ip := range indexFiles {
		if cerr := ctx.Err(); cerr != nil {
			return 0, false
		}
		if dpath, ok := goBuildReferencedOutputBatch(batch, ip); ok {
			protected[dpath] = struct{}{}
		}
	}

	var protectedBytes, lateAgeFreed int64
	for _, df := range dataFiles {
		if cerr := ctx.Err(); cerr != nil {
			return 0, false
		}
		if _, ok := protected[df.path]; ok {
			protectedBytes += df.size
			continue
		}
		if now.Sub(df.modTime) > cfg.GoBuildMaxAge {
			if rerr := batch.unlink(df.path, 0); rerr == nil {
				ageDeleted++
				ageFreed += df.size
				lateAgeFreed += df.size
			} else {
				ageFailed++
				ageErr = rerr
			}
			continue
		}
		candidates = append(candidates, df)
	}

	if ageDeleted > 0 {
		p.filesDeleted.WithLabelValues(bucket).Add(float64(ageDeleted))
		p.bytesFreed.Add(float64(ageFreed))
		log.Info("age prune", "bucket", bucket,
			"files", ageDeleted, "freedGiB", float64(ageFreed)/(1<<30))
	}
	if ageFailed > 0 {
		log.Warn("age prune removals failed",
			"bucket", bucket, "files", ageFailed, "error", ageErr)
	}
	if ctx.Err() != nil {
		return 0, false
	}
	if lateAgeFreed >= int64(sz) {
		sz = 0
	} else if lateAgeFreed > 0 {
		sz -= uint64(lateAgeFreed)
	}
	if int64(sz) <= cfg.GoBuildHighMark {
		return sz, true
	}
	slices.SortFunc(candidates, func(a, b cacheFile) int {
		return cmp.Compare(a.modTime.UnixNano(), b.modTime.UnixNano())
	})
	need := int64(sz) - cfg.GoBuildLowMark
	var acc int64
	var freed int64
	var failed int
	var lastErr error
	for _, f := range candidates {
		if ctx.Err() != nil || acc >= need {
			break
		}
		// Selected on allocated blocks (entryBlocks) in the same du-style
		// units as the high/low marks and the `sz` above — removal
		// failure does not re-run.
		acc += f.size
		if err := batch.unlink(f.path, 0); err == nil {
			freed += f.size
			p.filesDeleted.WithLabelValues(bucket).Inc()
			p.bytesFreed.Add(float64(f.size))
		} else {
			failed++
			lastErr = err
		}
	}
	if failed > 0 {
		log.Warn("go-build trim removals failed",
			"files", failed, "error", lastErr)
	}
	if acc < need && protectedBytes+graceBytes > 0 {
		log.Warn("go-build size cap unsatisfiable — referenced outputs and in-flight entries retained",
			"bucket", bucket,
			"protectedGiB", float64(protectedBytes)/(1<<30),
			"graceGiB", float64(graceBytes)/(1<<30))
	}
	// freed is the successful-remove total — logging it avoids a
	// second full-tree du just for the "after" number.
	log.Info("go-build trimmed",
		"bucket", bucket,
		"beforeGiB", float64(sz)/(1<<30),
		"freedGiB", float64(freed)/(1<<30))
	if uint64(freed) >= sz {
		return 0, true
	}
	return sz - uint64(freed), true
}

// pruneGoModRoot runs bounded GC on go-mod when total usage exceeds
// GoModHighMark (default 10 GiB), unlinking oldest files (older than
// ccGoBuildGraceAge so active downloads stay safe) until GoModLowMark
// is satisfied. Handles read-only GOMODCACHE directories via u+w.
func (p *Pruner) pruneGoModRoot(ctx context.Context, scRoot *os.Root, cfg Config, log *slog.Logger) (uint64, bool) {
	goModRoot, err := openSubRootNoSymlink(scRoot, "go-mod")
	if err != nil {
		return 0, false
	}
	defer func() { _ = goModRoot.Close() }()
	sz, files, dirs := diskUsageAndFilesRoot(ctx, goModRoot)
	if ctx.Err() != nil {
		return 0, false
	}
	if int64(sz) <= cfg.GoModHighMark {
		return sz, true
	}
	sortCacheFilesByAge(files)
	now := p.cfg.Clock.Now()
	need := int64(sz) - cfg.GoModLowMark
	var acc, freed int64
	var deleted, failed int
	var lastErr error
	batch := newDirFDBatch(goModRoot, 128)
	defer batch.close()
	for _, f := range files {
		if ctx.Err() != nil || acc >= need {
			break
		}
		if now.Sub(f.modTime) < ccGoBuildGraceAge {
			continue
		}
		acc += f.size
		err := batch.unlink(f.path, 0)
		if isPermErr(err) {
			batch.chmodDirWritable(path.Dir(f.path))
			err = batch.unlink(f.path, 0)
		}
		if err == nil {
			deleted++
			freed += f.size
			p.filesDeleted.WithLabelValues("go-mod").Inc()
			p.bytesFreed.Add(float64(f.size))
		} else {
			failed++
			lastErr = err
		}
	}
	surviving := sz - uint64(freed)
	if deleted > 0 {
		surviving -= p.unlinkEmptyDirBlocksRoot(ctx, goModRoot, "go-mod", dirs, log)
		log.Info("go-mod trimmed",
			"files", deleted,
			"beforeGiB", float64(sz)/(1<<30),
			"freedGiB", float64(freed)/(1<<30))
	}
	if failed > 0 {
		log.Warn("go-mod trim removals failed", "files", failed, "error", lastErr)
	}
	return surviving, true
}
