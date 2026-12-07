// prune_gobuild.go — Go build cache ("go-build" / "go-build-<tag>") and
// Go module cache ("go-mod") pruning. Split out of prune.go so each bucket
// family stays concise and under 550 LOC.
package concoursecache

import (
	"cmp"
	"context"
	"encoding/json"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
)

// goBuildIndexLen is the exact record size of a Go build-cache index
// ("-a") entry — cmd/go/internal/cache writes
// "v1 <64-hex actionID> <64-hex outputID> <20-wide size> <20-wide mtime>\n"
// (entrySize = 175). Anything else is a miss to the go command too.
const goBuildIndexLen = 175

// gocacheMaxAcBytes bounds gocacheprog L1 ac/<hex> JSON metadata reads
// (matches max_ac_bytes in ci-tool's gocacheprog_get_pool.zig).
const gocacheMaxAcBytes = 64 * 1024

const (
	goBuildKindPlain uint8 = iota
	goBuildKindIndex       // standard go-build *-a
	goBuildKindData        // standard go-build *-d
	goBuildKindAC          // gocacheprog L1 ac/<hex> or ac/<xx>/<hex>
	goBuildKindCAS         // gocacheprog L1 cas/<hex> or cas/<xx>/<hex>
)

// goBuildBatchDirLimit holds "." plus all 256 hex shards ("00".."ff") open
// during a single go-build prune pass so repeated openat/unlinkat calls avoid
// re-walking dirRoot per file.
const goBuildBatchDirLimit = 260

type gocacheAcEntry struct {
	path    string
	cf      cacheFile
	inGrace bool
}

type goBuildDirState struct {
	bucket         string
	root           *os.Root
	batch          *dirFDBatch
	sz             uint64
	graceBytes     int64
	protectedBytes int64
	hasExpiredData bool
	dataFiles      []cacheFile
	indexFiles     []string
	acFiles        []gocacheAcEntry
	casFiles       []cacheFile
	casPresent     map[string]struct{}
	ageDeleted     int
	ageFailed      int
	ageFreed       int64
	ageErr         error
}

type goBuildCandidate struct {
	dirIdx int
	cf     cacheFile
}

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

func isValidLowerHex(s string) bool {
	if len(s) < 2 || len(s) > 128 || len(s)%2 != 0 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func classifyGoBuildRel(rel, name string) uint8 {
	if strings.HasPrefix(rel, "ac/") {
		if isGocacheShardedOrFlat("ac", rel, name) {
			return goBuildKindAC
		}
		return goBuildKindPlain
	}
	if strings.HasPrefix(rel, "cas/") {
		if isGocacheShardedOrFlat("cas", rel, name) {
			return goBuildKindCAS
		}
		return goBuildKindPlain
	}
	if strings.HasSuffix(name, "-a") {
		return goBuildKindIndex
	}
	if strings.HasSuffix(name, "-d") {
		return goBuildKindData
	}
	return goBuildKindPlain
}

func isGocacheShardedOrFlat(prefix, rel, base string) bool {
	if !isValidLowerHex(base) {
		return false
	}
	rest, ok := strings.CutPrefix(rel, prefix+"/")
	if !ok {
		return false
	}
	// Flat: <prefix>/<hex>
	if rest == base {
		return true
	}
	// 2-hex sharded: <prefix>/<xx>/<hex>
	shard, tail, hasSlash := strings.Cut(rest, "/")
	return hasSlash && tail == base && len(shard) == 2 && shard == base[:2]
}

// goBuildReferencedOutputBatch parses a "-a" index record opened with
// O_RDONLY|O_NOFOLLOW|O_NONBLOCK + Fstat S_IFREG check via batch,
// and returns the root-relative "-d" output path it references.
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

func readBoundedFD(fd int, maxBytes int) ([]byte, bool) {
	buf := make([]byte, 0, min(maxBytes, 512))
	var tmp [4096]byte
	for len(buf) <= maxBytes {
		r, rerr := unix.Read(fd, tmp[:])
		if r > 0 {
			buf = append(buf, tmp[:r]...)
			if len(buf) > maxBytes {
				return nil, false
			}
			continue
		}
		if rerr == unix.EINTR {
			continue
		}
		if rerr != nil {
			return nil, false
		}
		break
	}
	return buf, true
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

func gocacheAcCasIDBatch(batch *dirFDBatch, acRel string) (string, bool) {
	var casHex string
	var ok bool
	if err := batch.openNoFollowFile(acRel, func(fd int, st *unix.Stat_t) error {
		casHex, ok = parseGocacheAcCasIDFD(fd, st)
		return nil
	}); err != nil {
		return "", false
	}
	return casHex, ok
}

func parseGocacheAcCasIDFD(fd int, st *unix.Stat_t) (string, bool) {
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", false
	}
	defer hostexec.DropPageCacheFD(fd)
	raw, ok := readBoundedFD(fd, gocacheMaxAcBytes)
	if !ok || len(raw) == 0 {
		return "", false
	}
	var meta struct {
		OutputID string `json:"output_id"`
		CasID    string `json:"cas_id"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return "", false
	}
	id := meta.CasID
	if id == "" {
		id = meta.OutputID
	}
	if !isValidLowerHex(id) {
		return "", false
	}
	return id, true
}

func (p *Pruner) walkGoBuildDir(ctx context.Context, dirRoot *os.Root, bucket string, cfg Config, now time.Time, globalCandidates *[]goBuildCandidate, dirIdx int, log *slog.Logger) (*goBuildDirState, bool) {
	ds := &goBuildDirState{
		bucket: bucket,
		root:   dirRoot,
		batch:  newDirFDBatch(dirRoot, goBuildBatchDirLimit),
	}

	graceAge := cfg.GoBuildGraceAge
	if graceAge <= 0 {
		graceAge = ccGoBuildGraceAge
	}
	var visited int
	_ = fs.WalkDir(dirRoot.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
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
			kind := classifyGoBuildRel(rel, d.Name())
			if now.Sub(info.ModTime()) < graceAge {
				switch kind {
				case goBuildKindIndex:
					ds.indexFiles = append(ds.indexFiles, rel)
				case goBuildKindAC:
					ds.acFiles = append(ds.acFiles, gocacheAcEntry{path: rel, inGrace: true})
				case goBuildKindCAS:
					if ds.casPresent == nil {
						ds.casPresent = make(map[string]struct{})
					}
					ds.casPresent[d.Name()] = struct{}{}
				}
				ds.graceBytes += int64(blocks)
				ds.sz += blocks
				return nil
			}

			cf := cacheFile{path: rel, size: int64(blocks), modTime: info.ModTime()}
			switch kind {
			case goBuildKindIndex:
				if now.Sub(info.ModTime()) > cfg.GoBuildMaxAge {
					if rerr := ds.batch.unlink(rel, 0); rerr == nil {
						ds.ageDeleted++
						ds.ageFreed += int64(blocks)
						return nil
					} else {
						ds.ageFailed++
						ds.ageErr = rerr
					}
				}
				ds.indexFiles = append(ds.indexFiles, rel)
				*globalCandidates = append(*globalCandidates, goBuildCandidate{dirIdx: dirIdx, cf: cf})
			case goBuildKindData:
				if now.Sub(info.ModTime()) > cfg.GoBuildMaxAge {
					ds.hasExpiredData = true
				}
				ds.dataFiles = append(ds.dataFiles, cf)
			case goBuildKindAC:
				if now.Sub(info.ModTime()) > cfg.GoBuildMaxAge {
					if rerr := ds.batch.unlink(rel, 0); rerr == nil {
						ds.ageDeleted++
						ds.ageFreed += int64(blocks)
						return nil
					} else {
						ds.ageFailed++
						ds.ageErr = rerr
					}
				}
				ds.acFiles = append(ds.acFiles, gocacheAcEntry{path: rel, cf: cf, inGrace: false})
			case goBuildKindCAS:
				if ds.casPresent == nil {
					ds.casPresent = make(map[string]struct{})
				}
				ds.casPresent[d.Name()] = struct{}{}
				if now.Sub(info.ModTime()) > cfg.GoBuildMaxAge {
					ds.hasExpiredData = true
				}
				ds.casFiles = append(ds.casFiles, cf)
			default:
				if now.Sub(info.ModTime()) > cfg.GoBuildMaxAge {
					if rerr := ds.batch.unlink(rel, 0); rerr == nil {
						ds.ageDeleted++
						ds.ageFreed += int64(blocks)
						return nil
					} else {
						ds.ageFailed++
						ds.ageErr = rerr
					}
				}
				*globalCandidates = append(*globalCandidates, goBuildCandidate{dirIdx: dirIdx, cf: cf})
			}
		}
		ds.sz += blocks
		return nil
	})

	if ctx.Err() != nil {
		return ds, false
	}
	return ds, true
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
			if ds.batch != nil {
				ds.batch.close()
			}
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
		if ctx.Err() != nil {
			return
		}
		cycle.Heartbeat(ctx)
		// Standard -a/-d ref-aware pruning: fast-path skips reading -a
		// when this dir has no expired -d AND aggregate size is within cap.
		if (ds.hasExpiredData || overAggregateCap) && len(ds.dataFiles) > 0 {
			protected := make(map[string]struct{}, len(ds.indexFiles))
			for _, ip := range ds.indexFiles {
				if ctx.Err() != nil {
					return
				}
				if dpath, ok := goBuildReferencedOutputBatch(ds.batch, ip); ok {
					protected[dpath] = struct{}{}
				}
			}
			for _, df := range ds.dataFiles {
				if ctx.Err() != nil {
					return
				}
				if _, ok := protected[df.path]; ok {
					ds.protectedBytes += df.size
					continue
				}
				if now.Sub(df.modTime) > cfg.GoBuildMaxAge {
					if rerr := ds.batch.unlink(df.path, 0); rerr == nil {
						ds.ageDeleted++
						ds.ageFreed += df.size
						ds.sz -= min(ds.sz, uint64(df.size))
						totalSz -= min(totalSz, uint64(df.size))
					} else {
						ds.ageFailed++
						ds.ageErr = rerr
					}
					continue
				}
				globalCandidates = append(globalCandidates, goBuildCandidate{dirIdx: dirIdx, cf: df})
			}
		}

		// gocacheprog L1 ref-aware pruning (ac/ <-> cas/).
		if len(ds.acFiles) > 0 || (len(ds.casFiles) > 0 && (ds.hasExpiredData || overAggregateCap)) {
			protectedCas := make(map[string]struct{}, len(ds.acFiles))
			for _, ac := range ds.acFiles {
				if ctx.Err() != nil {
					return
				}
				casHex, ok := gocacheAcCasIDBatch(ds.batch, ac.path)
				_, casExists := ds.casPresent[casHex]
				if ok && casExists {
					protectedCas[casHex] = struct{}{}
					if !ac.inGrace {
						globalCandidates = append(globalCandidates, goBuildCandidate{dirIdx: dirIdx, cf: ac.cf})
					}
					continue
				}
				if ac.inGrace {
					continue
				}
				// Orphan ac/ entry whose CAS blob is missing (or malformed JSON).
				if rerr := ds.batch.unlink(ac.path, 0); rerr == nil {
					ds.ageDeleted++
					ds.ageFreed += ac.cf.size
					ds.sz -= min(ds.sz, uint64(ac.cf.size))
					totalSz -= min(totalSz, uint64(ac.cf.size))
				} else {
					ds.ageFailed++
					ds.ageErr = rerr
				}
			}
			for _, cf := range ds.casFiles {
				if ctx.Err() != nil {
					return
				}
				if _, ok := protectedCas[path.Base(cf.path)]; ok {
					ds.protectedBytes += cf.size
					continue
				}
				if now.Sub(cf.modTime) > cfg.GoBuildMaxAge {
					if rerr := ds.batch.unlink(cf.path, 0); rerr == nil {
						ds.ageDeleted++
						ds.ageFreed += cf.size
						ds.sz -= min(ds.sz, uint64(cf.size))
						totalSz -= min(totalSz, uint64(cf.size))
					} else {
						ds.ageFailed++
						ds.ageErr = rerr
					}
					continue
				}
				globalCandidates = append(globalCandidates, goBuildCandidate{dirIdx: dirIdx, cf: cf})
			}
		}

		if ds.ageDeleted > 0 {
			p.filesDeleted.WithLabelValues(ds.bucket).Add(float64(ds.ageDeleted))
			p.bytesFreed.Add(float64(ds.ageFreed))
			log.Info("age prune", "bucket", ds.bucket,
				"files", ds.ageDeleted, "freedGiB", float64(ds.ageFreed)/(1<<30))
		}
		if ds.ageFailed > 0 {
			log.Warn("age prune removals failed",
				"bucket", ds.bucket, "files", ds.ageFailed, "error", ds.ageErr)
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
		var trimmed int
		for _, cand := range globalCandidates {
			if ctx.Err() != nil || acc >= need {
				break
			}
			heartbeatTick(ctx, &trimmed)
			ds := dirs[cand.dirIdx]
			acc += cand.cf.size
			if err := ds.batch.unlink(cand.cf.path, 0); err == nil {
				freed += cand.cf.size
				ds.sz -= min(ds.sz, uint64(cand.cf.size))
				p.filesDeleted.WithLabelValues(ds.bucket).Inc()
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
	graceAge := cfg.GoBuildGraceAge
	if graceAge <= 0 {
		graceAge = ccGoBuildGraceAge
	}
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
		if now.Sub(f.modTime) < graceAge {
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
