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
		if ctx.Err() != nil {
			return
		}
		batch := newDirFDBatch(ds.root, goBuildBatchDirLimit)
		cycle.Heartbeat(ctx)
		// Standard -a/-d ref-aware pruning: fast-path skips reading -a
		// when this dir has no expired -d AND aggregate size is within cap.
		if (ds.hasExpiredData || overAggregateCap) && len(ds.dataFiles) > 0 {
			protected := make(map[string]struct{}, len(ds.indexFiles))
			var indexReadErr error
			for _, ip := range ds.indexFiles {
				if ctx.Err() != nil {
					batch.close()
					return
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
						batch.close()
						return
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
							totalSz = subSat(totalSz, df.size)
						} else {
							ds.ageFailed++
							ds.ageErr = rerr
						}
						continue
					}
					globalCandidates = append(globalCandidates, goBuildCandidate{dirIdx: dirIdx, cf: df})
				}
			}
		}

		// gocacheprog L1 ref-aware pruning (ac/ <-> cas/).
		if len(ds.acFiles) > 0 || (len(ds.casFiles) > 0 && (ds.hasExpiredData || overAggregateCap)) {
			protectedCas := make(map[string]struct{}, len(ds.acFiles))
			var acReadErr error
			for _, ac := range ds.acFiles {
				if ctx.Err() != nil {
					batch.close()
					return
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
						globalCandidates = append(globalCandidates, goBuildCandidate{dirIdx: dirIdx, cf: ac.cf})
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
					totalSz = subSat(totalSz, ac.cf.size)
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
						batch.close()
						return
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
							totalSz = subSat(totalSz, cf.size)
						} else {
							ds.ageFailed++
							ds.ageErr = rerr
						}
						continue
					}
					globalCandidates = append(globalCandidates, goBuildCandidate{dirIdx: dirIdx, cf: cf})
				}
			}
		}
		batch.close()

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
	batch := newDirFDBatch(goModRoot, goBuildBatchDirLimit)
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
	surviving := subSat(sz, freed)
	if deleted > 0 {
		surviving = subSatU64(surviving, p.unlinkEmptyDirBlocksRoot(ctx, goModRoot, "go-mod", dirs, log))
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
