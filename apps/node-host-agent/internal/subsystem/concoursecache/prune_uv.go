// prune_uv.go — atomic archive-v0 pruning for <shared-cache>/uv and
// <shared-cache>/pr/uv (UV_CACHE_DIR).
//
// uv unpacks wheels into archive-v0/<hash>/ and hardlinks individual files out
// into project virtualenvs; wheels-v8/ holds metadata and symlinks into
// archive-v0/<hash>/. File-by-file -mtime pruning inside archive-v0/<hash>/
// leaves partially gutted package directories that uv still treats as present
// (e.g. missing modules during mypy/pytest). Under pruneUVRoot, each
// archive-v0/<hash>/ directory is evaluated by its newest entry mtime and
// hardlink refcount (nlink > 1) and removed only as a whole tree.
package concoursecache

import (
	"context"
	"io/fs"
	"log/slog"
	"os"
	"time"
)

func isUVControlFile(name string) bool {
	return name == ".gitignore" || name == ".lock" || name == "CACHEDIR.TAG"
}

func (p *Pruner) pruneUVRoot(ctx context.Context, scRoot *os.Root, cfg Config, trackSize bool, log *slog.Logger) (uint64, bool) {
	uvRoot, err := openSubRootNoSymlink(scRoot, "uv")
	if err != nil {
		return 0, false
	}
	defer func() { _ = uvRoot.Close() }()

	entries, err := fs.ReadDir(uvRoot.FS(), ".")
	if err != nil {
		log.Warn("uv: cannot list dir — skipped", "bucket", "uv", "error", err)
		if trackSize {
			if fi, serr := uvRoot.Stat("."); serr == nil {
				return entryBlocks(fi), true
			}
		}
		return 0, false
	}

	now := p.cfg.Clock.Now()
	var surviving uint64
	if trackSize {
		if fi, serr := uvRoot.Stat("."); serr == nil {
			surviving += entryBlocks(fi)
		}
	}

	var deletedFiles, failedFiles int
	var freedFileBytes int64
	var lastFileErr error
	var visited int

	for _, e := range entries {
		if ctx.Err() != nil {
			return 0, false
		}
		heartbeatTick(ctx, &visited)
		name := e.Name()
		if e.Type()&fs.ModeSymlink != 0 {
			if trackSize {
				if info, ierr := e.Info(); ierr == nil {
					surviving += entryBlocks(info)
				}
			}
			continue
		}
		if e.IsDir() {
			subRoot, serr := openSubRootNoSymlink(uvRoot, name)
			if serr != nil {
				continue
			}
			if name == "archive-v0" {
				surviving += p.pruneUVArchiveRoot(ctx, subRoot, cfg.ToolMaxAge, now, trackSize, log)
			} else {
				surviving += p.pruneOpenAgeBucketRoot(ctx, subRoot, "uv", cfg.ToolMaxAge, true, trackSize, log)
				// Collapse the subdir itself when empty (matches pruneAgeBucketRoot emptyDirs=true).
				if subEntries, rerr := fs.ReadDir(subRoot.FS(), "."); rerr == nil && len(subEntries) == 0 {
					var dirBlocks uint64
					if trackSize {
						if fi, fiErr := subRoot.Stat("."); fiErr == nil {
							dirBlocks = entryBlocks(fi)
						}
					}
					_ = subRoot.Close()
					if removeErr := uvRoot.Remove(name); removeErr == nil && trackSize {
						surviving = subSat(surviving, int64(dirBlocks))
					}
					continue
				}
			}
			_ = subRoot.Close()
			continue
		}

		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		blocks := entryBlocks(info)
		if !info.Mode().IsRegular() || isUVControlFile(name) || now.Sub(info.ModTime()) <= cfg.ToolMaxAge {
			if trackSize {
				surviving += blocks
			}
			continue
		}
		if uerr := unlinkRootNoFollow(uvRoot, name, 0); uerr == nil {
			deletedFiles++
			freedFileBytes += int64(blocks)
		} else {
			failedFiles++
			lastFileErr = uerr
			if trackSize {
				surviving += blocks
			}
		}
	}

	p.recordAgePrune("uv", deletedFiles, failedFiles, freedFileBytes, lastFileErr, log)
	return surviving, true
}

// pruneUVArchiveRoot prunes uv/archive-v0/<hash>/ entries atomically as whole
// directories. Any package with a regular file newer than maxAge or with
// nlink > 1 (hard-linked into a live virtualenv) is retained completely.
func (p *Pruner) pruneUVArchiveRoot(ctx context.Context, archiveRoot *os.Root, maxAge time.Duration, now time.Time, trackSize bool, log *slog.Logger) uint64 {
	var surviving uint64
	if trackSize {
		if fi, serr := archiveRoot.Stat("."); serr == nil {
			surviving += entryBlocks(fi)
		}
	}
	entries, err := fs.ReadDir(archiveRoot.FS(), ".")
	if err != nil {
		return surviving
	}

	var removed int
	var freed uint64
	var visited int
	for _, e := range entries {
		if ctx.Err() != nil {
			return surviving
		}
		heartbeatTick(ctx, &visited)
		name := e.Name()
		if e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil || !info.IsDir() {
			if trackSize && ierr == nil {
				surviving += entryBlocks(info)
			}
			continue
		}
		sub, serr := openSubRootNoSymlink(archiveRoot, name)
		if serr != nil {
			continue
		}
		blocks, newest, inUse := bunPkgUsageRoot(ctx, sub, info.ModTime())
		_ = sub.Close()
		if ctx.Err() != nil {
			return surviving
		}
		if inUse || now.Sub(newest) <= maxAge {
			if trackSize {
				surviving += blocks
			}
			continue
		}
		if rerr := removeTreeRootCtx(ctx, archiveRoot, name); rerr == nil {
			removed++
			freed += blocks
			p.filesDeleted.WithLabelValues("uv").Inc()
			p.bytesFreed.Add(float64(blocks))
		} else {
			log.Warn("uv: archive dir removal failed", "entry", name, "error", rerr)
			if trackSize {
				surviving += blocks
			}
		}
	}
	if removed > 0 {
		log.Info("uv: aged archive dirs removed", "dirs", removed, "freedGiB", float64(freed)/(1<<30))
	}
	return surviving
}
