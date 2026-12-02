// prune.go — generic bucket mechanics: age buckets (-mtime +N -delete /
// empty-dir collapse), du-style top-level size caps, and flat/nested file
// bucket caps. Go build/mod and node-deps/mise buckets live in
// prune_gobuild.go and prune_nodedeps.go. All fs operations run relative to
// *os.Root handles pinned against symlinks.
package concoursecache

import (
	"context"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// pruneAgeBucketRoot is `find -type f -mtime +N -delete` plus the optional
// `find -mindepth 1 -type d -empty -delete` some buckets carry. Empty
// directory collapse is skipped when deleteOldFilesRoot removed 0 files.
func (p *Pruner) pruneAgeBucketRoot(ctx context.Context, scRoot *os.Root, bucket string, maxAge time.Duration, emptyDirs bool, log *slog.Logger) {
	dirRoot, err := openSubRootNoSymlink(scRoot, bucket)
	if err != nil {
		return
	}
	defer func() { _ = dirRoot.Close() }()
	deleted, dirs := p.deleteOldFilesRoot(ctx, dirRoot, bucket, maxAge, emptyDirs, log)
	if emptyDirs && deleted > 0 {
		p.unlinkEmptyDirsRoot(ctx, dirRoot, bucket, dirs, log)
	}
}

// deleteOldFiles removes regular files under dir whose mtime is older
// than maxAge (-type f -mtime +N -delete). Errors are skipped like
// the script's `|| true`; ctx cancellation stops the walk.
func (p *Pruner) deleteOldFiles(ctx context.Context, dir, bucket string, maxAge time.Duration, log *slog.Logger) {
	dirRoot, err := openDirRootNoSymlink(dir)
	if err != nil {
		return
	}
	defer func() { _ = dirRoot.Close() }()
	p.deleteOldFilesRoot(ctx, dirRoot, bucket, maxAge, false, log)
}

func (p *Pruner) deleteOldFilesRoot(ctx context.Context, dirRoot *os.Root, bucket string, maxAge time.Duration, collectDirs bool, log *slog.Logger) (int, []string) {
	now := p.cfg.Clock.Now()
	var n, failed int
	var bytes int64
	var lastErr error
	var dirs []string
	_ = fs.WalkDir(dirRoot.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			log.Debug("age prune: unreadable entry skipped",
				"bucket", bucket, "path", rel, "error", err)
			return nil // unreadable entries are skipped, never fatal
		}
		if d.IsDir() {
			if collectDirs && d.Type()&fs.ModeSymlink == 0 && rel != "." {
				dirs = append(dirs, rel)
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			log.Debug("age prune: unreadable entry skipped",
				"bucket", bucket, "path", rel, "error", err)
			return nil // unreadable entries are skipped, never fatal
		}
		if now.Sub(info.ModTime()) <= maxAge {
			return nil
		}
		if err := unlinkRootNoFollow(dirRoot, rel, 0); err == nil {
			n++
			bytes += int64(entryBlocks(info))
		} else {
			failed++
			lastErr = err
		}
		return nil
	})
	if n > 0 {
		p.filesDeleted.WithLabelValues(bucket).Add(float64(n))
		p.bytesFreed.Add(float64(bytes))
		log.Info("age prune", "bucket", bucket,
			"files", n, "freedGiB", float64(bytes)/(1<<30))
	}
	if failed > 0 {
		log.Warn("age prune removals failed",
			"bucket", bucket, "files", failed, "error", lastErr)
	}
	return n, dirs
}

// deleteEmptyDirs is `find dir -mindepth 1 -type d -empty -delete`:
// deepest dirs first (-delete implies -depth), so a chain of dirs
// that only hold empty dirs collapses to the top. dir itself is
// never removed (mindepth 1).
func (p *Pruner) deleteEmptyDirs(ctx context.Context, dir string, log *slog.Logger) {
	dirRoot, err := openDirRootNoSymlink(dir)
	if err != nil {
		return
	}
	defer func() { _ = dirRoot.Close() }()
	p.deleteEmptyDirsRoot(ctx, dirRoot, dir, log)
}

func (p *Pruner) deleteEmptyDirsRoot(ctx context.Context, dirRoot *os.Root, dirLabel string, log *slog.Logger) {
	var dirs []string
	_ = fs.WalkDir(dirRoot.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err == nil && d.IsDir() && d.Type()&fs.ModeSymlink == 0 && rel != "." {
			dirs = append(dirs, rel)
		}
		return nil
	})
	p.unlinkEmptyDirsRoot(ctx, dirRoot, dirLabel, dirs, log)
}

func (p *Pruner) unlinkEmptyDirsRoot(ctx context.Context, dirRoot *os.Root, dirLabel string, dirs []string, log *slog.Logger) {
	// WalkDir visits parents before children (pre-order), so reversed
	// collection order puts every dir after ALL its descendants —
	// the same deepest-first collapse the separator-count sort gave,
	// without materializing a second ordering.
	slices.Reverse(dirs)
	var n int
	for _, d := range dirs {
		if ctx.Err() != nil {
			break
		}
		if err := unlinkRootNoFollow(dirRoot, d, unix.AT_REMOVEDIR); err == nil {
			n++
		}
	}
	if n > 0 {
		log.Info("empty dirs pruned", "bucket", dirLabel, "dirs", n)
	}
}

// capTopLevelDirs is the `du -sk` size cap on first-level dirs: over
// high → rm -rf the oldest <key>/<cksum> dirs (sorted by mtime) until
// at least du-low has been freed. writable adds `chmod -R u+w` before
// rm (node-deps subdirs can be read-only — bun install chmod a-w).
func (p *Pruner) capTopLevelDirs(ctx context.Context, sc, bucket string, high, low int64, writable bool, log *slog.Logger) {
	scRoot, err := openDirRootNoSymlink(sc)
	if err != nil {
		return
	}
	defer func() { _ = scRoot.Close() }()
	p.capTopLevelDirsRoot(ctx, scRoot, bucket, high, low, writable, log)
}

func (p *Pruner) capTopLevelDirsRoot(ctx context.Context, scRoot *os.Root, bucket string, high, low int64, writable bool, log *slog.Logger) {
	dirRoot, err := openSubRootNoSymlink(scRoot, bucket)
	if err != nil {
		return
	}
	defer func() { _ = dirRoot.Close() }()
	p.capOpenTopLevelDirsRoot(ctx, dirRoot, bucket, high, low, writable, log)
}

func (p *Pruner) capOpenTopLevelDirsRoot(ctx context.Context, dirRoot *os.Root, bucket string, high, low int64, writable bool, log *slog.Logger) {
	// ONE walk gives the bucket du, every first-level dir's share, and
	// the oldest-first dir list — avoiding a second ReadDir+Stat pass.
	sz, perDir, topDirs := diskUsageAndTopDirsRoot(ctx, dirRoot)
	if ctx.Err() != nil || int64(sz) <= high || len(topDirs) < 2 {
		return
	}
	need := int64(sz) - low
	var freed int64
	// Preserve the newest directory so a single large active build/snapshot
	// dir never causes the cap pass to wipe the bucket empty mid-job.
	for _, d := range topDirs[:len(topDirs)-1] {
		if ctx.Err() != nil || freed >= need {
			break
		}
		dsz := int64(perDir[d.path])
		err := dirRoot.RemoveAll(d.path)
		if writable && err != nil {
			err = removeTreeRoot(dirRoot, d.path)
		}
		if err == nil {
			p.bytesFreed.Add(float64(dsz))
		} else {
			log.Warn(bucket+": rm -rf failed — cap accounting may overshoot",
				"entry", d.path, "error", err)
		}
		// freed is accumulated unconditionally — the shell did
		// `rm -rf; freed+=dsz` without checking rm's exit.
		freed += dsz
	}
	// freed is the accounted total — logging it avoids a second
	// full-tree du just for the "after" number.
	log.Info(bucket+" trimmed",
		"beforeGiB", float64(sz)/(1<<30),
		"freedGiB", float64(freed)/(1<<30))
}

// capBucketFilesRoot bounds flat/nested file buckets (e.g. turbo) by
// removing oldest regular files until total allocated blocks drop to
// <= low, then collapsing any empty directories.
func (p *Pruner) capBucketFilesRoot(ctx context.Context, scRoot *os.Root, bucket string, high, low int64, log *slog.Logger) {
	dirRoot, err := openSubRootNoSymlink(scRoot, bucket)
	if err != nil {
		return
	}
	defer func() { _ = dirRoot.Close() }()
	sz, files, dirs := diskUsageAndFilesRoot(ctx, dirRoot)
	if ctx.Err() != nil || int64(sz) <= high {
		return
	}
	sortCacheFilesByAge(files)
	need := int64(sz) - low
	var acc, freed int64
	var deleted, failed int
	var lastErr error
	for _, f := range files {
		if ctx.Err() != nil || acc >= need {
			break
		}
		acc += f.size
		if err := unlinkRootNoFollow(dirRoot, f.path, 0); err == nil {
			deleted++
			freed += f.size
			p.filesDeleted.WithLabelValues(bucket).Inc()
			p.bytesFreed.Add(float64(f.size))
		} else {
			failed++
			lastErr = err
		}
	}
	if deleted > 0 {
		p.unlinkEmptyDirsRoot(ctx, dirRoot, bucket, dirs, log)
	}
	if failed > 0 {
		log.Warn(bucket+": trim removals failed", "files", failed, "error", lastErr)
	}
	log.Info(bucket+" trimmed",
		"beforeGiB", float64(sz)/(1<<30),
		"freedGiB", float64(freed)/(1<<30))
}
