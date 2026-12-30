// prune.go — generic bucket mechanics: age buckets (-mtime +N -delete /
// empty-dir collapse), du-style top-level size caps, and flat/nested file
// bucket caps. Go build/mod and node-deps/mise buckets live in
// prune_gobuild.go and prune_nodedeps.go. All fs operations run relative to
// *os.Root handles pinned against symlinks.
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
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
)

func (p *Pruner) recordAgePrune(bucket string, n, failed int, bytes int64, lastErr error, log *slog.Logger) {
	if n > 0 {
		p.filesDeleted.WithLabelValues(canonicalFilesDeletedBucket(bucket)).Add(float64(n))
		p.bytesFreed.Add(float64(bytes))
		log.Info("age prune", "bucket", bucket,
			"files", n, "freedGiB", float64(bytes)/(1<<30))
	}
	if failed > 0 {
		log.Warn("age prune removals failed",
			"bucket", bucket, "files", failed, "error", lastErr)
	}
}

// pruneAgeBucketRoot is `find -type f -mtime +N -delete` plus the optional
// `find -mindepth 1 -type d -empty -delete` some buckets carry. Empty
// directory collapse is skipped when deleteOldFilesRoot removed 0 files.
// When trackSize is true it returns surviving allocated block bytes.
func (p *Pruner) pruneAgeBucketRoot(ctx context.Context, scRoot *os.Root, bucket string, maxAge time.Duration, emptyDirs, trackSize bool, log *slog.Logger) (uint64, bool) {
	dirRoot, err := openSubRootNoSymlink(scRoot, bucket)
	if err != nil {
		return 0, false
	}
	defer func() { _ = dirRoot.Close() }()
	return p.pruneOpenAgeBucketRoot(ctx, dirRoot, bucket, maxAge, emptyDirs, trackSize, log), true
}

func (p *Pruner) pruneOpenAgeBucketRoot(ctx context.Context, dirRoot *os.Root, bucket string, maxAge time.Duration, emptyDirs, trackSize bool, log *slog.Logger) uint64 {
	deleted, dirs, surviving := p.deleteOldFilesRoot(ctx, dirRoot, bucket, maxAge, emptyDirs, trackSize, log)
	if emptyDirs && deleted > 0 {
		freedDirs := p.unlinkEmptyDirBlocksRoot(ctx, dirRoot, bucket, dirs, log)
		if trackSize {
			surviving -= freedDirs
		}
	}
	return surviving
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
	p.deleteOldFilesRoot(ctx, dirRoot, bucket, maxAge, false, false, log)
}

func (p *Pruner) deleteOldFilesRoot(ctx context.Context, dirRoot *os.Root, bucket string, maxAge time.Duration, collectDirs, trackSize bool, log *slog.Logger) (int, []dirBlockInfo, uint64) {
	now := p.cfg.Clock.Now()
	var n, failed int
	var bytes int64
	var surviving uint64
	var lastErr error
	var dirs []dirBlockInfo
	var visited int
	_ = fs.WalkDir(dirRoot.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
		if err != nil {
			log.Debug("age prune: unreadable entry skipped",
				"bucket", bucket, "path", rel, "error", err)
			return nil // unreadable entries are skipped, never fatal
		}
		if d.IsDir() {
			var blocks uint64
			if trackSize {
				if info, ierr := d.Info(); ierr == nil {
					blocks = entryBlocks(info)
					surviving += blocks
				}
			}
			if collectDirs && d.Type()&fs.ModeSymlink == 0 && rel != "." {
				dirs = append(dirs, dirBlockInfo{path: rel, blocks: blocks})
			}
			return nil
		}
		if !d.Type().IsRegular() {
			if trackSize {
				if info, ierr := d.Info(); ierr == nil {
					surviving += entryBlocks(info)
				}
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			log.Debug("age prune: unreadable entry skipped",
				"bucket", bucket, "path", rel, "error", err)
			return nil // unreadable entries are skipped, never fatal
		}
		blocks := entryBlocks(info)
		if now.Sub(info.ModTime()) <= maxAge {
			if trackSize {
				surviving += blocks
			}
			return nil
		}
		if err := unlinkRootNoFollow(dirRoot, rel, 0); err == nil {
			n++
			bytes += int64(blocks)
		} else {
			failed++
			lastErr = err
			if trackSize {
				surviving += blocks
			}
		}
		return nil
	})
	p.recordAgePrune(bucket, n, failed, bytes, lastErr, log)
	return n, dirs, surviving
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
	var dirs []dirBlockInfo
	_ = fs.WalkDir(dirRoot.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err == nil && d.IsDir() && d.Type()&fs.ModeSymlink == 0 && rel != "." {
			dirs = append(dirs, dirBlockInfo{path: rel})
		}
		return nil
	})
	p.unlinkEmptyDirBlocksRoot(ctx, dirRoot, dirLabel, dirs, log)
}

func (p *Pruner) unlinkEmptyDirBlocksRoot(ctx context.Context, dirRoot *os.Root, dirLabel string, dirs []dirBlockInfo, log *slog.Logger) uint64 {
	_, freed := p.collapseEmptyDirBlocksRoot(ctx, dirRoot, dirLabel, dirs, false, log)
	return freed
}

func (p *Pruner) collapseEmptyDirBlocksRoot(ctx context.Context, dirRoot *os.Root, dirLabel string, dirs []dirBlockInfo, keepRemaining bool, log *slog.Logger) ([]dirBlockInfo, uint64) {
	// WalkDir visits parents before children (pre-order), so reversed
	// traversal visits every dir after ALL its descendants — the same
	// deepest-first collapse as `find -depth`, without sorting.
	var n int
	var freed uint64
	var remaining []dirBlockInfo
	if keepRemaining {
		remaining = make([]dirBlockInfo, 0, len(dirs))
	}
	batch := newDirFDBatch(dirRoot, 128)
	defer batch.close()
	for i := len(dirs) - 1; i >= 0; i-- {
		d := dirs[i]
		if ctx.Err() != nil {
			if keepRemaining {
				remaining = append(dirs[:i+1:i+1], remaining...)
			}
			break
		}
		err := batch.unlink(d.path, unix.AT_REMOVEDIR)
		if isPermErr(err) {
			batch.chmodDirWritable(path.Dir(d.path))
			err = batch.unlink(d.path, unix.AT_REMOVEDIR)
		}
		if err == nil {
			n++
			freed += d.blocks
		} else if keepRemaining {
			remaining = append(remaining, d)
		}
	}
	if keepRemaining {
		// Restore pre-order so any follow-up collapse pass still walks
		// descendants before ancestors on reverse iteration.
		slices.Reverse(remaining)
	}
	if n > 0 {
		log.Info("empty dirs pruned", "bucket", dirLabel, "dirs", n)
	}
	return remaining, freed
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

func (p *Pruner) capOpenTopLevelDirsRoot(ctx context.Context, dirRoot *os.Root, bucket string, high, low int64, writable bool, log *slog.Logger) uint64 {
	return p.capFilteredTopLevelDirsRoot(ctx, dirRoot, bucket, high, low, writable, nil, log)
}

func (p *Pruner) capFilteredTopLevelDirsRoot(ctx context.Context, dirRoot *os.Root, bucket string, high, low int64, writable bool, includeTopDir func(string) bool, log *slog.Logger) uint64 {
	// ONE walk gives the bucket du, every first-level dir's share, and
	// the oldest-first candidate dir list — avoiding a second ReadDir+Stat pass.
	sz, perDir, topDirs := diskUsageAndFilteredTopDirsRoot(ctx, dirRoot, includeTopDir)
	return p.trimTopLevelDirsRoot(ctx, dirRoot, bucket, sz, perDir, topDirs, high, low, writable, log)
}

func (p *Pruner) trimTopLevelDirsRoot(ctx context.Context, dirRoot *os.Root, bucket string, sz uint64, perDir map[string]uint64, topDirs []cacheFile, high, low int64, writable bool, log *slog.Logger) uint64 {
	if ctx.Err() != nil || int64(sz) <= high || len(topDirs) < 2 {
		return sz
	}
	need := int64(sz) - low
	var freed, removedBytes int64
	// Preserve the newest directory so a single large active build/snapshot
	// dir never causes the cap pass to wipe the bucket empty mid-job.
	for _, d := range topDirs[:len(topDirs)-1] {
		if ctx.Err() != nil || freed >= need {
			break
		}
		cycle.Heartbeat(ctx)
		dsz := int64(perDir[d.path])
		var err error
		if writable {
			err = removeTreeRootCtx(ctx, dirRoot, d.path)
		} else {
			err = removeTreeRootNoChmodCtx(ctx, dirRoot, d.path)
		}
		if err == nil {
			p.bytesFreed.Add(float64(dsz))
			removedBytes += dsz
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
	return subSat(sz, removedBytes)
}

// subSat subtracts a signed freed byte count from an unsigned total,
// saturating at 0 so concurrent growth between walk and unlink never
// wraps uint64 to ~18 EiB.
func subSat(total uint64, delta int64) uint64 {
	if delta <= 0 {
		return total
	}
	u := uint64(delta)
	if u >= total {
		return 0
	}
	return total - u
}

func subSatU64(total, delta uint64) uint64 {
	if delta >= total {
		return 0
	}
	return total - delta
}

// pruneAndCapSharedTopLevelDirsRoot folds age-pruning, empty-dir collapse,
// and shared first-level dir size capping across multiple sibling buckets
// (e.g. build + build-app sharing one 6->3 GiB budget).
func (p *Pruner) pruneAndCapSharedTopLevelDirsRoot(ctx context.Context, scRoot *os.Root, buckets []string, maxAge time.Duration, high, low int64, log *slog.Logger) (map[string]uint64, map[string]bool) {
	type buildDirInfo struct {
		path    string
		top     string
		isTop   bool
		blocks  uint64
		modTime time.Time
	}
	type sharedTopDir struct {
		bucket  string
		dirRoot *os.Root
		path    string
		blocks  uint64
		modTime time.Time
	}

	perBucket := make(map[string]uint64, len(buckets))
	opened := make(map[string]bool, len(buckets))
	var openRoots []*os.Root
	defer func() {
		for _, r := range openRoots {
			_ = r.Close()
		}
	}()

	now := p.cfg.Clock.Now()
	var allTopDirs []sharedTopDir

	for _, bucket := range buckets {
		if ctx.Err() != nil {
			return perBucket, opened
		}
		dirRoot, err := openSubRootNoSymlink(scRoot, bucket)
		if err != nil {
			continue
		}
		openRoots = append(openRoots, dirRoot)
		opened[bucket] = true

		perDir := map[string]uint64{}
		var dirs []buildDirInfo
		var sz uint64
		var ageDeleted, ageFailed int
		var ageFreed int64
		var ageErr error
		var visited int

		_ = fs.WalkDir(dirRoot.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
			if cerr := ctx.Err(); cerr != nil {
				return cerr
			}
			heartbeatTick(ctx, &visited)
			if err != nil {
				log.Debug("age prune: unreadable entry skipped",
					"bucket", bucket, "path", rel, "error", err)
				return nil
			}
			info, err := d.Info()
			if err != nil {
				log.Debug("age prune: unreadable entry skipped",
					"bucket", bucket, "path", rel, "error", err)
				return nil
			}
			blocks := entryBlocks(info)
			if !d.IsDir() && d.Type().IsRegular() && now.Sub(info.ModTime()) > maxAge {
				if rerr := unlinkRootNoFollow(dirRoot, rel, 0); rerr == nil {
					ageDeleted++
					ageFreed += int64(blocks)
					return nil
				} else {
					ageFailed++
					ageErr = rerr
				}
			}
			sz += blocks
			if rel == "." {
				return nil
			}
			top := rel
			isTop := true
			if i := strings.IndexByte(top, '/'); i >= 0 {
				top = top[:i]
				isTop = false
			}
			perDir[top] += blocks
			if d.IsDir() && d.Type()&fs.ModeSymlink == 0 {
				dirs = append(dirs, buildDirInfo{
					path:    rel,
					top:     top,
					isTop:   isTop,
					blocks:  blocks,
					modTime: info.ModTime(),
				})
			}
			return nil
		})

		p.recordAgePrune(bucket, ageDeleted, ageFailed, ageFreed, ageErr, log)
		if ctx.Err() != nil {
			perBucket[bucket] = sz
			return perBucket, opened
		}

		var removedTop map[string]bool
		if ageDeleted > 0 {
			removedTop = make(map[string]bool)
			var emptyDirs int
			batch := newDirFDBatch(dirRoot, 128)
			for i := len(dirs) - 1; i >= 0; i-- {
				if ctx.Err() != nil {
					break
				}
				d := dirs[i]
				err := batch.unlink(d.path, unix.AT_REMOVEDIR)
				if isPermErr(err) {
					batch.chmodDirWritable(path.Dir(d.path))
					err = batch.unlink(d.path, unix.AT_REMOVEDIR)
				}
				if err == nil {
					emptyDirs++
					sz -= d.blocks
					perDir[d.top] -= d.blocks
					if d.isTop {
						removedTop[d.path] = true
					}
				}
			}
			batch.close()
			if emptyDirs > 0 {
				log.Info("empty dirs pruned", "bucket", bucket, "dirs", emptyDirs)
			}
		}

		perBucket[bucket] = sz
		for _, d := range dirs {
			if d.isTop && !removedTop[d.path] {
				allTopDirs = append(allTopDirs, sharedTopDir{
					bucket:  bucket,
					dirRoot: dirRoot,
					path:    d.path,
					blocks:  perDir[d.path],
					modTime: d.modTime,
				})
			}
		}
	}

	var totalSz uint64
	for _, b := range buckets {
		totalSz += perBucket[b]
	}
	if ctx.Err() != nil || int64(totalSz) <= high || len(allTopDirs) < 2 {
		return perBucket, opened
	}

	slices.SortFunc(allTopDirs, func(a, b sharedTopDir) int {
		return cmp.Compare(a.modTime.UnixNano(), b.modTime.UnixNano())
	})
	need := int64(totalSz) - low
	var freed int64
	label := strings.Join(buckets, "+")
	for _, d := range allTopDirs[:len(allTopDirs)-1] {
		if ctx.Err() != nil || freed >= need {
			break
		}
		dsz := int64(d.blocks)
		if err := removeTreeRootNoChmodCtx(ctx, d.dirRoot, d.path); err == nil {
			p.bytesFreed.Add(float64(dsz))
			perBucket[d.bucket] -= min(perBucket[d.bucket], d.blocks)
		} else {
			log.Warn(d.bucket+": rm -rf failed — cap accounting may overshoot",
				"entry", d.path, "error", err)
		}
		freed += dsz
	}
	log.Info(label+" trimmed",
		"beforeGiB", float64(totalSz)/(1<<30),
		"freedGiB", float64(freed)/(1<<30))
	return perBucket, opened
}

// pruneAndCapBucketFilesRoot folds age-pruning, empty-dir collapse,
// and oldest-file size trimming into one walk of bucket (e.g. turbo),
// returning surviving allocated block bytes when opened.
func (p *Pruner) pruneAndCapBucketFilesRoot(ctx context.Context, scRoot *os.Root, bucket string, maxAge time.Duration, high, low int64, log *slog.Logger) (uint64, bool) {
	dirRoot, err := openSubRootNoSymlink(scRoot, bucket)
	if err != nil {
		return 0, false
	}
	defer func() { _ = dirRoot.Close() }()

	now := p.cfg.Clock.Now()
	var sz uint64
	var files []cacheFile
	var dirs []dirBlockInfo
	var ageDeleted, ageFailed int
	var ageFreed int64
	var ageErr error
	var visited int

	_ = fs.WalkDir(dirRoot.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
		if err != nil {
			log.Debug("age prune: unreadable entry skipped",
				"bucket", bucket, "path", rel, "error", err)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			log.Debug("age prune: unreadable entry skipped",
				"bucket", bucket, "path", rel, "error", err)
			return nil
		}
		blocks := entryBlocks(info)
		if d.IsDir() {
			sz += blocks
			if rel != "." && d.Type()&fs.ModeSymlink == 0 {
				dirs = append(dirs, dirBlockInfo{path: rel, blocks: blocks})
			}
			return nil
		}
		if !d.Type().IsRegular() {
			sz += blocks
			return nil
		}
		if now.Sub(info.ModTime()) > maxAge {
			if rerr := unlinkRootNoFollow(dirRoot, rel, 0); rerr == nil {
				ageDeleted++
				ageFreed += int64(blocks)
				return nil
			} else {
				ageFailed++
				ageErr = rerr
			}
		}
		sz += blocks
		files = append(files, cacheFile{
			path:    rel,
			size:    int64(blocks),
			modTime: info.ModTime(),
		})
		return nil
	})

	p.recordAgePrune(bucket, ageDeleted, ageFailed, ageFreed, ageErr, log)
	if ctx.Err() != nil {
		return sz, true
	}
	if ageDeleted > 0 {
		var freedDirs uint64
		dirs, freedDirs = p.collapseEmptyDirBlocksRoot(ctx, dirRoot, bucket, dirs, true, log)
		sz -= freedDirs
	}
	if ctx.Err() != nil || int64(sz) <= high {
		return sz, true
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
			p.filesDeleted.WithLabelValues(canonicalFilesDeletedBucket(bucket)).Inc()
			p.bytesFreed.Add(float64(f.size))
		} else {
			failed++
			lastErr = err
		}
	}
	beforeSz := sz
	sz = subSat(sz, freed)
	if deleted > 0 {
		_, freedDirs := p.collapseEmptyDirBlocksRoot(ctx, dirRoot, bucket, dirs, false, log)
		sz = subSatU64(sz, freedDirs)
	}
	if failed > 0 {
		log.Warn(bucket+": trim removals failed", "files", failed, "error", lastErr)
	}
	log.Info(bucket+" trimmed",
		"beforeGiB", float64(beforeSz)/(1<<30),
		"freedGiB", float64(freed)/(1<<30))
	return sz, true
}
