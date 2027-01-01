// sweep_buckets.go — per-partition bucket pruning orchestration, usage
// summarization, ctrf ledger-exempt pruning, and ci-tool binary retention.
// Split out of sweep.go.
package concoursecache

import (
	"cmp"
	"context"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"
)

type partitionUnwalked struct {
	rootBlocks uint64
	entries    map[string]uint64
}

type partitionPruneResult struct {
	total    uint64
	buckets  map[string]uint64
	unwalked *partitionUnwalked
}

func (p *Pruner) prunePartitionBucketsRoot(ctx context.Context, root *os.Root, eff Config, doSlowScan, skipPR bool, priorUnwalked *partitionUnwalked, log *slog.Logger) partitionPruneResult {
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	var walked map[string]uint64
	if doSlowScan {
		walked = make(map[string]uint64, 32)
		if skipPR {
			walked["pr"] = 0
		}
	}
	record := func(name string, sz uint64, ok bool) {
		if doSlowScan && ok {
			walked[name] = sz
		}
	}

	// go-build + go-build-*: aggregate cap per partition + gocacheprog L1 ref-aware prune.
	p.pruneGoBuildRoot(ctx, root, eff, walked, log)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}

	// cas-pkgs: flock-protected hardlink pool TTL + LRU cap.
	sz, ok := p.pruneCasPkgsRoot(ctx, root, eff, log)
	record("cas-pkgs", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	p.reclaimSlab()

	// Artifact bus: 48h files + empty dirs, plus shared build + build-app cap in one pass.
	buildSizes, buildOpened := p.pruneAndCapSharedTopLevelDirsRoot(ctx, root, []string{"build", "build-app"},
		eff.ArtifactMaxAge, eff.BuildHighMark, eff.BuildLowMark, log)
	for _, b := range []string{"build", "build-app"} {
		record(b, buildSizes[b], buildOpened[b])
	}
	for _, b := range []string{"coverage", "sarif"} {
		if stepHeartbeat(ctx) {
			return partitionPruneResult{}
		}
		sz, ok = p.pruneAgeBucketRoot(ctx, root, b, eff.ArtifactMaxAge, true, doSlowScan, log)
		record(b, sz, ok)
	}
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	sz, ok = p.pruneCtrfRoot(ctx, root, eff.ArtifactMaxAge, eff.CtrfLedgerMaxBytes, doSlowScan, log)
	record("ctrf", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	p.reclaimSlab()

	// affected: 72h files, no dir cleanup.
	sz, ok = p.pruneAgeBucketRoot(ctx, root, "affected", eff.StaleMaxAge, false, doSlowScan, log)
	record("affected", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}

	// go (GOPATH): 72h files + 2->1 GiB cap.
	sz, ok = p.pruneAndCapBucketFilesRoot(ctx, root, "go", eff.GoPathMaxAge, eff.GoPathHighMark, eff.GoPathLowMark, log)
	record("go", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}

	// ci-tool: keep latest 3 ci-tool-* binaries, prune older excess >60m.
	sz, ok = p.pruneCiToolRoot(ctx, root, eff, doSlowScan, log)
	record("ci-tool", sz, ok)

	// nx + moon + turbo task-graph caches: 8d files + empty dirs;
	// turbo also enforces its 4GiB -> 2GiB file cap in one pass.
	for _, b := range []string{"nx", "moon"} {
		if stepHeartbeat(ctx) {
			return partitionPruneResult{}
		}
		sz, ok = p.pruneAgeBucketRoot(ctx, root, b, eff.GraphMaxAge, true, doSlowScan, log)
		record(b, sz, ok)
	}
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	sz, ok = p.pruneAndCapBucketFilesRoot(ctx, root, "turbo",
		eff.GraphMaxAge, eff.TurboHighMark, eff.TurboLowMark, log)
	record("turbo", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	p.reclaimSlab()

	// Scanner/tool/package caches: 15d files + empty dirs (bun uses its
	// dedicated LRU + companion-symlink pruner with a 5->3 GiB cap).
	sz, ok = p.pruneBunRoot(ctx, root, eff, doSlowScan, log)
	record("bun", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	sz, ok = p.pruneUVRoot(ctx, root, eff, doSlowScan, log)
	record("uv", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	for _, b := range []string{"trivy", "sonar", "golangci-lint",
		"pip", "bin", "py-tools", "uv-tools",
		"npm", "pnpm", "cargo"} {
		if stepHeartbeat(ctx) {
			return partitionPruneResult{}
		}
		sz, ok = p.pruneAgeBucketRoot(ctx, root, b, eff.ToolMaxAge, true, doSlowScan, log)
		record(b, sz, ok)
	}
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	sz, ok = p.pruneProtoRoot(ctx, root, eff, doSlowScan, log)
	record("proto", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	sz, ok = p.pruneGradleRoot(ctx, root, eff, log)
	record("gradle", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	sz, ok = p.pruneBundleRoot(ctx, root, eff, log)
	record("bundle", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	sz, ok = p.pruneAndroidRoot(ctx, root, eff, doSlowScan, log)
	record("android", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	p.reclaimSlab()

	sz, ok = p.pruneNodeDepsRoot(ctx, root, eff, doSlowScan, log)
	record("node-deps", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	p.reclaimSlab()

	if !doSlowScan {
		return partitionPruneResult{}
	}
	sz, ok = p.pruneMiseRoot(ctx, root, eff, log)
	record("mise", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	p.reclaimSlab()

	sz, ok = p.pruneGoModRoot(ctx, root, eff, log)
	record("go-mod", sz, ok)
	if stepHeartbeat(ctx) {
		return partitionPruneResult{}
	}
	p.reclaimSlab()

	return summarizePartitionUsageRoot(ctx, root, walked, skipPR, priorUnwalked)
}

func summarizePartitionUsageRoot(ctx context.Context, root *os.Root, walked map[string]uint64, skipPR bool, priorUnwalked *partitionUnwalked) partitionPruneResult {
	buckets := make(map[string]uint64, len(walked)+1)
	var total uint64
	for k, v := range walked {
		if skipPR && k == "pr" {
			continue
		}
		total += v
		buckets[canonicalSharedCacheBucket(k)] += v
	}

	if priorUnwalked != nil {
		total += priorUnwalked.rootBlocks
		buckets["other"] += priorUnwalked.rootBlocks
		for name, sz := range priorUnwalked.entries {
			if skipPR && name == "pr" {
				continue
			}
			if _, done := walked[name]; done {
				continue
			}
			total += sz
			buckets[canonicalSharedCacheBucket(name)] += sz
		}
		return partitionPruneResult{total: total, buckets: buckets, unwalked: priorUnwalked}
	}

	unwalked := &partitionUnwalked{entries: make(map[string]uint64)}
	if fi, err := root.Stat("."); err == nil {
		b := entryBlocks(fi)
		total += b
		buckets["other"] += b
		unwalked.rootBlocks = b
	}
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return partitionPruneResult{total: total, buckets: buckets, unwalked: unwalked}
	}
	for _, e := range entries {
		if stepHeartbeat(ctx) {
			return partitionPruneResult{total: total, buckets: buckets, unwalked: unwalked}
		}
		name := e.Name()
		if _, done := walked[name]; done {
			continue
		}
		var sz uint64
		if e.IsDir() && e.Type()&fs.ModeSymlink == 0 {
			if sub, serr := openSubRootNoSymlink(root, name); serr == nil {
				sz = diskUsageRoot(ctx, sub)
				_ = sub.Close()
			}
		} else if info, ierr := e.Info(); ierr == nil {
			sz = entryBlocks(info)
		}
		total += sz
		buckets[canonicalSharedCacheBucket(name)] += sz
		unwalked.entries[name] = sz
	}
	return partitionPruneResult{total: total, buckets: buckets, unwalked: unwalked}
}

func isCtrfExemptName(name string) bool {
	return name == "flake-ledger.jsonl" ||
		name == "flake-ledger.jsonl.lock" ||
		strings.HasPrefix(name, "flake-ledger.jsonl.")
}

// pruneCtrfRoot removes <head-sha>/ subdirs (and loose non-ledger files)
// older than maxAge (48h) while strictly exempting flake-ledger.jsonl and
// its .lock sibling from age deletion.
func (p *Pruner) pruneCtrfRoot(ctx context.Context, scRoot *os.Root, maxAge time.Duration, maxLedgerBytes int64, trackSize bool, log *slog.Logger) (uint64, bool) {
	if maxLedgerBytes <= 0 {
		maxLedgerBytes = ccCtrfLedgerMaxBytes
	}
	dirRoot, err := openSubRootNoSymlink(scRoot, "ctrf")
	if err != nil {
		return 0, false
	}
	defer func() { _ = dirRoot.Close() }()

	entries, err := fs.ReadDir(dirRoot.FS(), ".")
	if err != nil {
		return 0, false
	}
	now := p.cfg.Clock.Now()
	var sz uint64
	if trackSize {
		if fi, serr := dirRoot.Stat("."); serr == nil {
			sz += entryBlocks(fi)
		}
	}

	var dirsRemoved, filesRemoved int
	var freed int64
	for _, e := range entries {
		if ctx.Err() != nil {
			return sz, true
		}
		if e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		name := e.Name()
		info, ierr := e.Info()
		if ierr != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if isCtrfExemptName(name) {
			if name == "flake-ledger.jsonl" && info.Mode().IsRegular() && info.Size() > maxLedgerBytes {
				log.Warn("ctrf: flake-ledger.jsonl exceeds size threshold",
					"bytes", info.Size(), "maxBytes", maxLedgerBytes)
			}
			if trackSize {
				sz += entryBlocks(info)
			}
			continue
		}
		if info.IsDir() {
			subRoot, serr := openSubRootNoSymlink(dirRoot, name)
			if serr != nil {
				continue
			}
			var newest time.Time
			hasFiles := false
			var subSz uint64
			_ = fs.WalkDir(subRoot.FS(), ".", func(_ string, d fs.DirEntry, werr error) error {
				if werr != nil || d.Type()&fs.ModeSymlink != 0 {
					return nil //nolint:nilerr // unreadable entries are skipped, never fatal
				}
				fi, ferr := d.Info()
				if ferr != nil || fi.Mode()&os.ModeSymlink != 0 {
					return nil //nolint:nilerr // unreadable entries are skipped, never fatal
				}
				subSz += entryBlocks(fi)
				if !d.IsDir() {
					if !hasFiles || fi.ModTime().After(newest) {
						newest = fi.ModTime()
						hasFiles = true
					}
				}
				return nil
			})
			_ = subRoot.Close()
			if !hasFiles {
				newest = info.ModTime()
			}
			if now.Sub(newest) > maxAge {
				if rerr := removeTreeRootCtx(ctx, dirRoot, name); rerr == nil {
					dirsRemoved++
					freed += int64(subSz)
					p.filesDeleted.WithLabelValues("ctrf").Inc()
					p.bytesFreed.Add(float64(subSz))
					continue
				}
			}
			if trackSize {
				sz += subSz
			}
			continue
		}
		if info.Mode().IsRegular() {
			blocks := entryBlocks(info)
			if now.Sub(info.ModTime()) > maxAge {
				if uerr := unlinkRootNoFollow(dirRoot, name, 0); uerr == nil {
					filesRemoved++
					freed += int64(blocks)
					p.filesDeleted.WithLabelValues("ctrf").Inc()
					p.bytesFreed.Add(float64(blocks))
					continue
				}
			}
			if trackSize {
				sz += blocks
			}
		}
	}
	if dirsRemoved > 0 || filesRemoved > 0 {
		log.Info("age prune", "bucket", "ctrf",
			"dirs", dirsRemoved, "files", filesRemoved,
			"freedGiB", float64(freed)/(1<<30))
	}
	return sz, true
}

// pruneCiToolRoot keeps the latest CiToolKeepCount (3) ci-tool-* binaries
// and removes older excess entries past CiToolMinAge (60m).
func (p *Pruner) pruneCiToolRoot(ctx context.Context, scRoot *os.Root, cfg Config, trackSize bool, log *slog.Logger) (uint64, bool) {
	dirRoot, err := openSubRootNoSymlink(scRoot, "ci-tool")
	if err != nil {
		return 0, false
	}
	defer func() { _ = dirRoot.Close() }()

	entries, err := fs.ReadDir(dirRoot.FS(), ".")
	if err != nil {
		return 0, false
	}
	now := p.cfg.Clock.Now()
	var sz uint64
	if trackSize {
		if fi, serr := dirRoot.Stat("."); serr == nil {
			sz += entryBlocks(fi)
		}
	}

	type ciToolItem struct {
		name    string
		isDir   bool
		bytes   uint64
		modTime time.Time
	}
	var items []ciToolItem
	for _, e := range entries {
		if ctx.Err() != nil {
			return sz, true
		}
		if e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		name := e.Name()
		info, ierr := e.Info()
		if ierr != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		var bytes uint64
		if info.IsDir() {
			if sub, serr := openSubRootNoSymlink(dirRoot, name); serr == nil {
				bytes = diskUsageRoot(ctx, sub)
				_ = sub.Close()
			}
		} else {
			bytes = entryBlocks(info)
		}
		if !strings.HasPrefix(name, "ci-tool-") {
			if trackSize {
				sz += bytes
			}
			continue
		}
		items = append(items, ciToolItem{
			name:    name,
			isDir:   info.IsDir(),
			bytes:   bytes,
			modTime: info.ModTime(),
		})
	}

	// Sort newest-first so items[:keep] are retained.
	slices.SortFunc(items, func(a, b ciToolItem) int {
		if c := cmp.Compare(b.modTime.UnixNano(), a.modTime.UnixNano()); c != 0 {
			return c
		}
		return cmp.Compare(b.name, a.name)
	})

	keep := max(1, cfg.CiToolKeepCount)
	var removed int
	var freed int64
	for i, it := range items {
		if i >= keep && now.Sub(it.modTime) > cfg.CiToolMinAge {
			var rerr error
			if it.isDir {
				rerr = removeTreeRootCtx(ctx, dirRoot, it.name)
			} else if unlinkErr := unlinkRootNoFollow(dirRoot, it.name, 0); unlinkErr != nil {
				rerr = unlinkErr
			}
			if rerr == nil {
				removed++
				freed += int64(it.bytes)
				p.filesDeleted.WithLabelValues("ci-tool").Inc()
				p.bytesFreed.Add(float64(it.bytes))
				continue
			}
			log.Warn("ci-tool: excess binary removal failed", "entry", it.name, "error", rerr)
		}
		if trackSize {
			sz += it.bytes
		}
	}
	if removed > 0 {
		log.Info("ci-tool trimmed", "removed", removed, "kept", min(keep, len(items)),
			"freedGiB", float64(freed)/(1<<30))
	}
	return sz, true
}
