// prune_nodedeps.go — node-deps (<cksum> node_modules cache, lock/staging cleanup,
// size cap) and mise installs bounded GC. Split out of prune.go.
package concoursecache

import (
	"cmp"
	"context"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
)

// isNodeDepsStagingDir reports whether a depth-1 directory under
// node-deps is a crashed ci-tool staging/lock dir rather than a live
// <cksum> snapshot.
func isNodeDepsStagingDir(name string) bool {
	return strings.Contains(name, ".tmp-") ||
		strings.Contains(name, ".oci-") ||
		strings.Contains(name, ".old.") ||
		strings.HasPrefix(name, ".oci-work-") ||
		strings.Contains(name, ".cas-work-") ||
		strings.Contains(name, ".cas-restore-")
}

// isNodeDepsReservedDir reports whether a depth-1 directory under
// node-deps is a permanent CAS store (manifests/ or overlays/) whose
// parent directory must never be deleted as a snapshot or age-pruned dir.
func isNodeDepsReservedDir(name string) bool {
	return name == "manifests" || name == "overlays"
}

// isNodeDepsSnapshotDir excludes dot-dirs, staging dirs, and CAS
// reserved dirs (manifests, overlays) from top-level cap eviction
// (both from being deleted and from counting as the protected newest snapshot).
func isNodeDepsSnapshotDir(name string) bool {
	return !strings.HasPrefix(name, ".") &&
		!isNodeDepsStagingDir(name) &&
		!isNodeDepsReservedDir(name)
}

// isNodeDepsLockFile reports whether a depth-1 regular file under
// node-deps is a ci-tool lock or staging temp file.
func isNodeDepsLockFile(name string) bool {
	return strings.HasSuffix(name, ".lock") || strings.Contains(name, ".tmp-")
}

// pruneNodeDeps is the node-deps bucket (<cksum> node_modules cache):
// <cksum> dirs untouched for 7d, stale depth-1 *.lock/*.tmp-* files
// older than 60m, crashed depth-1 staging dirs (*.tmp-*/.oci-*/.old.*/
// .oci-work-*) older than 60m, then the 6→4GiB cap (skipped when fewer
// than 2 snapshot dirs exist). Every rm -rf is preceded by chmod -R u+w
// (bun install makes trees read-only).
func (p *Pruner) pruneNodeDeps(ctx context.Context, sc string, cfg Config, log *slog.Logger) {
	scRoot, err := openDirRootNoSymlink(sc)
	if err != nil {
		return
	}
	defer func() { _ = scRoot.Close() }()
	p.pruneNodeDepsRoot(ctx, scRoot, cfg, false, log)
}

func (p *Pruner) pruneNodeDepsRoot(ctx context.Context, scRoot *os.Root, cfg Config, trackSize bool, log *slog.Logger) (uint64, bool) {
	dirRoot, err := openSubRootNoSymlink(scRoot, "node-deps")
	if err != nil {
		if !os.IsNotExist(err) {
			log.Warn("node-deps: cannot list dir — skipped",
				"bucket", filepath.Join(scRoot.Name(), "node-deps"), "error", err)
		}
		return 0, false
	}
	defer func() { _ = dirRoot.Close() }()
	now := p.cfg.Clock.Now()

	entries, err := fs.ReadDir(dirRoot.FS(), ".")
	if err != nil {
		log.Warn("node-deps: cannot list dir — skipped",
			"bucket", "node-deps", "error", err)
		if trackSize {
			if fi, serr := dirRoot.Stat("."); serr == nil {
				return entryBlocks(fi), true
			}
		}
		return 0, false
	}

	var nlocks, lockFailed, snapshotDirs int
	var lockErr error
	for _, e := range entries {
		if ctx.Err() != nil {
			return 0, false
		}
		if e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		name := e.Name()
		info, err := e.Info()
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if !info.IsDir() {
			if !info.Mode().IsRegular() || !isNodeDepsLockFile(name) {
				continue
			}
			if now.Sub(info.ModTime()) <= cfg.NodeDepsLockAge {
				continue
			}
			if err := unlinkRootNoFollow(dirRoot, name, 0); err == nil {
				nlocks++
				p.filesDeleted.WithLabelValues("node-deps").Inc()
				p.bytesFreed.Add(float64(entryBlocks(info)))
			} else {
				lockFailed++
				lockErr = err
			}
			continue
		}

		if isNodeDepsStagingDir(name) {
			if now.Sub(info.ModTime()) <= cfg.NodeDepsLockAge {
				continue
			}
			var subBytes uint64
			if sub, serr := openSubRootNoSymlink(dirRoot, name); serr == nil {
				subBytes = diskUsageRoot(ctx, sub)
				_ = sub.Close()
			}
			if err := removeTreeRootCtx(ctx, dirRoot, name); err == nil {
				p.filesDeleted.WithLabelValues("node-deps").Inc()
				p.bytesFreed.Add(float64(subBytes))
				log.Info("node-deps: stale staging dir removed", "entry", name)
			} else {
				log.Warn("node-deps: staging dir removal failed",
					"entry", name, "error", err)
			}
			continue
		}

		if strings.HasPrefix(name, ".") {
			continue
		}
		if isNodeDepsReservedDir(name) {
			continue
		}
		if now.Sub(info.ModTime()) > cfg.NodeDepsDirMaxAge {
			var subBytes uint64
			if sub, serr := openSubRootNoSymlink(dirRoot, name); serr == nil {
				subBytes = diskUsageRoot(ctx, sub)
				_ = sub.Close()
			}
			if err := removeTreeRootCtx(ctx, dirRoot, name); err == nil {
				p.filesDeleted.WithLabelValues("node-deps").Inc()
				p.bytesFreed.Add(float64(subBytes))
				log.Info("node-deps: aged cksum dir removed", "entry", name)
			} else {
				log.Warn("node-deps: cksum dir removal failed",
					"entry", name, "error", err)
			}
			continue
		}
		snapshotDirs++
	}

	if nlocks > 0 {
		log.Info("node-deps: stale lock/tmp files removed", "files", nlocks)
	}
	if lockFailed > 0 {
		log.Warn("node-deps: lock/tmp removals failed",
			"files", lockFailed, "error", lockErr)
	}

	// Prune individual files inside permanent CAS subdirectories
	// (manifests: 256->128 MiB, overlays: 1 GiB->512 MiB) without ever
	// removing the parent directories themselves.
	if ctx.Err() != nil {
		return 0, false
	}
	cycle.Heartbeat(ctx)
	_, _ = p.pruneAndCapBucketFilesRoot(ctx, dirRoot, "manifests",
		cfg.NodeDepsDirMaxAge, cfg.NodeDepsManifestsHighMark, cfg.NodeDepsManifestsLowMark, log)
	if ctx.Err() != nil {
		return 0, false
	}
	cycle.Heartbeat(ctx)
	_, _ = p.pruneAndCapBucketFilesRoot(ctx, dirRoot, "overlays",
		cfg.NodeDepsDirMaxAge, cfg.NodeDepsOverlaysHighMark, cfg.NodeDepsOverlaysLowMark, log)
	if ctx.Err() != nil {
		return 0, false
	}
	cycle.Heartbeat(ctx)

	if snapshotDirs >= 2 {
		rem := p.capFilteredTopLevelDirsRoot(ctx, dirRoot, "node-deps",
			cfg.NodeDepsHighMark, cfg.NodeDepsLowMark, true, isNodeDepsSnapshotDir, log)
		if ctx.Err() != nil {
			return 0, false
		}
		return rem, true
	}
	if !trackSize || ctx.Err() != nil {
		return 0, false
	}
	return diskUsageRoot(ctx, dirRoot), true
}

// pruneMiseRoot runs bounded GC on mise when its total size exceeds
// MiseHighMark (default 10 GiB), removing oldest unused
// installs/<tool>/<ver> dirs older than MiseMaxAge (default 30d)
// until freed >= sz - MiseLowMark.
func (p *Pruner) pruneMiseRoot(ctx context.Context, scRoot *os.Root, cfg Config, log *slog.Logger) (uint64, bool) {
	return p.pruneVersionedToolRoot(ctx, scRoot, "mise", "installs",
		cfg.MiseHighMark, cfg.MiseLowMark, cfg.MiseMaxAge, false, false, nil, log)
}

// pruneProtoRoot protects proto/bin shims and versioned tool binaries from
// 15d archive-mtime deletion: only proto/{cache,temp} age-prune at ToolMaxAge,
// while proto/tools/<tool>/<ver> undergoes bounded GC at MiseMaxAge honoring
// .last-used mtimes when present.
func (p *Pruner) pruneProtoRoot(ctx context.Context, scRoot *os.Root, cfg Config, doSlowScan bool, log *slog.Logger) (uint64, bool) {
	protoRoot, err := openSubRootNoSymlink(scRoot, "proto")
	if err != nil {
		return 0, false
	}
	defer func() { _ = protoRoot.Close() }()
	var preWalked map[string]uint64
	if doSlowScan {
		preWalked = make(map[string]uint64, 2)
	}
	for _, sub := range []string{"cache", "temp"} {
		if ctx.Err() != nil {
			return 0, false
		}
		cycle.Heartbeat(ctx)
		if subRoot, serr := openSubRootNoSymlink(protoRoot, sub); serr == nil {
			subSz := p.pruneOpenAgeBucketRoot(ctx, subRoot, "proto/"+sub, cfg.ToolMaxAge, true, doSlowScan, log)
			_ = subRoot.Close()
			if doSlowScan && ctx.Err() == nil {
				preWalked[sub] = subSz
			}
		}
	}
	if !doSlowScan || ctx.Err() != nil {
		return 0, false
	}
	return p.pruneVersionedToolOpenRoot(ctx, protoRoot, "proto", "tools",
		halfMark(cfg.MiseHighMark), halfMark(cfg.MiseLowMark), cfg.MiseMaxAge, true, false, preWalked, log)
}

func (p *Pruner) pruneVersionedToolRoot(ctx context.Context, scRoot *os.Root, bucket, subDir string, highMark, lowMark int64, maxAge time.Duration, checkLastUsed, keepNewestPerTool bool, preWalked map[string]uint64, log *slog.Logger) (uint64, bool) {
	baseRoot, err := openSubRootNoSymlink(scRoot, bucket)
	if err != nil {
		return 0, false
	}
	defer func() { _ = baseRoot.Close() }()
	return p.pruneVersionedToolOpenRoot(ctx, baseRoot, bucket, subDir, highMark, lowMark, maxAge, checkLastUsed, keepNewestPerTool, preWalked, log)
}

type versionedToolCandidate struct {
	tool    string
	ver     string
	size    int64
	modTime time.Time
}

func (p *Pruner) collectToolVersionCandidates(ctx context.Context, toolRoot *os.Root, tool string, now time.Time, maxAge time.Duration, checkLastUsed, keepNewest bool) ([]versionedToolCandidate, error) {
	vers, err := fs.ReadDir(toolRoot.FS(), ".")
	if err != nil {
		return nil, nil //nolint:nilerr // unreadable tool subdir skipped without failing partition
	}
	type toolVerMeta struct {
		ver     string
		modTime time.Time
	}
	var metas []toolVerMeta
	for _, ve := range vers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !ve.IsDir() || ve.Type()&fs.ModeSymlink != 0 || strings.HasPrefix(ve.Name(), ".") {
			continue
		}
		info, ierr := ve.Info()
		if ierr != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		verRoot, oerr := openSubRootNoSymlink(toolRoot, ve.Name())
		if oerr != nil {
			continue
		}
		modTime := info.ModTime()
		if checkLastUsed {
			if luInfo, lerr := verRoot.Lstat(".last-used"); lerr == nil && luInfo.ModTime().After(modTime) {
				modTime = luInfo.ModTime()
			}
		}
		_ = verRoot.Close()
		metas = append(metas, toolVerMeta{ver: ve.Name(), modTime: modTime})
	}
	if len(metas) == 0 {
		return nil, nil
	}

	newestIdx := -1
	if keepNewest {
		newestIdx = 0
		for i := 1; i < len(metas); i++ {
			if metas[i].modTime.After(metas[newestIdx].modTime) ||
				(metas[i].modTime.Equal(metas[newestIdx].modTime) && metas[i].ver > metas[newestIdx].ver) {
				newestIdx = i
			}
		}
	}

	var candidates []versionedToolCandidate
	for i, m := range metas {
		if i == newestIdx || now.Sub(m.modTime) <= maxAge {
			continue
		}
		verRoot, oerr := openSubRootNoSymlink(toolRoot, m.ver)
		if oerr != nil {
			continue
		}
		vsz := diskUsageRoot(ctx, verRoot)
		_ = verRoot.Close()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cycle.Heartbeat(ctx)
		candidates = append(candidates, versionedToolCandidate{
			tool:    tool,
			ver:     m.ver,
			size:    int64(vsz),
			modTime: m.modTime,
		})
	}
	return candidates, nil
}

func (p *Pruner) pruneVersionedToolOpenRoot(ctx context.Context, baseRoot *os.Root, bucket, subDir string, highMark, lowMark int64, maxAge time.Duration, checkLastUsed, keepNewestPerTool bool, preWalked map[string]uint64, log *slog.Logger) (uint64, bool) {
	sz := diskUsageExceptRoot(ctx, baseRoot, preWalked)
	if ctx.Err() != nil {
		return 0, false
	}
	if int64(sz) <= highMark {
		return sz, true
	}
	installsRoot, err := openSubRootNoSymlink(baseRoot, subDir)
	if err != nil {
		return sz, true
	}
	defer func() { _ = installsRoot.Close() }()

	now := p.cfg.Clock.Now()
	var candidates []versionedToolCandidate
	tools, err := fs.ReadDir(installsRoot.FS(), ".")
	if err != nil {
		return sz, true
	}
	for _, te := range tools {
		if ctx.Err() != nil {
			return 0, false
		}
		if !te.IsDir() || te.Type()&fs.ModeSymlink != 0 || strings.HasPrefix(te.Name(), ".") {
			continue
		}
		toolRoot, err := openSubRootNoSymlink(installsRoot, te.Name())
		if err != nil {
			continue
		}
		toolCands, cerr := p.collectToolVersionCandidates(ctx, toolRoot, te.Name(), now, maxAge, checkLastUsed, keepNewestPerTool)
		_ = toolRoot.Close()
		if cerr != nil {
			return 0, false
		}
		candidates = append(candidates, toolCands...)
	}

	slices.SortFunc(candidates, func(a, b versionedToolCandidate) int {
		return cmp.Compare(a.modTime.UnixNano(), b.modTime.UnixNano())
	})
	need := int64(sz) - lowMark
	var freed int64
	var removed int
	for _, c := range candidates {
		if ctx.Err() != nil || freed >= need {
			break
		}
		toolRoot, err := openSubRootNoSymlink(installsRoot, c.tool)
		if err != nil {
			continue
		}
		rerr := removeTreeRootCtx(ctx, toolRoot, c.ver)
		_ = toolRoot.Close()
		if rerr == nil {
			freed += c.size
			removed++
			p.bytesFreed.Add(float64(c.size))
		} else {
			log.Warn(bucket+": version dir removal failed",
				"tool", c.tool, "version", c.ver, "error", rerr)
		}
	}
	if removed > 0 {
		log.Info(bucket+" trimmed",
			"dirs", removed,
			"beforeGiB", float64(sz)/(1<<30),
			"freedGiB", float64(freed)/(1<<30))
	}
	return subSat(sz, freed), true
}
