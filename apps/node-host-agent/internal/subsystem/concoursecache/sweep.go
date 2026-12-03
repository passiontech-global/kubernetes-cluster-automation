// sweep.go — the sweep orchestration: the pvc-*/shared-cache walk,
// the per-cache prune order, fs-pressure escalation (statfs →
// high/crit tightened limits) and the one-level ownership/perm
// invariant enforced before pruning, all pinned via *os.Root.
package concoursecache

import (
	"context"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/concourse"
)

func (p *Pruner) reclaimSlab() {
	if p.cfg.reclaimSlabFn != nil {
		p.cfg.reclaimSlabFn()
	}
}

// Sweep runs one prune pass over every pvc-*/shared-cache under
// openebsRoot and updates the Concourse PVC usage gauges
// (baggageclaim, trash, shared-cache). The name check is the orphan
// sweeper's strict pvc-<uuid> belt (pvcNameRe) — a hand-made pvc-* dir
// or a stray pvc-* file is not a worker volume and gets no
// chown/chmod/prune. Non-matching dirs, symlinked pvc/shared-cache
// dirs, and non-Concourse PVCs (lacking shared-cache and .trash-*) are
// skipped.
func (p *Pruner) Sweep(ctx context.Context, openebsRoot string) error {
	genBefore := p.trashGen.Load()
	now := p.cfg.Clock.Now()
	root, err := openDirRootNoSymlink(openebsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			p.setBaggageclaimBytesIfUnchanged(0, genBefore)
			p.setTrashBytesIfUnchanged(0, genBefore)
			p.sharedCacheBytes.Set(0)
			p.cycles.WithLabelValues("ok").Inc()
			return nil
		}
		p.cycles.WithLabelValues("abort").Inc()
		return err
	}
	defer func() { _ = root.Close() }()

	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		p.cycles.WithLabelValues("abort").Inc()
		return err
	}
	pressure, pressureOK := p.fsPressure(openebsRoot)
	doSlowScan := p.shouldRunSlowScan(now, pressure, pressureOK)
	var baggageclaimTotal, trashIndicatorTotal, sharedCacheTotal uint64
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			p.cycles.WithLabelValues("abort").Inc()
			return err
		}
		if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 || !pvcNameRe.MatchString(e.Name()) {
			continue
		}
		pvcRoot, err := openSubRootNoSymlink(root, e.Name())
		if err != nil {
			continue
		}
		bc, tr, sc := p.processConcoursePVC(ctx, pvcRoot, filepath.Join(openebsRoot, e.Name()), doSlowScan)
		_ = pvcRoot.Close()
		baggageclaimTotal += bc
		trashIndicatorTotal += tr
		sharedCacheTotal += sc
	}
	if err := ctx.Err(); err != nil {
		p.cycles.WithLabelValues("abort").Inc()
		return err
	}
	if doSlowScan {
		p.setBaggageclaimBytesIfUnchanged(baggageclaimTotal, genBefore)
		p.sharedCacheBytes.Set(float64(sharedCacheTotal))
		p.markSlowScan(now)
	}
	p.setTrashBytesIfUnchanged(trashIndicatorTotal, genBefore)
	p.reclaimSlab()
	p.cycles.WithLabelValues("ok").Inc()
	return nil
}

func (p *Pruner) shouldRunSlowScan(now time.Time, pressure float64, pressureOK bool) bool {
	if pressureOK && pressure >= p.cfg.SlowScanPressurePct {
		return true
	}
	p.slowScanMu.Lock()
	defer p.slowScanMu.Unlock()
	return p.lastSlowScan.IsZero() || now.Sub(p.lastSlowScan) >= p.cfg.SlowScanInterval
}

func (p *Pruner) markSlowScan(now time.Time) {
	p.slowScanMu.Lock()
	p.lastSlowScan = now
	p.slowScanMu.Unlock()
}

func (p *Pruner) resetSlowScan() {
	p.slowScanMu.Lock()
	p.lastSlowScan = time.Time{}
	p.slowScanMu.Unlock()
}

func (p *Pruner) setTrashBytesIfUnchanged(bytes uint64, genBefore uint64) {
	p.trashGaugeMu.Lock()
	defer p.trashGaugeMu.Unlock()
	if p.trashGen.Load() == genBefore {
		p.trashBytes.Set(float64(bytes))
	}
}

func (p *Pruner) setBaggageclaimBytesIfUnchanged(bytes uint64, genBefore uint64) {
	p.trashGaugeMu.Lock()
	defer p.trashGaugeMu.Unlock()
	if p.trashGen.Load() == genBefore {
		p.baggageclaimBytes.Set(float64(bytes))
	}
}

// processConcoursePVC prunes shared-cache inside pvcRoot (if present)
// and returns (baggageclaimBytes, trashIndicatorBytes, sharedCacheBytes)
// for the PVC. Heavy full-tree disk usage walks (shared-cache and
// overlays/containerd) only run when doSlowScan is true; .trash-* is
// counted in O(1) without walking pending-delete trees. PVCs without
// shared-cache and without .trash-* are non-Concourse volumes (e.g.
// Garage/CNPG/Loki) and return all zeroes.
func (p *Pruner) processConcoursePVC(ctx context.Context, pvcRoot *os.Root, pvcDisplay string, doSlowScan bool) (baggageclaimBytes, trashBytes, sharedCacheBytes uint64) {
	pvcEntries, err := fs.ReadDir(pvcRoot.FS(), ".")
	if err != nil {
		return 0, 0, 0
	}
	hasSharedCache := false
	hasOverlays := false
	var trashDirs uint64
	for _, pe := range pvcEntries {
		name := pe.Name()
		if !pe.IsDir() || pe.Type()&fs.ModeSymlink != 0 {
			continue
		}
		if name == concourse.SharedCacheName {
			hasSharedCache = true
		} else if name == "overlays" {
			hasOverlays = true
		} else if strings.HasPrefix(name, concourse.TrashDirPrefix) {
			trashDirs++
		}
	}
	if !hasSharedCache && trashDirs == 0 {
		return 0, 0, 0
	}
	trashBytes = trashDirs * 4096

	if hasSharedCache {
		if scRoot, err := openSubRootNoSymlink(pvcRoot, concourse.SharedCacheName); err == nil {
			sharedCacheBytes = p.pruneSharedCacheRoot(ctx, scRoot, filepath.Join(pvcDisplay, concourse.SharedCacheName), doSlowScan)
			_ = scRoot.Close()
		}
	}

	if !doSlowScan {
		return 0, trashBytes, 0
	}

	var pvcDev uint64
	if stInfo, err := pvcRoot.Stat("."); err == nil {
		if st, ok := stInfo.Sys().(*syscall.Stat_t); ok {
			pvcDev = st.Dev
		}
	}
	seenInos := map[uint64]struct{}{}
	for _, pe := range pvcEntries {
		if ctx.Err() != nil {
			return baggageclaimBytes, trashBytes, sharedCacheBytes
		}
		name := pe.Name()
		if name == concourse.SharedCacheName || strings.HasPrefix(name, ".") || pe.Type()&fs.ModeSymlink != 0 {
			continue
		}
		// On baggageclaim overlay driver, overlays/ holds the deduplicated
		// upperdir/diff footprint while volumes/ holds mounted views and
		// hardlinks over overlays/ — skipping volumes/ avoids walking
		// millions of mounted container files and inflating dentry slab RAM.
		if hasOverlays && name == "volumes" {
			continue
		}
		if pe.IsDir() {
			if subRoot, err := openSubRootNoSymlink(pvcRoot, name); err == nil {
				baggageclaimBytes += diskUsageSameDevDedupeRoot(ctx, subRoot, pvcDev, seenInos)
				_ = subRoot.Close()
			}
		} else if info, err := pe.Info(); err == nil && info.Mode()&os.ModeSymlink == 0 {
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				if pvcDev != 0 && st.Dev != pvcDev {
					continue
				}
				if st.Nlink > 1 {
					if _, dup := seenInos[st.Ino]; dup {
						continue
					}
					seenInos[st.Ino] = struct{}{}
				}
			}
			baggageclaimBytes += entryBlocks(info)
		}
	}
	p.reclaimSlab()
	return baggageclaimBytes, trashBytes, sharedCacheBytes
}

func (p *Pruner) pruneSharedCacheRoot(ctx context.Context, scRoot *os.Root, scDisplay string, doSlowScan bool) uint64 {
	log := logger().With("subsystem", "concourse-cache", "cacheRoot", scDisplay)
	p.enforcePermsRoot(scRoot, log)
	eff := p.escalatedLimits(scDisplay, log)

	// Open pr before walking scRoot so diskUsageExceptRoot inside
	// prunePartitionBucketsRoot knows whether "pr" will be summed by
	// prRoot directly (when pr is a real directory) vs counted as an
	// entry on scRoot (if pr is a symlink or file).
	prRoot, prErr := openSubRootNoSymlink(scRoot, "pr")
	if prRoot != nil {
		defer func() { _ = prRoot.Close() }()
	}
	mainBytes := p.prunePartitionBucketsRoot(ctx, scRoot, eff, doSlowScan, prErr == nil, log)

	var prBytes uint64
	if prErr == nil {
		prLog := log.With("partition", "pr")
		p.enforcePermsRoot(prRoot, prLog)
		prBytes = p.prunePartitionBucketsRoot(ctx, prRoot, prPartitionLimits(eff), doSlowScan, false, prLog)
	}
	if !doSlowScan {
		return 0
	}
	return mainBytes + prBytes
}

func halfMark(v int64) int64 {
	if v <= 0 {
		return v
	}
	return max(1, v/2)
}

func prPartitionLimits(cfg Config) Config {
	cfg.GoBuildHighMark = halfMark(cfg.GoBuildHighMark)
	cfg.GoBuildLowMark = halfMark(cfg.GoBuildLowMark)
	cfg.BuildHighMark = halfMark(cfg.BuildHighMark)
	cfg.BuildLowMark = halfMark(cfg.BuildLowMark)
	cfg.TurboHighMark = halfMark(cfg.TurboHighMark)
	cfg.TurboLowMark = halfMark(cfg.TurboLowMark)
	cfg.NodeDepsHighMark = halfMark(cfg.NodeDepsHighMark)
	cfg.NodeDepsLowMark = halfMark(cfg.NodeDepsLowMark)
	cfg.MiseHighMark = halfMark(cfg.MiseHighMark)
	cfg.MiseLowMark = halfMark(cfg.MiseLowMark)
	cfg.GoModHighMark = halfMark(cfg.GoModHighMark)
	cfg.GoModLowMark = halfMark(cfg.GoModLowMark)
	return cfg
}

func (p *Pruner) prunePartitionBucketsRoot(ctx context.Context, root *os.Root, eff Config, doSlowScan, skipPR bool, log *slog.Logger) uint64 {
	var walked map[string]uint64
	if doSlowScan {
		walked = make(map[string]uint64, 24)
		if skipPR {
			walked["pr"] = 0
		}
	}
	record := func(name string, sz uint64, ok bool) {
		if doSlowScan && ok {
			walked[name] = sz
		}
	}

	// go-build: stale entries + its own size cap (reclaims slab per cache dir).
	p.pruneGoBuildRoot(ctx, root, eff, walked, log)

	// Artifact bus: 48h files + empty dirs, plus build <key> cap in one pass.
	sz, ok := p.pruneAndCapTopLevelDirsRoot(ctx, root, "build",
		eff.ArtifactMaxAge, eff.BuildHighMark, eff.BuildLowMark, log)
	record("build", sz, ok)
	sz, ok = p.pruneAgeBucketRoot(ctx, root, "coverage", eff.ArtifactMaxAge, true, doSlowScan, log)
	record("coverage", sz, ok)
	p.reclaimSlab()

	// affected + ytt: 72h files, no dir cleanup.
	for _, b := range []string{"affected", "ytt"} {
		sz, ok = p.pruneAgeBucketRoot(ctx, root, b, eff.StaleMaxAge, false, doSlowScan, log)
		record(b, sz, ok)
	}
	// nx + moon + turbo task-graph caches: 8d files + empty dirs;
	// turbo also enforces its 4GiB -> 2GiB file cap in one pass.
	for _, b := range []string{"nx", "moon"} {
		sz, ok = p.pruneAgeBucketRoot(ctx, root, b, eff.GraphMaxAge, true, doSlowScan, log)
		record(b, sz, ok)
	}
	sz, ok = p.pruneAndCapBucketFilesRoot(ctx, root, "turbo",
		eff.GraphMaxAge, eff.TurboHighMark, eff.TurboLowMark, log)
	record("turbo", sz, ok)
	p.reclaimSlab()

	// Scanner/tool/package caches: 15d files + empty dirs.
	for _, b := range []string{"trivy", "sonar", "golangci-lint",
		"uv", "pip", "bin", "py-tools", "bun", "uv-tools",
		"npm", "pnpm", "cargo"} {
		sz, ok = p.pruneAgeBucketRoot(ctx, root, b, eff.ToolMaxAge, true, doSlowScan, log)
		record(b, sz, ok)
	}
	sz, ok = p.pruneProtoRoot(ctx, root, eff, doSlowScan, log)
	record("proto", sz, ok)
	p.reclaimSlab()

	sz, ok = p.pruneNodeDepsRoot(ctx, root, eff, doSlowScan, log)
	record("node-deps", sz, ok)
	p.reclaimSlab()

	if !doSlowScan {
		return 0
	}
	sz, ok = p.pruneMiseRoot(ctx, root, eff, log)
	record("mise", sz, ok)
	p.reclaimSlab()

	sz, ok = p.pruneGoModRoot(ctx, root, eff, log)
	record("go-mod", sz, ok)
	p.reclaimSlab()

	return diskUsageExceptRoot(ctx, root, walked)
}

// fsPressure returns the used percent of the filesystem holding
// path — the max of the block and inode ratios. Inode exhaustion
// (hundreds of thousands of tiny cache files) trips ENOSPC long
// before the byte count looks full, so either signal must escalate
// the prune. ok=false when statfs fails — the caller keeps the
// normal limits.
func (p *Pruner) fsPressure(path string) (pct float64, ok bool) {
	var st syscall.Statfs_t
	if err := p.cfg.statfsFn(path, &st); err != nil {
		return 0, false
	}
	var diskPct, inodePct float64
	// Free > total wraps uint64 to ~2^64 → a bogus ratio that would
	// escalate to crit on a healthy fs (btrfs/XFS can report this).
	// Saturate instead of subtracting blind. The free-side field is
	// Bavail, not Bfree — blocks reserved for root don't count as
	// usable by the unprivileged task-container writers this prune
	// protects, so unprivileged-free is the safer signal (the same
	// choice workerhygiene's ctr-ingest-GC disk trigger makes).
	if st.Blocks > 0 && st.Bavail <= st.Blocks {
		diskPct = float64(st.Blocks-st.Bavail) / float64(st.Blocks) * 100
	}
	if st.Files > 0 && st.Ffree <= st.Files {
		inodePct = float64(st.Files-st.Ffree) / float64(st.Files) * 100
	}
	return max(diskPct, inodePct), true
}

// escalatedLimits returns the effective prune config for one
// shared-cache: the configured knobs unchanged under normal fs
// pressure, tightened once DiskHighPct/DiskCritPct are crossed (see
// their doc). Pressure is measured on sc itself — every pvc-* dir
// could in principle sit on a different filesystem.
func (p *Pruner) escalatedLimits(sc string, log *slog.Logger) Config {
	eff := p.cfg
	pct, ok := p.fsPressure(sc)
	if !ok || pct < eff.DiskHighPct {
		return eff
	}
	crit := pct >= eff.DiskCritPct
	ages := []*time.Duration{
		&eff.GoBuildMaxAge, &eff.ArtifactMaxAge, &eff.StaleMaxAge,
		&eff.GraphMaxAge, &eff.ToolMaxAge,
		&eff.NodeDepsDirMaxAge, &eff.NodeDepsLockAge,
	}
	for _, d := range ages {
		if crit {
			// Emergency: nearly every file in a prunable bucket is
			// stale. A small floor (not 0) keeps artifacts younger
			// than ccCritFloorAge — a lock file or staging dir being
			// written THIS minute by an in-flight install —
			// undeletable even under crit pressure.
			*d = ccCritFloorAge
		} else {
			*d /= 2 // high: prune twice as eagerly as scheduled
		}
	}
	// Size caps engage at their LOW marks — under pressure the trim
	// trigger and the trim target collapse to the low watermark.
	eff.GoBuildHighMark = eff.GoBuildLowMark
	eff.BuildHighMark = eff.BuildLowMark
	eff.TurboHighMark = eff.TurboLowMark
	eff.NodeDepsHighMark = eff.NodeDepsLowMark
	level := "high"
	if crit {
		level = "crit"
	}
	log.Warn("fs pressure — escalating shared-cache prune",
		"usedPct", pct, "pressureLevel", level)
	return eff
}

// enforcePerms is `chown 4294967294:4294967294 "$SC" "$SC"/* &&
// chmod 0777` — roots only, never recursive (see header comment).
// Failures are best-effort like the script's `&&`, but Debug-logged:
// a silently unenforced ownership invariant is how cache writes
// start landing as root.
func (p *Pruner) enforcePerms(sc string, log *slog.Logger) {
	scRoot, err := openDirRootNoSymlink(sc)
	if err != nil {
		log.Debug("cannot open shared-cache root — perms not enforced",
			"cacheRoot", sc, "error", err)
		return
	}
	defer func() { _ = scRoot.Close() }()
	p.enforcePermsRoot(scRoot, log.With("cacheRoot", sc))
}

func (p *Pruner) enforcePermsRoot(scRoot *os.Root, log *slog.Logger) {
	targets := []string{"."}
	if entries, err := fs.ReadDir(scRoot.FS(), "."); err == nil {
		for _, e := range entries {
			name := e.Name()
			// Lstat each candidate relative to scRoot — only real
			// directories get the top-level perm invariant.
			fi, err := scRoot.Lstat(name)
			if err != nil {
				continue // raced away between ReadDir and Lstat
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				continue
			}
			targets = append(targets, name)
		}
	} else {
		log.Debug("cannot list shared-cache — perms enforced on root only",
			"error", err)
	}
	for _, t := range targets {
		mode := p.cfg.Mode
		switch t {
		case ".", "pr":
			mode = concourse.SharedRootPerm
		case "nx":
			mode = concourse.NxCachePerm
		}
		// fd-based: open O_NOFOLLOW relative to scRoot + Fchown/Fchmod
		// on the held fd — blocks both escaping and intra-root symlinks.
		if err := enforceDirPermsRootFD(scRoot, t, p.cfg.OwnerUID, p.cfg.OwnerGID, mode); err != nil {
			log.Debug("perm invariant not enforced",
				"path", t, "error", err)
		}
	}
}
