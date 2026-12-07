// sweep.go — the sweep orchestration: the pvc-*/shared-cache walk,
// the per-cache prune order, fs-pressure escalation (statfs →
// high/crit tightened limits), global 45->35 GiB safety cap, and the
// one-level ownership/perm invariant enforced before pruning, all pinned
// via *os.Root.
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
	"syscall"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
)

func stepHeartbeat(ctx context.Context) bool {
	cycle.Heartbeat(ctx)
	return ctx.Err() != nil
}

func (p *Pruner) reclaimSlab() {
	if p.cfg.reclaimSlabFn != nil {
		p.cfg.reclaimSlabFn()
	}
}

// Sweep runs one prune pass over every pvc-*/shared-cache under
// openebsRoot and updates the Concourse PVC usage gauges
// (baggageclaim, trash, shared-cache, and per-bucket breakdown).
// The name check is the orphan sweeper's strict pvc-<uuid> belt
// (pvcNameRe) — a hand-made pvc-* dir or a stray pvc-* file is not a
// worker volume and gets no chown/chmod/prune. Non-matching dirs,
// symlinked pvc/shared-cache dirs, and non-Concourse PVCs (lacking
// shared-cache and .trash-*) are skipped.
func (p *Pruner) currentConfig() Config {
	if p.reloader == nil {
		return p.cfg
	}
	base := p.initBase
	base.OwnerUID = p.cfg.OwnerUID
	base.OwnerGID = p.cfg.OwnerGID
	base.Mode = p.cfg.Mode
	base.TrashInterval = p.cfg.TrashInterval
	base.TrashMinAge = p.cfg.TrashMinAge
	base.SlowScanInterval = p.cfg.SlowScanInterval
	base.BaggageclaimWalkTimeout = p.cfg.BaggageclaimWalkTimeout
	base.statfsFn = p.cfg.statfsFn
	base.reclaimSlabFn = p.cfg.reclaimSlabFn
	base.baggageclaimWalkFn = p.cfg.baggageclaimWalkFn
	base.Clock = p.cfg.Clock
	base.ConfigPath = p.cfg.ConfigPath
	pf := p.reloader.Get()
	return applyPolicy(base, pf, p.cfg.envOverrides)
}

func (p *Pruner) Sweep(ctx context.Context, openebsRoot string) error {
	cfg := p.currentConfig()
	genBefore := p.trashGen.Load()
	now := cfg.Clock.Now()
	root, err := openDirRootNoSymlink(openebsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			p.setBaggageclaimBytesIfUnchanged(0, genBefore)
			p.setTrashBytesIfUnchanged(0, genBefore)
			p.sharedCacheBytes.Set(0)
			for b := range newBucketTotalsMap() {
				p.sharedCacheBucketBytes.WithLabelValues(b).Set(0)
			}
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
	pressure, pressureOK := fsPressureWith(cfg, openebsRoot)
	doSlowScan := p.shouldRunSlowScanWith(cfg, now, pressure, pressureOK)
	var bucketTotals map[string]uint64
	if doSlowScan {
		bucketTotals = newBucketTotalsMap()
	}
	var trashIndicatorTotal, sharedCacheTotal uint64
	type concoursePVCRef struct {
		name        string
		hasOverlays bool
	}
	var concoursePVCs []concoursePVCRef
	for _, e := range entries {
		if stepHeartbeat(ctx) {
			p.cycles.WithLabelValues("abort").Inc()
			return ctx.Err()
		}
		if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 || !pvcNameRe.MatchString(e.Name()) {
			continue
		}
		pvcRoot, err := openSubRootNoSymlink(root, e.Name())
		if err != nil {
			continue
		}
		isConcourse, hasOverlays, tr, sc := p.processConcoursePVCSharedCacheWith(ctx, cfg, pvcRoot, filepath.Join(openebsRoot, e.Name()), doSlowScan, bucketTotals)
		_ = pvcRoot.Close()
		trashIndicatorTotal += tr
		sharedCacheTotal += sc
		if isConcourse {
			concoursePVCs = append(concoursePVCs, concoursePVCRef{
				name:        e.Name(),
				hasOverlays: hasOverlays,
			})
		}
	}
	if err := ctx.Err(); err != nil {
		p.cycles.WithLabelValues("abort").Inc()
		return err
	}
	if doSlowScan {
		// Publish shared-cache totals and per-bucket breakdowns BEFORE the
		// heavy baggageclaim/overlay walk so a slow or timed-out baggageclaim
		// walk never starves shared-cache metrics or blocks future sweeps.
		p.sharedCacheBytes.Set(float64(sharedCacheTotal))
		for b, v := range bucketTotals {
			p.sharedCacheBucketBytes.WithLabelValues(b).Set(float64(v))
		}
		p.markSlowScan(now)
	}
	p.setTrashBytesIfUnchanged(trashIndicatorTotal, genBefore)

	if doSlowScan {
		if len(concoursePVCs) == 0 {
			p.setBaggageclaimBytesIfUnchanged(0, genBefore)
		} else {
			bcCtx, bcCancel := context.WithTimeout(ctx, cfg.BaggageclaimWalkTimeout)
			var baggageclaimTotal uint64
			for _, pvc := range concoursePVCs {
				if bcCtx.Err() != nil {
					break
				}
				cycle.Heartbeat(ctx)
				pvcRoot, oerr := openSubRootNoSymlink(root, pvc.name)
				if oerr != nil {
					continue
				}
				baggageclaimTotal += p.walkConcourseBaggageclaimRoot(bcCtx, cfg, pvcRoot, pvc.hasOverlays)
				_ = pvcRoot.Close()
			}
			bcErr := bcCtx.Err()
			bcCancel()
			if err := ctx.Err(); err != nil {
				p.cycles.WithLabelValues("abort").Inc()
				return err
			}
			if bcErr != nil {
				logger().With("subsystem", "concourse-cache").Warn(
					"baggageclaim disk-usage walk timed out — keeping shared-cache metrics and advancing sweep",
					"timeout", cfg.BaggageclaimWalkTimeout,
					"partialGiB", float64(baggageclaimTotal)/(1<<30))
			} else {
				p.setBaggageclaimBytesIfUnchanged(baggageclaimTotal, genBefore)
			}
		}
	}
	p.reclaimSlab()
	p.cycles.WithLabelValues("ok").Inc()
	return nil
}

func (p *Pruner) shouldRunSlowScanWith(cfg Config, now time.Time, pressure float64, pressureOK bool) bool {
	if pressureOK && pressure >= cfg.SlowScanPressurePct {
		return true
	}
	p.slowScanMu.Lock()
	defer p.slowScanMu.Unlock()
	return p.lastSlowScan.IsZero() || now.Sub(p.lastSlowScan) >= cfg.SlowScanInterval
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

// processConcoursePVCSharedCacheWith prunes shared-cache inside pvcRoot
// (if present) and returns (isConcourse, hasOverlays, trashIndicatorBytes,
// sharedCacheBytes). PVCs without shared-cache and without .trash-* are
// non-Concourse volumes (e.g. Garage/CNPG/Loki) and return false/zeroes.
func (p *Pruner) processConcoursePVCSharedCacheWith(ctx context.Context, cfg Config, pvcRoot *os.Root, pvcDisplay string, doSlowScan bool, bucketTotals map[string]uint64) (isConcourse, hasOverlays bool, trashBytes, sharedCacheBytes uint64) {
	pvcEntries, err := fs.ReadDir(pvcRoot.FS(), ".")
	if err != nil {
		return false, false, 0, 0
	}
	hasSharedCache := false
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
		return false, false, 0, 0
	}
	trashBytes = trashDirs * 4096

	if hasSharedCache {
		if scRoot, err := openSubRootNoSymlink(pvcRoot, concourse.SharedCacheName); err == nil {
			sharedCacheBytes = p.pruneSharedCacheRootWith(ctx, cfg, scRoot, filepath.Join(pvcDisplay, concourse.SharedCacheName), doSlowScan, bucketTotals)
			_ = scRoot.Close()
		}
	}
	return true, hasOverlays, trashBytes, sharedCacheBytes
}

func (p *Pruner) walkConcourseBaggageclaimRoot(ctx context.Context, cfg Config, pvcRoot *os.Root, hasOverlays bool) uint64 {
	pvcEntries, err := fs.ReadDir(pvcRoot.FS(), ".")
	if err != nil {
		return 0
	}
	var pvcDev uint64
	if stInfo, err := pvcRoot.Stat("."); err == nil {
		if st, ok := stInfo.Sys().(*syscall.Stat_t); ok {
			pvcDev = st.Dev
		}
	}
	walkFn := cfg.baggageclaimWalkFn
	if walkFn == nil {
		walkFn = diskUsageSameDevDedupeRoot
	}
	var baggageclaimBytes uint64
	seenInos := map[uint64]struct{}{}
	for _, pe := range pvcEntries {
		if ctx.Err() != nil {
			return baggageclaimBytes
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
				baggageclaimBytes += walkFn(ctx, subRoot, pvcDev, seenInos)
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
	return baggageclaimBytes
}

func (p *Pruner) pruneSharedCacheRootWith(ctx context.Context, cfg Config, scRoot *os.Root, scDisplay string, doSlowScan bool, bucketTotals map[string]uint64) uint64 {
	log := logger().With("subsystem", "concourse-cache", "cacheRoot", scDisplay)
	enforcePermsRootWith(cfg, scRoot, log)
	eff, pct, pressured := escalatedLimitsWithStatusCfg(cfg, scDisplay, log)

	// Open pr before walking scRoot so partition accounting knows whether
	// "pr" will be summed by prRoot directly (when pr is a real directory)
	// vs counted as an entry on scRoot (if pr is a symlink or file).
	prRoot, prErr := openSubRootNoSymlink(scRoot, "pr")
	if prRoot != nil {
		defer func() { _ = prRoot.Close() }()
	}
	mainBytes, mainBuckets := p.prunePartitionBucketsRoot(ctx, scRoot, eff, doSlowScan, prErr == nil, log)
	if stepHeartbeat(ctx) {
		return 0
	}

	var prBytes uint64
	var prBuckets map[string]uint64
	if prErr == nil {
		prLog := log.With("partition", "pr")
		enforcePermsRootWith(cfg, prRoot, prLog)
		prBytes, prBuckets = p.prunePartitionBucketsRoot(ctx, prRoot, prPartitionLimits(eff), doSlowScan, false, prLog)
	}
	if !doSlowScan || stepHeartbeat(ctx) {
		return 0
	}

	total := mainBytes + prBytes
	// Global safety cap: even when nodefs < 75%, if total shared-cache
	// exceeds GlobalHighMark (default 45 GiB), run a local DiskHigh pass
	// targeting GlobalLowMark (default 35 GiB).
	if cfg.GlobalHighMark > 0 && int64(total) > cfg.GlobalHighMark && ctx.Err() == nil {
		log.Warn("shared-cache exceeds global safety cap — running local DiskHigh pass",
			"totalGiB", float64(total)/(1<<30),
			"globalHighGiB", float64(cfg.GlobalHighMark)/(1<<30),
			"globalLowGiB", float64(cfg.GlobalLowMark)/(1<<30))
		crit := pressured && pct >= cfg.DiskCritPct
		if !pressured {
			highEff := applyPressureLimits(cfg, false)
			mainBytes, mainBuckets = p.prunePartitionBucketsRoot(ctx, scRoot, highEff, true, prErr == nil, log)
			if prErr == nil && !stepHeartbeat(ctx) {
				prLog := log.With("partition", "pr")
				prBytes, prBuckets = p.prunePartitionBucketsRoot(ctx, prRoot, prPartitionLimits(highEff), true, false, prLog)
			}
			total = mainBytes + prBytes
		}
		if cfg.GlobalLowMark > 0 && int64(total) > cfg.GlobalLowMark && !stepHeartbeat(ctx) {
			targetEff := scaleMarksForTarget(applyPressureLimits(cfg, crit), total, uint64(cfg.GlobalLowMark))
			mainBytes, mainBuckets = p.prunePartitionBucketsRoot(ctx, scRoot, targetEff, true, prErr == nil, log)
			if prErr == nil && !stepHeartbeat(ctx) {
				prLog := log.With("partition", "pr")
				prBytes, prBuckets = p.prunePartitionBucketsRoot(ctx, prRoot, prPartitionLimits(targetEff), true, false, prLog)
			}
			total = mainBytes + prBytes
		}
	}

	if bucketTotals != nil {
		for b, v := range mainBuckets {
			bucketTotals[b] += v
		}
		for b, v := range prBuckets {
			bucketTotals[b] += v
		}
	}
	return total
}

func halfMark(v int64) int64 {
	if v <= 0 {
		return v
	}
	return max(1, v/2)
}

func scaleMark(v int64, target, curTotal uint64) int64 {
	if v <= 0 || curTotal == 0 || target >= curTotal {
		return v
	}
	capped := min(v, int64(curTotal))
	scaled := int64(float64(capped) * (float64(target) / float64(curTotal)))
	return max(1, scaled)
}

func scaleGoModMark(v int64, target, curTotal uint64, floor int64) int64 {
	scaled := scaleMark(v, target, curTotal)
	if v >= ccGoModLowPressure {
		return max(scaled, min(v, floor))
	}
	return scaled
}

func scaleMarksForTarget(cfg Config, curTotal, target uint64) Config {
	cfg.GoBuildHighMark = scaleMark(cfg.GoBuildHighMark, target, curTotal)
	cfg.GoBuildLowMark = scaleMark(cfg.GoBuildLowMark, target, curTotal)
	cfg.CasPkgsHighMark = scaleMark(cfg.CasPkgsHighMark, target, curTotal)
	cfg.CasPkgsLowMark = scaleMark(cfg.CasPkgsLowMark, target, curTotal)
	cfg.BuildHighMark = scaleMark(cfg.BuildHighMark, target, curTotal)
	cfg.BuildLowMark = scaleMark(cfg.BuildLowMark, target, curTotal)
	cfg.TurboHighMark = scaleMark(cfg.TurboHighMark, target, curTotal)
	cfg.TurboLowMark = scaleMark(cfg.TurboLowMark, target, curTotal)
	cfg.GoPathHighMark = scaleMark(cfg.GoPathHighMark, target, curTotal)
	cfg.GoPathLowMark = scaleMark(cfg.GoPathLowMark, target, curTotal)
	cfg.BunHighMark = scaleMark(cfg.BunHighMark, target, curTotal)
	cfg.BunLowMark = scaleMark(cfg.BunLowMark, target, curTotal)
	cfg.NodeDepsHighMark = scaleMark(cfg.NodeDepsHighMark, target, curTotal)
	cfg.NodeDepsLowMark = scaleMark(cfg.NodeDepsLowMark, target, curTotal)
	cfg.NodeDepsManifestsHighMark = scaleMark(cfg.NodeDepsManifestsHighMark, target, curTotal)
	cfg.NodeDepsManifestsLowMark = scaleMark(cfg.NodeDepsManifestsLowMark, target, curTotal)
	cfg.NodeDepsOverlaysHighMark = scaleMark(cfg.NodeDepsOverlaysHighMark, target, curTotal)
	cfg.NodeDepsOverlaysLowMark = scaleMark(cfg.NodeDepsOverlaysLowMark, target, curTotal)
	cfg.MiseHighMark = scaleMark(cfg.MiseHighMark, target, curTotal)
	cfg.MiseLowMark = scaleMark(cfg.MiseLowMark, target, curTotal)
	cfg.GoModHighMark = scaleGoModMark(cfg.GoModHighMark, target, curTotal, ccGoModGlobalHighFloor)
	cfg.GoModLowMark = scaleGoModMark(cfg.GoModLowMark, target, curTotal, ccGoModGlobalLowFloor)
	return cfg
}

func prPartitionLimits(cfg Config) Config {
	cfg.GoBuildHighMark = halfMark(cfg.GoBuildHighMark)
	cfg.GoBuildLowMark = halfMark(cfg.GoBuildLowMark)
	cfg.CasPkgsHighMark = halfMark(cfg.CasPkgsHighMark)
	cfg.CasPkgsLowMark = halfMark(cfg.CasPkgsLowMark)
	cfg.BuildHighMark = halfMark(cfg.BuildHighMark)
	cfg.BuildLowMark = halfMark(cfg.BuildLowMark)
	cfg.TurboHighMark = halfMark(cfg.TurboHighMark)
	cfg.TurboLowMark = halfMark(cfg.TurboLowMark)
	cfg.GoPathHighMark = halfMark(cfg.GoPathHighMark)
	cfg.GoPathLowMark = halfMark(cfg.GoPathLowMark)
	cfg.BunHighMark = halfMark(cfg.BunHighMark)
	cfg.BunLowMark = halfMark(cfg.BunLowMark)
	cfg.NodeDepsHighMark = halfMark(cfg.NodeDepsHighMark)
	cfg.NodeDepsLowMark = halfMark(cfg.NodeDepsLowMark)
	cfg.NodeDepsManifestsHighMark = halfMark(cfg.NodeDepsManifestsHighMark)
	cfg.NodeDepsManifestsLowMark = halfMark(cfg.NodeDepsManifestsLowMark)
	cfg.NodeDepsOverlaysHighMark = halfMark(cfg.NodeDepsOverlaysHighMark)
	cfg.NodeDepsOverlaysLowMark = halfMark(cfg.NodeDepsOverlaysLowMark)
	cfg.MiseHighMark = halfMark(cfg.MiseHighMark)
	cfg.MiseLowMark = halfMark(cfg.MiseLowMark)
	cfg.GoModHighMark = halfMark(cfg.GoModHighMark)
	cfg.GoModLowMark = halfMark(cfg.GoModLowMark)
	return cfg
}

func (p *Pruner) prunePartitionBucketsRoot(ctx context.Context, root *os.Root, eff Config, doSlowScan, skipPR bool, log *slog.Logger) (uint64, map[string]uint64) {
	if stepHeartbeat(ctx) {
		return 0, nil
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
		return 0, nil
	}

	// cas-pkgs: flock-protected hardlink pool TTL + LRU cap.
	sz, ok := p.pruneCasPkgsRoot(ctx, root, eff, log)
	record("cas-pkgs", sz, ok)
	if stepHeartbeat(ctx) {
		return 0, nil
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
			return 0, nil
		}
		sz, ok = p.pruneAgeBucketRoot(ctx, root, b, eff.ArtifactMaxAge, true, doSlowScan, log)
		record(b, sz, ok)
	}
	if stepHeartbeat(ctx) {
		return 0, nil
	}
	sz, ok = p.pruneCtrfRoot(ctx, root, eff.ArtifactMaxAge, eff.CtrfLedgerMaxBytes, doSlowScan, log)
	record("ctrf", sz, ok)
	if stepHeartbeat(ctx) {
		return 0, nil
	}
	p.reclaimSlab()

	// affected: 72h files, no dir cleanup.
	sz, ok = p.pruneAgeBucketRoot(ctx, root, "affected", eff.StaleMaxAge, false, doSlowScan, log)
	record("affected", sz, ok)
	if stepHeartbeat(ctx) {
		return 0, nil
	}

	// go (GOPATH): 72h files + 2->1 GiB cap.
	sz, ok = p.pruneAndCapBucketFilesRoot(ctx, root, "go", eff.GoPathMaxAge, eff.GoPathHighMark, eff.GoPathLowMark, log)
	record("go", sz, ok)
	if stepHeartbeat(ctx) {
		return 0, nil
	}

	// ci-tool: keep latest 3 ci-tool-* binaries, prune older excess >60m.
	sz, ok = p.pruneCiToolRoot(ctx, root, eff, doSlowScan, log)
	record("ci-tool", sz, ok)

	// nx + moon + turbo task-graph caches: 8d files + empty dirs;
	// turbo also enforces its 4GiB -> 2GiB file cap in one pass.
	for _, b := range []string{"nx", "moon"} {
		if stepHeartbeat(ctx) {
			return 0, nil
		}
		sz, ok = p.pruneAgeBucketRoot(ctx, root, b, eff.GraphMaxAge, true, doSlowScan, log)
		record(b, sz, ok)
	}
	if stepHeartbeat(ctx) {
		return 0, nil
	}
	sz, ok = p.pruneAndCapBucketFilesRoot(ctx, root, "turbo",
		eff.GraphMaxAge, eff.TurboHighMark, eff.TurboLowMark, log)
	record("turbo", sz, ok)
	if stepHeartbeat(ctx) {
		return 0, nil
	}
	p.reclaimSlab()

	// Scanner/tool/package caches: 15d files + empty dirs (bun uses its
	// dedicated LRU + companion-symlink pruner with a 5->3 GiB cap).
	sz, ok = p.pruneBunRoot(ctx, root, eff, log)
	record("bun", sz, ok)
	if stepHeartbeat(ctx) {
		return 0, nil
	}
	for _, b := range []string{"trivy", "sonar", "golangci-lint",
		"uv", "pip", "bin", "py-tools", "uv-tools",
		"npm", "pnpm", "cargo"} {
		if stepHeartbeat(ctx) {
			return 0, nil
		}
		sz, ok = p.pruneAgeBucketRoot(ctx, root, b, eff.ToolMaxAge, true, doSlowScan, log)
		record(b, sz, ok)
	}
	if stepHeartbeat(ctx) {
		return 0, nil
	}
	sz, ok = p.pruneProtoRoot(ctx, root, eff, doSlowScan, log)
	record("proto", sz, ok)
	if stepHeartbeat(ctx) {
		return 0, nil
	}
	p.reclaimSlab()

	sz, ok = p.pruneNodeDepsRoot(ctx, root, eff, doSlowScan, log)
	record("node-deps", sz, ok)
	if stepHeartbeat(ctx) {
		return 0, nil
	}
	p.reclaimSlab()

	if !doSlowScan {
		return 0, nil
	}
	sz, ok = p.pruneMiseRoot(ctx, root, eff, log)
	record("mise", sz, ok)
	if stepHeartbeat(ctx) {
		return 0, nil
	}
	p.reclaimSlab()

	sz, ok = p.pruneGoModRoot(ctx, root, eff, log)
	record("go-mod", sz, ok)
	if stepHeartbeat(ctx) {
		return 0, nil
	}
	p.reclaimSlab()

	return summarizePartitionUsageRoot(ctx, root, walked, skipPR)
}

func summarizePartitionUsageRoot(ctx context.Context, root *os.Root, walked map[string]uint64, skipPR bool) (uint64, map[string]uint64) {
	buckets := make(map[string]uint64, len(walked)+1)
	var total uint64
	for k, v := range walked {
		if skipPR && k == "pr" {
			continue
		}
		total += v
		buckets[canonicalSharedCacheBucket(k)] += v
	}

	if fi, err := root.Stat("."); err == nil {
		b := entryBlocks(fi)
		total += b
		buckets["other"] += b
	}
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return total, buckets
	}
	for _, e := range entries {
		if stepHeartbeat(ctx) {
			return total, buckets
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
	}
	return total, buckets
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
				if rerr := removeTreeRoot(dirRoot, name); rerr == nil {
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
				rerr = removeTreeRoot(dirRoot, it.name)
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

// fsPressure returns the used percent of the filesystem holding
// path — the max of the block and inode ratios. Inode exhaustion
// (hundreds of thousands of tiny cache files) trips ENOSPC long
// before the byte count looks full, so either signal must escalate
// the prune. ok=false when statfs fails — the caller keeps the
// normal limits.
func (p *Pruner) fsPressure(path string) (pct float64, ok bool) {
	return fsPressureWith(p.currentConfig(), path)
}

func fsPressureWith(cfg Config, path string) (pct float64, ok bool) {
	var st syscall.Statfs_t
	if err := cfg.statfsFn(path, &st); err != nil {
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

func applyPressureLimits(eff Config, crit bool) Config {
	ages := []*time.Duration{
		&eff.GoBuildMaxAge, &eff.ArtifactMaxAge, &eff.StaleMaxAge,
		&eff.GraphMaxAge, &eff.ToolMaxAge, &eff.GoPathMaxAge,
		&eff.BunMaxAge, &eff.BunGraceAge,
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
	if crit {
		casCrit := eff.CasPkgsCritMaxAge
		if casCrit <= 0 {
			casCrit = ccCasPkgsCritMaxAge
		}
		miseCrit := eff.MiseCritMaxAge
		if miseCrit <= 0 {
			miseCrit = ccMiseCritMaxAge
		}
		eff.CasPkgsMaxAge = min(eff.CasPkgsMaxAge, casCrit)
		eff.MiseMaxAge = min(eff.MiseMaxAge, miseCrit)
	} else {
		eff.CasPkgsMaxAge /= 2
	}
	// Size caps engage at their LOW marks — under pressure the trim
	// trigger and the trim target collapse to the low watermark.
	eff.GoBuildHighMark = eff.GoBuildLowMark
	eff.BuildHighMark = eff.BuildLowMark
	eff.TurboHighMark = eff.TurboLowMark
	eff.GoPathHighMark = eff.GoPathLowMark
	eff.BunHighMark = eff.BunLowMark
	eff.NodeDepsHighMark = eff.NodeDepsLowMark
	eff.NodeDepsManifestsHighMark = eff.NodeDepsManifestsLowMark
	eff.NodeDepsOverlaysHighMark = eff.NodeDepsOverlaysLowMark
	eff.CasPkgsHighMark = eff.CasPkgsLowMark
	misePHigh := eff.MisePressureHighMark
	if misePHigh <= 0 {
		misePHigh = ccMiseHighPressure
	}
	misePLow := eff.MisePressureLowMark
	if misePLow <= 0 {
		misePLow = ccMiseLowPressure
	}
	goModPHigh := eff.GoModPressureHighMark
	if goModPHigh <= 0 {
		goModPHigh = ccGoModHighPressure
	}
	goModPLow := eff.GoModPressureLowMark
	if goModPLow <= 0 {
		goModPLow = ccGoModLowPressure
	}
	eff.MiseHighMark = min(eff.MiseHighMark, misePHigh)
	eff.MiseLowMark = min(eff.MiseLowMark, min(eff.MiseHighMark, misePLow))
	eff.GoModHighMark = min(eff.GoModHighMark, goModPHigh)
	eff.GoModLowMark = min(eff.GoModLowMark, min(eff.GoModHighMark, goModPLow))
	return eff
}

// escalatedLimits returns the effective prune config for one
// shared-cache: the configured knobs unchanged under normal fs
// pressure, tightened once DiskHighPct/DiskCritPct are crossed (see
// their doc). Pressure is measured on sc itself — every pvc-* dir
// could in principle sit on a different filesystem.
func (p *Pruner) escalatedLimits(sc string, log *slog.Logger) Config {
	eff, _, _ := p.escalatedLimitsWithStatus(sc, log)
	return eff
}

func (p *Pruner) escalatedLimitsWithStatus(sc string, log *slog.Logger) (Config, float64, bool) {
	return escalatedLimitsWithStatusCfg(p.currentConfig(), sc, log)
}

func escalatedLimitsWithStatusCfg(cfg Config, sc string, log *slog.Logger) (Config, float64, bool) {
	eff := cfg
	pct, ok := fsPressureWith(cfg, sc)
	if !ok || pct < eff.DiskHighPct {
		return eff, pct, false
	}
	crit := pct >= eff.DiskCritPct
	eff = applyPressureLimits(eff, crit)
	level := "high"
	if crit {
		level = "crit"
	}
	log.Warn("fs pressure — escalating shared-cache prune",
		"usedPct", pct, "pressureLevel", level)
	return eff, pct, true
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
	enforcePermsRootWith(p.currentConfig(), scRoot, log)
}

func enforcePermsRootWith(cfg Config, scRoot *os.Root, log *slog.Logger) {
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
		mode := cfg.Mode
		switch t {
		case ".", "pr":
			mode = concourse.SharedRootPerm
		case "nx":
			mode = concourse.NxCachePerm
		}
		// fd-based: open O_NOFOLLOW relative to scRoot + Fchown/Fchmod
		// on the held fd — blocks both escaping and intra-root symlinks.
		if err := enforceDirPermsRootFD(scRoot, t, cfg.OwnerUID, cfg.OwnerGID, mode); err != nil {
			log.Debug("perm invariant not enforced",
				"path", t, "error", err)
		}
	}
}
