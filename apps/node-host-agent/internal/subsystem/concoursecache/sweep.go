// sweep.go — top-level sweep orchestration: pvc-*/shared-cache walk,
// slow-scan gating, trash/baggageclaim gauge updates, and baggageclaim du.
package concoursecache

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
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
	copyRuntimeConfig(&base, &p.cfg)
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

	pressure, pressureOK := fsPressureWith(cfg, openebsRoot)
	diskHigh := pressureOK && pressure >= cfg.DiskHighPct
	diskCrit := pressureOK && pressure >= cfg.DiskCritPct
	if p.shouldDeferForCPUPressure(cfg, pressure, pressureOK, diskHigh) {
		p.cycles.WithLabelValues("ok").Inc()
		return nil
	}
	ctx = withWalkPacer(ctx, newWalkPacer(cfg, openebsRoot, pacerModeSweep, diskHigh, diskCrit))

	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		p.cycles.WithLabelValues("abort").Inc()
		return err
	}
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
		p.markSlowScanIfUnchanged(now, genBefore)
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

func (p *Pruner) shouldDeferForCPUPressure(cfg Config, pressure float64, pressureOK, diskHigh bool) bool {
	if diskHigh || cfg.PSICPUBackoffPct <= 0 || cfg.PSIFile == "" {
		p.psiDeferMu.Lock()
		p.psiDeferred = 0
		p.psiDeferMu.Unlock()
		return false
	}
	_, avg60, ok := readCPUPressure(cfg.PSIFile)
	if !ok || avg60 < cfg.PSICPUBackoffPct {
		p.psiDeferMu.Lock()
		p.psiDeferred = 0
		p.psiDeferMu.Unlock()
		return false
	}
	p.psiDeferMu.Lock()
	if p.psiDeferred < cfg.PSICPUDeferMax {
		p.psiDeferred++
		deferred := p.psiDeferred
		p.psiDeferMu.Unlock()
		logger().With("subsystem", "concourse-cache").Info(
			"concourse-cache: deferring non-critical sweep under CPU PSI",
			"cpuPSIAvg60", avg60,
			"threshold", cfg.PSICPUBackoffPct,
			"diskUsedPct", pressure,
			"diskPressureKnown", pressureOK,
			"deferred", deferred,
			"maxDefer", cfg.PSICPUDeferMax)
		return true
	}
	p.psiDeferred = 0
	p.psiDeferMu.Unlock()
	logger().With("subsystem", "concourse-cache").Info(
		"concourse-cache: running sweep after max CPU PSI deferrals",
		"cpuPSIAvg60", avg60,
		"threshold", cfg.PSICPUBackoffPct,
		"maxDefer", cfg.PSICPUDeferMax)
	return false
}

func (p *Pruner) shouldRunSlowScanWith(cfg Config, now time.Time, pressure float64, pressureOK bool) bool {
	if pressureOK && pressure >= cfg.SlowScanPressurePct {
		return true
	}
	p.slowScanMu.Lock()
	defer p.slowScanMu.Unlock()
	return p.lastSlowScan.IsZero() || now.Sub(p.lastSlowScan) >= cfg.SlowScanInterval
}

func (p *Pruner) markSlowScanIfUnchanged(now time.Time, genBefore uint64) {
	p.trashGaugeMu.Lock()
	defer p.trashGaugeMu.Unlock()
	if p.trashGen.Load() != genBefore {
		return
	}
	p.markSlowScan(now)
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
	mainRes := p.prunePartitionBucketsRoot(ctx, scRoot, eff, doSlowScan, prErr == nil, nil, log)
	if stepHeartbeat(ctx) {
		return 0
	}

	var prRes partitionPruneResult
	if prErr == nil {
		prLog := log.With("partition", "pr")
		enforcePermsRootWith(cfg, prRoot, prLog)
		prRes = p.prunePartitionBucketsRoot(ctx, prRoot, prPartitionLimits(eff), doSlowScan, false, nil, prLog)
	}
	if !doSlowScan || stepHeartbeat(ctx) {
		return 0
	}

	total := mainRes.total + prRes.total
	// Global safety cap: even when nodefs < 75%, if total shared-cache
	// exceeds GlobalHighMark (default 45 GiB), run at most ONE targeted
	// safety trim pass reusing Pass 1's unwalked ("other") totals instead of
	// re-walking shared-cache 3x.
	if cfg.GlobalHighMark > 0 && int64(total) > cfg.GlobalHighMark && ctx.Err() == nil {
		log.Warn("shared-cache exceeds global safety cap — running local DiskHigh pass",
			"totalGiB", float64(total)/(1<<30),
			"globalHighGiB", float64(cfg.GlobalHighMark)/(1<<30),
			"globalLowGiB", float64(cfg.GlobalLowMark)/(1<<30))
		crit := pressured && pct >= cfg.DiskCritPct
		trimEff := applyPressureLimits(cfg, crit)
		estTotal := estimatePartitionAfterCap(mainRes.buckets, trimEff)
		if prErr == nil {
			estTotal += estimatePartitionAfterCap(prRes.buckets, prPartitionLimits(trimEff))
		}
		if cfg.GlobalLowMark > 0 && int64(estTotal) > cfg.GlobalLowMark {
			trimEff = scaleMarksForTarget(trimEff, estTotal, uint64(cfg.GlobalLowMark))
		}
		mainRes = p.prunePartitionBucketsRoot(ctx, scRoot, trimEff, true, prErr == nil, mainRes.unwalked, log)
		if prErr == nil && !stepHeartbeat(ctx) {
			prLog := log.With("partition", "pr")
			prRes = p.prunePartitionBucketsRoot(ctx, prRoot, prPartitionLimits(trimEff), true, false, prRes.unwalked, prLog)
		}
		total = mainRes.total + prRes.total
	}

	if bucketTotals != nil {
		for b, v := range mainRes.buckets {
			bucketTotals[b] += v
		}
		for b, v := range prRes.buckets {
			bucketTotals[b] += v
		}
	}
	return total
}

func estimatePartitionAfterCap(buckets map[string]uint64, lim Config) uint64 {
	caps := map[string][2]int64{
		"go-build":  {lim.GoBuildHighMark, lim.GoBuildLowMark},
		"cas-pkgs":  {lim.CasPkgsHighMark, lim.CasPkgsLowMark},
		"turbo":     {lim.TurboHighMark, lim.TurboLowMark},
		"go":        {lim.GoPathHighMark, lim.GoPathLowMark},
		"bun":       {lim.BunHighMark, lim.BunLowMark},
		"android":   {lim.AndroidHighMark, lim.AndroidLowMark},
		"gradle":    {lim.GradleHighMark, lim.GradleLowMark},
		"bundle":    {lim.BundleHighMark, lim.BundleLowMark},
		"node-deps": {lim.NodeDepsHighMark, lim.NodeDepsLowMark},
		"mise":      {lim.MiseHighMark, lim.MiseLowMark},
		"go-mod":    {lim.GoModHighMark, lim.GoModLowMark},
	}
	var est uint64
	buildSum := buckets["build"] + buckets["build-app"]
	if lim.BuildHighMark > 0 && lim.BuildLowMark >= 0 && int64(buildSum) > lim.BuildHighMark {
		est += uint64(lim.BuildLowMark)
	} else {
		est += buildSum
	}
	for b, sz := range buckets {
		if b == "build" || b == "build-app" {
			continue
		}
		if pair, ok := caps[b]; ok && pair[0] > 0 && pair[1] >= 0 && int64(sz) > pair[0] {
			est += uint64(pair[1])
			continue
		}
		est += sz
	}
	return est
}
