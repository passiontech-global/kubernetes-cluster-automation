// prune_mobile.go — atomic/directory-safe pruning and size caps for mobile
// build caches under shared-cache: android (/shared-cache/android/{sdk-extras,user}),
// gradle (/shared-cache/gradle), and bundle (/shared-cache/bundle).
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

type atomicDirUnit struct {
	parent  *os.Root
	rel     string
	label   string
	size    int64
	modTime time.Time
	isWrap  bool
}

type bundleGemUnit struct {
	abiRoot *os.Root
	abi     string
	name    string
	kind    string // "gem" or "bundler-git"
	specRel string
	gemRel  string
	infoRel string
	extRels []string
	size    int64
	modTime time.Time
}

func newestFileOrDirModTimeRoot(ctx context.Context, root *os.Root, fallback time.Time) time.Time {
	var newest time.Time
	hasFile := false
	var visited int
	_ = fs.WalkDir(root.FS(), ".", func(_ string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
		if err != nil {
			return nil //nolint:nilerr // unreadable entries are skipped, never fatal
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil {
			if !hasFile || info.ModTime().After(newest) {
				newest = info.ModTime()
				hasFile = true
			}
		}
		return nil
	})
	if hasFile {
		return newest
	}
	return fallback
}

func isLockFile(rel string) bool {
	base := path.Base(rel)
	return strings.HasSuffix(base, ".lock") || strings.HasSuffix(base, ".lck")
}

func isGradleProtectedFile(rel string) bool {
	return isLockFile(rel) || path.Base(rel) == "gc.properties"
}

// trimOpenBucketFilesToTarget trims oldest regular files under dirRoot until at
// least freed >= curSize - targetLow (leaving protected files untouched when
// skipFn != nil), then collapses newly emptied subdirectories.
func (p *Pruner) trimOpenBucketFilesToTarget(ctx context.Context, dirRoot *os.Root, bucket string, curSize, targetLow int64, skipFn func(rel string) bool, log *slog.Logger) int64 {
	if ctx.Err() != nil || curSize <= targetLow {
		return 0
	}
	files := filesByAgeRoot(ctx, dirRoot)
	need := curSize - targetLow
	var acc, freed int64
	var deleted, failed int
	var lastErr error
	for _, f := range files {
		if ctx.Err() != nil || acc >= need {
			break
		}
		if skipFn != nil && skipFn(f.path) {
			continue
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
		p.deleteEmptyDirsRoot(ctx, dirRoot, bucket, log)
		log.Info(bucket+" trimmed",
			"files", deleted,
			"beforeGiB", float64(curSize)/(1<<30),
			"freedGiB", float64(freed)/(1<<30))
	}
	if failed > 0 {
		log.Warn(bucket+": trim removals failed", "files", failed, "error", lastErr)
	}
	return freed
}

// pruneAndroidRoot protects /shared-cache/android/sdk-extras/<tool>/<ver>
// (e.g. NDK, CMake) from partial file deletion: user/ and sdk-extras/.temp/
// are age-pruned individually, while sdk-extras/<tool>/<ver> undergoes atomic
// whole-version GC via pruneVersionedToolOpenRoot when over AndroidHighMark.
func (p *Pruner) pruneAndroidRoot(ctx context.Context, scRoot *os.Root, cfg Config, doSlowScan bool, log *slog.Logger) (uint64, bool) {
	androidRoot, err := openSubRootNoSymlink(scRoot, "android")
	if err != nil {
		return 0, false
	}
	defer func() { _ = androidRoot.Close() }()

	var preWalked map[string]uint64
	var userSz uint64
	var hasUser bool
	if userRoot, uerr := openSubRootNoSymlink(androidRoot, "user"); uerr == nil {
		hasUser = true
		userSz = p.pruneOpenAgeBucketRoot(ctx, userRoot, "android/user", cfg.AndroidMaxAge, true, doSlowScan, log)
		_ = userRoot.Close()
		if doSlowScan && ctx.Err() == nil {
			preWalked = map[string]uint64{"user": userSz}
		}
	}
	if sdkRoot, serr := openSubRootNoSymlink(androidRoot, "sdk-extras"); serr == nil {
		if tmpRoot, terr := openSubRootNoSymlink(sdkRoot, ".temp"); terr == nil {
			_ = p.pruneOpenAgeBucketRoot(ctx, tmpRoot, "android/sdk-extras/.temp", cfg.ToolMaxAge, true, false, log)
			_ = tmpRoot.Close()
		}
		_ = sdkRoot.Close()
	}
	if !doSlowScan || ctx.Err() != nil {
		return 0, false
	}

	sdkMaxAge := cfg.AndroidSDKMaxAge
	if sdkMaxAge <= 0 {
		sdkMaxAge = cfg.AndroidMaxAge
	}
	sz, ok := p.pruneVersionedToolOpenRoot(ctx, androidRoot, "android", "sdk-extras",
		cfg.AndroidHighMark, cfg.AndroidLowMark, sdkMaxAge, false, true, preWalked, log)
	if !ok || ctx.Err() != nil {
		return sz, ok
	}
	if cfg.AndroidHighMark > 0 && int64(sz) > cfg.AndroidHighMark && hasUser && userSz > 0 {
		if userRoot, uerr := openSubRootNoSymlink(androidRoot, "user"); uerr == nil {
			excess := int64(sz) - cfg.AndroidLowMark
			userTargetLow := max(int64(0), int64(userSz)-excess)
			freed := p.trimOpenBucketFilesToTarget(ctx, userRoot, "android/user", int64(userSz), userTargetLow, nil, log)
			_ = userRoot.Close()
			sz = subSat(sz, freed)
		}
	}
	return sz, true
}

func (p *Pruner) pruneGradleAgeSubdirs(ctx context.Context, gradleRoot *os.Root, maxAge time.Duration, log *slog.Logger) {
	for _, sub := range []string{"daemon", "native", "notifications", ".tmp"} {
		if ctx.Err() != nil {
			return
		}
		if subRoot, err := openSubRootNoSymlink(gradleRoot, sub); err == nil {
			_ = p.pruneOpenAgeBucketRoot(ctx, subRoot, "gradle/"+sub, maxAge, true, false, log)
			_ = subRoot.Close()
		}
	}
}

func (p *Pruner) collectAndAgePruneGradleWrapper(ctx context.Context, gradleRoot *os.Root, now time.Time, maxAge time.Duration, log *slog.Logger) ([]atomicDirUnit, []*os.Root) {
	wrapRoot, err := openSubRootNoSymlink(gradleRoot, "wrapper")
	if err != nil {
		return nil, nil
	}
	distsRoot, err := openSubRootNoSymlink(wrapRoot, "dists")
	_ = wrapRoot.Close()
	if err != nil {
		return nil, nil
	}

	var units []atomicDirUnit
	var openParents []*os.Root
	dists, err := fs.ReadDir(distsRoot.FS(), ".")
	if err != nil {
		_ = distsRoot.Close()
		return nil, nil
	}
	for _, de := range dists {
		if ctx.Err() != nil || !de.IsDir() || de.Type()&fs.ModeSymlink != 0 || strings.HasPrefix(de.Name(), ".") {
			continue
		}
		distSubRoot, derr := openSubRootNoSymlink(distsRoot, de.Name())
		if derr != nil {
			continue
		}
		hashes, herr := fs.ReadDir(distSubRoot.FS(), ".")
		if herr != nil {
			_ = distSubRoot.Close()
			continue
		}
		keptInDist := false
		for _, he := range hashes {
			if ctx.Err() != nil || !he.IsDir() || he.Type()&fs.ModeSymlink != 0 || strings.HasPrefix(he.Name(), ".") {
				continue
			}
			info, ierr := he.Info()
			if ierr != nil || info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			hashRoot, oerr := openSubRootNoSymlink(distSubRoot, he.Name())
			if oerr != nil {
				continue
			}
			modTime := newestFileOrDirModTimeRoot(ctx, hashRoot, info.ModTime())
			hsz := diskUsageRoot(ctx, hashRoot)
			_ = hashRoot.Close()
			if ctx.Err() != nil {
				_ = distSubRoot.Close()
				return units, append(openParents, distsRoot)
			}
			cycle.Heartbeat(ctx)
			if now.Sub(modTime) > maxAge {
				if rerr := removeTreeRoot(distSubRoot, he.Name()); rerr == nil {
					p.filesDeleted.WithLabelValues("gradle").Inc()
					p.bytesFreed.Add(float64(hsz))
					log.Info("gradle: expired wrapper dist removed",
						"dist", de.Name(), "hash", he.Name(), "freedGiB", float64(hsz)/(1<<30))
					continue
				}
			}
			keptInDist = true
			units = append(units, atomicDirUnit{
				parent:  distSubRoot,
				rel:     he.Name(),
				label:   "wrapper/dists/" + de.Name() + "/" + he.Name(),
				size:    int64(hsz),
				modTime: modTime,
				isWrap:  true,
			})
		}
		if keptInDist {
			openParents = append(openParents, distSubRoot)
		} else {
			_ = distSubRoot.Close()
			_ = unlinkRootNoFollow(distsRoot, de.Name(), unix.AT_REMOVEDIR)
		}
	}
	_ = distsRoot.Close()
	return units, openParents
}

func (p *Pruner) pruneOpenAgeBucketFilteredRoot(ctx context.Context, subRoot *os.Root, metricBucket, dirLabel string, now time.Time, maxAge time.Duration, skipFn func(rel string) bool, log *slog.Logger) {
	var deleted, failed int
	var freed int64
	var lastErr error
	var dirs []dirBlockInfo
	var visited int
	_ = fs.WalkDir(subRoot.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		heartbeatTick(ctx, &visited)
		if err != nil {
			log.Debug("age prune: unreadable entry skipped",
				"bucket", dirLabel, "path", rel, "error", err)
			return nil //nolint:nilerr // unreadable entries are skipped, never fatal
		}
		if d.IsDir() {
			if rel != "." && d.Type()&fs.ModeSymlink == 0 {
				var blocks uint64
				if info, ierr := d.Info(); ierr == nil {
					blocks = entryBlocks(info)
				}
				dirs = append(dirs, dirBlockInfo{path: rel, blocks: blocks})
			}
			return nil
		}
		if !d.Type().IsRegular() || (skipFn != nil && skipFn(rel)) {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			log.Debug("age prune: unreadable entry skipped",
				"bucket", dirLabel, "path", rel, "error", ierr)
			return nil //nolint:nilerr // unreadable entries are skipped, never fatal
		}
		if now.Sub(info.ModTime()) <= maxAge {
			return nil
		}
		blocks := entryBlocks(info)
		if uerr := unlinkRootNoFollow(subRoot, rel, 0); uerr == nil {
			deleted++
			freed += int64(blocks)
		} else {
			failed++
			lastErr = uerr
		}
		return nil
	})
	p.recordAgePrune(metricBucket, deleted, failed, freed, lastErr, log)
	if deleted > 0 && ctx.Err() == nil {
		p.unlinkEmptyDirBlocksRoot(ctx, subRoot, dirLabel, dirs, log)
	}
}

func (p *Pruner) collectAndAgePruneGradleCaches(ctx context.Context, gradleRoot *os.Root, now time.Time, maxAge time.Duration, log *slog.Logger) ([]atomicDirUnit, []*os.Root) {
	cachesRoot, err := openSubRootNoSymlink(gradleRoot, "caches")
	if err != nil {
		return nil, nil
	}
	if modRoot, merr := openSubRootNoSymlink(cachesRoot, "modules-2"); merr == nil {
		p.pruneOpenAgeBucketFilteredRoot(ctx, modRoot, "gradle", "gradle/caches/modules-2", now, maxAge, isGradleProtectedFile, log)
		_ = modRoot.Close()
	}
	if ctx.Err() != nil {
		_ = cachesRoot.Close()
		return nil, nil
	}

	var units []atomicDirUnit
	var openParents []*os.Root
	entries, err := fs.ReadDir(cachesRoot.FS(), ".")
	if err != nil {
		_ = cachesRoot.Close()
		return nil, nil
	}
	for _, ce := range entries {
		if ctx.Err() != nil {
			break
		}
		name := ce.Name()
		if name == "modules-2" || strings.HasPrefix(name, ".") || !ce.IsDir() || ce.Type()&fs.ModeSymlink != 0 {
			continue
		}
		info, ierr := ce.Info()
		if ierr != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		verRoot, verr := openSubRootNoSymlink(cachesRoot, name)
		if verr != nil {
			continue
		}
		verMod := newestFileOrDirModTimeRoot(ctx, verRoot, info.ModTime())
		if now.Sub(verMod) > maxAge {
			vsz := diskUsageRoot(ctx, verRoot)
			_ = verRoot.Close()
			if rerr := removeTreeRoot(cachesRoot, name); rerr == nil {
				p.filesDeleted.WithLabelValues("gradle").Inc()
				p.bytesFreed.Add(float64(vsz))
				log.Info("gradle: expired cache dir removed",
					"dir", name, "freedGiB", float64(vsz)/(1<<30))
			}
			continue
		}
		if trRoot, terr := openSubRootNoSymlink(verRoot, "transforms"); terr == nil {
			hashes, herr := fs.ReadDir(trRoot.FS(), ".")
			keptTransform := false
			if herr == nil {
				for _, he := range hashes {
					if ctx.Err() != nil || !he.IsDir() || he.Type()&fs.ModeSymlink != 0 || strings.HasPrefix(he.Name(), ".") {
						continue
					}
					hinfo, hierr := he.Info()
					if hierr != nil || hinfo.Mode()&os.ModeSymlink != 0 {
						continue
					}
					hRoot, hoerr := openSubRootNoSymlink(trRoot, he.Name())
					if hoerr != nil {
						continue
					}
					hMod := newestFileOrDirModTimeRoot(ctx, hRoot, hinfo.ModTime())
					hsz := diskUsageRoot(ctx, hRoot)
					_ = hRoot.Close()
					if now.Sub(hMod) > maxAge {
						if rerr := removeTreeRoot(trRoot, he.Name()); rerr == nil {
							p.filesDeleted.WithLabelValues("gradle").Inc()
							p.bytesFreed.Add(float64(hsz))
							continue
						}
					}
					keptTransform = true
					units = append(units, atomicDirUnit{
						parent:  trRoot,
						rel:     he.Name(),
						label:   "caches/" + name + "/transforms/" + he.Name(),
						size:    int64(hsz),
						modTime: hMod,
					})
				}
			}
			if keptTransform {
				openParents = append(openParents, trRoot)
			} else {
				_ = trRoot.Close()
			}
		}
		_ = verRoot.Close()
	}
	_ = cachesRoot.Close()
	return units, openParents
}

// pruneGradleRoot safely prunes /shared-cache/gradle: transient daemon/native
// logs & caches/modules-2 artifacts are pruned by file, whereas wrapper/dists
// and versioned transforms are removed strictly as whole atomic directories.
func (p *Pruner) pruneGradleRoot(ctx context.Context, scRoot *os.Root, cfg Config, log *slog.Logger) (uint64, bool) {
	gradleRoot, err := openSubRootNoSymlink(scRoot, "gradle")
	if err != nil {
		return 0, false
	}
	defer func() { _ = gradleRoot.Close() }()

	now := p.cfg.Clock.Now()
	p.pruneGradleAgeSubdirs(ctx, gradleRoot, cfg.GradleMaxAge, log)
	if ctx.Err() != nil {
		return 0, false
	}
	wrapUnits, wrapRoots := p.collectAndAgePruneGradleWrapper(ctx, gradleRoot, now, cfg.GradleMaxAge, log)
	cacheUnits, cacheRoots := p.collectAndAgePruneGradleCaches(ctx, gradleRoot, now, cfg.GradleMaxAge, log)
	defer func() {
		for _, r := range wrapRoots {
			_ = r.Close()
		}
		for _, r := range cacheRoots {
			_ = r.Close()
		}
	}()
	if ctx.Err() != nil {
		return 0, false
	}

	sz := diskUsageRoot(ctx, gradleRoot)
	if cfg.GradleHighMark <= 0 || int64(sz) <= cfg.GradleHighMark || ctx.Err() != nil {
		return sz, true
	}

	need := int64(sz) - cfg.GradleLowMark
	var freed int64

	// Tier 1: trim transient subdirs and caches/modules-2 files before touching
	// atomic transforms or wrapper distributions.
	for _, sub := range []string{"daemon", "native", "notifications", ".tmp"} {
		if ctx.Err() != nil || freed >= need {
			break
		}
		if subRoot, serr := openSubRootNoSymlink(gradleRoot, sub); serr == nil {
			subSz := int64(diskUsageRoot(ctx, subRoot))
			target := max(int64(0), subSz-(need-freed))
			freed += p.trimOpenBucketFilesToTarget(ctx, subRoot, "gradle", subSz, target, isGradleProtectedFile, log)
			_ = subRoot.Close()
		}
	}
	if ctx.Err() == nil && freed < need {
		if cachesRoot, cerr := openSubRootNoSymlink(gradleRoot, "caches"); cerr == nil {
			if modRoot, merr := openSubRootNoSymlink(cachesRoot, "modules-2"); merr == nil {
				modSz := int64(diskUsageRoot(ctx, modRoot))
				target := max(int64(0), modSz-(need-freed))
				freed += p.trimOpenBucketFilesToTarget(ctx, modRoot, "gradle", modSz, target, isGradleProtectedFile, log)
				_ = modRoot.Close()
			}
			_ = cachesRoot.Close()
		}
	}

	// Tier 2: trim oldest atomic transforms/wrapper dirs (preserving newest
	// wrapper distribution when >=2 wrapper dists exist).
	if ctx.Err() == nil && freed < need {
		var all []atomicDirUnit
		all = append(all, cacheUnits...)
		all = append(all, wrapUnits...)
		slices.SortFunc(all, func(a, b atomicDirUnit) int {
			return cmp.Compare(a.modTime.UnixNano(), b.modTime.UnixNano())
		})
		wrapRemaining := len(wrapUnits)
		cacheRemaining := len(cacheUnits)
		var removedDirs int
		var dirFreed int64
		for _, u := range all {
			if ctx.Err() != nil || freed >= need {
				break
			}
			if u.isWrap && wrapRemaining <= 1 {
				continue
			}
			if !u.isWrap && cacheRemaining <= 1 {
				continue
			}
			if rerr := removeTreeRoot(u.parent, u.rel); rerr == nil {
				if u.isWrap {
					wrapRemaining--
				} else {
					cacheRemaining--
				}
				removedDirs++
				freed += u.size
				dirFreed += u.size
				p.filesDeleted.WithLabelValues("gradle").Inc()
				p.bytesFreed.Add(float64(u.size))
			} else {
				log.Warn("gradle: atomic dir removal failed", "entry", u.label, "error", rerr)
			}
		}
		if removedDirs > 0 {
			log.Info("gradle atomic dirs trimmed",
				"dirs", removedDirs,
				"freedGiB", float64(dirFreed)/(1<<30))
		}
	}
	return subSat(sz, freed), true
}

func measureOptionalSubtree(ctx context.Context, parent *os.Root, rel string) uint64 {
	sub, err := openSubRootNoSymlink(parent, rel)
	if err != nil {
		return 0
	}
	defer func() { _ = sub.Close() }()
	return diskUsageRoot(ctx, sub)
}

func (p *Pruner) removeBundleGemUnit(ctx context.Context, u bundleGemUnit, log *slog.Logger) bool {
	if u.kind == "bundler-git" {
		if bgRoot, err := openSubRootNoSymlink(u.abiRoot, "bundler"); err == nil {
			if gRoot, gerr := openSubRootNoSymlink(bgRoot, "gems"); gerr == nil {
				rerr := removeTreeRoot(gRoot, u.name)
				_ = gRoot.Close()
				_ = bgRoot.Close()
				if rerr == nil {
					p.filesDeleted.WithLabelValues("bundle").Inc()
					p.bytesFreed.Add(float64(u.size))
					return true
				}
				log.Warn("bundle: git gem removal failed", "abi", u.abi, "gem", u.name, "error", rerr)
				return false
			}
			_ = bgRoot.Close()
		}
		return false
	}

	// Unlink specifications/<name>.gemspec FIRST so `bundle check` never
	// observes a gemspec whose unpacked gems/<name> dir was already deleted.
	if u.specRel != "" {
		if err := unlinkRootNoFollow(u.abiRoot, u.specRel, 0); err != nil && !os.IsNotExist(err) {
			log.Warn("bundle: gemspec unlink failed", "abi", u.abi, "spec", u.specRel, "error", err)
			return false
		}
	}
	if u.infoRel != "" {
		_ = unlinkRootNoFollow(u.abiRoot, u.infoRel, 0)
	}
	for _, extRel := range u.extRels {
		if ctx.Err() != nil {
			break
		}
		_ = removeTreeRoot(u.abiRoot, extRel)
	}
	if u.gemRel != "" {
		if err := removeTreeRoot(u.abiRoot, u.gemRel); err != nil && !os.IsNotExist(err) {
			log.Warn("bundle: gem dir removal failed", "abi", u.abi, "gem", u.gemRel, "error", err)
			return false
		}
	}
	p.filesDeleted.WithLabelValues("bundle").Inc()
	p.bytesFreed.Add(float64(u.size))
	return true
}

func collectBundleExtensions(abiRoot *os.Root) map[string][]string {
	out := make(map[string][]string)
	extRoot, err := openSubRootNoSymlink(abiRoot, "extensions")
	if err != nil {
		return out
	}
	defer func() { _ = extRoot.Close() }()
	archs, err := fs.ReadDir(extRoot.FS(), ".")
	if err != nil {
		return out
	}
	for _, ar := range archs {
		if !ar.IsDir() || ar.Type()&fs.ModeSymlink != 0 {
			continue
		}
		arRoot, aerr := openSubRootNoSymlink(extRoot, ar.Name())
		if aerr != nil {
			continue
		}
		abis, herr := fs.ReadDir(arRoot.FS(), ".")
		if herr == nil {
			for _, ab := range abis {
				if !ab.IsDir() || ab.Type()&fs.ModeSymlink != 0 {
					continue
				}
				abRoot, oberr := openSubRootNoSymlink(arRoot, ab.Name())
				if oberr != nil {
					continue
				}
				gems, gerr := fs.ReadDir(abRoot.FS(), ".")
				if gerr == nil {
					for _, ge := range gems {
						if ge.IsDir() && ge.Type()&fs.ModeSymlink == 0 {
							rel := path.Join("extensions", ar.Name(), ab.Name(), ge.Name())
							out[ge.Name()] = append(out[ge.Name()], rel)
						}
					}
				}
				_ = abRoot.Close()
			}
		}
		_ = arRoot.Close()
	}
	return out
}

func (p *Pruner) collectAndAgePruneBundleABI(ctx context.Context, abiRoot *os.Root, abi string, now time.Time, maxAge time.Duration, log *slog.Logger) []bundleGemUnit {
	if cacheRoot, err := openSubRootNoSymlink(abiRoot, "cache"); err == nil {
		cacheLabel := "bundle/ruby/" + abi + "/cache"
		p.pruneOpenAgeBucketFilteredRoot(ctx, cacheRoot, cacheLabel, cacheLabel, now, maxAge, isLockFile, log)
		_ = cacheRoot.Close()
	}
	if ctx.Err() != nil {
		return nil
	}

	extByGem := collectBundleExtensions(abiRoot)
	byName := make(map[string]*bundleGemUnit)
	ensure := func(name string) *bundleGemUnit {
		u := byName[name]
		if u == nil {
			u = &bundleGemUnit{
				abiRoot: abiRoot,
				abi:     abi,
				name:    name,
				kind:    "gem",
				extRels: extByGem[name],
			}
			byName[name] = u
		}
		return u
	}

	if specRoot, err := openSubRootNoSymlink(abiRoot, "specifications"); err == nil {
		if entries, rerr := fs.ReadDir(specRoot.FS(), "."); rerr == nil {
			for _, e := range entries {
				if e.IsDir() || e.Type()&fs.ModeSymlink != 0 || !strings.HasSuffix(e.Name(), ".gemspec") {
					continue
				}
				info, ierr := e.Info()
				if ierr != nil {
					continue
				}
				name := strings.TrimSuffix(e.Name(), ".gemspec")
				u := ensure(name)
				u.specRel = path.Join("specifications", e.Name())
				u.size += int64(entryBlocks(info))
				if info.ModTime().After(u.modTime) {
					u.modTime = info.ModTime()
				}
			}
		}
		_ = specRoot.Close()
	}
	if gemsRoot, err := openSubRootNoSymlink(abiRoot, "gems"); err == nil {
		if entries, rerr := fs.ReadDir(gemsRoot.FS(), "."); rerr == nil {
			for _, e := range entries {
				if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
					continue
				}
				info, ierr := e.Info()
				if ierr != nil {
					continue
				}
				sub, serr := openSubRootNoSymlink(gemsRoot, e.Name())
				if serr != nil {
					continue
				}
				mt := newestFileOrDirModTimeRoot(ctx, sub, info.ModTime())
				gsz := diskUsageRoot(ctx, sub)
				_ = sub.Close()
				u := ensure(e.Name())
				u.gemRel = path.Join("gems", e.Name())
				u.size += int64(gsz)
				if mt.After(u.modTime) {
					u.modTime = mt
				}
			}
		}
		_ = gemsRoot.Close()
	}
	if biRoot, err := openSubRootNoSymlink(abiRoot, "build_info"); err == nil {
		if entries, rerr := fs.ReadDir(biRoot.FS(), "."); rerr == nil {
			for _, e := range entries {
				if e.IsDir() || e.Type()&fs.ModeSymlink != 0 || !strings.HasSuffix(e.Name(), ".info") {
					continue
				}
				name := strings.TrimSuffix(e.Name(), ".info")
				if u := byName[name]; u != nil {
					u.infoRel = path.Join("build_info", e.Name())
					if info, ierr := e.Info(); ierr == nil {
						u.size += int64(entryBlocks(info))
					}
				}
			}
		}
		_ = biRoot.Close()
	}

	var units []bundleGemUnit
	for _, u := range byName {
		for _, extRel := range u.extRels {
			u.size += int64(measureOptionalSubtree(ctx, abiRoot, extRel))
		}
		if now.Sub(u.modTime) > maxAge {
			if p.removeBundleGemUnit(ctx, *u, log) {
				continue
			}
		}
		units = append(units, *u)
	}

	if bgRoot, err := openSubRootNoSymlink(abiRoot, "bundler"); err == nil {
		if gRoot, gerr := openSubRootNoSymlink(bgRoot, "gems"); gerr == nil {
			if entries, rerr := fs.ReadDir(gRoot.FS(), "."); rerr == nil {
				for _, e := range entries {
					if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
						continue
					}
					info, ierr := e.Info()
					if ierr != nil {
						continue
					}
					sub, serr := openSubRootNoSymlink(gRoot, e.Name())
					if serr != nil {
						continue
					}
					mt := newestFileOrDirModTimeRoot(ctx, sub, info.ModTime())
					gsz := diskUsageRoot(ctx, sub)
					_ = sub.Close()
					u := bundleGemUnit{
						abiRoot: abiRoot,
						abi:     abi,
						name:    e.Name(),
						kind:    "bundler-git",
						size:    int64(gsz),
						modTime: mt,
					}
					if now.Sub(mt) > maxAge {
						if p.removeBundleGemUnit(ctx, u, log) {
							continue
						}
					}
					units = append(units, u)
				}
			}
			_ = gRoot.Close()
		}
		_ = bgRoot.Close()
	}
	return units
}

// pruneBundleRoot safely prunes /shared-cache/bundle: downloaded cache/*.gem
// archives can be pruned individually, while installed gems are removed as
// coupled atomic units (unlinking .gemspec before gems/extensions/build_info).
func (p *Pruner) pruneBundleRoot(ctx context.Context, scRoot *os.Root, cfg Config, log *slog.Logger) (uint64, bool) {
	bundleRoot, err := openSubRootNoSymlink(scRoot, "bundle")
	if err != nil {
		return 0, false
	}
	defer func() { _ = bundleRoot.Close() }()

	now := p.cfg.Clock.Now()
	// Age-prune any loose regular files at the top of bundle/ outside ruby/,
	// protecting lock files (such as .install.lock used for flock serialization).
	if entries, rerr := fs.ReadDir(bundleRoot.FS(), "."); rerr == nil {
		for _, e := range entries {
			if e.IsDir() || e.Type()&fs.ModeSymlink != 0 || !e.Type().IsRegular() || isLockFile(e.Name()) {
				continue
			}
			if info, ierr := e.Info(); ierr == nil && now.Sub(info.ModTime()) > cfg.BundleMaxAge {
				if unlinkRootNoFollow(bundleRoot, e.Name(), 0) == nil {
					p.filesDeleted.WithLabelValues("bundle").Inc()
					p.bytesFreed.Add(float64(entryBlocks(info)))
				}
			}
		}
	}

	var units []bundleGemUnit
	var abiRoots []*os.Root
	var abiNames []string
	defer func() {
		for _, r := range abiRoots {
			_ = r.Close()
		}
	}()

	rubyRoot, rerr := openSubRootNoSymlink(bundleRoot, "ruby")
	if rerr == nil {
		if abis, aerr := fs.ReadDir(rubyRoot.FS(), "."); aerr == nil {
			for _, ab := range abis {
				if ctx.Err() != nil || !ab.IsDir() || ab.Type()&fs.ModeSymlink != 0 || strings.HasPrefix(ab.Name(), ".") {
					continue
				}
				abRoot, oberr := openSubRootNoSymlink(rubyRoot, ab.Name())
				if oberr != nil {
					continue
				}
				abiRoots = append(abiRoots, abRoot)
				abiNames = append(abiNames, ab.Name())
				units = append(units, p.collectAndAgePruneBundleABI(ctx, abRoot, ab.Name(), now, cfg.BundleMaxAge, log)...)
			}
		}
	}
	if ctx.Err() != nil {
		if rubyRoot != nil {
			_ = rubyRoot.Close()
		}
		return 0, false
	}

	sz := diskUsageRoot(ctx, bundleRoot)
	var freed int64
	if cfg.BundleHighMark > 0 && int64(sz) > cfg.BundleHighMark {
		need := int64(sz) - cfg.BundleLowMark
		// Tier 1: trim redundant cache/*.gem archives first.
		for i, abRoot := range abiRoots {
			if ctx.Err() != nil || freed >= need {
				break
			}
			if cacheRoot, cerr := openSubRootNoSymlink(abRoot, "cache"); cerr == nil {
				cSz := int64(diskUsageRoot(ctx, cacheRoot))
				target := max(int64(0), cSz-(need-freed))
				freed += p.trimOpenBucketFilesToTarget(ctx, cacheRoot, "bundle/ruby/"+abiNames[i]+"/cache", cSz, target, isLockFile, log)
				_ = cacheRoot.Close()
			}
		}
		// Tier 2: trim oldest atomic gem units while preserving the single newest unit.
		if ctx.Err() == nil && freed < need && len(units) >= 2 {
			slices.SortFunc(units, func(a, b bundleGemUnit) int {
				return cmp.Compare(a.modTime.UnixNano(), b.modTime.UnixNano())
			})
			var removed int
			var gemFreed int64
			for _, u := range units[:len(units)-1] {
				if ctx.Err() != nil || freed >= need {
					break
				}
				if p.removeBundleGemUnit(ctx, u, log) {
					removed++
					freed += u.size
					gemFreed += u.size
				}
			}
			if removed > 0 {
				log.Info("bundle gems trimmed",
					"gems", removed,
					"freedGiB", float64(gemFreed)/(1<<30))
			}
		}
	}

	// Collapse completely empty ruby/<abi> directories if an ABI aged out.
	if rubyRoot != nil {
		for i, abRoot := range abiRoots {
			p.deleteEmptyDirsRoot(ctx, abRoot, "bundle/ruby/"+abiNames[i], log)
			entries, err := fs.ReadDir(abRoot.FS(), ".")
			_ = abRoot.Close()
			abiRoots[i] = nil
			if err == nil && len(entries) == 0 {
				_ = unlinkRootNoFollow(rubyRoot, abiNames[i], unix.AT_REMOVEDIR)
			}
		}
		abiRoots = nil
		_ = rubyRoot.Close()
	}
	return subSat(sz, freed), true
}
