// prune_bundle.go — atomic/directory-safe pruning and size caps for Ruby
// Bundler caches under /shared-cache/bundle. Split out of prune_mobile.go.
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
)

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
				rerr := removeTreeRootCtx(ctx, gRoot, u.name)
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
		_ = removeTreeRootCtx(ctx, u.abiRoot, extRel)
	}
	if u.gemRel != "" {
		if err := removeTreeRootCtx(ctx, u.abiRoot, u.gemRel); err != nil && !os.IsNotExist(err) {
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
		p.pruneOpenAgeBucketFilteredRoot(ctx, cacheRoot, "bundle", cacheLabel, now, maxAge, isLockFile, log)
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
