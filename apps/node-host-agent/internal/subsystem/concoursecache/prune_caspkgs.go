// prune_caspkgs.go — TTL + LRU garbage collector for
// <shared-cache>/cas-pkgs/<2-hex-shard>/<sha>/ hardlink pools.
//
// Matches the locking and sentinel protocol in ci-tool's
// node_deps_cas_gc.zig / cache_dir_atomic.zig:
//   - Non-blocking LOCK_EX | LOCK_NB (unix.Flock) on <sha>.lock (skip if EWOULDBLOCK)
//   - Unlink <sha>/.complete BEFORE removeTreeRoot so concurrent restorers
//     never observe .complete on a partially deleted package directory
//   - TTL pruning (CasPkgsMaxAge: 8d normal, 1h at DiskCrit) + LRU cap
//     (CasPkgsHighMark -> CasPkgsLowMark: 6->4 GiB main, 3->2 GiB PR)
//   - Empty 2-hex shard and orphan .lock (>61m) cleanup
package concoursecache

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
)

type casPkgCandidate struct {
	shard   string
	name    string
	size    int64
	modTime time.Time
}

func isTwoHexShard(name string) bool {
	if len(name) != 2 {
		return false
	}
	for i := range 2 {
		c := name[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isCasPkgStagingName(name string) bool {
	return strings.Contains(name, ".tmp.") || strings.Contains(name, ".tmp-")
}

// withCasPkgExLock opens <name>.lock inside shardRoot with O_NOFOLLOW and
// attempts non-blocking LOCK_EX | LOCK_NB. Returns locked=false when the
// lock is currently held by a container reader/writer (EWOULDBLOCK/EAGAIN).
func withCasPkgExLock(shardRoot *os.Root, lockName string, create bool, fn func() error) (locked bool, err error) {
	return withCasPkgExLockOpts(shardRoot, lockName, create, nil, nil, fn)
}

func withCasPkgExLockOpts(shardRoot *os.Root, lockName string, create bool, fchownFn func(fd, uid, gid int) error, beforeFlock func(), fn func() error) (locked bool, err error) {
	if strings.ContainsRune(lockName, '/') || lockName == "." || lockName == ".." {
		return false, fmt.Errorf("invalid lock name %q", lockName)
	}
	if fchownFn == nil {
		fchownFn = unix.Fchown
	}
	baseFlags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
	var fd = -1
	var shardUID, shardGID uint32
	var created bool
	oerr := concourse.WithNoFollowRootFD(shardRoot, ".", false, func(dirFD int, dirSt *unix.Stat_t) error {
		shardUID, shardGID = dirSt.Uid, dirSt.Gid
		if !create {
			var uerr error
			fd, uerr = unix.Openat(dirFD, lockName, baseFlags, 0)
			return uerr
		}
		for range 3 {
			var uerr error
			fd, uerr = unix.Openat(dirFD, lockName, baseFlags|unix.O_CREAT|unix.O_EXCL, 0o664)
			if uerr == nil {
				created = true
				return nil
			}
			if !errors.Is(uerr, unix.EEXIST) {
				return uerr
			}
			fd, uerr = unix.Openat(dirFD, lockName, baseFlags, 0)
			if uerr == nil {
				created = false
				return nil
			}
			if !errors.Is(uerr, unix.ENOENT) {
				return uerr
			}
		}
		return unix.EEXIST
	})
	if oerr != nil {
		return false, oerr
	}
	defer func() {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}()

	var st unix.Stat_t
	if ferr := unix.Fstat(fd, &st); ferr != nil {
		return false, ferr
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return false, fmt.Errorf("%s: lock is not a regular file", lockName)
	}
	if created {
		// Match shard directory owner (concourse.CacheOwner) and mode 0664
		// regardless of process umask so userns ci-tool never hits EACCES.
		_ = fchownFn(fd, int(shardUID), int(shardGID))
		_ = unix.Fchmod(fd, 0o664)
	}
	if beforeFlock != nil {
		beforeFlock()
	}
	if ferr := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); ferr != nil {
		if errors.Is(ferr, unix.EWOULDBLOCK) || errors.Is(ferr, unix.EAGAIN) {
			return false, nil
		}
		return false, ferr
	}
	defer func() { _ = unix.Flock(fd, unix.LOCK_UN) }()
	// Re-stat the path under flock to ensure another process didn't unlink
	// and recreate lockName between Openat and Flock (M-23 split-brain guard).
	fi, lerr := shardRoot.Lstat(lockName)
	if lerr != nil {
		return false, nil
	}
	lst, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || lst.Dev != st.Dev || lst.Ino != st.Ino {
		return false, nil
	}
	return true, fn()
}

// evictCasPkgDir acquires LOCK_EX|LOCK_NB on <name>.lock, re-checks
// cutoffAge under the lock (when non-nil), unlinks <name>/.complete
// BEFORE removeTreeRoot, and reports whether eviction succeeded along
// with freed allocated block bytes.
func evictCasPkgDir(ctx context.Context, shardRoot *os.Root, name string, maxAge *time.Duration, knownSize int64, now time.Time) (evicted bool, freedBytes int64, err error) {
	locked, lerr := withCasPkgExLock(shardRoot, name+".lock", true, func() error {
		fi, serr := shardRoot.Lstat(name)
		if serr != nil {
			return serr
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%s: not a real directory", name)
		}
		if maxAge != nil && now.Sub(fi.ModTime()) <= *maxAge {
			return errCasPkgRefreshed
		}
		pkgBytes := knownSize
		if pkgBytes < 0 {
			if pkgRoot, oerr := openSubRootNoSymlink(shardRoot, name); oerr == nil {
				pkgBytes = int64(diskUsageRoot(ctx, pkgRoot))
				_ = pkgRoot.Close()
			} else {
				pkgBytes = 0
			}
		}
		// Unlink .complete BEFORE removing the tree so lock-free probes
		// never observe a complete sentinel on a partially deleted pool.
		// Package trees from bun/npm can be 0555, so grant u+w on the
		// package root dir on EACCES/EPERM before retrying the unlink.
		completeRel := path.Join(name, ".complete")
		if uerr := unlinkRootNoFollow(shardRoot, completeRel, 0); uerr != nil && !os.IsNotExist(uerr) {
			if isPermErr(uerr) {
				chmodDirWritableRootFD(shardRoot, name)
				uerr = unlinkRootNoFollow(shardRoot, completeRel, 0)
			}
			if uerr != nil && !os.IsNotExist(uerr) {
				return uerr
			}
		}
		if rerr := removeTreeRootCtx(ctx, shardRoot, name); rerr != nil {
			return rerr
		}
		freedBytes = pkgBytes
		return nil
	})
	if lerr != nil {
		if errors.Is(lerr, errCasPkgRefreshed) {
			return false, 0, nil
		}
		return false, 0, lerr
	}
	if !locked {
		return false, 0, nil
	}
	return true, freedBytes, nil
}

var errCasPkgRefreshed = errors.New("cas-pkg refreshed under lock")

func (p *Pruner) pruneCasPkgsRoot(ctx context.Context, scRoot *os.Root, cfg Config, log *slog.Logger) (uint64, bool) {
	casRoot, err := openSubRootNoSymlink(scRoot, "cas-pkgs")
	if err != nil {
		if !os.IsNotExist(err) {
			log.Warn("cas-pkgs: cannot open dir — skipped", "error", err)
		}
		return 0, false
	}
	defer func() { _ = casRoot.Close() }()

	now := p.cfg.Clock.Now()
	shards, err := fs.ReadDir(casRoot.FS(), ".")
	if err != nil {
		log.Warn("cas-pkgs: cannot list dir — skipped", "error", err)
		if fi, serr := casRoot.Stat("."); serr == nil {
			return entryBlocks(fi), true
		}
		return 0, false
	}

	var totalBytes uint64
	if fi, serr := casRoot.Stat("."); serr == nil {
		totalBytes += entryBlocks(fi)
	}

	var candidates []casPkgCandidate
	var shardNames []string
	var ttlDeleted, stagingDeleted int
	var ttlFreed int64

	for _, se := range shards {
		if ctx.Err() != nil {
			return 0, false
		}
		cycle.Heartbeat(ctx)
		sName := se.Name()
		if se.Type()&fs.ModeSymlink != 0 {
			continue
		}
		if !se.IsDir() || !isTwoHexShard(sName) {
			if info, ierr := se.Info(); ierr == nil && info.Mode()&os.ModeSymlink == 0 {
				totalBytes += entryBlocks(info)
			}
			continue
		}

		shardRoot, oerr := openSubRootNoSymlink(casRoot, sName)
		if oerr != nil {
			continue
		}
		shardNames = append(shardNames, sName)
		if fi, serr := shardRoot.Stat("."); serr == nil {
			totalBytes += entryBlocks(fi)
		}

		entries, rerr := fs.ReadDir(shardRoot.FS(), ".")
		if rerr != nil {
			_ = shardRoot.Close()
			continue
		}

		for _, e := range entries {
			if ctx.Err() != nil {
				_ = shardRoot.Close()
				return 0, false
			}
			if e.Type()&fs.ModeSymlink != 0 {
				continue
			}
			name := e.Name()
			info, ierr := e.Info()
			if ierr != nil || info.Mode()&os.ModeSymlink != 0 {
				continue
			}

			if isCasPkgStagingName(name) {
				if now.Sub(info.ModTime()) > cfg.NodeDepsLockAge {
					if info.IsDir() {
						var subBytes uint64
						if sub, serr := openSubRootNoSymlink(shardRoot, name); serr == nil {
							subBytes = diskUsageRoot(ctx, sub)
							_ = sub.Close()
						}
						if rerr := removeTreeRootCtx(ctx, shardRoot, name); rerr == nil {
							stagingDeleted++
							p.filesDeleted.WithLabelValues("cas-pkgs").Inc()
							p.bytesFreed.Add(float64(subBytes))
							continue
						}
					} else if info.Mode().IsRegular() {
						if uerr := unlinkRootNoFollow(shardRoot, name, 0); uerr == nil {
							stagingDeleted++
							p.filesDeleted.WithLabelValues("cas-pkgs").Inc()
							p.bytesFreed.Add(float64(entryBlocks(info)))
							continue
						}
					}
				}
				if info.IsDir() {
					if sub, serr := openSubRootNoSymlink(shardRoot, name); serr == nil {
						totalBytes += diskUsageRoot(ctx, sub)
						_ = sub.Close()
					}
				} else {
					totalBytes += entryBlocks(info)
				}
				continue
			}

			if !info.IsDir() {
				// .lock and stray files are tallied and orphan-cleaned below.
				totalBytes += entryBlocks(info)
				continue
			}
			if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".lock") {
				if sub, serr := openSubRootNoSymlink(shardRoot, name); serr == nil {
					totalBytes += diskUsageRoot(ctx, sub)
					_ = sub.Close()
				}
				continue
			}

			if now.Sub(info.ModTime()) > cfg.CasPkgsMaxAge {
				maxAge := cfg.CasPkgsMaxAge
				evicted, freed, evErr := evictCasPkgDir(ctx, shardRoot, name, &maxAge, -1, now)
				if evicted {
					ttlDeleted++
					ttlFreed += freed
					p.filesDeleted.WithLabelValues("cas-pkgs").Inc()
					p.bytesFreed.Add(float64(freed))
					continue
				}
				if evErr != nil {
					log.Warn("cas-pkgs: TTL eviction failed",
						"shard", sName, "pkg", name, "error", evErr)
				}
				// Survived (locked, refreshed, or error) — count footprint, do not
				// add locked entry as an LRU candidate if it was EWOULDBLOCK.
				if sub, serr := openSubRootNoSymlink(shardRoot, name); serr == nil {
					totalBytes += diskUsageRoot(ctx, sub)
					_ = sub.Close()
				}
				continue
			}

			var pkgSz uint64
			if sub, serr := openSubRootNoSymlink(shardRoot, name); serr == nil {
				pkgSz = diskUsageRoot(ctx, sub)
				_ = sub.Close()
			}
			totalBytes += pkgSz
			candidates = append(candidates, casPkgCandidate{
				shard:   sName,
				name:    name,
				size:    int64(pkgSz),
				modTime: info.ModTime(),
			})
		}
		_ = shardRoot.Close()
	}

	if ttlDeleted > 0 || stagingDeleted > 0 {
		log.Info("cas-pkgs: stale entries pruned",
			"ttlDirs", ttlDeleted, "staging", stagingDeleted,
			"freedGiB", float64(ttlFreed)/(1<<30))
	}
	if ctx.Err() != nil {
		return totalBytes, true
	}

	if int64(totalBytes) > cfg.CasPkgsHighMark && len(candidates) > 0 {
		slices.SortFunc(candidates, func(a, b casPkgCandidate) int {
			if c := cmp.Compare(a.modTime.UnixNano(), b.modTime.UnixNano()); c != 0 {
				return c
			}
			if c := cmp.Compare(a.shard, b.shard); c != 0 {
				return c
			}
			return cmp.Compare(a.name, b.name)
		})
		before := totalBytes
		need := int64(totalBytes) - cfg.CasPkgsLowMark
		var acc, lruFreed int64
		var lruDeleted, evictedTicks int
		for _, cand := range candidates {
			if ctx.Err() != nil || acc >= need {
				break
			}
			heartbeatTick(ctx, &evictedTicks)
			shardRoot, oerr := openSubRootNoSymlink(casRoot, cand.shard)
			if oerr != nil {
				continue
			}
			evicted, freed, evErr := evictCasPkgDir(ctx, shardRoot, cand.name, nil, cand.size, now)
			_ = shardRoot.Close()
			if evErr != nil {
				log.Warn("cas-pkgs: LRU eviction failed",
					"shard", cand.shard, "pkg", cand.name, "error", evErr)
				continue
			}
			if !evicted {
				continue
			}
			acc += cand.size
			lruFreed += freed
			lruDeleted++
			p.filesDeleted.WithLabelValues("cas-pkgs").Inc()
			p.bytesFreed.Add(float64(freed))
			if uint64(freed) >= totalBytes {
				totalBytes = 0
			} else {
				totalBytes -= uint64(freed)
			}
		}
		if lruDeleted > 0 {
			log.Info("cas-pkgs trimmed",
				"dirs", lruDeleted,
				"beforeGiB", float64(before)/(1<<30),
				"freedGiB", float64(lruFreed)/(1<<30))
		}
	}

	// Clean orphan .lock files (>61m where <sha> dir is absent) and
	// collapse empty 2-hex shard dirs.
	var locksRemoved, emptyShards int
	for _, sName := range shardNames {
		if ctx.Err() != nil {
			break
		}
		cycle.Heartbeat(ctx)
		shardRoot, oerr := openSubRootNoSymlink(casRoot, sName)
		if oerr != nil {
			continue
		}
		entries, rerr := fs.ReadDir(shardRoot.FS(), ".")
		if rerr != nil {
			_ = shardRoot.Close()
			continue
		}
		remaining := len(entries)
		for _, e := range entries {
			if ctx.Err() != nil {
				_ = shardRoot.Close()
				return totalBytes, true
			}
			name := e.Name()
			if e.Type()&fs.ModeSymlink != 0 || e.IsDir() || !strings.HasSuffix(name, ".lock") {
				continue
			}
			info, ierr := e.Info()
			if ierr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				continue
			}
			if now.Sub(info.ModTime()) <= cfg.NodeDepsLockAge {
				continue
			}
			pkgName := strings.TrimSuffix(name, ".lock")
			if pkgName == "" {
				continue
			}
			if _, serr := shardRoot.Lstat(pkgName); !os.IsNotExist(serr) {
				continue
			}
			locked, lerr := withCasPkgExLock(shardRoot, name, false, func() error {
				if _, serr := shardRoot.Lstat(pkgName); !os.IsNotExist(serr) {
					return errCasPkgRefreshed
				}
				if fi, serr := shardRoot.Lstat(name); serr != nil {
					return serr
				} else if now.Sub(fi.ModTime()) <= cfg.NodeDepsLockAge {
					return errCasPkgRefreshed
				}
				return unlinkRootNoFollow(shardRoot, name, 0)
			})
			if lerr == nil && locked {
				locksRemoved++
				remaining--
				blocks := entryBlocks(info)
				p.filesDeleted.WithLabelValues("cas-pkgs").Inc()
				p.bytesFreed.Add(float64(blocks))
				if blocks >= totalBytes {
					totalBytes = 0
				} else {
					totalBytes -= blocks
				}
			}
		}
		var shardBlocks uint64
		if remaining == 0 {
			if fi, serr := shardRoot.Stat("."); serr == nil {
				shardBlocks = entryBlocks(fi)
			}
		}
		_ = shardRoot.Close()
		if remaining == 0 {
			if uerr := unlinkRootNoFollow(casRoot, sName, unix.AT_REMOVEDIR); uerr == nil {
				emptyShards++
				if shardBlocks >= totalBytes {
					totalBytes = 0
				} else {
					totalBytes -= shardBlocks
				}
			}
		}
	}
	if locksRemoved > 0 || emptyShards > 0 {
		log.Info("cas-pkgs: shard cleanup",
			"orphanLocks", locksRemoved, "emptyShards", emptyShards)
	}
	return totalBytes, true
}
