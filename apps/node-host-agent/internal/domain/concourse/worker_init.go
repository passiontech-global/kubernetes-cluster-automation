// worker_init.go — `concourse-worker-init`: port of the init-rm half
// of the values.yaml script (btrfs cleanup, selective wipe, shared-
// cache scaffold, runc wrapper install).
//
// Order and error semantics match `bash -ce` exactly:
//   - The btrfs subvolume cleanup is fail-open — every command in the
//     script carries `|| true`, so a missing btrfs binary or a
//     non-btrfs work dir (ext4, openebs-hostpath) degrades to a no-op
//     instead of failing the init.
//   - Everything after it is fail-closed: rm/mkdir/chown/chmod/cp run
//     under `set -e`, so errors here are returned, never swallowed.
package concourse

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	// DefaultWorkDir is the concourse worker work dir the init wipes —
	// the chart mounts the PVC here.
	DefaultWorkDir = "/concourse-work-dir"
	// DefaultRuncDir is the emptyDir shared between the init container
	// (writer) and the worker container (reader); the worker also
	// mounts <DefaultRuncDir>/runc over RuncSource via subPath.
	DefaultRuncDir = "/concourse-runc"
	// DefaultRuncSource is the real runc inside the concourse image —
	// copied to runc.real by the init.
	DefaultRuncSource = "/usr/local/concourse/bin/runc"
	// DefaultRuncReal is where the wrapper execs the real binary.
	DefaultRuncReal = DefaultRuncDir + "/runc.real"

	sharedCacheSource = DefaultWorkDir + "/" + SharedCacheName

	// btrfsCmdTimeout bounds each btrfs invocation — a wedged btrfs
	// binary or filesystem must not stall the init for the caller's
	// whole ctx budget.
	btrfsCmdTimeout = 60 * time.Second
	// emergencyWipeDiskPct switches from O(1) atomic rename (.trash-*)
	// to synchronous parallel RemoveAll when disk/inode usage is >=80%.
	emergencyWipeDiskPct = 80
	// emergencyWipeWorkers bounds synchronous parallel RemoveAll goroutines.
	emergencyWipeWorkers = 8
)

// PersistentCacheDirs is the keep-list under shared-cache (and
// shared-cache/pr) — the 25 caches expensive enough to rebuild
// (go-mod ~1.4GB, go-build, cas-pkgs, toolchains, scanner DBs,
// package caches, mobile android/gradle/bundle caches) that the wipe
// preserves. Every other first-level entry is removed.
var PersistentCacheDirs = []string{
	"go-mod", "go-build", "mise", "ci-tool", "node-deps", "cas-pkgs",
	"bun", "uv", "pip", "trivy", "sonar", "golangci-lint", "nx",
	"moon", "turbo", "npm", "pnpm", "cargo", "bin", "py-tools",
	"proto", "uv-tools", "android", "gradle", "bundle",
}

// ScaffoldCacheDirs is the mkdir -p list — the 33 shared-cache
// subdirs recreated every init (a superset of PersistentCacheDirs;
// the difference — go, affected, build, build-app, coverage, sarif,
// ctrf, pr — is wiped and rebuilt empty each restart, with pr/
// preserving its own PersistentCacheDirs subset).
var ScaffoldCacheDirs = []string{
	"go-mod", "go-build", "go", "mise", "bun", "uv", "pip", "affected",
	"golangci-lint", "build", "build-app", "coverage", "ci-tool",
	"sarif", "ctrf", "node-deps", "cas-pkgs", "trivy", "sonar", "nx",
	"moon", "turbo", "npm", "pnpm", "cargo", "bin", "py-tools",
	"proto", "uv-tools", "android", "gradle", "bundle", "pr",
}

// AndroidCacheSubdirs lists nested subdirectories under android/
// pre-scaffolded and kept writable across worker init restarts.
var AndroidCacheSubdirs = []string{
	"android/sdk-extras",
	"android/user",
}

// persistentSet is PersistentCacheDirs as a lookup map for the wipe.
var persistentSet = func() map[string]bool {
	m := make(map[string]bool, len(PersistentCacheDirs))
	for _, d := range PersistentCacheDirs {
		m[d] = true
	}
	return m
}()

// Config carries the init knobs — the zero value IS the production
// config (same convention as concoursecache.Config).
//
// OwnerUID/OwnerGID -1 skips chown entirely for unprivileged test
// runs; the zero value is NOT "chown to root" — chown-to-root was
// never a supported mode of the script.
type Config struct {
	WorkDir    string // default DefaultWorkDir
	RuncDir    string // default DefaultRuncDir (emptyDir shared with worker)
	RuncSource string // default DefaultRuncSource
	// WrapperSource is the binary installed at <RuncDir>/runc — the
	// script wrote a shell wrapper here; the port self-copies the
	// agent binary (multi-call dispatch to RunRuncWrapper). Empty →
	// os.Executable().
	WrapperSource string
	OwnerUID      int         // default 4294967294; -1 skips chown
	OwnerGID      int         // default 4294967294; -1 skips chown
	Mode          os.FileMode // default 0o777

	// Test seams — nil selects the production implementation.
	isBtrfs      func(dir string) bool
	listSubvols  func(ctx context.Context, dir string) ([]string, error)
	deleteSubvol func(ctx context.Context, path string) error
	chown        func(name string, fd int, uid, gid int) error
	statfs       func(path string, st *unix.Statfs_t) error
}

func (c *Config) applyDefaults() {
	if c.WorkDir == "" {
		c.WorkDir = DefaultWorkDir
	}
	if c.RuncDir == "" {
		c.RuncDir = DefaultRuncDir
	}
	if c.RuncSource == "" {
		c.RuncSource = DefaultRuncSource
	}
	// OwnerUID/OwnerGID default INDEPENDENTLY — a partial config
	// (OwnerUID=-1 alone, "skip the uid half") must not leave GID 0:
	// uid/gid 0 is root, and chown-to-root was never a supported
	// mode of the script.
	if c.OwnerUID == 0 {
		c.OwnerUID = CacheOwner
	}
	if c.OwnerGID == 0 {
		c.OwnerGID = CacheOwner
	}
	if c.Mode == 0 {
		c.Mode = CachePerm
	}
	if c.isBtrfs == nil {
		c.isBtrfs = isBtrfsFS
	}
	if c.listSubvols == nil {
		c.listSubvols = btrfsListSubvols
	}
	if c.deleteSubvol == nil {
		c.deleteSubvol = btrfsDeleteSubvol
	}
	if c.chown == nil {
		c.chown = DefaultChownFD
	}
	if c.statfs == nil {
		c.statfs = unix.Statfs
	}
}

// WorkerInit runs the concourse-worker-init-rm sequence. It returns
// the first fail-closed error; the btrfs phase can never produce one.
func WorkerInit(ctx context.Context, cfg Config) error {
	cfg.applyDefaults()
	// wipeExcept rm -rf's every non-dot top-level entry under
	// WorkDir — refuse to run that against the filesystem root or a
	// relative path resolved at the wrong cwd: a misconfigured
	// WorkDir is catastrophic, not a no-op.
	if !filepath.IsAbs(cfg.WorkDir) ||
		filepath.Clean(cfg.WorkDir) == "/" {
		return fmt.Errorf("unsafe work dir %q", cfg.WorkDir)
	}
	sc := filepath.Join(cfg.WorkDir, SharedCacheName)

	// shared-cache itself needs the same scrutiny the per-entry
	// Lstat below gives its CHILDREN: a symlink planted AT
	// <WorkDir>/shared-cache sails past the top-level wipe (it is
	// the keep-list entry), then wipeExcept(sc, ...) rm -rf's the
	// LINK TARGET's contents and the chmod 0777/chown pass lands on
	// the target — the same privilege gadget, one level up. A real
	// shared-cache is only ever a plain dir the scaffold mkdir'd, so
	// any symlink here is hostile and fails the init.
	if fi, err := os.Lstat(sc); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("shared-cache %s is a symlink", sc)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("lstat %s: %w", sc, err)
	}
	// Depth check behind the Lstat: WorkDir may itself ride on a
	// symlink (whatever the chart mounted), so compare RESOLVED
	// paths — a shared-cache whose real path does not sit strictly
	// inside the resolved work dir is refused (this also rejects a
	// WorkDir symlinked at the filesystem root, which would be the
	// same catastrophic wipe the IsAbs check guards).
	if wdReal, err := filepath.EvalSymlinks(cfg.WorkDir); err == nil {
		if scReal, err := filepath.EvalSymlinks(sc); err == nil &&
			!strings.HasPrefix(scReal,
				wdReal+string(os.PathSeparator)) {
			return fmt.Errorf("shared-cache %s resolves outside "+
				"work dir: %s", sc, scReal)
		}
	}
	// Missing work dir / missing shared-cache is fine — EvalSymlinks
	// errors on nonexistent paths and the scaffold mkdir's the whole
	// tree below.

	// btrfs subvolume cleanup — inherited from the chart's built-in
	// init-rm. Gate on statfs(BTRFS_SUPER_MAGIC) so ext4 / openebs-hostpath
	// work dirs never invoke `btrfs` or print "ERROR: not a btrfs
	// filesystem" to stderr. Still fail-open on btrfs: `btrfs subvolume
	// list || true` yields an empty list on error, and each delete is
	// best-effort (`show && delete --recursive || true`).
	if cfg.isBtrfs(cfg.WorkDir) {
		vols, _ := cfg.listSubvols(ctx, cfg.WorkDir)
		for _, v := range vols {
			if err := ctx.Err(); err != nil {
				return err
			}
			_ = cfg.deleteSubvol(ctx, filepath.Join(cfg.WorkDir, v))
		}
	}

	// Zero-downtime reset of non-persistent top-level workdir entries
	// (volumes/, overlays/, containerd/, ...): when disk/inode usage is
	// < 80%, atomically rename entries into <WorkDir>/.trash-<unix-nano>
	// (<1ms!) so node-host-agent deletes them asynchronously; when >= 80%
	// (or statfs fails), delete synchronously via bounded 8-worker pool,
	// including any stranded .trash-* directories left behind by prior runs.
	if err := wipeWorkDir(ctx, cfg); err != nil {
		return err
	}
	// Pre-create <WorkDir>/overlays/work after wiping overlays/: Concourse's
	// baggageclaim overlay driver creates overlays/work lazily on the first CoW
	// volume, so its orphan sweeper (every sweepInterval) logs ENOENT until
	// the first container runs.
	if err := os.MkdirAll(filepath.Join(cfg.WorkDir, "overlays", "work"), 0o755); err != nil {
		return fmt.Errorf("mkdir overlays/work: %w", err)
	}

	// Preserve shared-cache/pr across wipes and apply the same
	// PersistentCacheDirs keep-list inside shared-cache/pr/.
	scKeep := maps.Clone(persistentSet)
	scKeep["pr"] = true
	if err := wipeExcept(ctx, sc, scKeep); err != nil {
		return err
	}
	prDir := filepath.Join(sc, "pr")
	if fi, err := os.Lstat(prDir); err == nil && (fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir()) {
		if err := os.Remove(prDir); err != nil {
			return fmt.Errorf("remove non-dir %s: %w", prDir, err)
		}
	}
	if err := wipeExcept(ctx, prDir, persistentSet); err != nil {
		return err
	}

	// Scaffold: mkdir -p the shared-cache subdirs (root and pr/ partition).
	if err := scaffoldPartitionDirs(sc, cfg.Mode, true); err != nil {
		return err
	}
	if err := scaffoldPartitionDirs(prDir, cfg.Mode, false); err != nil {
		return err
	}

	// Enforce ownership & perms on top level of shared-cache and shared-cache/pr:
	// 0777 for general buckets, 0755 for nx so Nx accepts /shared-cache/nx
	// outside the workspace.
	if err := enforcePartitionPerms(sc, cfg, true); err != nil {
		return err
	}
	if err := enforcePartitionPerms(prDir, cfg, false); err != nil {
		return err
	}

	// Signal in-container ci-tool cache_evict that host concoursecache
	// owns eviction asynchronously.
	markerPath := filepath.Join(sc, HostPrunedMarker)
	if fi, err := os.Lstat(markerPath); err == nil && (fi.Mode()&os.ModeSymlink != 0 || fi.IsDir()) {
		if err := os.RemoveAll(markerPath); err != nil {
			return fmt.Errorf("remove marker %s: %w", markerPath, err)
		}
	}
	if err := fsx.WriteFile(markerPath, []byte("host-pruned\n"), fsx.Opts{Mode: 0o644}); err != nil {
		return fmt.Errorf("write %s: %w", markerPath, err)
	}

	// runc wrapper: the script `cp`ed the image's runc to runc.real
	// and heredoc'd a shell wrapper to runc; the port copies the
	// image's runc identically but installs THIS binary as the
	// wrapper — the worker's subPath mount puts it at RuncSource, and
	// the shim's `runc ...` exec dispatches to RunRuncWrapper. Both
	// writes are tmp+rename so a killed init never leaves a half
	// binary for the worker to exec.
	if err := copyFileAtomic(cfg.RuncSource,
		filepath.Join(cfg.RuncDir, "runc.real"), 0o755); err != nil {
		return fmt.Errorf("install runc.real: %w", err)
	}
	src, err := resolveWrapperSource(cfg.WrapperSource, os.Executable)
	if err != nil {
		return fmt.Errorf("resolve wrapper source: %w", err)
	}
	if err := copyFileAtomic(src,
		filepath.Join(cfg.RuncDir, "runc"), 0o755); err != nil {
		return fmt.Errorf("install runc wrapper: %w", err)
	}
	return nil
}

func resolveWrapperSource(override string, exeFn func() (string, error)) (string, error) {
	if override != "" {
		return override, nil
	}
	src, err := exeFn()
	if err != nil {
		return "", err
	}
	// A binary deleted/replaced while running reports "<path> (deleted)"
	// via /proc/self/exe. Stripping " (deleted)" would read the new/absent
	// path on disk instead of the running inode; open /proc/self/exe directly.
	if strings.HasSuffix(src, " (deleted)") {
		return "/proc/self/exe", nil
	}
	return src, nil
}

// wipeExcept is `for d in <dir>/*; keep || rm -rf "$d"`: removes every
// non-dot first-level entry not on the keep set (files AND dirs — the
// script's glob didn't filter on type). A missing dir is the bash
// no-match glob — a no-op, not an error.
func wipeExcept(ctx context.Context, dir string, keep map[string]bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") || keep[name] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

// workDirUsedPct returns max(diskUsedPct, inodeUsedPct) for dir via cfg.statfs.
func workDirUsedPct(cfg Config, dir string) (float64, bool) {
	var st unix.Statfs_t
	if err := cfg.statfs(dir, &st); err != nil {
		return 0, false
	}
	u, ok := procfs.StatfsUsage(st)
	if !ok {
		return 0, false
	}
	return u.MaxUsedRatio * 100, true
}

func wipeWorkDir(ctx context.Context, cfg Config) error {
	entries, err := os.ReadDir(cfg.WorkDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var toWipe []string
	var trashDirs []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, TrashDirPrefix) {
			trashDirs = append(trashDirs, name)
			continue
		}
		if strings.HasPrefix(name, ".") || name == SharedCacheName {
			continue
		}
		toWipe = append(toWipe, name)
	}
	if len(toWipe) == 0 && len(trashDirs) == 0 {
		return nil
	}

	pct, ok := workDirUsedPct(cfg, cfg.WorkDir)
	if ok && pct < emergencyWipeDiskPct {
		if len(toWipe) == 0 {
			return nil
		}
		return wipeWorkDirAtomic(ctx, cfg.WorkDir, toWipe)
	}
	return wipeWorkDirParallel(ctx, cfg.WorkDir, append(toWipe, trashDirs...))
}

func wipeWorkDirAtomic(ctx context.Context, workDir string, names []string) error {
	trashDir := filepath.Join(workDir, fmt.Sprintf("%s%d", TrashDirPrefix, time.Now().UnixNano()))
	if err := os.Mkdir(trashDir, 0o755); err != nil {
		if !os.IsExist(err) {
			return fmt.Errorf("mkdir trash dir: %w", err)
		}
		var mkErr error
		trashDir, mkErr = os.MkdirTemp(workDir, TrashDirPrefix+"*")
		if mkErr != nil {
			return fmt.Errorf("mkdirtemp trash dir: %w", mkErr)
		}
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		src := filepath.Join(workDir, name)
		dst := filepath.Join(trashDir, name)
		if err := os.Rename(src, dst); err != nil {
			if rerr := parallelRemoveAll(ctx, src); rerr != nil {
				return rerr
			}
		}
	}
	return nil
}

func wipeWorkDirParallel(ctx context.Context, workDir string, names []string) error {
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := parallelRemoveAll(ctx, filepath.Join(workDir, name)); err != nil {
			return err
		}
	}
	return nil
}
