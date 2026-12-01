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
package concourseinit

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/pagecache"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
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
		c.OwnerUID = cacheOwner
	}
	if c.OwnerGID == 0 {
		c.OwnerGID = cacheOwner
	}
	if c.Mode == 0 {
		c.Mode = cachePerm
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
		c.chown = concourse.DefaultChownFD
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
	sc := filepath.Join(cfg.WorkDir, sharedCacheName)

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
	// (or statfs fails), delete synchronously via bounded 8-worker pool.
	// Dotfiles (including .trash-*) are skipped in both paths.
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
	if fi, err := os.Lstat(prDir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if err := os.Remove(prDir); err != nil {
			return fmt.Errorf("remove symlink %s: %w", prDir, err)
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
	markerPath := filepath.Join(sc, hostPrunedMarker)
	if fi, err := os.Lstat(markerPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if err := os.Remove(markerPath); err != nil {
			return fmt.Errorf("remove marker symlink %s: %w", markerPath, err)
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
	src := cfg.WrapperSource
	if src == "" {
		var err error
		if src, err = os.Executable(); err != nil {
			return fmt.Errorf("resolve wrapper source: %w", err)
		}
		// A binary deleted while running (upgrade + exec of the new
		// build, or a tmpfs BinaryPluginDir) reports
		// "/path/runc (deleted)" via /proc/self/exe — copying that
		// literal path fails. Strip the kernel annotation; the fd
		// still reads the live inode.
		src = strings.TrimSuffix(src, " (deleted)")
	}
	if err := copyFileAtomic(src,
		filepath.Join(cfg.RuncDir, "runc"), 0o755); err != nil {
		return fmt.Errorf("install runc wrapper: %w", err)
	}
	return nil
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
	var diskPct, inodePct float64
	if st.Blocks > 0 && st.Bavail <= st.Blocks {
		diskPct = float64(st.Blocks-st.Bavail) / float64(st.Blocks) * 100
	}
	if st.Files > 0 && st.Ffree <= st.Files {
		inodePct = float64(st.Files-st.Ffree) / float64(st.Files) * 100
	}
	return max(diskPct, inodePct), true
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
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || name == sharedCacheName {
			continue
		}
		toWipe = append(toWipe, name)
	}
	if len(toWipe) == 0 {
		return nil
	}

	pct, ok := workDirUsedPct(cfg, cfg.WorkDir)
	if ok && pct < emergencyWipeDiskPct {
		return wipeWorkDirAtomic(ctx, cfg.WorkDir, toWipe)
	}
	return wipeWorkDirParallel(ctx, cfg.WorkDir, toWipe)
}

func wipeWorkDirAtomic(ctx context.Context, workDir string, names []string) error {
	trashDir := filepath.Join(workDir, fmt.Sprintf("%s%d", concourse.TrashDirPrefix, time.Now().UnixNano()))
	if err := os.Mkdir(trashDir, 0o755); err != nil {
		if !os.IsExist(err) {
			return fmt.Errorf("mkdir trash dir: %w", err)
		}
		var mkErr error
		trashDir, mkErr = os.MkdirTemp(workDir, concourse.TrashDirPrefix+"*")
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

// parallelRemoveAll deletes target synchronously using a bounded
// 8-goroutine pool fanning out across immediate children of large
// directories (including volumes/live/* and overlays/*), falling back
// to os.RemoveAll.
func parallelRemoveAll(ctx context.Context, target string) error {
	fi, err := os.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return os.RemoveAll(target)
	}
	children, err := os.ReadDir(target)
	if err != nil || len(children) == 0 {
		return os.RemoveAll(target)
	}
	var tasks []string
	for _, c := range children {
		childPath := filepath.Join(target, c.Name())
		if c.Name() == "live" && c.IsDir() && c.Type()&os.ModeSymlink == 0 {
			if liveEntries, lerr := os.ReadDir(childPath); lerr == nil && len(liveEntries) > 0 {
				for _, le := range liveEntries {
					tasks = append(tasks, filepath.Join(childPath, le.Name()))
				}
				continue
			}
		}
		tasks = append(tasks, childPath)
	}
	if len(tasks) > 0 {
		ch := make(chan string, len(tasks))
		for _, t := range tasks {
			ch <- t
		}
		close(ch)
		var wg sync.WaitGroup
		var firstErr atomic.Value
		workers := min(emergencyWipeWorkers, len(tasks))
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for p := range ch {
					if ctx.Err() != nil {
						return
					}
					if rerr := os.RemoveAll(p); rerr != nil {
						firstErr.CompareAndSwap(nil, rerr)
					}
				}
			}()
		}
		wg.Wait()
		if err := ctx.Err(); err != nil {
			return err
		}
		if v := firstErr.Load(); v != nil {
			return v.(error)
		}
	}
	return os.RemoveAll(target)
}

func scaffoldPartitionDirs(root string, defaultMode os.FileMode, includePR bool) error {
	for _, d := range ScaffoldCacheDirs {
		if !includePR && d == "pr" {
			continue
		}
		sd := filepath.Join(root, d)
		if fi, err := os.Lstat(sd); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			if err := os.Remove(sd); err != nil {
				return fmt.Errorf("remove scaffold symlink %s: %w", sd, err)
			}
		}
		mode := defaultMode
		if d == "nx" {
			mode = nxCachePerm
		}
		if err := os.MkdirAll(sd, mode); err != nil {
			return fmt.Errorf("mkdir %s: %w", d, err)
		}
	}
	return nil
}

func enforcePartitionPerms(root string, cfg Config, includeRoot bool) error {
	type permTarget struct {
		path string
		mode os.FileMode
	}
	var targets []permTarget
	if includeRoot {
		targets = append(targets, permTarget{path: root, mode: cfg.Mode})
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return fmt.Errorf("read %s: %w", root, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		p := filepath.Join(root, e.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue // raced away between ReadDir and Lstat
			}
			return fmt.Errorf("lstat %s: %w", p, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		mode := cfg.Mode
		if e.Name() == "nx" {
			mode = nxCachePerm
		}
		targets = append(targets, permTarget{path: p, mode: mode})
	}
	for _, t := range targets {
		if err := concourse.EnforcePermsFD(t.path, true, cfg.OwnerUID, cfg.OwnerGID,
			t.mode, cfg.chown); err != nil {
			return err
		}
	}
	return nil
}

// isBtrfsFS reports whether dir resides on a btrfs filesystem.
// Non-btrfs filesystems (e.g. ext4 on openebs-hostpath) and missing
// paths return false so WorkerInit skips invoking `btrfs`.
func isBtrfsFS(dir string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return false
	}
	return uint64(st.Type) == uint64(unix.BTRFS_SUPER_MAGIC)
}

// btrfsListSubvols is `btrfs subvolume list --sort=-ogen <dir> |
// awk '{print $9}'` — subvolume paths relative to dir, newest oGen
// first so nested/younger subvolumes delete before their parents the
// same way the shell got them. ALWAYS fail-open (`|| true`): missing
// binary or a non-btrfs fs returns an empty list, matching the
// script's no-op on ext4.
func btrfsListSubvols(ctx context.Context, dir string) ([]string, error) {
	cctx, cancel := context.WithTimeout(ctx, btrfsCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, "btrfs", "subvolume", "list",
		"--sort=-ogen", dir)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, nil
	}
	var vols []string
	for line := range strings.SplitSeq(string(out), "\n") {
		if f := strings.Fields(line); len(f) >= 9 {
			vols = append(vols, f[8]) // awk $9
		}
	}
	return vols, nil
}

// btrfsDeleteSubvol is `btrfs subvolume show <path> && btrfs
// subvolume delete --recursive <path>` — the show guard keeps the
// delete from running on stale list output (the entry may already be
// gone by the time the loop reaches it). The caller discards the
// error — the script's `|| true`.
func btrfsDeleteSubvol(ctx context.Context, path string) error {
	sctx, cancel := context.WithTimeout(ctx, btrfsCmdTimeout)
	show := exec.CommandContext(sctx, "btrfs", "subvolume", "show", path)
	show.Stdout, show.Stderr = os.Stdout, os.Stderr
	err := show.Run()
	cancel()
	if err != nil {
		return err
	}
	dctx, cancel := context.WithTimeout(ctx, btrfsCmdTimeout)
	defer cancel()
	del := exec.CommandContext(dctx, "btrfs", "subvolume", "delete",
		"--recursive", path)
	del.Stdout, del.Stderr = os.Stdout, os.Stderr
	return del.Run()
}

// copyFileAtomic copies src to dst via a same-dir tmp + rename and
// forces dst to perm — a half-written runc binary must never be what
// the worker's shim execs.
func copyFileAtomic(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	// fsx.Promote carries the durability contract the bespoke tail
	// used to hand-roll: mode pinned before the rename, payload
	// fsynced so a crash after the mv never exposes zeroed/partial
	// bytes at the install path (DownloadFile parity), the staged
	// binary's pages dropped after Sync (its cache charge belongs to
	// whoever execs it), and the dir fsync after the rename makes
	// the directory entry itself durable.
	return fsx.Promote(out, dst, fsx.Opts{
		Mode:      perm,
		DirSync:   true,
		AfterSync: pagecache.Drop,
	})
}
