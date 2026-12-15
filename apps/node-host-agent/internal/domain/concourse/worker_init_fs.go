// worker_init_fs.go — parallel tree removal, shared-cache scaffolding/perms,
// btrfs subvolume cleanup, and atomic binary copy split out of worker_init.go.
package concourse

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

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
		mode := defaultMode
		switch d {
		case "nx":
			mode = NxCachePerm
		case "pr":
			mode = SharedRootPerm
		}
		if err := ensureScaffoldDir(root, d, mode); err != nil {
			return err
		}
	}
	for _, sub := range AndroidCacheSubdirs {
		if err := ensureScaffoldDir(root, sub, defaultMode); err != nil {
			return err
		}
	}
	return nil
}

func ensureScaffoldDir(root, rel string, mode os.FileMode) error {
	sd := filepath.Join(root, rel)
	if fi, err := os.Lstat(sd); err == nil && (fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir()) {
		if err := os.Remove(sd); err != nil {
			return fmt.Errorf("remove non-directory scaffold target %s: %w", sd, err)
		}
	}
	if err := os.MkdirAll(sd, mode); err != nil {
		return fmt.Errorf("mkdir %s: %w", rel, err)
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
		targets = append(targets, permTarget{path: root, mode: SharedRootPerm})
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
		switch e.Name() {
		case "nx":
			mode = NxCachePerm
		case "pr":
			mode = SharedRootPerm
		}
		targets = append(targets, permTarget{path: p, mode: mode})
	}
	for _, sub := range AndroidCacheSubdirs {
		p := filepath.Join(root, sub)
		fi, err := os.Lstat(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("lstat %s: %w", p, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			continue
		}
		targets = append(targets, permTarget{path: p, mode: cfg.Mode})
	}
	for _, t := range targets {
		if err := EnforcePermsFD(t.path, true, cfg.OwnerUID, cfg.OwnerGID,
			t.mode, cfg.chown); err != nil {
			return err
		}
	}
	return nil
}

// isBtrfsFS reports whether dir resides on a btrfs filesystem.
func isBtrfsFS(dir string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return false
	}
	return uint64(st.Type) == uint64(unix.BTRFS_SUPER_MAGIC)
}

// btrfsListSubvols is `btrfs subvolume list --sort=-ogen <dir>`, parsing paths safely.
func btrfsListSubvols(ctx context.Context, dir string) ([]string, error) {
	cctx, cancel := context.WithTimeout(ctx, btrfsCmdTimeout)
	defer cancel()
	out, _, err := hostexec.Run(cctx, []string{"btrfs", "subvolume", "list", "--sort=-ogen", dir}, "")
	if err != nil {
		return nil, nil
	}
	return parseBtrfsSubvolumeListPaths(out), nil
}

func parseBtrfsSubvolumeListPaths(out string) []string {
	var vols []string
	for line := range strings.SplitSeq(out, "\n") {
		if _, p, ok := strings.Cut(line, " path "); ok {
			if p = strings.TrimSpace(p); p != "" {
				vols = append(vols, p)
			}
		}
	}
	return vols
}

// btrfsDeleteSubvol runs `btrfs subvolume show <path>` && `btrfs subvolume delete --recursive <path>`.
func btrfsDeleteSubvol(ctx context.Context, path string) error {
	sctx, cancel := context.WithTimeout(ctx, btrfsCmdTimeout)
	out, err := hostexec.RunCombined(sctx, "btrfs", "subvolume", "show", path)
	cancel()
	if err != nil {
		if out != "" {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
		}
		return err
	}
	dctx, cancel := context.WithTimeout(ctx, btrfsCmdTimeout)
	defer cancel()
	if dout, derr := hostexec.RunCombined(dctx, "btrfs", "subvolume", "delete", "--recursive", path); derr != nil {
		if dout != "" {
			return fmt.Errorf("%w: %s", derr, strings.TrimSpace(dout))
		}
		return derr
	}
	return nil
}

// copyFileAtomic copies src to dst via a same-dir tmp + rename and forces dst to perm.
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
	return fsx.Promote(out, dst, fsx.Opts{
		Mode:      perm,
		DirSync:   true,
		AfterSync: hostexec.DropPageCache,
	})
}
