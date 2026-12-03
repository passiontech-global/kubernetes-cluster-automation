// worker_init_fs.go — parallel tree removal, shared-cache scaffolding/perms,
// btrfs subvolume cleanup, and atomic binary copy split out of worker_init.go.
package concourseinit

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/concourse"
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
		sd := filepath.Join(root, d)
		if fi, err := os.Lstat(sd); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			if err := os.Remove(sd); err != nil {
				return fmt.Errorf("remove scaffold symlink %s: %w", sd, err)
			}
		}
		mode := defaultMode
		switch d {
		case "nx":
			mode = nxCachePerm
		case "pr":
			mode = sharedRootPerm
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
		targets = append(targets, permTarget{path: root, mode: sharedRootPerm})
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
			mode = nxCachePerm
		case "pr":
			mode = sharedRootPerm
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
func isBtrfsFS(dir string) bool {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return false
	}
	return uint64(st.Type) == uint64(unix.BTRFS_SUPER_MAGIC)
}

// btrfsListSubvols is `btrfs subvolume list --sort=-ogen <dir> | awk '{print $9}'`.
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
			vols = append(vols, f[8])
		}
	}
	return vols, nil
}

// btrfsDeleteSubvol is `btrfs subvolume show <path> && btrfs subvolume delete --recursive <path>`.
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
