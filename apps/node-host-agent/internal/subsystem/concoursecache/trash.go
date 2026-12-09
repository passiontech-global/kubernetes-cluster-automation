// trash.go — asynchronous background cleaner for .trash-* directories
// created by concourseinit's zero-downtime atomic wipe. Runs on a
// fast 30s cadence inside the concourse-cache subsystem without
// blocking the main 15m prune cycle or /healthz liveness beats.
// Uses bounded concurrency (2 workers) and periodic I/O yields so
// active Concourse builds on the same host disk do not stall.
package concoursecache

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
)

// Runner drives both the 15m shared-cache prune loop (via cycle.Every
// for liveness beats) and the fast background .trash-* cleaner.
type Runner struct {
	pruner      *Pruner
	openebsRoot string
	interval    time.Duration
}

// Runner returns an agent-subsystem-compatible runner (Name + Run)
// for Pruner.
func (p *Pruner) Runner(openebsRoot string, interval time.Duration) *Runner {
	if interval <= 0 {
		interval = DefaultInterval
	}
	return &Runner{
		pruner:      p,
		openebsRoot: openebsRoot,
		interval:    interval,
	}
}

// Name identifies the subsystem for logging and metrics.
func (r *Runner) Name() string { return "concourse-cache" }

// Run starts the background .trash-* cleaner goroutine and blocks on
// the periodic shared-cache prune loop until ctx is cancelled.
func (r *Runner) Run(ctx context.Context) {
	stopTrash := cycle.Spawn(ctx, "concourse-cache-trash", func(cctx context.Context) {
		r.pruner.runTrashLoop(cctx, r.openebsRoot)
	})
	defer stopTrash()

	cycle.Every("concourse-cache", r.interval, func(cctx context.Context) {
		if err := r.pruner.Sweep(cctx, r.openebsRoot); err != nil {
			logger().Error("concourse cache sweep failed", "error", err)
		}
	}).Run(ctx)
}

func (p *Pruner) runTrashLoop(ctx context.Context, openebsRoot string) {
	log := logger().With("subsystem", "concourse-cache")
	if err := p.SweepTrash(ctx, openebsRoot); err != nil && ctx.Err() == nil {
		log.Warn("concourse trash sweep failed", "error", err)
	}
	t := time.NewTicker(p.cfg.TrashInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := p.SweepTrash(ctx, openebsRoot); err != nil && ctx.Err() == nil {
				log.Warn("concourse trash sweep failed", "error", err)
			}
		}
	}
}

// SweepTrash scans <openebsRoot>/pvc-<uuid> for .trash-* directories
// older than TrashMinAge, removes them asynchronously in a single pass
// with bounded concurrency and gentle I/O yielding (never pre-walking
// .trash-* trees with diskUsageRoot), and updates trash/baggageclaim gauges.
func (p *Pruner) SweepTrash(ctx context.Context, openebsRoot string) error {
	p.trashMu.Lock()
	defer p.trashMu.Unlock()

	root, err := openDirRootNoSymlink(openebsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			p.setTrashBytesFromCleaner(0, false)
			return nil
		}
		return err
	}
	defer func() { _ = root.Close() }()

	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}

	type pendingTrash struct {
		pvcName string
		name    string
		modTime time.Time
	}
	var pending []pendingTrash
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 || !pvcNameRe.MatchString(e.Name()) {
			continue
		}
		pvcRoot, err := openSubRootNoSymlink(root, e.Name())
		if err != nil {
			continue
		}
		pvcEntries, rerr := fs.ReadDir(pvcRoot.FS(), ".")
		_ = pvcRoot.Close()
		if rerr != nil {
			continue
		}
		for _, pe := range pvcEntries {
			name := pe.Name()
			if !strings.HasPrefix(name, concourse.TrashDirPrefix) || !pe.IsDir() || pe.Type()&fs.ModeSymlink != 0 {
				continue
			}
			info, ierr := pe.Info()
			if ierr != nil || info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			pending = append(pending, pendingTrash{
				pvcName: e.Name(),
				name:    name,
				modTime: info.ModTime(),
			})
		}
	}

	if len(pending) == 0 {
		p.setTrashBytesFromCleaner(0, false)
		return nil
	}

	// Publish trash_bytes > 0 immediately before draining and clear stale
	// pre-wipe baggageclaim_bytes so concoursejanitor neither stamps an
	// inflated baseline nor sees a stale pre-wipe gauge for up to 15m.
	p.setTrashBytesFromCleaner(uint64(len(pending))*4096, true)
	p.resetBaggageclaimOnTrash()

	log := logger().With("subsystem", "concourse-cache")
	now := p.cfg.Clock.Now()
	var remainingDirs uint64

	for _, item := range pending {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Check TrashMinAge BEFORE opening or walking inside .trash-*.
		if p.cfg.TrashMinAge > 0 && now.Sub(item.modTime) < p.cfg.TrashMinAge {
			remainingDirs++
			continue
		}
		pvcRoot, err := openSubRootNoSymlink(root, item.pvcName)
		if err != nil {
			remainingDirs++
			continue
		}
		trashRoot, err := openSubRootNoSymlink(pvcRoot, item.name)
		if err != nil {
			_ = pvcRoot.Close()
			if !os.IsNotExist(err) {
				remainingDirs++
			}
			continue
		}

		pvcDev, ok := rootDevID(pvcRoot)
		if !ok {
			_ = trashRoot.Close()
			_ = pvcRoot.Close()
			remainingDirs++
			continue
		}
		var freed atomic.Int64
		rmErr := removeTrashTreeGentle(ctx, pvcRoot, trashRoot, item.name, pvcDev, &freed)
		_ = trashRoot.Close()
		_ = pvcRoot.Close()

		if rmErr != nil {
			remainingDirs++
			if ctx.Err() == nil {
				log.Warn("concourse trash dir removal incomplete",
					"pvc", item.pvcName, "entry", item.name, "error", rmErr)
			}
			continue
		}
		deletedBytes := uint64(max(0, freed.Load()))
		p.trashDirsDeleted.Inc()
		p.trashBytesFreed.Add(float64(deletedBytes))
		log.Info("concourse trash dir removed",
			"pvc", item.pvcName, "entry", item.name,
			"freedGiB", float64(deletedBytes)/(1<<30))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.setTrashBytesFromCleaner(remainingDirs*4096, true)
	return nil
}

func (p *Pruner) setTrashBytesFromCleaner(bytes uint64, bumpGen bool) {
	p.trashGaugeMu.Lock()
	defer p.trashGaugeMu.Unlock()
	if bumpGen {
		p.trashGen.Add(1)
	}
	p.trashBytes.Set(float64(bytes))
}

func (p *Pruner) resetBaggageclaimOnTrash() {
	p.trashGaugeMu.Lock()
	p.trashGen.Add(1)
	p.baggageclaimBytes.Set(0)
	p.resetSlowScan()
	p.trashGaugeMu.Unlock()
}

var errCrossDeviceMount = errors.New("refusing cross-device mount boundary inside trash tree")

func rootDevID(root *os.Root) (uint64, bool) {
	info, err := root.Stat(".")
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Dev, true
}

// removeTrashTreeGentle deletes trashRoot (<pvcRoot>/<trashName>)
// using a bounded worker pool over first/second-level subtrees with
// periodic yields so active builds sharing the disk are not starved.
func removeTrashTreeGentle(ctx context.Context, pvcRoot, trashRoot *os.Root, trashName string, pvcDev uint64, freed *atomic.Int64) error {
	if pvcDev != 0 {
		if tDev, ok := rootDevID(trashRoot); !ok || tDev != pvcDev {
			return fmt.Errorf("%w: %s (dev=%d want=%d)", errCrossDeviceMount, trashName, tDev, pvcDev)
		}
	}
	work, containerDirs, err := collectTrashWorkUnits(trashRoot, pvcDev)
	if err != nil {
		return err
	}
	if len(work) > 0 {
		ch := make(chan string, len(work))
		for _, w := range work {
			ch <- w
		}
		close(ch)

		var wg sync.WaitGroup
		var firstErr atomic.Pointer[error]
		workers := min(ccTrashWorkers, len(work))
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var removedCount int
				for rel := range ch {
					if ctx.Err() != nil {
						return
					}
					if err := removeSubtreeGentleRoot(ctx, trashRoot, rel, pvcDev, freed, &removedCount); err != nil {
						errCopy := err
						firstErr.CompareAndSwap(nil, &errCopy)
					}
				}
			}()
		}
		wg.Wait()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if ep := firstErr.Load(); ep != nil {
			return *ep
		}
	}
	for i := len(containerDirs) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := removeEmptyDirAT(trashRoot, containerDirs[i]); err != nil {
			return err
		}
	}
	return removeEmptyDirAT(pvcRoot, trashName)
}

func removeEmptyDirAT(root *os.Root, rel string) error {
	err := unlinkRootNoFollow(root, rel, unix.AT_REMOVEDIR)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if isPermErr(err) {
		parent := path.Dir(rel)
		chmodDirWritableRootFD(root, parent)
		err = unlinkRootNoFollow(root, rel, unix.AT_REMOVEDIR)
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			return nil
		}
	}
	return err
}

// collectTrashWorkUnits fans out one extra level inside large top
// dirs (volumes, overlays, containerd) so worker goroutines stay
// balanced across individual volume/overlay dirs instead of one worker
// deleting all of overlays/ sequentially.
func collectTrashWorkUnits(trashRoot *os.Root, pvcDev uint64) (units, containerDirs []string, err error) {
	top, err := fs.ReadDir(trashRoot.FS(), ".")
	if err != nil {
		return nil, nil, err
	}
	for _, e := range top {
		if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
			units = append(units, e.Name())
			continue
		}
		if pvcDev != 0 {
			info, ierr := e.Info()
			if ierr != nil {
				return nil, nil, fmt.Errorf("%w: stat %s: %w", errCrossDeviceMount, e.Name(), ierr)
			}
			if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Dev != pvcDev {
				return nil, nil, fmt.Errorf("%w: %s", errCrossDeviceMount, e.Name())
			}
		}
		sub, err := openSubRootNoSymlink(trashRoot, e.Name())
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, nil, err
		}
		if pvcDev != 0 {
			if sDev, ok := rootDevID(sub); !ok || sDev != pvcDev {
				_ = sub.Close()
				return nil, nil, fmt.Errorf("%w: %s (dev=%d want=%d)", errCrossDeviceMount, e.Name(), sDev, pvcDev)
			}
		}
		children, cerr := fs.ReadDir(sub.FS(), ".")
		if cerr != nil {
			_ = sub.Close()
			return nil, nil, cerr
		}
		if len(children) == 0 {
			_ = sub.Close()
			units = append(units, e.Name())
			continue
		}
		var liveChildDir string
		for _, c := range children {
			if c.Name() == "live" && c.IsDir() && c.Type()&fs.ModeSymlink == 0 {
				liveRoot, lerr := openSubRootNoSymlink(sub, "live")
				if lerr != nil {
					if !errors.Is(lerr, fs.ErrNotExist) {
						_ = sub.Close()
						return nil, nil, lerr
					}
					continue
				}
				if pvcDev != 0 {
					if lDev, ok := rootDevID(liveRoot); !ok || lDev != pvcDev {
						_ = liveRoot.Close()
						_ = sub.Close()
						return nil, nil, fmt.Errorf("%w: %s/live (dev=%d want=%d)", errCrossDeviceMount, e.Name(), lDev, pvcDev)
					}
				}
				liveEntries, rerr := fs.ReadDir(liveRoot.FS(), ".")
				_ = liveRoot.Close()
				if rerr != nil {
					_ = sub.Close()
					return nil, nil, rerr
				}
				if len(liveEntries) > 0 {
					for _, le := range liveEntries {
						units = append(units, path.Join(e.Name(), "live", le.Name()))
					}
					liveChildDir = path.Join(e.Name(), "live")
					continue
				}
			}
			units = append(units, path.Join(e.Name(), c.Name()))
		}
		_ = sub.Close()
		// Parent dir goes before child live/ so reverse iteration removes live/ first.
		containerDirs = append(containerDirs, e.Name())
		if liveChildDir != "" {
			containerDirs = append(containerDirs, liveChildDir)
		}
	}
	return units, containerDirs, nil
}

func removeSubtreeGentleRoot(ctx context.Context, root *os.Root, rel string, pvcDev uint64, freed *atomic.Int64, count *int) error {
	return removeSubtreeGentleRootWithStat(ctx, root, rel, pvcDev, freed, count, nil)
}

func removeSubtreeGentleRootWithStat(ctx context.Context, root *os.Root, rel string, pvcDev uint64, freed *atomic.Int64, count *int, fstatatFn func(*dirFDBatch, string) (unix.Stat_t, error)) error {
	fi, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if pvcDev != 0 {
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Dev != pvcDev {
			return fmt.Errorf("%w: %s", errCrossDeviceMount, rel)
		}
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		if err := unlinkRootNoFollow(root, rel, 0); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		freed.Add(int64(entryBlocks(fi)))
		return yieldEvery(ctx, count)
	}

	sub, err := openSubRootNoSymlink(root, rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	rootDev, devOK := rootDevID(sub)
	if !devOK {
		_ = sub.Close()
		return fmt.Errorf("%w: fstat %s", errCrossDeviceMount, rel)
	}
	if pvcDev != 0 && rootDev != pvcDev {
		_ = sub.Close()
		return fmt.Errorf("%w: %s (dev=%d want=%d)", errCrossDeviceMount, rel, rootDev, pvcDev)
	}
	if fstatatFn == nil {
		fstatatFn = func(b *dirFDBatch, p string) (unix.Stat_t, error) {
			return b.fstatat(p)
		}
	}
	batch := newDirFDBatch(sub, 64)
	var dirs []string
	var walkErr error
	_ = fs.WalkDir(sub.FS(), ".", func(subRel string, d fs.DirEntry, werr error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if werr != nil {
			if walkErr == nil {
				walkErr = werr
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() && d.Type()&fs.ModeSymlink == 0 {
			if subRel != "." {
				st, serr := fstatatFn(batch, subRel)
				if serr != nil {
					if walkErr == nil {
						walkErr = fmt.Errorf("%w: fstatat %s/%s: %w", errCrossDeviceMount, rel, subRel, serr)
					}
					return fs.SkipDir
				}
				if st.Dev != rootDev {
					if walkErr == nil {
						walkErr = fmt.Errorf("%w: %s/%s (dev=%d want=%d)", errCrossDeviceMount, rel, subRel, st.Dev, rootDev)
					}
					return fs.SkipDir
				}
				dirs = append(dirs, subRel)
			}
			return nil
		}
		var blocks int64
		info, ierr := d.Info()
		if ierr != nil {
			if errors.Is(ierr, fs.ErrNotExist) {
				return nil
			}
			if walkErr == nil {
				walkErr = ierr
			}
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Dev != rootDev {
			if walkErr == nil {
				walkErr = fmt.Errorf("%w: %s/%s", errCrossDeviceMount, rel, subRel)
			}
			return nil
		}
		blocks = int64(entryBlocks(info))
		uerr := batch.unlink(subRel, 0)
		if isPermErr(uerr) {
			batch.chmodDirWritable(path.Dir(subRel))
			uerr = batch.unlink(subRel, 0)
		}
		if uerr == nil {
			freed.Add(blocks)
		} else if !errors.Is(uerr, fs.ErrNotExist) && walkErr == nil {
			walkErr = uerr
		}
		return yieldEvery(ctx, count)
	})
	for i := len(dirs) - 1; i >= 0; i-- {
		if ctx.Err() != nil {
			batch.close()
			_ = sub.Close()
			return ctx.Err()
		}
		rerr := batch.unlink(dirs[i], unix.AT_REMOVEDIR)
		if isPermErr(rerr) {
			batch.chmodDirWritable(path.Dir(dirs[i]))
			rerr = batch.unlink(dirs[i], unix.AT_REMOVEDIR)
		}
		if rerr != nil && !errors.Is(rerr, fs.ErrNotExist) && walkErr == nil {
			walkErr = rerr
		}
	}
	batch.close()
	_ = sub.Close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if walkErr != nil {
		return walkErr
	}
	return removeEmptyDirAT(root, rel)
}

func yieldEvery(ctx context.Context, count *int) error {
	*count++
	if *count%ccTrashYieldEvery != 0 {
		return nil
	}
	t := time.NewTimer(ccTrashYieldSleep)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
