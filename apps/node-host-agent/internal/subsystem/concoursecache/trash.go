// trash.go — asynchronous background cleaner for .trash-* directories
// created by concourseinit's zero-downtime atomic wipe. Runs on a
// fast 30s cadence inside the concourse-cache subsystem without
// blocking the main prune cycle or /healthz liveness beats.
// Uses adaptive concurrency (1 worker when disk is calm, scaling to 2
// under disk pressure) and CPU-PSI-aware I/O yields so active Concourse
// builds on the same host do not starve while disk-critical cleanups
// still drain at full speed.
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
		clear(p.seenTrash)
		p.setTrashBytesFromCleaner(0, false)
		return nil
	}

	// Track previously observed .trash-* entries so a stuck directory
	// (e.g. cross-device mount or EBUSY) does NOT repeatedly zero
	// baggageclaim_bytes, bump trashGen, and force 500k-inode slow scans
	// on every 15m Sweep. Only newly observed .trash-* dirs reset the
	// pre-wipe gauge and slow-scan cadence.
	curSet := make(map[string]struct{}, len(pending))
	hasNewTrash := false
	for _, item := range pending {
		key := item.pvcName + "/" + item.name
		curSet[key] = struct{}{}
		if _, seen := p.seenTrash[key]; !seen {
			hasNewTrash = true
		}
	}
	p.seenTrash = curSet

	if hasNewTrash {
		// Publish trash_bytes > 0 immediately before draining and clear stale
		// pre-wipe baggageclaim_bytes so concoursejanitor neither stamps an
		// inflated baseline nor sees a stale pre-wipe gauge for up to 15m.
		p.setTrashBytesFromCleaner(uint64(len(pending))*4096, true)
		p.resetBaggageclaimOnTrash()
	} else {
		p.setTrashBytesFromCleaner(uint64(len(pending))*4096, false)
	}

	log := logger().With("subsystem", "concourse-cache")
	cfg := p.currentConfig()
	now := cfg.Clock.Now()
	pressure, pressureOK := fsPressureWith(cfg, openebsRoot)
	diskHigh := pressureOK && pressure >= cfg.DiskHighPct
	diskCrit := pressureOK && pressure >= cfg.DiskCritPct
	trashWorkers := cfg.TrashWorkers
	if diskHigh {
		trashWorkers = max(trashWorkers, ccTrashPressureWorkers)
	}
	pacer := newWalkPacer(cfg, openebsRoot, pacerModeTrash, diskHigh, diskCrit)
	var remainingDirs uint64
	deletedAny := false

	for _, item := range pending {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Check TrashMinAge BEFORE opening or walking inside .trash-*.
		if cfg.TrashMinAge > 0 && now.Sub(item.modTime) < cfg.TrashMinAge {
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
		rmErr := removeTrashTreeGentleWithOpts(ctx, pvcRoot, trashRoot, item.name, pvcDev, &freed, trashRemoveOpts{
			workers: trashWorkers,
			yieldFn: pacer.yieldTrash,
		})
		_ = trashRoot.Close()
		_ = pvcRoot.Close()
		p.reclaimSlab()

		if rmErr != nil {
			remainingDirs++
			if ctx.Err() == nil {
				log.Warn("concourse trash dir removal incomplete",
					"pvc", item.pvcName, "entry", item.name, "error", rmErr)
			}
			continue
		}
		deletedAny = true
		delete(p.seenTrash, item.pvcName+"/"+item.name)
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
	p.setTrashBytesFromCleaner(remainingDirs*4096, deletedAny)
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

type trashRemoveOpts struct {
	workers    int
	mountsFile string
	yieldFn    func(context.Context, *int) error
}

// removeTrashTreeGentle deletes trashRoot (<pvcRoot>/<trashName>)
// using a bounded worker pool over first/second-level subtrees with
// periodic yields so active builds sharing the disk are not starved.
func removeTrashTreeGentle(ctx context.Context, pvcRoot, trashRoot *os.Root, trashName string, pvcDev uint64, freed *atomic.Int64) error {
	return removeTrashTreeGentleWithOpts(ctx, pvcRoot, trashRoot, trashName, pvcDev, freed, trashRemoveOpts{
		workers: ccTrashWorkers,
	})
}

func removeTrashTreeGentleWithMounts(ctx context.Context, pvcRoot, trashRoot *os.Root, trashName string, pvcDev uint64, freed *atomic.Int64, mountsFile string) error {
	return removeTrashTreeGentleWithOpts(ctx, pvcRoot, trashRoot, trashName, pvcDev, freed, trashRemoveOpts{
		workers:    ccTrashWorkers,
		mountsFile: mountsFile,
	})
}

func removeTrashTreeGentleWithOpts(ctx context.Context, pvcRoot, trashRoot *os.Root, trashName string, pvcDev uint64, freed *atomic.Int64, opts trashRemoveOpts) error {
	if pvcDev != 0 {
		if tDev, ok := rootDevID(trashRoot); !ok || tDev != pvcDev {
			return fmt.Errorf("%w: %s (dev=%d want=%d)", errCrossDeviceMount, trashName, tDev, pvcDev)
		}
	}
	// Guard against same-device bind mounts at .trash-*, .trash-*/<top>, or
	// .trash-*/<top>/live BEFORE collectTrashWorkUnits emits child work units.
	if err := checkSubtreeBindMounts(pvcRoot, trashName, opts.mountsFile); err != nil {
		return err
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
		maxWorkers := opts.workers
		if maxWorkers <= 0 {
			maxWorkers = ccTrashCalmWorkers
		}
		workers := min(maxWorkers, len(work))
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var removedCount int
				for rel := range ch {
					if ctx.Err() != nil {
						return
					}
					if err := removeSubtreeOneFS(ctx, trashRoot, rel, subtreeRemoveOpts{
						parentDev:        pvcDev,
						allowChmod:       true,
						chmodOuterParent: true,
						freed:            freed,
						yieldCount:       &removedCount,
						yieldFn:          opts.yieldFn,
						mountsFile:       opts.mountsFile,
					}); err != nil {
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
	return removeSubtreeGentleRootWithMounts(ctx, root, rel, pvcDev, freed, count, "")
}

func removeSubtreeGentleRootWithMounts(ctx context.Context, root *os.Root, rel string, pvcDev uint64, freed *atomic.Int64, count *int, mountsFile string) error {
	return removeSubtreeOneFS(ctx, root, rel, subtreeRemoveOpts{
		parentDev:        pvcDev,
		allowChmod:       true,
		chmodOuterParent: true,
		freed:            freed,
		yieldCount:       count,
		mountsFile:       mountsFile,
	})
}

func removeSubtreeGentleRootWithStat(ctx context.Context, root *os.Root, rel string, pvcDev uint64, freed *atomic.Int64, count *int, fstatatFn func(*dirFDBatch, string) (unix.Stat_t, error)) error {
	return removeSubtreeOneFS(ctx, root, rel, subtreeRemoveOpts{
		parentDev:        pvcDev,
		allowChmod:       true,
		chmodOuterParent: true,
		freed:            freed,
		yieldCount:       count,
		fstatatFn:        fstatatFn,
	})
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
