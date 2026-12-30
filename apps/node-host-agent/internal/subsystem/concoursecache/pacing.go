// pacing.go — CPU PSI backoff and adaptive cooperative pacing for
// shared-cache directory walks and asynchronous .trash-* deletion.
// Keeps background filesystem walks gentle on shared CI worker CPUs
// while preserving full-speed eviction whenever disk or inode pressure
// reaches DiskHighPct / DiskCritPct.
package concoursecache

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
)

const (
	defaultPSIFile = "/proc/pressure/cpu"

	// CPU PSI backoff: matches hostmetrics' psiOverloadedOff (25%),
	// below psiOverloadedOn (40%), so non-critical cache walks back off
	// before the node crosses into overload.
	ccPSICPUBackoffPct = 25.0
	ccPSICPUDeferMax   = 3

	// Cooperative sweep-walk pacing: every 512 entries sleep 5ms when
	// disk and CPU are calm (~5s added over 500k entries), 4x under CPU
	// PSI, and 0ms once disk/inode pressure reaches DiskHighPct.
	ccWalkYieldEvery = 512
	ccWalkYieldSleep = 5 * time.Millisecond

	// Calm vs pressured .trash-* pacing: calm mode uses 1 worker and
	// yields 20ms every 64 ops (scaling 4x under CPU PSI); DiskHighPct
	// escalates to 2 workers / 5ms every 256 ops; DiskCritPct disables
	// yield sleep altogether so emergency disk reclaim runs at full speed.
	ccTrashCalmWorkers     = 1
	ccTrashPressureWorkers = 2
	ccTrashHighYieldEvery  = 256
	ccTrashHighYieldSleep  = 5 * time.Millisecond

	ccPaceRefreshInterval  = 2 * time.Second
	ccPSIElevatedSleepMult = 4
)

type walkPacerCtxKey struct{}

type pacerMode int

const (
	pacerModeSweep pacerMode = iota
	pacerModeTrash
)

type walkPacer struct {
	cfg    Config
	fsPath string
	mode   pacerMode

	mu          sync.Mutex
	lastCheck   time.Time
	diskHigh    bool
	diskCrit    bool
	cpuHigh     bool
	cachedEvery atomic.Int64
	sleepFn     func(context.Context, time.Duration) error
}

func readCPUPressure(path string) (avg10, avg60 float64, ok bool) {
	if path == "" {
		return 0, 0, false
	}
	st, parsed := procfs.ParsePSIMemory(path)
	if !parsed || !st.HasSome {
		return 0, 0, false
	}
	return st.SomeAvg10, st.SomeAvg60, true
}

func newWalkPacer(cfg Config, fsPath string, mode pacerMode, diskHigh, diskCrit bool) *walkPacer {
	p := &walkPacer{
		cfg:      cfg,
		fsPath:   fsPath,
		mode:     mode,
		diskHigh: diskHigh,
		diskCrit: diskCrit,
	}
	p.refreshLocked(cfg.Clock.Now())
	return p
}

func withWalkPacer(ctx context.Context, p *walkPacer) context.Context {
	if p == nil {
		return ctx
	}
	return context.WithValue(ctx, walkPacerCtxKey{}, p)
}

func walkPacerFromContext(ctx context.Context) *walkPacer {
	if ctx == nil {
		return nil
	}
	p, _ := ctx.Value(walkPacerCtxKey{}).(*walkPacer)
	return p
}

func (p *walkPacer) refreshLocked(now time.Time) {
	p.lastCheck = now
	if pct, ok := fsPressureWith(p.cfg, p.fsPath); ok {
		p.diskHigh = pct >= p.cfg.DiskHighPct
		p.diskCrit = pct >= p.cfg.DiskCritPct
	}
	if p.cfg.PSICPUBackoffPct > 0 && p.cfg.PSIFile != "" {
		if avg10, avg60, ok := readCPUPressure(p.cfg.PSIFile); ok {
			p.cpuHigh = max(avg10, avg60) >= p.cfg.PSICPUBackoffPct
		} else {
			p.cpuHigh = false
		}
	} else {
		p.cpuHigh = false
	}
	every, _ := p.computePacingLocked()
	p.cachedEvery.Store(int64(every))
}

func (p *walkPacer) computePacingLocked() (every int, sleep time.Duration) {
	if p.mode == pacerModeTrash {
		if p.cfg.TrashYieldEvery <= 0 || p.cfg.TrashYieldSleep <= 0 {
			return 0, 0
		}
		if p.diskCrit {
			return 0, 0
		}
		if p.diskHigh {
			return max(p.cfg.TrashYieldEvery, ccTrashHighYieldEvery),
				min(p.cfg.TrashYieldSleep, ccTrashHighYieldSleep)
		}
		sleep = p.cfg.TrashYieldSleep
		if p.cpuHigh {
			sleep *= ccPSIElevatedSleepMult
		}
		return p.cfg.TrashYieldEvery, sleep
	}

	if p.cfg.WalkYieldEvery <= 0 || p.cfg.WalkYieldSleep <= 0 {
		return 0, 0
	}
	if p.diskCrit || p.diskHigh {
		return 0, 0
	}
	sleep = p.cfg.WalkYieldSleep
	if p.cpuHigh {
		sleep *= ccPSIElevatedSleepMult
	}
	return p.cfg.WalkYieldEvery, sleep
}

func (p *walkPacer) effectivePacing() (every int, sleep time.Duration) {
	now := p.cfg.Clock.Now()
	p.mu.Lock()
	if p.lastCheck.IsZero() || now.Sub(p.lastCheck) >= ccPaceRefreshInterval {
		p.refreshLocked(now)
	}
	every, sleep = p.computePacingLocked()
	p.mu.Unlock()
	return every, sleep
}

func (p *walkPacer) sleep(ctx context.Context, d time.Duration) error {
	if p.sleepFn != nil {
		return p.sleepFn(ctx, d)
	}
	return sleepWithContext(ctx, d)
}

// paceSweep sleeps briefly during non-critical shared-cache walks so
// million-inode traversals do not monopolize a vCPU.
func (p *walkPacer) paceSweep(ctx context.Context, visited int) {
	if p == nil || p.mode != pacerModeSweep {
		return
	}
	if p.cfg.WalkYieldEvery <= 0 || p.cfg.WalkYieldSleep <= 0 {
		return
	}
	if visited%p.cfg.WalkYieldEvery != 0 {
		return
	}
	_, sleep := p.effectivePacing()
	if sleep <= 0 {
		return
	}
	_ = p.sleep(ctx, sleep)
}

// yieldTrash paces .trash-* file/directory traversal and unlinks,
// adapting to disk pressure and CPU PSI while honoring ctx cancellation.
func (p *walkPacer) yieldTrash(ctx context.Context, count *int) error {
	if p == nil {
		return yieldEvery(ctx, count)
	}
	if p.cfg.TrashYieldEvery <= 0 || p.cfg.TrashYieldSleep <= 0 {
		return ctx.Err()
	}
	*count++
	// Fast lock-free stride check: wait until we reach the cached
	// effective stride (or TrashYieldEvery when cachedEvery == 0 during
	// DiskCrit so we still re-sample statfs/PSI periodically).
	fastEvery := int(p.cachedEvery.Load())
	if fastEvery <= 0 {
		fastEvery = p.cfg.TrashYieldEvery
	}
	if *count < fastEvery {
		return nil
	}
	every, sleep := p.effectivePacing()
	if every <= 0 || sleep <= 0 {
		*count = 0
		return ctx.Err()
	}
	if *count < every {
		return nil
	}
	*count = 0
	cycle.Heartbeat(ctx)
	return p.sleep(ctx, sleep)
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
