// collect_localpv.go — OpenEBS LocalPV per-PVC dir bytes: a
// bounded du walk cached for LocalPVScanInterval. Split out of
// hostmetrics.go.
package hostmetrics

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	// LocalPV telemetry: the openebs localpv-provisioner
	// hostPath root + the du-walk cache TTL + per-volume & cross-PVC entry caps.
	defaultOpenEBSLocalDir     = "/var/openebs/local"
	defaultLocalPVScanEvery    = 15 * time.Minute
	localPVMaxWalkEntries      = 20000
	localPVMaxTotalWalkEntries = 60000
	// localPVMaxStaleWalks — how many consecutive failed walks the
	// last good snapshot still serves. Past it the series stop
	// until a walk succeeds: volumes deleted while the root is
	// unreadable must not emit forever (a stale per-PVC byte count
	// misreports disk pressure).
	localPVMaxStaleWalks = 3
	// Concourse worker PVCs store async-delete staging trees (.trash-*)
	// and baggageclaim overlayfs upperdirs (overlays/) that can hold
	// millions of tiny files and are already tracked by concoursecache.
	localPVTrashDirPrefix = ".trash-"
	localPVOverlaysDir    = "overlays"
)

// --- OpenEBS LocalPV per-PVC dir bytes ---

type localpvFlight struct {
	done     chan struct{}
	bytes    map[string]int64
	timedOut bool
}

// localpvCache is the per-PVC du-walk domain — one slice of what
// used to be the Collector's shared mu-guarded fields: the walk
// result cached for LocalPVScanInterval (walking every volume dir
// per scrape is too heavy on a node with hundreds of LocalPVs). The
// mutex is private.
type localpvCache struct {
	mu       sync.Mutex
	at       time.Time
	bytes    map[string]int64
	fails    int // consecutive failed walks over the cached snapshot
	inflight *localpvFlight
	cursor   atomic.Uint64
}

// get returns the per-PVC bytes, deduplicating concurrent walks via an
// in-flight singleflight slot: if another goroutine is already walking,
// waiters share its result instead of running a second walk (or return
// the last cached snapshot early if their own ctx expires first).
// publish, when non-nil, is invoked under s.mu whenever s.bytes is
// updated by the leader so external snapshot pointers stay serialized
// with s.bytes and can never be clobbered by a timed-out waiter.
func (s *localpvCache) get(ctx context.Context, now time.Time, interval time.Duration,
	walk func(prev map[string]int64) (bytes map[string]int64, timedOut bool),
	publish func(bytes map[string]int64),
) (bytes map[string]int64, stopped, timedOut bool) {
	s.mu.Lock()
	if age := now.Sub(s.at); s.bytes != nil && age >= 0 && age < interval {
		b := s.bytes
		s.mu.Unlock()
		return b, false, false
	}
	if s.inflight != nil {
		fl := s.inflight
		cached := s.bytes
		s.mu.Unlock()
		if ctx == nil {
			<-fl.done
			return fl.bytes, false, fl.timedOut
		}
		select {
		case <-fl.done:
			return fl.bytes, false, fl.timedOut
		case <-ctx.Done():
			return cached, false, true
		}
	}
	fl := &localpvFlight{done: make(chan struct{})}
	s.inflight = fl
	prev := s.bytes
	s.mu.Unlock()

	var (
		resBytes    map[string]int64
		resTimedOut bool
	)
	completed := false
	defer func() {
		if !completed {
			s.mu.Lock()
			fl.bytes = s.bytes
			fl.timedOut = true
			s.inflight = nil
			close(fl.done)
			s.mu.Unlock()
		}
	}()
	resBytes, resTimedOut = walk(prev)

	s.mu.Lock()
	completed = true
	switch {
	case resBytes != nil:
		s.at, s.bytes, s.fails = now, resBytes, 0
		fl.bytes = resBytes
		if publish != nil {
			publish(s.bytes)
		}
	case resTimedOut:
		// Context deadline/cancel mid-walk: keep the last known snapshot
		// without counting it as an unreadable root or stamping s.at fresh,
		// so the next healthy tick retries cleanly.
		fl.bytes = s.bytes
		fl.timedOut = true
	default:
		fl.bytes, stopped = s.noteWalkFailedLocked()
		if publish != nil {
			publish(s.bytes)
		}
	}
	s.inflight = nil
	close(fl.done)
	s.mu.Unlock()
	return fl.bytes, stopped, fl.timedOut
}

// noteWalkFailedLocked records one failed du walk and returns the
// cached snapshot while it is still servable: the first
// localPVMaxStaleWalks failures keep serving the last good bytes,
// past them the cache is dropped (nil) until a successful walk
// stores again. stopped reports the just-crossed transition into
// the emit-nothing state so the caller logs it once; with nothing
// cached there is nothing to go stale and no transition ever fires.
// Callers must hold s.mu (get).
func (s *localpvCache) noteWalkFailedLocked() (bytes map[string]int64, stopped bool) {
	if s.bytes == nil {
		s.fails = 0
		return nil, false
	}
	s.fails++
	if s.fails <= localPVMaxStaleWalks {
		return s.bytes, false
	}
	s.bytes = nil
	return nil, s.fails == localPVMaxStaleWalks+1
}

var descLocalPVDirBytes = prometheus.NewDesc(
	"node_host_agent_localpv_dir_bytes",
	"Bytes under the OpenEBS LocalPV pvc-* volume dir (bounded walk; emitted per pvc-* dir present).",
	[]string{"node", "pvc_volume"}, nil)

type localpvSnapshot struct {
	bytes map[string]int64
}

func (c *Collector) refreshLocalPV() map[string]int64 {
	return c.refreshLocalPVCtx(context.Background())
}

func (c *Collector) refreshLocalPVCtx(ctx context.Context) map[string]int64 {
	now := c.cfg.Clock.Now()
	bytes, stopped, timedOut := c.lpv.get(ctx, now, c.cfg.LocalPVScanInterval, func(prev map[string]int64) (map[string]int64, bool) {
		got := c.walkLocalPVDirsCtx(ctx, prev)
		if got == nil && ctx != nil && ctx.Err() != nil {
			return nil, true
		}
		return got, false
	}, func(published map[string]int64) {
		c.lpvCached.Store(&localpvSnapshot{bytes: published})
	})
	if stopped {
		logger().Warn("hostmetrics: openebs local dir unreadable — "+
			"localpv metrics stopped until the root is readable again",
			"dir", c.cfg.OpenEBSLocalDir,
			"walks", localPVMaxStaleWalks+1)
	} else if timedOut {
		logger().Debug("hostmetrics: localpv walk cancelled/timed out — "+
			"keeping previous snapshot",
			"dir", c.cfg.OpenEBSLocalDir)
	}
	return bytes
}

// cachedLocalPV returns the latest Latches-populated LocalPV du-walk
// snapshot without blocking /metrics while holding snapMu.
func (c *Collector) cachedLocalPV() map[string]int64 {
	snap := c.lpvCached.Load()
	if snap == nil {
		return nil
	}
	return snap.bytes
}

// collectLocalPVUsage emits node_host_agent_localpv_dir_bytes per
// pvc-* volume dir under OpenEBSLocalDir from the scrapeCtx snapshot
// (background-refreshed on scrape-time Collect, synchronous on
// WriteTextfile).
func (c *Collector) collectLocalPVUsage(ch chan<- prometheus.Metric, sc scrapeCtx) {
	seen := make(map[string]bool, len(sc.localpv))
	for pvc, b := range sc.localpv {
		label := sanitizeMetricLabel(pvc)
		if seen[label] {
			continue
		}
		seen[label] = true
		emitConstMetric(ch, descLocalPVDirBytes,
			prometheus.GaugeValue, float64(b), c.cfg.NodeName, label)
	}
}

// walkLocalPVDirs sums the bytes under every pvc-* dir in
// OpenEBSLocalDir. Returns nil when the root can't be listed —
// callers serve the previous cache for localPVMaxStaleWalks failed
// walks, then emit nothing until a walk succeeds. Each volume's
// walk is bounded at localPVMaxWalkEntries entries and skips
// Concourse .trash-* and top-level overlays subtrees: a runaway PVC
// with millions of files must not stall the scrape; the emitted
// count is then a partial sum (documented on the metric).
func (c *Collector) walkLocalPVDirsCtx(ctx context.Context, prev map[string]int64) map[string]int64 {
	if ctx != nil && ctx.Err() != nil {
		return nil
	}
	entries, err := os.ReadDir(c.cfg.OpenEBSLocalDir)
	if err != nil {
		if !os.IsNotExist(err) {
			logger().Debug("hostmetrics: openebs local dir unreadable — "+
				"localpv metrics keep previous snapshot",
				"dir", c.cfg.OpenEBSLocalDir, "error", err)
		}
		return nil
	}
	totalBudget := localPVMaxTotalWalkEntries
	if c.cfg.localPVTotalBudget > 0 {
		totalBudget = c.cfg.localPVTotalBudget
	}
	var pvcDirs []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "pvc-") {
			pvcDirs = append(pvcDirs, e.Name())
		}
	}
	out := make(map[string]int64, len(pvcDirs))
	n := len(pvcDirs)
	if n == 0 {
		c.lpv.cursor.Store(0)
		return out
	}
	// Pre-seed live PVCs from prev so rotating cursor truncation never drops
	// unwalked live PVCs from Prometheus while deleted PVCs are pruned.
	for _, name := range pvcDirs {
		if v, ok := prev[name]; ok {
			out[name] = v
		}
	}
	start := int(c.lpv.cursor.Load() % uint64(n))
	nextCursor := 0
	truncated := false
	for i := range n {
		if ctx != nil && ctx.Err() != nil {
			return nil
		}
		idx := (start + i) % n
		if totalBudget <= 0 {
			nextCursor = idx
			truncated = true
			break
		}
		name := pvcDirs[idx]
		walkedBytes, walkErr := dirSizeBytesBudgetCtx(
			ctx,
			filepath.Join(c.cfg.OpenEBSLocalDir, name),
			&totalBudget,
			localPVMaxWalkEntries)
		if walkErr != nil && ctx != nil && ctx.Err() != nil {
			return nil
		}
		if totalBudget <= 0 {
			// Budget hit 0 mid-PVC: avoid regressing a boundary PVC to a
			// partial byte sum below its previous known size.
			if prevBytes, ok := prev[name]; ok && prevBytes > walkedBytes {
				out[name] = prevBytes
			} else {
				out[name] = walkedBytes
			}
		} else {
			out[name] = walkedBytes
		}
		if c.cfg.reclaimSlabFn != nil {
			c.cfg.reclaimSlabFn()
		}
		if totalBudget <= 0 && i+1 < n {
			// Advance to the next unwalked PVC (or retry this partially walked
			// PVC on the next cycle while always advancing past start).
			if idx != start {
				nextCursor = idx
			} else {
				nextCursor = (start + 1) % n
			}
			truncated = true
			break
		}
	}
	if ctx != nil && ctx.Err() != nil {
		return nil
	}
	if truncated {
		c.lpv.cursor.Store(uint64(nextCursor))
	} else {
		c.lpv.cursor.Store(0)
	}
	return out
}

// dirSizeBytesBudgetCtx is a context-aware bounded du: sums regular-file
// sizes under pvcRoot, skipping Concourse .trash-* subtrees and top-level
// overlays/ directories without charging them against maxEntries or budget.
func dirSizeBytesBudgetCtx(ctx context.Context, pvcRoot string, budget *int, maxEntries int) (int64, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if budget != nil && *budget <= 0 {
		return 0, nil
	}
	var total int64
	entries := 0
	err := filepath.WalkDir(pvcRoot, func(p string, de fs.DirEntry, walkErr error) error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if de != nil && de.IsDir() && p != pvcRoot {
			name := de.Name()
			if strings.HasPrefix(name, localPVTrashDirPrefix) ||
				(name == localPVOverlaysDir && filepath.Dir(p) == pvcRoot) {
				return filepath.SkipDir
			}
		}
		entries++
		if maxEntries > 0 && entries > maxEntries {
			return fs.SkipAll
		}
		if budget != nil {
			if *budget <= 0 {
				return fs.SkipAll
			}
			*budget--
		}
		if walkErr != nil {
			return nil //nolint:nilerr // missing/unreadable entries are skipped best-effort
		}
		if de.Type().IsRegular() {
			if fi, ierr := de.Info(); ierr == nil {
				total += fi.Size()
			}
		}
		return nil
	})
	return total, err
}
