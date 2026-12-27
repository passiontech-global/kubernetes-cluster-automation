// collect_localpv.go — OpenEBS LocalPV per-PVC dir bytes: a
// bounded du walk cached for LocalPVScanInterval. Split out of
// hostmetrics.go.
package hostmetrics

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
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
)

// --- OpenEBS LocalPV per-PVC dir bytes ---

// localpvCache is the per-PVC du-walk domain — one slice of what
// used to be the Collector's shared mu-guarded fields: the walk
// result cached for LocalPVScanInterval (walking every volume dir
// per scrape is too heavy on a node with hundreds of LocalPVs). The
// mutex is private.
type localpvCache struct {
	mu     sync.Mutex
	at     time.Time
	bytes  map[string]int64
	fails  int // consecutive failed walks over the cached snapshot
	cursor atomic.Uint64
}

// get returns the per-PVC bytes, walking at most once under the
// lock: a stale check and the walk that follows are ONE critical
// section, so two concurrent scrapes cannot both run the bounded du
// (the second queues and reuses the first's store) and a store can
// never land between the stale check and the failed-walk bump
// (which would miscount the streak against fresh data). The walk is
// deliberately inside the lock — bounded by localPVMaxWalkEntries,
// so the queueing second scrape pays a wait, not a second walk.
func (s *localpvCache) get(now time.Time, interval time.Duration,
	walk func(prev map[string]int64) map[string]int64) (bytes map[string]int64, stopped bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if age := now.Sub(s.at); s.bytes != nil && age >= 0 && age < interval {
		return s.bytes, false
	}
	if walked := walk(s.bytes); walked != nil {
		s.at, s.bytes, s.fails = now, walked, 0
		return walked, false
	}
	return s.noteWalkFailedLocked()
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
	bytes, stopped := c.lpv.get(now, c.cfg.LocalPVScanInterval, func(prev map[string]int64) map[string]int64 {
		return c.walkLocalPVDirsCtx(ctx, prev)
	})
	if stopped {
		logger().Warn("hostmetrics: openebs local dir unreadable — "+
			"localpv metrics stopped until the root is readable again",
			"dir", c.cfg.OpenEBSLocalDir,
			"walks", localPVMaxStaleWalks+1)
	}
	c.lpvCached.Store(&localpvSnapshot{bytes: bytes})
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
// walk is bounded at localPVMaxWalkEntries entries: a runaway PVC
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
		walkedBytes := dirSizeBytesBudget(
			filepath.Join(c.cfg.OpenEBSLocalDir, name),
			&totalBudget,
			localPVMaxWalkEntries)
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

// dirSizeBytesBudget is a bounded du: sums regular-file sizes under root,
// stopping after maxEntries entries or when the shared cross-PVC budget hits 0.
func dirSizeBytesBudget(root string, budget *int, maxEntries int) int64 {
	total, _, _ := fsx.WalkBytesBounded(root, budget, maxEntries)
	return total
}
