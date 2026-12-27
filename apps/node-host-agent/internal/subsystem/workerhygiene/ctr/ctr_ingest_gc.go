// ctr_ingest_gc.go — the 39/A3 ctr-ingest-gc check: stale containerd
// content ingest dirs reaped above the /var/lib/k0s high watermark
// (or on the 6h rescan cadence), plus the store-wide content
// prune on its own 6h budget while the disk stays high.
package ctr

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	contentPruneInterval  = 6 * time.Hour    // content-store prune budget
	stalledIngestTimeout  = 15 * time.Minute // unchanged ingest size duration -> stalled pull
	stalledIngestCooldown = 15 * time.Minute // rate limit for stalled-ingest unwedge passes
	stalledIngestBudget   = "last-ingest-stalled-unwedge"
	ingestSizeWalkCap     = 4096 // bound per-dir walk on pathological trees
)

type ingestProgress struct {
	size           int64
	unchangedSince time.Time
}

// IngestGCCheck is the A3 stale-ingest reaper as a Check; it owns
// the 6h rescan stamp (ex-Hygiene.lastIngestScan) and tracks active
// ingest sizes to unwedge stalled image pulls.
type IngestGCCheck struct {
	d           *wdeps.Deps
	lastScan    time.Time
	ingestSizes map[string]ingestProgress
}

// Name returns the check label / WD_SIG key.
func (c *IngestGCCheck) Name() string { return wdeps.CheckIngestGC }

// Run executes one ctr-ingest-gc round.
func (c *IngestGCCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckIngestGC) {
		return
	}
	now := c.d.Cfg.Seams.Host.Clock.Now()
	diskHigh := false
	// Use DiskMaxUsageRatio (bytes OR inodes) so inode exhaustion triggers
	// ingest/content GC just like ctr_image_gc.go.
	if used, ok := c.d.DiskMaxUsageRatio(c.d.Cfg.K0sDataDir); ok {
		diskHigh = used > c.d.Cfg.Disk.HighWatermark
	}
	due := now.Sub(c.lastScan) >= c.d.Cfg.Ctr.IngestScanInterval
	// above the high watermark the content store itself may be
	// the hog — run the store-wide prune on its own 6h budget IN
	// ADDITION to the stale-ingest sweep below. Below the
	// watermark (periodic rescan only) it never fires.
	if diskHigh {
		maybePruneContentStore(c.d, ctx, e)
	}
	entries, err := os.ReadDir(c.d.Cfg.Ctr.IngestDir)
	if err != nil {
		if os.IsNotExist(err) {
			c.ingestSizes = nil
			// Absent dir = nothing to scan — stamp like a clean
			// walk so the 6h cadence still applies.
			if diskHigh || due {
				c.lastScan = now
			}
			c.d.CycleResult(wdeps.CheckIngestGC, "ok")
			return
		}
		// A transient read failure must NOT stamp lastScan —
		// stamping here would defer the retry by a full
		// CtrIngestScanInterval (6h).
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: ctr ingest dir %s unreadable: %v — ingest GC skipped",
			c.d.Cfg.Ctr.IngestDir, err))
		c.d.CycleResult(wdeps.CheckIngestGC, "abort")
		return
	}
	if diskHigh || due {
		c.lastScan = now
	}

	type ingestCandidate struct {
		dirName string
		path    string
		modTime time.Time
		size    int64
		prog    ingestProgress
	}

	nextSizes := make(map[string]ingestProgress, len(entries))
	candidates := make([]ingestCandidate, 0, len(entries))
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		dirName := ent.Name()
		d := filepath.Join(c.d.Cfg.Ctr.IngestDir, dirName)
		size := ingestDirBytes(d)
		prog, seen := c.ingestSizes[dirName]
		if !seen || prog.size != size {
			prog = ingestProgress{size: size, unchangedSince: now}
		}
		fi, err := ent.Info()
		if err != nil {
			nextSizes[dirName] = prog
			continue
		}
		modTime := fi.ModTime()
		if ufi, uerr := os.Stat(filepath.Join(d, "updatedat")); uerr == nil {
			if ufi.ModTime().After(modTime) {
				modTime = ufi.ModTime()
			}
			if ufi.ModTime().After(prog.unchangedSince) {
				prog.unchangedSince = ufi.ModTime()
			}
		}
		nextSizes[dirName] = prog
		candidates = append(candidates, ingestCandidate{
			dirName: dirName,
			path:    d,
			modTime: modTime,
			size:    size,
			prog:    prog,
		})
	}

	n := 0
	stalledCleaned := false
	stalledCooldownOK := c.d.State.RateOK(stalledIngestBudget, stalledIngestCooldown)

	for _, cand := range candidates {
		age := now.Sub(cand.modTime)
		staleByAge := (diskHigh || due) && age >= c.d.Cfg.Ctr.IngestMaxAge
		stalledBySize := !staleByAge && now.Sub(cand.prog.unchangedSince) >= stalledIngestTimeout
		if !staleByAge && !stalledBySize {
			continue
		}
		if stalledBySize && !stalledCooldownOK {
			continue
		}
		if n >= c.d.Cfg.Ctr.MaxTaskClean {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: ctr-ingest-gc still pending cap=%d", c.d.Cfg.Ctr.MaxTaskClean))
			break
		}
		if c.d.CycleHoldLocalAction(ctx, e) {
			c.d.State.SuspectLog("ctr-ingest-gc-hold",
				"suspect: ctr-ingest-gc held — cluster maintenance in progress",
				time.Hour)
			break
		}
		ingestRef := readIngestRef(cand.path, cand.dirName)
		if rerr := c.d.Cfg.Seams.Ctr.RmIngest(ctx, ingestRef); rerr != nil {
			if !staleByAge {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: ctr content abort %s (dir=%s) failed: %v — skipping direct remove for stalled ingest",
					ingestRef, cand.dirName, rerr))
				continue
			}
			// Gate raw os.RemoveAll strictly on verified absence from
			// containerd's content.ListStatuses so we never race an active
			// ingest or delete live state when gRPC is unreachable.
			activeIngests, lerr := c.d.Cfg.Seams.Ctr.ListActiveIngests(ctx)
			if lerr != nil {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: ctr content abort %s failed (%v) and content.ListStatuses unavailable (%v) — skipping direct remove",
					ingestRef, rerr, lerr))
				continue
			}
			if activeIngests[ingestRef] || activeIngests[cand.dirName] {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: ctr content abort %s failed (%v) and ingest still active in content.ListStatuses — skipping direct remove",
					ingestRef, rerr))
				continue
			}
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: ctr content abort %s failed: %v — verified absent from content.ListStatuses, removing dir directly", ingestRef, rerr))
		}
		if _, serr := os.Stat(cand.path); serr == nil {
			if rerr := os.RemoveAll(cand.path); rerr != nil {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: rm orphan ingest dir %s failed: %v", cand.path, rerr))
				continue
			}
		}
		delete(nextSizes, cand.dirName)
		n++
		c.d.CtrIngestsCleaned.Inc()
		if stalledBySize {
			stalledCleaned = true
			c.d.State.AppendLog(fmt.Sprintf(
				"ACTION: ctr-ingest-gc unwedged stalled ingest %s (dir=%s size=%d unchanged=%.0fm)",
				ingestRef, cand.dirName, cand.size, now.Sub(cand.prog.unchangedSince).Minutes()))
			c.d.Actions.WithLabelValues(wdeps.CheckIngestGC, "ingest_stalled_rm").Inc()
		} else {
			c.d.State.AppendLog(fmt.Sprintf(
				"ACTION: ctr-ingest-gc removed stale ingest %s (dir=%s age=%.1fh disk_high=%v)",
				ingestRef, cand.dirName, age.Hours(), diskHigh))
			c.d.Actions.WithLabelValues(wdeps.CheckIngestGC, "ingest_rm").Inc()
		}
	}
	c.ingestSizes = nextSizes
	if stalledCleaned {
		c.d.State.RateTrySpend(stalledIngestBudget, stalledIngestCooldown)
	}
	c.d.CycleResult(wdeps.CheckIngestGC, "ok")
}

func readIngestRef(dir, fallback string) string {
	b, err := os.ReadFile(filepath.Join(dir, "ref"))
	if err != nil {
		return fallback
	}
	if ref := strings.TrimSpace(string(b)); ref != "" {
		return ref
	}
	return fallback
}

func ingestDirBytes(dir string) int64 {
	var total int64
	visited := 0
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		visited++
		if visited > ingestSizeWalkCap {
			return fs.SkipAll
		}
		if err == nil && !d.IsDir() {
			if fi, ferr := d.Info(); ferr == nil {
				total += fi.Size()
			}
		}
		return nil
	})
	return total
}

// maybePruneContentStore runs `k0s ctr -n k8s.io content prune` —
// the store-wide GC that drops content blobs no lease references
// (the stale-ingest sweep only touches ingest/ leftovers; leaked
// leased content is what actually fills /var/lib/k0s). Budgeted by
// the last-content-gc marker at contentPruneInterval — the prune
// walks every blob + lease so it must not run every cycle even
// while the disk stays above the watermark. The budget is spent
// BEFORE the command (rate_spend parity); a failed prune logs
// suspect and does NOT count as an action.
// maybeReapOrphanLeases deletes containerd leases that pin the
// content blobs the prune below would otherwise drop: a lease
// WITHOUT a containerd.io/gc.expire label has no GC lifetime — a
// crashed image pull or interrupted unpack leaves it behind
// forever, and every blob it references survives the store prune.
// Only leases past Cfg.Ctr.IngestStaleAge (2h) are touched — a
// fresh label-less lease may belong to a pull still in flight —
// and the pass is bounded by MaxTaskClean per cycle.
func maybeReapOrphanLeases(d *wdeps.Deps, ctx context.Context, e *wdeps.CycleEnv) {
	leases, err := d.CycleLeases(ctx, e)
	if err != nil {
		d.State.AppendLog(fmt.Sprintf(
			"suspect: ctr-ingest-gc lease list failed: %v", err))
		return
	}
	now := d.Cfg.Seams.Host.Clock.Now()
	n := 0
	for _, l := range leases {
		if l.HasGCExp || l.Created.IsZero() ||
			now.Sub(l.Created) < d.Cfg.Ctr.IngestStaleAge {
			continue
		}
		if n >= d.Cfg.Ctr.MaxTaskClean {
			d.State.AppendLog(fmt.Sprintf(
				"suspect: ctr-ingest-gc orphan leases still pending cap=%d",
				d.Cfg.Ctr.MaxTaskClean))
			break
		}
		if d.CycleHoldLocalAction(ctx, e) {
			d.State.SuspectLog("ctr-ingest-gc-hold",
				"suspect: ctr-ingest-gc lease reap held — cluster maintenance in progress",
				time.Hour)
			break
		}
		if err := d.Cfg.Seams.Ctr.RmLease(ctx, l.ID); err != nil {
			d.State.AppendLog(fmt.Sprintf(
				"suspect: ctr-ingest-gc lease rm %s failed: %v", l.ID, err))
			continue
		}
		d.State.AppendLog(fmt.Sprintf(
			"ACTION: ctr-ingest-gc reaped orphan lease %s (age=%.1fh, no gc.expire label)",
			l.ID, now.Sub(l.Created).Hours()))
		d.Actions.WithLabelValues(wdeps.CheckIngestGC, "lease_rm").Inc()
		n++
	}
}

func maybePruneContentStore(d *wdeps.Deps, ctx context.Context, e *wdeps.CycleEnv) {
	// Lease reaper FIRST: an orphan lease pins the blobs the prune
	// would drop — reaping it lets this GC pass actually reclaim.
	maybeReapOrphanLeases(d, ctx, e)
	if d.CycleHoldLocalAction(ctx, e) {
		d.State.SuspectLog("ctr-ingest-gc-hold",
			"suspect: ctr-ingest-gc content prune held — cluster maintenance in progress",
			time.Hour)
		return
	}
	if !d.State.RateTrySpend("last-content-gc", contentPruneInterval) {
		return
	}
	if err := d.Cfg.Seams.Ctr.PruneContent(ctx); err != nil {
		d.State.AppendLog(fmt.Sprintf(
			"suspect: ctr-ingest-gc content prune failed: %v", err))
		return
	}
	d.State.AppendLog("ACTION: ctr-ingest-gc content prune ran (disk above watermark)")
	d.Actions.WithLabelValues(wdeps.CheckIngestGC, "content_gc").Inc()
}
