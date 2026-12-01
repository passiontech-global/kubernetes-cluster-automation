// cadence.go — shared HeavyCadence divider (clock- or cycle-gated
// ~30m execution with inter-cadence Result carry-forward) and
// ConditionAgeOrPersisted timestamp/FirstSeenLedger helper.
package probefw

import (
	"context"
	"hash/fnv"
	"time"

	"github.com/go-logr/logr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

type sweepStaggerCtxKey struct{}

// WithSweepStagger enables deterministic initial HeavyCadence staggering on ctx
// for real periodic sweeps so startup cycles do not fire all heavy scans at once.
// Direct check.Run unit tests omit this marker and execute immediately on sweep #1.
func WithSweepStagger(ctx context.Context) context.Context {
	return context.WithValue(ctx, sweepStaggerCtxKey{}, true)
}

// SweepStagger reports whether ctx carries the periodic-sweep stagger marker.
func SweepStagger(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(sweepStaggerCtxKey{}).(bool)
	return v
}

// HeavyScanInterval is the default wall-clock cadence (~30m) for
// heavy cluster-wide checks gated by HeavyCadence when Cycles == 0.
const HeavyScanInterval = 30 * time.Minute

// HeavyCadence unifies the two heavy-check cadence patterns across the
// fleet: cycle-divided (Cycles > 0, running sweep 1 and every Cycles
// thereafter) and clock-divided (Interval > 0, defaulting to
// HeavyScanInterval). Between due sweeps, Due returns cached=true's
// previous Result without re-running the expensive scan. When
// StaggerKey is set and ctx carries WithSweepStagger, the very first
// sweep distributes initial firing deterministically across the cadence
// window instead of executing all heavy scans on boot sweep #1.
type HeavyCadence struct {
	Interval   time.Duration
	Cycles     int
	StaggerKey string

	sweep     int
	lastScan  time.Time
	hasResult bool
	lastRes   Result
}

func heavyStaggerHash(key string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return h.Sum32()
}

// Due reports whether a full scan is due at now. If not due, cached
// carries the Result recorded by the last completed scan. For
// cycle-gated cadences, calling Due between scans advances the inter-scan
// counter once per sweep; transient failures should simply omit Record
// so the next sweep retries immediately.
func (c *HeavyCadence) Due(now time.Time) (due bool, cached Result) {
	return c.DueIn(context.Background(), now)
}

// DueIn behaves like Due and additionally applies deterministic initial
// staggering when ctx carries WithSweepStagger and StaggerKey is non-empty.
func (c *HeavyCadence) DueIn(ctx context.Context, now time.Time) (due bool, cached Result) {
	if !c.hasResult {
		if c.StaggerKey != "" && c.sweep == 0 && c.lastScan.IsZero() && SweepStagger(ctx) {
			if c.applyInitialStagger(now) {
				return false, c.lastRes
			}
		}
		return true, Result{}
	}
	if c.Cycles > 0 {
		if c.sweep >= c.Cycles {
			return true, Result{}
		}
		c.sweep++
		return false, c.lastRes
	}
	interval := c.Interval
	if interval <= 0 {
		interval = HeavyScanInterval
	}
	if c.lastScan.IsZero() || now.Sub(c.lastScan) >= interval {
		return true, Result{}
	}
	return false, c.lastRes
}

func (c *HeavyCadence) applyInitialStagger(now time.Time) bool {
	h := heavyStaggerHash(c.StaggerKey)
	if c.Cycles > 1 {
		offset := int(h % uint32(c.Cycles))
		if offset == 0 {
			return false
		}
		c.hasResult = true
		c.lastRes = Result{Pass: true}
		c.sweep = c.Cycles - offset + 1
		return true
	}
	if c.Cycles == 0 {
		interval := c.Interval
		if interval <= 0 {
			interval = HeavyScanInterval
		}
		slots := max(1, int(interval/time.Minute))
		offset := time.Duration(h%uint32(slots)) * time.Minute
		if offset == 0 {
			return false
		}
		c.hasResult = true
		c.lastRes = Result{Pass: true}
		c.lastScan = now.Add(-(interval - offset))
		return true
	}
	return false
}

// Record stores the completed scan result and advances the cadence gate.
func (c *HeavyCadence) Record(now time.Time, res Result) {
	c.lastScan = now
	c.lastRes = res
	c.hasResult = true
	c.sweep = 1
}

// Run evaluates scan when Due(now) holds, commits the result via Record
// whenever res.Infra == nil, and returns cached Result between scans.
func (c *HeavyCadence) Run(now time.Time, scan func() Result) Result {
	return c.RunIn(context.Background(), now, scan)
}

// RunIn evaluates scan when DueIn(ctx, now) holds, commits the result via
// Record whenever res.Infra == nil, and returns cached Result between scans.
func (c *HeavyCadence) RunIn(ctx context.Context, now time.Time, scan func() Result) Result {
	if due, cached := c.DueIn(ctx, now); !due {
		return cached
	}
	res := scan()
	if res.Infra == nil {
		c.Record(now, res)
	}
	return res
}

// LastScan returns the timestamp of the last recorded full scan (zero
// before the first completed scan or after Reset).
func (c *HeavyCadence) LastScan() time.Time {
	return c.lastScan
}

// Reset clears any cached cadence state so the next Due/Run executes a
// full scan immediately.
func (c *HeavyCadence) Reset() {
	c.sweep = 0
	c.lastScan = time.Time{}
	c.hasResult = false
	c.lastRes = Result{}
}

// ConditionAgeOrPersisted returns true once ts is non-zero and at least
// minAge old, or—when ts is zero—once ledger has continuously observed
// key for at least minAge. When falling back to ledger, key is added to
// live (if non-nil) so callers can prune cleared keys.
func ConditionAgeOrPersisted(
	ledger *state.FirstSeenLedger,
	key string,
	ts time.Time,
	now time.Time,
	minAge time.Duration,
	live map[string]bool,
	log logr.Logger,
) bool {
	if !ts.IsZero() {
		return now.Sub(ts) >= minAge
	}
	if live != nil {
		live[key] = true
	}
	return Persisted(ledger, key, now, minAge, log)
}
