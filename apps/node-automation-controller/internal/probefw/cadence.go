// cadence.go — shared HeavyCadence divider (clock- or cycle-gated
// ~30m execution with inter-cadence Result carry-forward) and
// ConditionAgeOrPersisted timestamp/FirstSeenLedger helper.
package probefw

import (
	"time"

	"github.com/go-logr/logr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// HeavyScanInterval is the default wall-clock cadence (~30m) for
// heavy cluster-wide checks gated by HeavyCadence when Cycles == 0.
const HeavyScanInterval = 30 * time.Minute

// HeavyCadence unifies the two heavy-check cadence patterns across the
// fleet: cycle-divided (Cycles > 0, running sweep 1 and every Cycles
// thereafter) and clock-divided (Interval > 0, defaulting to
// HeavyScanInterval). Between due sweeps, Due returns cached=true's
// previous Result without re-running the expensive scan.
type HeavyCadence struct {
	Interval time.Duration
	Cycles   int

	sweep     int
	lastScan  time.Time
	hasResult bool
	lastRes   Result
}

// Due reports whether a full scan is due at now. If not due, cached
// carries the Result recorded by the last completed scan. For
// cycle-gated cadences, calling Due between scans advances the inter-scan
// counter once per sweep; transient failures should simply omit Record
// so the next sweep retries immediately.
func (c *HeavyCadence) Due(now time.Time) (due bool, cached Result) {
	if !c.hasResult {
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
	if due, cached := c.Due(now); !due {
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
