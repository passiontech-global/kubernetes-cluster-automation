// budget.go — the fleet-wide heal budget: a sliding-window grant
// limiter consulted inside AllowedV so EVERY heal-gated module
// shares one aggregate ceiling on destructive action.
//
// The per-target cooldown caps how often ONE workload is bounced;
// nothing capped how many DIFFERENT targets the whole controller
// could heal per unit time — a fleet-wide signature (a bad rollout,
// an apiserver flap misread as a wedge, a check bug) could delete a
// pod in every namespace within a single sweep. The budget is the
// aggregate fail-safe: past max grants in window, AllowedV defers
// exactly like a held maintenance mutex — fail closed, no delete.
// The per-target gates are unchanged; the budget only throttles the
// aggregate.
//
// It is deliberately a grant-time counter (one token per AllowedV
// "proceed"), not a delivered-delete counter: the budget bounds how
// many heals the controller may UNLOCK per window — a grant whose
// delete then fails simply spent a cheap token.
//
// The per-target non-convergent circuit breaker in breaker.go is
// the other half of the same contract: the aggregate budget bounds
// the FLEET's heal rate, the breaker bounds how many times ONE
// (module,targetKey) may be remediated without the target ever
// converging — the repeated-taint-on-a-dead-node churn shape, where
// every sweep re-fires the same fix on the same node.
//
// Wiring: the budget is opt-in and process-global — cmd/manager
// calls ConfigureBudget once at boot with the resolved
// NODE_AUTOMATION_HEAL_BUDGET_* knobs (a leaf package cannot read
// env, and "env inside a run" is a bug — Setup-time resolution is
// the contract). max <= 0 installs a nil budget: the gate compiles
// away to the old behavior.
package heal

import (
	"slices"
	"sync"
	"time"
)

// Budget is a sliding-window grant limiter: Allow(now) consumes one
// grant while fewer than max grants were consumed inside the
// trailing window. Mutex-guarded — reconcilers may call AllowedV
// from more than one goroutine even though sweeps are serial.
type Budget struct {
	mu       sync.Mutex
	max      int
	window   time.Duration
	grants   []time.Time // grant stamps inside the window, ascending
	onChange func()
}

// NewBudget returns a limiter granting at most max heals per window.
func NewBudget(max int, window time.Duration) *Budget {
	return &Budget{max: max, window: window}
}

// SetChangeHook registers fn to run outside the mutex whenever Allow or
// Refund mutates the active grant window. Passing nil clears it.
func (b *Budget) SetChangeHook(fn func()) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.onChange = fn
}

// Snapshot returns a copy of active grant stamps inside the trailing
// window as of now, trimming expired stamps and sorting ascending first.
func (b *Budget) Snapshot(now time.Time) []time.Time {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.grants = trimWindow(b.grants, now.Add(-b.window))
	slices.SortFunc(b.grants, func(a, c time.Time) int {
		return a.Compare(c)
	})
	out := make([]time.Time, len(b.grants))
	copy(out, b.grants)
	return out
}

// Hydrate merges persisted grant stamps that are still inside the
// trailing window as of now, preserving local multiplicity while
// deduplicating incoming remote stamps against local counts and sorting
// ascending without firing onChange.
func (b *Budget) Hydrate(stamps []time.Time, now time.Time) {
	if b == nil {
		return
	}
	cut := now.Add(-b.window)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.grants = trimWindow(b.grants, cut)
	localCount := make(map[int64]int, len(b.grants))
	kept := make([]time.Time, 0, len(b.grants)+len(stamps))
	for _, s := range b.grants {
		localCount[s.UnixNano()]++
		kept = append(kept, s)
	}
	for _, s := range stamps {
		if !s.After(cut) {
			continue
		}
		ns := s.UnixNano()
		if localCount[ns] > 0 {
			localCount[ns]--
			continue
		}
		kept = append(kept, s)
	}
	slices.SortFunc(kept, func(a, c time.Time) int {
		return a.Compare(c)
	})
	b.grants = kept
}

// trimWindow drops every timestamp NOT after cut. slices.DeleteFunc
// scans the whole slice rather than assuming ascending order — grant
// `now` values arrive from different modules' clocks, so an
// out-of-order stamp used to survive IndexFunc's first-After cutoff
// and keep an expired grant counted against the window.
func trimWindow(stamps []time.Time, cut time.Time) []time.Time {
	return slices.DeleteFunc(stamps, func(t time.Time) bool {
		return !t.After(cut)
	})
}

// Allow consumes a grant at now and reports whether the budget had
// room. Stamps older than window expire out of the count first.
func (b *Budget) Allow(now time.Time) bool {
	b.mu.Lock()
	cut := now.Add(-b.window)
	// Grants append in time order, so the expired prefix drops with
	// one slice trim — a full scan only on clock skew.
	b.grants = trimWindow(b.grants, cut)
	if len(b.grants) >= b.max {
		b.mu.Unlock()
		return false
	}
	b.grants = append(b.grants, now)
	hook := b.onChange
	b.mu.Unlock()
	if hook != nil {
		hook()
	}
	return true
}

// Refund returns the grant Allow consumed at now — the refused-eviction
// counterpart of the gate. The budget is deliberately a grant-time
// counter (a grant is spent when AllowedV unlocks a heal, before the
// actuation), but a PDB refusal delivers no heal for the grant it
// consumed, so the refused path hands the stamp back. Un-consuming is
// symmetric: exactly ONE stamp Equal(now) is removed — the one Allow
// appended — restoring the window's remaining grant count to its
// pre-Allow value and never below the grants actually consumed (a
// refund for an instant that consumed nothing — never granted,
// already refunded, or already expired out of the window — finds no
// stamp and is a no-op, so it can never eat a sibling grant). The
// removal is by value, not a tail trim, so an interleaved later grant
// (another module's Allow landing between this Allow and this
// Refund) keeps the slice's ascending order.
func (b *Budget) Refund(now time.Time) {
	b.mu.Lock()
	var hook func()
	removed := false
	for i := len(b.grants) - 1; i >= 0; i-- {
		if b.grants[i].Equal(now) {
			b.grants = append(b.grants[:i], b.grants[i+1:]...)
			removed = true
			hook = b.onChange
			break
		}
	}
	b.mu.Unlock()
	if removed && hook != nil {
		hook()
	}
}

// ConfigureBudget installs the process-global limiter on DefaultPolicy():
// max grants per window shared by every Allowed caller. max <= 0 or window <= 0
// clears the budget (the knob's documented "off" value).
func ConfigureBudget(max int, window time.Duration) {
	defaultPolicy.ConfigureBudget(max, window)
}

// SetBudgetExhaustedHook registers fn to run once per budget-denied
// Allowed grant on DefaultPolicy(). Passing nil clears it.
func SetBudgetExhaustedHook(fn func()) {
	defaultPolicy.SetBudgetExhaustedHook(fn)
}

// RefundGrant hands one grant back to DefaultPolicy()'s budget — the
// no-heal-delivered counterpart of Allowed. See Policy.RefundGrant.
func RefundGrant(now time.Time) {
	defaultPolicy.RefundGrant(now)
}
