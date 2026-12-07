// breaker.go — the per-target non-convergent circuit breaker,
// split out of budget.go: the aggregate Budget bounds the FLEET's
// heal rate, this bounds how many times ONE (module,targetKey) may
// be remediated inside the sliding window without the target ever
// converging — the repeated-taint-on-a-dead-node churn shape.
package heal

import (
	"slices"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Per-target non-convergent circuit breaker.
//
// The aggregate budget says "the fleet may heal N times per window";
// nothing said "the same target may not be remediated forever". A
// module whose fix never converges (kubelet still dead next sweep,
// pods keep landing back on the partitioned node, steal latch
// flapping) would re-fire the same node patch every cycle until the
// aggregate budget starved everyone else. The breaker bounds ONE
// (module,targetKey) instead: past limit grants inside the sliding
// window the circuit opens and further TryAcquireTarget calls are
// rejected with reason target_non_convergent_circuit_open — the
// caller defers the action exactly like a held mutex, never errors.
//
// History for a target expires window after its last grant
// (rejections do NOT extend it — the breaker rate-limits, it does
// not punish retrying), and RecordTargetHealthy clears it outright:
// the recovery-side call — probe ok, partition healed, steal cleared
// — is the target's own evidence the episode converged.
//
// Boot wiring mirrors the aggregate budget: cmd/manager calls
// ConfigureTargetBreaker once with the package defaults, and the
// open transition is bridged out through SetTargetCircuitOpenHook
// (platform is a depguard leaf — no metrics or clientset access
// here), where the counter increments and the RemediationCircuit-
// BreakerOpen Warning event lands on the target Node.
// ---------------------------------------------------------------------------

// TargetBreakerLimit / TargetBreakerWindow are the boot defaults: a
// target healed 3 times inside the trailing 3h opens its circuit.
// Pinned by budget_test.go — do not retune silently.
const (
	TargetBreakerLimit  = 3
	TargetBreakerWindow = 3 * time.Hour
)

// ReasonTargetNonConvergentCircuitOpen is the defer reason
// TryAcquireTarget reports once a target's circuit is open — the
// string the modules log and the event note carries, so dashboards
// can grep one spelling.
const ReasonTargetNonConvergentCircuitOpen = "target_non_convergent_circuit_open"

// breakerTarget splits (module,targetKey) — the map key the breaker
// history is filed under. Modules are isolated by construction: the
// kubelet reaper's taints never consume the evictor's grants.
type breakerTarget struct{ module, target string }

// targetHistory is one target's ledger: the grant stamps inside the
// window (ascending — same append order Budget.Allow relies on) and
// whether the circuit is currently announced open. open latches only
// for the announcement — a granted request or a full expiry resets
// it, so one episode emits exactly one open notification.
type targetHistory struct {
	stamps []time.Time
	open   bool
}

// PersistedBreakerEntry is the compact serialized form of one
// (module, target) circuit breaker ledger entry.
type PersistedBreakerEntry struct {
	Module string  `json:"m"`
	Target string  `json:"t"`
	Stamps []int64 `json:"s"`
	Open   bool    `json:"o,omitempty"`
}

// TargetBreaker is the per-(module,targetKey) sliding-window circuit
// breaker. Mutex-guarded: module sweeps run on shared.AddPeriodic
// serially per module, but the process-global instance is consulted
// from several module goroutines.
type TargetBreaker struct {
	mu         sync.Mutex
	limit      int
	window     time.Duration
	targets    map[breakerTarget]*targetHistory
	openHook   func(module, target, reason string)
	forgetHook func(module, target string)
	onChange   func()
}

// NewTargetBreaker returns a breaker granting at most limit grants
// per (module,targetKey) inside the trailing window.
func NewTargetBreaker(limit int, window time.Duration) *TargetBreaker {
	return &TargetBreaker{
		limit:   limit,
		window:  window,
		targets: make(map[breakerTarget]*targetHistory),
	}
}

// SetOpenHook registers fn to run once per open transition — the
// bridge that lets cmd/manager count the episode and stamp the
// Warning event on the target Node without platform importing the
// metrics package or holding a clientset. Passing nil clears it.
// Boot-time wiring only — callers do not swap hooks mid-sweep.
func (b *TargetBreaker) SetOpenHook(fn func(module, target, reason string)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.openHook = fn
}

// SetForgetHook registers fn to run once per FORGET — the breaker
// dropping a (module,targetKey)'s history outright. Both fire sites
// mean the breaker no longer holds state for the target, so nothing
// it announced is live anymore: the expiry GC inside TryAcquireTarget
// (a fully expired window closes and deletes the entry) and
// RecordTargetHealthy's convergence clear. The bridge lets
// cmd/manager prune the HealTargetCircuitBrokenTotal series the open
// hook emitted, bounding the vec's cardinality to targets the
// breaker still tracks instead of the process lifetime (platform is
// a depguard leaf — no metrics access here). Passing nil clears it.
// Boot-time wiring only — callers do not swap hooks mid-sweep.
//
// Ordering: open and forget hooks fire OUTSIDE the mutex with no
// cross-key sequencing, so a forget observed by its sink before a
// concurrent open's emit lands can leave that one series alive until
// the target's next episode. Reaching that needs the same
// (module,target) touched from two goroutines AND the open-firing
// goroutine stalled a full breaker window between its critical
// section and its hook — accepted as metric-hygiene-only residual
// (never heal correctness); serializing via the lock would pin hook
// sinks (including network-emitting ones) to breaker latency.
func (b *TargetBreaker) SetForgetHook(fn func(module, target string)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.forgetHook = fn
}

// SetChangeHook registers fn to run outside the mutex whenever a target's
// breaker history mutates (grant, open transition, RecordTargetHealthy, or
// Refund). Passing nil clears it.
func (b *TargetBreaker) SetChangeHook(fn func()) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.onChange = fn
}

// Snapshot returns active breaker entries inside the trailing window as
// of now, sorted newest-activity-first so bounded truncation drops the
// stalest targets first.
func (b *TargetBreaker) Snapshot(now time.Time) []PersistedBreakerEntry {
	if b == nil {
		return nil
	}
	cut := now.Add(-b.window)
	b.mu.Lock()
	var forgotten []breakerTarget
	out := make([]PersistedBreakerEntry, 0, len(b.targets))
	for k, h := range b.targets {
		h.stamps = trimWindow(h.stamps, cut)
		if len(h.stamps) == 0 {
			delete(b.targets, k)
			forgotten = append(forgotten, k)
			continue
		}
		ns := make([]int64, len(h.stamps))
		for i, t := range h.stamps {
			ns[i] = t.UnixNano()
		}
		out = append(out, PersistedBreakerEntry{
			Module: k.module,
			Target: k.target,
			Stamps: ns,
			Open:   h.open,
		})
	}
	forgetHook := b.forgetHook
	b.mu.Unlock()
	if forgetHook != nil {
		for _, f := range forgotten {
			forgetHook(f.module, f.target)
		}
	}
	slices.SortFunc(out, func(a, c PersistedBreakerEntry) int {
		aMax := a.Stamps[len(a.Stamps)-1]
		cMax := c.Stamps[len(c.Stamps)-1]
		if aMax > cMax {
			return -1
		}
		if aMax < cMax {
			return 1
		}
		if a.Module != c.Module {
			return cmpStr(a.Module, c.Module)
		}
		return cmpStr(a.Target, c.Target)
	})
	return out
}

func cmpStr(a, b string) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// Hydrate merges persisted breaker entries whose stamps are still
// inside the trailing window as of now without firing hooks.
func (b *TargetBreaker) Hydrate(entries []PersistedBreakerEntry, now time.Time) {
	if b == nil {
		return
	}
	cut := now.Add(-b.window)
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, e := range entries {
		if e.Module == "" || e.Target == "" || len(e.Stamps) == 0 {
			continue
		}
		k := breakerTarget{module: e.Module, target: e.Target}
		existing := b.targets[k]
		seen := make(map[int64]struct{}, len(e.Stamps))
		var stamps []time.Time
		if existing != nil {
			existing.stamps = trimWindow(existing.stamps, cut)
			for _, s := range existing.stamps {
				ns := s.UnixNano()
				if _, ok := seen[ns]; !ok {
					seen[ns] = struct{}{}
					stamps = append(stamps, s)
				}
			}
		}
		for _, ns := range e.Stamps {
			t := time.Unix(0, ns).UTC()
			if t.After(cut) {
				if _, ok := seen[ns]; !ok {
					seen[ns] = struct{}{}
					stamps = append(stamps, t)
				}
			}
		}
		if len(stamps) == 0 {
			if existing != nil {
				delete(b.targets, k)
			}
			continue
		}
		slices.SortFunc(stamps, func(a, c time.Time) int {
			return a.Compare(c)
		})
		wasOpen := existing != nil && existing.open
		b.targets[k] = &targetHistory{
			stamps: stamps,
			open:   (wasOpen || e.Open) && len(stamps) >= b.limit,
		}
	}
}

// TryAcquireTarget records one node-action grant for
// (module,targetKey) at now and reports whether it was allowed. When
// limit grants already sit inside the trailing window the request is
// rejected with ReasonTargetNonConvergentCircuitOpen — the caller
// defers its action. The open transition fires the hook once per
// episode (rejections while already open stay silent, so the event
// lands once per stuck target, not once per sweep); a granted
// request closes the circuit again. The hook runs OUTSIDE the mutex.
func (b *TargetBreaker) TryAcquireTarget(module, targetKey string, now time.Time) (bool, string) {
	b.mu.Lock()
	cut := now.Add(-b.window)
	k := breakerTarget{module: module, target: targetKey}
	h := b.targets[k]
	// forgotten collects every (module,target) whose history this call
	// dropped — the inline expiry GC below and the bulk prune — so the
	// forget hook can fire ONCE per dropped entry outside the mutex.
	var forgotten []breakerTarget
	if h != nil {
		// Same ascending-prefix trim as Budget.Allow: a fully expired
		// history closes and GCs the entry: the circuit resets.
		h.stamps = trimWindow(h.stamps, cut)
		if len(h.stamps) == 0 {
			delete(b.targets, k)
			h = nil
			forgotten = append(forgotten, k)
		}
	}
	if len(b.targets) > 64 {
		forgotten = append(forgotten, b.pruneLocked(cut)...)
	}
	forgetHook := b.forgetHook
	var fire func(module, target, reason string)
	var changed bool
	allowed := true
	reason := ""
	if h != nil && len(h.stamps) >= b.limit {
		allowed = false
		reason = ReasonTargetNonConvergentCircuitOpen
		if !h.open {
			h.open = true // one announcement per open episode
			fire = b.openHook
			changed = true
		}
	} else {
		if h == nil {
			h = &targetHistory{}
			b.targets[k] = h
		}
		h.open = false
		h.stamps = append(h.stamps, now)
		changed = true
	}
	onChange := b.onChange
	b.mu.Unlock()
	if forgetHook != nil {
		for _, f := range forgotten {
			forgetHook(f.module, f.target)
		}
	}
	if fire != nil {
		fire(module, targetKey, reason)
	}
	if (changed || len(forgotten) > 0) && onChange != nil {
		onChange()
	}
	return allowed, reason
}

// pruneLocked drops target entries whose grant history has fully
// expired — random pod names would otherwise accumulate one map
// entry per healed pod forever. Runs only past the 64-entry soft
// cap so the common case pays nothing; the caller HOLDS b.mu.
// Returns every dropped (module,target) key so the caller can fire
// the forget hook for them outside the mutex — a bulk-dropped entry
// is a forget exactly like the inline expiry GC's.
func (b *TargetBreaker) pruneLocked(cut time.Time) []breakerTarget {
	var dropped []breakerTarget
	for k, h := range b.targets {
		if len(h.stamps) == 0 {
			delete(b.targets, k)
			dropped = append(dropped, k)
			continue
		}
		// stamps are ascending — the first in-window stamp ends
		// the expired prefix.
		if i := slices.IndexFunc(h.stamps, func(t time.Time) bool {
			return t.After(cut)
		}); i < 0 {
			delete(b.targets, k)
			dropped = append(dropped, k)
		}
	}
	return dropped
}

// RecordTargetHealthy clears (module,targetKey)'s history
// immediately — the recovery-side call: the target's own evidence of
// convergence (healthy probe, partition healed, steal cleared) ends
// the episode now instead of waiting out the window. Clearing a
// history that existed is a forget — the forget hook fires (outside
// the mutex) so the series the open hook emitted can be pruned; a
// clear with no history is a no-op and stays silent.
func (b *TargetBreaker) RecordTargetHealthy(module, targetKey string) {
	b.mu.Lock()
	_, had := b.targets[breakerTarget{module: module, target: targetKey}]
	delete(b.targets, breakerTarget{module: module, target: targetKey})
	forget := b.forgetHook
	onChange := b.onChange
	b.mu.Unlock()
	if had && forget != nil {
		forget(module, targetKey)
	}
	if had && onChange != nil {
		onChange()
	}
}

// Refund returns one grant TryAcquireTarget consumed at now for
// (module,targetKey) — the refused-actuation counterpart of
// Budget.Refund: when an action acquires a target grant before calling
// the API and every attempt is cleanly deferred (e.g. PDB 429 or L1
// hold), handing the stamp back prevents deferrals from opening the
// target circuit. Removes the last stamp Equal(now), deleting the
// entry when empty and not already open without firing forgetHook; a
// refund for a missing target, nil receiver, or mismatched timestamp is
// a safe no-op.
func (b *TargetBreaker) Refund(module, targetKey string, now time.Time) {
	if b == nil {
		return
	}
	b.mu.Lock()
	k := breakerTarget{module: module, target: targetKey}
	h := b.targets[k]
	if h == nil {
		b.mu.Unlock()
		return
	}
	var onChange func()
	removed := false
	for i := len(h.stamps) - 1; i >= 0; i-- {
		if h.stamps[i].Equal(now) {
			h.stamps = append(h.stamps[:i], h.stamps[i+1:]...)
			if len(h.stamps) == 0 && !h.open {
				delete(b.targets, k)
			}
			removed = true
			onChange = b.onChange
			break
		}
	}
	b.mu.Unlock()
	if removed && onChange != nil {
		onChange()
	}
}

// ConfigureTargetBreaker installs the process-global per-target
// breaker on DefaultPolicy().
func ConfigureTargetBreaker(limit int, window time.Duration) {
	defaultPolicy.ConfigureTargetBreaker(limit, window)
}

// SetTargetCircuitOpenHook registers fn to run once per breaker open
// transition on DefaultPolicy().
func SetTargetCircuitOpenHook(fn func(module, target, reason string)) {
	defaultPolicy.SetTargetCircuitOpenHook(fn)
}

// SetTargetCircuitForgetHook registers fn to run once per breaker
// forget on DefaultPolicy().
func SetTargetCircuitForgetHook(fn func(module, target string)) {
	defaultPolicy.SetTargetCircuitForgetHook(fn)
}

// TryAcquireTarget consults DefaultPolicy()'s breaker for one (module,targetKey) grant.
func TryAcquireTarget(module, targetKey string, now time.Time) (bool, string) {
	return defaultPolicy.TryAcquireTarget(module, targetKey, now)
}

// RecordTargetHealthy clears (module,targetKey) history on DefaultPolicy()'s breaker.
func RecordTargetHealthy(module, targetKey string) {
	defaultPolicy.RecordTargetHealthy(module, targetKey)
}

// RefundTarget hands back one grant TryAcquireTarget consumed at now on DefaultPolicy().
func RefundTarget(module, targetKey string, now time.Time) {
	defaultPolicy.RefundTarget(module, targetKey, now)
}

// WithTargetBreaker acquires a per-(module, targetKey) grant via
// TryAcquireTarget before invoking fn.
func WithTargetBreaker(module, targetKey string, now time.Time,
	fn func() (keepGrant bool, err error)) (allowed bool, reason string, err error) {
	return defaultPolicy.WithTargetBreaker(module, targetKey, now, fn)
}
