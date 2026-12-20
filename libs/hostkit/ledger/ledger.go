// Package ledger holds the time-keyed and count-keyed bookkeeping
// ledgers more than one app hand-rolls as map[string]time.Time /
// map[string]int: CooldownSet ("acted on at T; suppress repeats
// inside the window"), FirstSeenLedger ("first seen at T; a
// condition counts as persistent only once now-first exceeds the
// window"), StreakLedger ("consecutive sweeps the condition held"),
// SeenSet, and TimedSeenSet. Ported verbatim from
// node-automation-controller's internal/platform/state — the state
// package keeps type aliases so its ~95 call sites compile
// unchanged, while node-host-agent consumes the types directly.
//
// Like GaugeLedger (which stays app-side: it is typed on
// *prometheus.GaugeVec) the zero value is ready to use (lazy arm on
// first write). Zero-value ledgers apply DefaultMaxEntries (10,000)
// lazily, evicting expired entries first where timestamps exist and
// otherwise the oldest entry; SetMaxEntries(n) overrides the cap
// (n < 0 disables the ceiling). CooldownSet and TimedSeenSet lock;
// FirstSeenLedger, SeenSet, and StreakLedger stay lock-free per-check
// state (use ConcurrentFirstSeenLedger, ConcurrentSeenSet, and
// ConcurrentStreakLedger when sharing across goroutines).
package ledger

import (
	"maps"
	"sync"
	"time"
)

// cooldownFutureSkew is the tolerance for small clock skew when
// comparing now against a stored stamp. Deltas in [-cooldownFutureSkew, 0)
// are treated as benign jitter (still cooled, no mutation on RLock);
// deltas more negative than -cooldownFutureSkew indicate a genuine backward
// clock step or corrupt future stamp, which CooledDown self-heals to now
// and PruneExpired evicts.
const cooldownFutureSkew = time.Minute

// CooldownSet tracks the last action stamp per key.
type CooldownSet struct {
	mu         sync.RWMutex
	last       map[string]time.Time
	idx        timeIndex
	maxAt      time.Time
	maxEntries int
}

func recomputeTimeMaxAt(maxAt *time.Time, m map[string]time.Time) {
	var newMax time.Time
	for _, ts := range m {
		w := ts.Round(0)
		if newMax.IsZero() || w.After(newMax) {
			newMax = w
		}
	}
	*maxAt = newMax
}

func updateTimeMaxAt(maxAt *time.Time, prev time.Time, hadPrev bool, at time.Time, m map[string]time.Time) {
	atWall := at.Round(0)
	if maxAt.IsZero() || atWall.After(*maxAt) {
		*maxAt = atWall
		return
	}
	if hadPrev && prev.Round(0).Equal(*maxAt) && atWall.Before(*maxAt) {
		recomputeTimeMaxAt(maxAt, m)
	}
}

func pruneExpiredTimeMap(m map[string]time.Time, idx *timeIndex, maxAt *time.Time, now time.Time, maxAge time.Duration) (pruned int, empty bool) {
	now = now.Round(0)
	for {
		k, at, ok := idx.peekOldest()
		if !ok {
			break
		}
		cur, exists := m[k]
		if !exists {
			// Discard stale heap entries whose key is no longer in m.
			idx.popOldest()
			continue
		}
		if !cur.Round(0).Equal(at) {
			// Resync stale heap timestamp before age check.
			idx.upsert(k, cur)
			continue
		}
		if now.Sub(at) > maxAge {
			idx.popOldest()
			delete(m, k)
			pruned++
			continue
		}
		break
	}
	if !maxAt.IsZero() && now.Sub(*maxAt) < -cooldownFutureSkew {
		var newMax time.Time
		for k, ts := range m {
			at := ts.Round(0)
			if delta := now.Sub(at); delta > maxAge || delta < -cooldownFutureSkew {
				delete(m, k)
				idx.remove(k)
				pruned++
				continue
			}
			if newMax.IsZero() || at.After(newMax) {
				newMax = at
			}
		}
		*maxAt = newMax
	}
	if len(m) == 0 {
		idx.clear()
		*maxAt = time.Time{}
		return pruned, true
	}
	return pruned, false
}

func setTimeMapMaxEntries(m *map[string]time.Time, idx *timeIndex, maxAt *time.Time, maxEntries *int, n int) {
	*maxEntries = normalizeMaxEntries(n)
	if limit := resolveMaxEntries(*maxEntries); limit > 0 {
		droppedMax := false
		for len(*m) > limit {
			if k, at, ok := idx.popOldest(); ok {
				if !maxAt.IsZero() && at.Round(0).Equal(*maxAt) {
					droppedMax = true
				}
				delete(*m, k)
			} else {
				break
			}
		}
		if len(*m) == 0 {
			*m = nil
			idx.clear()
			*maxAt = time.Time{}
		} else if droppedMax {
			recomputeTimeMaxAt(maxAt, *m)
		}
	}
}

func evictTimeMapOverflow(m map[string]time.Time, idx *timeIndex, limit int) {
	if limit <= 0 {
		return
	}
	for len(m) >= limit {
		if k, _, ok := idx.popOldest(); ok {
			delete(m, k)
		} else {
			break
		}
	}
}

func forgetTimeMapKey(m *map[string]time.Time, idx *timeIndex, maxAt *time.Time, key string) {
	prev, existed := (*m)[key]
	delete(*m, key)
	idx.remove(key)
	if len(*m) == 0 {
		*m = nil
		idx.clear()
		*maxAt = time.Time{}
	} else if existed && !maxAt.IsZero() && prev.Round(0).Equal(*maxAt) {
		recomputeTimeMaxAt(maxAt, *m)
	}
}

func pruneTimeMap(m *map[string]time.Time, idx *timeIndex, maxAt *time.Time, keep func(string) bool) int {
	pruned := 0
	droppedMax := false
	for k, ts := range *m {
		if !keep(k) {
			if !maxAt.IsZero() && ts.Round(0).Equal(*maxAt) {
				droppedMax = true
			}
			delete(*m, k)
			idx.remove(k)
			pruned++
		}
	}
	if len(*m) == 0 {
		*m = nil
		idx.clear()
		*maxAt = time.Time{}
	} else if droppedMax {
		recomputeTimeMaxAt(maxAt, *m)
	}
	return pruned
}

// SetMaxEntries sets the entry ceiling for c (n < 0 means unlimited;
// n == 0 restores DefaultMaxEntries). If c currently holds more than
// the new limit, the oldest entries are evicted immediately.
func (c *CooldownSet) SetMaxEntries(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	setTimeMapMaxEntries(&c.last, &c.idx, &c.maxAt, &c.maxEntries, n)
}

// CooledDown reports whether key was stamped inside cooldown of now.
// An unstamped key (or non-positive cooldown) is never cooled down.
//
// If now trails last by more than cooldownFutureSkew (backward clock step
// on wall-clock-only stamps or skewed peer stamp), CooledDown upgrades to
// the write lock and self-heals the stamp to now while returning true so
// the gate stays closed for one window and then expires normally.
func (c *CooldownSet) CooledDown(key string, cooldown time.Duration, now time.Time) bool {
	if cooldown <= 0 {
		return false
	}
	// Reads dominate writes (every check consults the shared ledger
	// per sweep, only the acting one stamps) — a read lock keeps
	// concurrent lookups off each other.
	c.mu.RLock()
	last, ok := c.last[key]
	if !ok {
		c.mu.RUnlock()
		return false
	}
	delta := now.Sub(last)
	if delta >= 0 {
		c.mu.RUnlock()
		return delta < cooldown
	}
	if delta >= -cooldownFutureSkew {
		c.mu.RUnlock()
		return true
	}
	c.mu.RUnlock()

	c.mu.Lock()
	defer c.mu.Unlock()
	last, ok = c.last[key]
	if !ok {
		return false
	}
	delta = now.Sub(last)
	if delta >= 0 {
		return delta < cooldown
	}
	if delta >= -cooldownFutureSkew {
		return true
	}
	c.last[key] = now
	c.idx.upsert(key, now)
	updateTimeMaxAt(&c.maxAt, last, true, now, c.last)
	return true
}

// Stamp records now as key's last-action time, creating the ledger
// lazily. Stamp the SUCCESSFUL action only — a failed attempt must
// not start the cooldown or one transient error would suppress the
// remediation for the whole window.
func (c *CooldownSet) Stamp(key string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last == nil {
		c.last = map[string]time.Time{}
	}
	prev, exists := c.last[key]
	if !exists {
		evictTimeMapOverflow(c.last, &c.idx, resolveMaxEntries(c.maxEntries))
	}
	c.last[key] = now
	c.idx.upsert(key, now)
	updateTimeMaxAt(&c.maxAt, prev, exists, now, c.last)
}

// Forget drops key's stamp — the next CooledDown reads uncooled.
// Use when the healed condition is verified resolved so a brand-new
// failure on the same key is not suppressed by the old stamp.
func (c *CooldownSet) Forget(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	forgetTimeMapKey(&c.last, &c.idx, &c.maxAt, key)
}

// Prune deletes every tracked key for which keep returns false and
// returns how many were dropped — the same ledger-hygiene contract
// as FirstSeenLedger.Prune: call only after a complete sweep (a
// partial keep set would wipe live cooldowns). keep receives the
// key AND its last-action stamp so age-based retention ("drop
// stamps older than the longest cooldown") needs no second lookup.
//
// Lock-safety: Prune holds c.mu.Lock() across calls to keep, so
// keep must not call any method on c (doing so will deadlock).
func (c *CooldownSet) Prune(keep func(key string, last time.Time) bool) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	pruned := 0
	droppedMax := false
	for k, last := range c.last {
		if !keep(k, last) {
			if !c.maxAt.IsZero() && last.Round(0).Equal(c.maxAt) {
				droppedMax = true
			}
			delete(c.last, k)
			c.idx.remove(k)
			pruned++
		}
	}
	if len(c.last) == 0 {
		c.last = nil
		c.idx.clear()
		c.maxAt = time.Time{}
	} else if droppedMax {
		recomputeTimeMaxAt(&c.maxAt, c.last)
	}
	return pruned
}

// Entries returns a COPY of the key→last-stamp map — callers that
// must inspect ages without stamping (prune-by-age, "when did this
// last fire" diagnostics) read it instead of reaching into
// internals. Mutating the returned map does not affect the ledger;
// write through Stamp/Forget.
func (c *CooldownSet) Entries() map[string]time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return maps.Clone(c.last)
}

// PruneExpired evicts every stamp older than maxAge (or further in the
// future than cooldownFutureSkew) and returns the evicted count — the
// leak bound for ledgers keyed by EPHEMERAL names (pod/Job/
// CertificateRequest names with rotating suffixes): a stamp whose
// window has long passed can never suppress an action again, so holding
// it only grows the map one dead name per heal forever. Call once per
// sweep with the LONGEST cooldown the ledger serves — a shorter bound
// would drop still-binding stamps (when a keyspace mixes cooldowns, the
// widest window wins). Unlike Prune this needs no complete-sweep
// precondition: expiry is computed per entry, not voted by a keep set.
func (c *CooldownSet) PruneExpired(now time.Time, maxAge time.Duration) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	pruned, empty := pruneExpiredTimeMap(c.last, &c.idx, &c.maxAt, now, maxAge)
	if empty {
		c.last = nil
	}
	return pruned
}

// Last returns key's last-action stamp without copying the ledger —
// the single-key read for "when did this one fire" diagnostics;
// Entries() is for bulk inspection only (it copies the whole map).
func (c *CooldownSet) Last(key string) (time.Time, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	t, ok := c.last[key]
	return t, ok
}

// Len reports how many keys are currently tracked.
func (c *CooldownSet) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.last)
}

// Clear drops every tracked cooldown stamp.
func (c *CooldownSet) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.last = nil
	c.idx.clear()
	c.maxAt = time.Time{}
}

// FirstSeenLedger tracks when each key was first observed — the
// persistence window behind "condition held for >Nm" signatures.
type FirstSeenLedger struct {
	seen       map[string]time.Time
	idx        timeIndex
	maxAt      time.Time
	maxEntries int
}

// SetMaxEntries sets the entry ceiling for l (n < 0 means unlimited;
// n == 0 restores DefaultMaxEntries). If l currently holds more than
// the new limit, the oldest entries are evicted immediately.
func (l *FirstSeenLedger) SetMaxEntries(n int) {
	setTimeMapMaxEntries(&l.seen, &l.idx, &l.maxAt, &l.maxEntries, n)
}

// Observe returns key's first-seen time, stamping now on first
// observation. seen=false on the first sighting — callers treat it
// as "inside the window", so a flapping signature that resolves and
// recurs re-arms instead of instantly reading as persistent.
// If an existing stamp lies further in the future than cooldownFutureSkew
// (backward clock step or corrupt persisted stamp), Observe self-heals
// it to now and returns (now, false) so the persistence window re-arms
// cleanly instead of staying negative indefinitely.
func (l *FirstSeenLedger) Observe(key string, now time.Time) (first time.Time, seen bool) {
	if l.seen == nil {
		l.seen = map[string]time.Time{}
	}
	if t, ok := l.seen[key]; ok {
		if now.Sub(t) < -cooldownFutureSkew {
			l.seen[key] = now
			l.idx.upsert(key, now)
			updateTimeMaxAt(&l.maxAt, t, true, now, l.seen)
			return now, false
		}
		return t, true
	}
	evictTimeMapOverflow(l.seen, &l.idx, resolveMaxEntries(l.maxEntries))
	l.seen[key] = now
	l.idx.upsert(key, now)
	updateTimeMaxAt(&l.maxAt, time.Time{}, false, now, l.seen)
	return now, false
}

// Seed records first as key's first-seen when key is untracked OR
// first predates the current stamp — the persisted-annotation
// restore path: a stamp recovered off the target object must win
// the ledger's first sighting so the window keeps counting from the
// original observation instead of re-arming at the post-restart
// sweep. Seeds only ever move the stamp EARLIER (the wider window
// wins, matching the wider-of-two-clocks persisted-cooldown
// contract); a later seed never rejuvenates the window.
func (l *FirstSeenLedger) Seed(key string, first time.Time) {
	if first.IsZero() {
		return
	}
	if l.seen == nil {
		l.seen = map[string]time.Time{}
	}
	t, ok := l.seen[key]
	if !ok {
		evictTimeMapOverflow(l.seen, &l.idx, resolveMaxEntries(l.maxEntries))
		l.seen[key] = first
		l.idx.upsert(key, first)
		updateTimeMaxAt(&l.maxAt, time.Time{}, false, first, l.seen)
		return
	}
	if first.Before(t) {
		l.seen[key] = first
		l.idx.upsert(key, first)
		updateTimeMaxAt(&l.maxAt, t, true, first, l.seen)
	}
}

// Seen reports how long key has been tracked — (age, true) for a
// tracked key, (0, false) otherwise. Unlike Observe it never stamps,
// so it suits read-only checks that must not create ledger entries.
// Future-skewed stamps (now.Sub(t) < 0) clamp age to 0.
func (l *FirstSeenLedger) Seen(key string, now time.Time) (time.Duration, bool) {
	t, ok := l.seen[key]
	if !ok {
		return 0, false
	}
	delta := now.Sub(t)
	if delta < 0 {
		return 0, true
	}
	return delta, true
}

// Forget drops key's entry — the next Observe re-arms the window.
func (l *FirstSeenLedger) Forget(key string) {
	forgetTimeMapKey(&l.seen, &l.idx, &l.maxAt, key)
}

// Len reports how many keys are currently tracked.
func (l *FirstSeenLedger) Len() int {
	return len(l.seen)
}

// Clear drops every tracked first-seen entry.
func (l *FirstSeenLedger) Clear() {
	l.seen = nil
	l.idx.clear()
	l.maxAt = time.Time{}
}

// PruneExpired evicts every entry older than maxAge (or further in the
// future than cooldownFutureSkew) and returns the evicted count.
func (l *FirstSeenLedger) PruneExpired(now time.Time, maxAge time.Duration) int {
	pruned, empty := pruneExpiredTimeMap(l.seen, &l.idx, &l.maxAt, now, maxAge)
	if empty {
		l.seen = nil
	}
	return pruned
}

// Prune deletes every tracked key for which keep returns false and
// returns how many were dropped. Call once per sweep with the set of
// still-live signatures so resolved conditions re-arm; an empty keep
// set after a failed/short-circuited sweep would wipe the ledger —
// callers skip Prune on incomplete sweeps for exactly that reason
// (same contract as GaugeLedger.Prune).
func (l *FirstSeenLedger) Prune(keep func(key string) bool) int {
	return pruneTimeMap(&l.seen, &l.idx, &l.maxAt, keep)
}

// SeenSet tracks which keys have already been noted — the
// "warn/report once per key" bookkeeping modules hand-roll as
// map[string]struct{} plus a prune loop.
type SeenSet struct {
	set        map[string]struct{}
	order      fifoOrder[string]
	maxEntries int
}

// SetMaxEntries sets the entry ceiling for s (n < 0 means unlimited;
// n == 0 restores DefaultMaxEntries). If s currently holds more than
// the new limit, the oldest entries are evicted immediately.
func (s *SeenSet) SetMaxEntries(n int) {
	s.maxEntries = normalizeMaxEntries(n)
	if limit := resolveMaxEntries(s.maxEntries); limit > 0 {
		for len(s.set) > limit {
			if k, ok := s.order.popOldest(); ok {
				delete(s.set, k)
			} else {
				break
			}
		}
		if len(s.set) == 0 {
			s.set = nil
			s.order.clear()
		}
	}
}

// Add records key, reporting whether it was new — callers fire the
// once-action (warn log, IncError) only on a true return.
func (s *SeenSet) Add(key string) bool {
	if s.set == nil {
		s.set = map[string]struct{}{}
	}
	if _, ok := s.set[key]; ok {
		return false
	}
	if limit := resolveMaxEntries(s.maxEntries); limit > 0 {
		for len(s.set) >= limit {
			if k, ok := s.order.popOldest(); ok {
				delete(s.set, k)
			} else {
				break
			}
		}
	}
	s.set[key] = struct{}{}
	s.order.push(key)
	return true
}

// Has reports whether key was previously Added.
func (s *SeenSet) Has(key string) bool {
	_, ok := s.set[key]
	return ok
}

// Len reports how many keys are currently tracked.
func (s *SeenSet) Len() int {
	return len(s.set)
}

// Clear drops every tracked key.
func (s *SeenSet) Clear() {
	s.set = nil
	s.order.clear()
}

// Forget drops key — a re-added key reads as new again.
func (s *SeenSet) Forget(key string) {
	delete(s.set, key)
	s.order.remove(key)
	if len(s.set) == 0 {
		s.set = nil
		s.order.clear()
	}
}

// Prune deletes every key for which live returns false and returns
// the drop count. Call once per sweep with the set of still-existing
// objects so entries for vanished objects re-arm (the same lifecycle
// as FirstSeenLedger.Prune — skip it on incomplete sweeps, when an
// empty live set would wipe still-live keys).
func (s *SeenSet) Prune(live func(key string) bool) int {
	pruned := 0
	for k := range s.set {
		if !live(k) {
			delete(s.set, k)
			s.order.remove(k)
			pruned++
		}
	}
	if len(s.set) == 0 {
		s.set = nil
		s.order.clear()
	}
	return pruned
}

// StreakLedger counts, per key, how many consecutive sweeps the
// tracked condition held — the shared shape behind every
// absentStreak/stuck-counter map[string]int: Hit where the condition
// holds this sweep, Reset where a live re-check disproved it (stale
// snapshot — a fresh occurrence must not ride an old streak), Prune
// the keys whose object vanished so the map cannot grow on
// churn-prone names.
//
// Like the other ledgers the zero value is ready to use (lazy arm on
// first Hit/Set) and nothing locks — sweeps are single-goroutine or
// the caller serializes.
type StreakLedger struct {
	streaks    map[string]int
	order      fifoOrder[string]
	maxEntries int
}

// SetMaxEntries sets the entry ceiling for s (n < 0 means unlimited;
// n == 0 restores DefaultMaxEntries). If s currently holds more than
// the new limit, the oldest entries are evicted immediately.
func (s *StreakLedger) SetMaxEntries(n int) {
	s.maxEntries = normalizeMaxEntries(n)
	if limit := resolveMaxEntries(s.maxEntries); limit > 0 {
		for len(s.streaks) > limit {
			if k, ok := s.order.popOldest(); ok {
				delete(s.streaks, k)
			} else {
				break
			}
		}
		if len(s.streaks) == 0 {
			s.streaks = nil
			s.order.clear()
		}
	}
}

// Hit increments key's streak and returns the new count, creating
// the ledger lazily — callers compare the return against their
// threshold ("act once this reaches N") without a separate read.
func (s *StreakLedger) Hit(key string) int {
	if s.streaks == nil {
		s.streaks = map[string]int{}
	}
	if _, exists := s.streaks[key]; !exists {
		if limit := resolveMaxEntries(s.maxEntries); limit > 0 {
			for len(s.streaks) >= limit {
				if k, ok := s.order.popOldest(); ok {
					delete(s.streaks, k)
				} else {
					break
				}
			}
		}
		s.order.push(key)
	}
	s.streaks[key]++
	return s.streaks[key]
}

// Set forces key's streak to n — e.g. pinning an already-flagged
// key at its threshold so it stays acted-on instead of counting
// up forever (corednswatchdog's `streak[name] = corednsStreakMax`).
// n <= 0 drops the key outright: streaks are always >=1 once
// tracked, so a stored 0 would break Len()'s "tracked keys" count
// while Count() already reports 0 as absent.
func (s *StreakLedger) Set(key string, n int) {
	if n <= 0 {
		delete(s.streaks, key)
		s.order.remove(key)
		if len(s.streaks) == 0 {
			s.streaks = nil
			s.order.clear()
		}
		return
	}
	if s.streaks == nil {
		s.streaks = map[string]int{}
	}
	if _, exists := s.streaks[key]; !exists {
		if limit := resolveMaxEntries(s.maxEntries); limit > 0 {
			for len(s.streaks) >= limit {
				if k, ok := s.order.popOldest(); ok {
					delete(s.streaks, k)
				} else {
					break
				}
			}
		}
		s.order.push(key)
	}
	s.streaks[key] = n
}

// Count reports key's current streak — 0 for an untracked key.
func (s *StreakLedger) Count(key string) int {
	return s.streaks[key]
}

// Len reports how many keys carry a streak — the size assertion
// tests and diagnostics need that Count cannot express (Count is
// per-key; streaks are always >=1 once tracked, so Count==0 means
// absent).
func (s *StreakLedger) Len() int {
	return len(s.streaks)
}

// Reset drops key — the next Hit restarts at 1. Call where a live
// re-confirm disproved the condition (the snapshot was stale) so
// the next genuine occurrence re-arms from zero instead of
// inheriting the streak.
func (s *StreakLedger) Reset(key string) {
	delete(s.streaks, key)
	s.order.remove(key)
	if len(s.streaks) == 0 {
		s.streaks = nil
		s.order.clear()
	}
}

// Clear drops every streak — the feature-disabled/empty-config
// reset the map-literal `= map[string]int{}` sites used to express.
func (s *StreakLedger) Clear() {
	s.streaks = nil
	s.order.clear()
}

// Max returns the highest tracked streak — 0 when empty. The
// "worst offender" read for trackers that fold several owners into
// one verdict (journalwatch's Fails).
func (s *StreakLedger) Max() int {
	best := 0
	for _, n := range s.streaks {
		if n > best {
			best = n
		}
	}
	return best
}

// Prune deletes every tracked key for which keep returns false and
// returns the drop count. Call once per sweep with the set of keys
// whose object still exists so entries for vanished objects
// re-arm. The same skip-on-incomplete-sweep contract as
// FirstSeenLedger.Prune applies: the ledger cannot tell "condition
// resolved" from "object never evaluated", so on a failed or
// short-circuited sweep an empty keep set would wipe still-valid
// streaks — callers skip Prune then.
func (s *StreakLedger) Prune(keep func(key string) bool) int {
	pruned := 0
	for k := range s.streaks {
		if !keep(k) {
			delete(s.streaks, k)
			s.order.remove(k)
			pruned++
		}
	}
	if len(s.streaks) == 0 {
		s.streaks = nil
		s.order.clear()
	}
	return pruned
}
