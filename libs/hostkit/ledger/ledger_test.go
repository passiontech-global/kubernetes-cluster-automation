package ledger

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCooldownSetZeroValue(t *testing.T) {
	// A literally-constructed consumer (no setup) must work:
	// zero-value ledger reads uncooled, Forget/Prune are no-ops,
	// Entries is empty.
	var c CooldownSet
	now := time.Now()
	if c.CooledDown("k", time.Minute, now) {
		t.Fatal("zero-value CooldownSet reported a cooldown")
	}
	c.Forget("k")
	if n := c.Prune(func(string, time.Time) bool { return false }); n != 0 {
		t.Fatalf("zero-value Prune = %d, want 0", n)
	}
	if got := c.Entries(); len(got) != 0 {
		t.Fatalf("zero-value Entries = %v", got)
	}
}

func TestCooldownSetStampAndCooledDown(t *testing.T) {
	var c CooldownSet
	now := time.Now()
	c.Stamp("a", now.Add(-time.Minute))

	// Inside the window.
	if !c.CooledDown("a", 5*time.Minute, now) {
		t.Fatal("stamp 1m old read uncooled inside a 5m window")
	}
	// Past the window.
	if c.CooledDown("a", 30*time.Second, now) {
		t.Fatal("stamp 1m old read cooled inside a 30s window")
	}
	// Unstamped keys never read cooled.
	if c.CooledDown("b", time.Hour, now) {
		t.Fatal("unstamped key reported a cooldown")
	}
}

func TestCooldownSetForget(t *testing.T) {
	var c CooldownSet
	now := time.Now()
	c.Stamp("a", now)
	c.Forget("a")
	if c.CooledDown("a", time.Hour, now) {
		t.Fatal("Forget did not drop the stamp")
	}
	// Forgetting an untracked key is a no-op, not a panic.
	c.Forget("never-stamped")
}

func TestCooldownSetPrune(t *testing.T) {
	var c CooldownSet
	now := time.Now()
	c.Stamp("live", now)
	c.Stamp("stale", now.Add(-time.Hour))

	// Age-based retention through the keep callback's stamp argument:
	// keep whatever fired within the last 30m.
	n := c.Prune(func(_ string, last time.Time) bool {
		return now.Sub(last) < 30*time.Minute
	})
	if n != 1 {
		t.Fatalf("Prune = %d, want 1", n)
	}
	if c.CooledDown("stale", 24*time.Hour, now) {
		t.Fatal("pruned key still tracked")
	}
	if !c.CooledDown("live", time.Minute, now) {
		t.Fatal("kept key lost its stamp")
	}
}

func TestCooldownSetEntries(t *testing.T) {
	var c CooldownSet
	t1 := time.Now().Add(-time.Minute)
	t2 := time.Now()
	c.Stamp("a", t1)
	c.Stamp("b", t2)

	got := c.Entries()
	if len(got) != 2 || !got["a"].Equal(t1) || !got["b"].Equal(t2) {
		t.Fatalf("Entries = %v", got)
	}
	// The copy is read-only: mutating it must not corrupt the ledger.
	got["a"] = time.Now().Add(time.Hour)
	delete(got, "b")
	if !c.CooledDown("a", 5*time.Minute, time.Now()) {
		t.Fatal("Entries mutation reached into the ledger")
	}
	if _, ok := c.Entries()["b"]; !ok {
		t.Fatal("Entries delete removed a ledger entry")
	}
}

// Seed only ever moves a first-seen stamp EARLIER: it restores a
// persisted window into an empty ledger and wins against a fresher
// in-RAM stamp, but a later seed must never rejuvenate the window.
func TestFirstSeenLedgerSeed(t *testing.T) {
	now := time.Now()
	older := now.Add(-time.Hour)
	later := now.Add(-time.Minute)

	var l FirstSeenLedger
	l.Seed("k", older)
	if got, _ := l.Observe("k", now); !got.Equal(older) {
		t.Fatalf("Seed then Observe = %v, want %v", got, older)
	}

	// A fresher seed does not overwrite an older stamp.
	l.Seed("k", later)
	if got, _ := l.Observe("k", now); !got.Equal(older) {
		t.Fatalf("Seed(later) overwrote the older stamp: %v", got)
	}

	// An older seed DOES overwrite a fresher stamp — the restore
	// path after Observe already stamped now this sweep.
	l.Seed("k2", now)
	l.Seed("k2", older)
	if got, _ := l.Observe("k2", now); !got.Equal(older) {
		t.Fatalf("Seed(older) did not move the stamp back: %v", got)
	}
}

// PruneExpired is the leak bound for ephemeral-key ledgers: stamps
// past the retention bound are evicted, live ones are kept, and the
// zero-value ledger is a safe no-op.
func TestCooldownSetPruneExpired(t *testing.T) {
	var c CooldownSet
	now := time.Now()
	c.Stamp("live", now.Add(-time.Minute))
	c.Stamp("dead-pod-abc12", now.Add(-time.Hour))
	c.Stamp("dead-pod-def34", now.Add(-2*time.Hour))

	if n := c.PruneExpired(now, 30*time.Minute); n != 2 {
		t.Fatalf("PruneExpired = %d, want 2", n)
	}
	if !c.CooledDown("live", 5*time.Minute, now) {
		t.Fatal("live stamp was evicted")
	}
	if _, ok := c.Last("dead-pod-abc12"); ok {
		t.Fatal("expired stamp survived PruneExpired")
	}
	// A zero-value ledger must not panic.
	var empty CooldownSet
	if n := empty.PruneExpired(now, time.Minute); n != 0 {
		t.Fatalf("zero-value PruneExpired = %d, want 0", n)
	}
}

// Last is the single-key read for "when did this one fire": it
// reports the exact stamp without copying the ledger, ok=false on an
// unstamped key (and on the zero-value ledger), and it must observe
// Forget — the delivered-delete diagnostics read the stamp
// before/after a heal through it.
func TestCooldownSetLast(t *testing.T) {
	var c CooldownSet
	now := time.Now()

	if _, ok := c.Last("k"); ok {
		t.Fatal("zero-value Last reported a stamp")
	}
	stamp := now.Add(-time.Minute)
	c.Stamp("k", stamp)
	got, ok := c.Last("k")
	if !ok || !got.Equal(stamp) {
		t.Fatalf("Last = (%v,%v), want (%v,true)", got, ok, stamp)
	}
	// Entries copies; Last must keep reading the live map — stamping
	// another key must not disturb k's read.
	c.Stamp("other", now)
	if got, ok = c.Last("k"); !ok || !got.Equal(stamp) {
		t.Fatalf("Last after second stamp = (%v,%v), want (%v,true)",
			got, ok, stamp)
	}
	c.Forget("k")
	if _, ok = c.Last("k"); ok {
		t.Fatal("Last still reports a forgotten stamp")
	}
}

func TestFirstSeenLedgerObserveAndSeenForgetPrune(t *testing.T) {
	t0 := time.Unix(1000, 0)
	l := &FirstSeenLedger{}
	if _, seen := l.Observe("k", t0); seen {
		t.Fatal("first observe reported seen")
	}
	first, seen := l.Observe("k", t0.Add(30*time.Second))
	if !seen || !first.Equal(t0) {
		t.Fatalf("repeat observe got (%v, %v), want (%v, true)", first, seen, t0)
	}
	age, ok := l.Seen("k", t0.Add(time.Minute))
	if !ok || age != time.Minute {
		t.Fatalf("Seen got (%v, %v), want (1m, true)", age, ok)
	}
	if _, ok := l.Seen("absent", t0); ok {
		t.Fatalf("untracked key reported tracked: ok=%v", ok)
	}
	l.Forget("k")
	if _, ok := l.Seen("k", t0); ok {
		t.Fatal("forgotten key still tracked")
	}
	if _, seen := l.Observe("k", t0.Add(2*time.Minute)); seen {
		t.Fatal("forgotten key did not re-arm")
	}
	l.Seed("a", t0)
	l.Seed("b", t0)
	dropped := l.Prune(func(key string) bool { return key == "a" })
	if dropped != 2 {
		t.Fatalf("Prune dropped %d, want 2 (a kept; b and re-armed k dropped)", dropped)
	}
	if _, ok := l.Seen("a", t0); !ok {
		t.Fatal("kept key pruned")
	}
	if _, ok := l.Seen("b", t0); ok {
		t.Fatal("dropped key retained")
	}
}

func TestSeenSetAddOnce(t *testing.T) {
	var s SeenSet
	if !s.Add("a") {
		t.Fatal("first Add should report new")
	}
	if s.Add("a") {
		t.Fatal("second Add of the same key should not report new")
	}
	if !s.Has("a") {
		t.Fatal("Has should see the added key")
	}
	if s.Has("b") {
		t.Fatal("Has should not see an unknown key")
	}
}

func TestSeenSetPrune(t *testing.T) {
	var s SeenSet
	s.Add("a")
	s.Add("b")
	s.Add("c")
	if n := s.Prune(func(k string) bool { return k != "b" }); n != 1 {
		t.Fatalf("Prune dropped %d keys, want 1", n)
	}
	if s.Has("b") || !s.Has("a") || !s.Has("c") {
		t.Fatal("Prune kept the wrong keys")
	}
	// A re-added pruned key reads as new again (re-arms the once-action).
	if !s.Add("b") {
		t.Fatal("re-Add of a pruned key should report new")
	}
}

func TestSeenSetForget(t *testing.T) {
	s := &SeenSet{}
	s.Add("a")
	s.Forget("a")
	if s.Has("a") {
		t.Fatal("forgotten key still present")
	}
	if !s.Add("a") {
		t.Fatal("forgotten key did not re-arm")
	}
	s.Forget("never-added") // no-op on untracked key
	if !s.Has("a") {
		t.Fatal("Forget on an untracked key disturbed a live entry")
	}
}

func TestStreakLedgerHitIncrements(t *testing.T) {
	var s StreakLedger // zero value — lazy arm on first Hit
	if n := s.Hit("a"); n != 1 {
		t.Fatalf("first Hit = %d, want 1", n)
	}
	if n := s.Hit("a"); n != 2 {
		t.Fatalf("second Hit = %d, want 2", n)
	}
	if n := s.Hit("b"); n != 1 {
		t.Fatalf("Hit on a second key = %d, want 1", n)
	}
	if s.Count("a") != 2 {
		t.Fatalf("Count(a) = %d, want 2", s.Count("a"))
	}
}

func TestStreakLedgerCountUntracked(t *testing.T) {
	var s StreakLedger
	if s.Count("missing") != 0 {
		t.Fatal("untracked key should count 0")
	}
}

func TestStreakLedgerResetReArms(t *testing.T) {
	var s StreakLedger
	s.Hit("a")
	s.Hit("a")
	s.Reset("a")
	if s.Count("a") != 0 {
		t.Fatal("Reset key should count 0")
	}
	if n := s.Hit("a"); n != 1 {
		t.Fatalf("Hit after Reset = %d, want 1 — streak re-arms", n)
	}
	// Reset on an untracked key is a no-op.
	s.Reset("never-seen")
}

func TestStreakLedgerSetForces(t *testing.T) {
	var s StreakLedger // Set also lazy-arms
	s.Set("a", 5)
	if s.Count("a") != 5 {
		t.Fatalf("Count after Set = %d, want 5", s.Count("a"))
	}
	if n := s.Hit("a"); n != 6 {
		t.Fatalf("Hit after Set = %d, want 6", n)
	}
	s.Set("b", 0)
	if s.Count("b") != 0 {
		t.Fatal("Set to 0 should count 0")
	}
	// Set(key, <=0) must DROP the key, not store a 0 — Len counts
	// tracked keys and a stored 0 would over-report them.
	if s.Len() != 1 {
		t.Fatalf("Len after Set(b,0) = %d, want 1 (b dropped)", s.Len())
	}
	s.Set("a", -3)
	if s.Len() != 0 || s.Count("a") != 0 {
		t.Fatal("Set to a negative count should drop the key")
	}
}

func TestStreakLedgerPrune(t *testing.T) {
	var s StreakLedger
	s.Hit("a")
	s.Hit("b")
	s.Hit("c")
	if n := s.Prune(func(k string) bool { return k != "b" }); n != 1 {
		t.Fatalf("Prune dropped %d keys, want 1", n)
	}
	if s.Count("b") != 0 || s.Count("a") != 1 || s.Count("c") != 1 {
		t.Fatal("Prune kept the wrong keys")
	}
	// A pruned key re-arms from zero on its next Hit.
	if n := s.Hit("b"); n != 1 {
		t.Fatalf("Hit on a pruned key = %d, want 1", n)
	}
}

// TestCooldownSetConcurrentAccess pins the ledger's locking contract:
// a CooldownSet shared across a worker pool must be safe — run under
// -race this fails on any unsynchronized map access.
func TestCooldownSetConcurrentAccess(t *testing.T) {
	var c CooldownSet
	now := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		key := fmt.Sprintf("heal/%d", i)
		wg.Add(4)
		go func() { defer wg.Done(); c.Stamp(key, now) }()
		go func() { defer wg.Done(); c.CooledDown(key, time.Minute, now) }()
		go func() { defer wg.Done(); _ = c.Entries() }()
		go func() { defer wg.Done(); c.PruneExpired(now, time.Minute) }()
	}
	wg.Wait()
	if got := len(c.Entries()); got == 0 {
		t.Fatal("concurrent stamps left the ledger empty")
	}
}

func TestStreakLedgerClearAndMax(t *testing.T) {
	var s StreakLedger
	if got := s.Max(); got != 0 {
		t.Fatalf("empty Max() = %d, want 0", got)
	}
	s.Hit("a")
	s.Hit("b")
	s.Hit("b")
	s.Hit("b")
	s.Hit("c")
	s.Hit("c")
	if got := s.Max(); got != 3 {
		t.Fatalf("Max() = %d, want 3", got)
	}
	s.Clear()
	if s.Len() != 0 || s.Max() != 0 || s.Count("b") != 0 {
		t.Fatalf("after Clear: len=%d max=%d count(b)=%d, want all 0", s.Len(), s.Max(), s.Count("b"))
	}
	// Re-arming after Clear works.
	if n := s.Hit("b"); n != 1 {
		t.Fatalf("Hit after Clear = %d, want 1", n)
	}
}

func TestCooldownSetSmallFutureSkewStaysCooled(t *testing.T) {
	var c CooldownSet
	now := time.Unix(1_700_000_000, 0)  // wall-clock only, no monotonic reading
	future := now.Add(30 * time.Second) // <= cooldownFutureSkew (1m)
	c.Stamp("k", future)

	if !c.CooledDown("k", 5*time.Minute, now) {
		t.Fatal("small future skew should remain cooled")
	}
	// Small skew stays on the RLock path without mutating the stored stamp.
	if got, ok := c.Last("k"); !ok || !got.Equal(future) {
		t.Fatalf("Last = (%v, %v), want (%v, true)", got, ok, future)
	}
	// PruneExpired must retain entries within cooldownFutureSkew.
	if pruned := c.PruneExpired(now, 30*time.Minute); pruned != 0 {
		t.Fatalf("PruneExpired evicted small-skew entry (%d)", pruned)
	}
	// Once now advances past stamp + cooldown, cooldown expires normally.
	if c.CooledDown("k", 5*time.Minute, future.Add(5*time.Minute)) {
		t.Fatal("cooldown did not expire once now passed stamp+cooldown")
	}
}

func TestCooldownSetBackwardStepHeals(t *testing.T) {
	var c CooldownSet
	now := time.Unix(1_700_000_000, 0)
	future := now.Add(5 * time.Hour) // > cooldownFutureSkew (1m)
	c.Stamp("k", future)

	// Non-positive cooldown always returns false even with future skew,
	// without healing or mutating.
	if c.CooledDown("k", 0, now) {
		t.Fatal("zero cooldown should return false")
	}
	if c.CooledDown("k", -time.Minute, now) {
		t.Fatal("negative cooldown should return false")
	}

	// Backward step beyond cooldownFutureSkew returns true (closed for one
	// window) and heals Last(k) to now.
	if !c.CooledDown("k", 5*time.Minute, now) {
		t.Fatal("backward step should return true while self-healing")
	}
	if got, ok := c.Last("k"); !ok || !got.Equal(now) {
		t.Fatalf("Last after heal = (%v, %v), want (%v, true)", got, ok, now)
	}
	// After one cooldown window from healed now, cooldown expires (no 5h lockup).
	if c.CooledDown("k", 5*time.Minute, now.Add(6*time.Minute)) {
		t.Fatal("healed stamp still blocked after 6m (>5m cooldown)")
	}
}

func TestCooldownSetPruneExpiredEvictsFutureSkew(t *testing.T) {
	var c CooldownSet
	now := time.Unix(1_700_000_000, 0)
	c.Stamp("skew-5h", now.Add(5*time.Hour))
	c.Stamp("skew-30s", now.Add(30*time.Second))
	c.Stamp("live", now.Add(-time.Minute))

	if n := c.PruneExpired(now, 30*time.Minute); n != 1 {
		t.Fatalf("PruneExpired = %d, want 1 (5h future skew)", n)
	}
	if _, ok := c.Last("skew-5h"); ok {
		t.Fatal("5h future-skewed entry survived PruneExpired")
	}
	if _, ok := c.Last("skew-30s"); !ok {
		t.Fatal("30s small-skew entry was evicted")
	}
	if _, ok := c.Last("live"); !ok {
		t.Fatal("live entry was evicted")
	}
}

func TestCooldownSetBackwardStepConcurrentRace(t *testing.T) {
	var c CooldownSet
	now := time.Unix(1_700_000_000, 0)
	c.Stamp("skew", now.Add(5*time.Hour))

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range 200 {
				_ = c.CooledDown("skew", 5*time.Minute, now)
				if i%10 == 0 {
					c.Stamp("skew", now.Add(time.Duration(g+2)*time.Minute))
				}
				if i%25 == 0 {
					_ = c.PruneExpired(now, 30*time.Minute)
				}
				if i%40 == 0 {
					c.Forget("skew")
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestFirstSeenLedgerSeedZeroIgnored(t *testing.T) {
	var l FirstSeenLedger
	l.Seed("missing", time.Time{})
	if l.seen != nil {
		t.Fatalf("Seed with zero time allocated map: %v", l.seen)
	}
	if _, ok := l.Seen("missing", time.Now()); ok {
		t.Fatal("Seed with zero time tracked missing key")
	}

	valid := time.Unix(1_700_000_000, 0)
	l.Seed("existing", valid)
	l.Seed("existing", time.Time{})
	got, seen := l.Observe("existing", valid.Add(time.Minute))
	if !seen || !got.Equal(valid) {
		t.Fatalf("Seed with zero time overwrote valid stamp: (%v, %v)", got, seen)
	}
}

func TestLedgersReclaimEmptyMaps(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	// CooldownSet: Forget, Prune, PruneExpired.
	var c CooldownSet
	c.Stamp("a", now)
	c.Forget("a")
	if c.last != nil {
		t.Fatalf("CooldownSet.Forget left non-nil empty map: %v", c.last)
	}
	c.Stamp("b", now)
	if n := c.Prune(func(string, time.Time) bool { return false }); n != 1 || c.last != nil {
		t.Fatalf("CooldownSet.Prune n=%d map=%v, want 1/nil", n, c.last)
	}
	c.Stamp("c", now.Add(-time.Hour))
	if n := c.PruneExpired(now, time.Minute); n != 1 || c.last != nil {
		t.Fatalf("CooldownSet.PruneExpired n=%d map=%v, want 1/nil", n, c.last)
	}
	c.Stamp("d", now)
	if !c.CooledDown("d", time.Minute, now) {
		t.Fatal("CooldownSet failed to re-arm after map reclamation")
	}

	// FirstSeenLedger: Forget, Prune.
	var f FirstSeenLedger
	f.Observe("a", now)
	f.Forget("a")
	if f.seen != nil {
		t.Fatalf("FirstSeenLedger.Forget left non-nil empty map: %v", f.seen)
	}
	f.Seed("b", now)
	if n := f.Prune(func(string) bool { return false }); n != 1 || f.seen != nil {
		t.Fatalf("FirstSeenLedger.Prune n=%d map=%v, want 1/nil", n, f.seen)
	}
	if _, seen := f.Observe("c", now); seen {
		t.Fatal("FirstSeenLedger failed to re-arm after map reclamation")
	}

	// SeenSet: Forget, Prune.
	var s SeenSet
	s.Add("a")
	s.Forget("a")
	if s.set != nil {
		t.Fatalf("SeenSet.Forget left non-nil empty map: %v", s.set)
	}
	s.Add("b")
	if n := s.Prune(func(string) bool { return false }); n != 1 || s.set != nil {
		t.Fatalf("SeenSet.Prune n=%d map=%v, want 1/nil", n, s.set)
	}
	if !s.Add("c") {
		t.Fatal("SeenSet failed to re-arm after map reclamation")
	}

	// StreakLedger: Reset, Set(<=0), Prune.
	var st StreakLedger
	st.Hit("a")
	st.Reset("a")
	if st.streaks != nil {
		t.Fatalf("StreakLedger.Reset left non-nil empty map: %v", st.streaks)
	}
	st.Set("b", 2)
	st.Set("b", 0)
	if st.streaks != nil {
		t.Fatalf("StreakLedger.Set(0) left non-nil empty map: %v", st.streaks)
	}
	st.Hit("c")
	if n := st.Prune(func(string) bool { return false }); n != 1 || st.streaks != nil {
		t.Fatalf("StreakLedger.Prune n=%d map=%v, want 1/nil", n, st.streaks)
	}
	if n := st.Hit("d"); n != 1 {
		t.Fatalf("StreakLedger failed to re-arm after map reclamation: Hit=%d", n)
	}
}

func TestCooldownSetLenAndClear(t *testing.T) {
	var c CooldownSet
	if got := c.Len(); got != 0 {
		t.Fatalf("empty CooldownSet.Len() = %d, want 0", got)
	}
	now := time.Unix(1_700_000_000, 0)
	c.Stamp("a", now)
	c.Stamp("b", now)
	if got := c.Len(); got != 2 {
		t.Fatalf("CooldownSet.Len() after 2 stamps = %d, want 2", got)
	}
	c.Forget("a")
	if got := c.Len(); got != 1 {
		t.Fatalf("CooldownSet.Len() after Forget = %d, want 1", got)
	}
	c.Clear()
	if got := c.Len(); got != 0 {
		t.Fatalf("CooldownSet.Len() after Clear = %d, want 0", got)
	}
	if c.CooledDown("b", time.Minute, now) {
		t.Fatal("CooldownSet.CooledDown(b) = true after Clear, want false")
	}
	c.Stamp("c", now)
	if got := c.Len(); got != 1 || !c.CooledDown("c", time.Minute, now) {
		t.Fatalf("CooldownSet failed to re-arm after Clear: len=%d cooled=%v", got, c.CooledDown("c", time.Minute, now))
	}
}

func TestTimeIndexStripsMonotonicClockForHeapOrder(t *testing.T) {
	tMono := time.Now()
	tWallEarlier := tMono.Round(0).Add(-5 * time.Second)
	tWallLater := tMono.Round(0).Add(5 * time.Second)

	var h timeIndex
	h.upsert("mono", tMono)
	h.upsert("wall-later", tWallLater)
	h.upsert("wall-earlier", tWallEarlier)

	for _, n := range h.nodes {
		if n.at.Round(0) != n.at {
			t.Fatalf("timeIndex stored monotonic reading on %q: %v", n.key, n.at)
		}
		// Ensure Go's monotonic-reading bit is actually absent by comparing against wall-only copy.
		if fmt.Sprint(n.at) != fmt.Sprint(n.at.Round(0)) {
			t.Fatalf("node %q kept monotonic suffix: %q", n.key, fmt.Sprint(n.at))
		}
	}
	for i := 1; i < len(h.nodes); i++ {
		if h.less(i, (i-1)/2) {
			t.Fatalf("heap invariant violated at %d", i)
		}
	}

	var got []string
	for {
		k, _, ok := h.popOldest()
		if !ok {
			break
		}
		got = append(got, k)
	}
	want := []string{"wall-earlier", "mono", "wall-later"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("popOldest order = %v, want %v", got, want)
	}
}

func TestTimedSeenSetMaxAtWatermarkTracksAndResets(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0).UTC()
	var s TimedSeenSet
	s.SetMaxEntries(3)
	s.SetTTL(10 * time.Minute)

	s.Add("a", t0)
	s.Add("b", t0.Add(time.Minute))
	s.Add("future", t0.Add(5*time.Minute))
	if !s.maxAt.Equal(t0.Add(5 * time.Minute)) {
		t.Fatalf("maxAt = %v, want t0+5m", s.maxAt)
	}
	// Inserting at t0+2m sees maxAt = t0+5m (> 1m skew), evicts "future",
	// and recomputes maxAt to t0+2m without touching "a" or "b".
	s.Add("c", t0.Add(2*time.Minute))
	if s.Has("future") {
		t.Fatal("future-skewed entry should have been evicted")
	}
	if !s.Has("a") || !s.Has("b") || !s.Has("c") {
		t.Fatal("non-skewed entries should remain")
	}
	if !s.maxAt.Equal(t0.Add(2 * time.Minute)) {
		t.Fatalf("recomputed maxAt = %v, want t0+2m", s.maxAt)
	}
	s.Clear()
	if !s.maxAt.IsZero() {
		t.Fatalf("maxAt after Clear = %v, want zero", s.maxAt)
	}
}

func TestLedgerRecomputesMaxAtOnForgetAndPrune(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0).UTC()
	var c CooldownSet
	c.Stamp("old", t0)
	c.Stamp("mid", t0.Add(time.Minute))
	c.Stamp("future", t0.Add(10*time.Hour))

	c.Forget("future")
	if !c.maxAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("CooldownSet.maxAt after Forget(future) = %v, want t0+1m", c.maxAt)
	}
	c.Stamp("future2", t0.Add(5*time.Hour))
	c.Prune(func(k string, _ time.Time) bool { return k != "future2" })
	if !c.maxAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("CooldownSet.maxAt after Prune(future2) = %v, want t0+1m", c.maxAt)
	}

	var l FirstSeenLedger
	l.Observe("old", t0)
	l.Observe("future", t0.Add(10*time.Hour))
	l.Prune(func(k string) bool { return k != "future" })
	if !l.maxAt.Equal(t0) {
		t.Fatalf("FirstSeenLedger.maxAt after Prune(future) = %v, want t0", l.maxAt)
	}
}

func TestTimedSeenSetNormalizesMonotonicClockAndRecoversFromBackwardStep(t *testing.T) {
	var s TimedSeenSet
	s.SetMaxEntries(4)
	s.SetTTL(10 * time.Minute)

	// time.Now() carries a monotonic reading; TimedSeenSet must strip it
	// consistently across s.seen, s.idx, s.maxAt, and s.lastPrune so wall-clock
	// comparisons never diverge from monotonic comparisons after an NTP step.
	monoNow := time.Now()
	if !strings.Contains(monoNow.String(), " m=") {
		t.Fatalf("expected time.Now() to carry monotonic reading, got %q", monoNow.String())
	}

	for i := range 4 {
		k := fmt.Sprintf("k-%d", i)
		if !s.AddWithPrune(k, monoNow.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("expected %s to be new", k)
		}
		stored, ok := s.At(k)
		if !ok {
			t.Fatalf("missing %s after AddWithPrune", k)
		}
		if strings.Contains(stored.String(), " m=") {
			t.Fatalf("s.At(%s) retained monotonic reading: %q", k, stored.String())
		}
	}
	if strings.Contains(s.maxAt.String(), " m=") {
		t.Fatalf("s.maxAt retained monotonic reading: %q", s.maxAt.String())
	}
	if strings.Contains(s.lastPrune.String(), " m=") {
		t.Fatalf("s.lastPrune retained monotonic reading: %q", s.lastPrune.String())
	}

	// Simulate an NTP backward wall-clock jump > cooldownFutureSkew (1m):
	// saturated Add must evict future-skewed entries and recompute maxAt to
	// steppedNow so subsequent saturated inserts do not repeat O(N) scans.
	steppedNow := monoNow.Add(-5 * time.Minute)
	if !s.Add("after-step", steppedNow) {
		t.Fatal("expected after-step to be new")
	}
	if s.HasFresh("k-0", steppedNow, 10*time.Minute) {
		t.Fatal("expected future-skewed k-0 not to be fresh after backward step")
	}
	if s.Has("k-0") || s.Has("k-1") || s.Has("k-2") || s.Has("k-3") {
		t.Fatalf("expected future-skewed entries to be evicted on backward step, Len=%d", s.Len())
	}
	if !s.maxAt.Equal(steppedNow.Round(0)) {
		t.Fatalf("s.maxAt = %v, want %v", s.maxAt, steppedNow.Round(0))
	}
	if s.Len() != 1 || !s.Has("after-step") {
		t.Fatalf("expected only after-step to remain, Len=%d", s.Len())
	}

	// Verify AddWithPrune and PruneExpired also self-heal maxAt on backward step.
	for i := range 4 {
		s.AddWithPrune(fmt.Sprintf("m-%d", i), monoNow.Add(time.Duration(i)*time.Second))
	}
	pruned := s.PruneExpired(steppedNow, 10*time.Minute)
	if pruned != 4 {
		t.Fatalf("PruneExpired = %d, want 4 future-skewed entries", pruned)
	}
	if !s.maxAt.IsZero() || s.Len() != 0 {
		t.Fatalf("expected empty set and zero maxAt after PruneExpired, Len=%d maxAt=%v", s.Len(), s.maxAt)
	}
}

func TestTimedSeenSetBackwardOverwriteRecomputesMaxAt(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0).UTC()
	var s TimedSeenSet
	s.SetTTL(10 * time.Minute)

	// Single-key backward overwrite must drop s.maxAt down to steppedNow.
	s.Add("a", t0)
	stepped := t0.Add(-5 * time.Minute)
	if !s.Add("a", stepped) {
		t.Fatal("expected backward-step overwrite of 'a' to report new")
	}
	if !s.maxAt.Equal(stepped) {
		t.Fatalf("single-key backward overwrite maxAt = %v, want %v", s.maxAt, stepped)
	}

	// Multi-key backward overwrite of the maxAt holder must recompute maxAt
	// to the highest remaining entry rather than leaving the old t0.
	s.Clear()
	tMid := t0.Add(-30 * time.Second)
	s.Add("b", tMid)
	s.Add("a", t0)
	if !s.maxAt.Equal(t0) {
		t.Fatalf("maxAt = %v, want %v", s.maxAt, t0)
	}
	if !s.Add("a", stepped) {
		t.Fatal("expected backward-step overwrite of 'a' to report new")
	}
	if !s.maxAt.Equal(tMid) {
		t.Fatalf("multi-key backward overwrite maxAt = %v, want %v", s.maxAt, tMid)
	}
}

func TestCooldownAndFirstSeenPruneExpiredHeapWatermarkAndStaleEntries(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0).UTC()

	t.Run("cooldown_heap_pop_watermark_and_stale_entries", func(t *testing.T) {
		var c CooldownSet
		c.Stamp("a", t0)
		c.Stamp("b", t0.Add(30*time.Second))
		c.Stamp("c", t0.Add(2*time.Minute))
		if !c.maxAt.Equal(t0.Add(2 * time.Minute)) {
			t.Fatalf("maxAt = %v, want t0+2m", c.maxAt)
		}

		// Backward overwrite of maxAt holder tightens maxAt monotonically to next max.
		c.Stamp("c", t0.Add(45*time.Second))
		if !c.maxAt.Equal(t0.Add(45 * time.Second)) {
			t.Fatalf("maxAt after backward overwrite = %v, want t0+45s", c.maxAt)
		}

		// Inject a stale orphan heap entry and a mismatched heap timestamp to verify
		// PruneExpired discards/resyncs stale heap entries without counting false evictions.
		c.idx.upsert("orphan-stale", t0.Add(-10*time.Hour))
		c.idx.upsert("b", t0.Add(-10*time.Hour))

		if pruned := c.PruneExpired(t0.Add(90*time.Second), time.Minute); pruned != 1 {
			t.Fatalf("PruneExpired = %d, want 1 (only 'a')", pruned)
		}
		if c.Len() != 2 {
			t.Fatalf("Len = %d, want 2", c.Len())
		}
		if _, ok := c.Last("a"); ok {
			t.Fatal("expected 'a' to be pruned")
		}
		if _, ok := c.Last("b"); !ok {
			t.Fatal("expected 'b' to remain after heap timestamp resync")
		}
		if _, ok := c.Last("c"); !ok {
			t.Fatal("expected 'c' to remain")
		}

		// Future-skewed entry triggers watermark scan and recomputes maxAt.
		c.Stamp("future", t0.Add(10*time.Minute))
		if !c.maxAt.Equal(t0.Add(10 * time.Minute)) {
			t.Fatalf("maxAt = %v, want t0+10m", c.maxAt)
		}
		if pruned := c.PruneExpired(t0.Add(90*time.Second), time.Minute); pruned != 1 {
			t.Fatalf("PruneExpired(future) = %d, want 1", pruned)
		}
		if !c.maxAt.Equal(t0.Add(45 * time.Second)) {
			t.Fatalf("recomputed maxAt = %v, want t0+45s", c.maxAt)
		}

		// Advancing past remaining entries empties map and resets maxAt.
		if pruned := c.PruneExpired(t0.Add(5*time.Minute), time.Minute); pruned != 2 {
			t.Fatalf("PruneExpired(drain) = %d, want 2", pruned)
		}
		if c.Len() != 0 || c.last != nil || !c.maxAt.IsZero() {
			t.Fatalf("expected empty CooldownSet and zero maxAt, len=%d map=%v maxAt=%v", c.Len(), c.last, c.maxAt)
		}
	})

	t.Run("first_seen_heap_pop_watermark_and_stale_entries", func(t *testing.T) {
		var l FirstSeenLedger
		l.Observe("a", t0)
		l.Observe("b", t0.Add(30*time.Second))
		l.Seed("c", t0.Add(5*time.Minute))
		if !l.maxAt.Equal(t0.Add(5 * time.Minute)) {
			t.Fatalf("maxAt = %v, want t0+5m", l.maxAt)
		}
		// Earlier Seed on maxAt holder tightens maxAt.
		l.Seed("c", t0.Add(40*time.Second))
		if !l.maxAt.Equal(t0.Add(40 * time.Second)) {
			t.Fatalf("maxAt after earlier Seed = %v, want t0+40s", l.maxAt)
		}

		l.idx.upsert("orphan-stale", t0.Add(-10*time.Hour))
		l.idx.upsert("b", t0.Add(-10*time.Hour))

		if pruned := l.PruneExpired(t0.Add(90*time.Second), time.Minute); pruned != 1 {
			t.Fatalf("PruneExpired = %d, want 1 (only 'a')", pruned)
		}
		if l.Len() != 2 {
			t.Fatalf("Len = %d, want 2", l.Len())
		}
		if _, ok := l.Seen("b", t0.Add(90*time.Second)); !ok {
			t.Fatal("expected 'b' to remain")
		}

		// Observe self-heal on future-skewed entry updates watermark monotonically.
		l.Seed("future", t0.Add(10*time.Minute))
		if !l.maxAt.Equal(t0.Add(10 * time.Minute)) {
			t.Fatalf("maxAt = %v, want t0+10m", l.maxAt)
		}
		if pruned := l.PruneExpired(t0.Add(90*time.Second), time.Minute); pruned != 1 {
			t.Fatalf("PruneExpired(future) = %d, want 1", pruned)
		}
		if !l.maxAt.Equal(t0.Add(40 * time.Second)) {
			t.Fatalf("recomputed maxAt = %v, want t0+40s", l.maxAt)
		}

		if pruned := l.PruneExpired(t0.Add(5*time.Minute), time.Minute); pruned != 2 {
			t.Fatalf("PruneExpired(drain) = %d, want 2", pruned)
		}
		if l.Len() != 0 || l.seen != nil || !l.maxAt.IsZero() {
			t.Fatalf("expected empty FirstSeenLedger and zero maxAt, len=%d map=%v maxAt=%v", l.Len(), l.seen, l.maxAt)
		}
	})
}

func TestFIFOOrderRingWraparoundAndShrink(t *testing.T) {
	var f fifoOrder[int]
	// Duplicate pushes are ignored; wrap-around after middle removes never overwrites live slots.
	for i := range 8 {
		f.push(i)
		f.push(i) // idempotent
	}
	f.remove(3)
	f.remove(5)
	f.push(8)
	f.push(9)

	// Remaining keys in strict FIFO insertion order: 0, 1, 2, 4, 6, 7, 8, 9.
	want := []int{0, 1, 2, 4, 6, 7, 8, 9}
	for _, w := range want {
		got, ok := f.popOldest()
		if !ok || got != w {
			t.Fatalf("popOldest() = (%d, %v), want (%d, true)", got, ok, w)
		}
	}
	if got, ok := f.popOldest(); ok || got != 0 {
		t.Fatalf("expected empty popOldest, got (%d, %v)", got, ok)
	}
	if f.ring != nil || f.pos != nil || f.count != 0 || f.used != 0 {
		t.Fatalf("expected zeroed ring after drain, got ring=%v pos=%v count=%d used=%d", f.ring, f.pos, f.count, f.used)
	}

	// Grow beyond initial capacity, then remove most entries -> triggers shrink compaction.
	for i := range 64 {
		f.push(i)
	}
	for i := range 60 {
		f.remove(i)
	}
	if len(f.ring) > 16 {
		t.Fatalf("expected ring to shrink after mass removal, len=%d", len(f.ring))
	}
	for i := 60; i < 64; i++ {
		got, ok := f.popOldest()
		if !ok || got != i {
			t.Fatalf("post-shrink popOldest() = (%d, %v), want (%d, true)", got, ok, i)
		}
	}
}
