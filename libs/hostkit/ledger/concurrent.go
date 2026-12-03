package ledger

import (
	"sync"
	"time"
)

// TimedSeenSet is a concurrency-safe timestamped SeenSet that tracks
// when each key was observed, supporting PruneExpired, optional TTL
// expiration via SetTTL, and bounded growth via DefaultMaxEntries /
// SetMaxEntries (evicting expired entries before oldest entries).
type TimedSeenSet struct {
	mu         sync.RWMutex
	seen       map[string]time.Time
	idx        timeIndex
	maxAt      time.Time
	lastPrune  time.Time
	maxEntries int
	ttl        time.Duration
}

// SetMaxEntries sets the entry ceiling for s (n < 0 means unlimited;
// n == 0 restores DefaultMaxEntries). If s currently holds more than
// the new limit, the oldest entries are evicted immediately.
func (s *TimedSeenSet) SetMaxEntries(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxEntries = normalizeMaxEntries(n)
	if limit := resolveMaxEntries(s.maxEntries); limit > 0 {
		for len(s.seen) > limit {
			if k, _, ok := s.idx.popOldest(); ok {
				delete(s.seen, k)
			} else {
				break
			}
		}
		if len(s.seen) == 0 {
			s.seen = nil
			s.idx.clear()
			s.maxAt = time.Time{}
		}
	}
}

// SetTTL configures an optional default expiry window for Add and
// capacity eviction (<= 0 disables automatic TTL eviction during Add,
// leaving expiry to explicit PruneExpired calls).
func (s *TimedSeenSet) SetTTL(ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ttl = ttl
}

// Add records key at timestamp now, reporting whether key was new (or
// had expired under the configured TTL). When at capacity, expired
// entries are evicted first, followed by the oldest remaining entry.
func (s *TimedSeenSet) Add(key string, now time.Time) bool {
	now = now.Round(0)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addLocked(key, now)
}

// AddWithPrune periodically prunes expired entries (at most once per
// configured TTL, or on backward clock jumps > cooldownFutureSkew) and
// then records key at timestamp now, reporting whether key was new (or
// had expired). When ttl <= 0, it behaves identically to Add.
func (s *TimedSeenSet) AddWithPrune(key string, now time.Time) bool {
	now = now.Round(0)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ttl > 0 {
		if s.lastPrune.IsZero() {
			s.lastPrune = now
		} else if now.Sub(s.lastPrune) >= s.ttl || s.lastPrune.Sub(now) > cooldownFutureSkew {
			s.pruneExpiredLocked(now, s.ttl)
			s.lastPrune = now
		}
	}
	return s.addLocked(key, now)
}

func (s *TimedSeenSet) addLocked(key string, now time.Time) bool {
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	if prev, ok := s.seen[key]; ok {
		if s.ttl <= 0 {
			return false
		}
		delta := now.Sub(prev)
		if delta <= s.ttl && delta >= -cooldownFutureSkew {
			return false
		}
		s.seen[key] = now
		s.idx.upsert(key, now)
		if s.maxAt.IsZero() || now.After(s.maxAt) {
			s.maxAt = now
		} else if prev.Equal(s.maxAt) {
			var newMax time.Time
			for _, at := range s.seen {
				if newMax.IsZero() || at.After(newMax) {
					newMax = at
				}
			}
			s.maxAt = newMax
		}
		return true
	}

	if limit := resolveMaxEntries(s.maxEntries); limit > 0 && len(s.seen) >= limit {
		s.evictForInsertLocked(now, limit)
		if s.seen == nil {
			s.seen = map[string]time.Time{}
		}
	}
	s.seen[key] = now
	s.idx.upsert(key, now)
	if s.maxAt.IsZero() || now.After(s.maxAt) {
		s.maxAt = now
	}
	return true
}

func (s *TimedSeenSet) evictForInsertLocked(now time.Time, limit int) {
	if s.ttl > 0 {
		// Evict expired oldest entries in O(log N) from the heap front.
		for len(s.seen) >= limit {
			k, at, ok := s.idx.peekOldest()
			if !ok {
				break
			}
			if now.Sub(at) > s.ttl {
				s.idx.popOldest()
				delete(s.seen, k)
				continue
			}
			break
		}
		// Only scan for future-skewed entries when the maxAt watermark
		// indicates at least one stored entry may exceed now + cooldownFutureSkew.
		if len(s.seen) >= limit && !s.maxAt.IsZero() && now.Sub(s.maxAt) < -cooldownFutureSkew {
			var newMax time.Time
			for k, at := range s.seen {
				if now.Sub(at) < -cooldownFutureSkew {
					delete(s.seen, k)
					s.idx.remove(k)
					continue
				}
				if newMax.IsZero() || at.After(newMax) {
					newMax = at
				}
			}
			s.maxAt = newMax
		}
	}
	for len(s.seen) >= limit {
		k, _, ok := s.idx.popOldest()
		if !ok {
			break
		}
		delete(s.seen, k)
	}
	if len(s.seen) == 0 {
		s.seen = nil
		s.idx.clear()
		s.maxAt = time.Time{}
	}
}

// Has reports whether key is currently tracked in the set.
func (s *TimedSeenSet) Has(key string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.seen[key]
	return ok
}

// HasFresh reports whether key is tracked and within maxAge of now
// (and not future-skewed beyond cooldownFutureSkew).
func (s *TimedSeenSet) HasFresh(key string, now time.Time, maxAge time.Duration) bool {
	now = now.Round(0)
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.seen[key]
	if !ok {
		return false
	}
	delta := now.Sub(t)
	return delta <= maxAge && delta >= -cooldownFutureSkew
}

// At returns the recorded timestamp for key without mutating s.
func (s *TimedSeenSet) At(key string) (time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.seen[key]
	return t, ok
}

// Len reports how many keys are currently tracked.
func (s *TimedSeenSet) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.seen)
}

// Forget removes key so a subsequent Add reports it as new.
func (s *TimedSeenSet) Forget(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.seen, key)
	s.idx.remove(key)
	if len(s.seen) == 0 {
		s.seen = nil
		s.idx.clear()
		s.maxAt = time.Time{}
	}
}

// Clear drops every tracked key.
func (s *TimedSeenSet) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = nil
	s.idx.clear()
	s.maxAt = time.Time{}
	s.lastPrune = time.Time{}
}

// Prune deletes every key for which live returns false and returns the
// evicted count. Lock-safety: live must not call methods on s.
func (s *TimedSeenSet) Prune(live func(key string) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	pruned := 0
	for k := range s.seen {
		if !live(k) {
			delete(s.seen, k)
			s.idx.remove(k)
			pruned++
		}
	}
	if len(s.seen) == 0 {
		s.seen = nil
		s.idx.clear()
		s.maxAt = time.Time{}
	}
	return pruned
}

// PruneExpired evicts every entry older than maxAge (or further in the
// future than cooldownFutureSkew) and returns the evicted count.
func (s *TimedSeenSet) PruneExpired(now time.Time, maxAge time.Duration) int {
	now = now.Round(0)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pruneExpiredLocked(now, maxAge)
}

func (s *TimedSeenSet) pruneExpiredLocked(now time.Time, maxAge time.Duration) int {
	pruned := 0
	for {
		k, at, ok := s.idx.peekOldest()
		if !ok {
			break
		}
		if now.Sub(at) > maxAge {
			s.idx.popOldest()
			delete(s.seen, k)
			pruned++
			continue
		}
		break
	}
	if !s.maxAt.IsZero() && now.Sub(s.maxAt) < -cooldownFutureSkew {
		var newMax time.Time
		for k, at := range s.seen {
			if delta := now.Sub(at); delta > maxAge || delta < -cooldownFutureSkew {
				delete(s.seen, k)
				s.idx.remove(k)
				pruned++
				continue
			}
			if newMax.IsZero() || at.After(newMax) {
				newMax = at
			}
		}
		s.maxAt = newMax
	}
	if len(s.seen) == 0 {
		s.seen = nil
		s.idx.clear()
		s.maxAt = time.Time{}
	}
	return pruned
}

// ConcurrentFirstSeenLedger is a mutex-guarded wrapper around
// FirstSeenLedger safe for concurrent use across goroutines.
type ConcurrentFirstSeenLedger struct {
	mu    sync.RWMutex
	inner FirstSeenLedger
}

// SetMaxEntries sets the entry ceiling on the underlying ledger.
func (l *ConcurrentFirstSeenLedger) SetMaxEntries(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.inner.SetMaxEntries(n)
}

// Observe delegates to FirstSeenLedger.Observe under a write lock.
func (l *ConcurrentFirstSeenLedger) Observe(key string, now time.Time) (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inner.Observe(key, now)
}

// Seed delegates to FirstSeenLedger.Seed under a write lock.
func (l *ConcurrentFirstSeenLedger) Seed(key string, first time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.inner.Seed(key, first)
}

// Seen delegates to FirstSeenLedger.Seen under a read lock.
func (l *ConcurrentFirstSeenLedger) Seen(key string, now time.Time) (time.Duration, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.inner.Seen(key, now)
}

// Forget delegates to FirstSeenLedger.Forget under a write lock.
func (l *ConcurrentFirstSeenLedger) Forget(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.inner.Forget(key)
}

// Len delegates to FirstSeenLedger.Len under a read lock.
func (l *ConcurrentFirstSeenLedger) Len() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.inner.Len()
}

// Clear delegates to FirstSeenLedger.Clear under a write lock.
func (l *ConcurrentFirstSeenLedger) Clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.inner.Clear()
}

// PruneExpired delegates to FirstSeenLedger.PruneExpired under a write lock.
func (l *ConcurrentFirstSeenLedger) PruneExpired(now time.Time, maxAge time.Duration) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inner.PruneExpired(now, maxAge)
}

// Prune delegates to FirstSeenLedger.Prune under a write lock.
// Lock-safety: keep must not call methods on l.
func (l *ConcurrentFirstSeenLedger) Prune(keep func(key string) bool) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inner.Prune(keep)
}

// ConcurrentSeenSet is a mutex-guarded wrapper around SeenSet safe for
// concurrent use across goroutines.
type ConcurrentSeenSet struct {
	mu    sync.RWMutex
	inner SeenSet
}

// SetMaxEntries sets the entry ceiling on the underlying set.
func (s *ConcurrentSeenSet) SetMaxEntries(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inner.SetMaxEntries(n)
}

// Add delegates to SeenSet.Add under a write lock.
func (s *ConcurrentSeenSet) Add(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.Add(key)
}

// Has delegates to SeenSet.Has under a read lock.
func (s *ConcurrentSeenSet) Has(key string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.inner.Has(key)
}

// Len delegates to SeenSet.Len under a read lock.
func (s *ConcurrentSeenSet) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.inner.Len()
}

// Clear delegates to SeenSet.Clear under a write lock.
func (s *ConcurrentSeenSet) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inner.Clear()
}

// Forget delegates to SeenSet.Forget under a write lock.
func (s *ConcurrentSeenSet) Forget(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inner.Forget(key)
}

// Prune delegates to SeenSet.Prune under a write lock.
// Lock-safety: live must not call methods on s.
func (s *ConcurrentSeenSet) Prune(live func(key string) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.Prune(live)
}

// ConcurrentStreakLedger is a mutex-guarded wrapper around StreakLedger
// safe for concurrent use across goroutines.
type ConcurrentStreakLedger struct {
	mu    sync.RWMutex
	inner StreakLedger
}

// SetMaxEntries sets the entry ceiling on the underlying ledger.
func (s *ConcurrentStreakLedger) SetMaxEntries(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inner.SetMaxEntries(n)
}

// Hit delegates to StreakLedger.Hit under a write lock.
func (s *ConcurrentStreakLedger) Hit(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.Hit(key)
}

// Set delegates to StreakLedger.Set under a write lock.
func (s *ConcurrentStreakLedger) Set(key string, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inner.Set(key, n)
}

// Count delegates to StreakLedger.Count under a read lock.
func (s *ConcurrentStreakLedger) Count(key string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.inner.Count(key)
}

// Len delegates to StreakLedger.Len under a read lock.
func (s *ConcurrentStreakLedger) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.inner.Len()
}

// Reset delegates to StreakLedger.Reset under a write lock.
func (s *ConcurrentStreakLedger) Reset(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inner.Reset(key)
}

// Clear delegates to StreakLedger.Clear under a write lock.
func (s *ConcurrentStreakLedger) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inner.Clear()
}

// Max delegates to StreakLedger.Max under a read lock.
func (s *ConcurrentStreakLedger) Max() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.inner.Max()
}

// Prune delegates to StreakLedger.Prune under a write lock.
// Lock-safety: keep must not call methods on s.
func (s *ConcurrentStreakLedger) Prune(keep func(key string) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.Prune(keep)
}
