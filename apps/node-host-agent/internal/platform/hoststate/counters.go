// counters.go — the consecutive-* on-disk fail counters
// (controllerhygiene): read, locked increment, reset. They ride the
// same epoch-file format as the budgets but are a separate concern
// — a streak counter, not a cooldown.

package hoststate

import (
	"os"
	"path/filepath"
)

// --- consecutive-* counters (controllerhygiene) ---

// Counter reads <Dir>/<name> as an int — absent/garbage → 0.
func (s *Store) Counter(name string) int {
	return int(s.Epoch(filepath.Join(s.Dir, name)))
}

// Incr mirrors lib.sh ctr_inc: read + increment + write + return.
// Garbage → 1. A failed write returns 0 (the streak is lost, never
// invented). The read-modify-write runs under the same mutex as
// RateTrySpend: counters are shared with the feeder goroutine
// (consecutive-journal-unreadable is incremented by BOTH
// controllerhygiene's cycle and its feeder-side journal reads), so
// an unlocked check-then-write can drop a concurrent increment.
func (s *Store) Incr(name string) int {
	return s.IncrBy(name, 1)
}

// IncrBy atomically increments counter name by delta under the store mutex
// and persists the new value once.
func (s *Store) IncrBy(name string, delta int) int {
	if delta <= 0 {
		return s.Counter(name)
	}
	s.shared.mu.Lock()
	defer s.shared.mu.Unlock()
	n := s.Counter(name) + delta
	if !s.WriteEpochFile(filepath.Join(s.Dir, name), int64(n)) {
		return 0
	}
	return n
}

// ResetCounter removes a consecutive-* file. The remove runs under
// the same mutex as Incr: a reset racing a concurrent increment
// must not reorder against it (reset-after-incr must observe the
// written file, and an incr landing after a reset must not be
// deleted by it — the streak files are shared with the feeder
// goroutine just like the Incr path).
func (s *Store) ResetCounter(name string) {
	s.shared.mu.Lock()
	defer s.shared.mu.Unlock()
	p := filepath.Join(s.Dir, name)
	_ = os.Remove(p)
	// Drop any RAM fallback entry too — a counter reset must
	// clear the ENOSPC/EROFS mirror or Epoch keeps resurrecting
	// the streak the reset just ended.
	s.shared.ramMu.Lock()
	delete(s.shared.ramEpochs, filepath.Clean(p))
	s.shared.ramMu.Unlock()
}
