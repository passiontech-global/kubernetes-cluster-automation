// snapshot_memo.go — generic memo[T] primitive with context-aware waiting,
// live-retry variant (getLive), and test-only mutation fingerprinting.
// Split from snapshot.go.
package probefw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

// verifySnapshots is the test-only mutation guard: when enabled,
// every memo fingerprints its items at load and re-verifies on each
// later get — an in-place write to a shared census object panics
// inside the offending read instead of silently corrupting every
// later check's view. probetest's init() enables it, so every test
// binary that links the shared scaffolding gets the guard; production
// binaries never import probetest and pay nothing.
var verifySnapshots atomic.Bool

// EnableSnapshotVerify turns on the memo mutation guard — called
// once from probetest's init; idempotent and irreversible.
func EnableSnapshotVerify() { verifySnapshots.Store(true) }

// fingerprintValue renders one memoized payload deterministically —
// fmt's %#v sorts map keys, so the same logical census always hashes
// identically regardless of Go's map iteration order.
func fingerprintValue[T any](v T) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%#v", v) // hash.Hash writes never fail
	return hex.EncodeToString(h.Sum(nil))
}

type memoFlight[T any] struct {
	done  chan struct{}
	items T
	err   error
	pan   any
}

type memo[T any] struct {
	mu    sync.Mutex
	items T
	err   error
	set   bool
	// verifyHash is the load-time content fingerprint — populated
	// only under verifySnapshots (test binaries); "" disables the
	// per-get re-check.
	verifyHash string
	// fetchedAt is the instant the load ran — the "as-of" timestamp
	// age-window checks must measure against, stamped by the
	// snapshot's clock.
	fetchedAt time.Time
	// now stamps fetchedAt — armed by newSweepSnapshot for every
	// declared memo and copied onto lazily-created ones. Nil falls
	// back to time.Now so a bare &memo[T]{} literal still works.
	now func() time.Time
	// forceCS is the nodes-only one-shot: InvalidateNodes arms it so
	// the NEXT load reads d.CS directly instead of the informer cache.
	forceCS bool
	// inflight tracks the currently executing load so concurrent
	// callers coalesce on the same wire call while still honoring
	// their own ctx.Done() without holding m.mu across slow reads.
	inflight *memoFlight[T]
	wg       *sync.WaitGroup
}

// get returns the memoized (items, err), running load on the first
// call and coalescing concurrent callers. Callers waiting on an
// in-flight load honor ctx.Done() so a slow snapshot fill cannot
// starve another check past its PerCheck deadline. The FIRST caller's
// result — error included — is memoized for the sweep.
func (m *memo[T]) get(ctx context.Context, load func(forceCS bool) (T, error)) (T, error) {
	return m.doGet(ctx, true, load)
}

// getLive is get's no-memoize-on-error twin for wire reads whose
// transient failure must NOT be replayed to later callers (PromQuery).
// Concurrent callers still coalesce on an in-flight call and honor
// ctx.Done(), while a failed call leaves the memo unset so the next
// caller retries.
func (m *memo[T]) getLive(ctx context.Context, load func() (T, error)) (T, error) {
	return m.doGet(ctx, false, func(bool) (T, error) {
		return load()
	})
}

// peek returns the already-loaded memoized items without triggering an I/O fill.
func (m *memo[T]) peek() (T, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.set || m.err != nil {
		var zero T
		return zero, false
	}
	return m.items, true
}

func (m *memo[T]) doGet(ctx context.Context, memoizeErr bool, load func(forceCS bool) (T, error)) (T, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	if m.set {
		m.verifyLocked()
		items, err := m.items, m.err
		m.mu.Unlock()
		return items, err
	}
	if ctx.Err() != nil {
		m.mu.Unlock()
		var zero T
		return zero, ctx.Err()
	}
	flight := m.inflight
	if flight == nil {
		flight = &memoFlight[T]{done: make(chan struct{})}
		forceCS := m.forceCS
		m.inflight = flight
		m.mu.Unlock()
		if m.wg != nil {
			m.wg.Add(1)
		}
		go m.runFlight(flight, forceCS, memoizeErr, load)
	} else {
		m.mu.Unlock()
	}

	select {
	case <-flight.done:
		if flight.pan != nil {
			panic(flight.pan)
		}
		return flight.items, flight.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

func (m *memo[T]) runFlight(flight *memoFlight[T], forceCS, memoizeErr bool, load func(forceCS bool) (T, error)) {
	if m.wg != nil {
		defer m.wg.Done()
	}
	var pan any
	defer func() {
		if r := recover(); r != nil {
			pan = r
		}
		m.mu.Lock()
		if m.inflight == flight {
			m.inflight = nil
			if pan == nil && (memoizeErr || flight.err == nil) {
				m.forceCS = false
				m.items, m.err = flight.items, flight.err
				m.fetchedAt = m.nowTime()
				m.set = true
				if verifySnapshots.Load() {
					m.verifyHash = fingerprintValue(m.items)
				}
			}
		}
		m.mu.Unlock()
		flight.pan = pan
		close(flight.done)
	}()
	flight.items, flight.err = load(forceCS)
}

// nowTime stamps fetchedAt — the armed snapshot clock, or
// time.Now for a bare memo literal.
func (m *memo[T]) nowTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// setNow arms the fetch stamp — newSweepSnapshot calls it on every
// declared memo so they share the sweep's clock.
func (m *memo[T]) setNow(fn func() time.Time) { m.now = fn }
func (m *memo[T]) setWG(wg *sync.WaitGroup)   { m.wg = wg }

// verifyLocked re-checks the load-time fingerprint — caller MUST
// hold m.mu.
func (m *memo[T]) verifyLocked() {
	if m.verifyHash != "" &&
		fingerprintValue(m.items) != m.verifyHash {
		panic(fmt.Sprintf(
			"probefw: sweep snapshot census %T mutated in place", m.items))
	}
}

// verify re-checks the memo's fingerprint under its own lock.
func (m *memo[T]) verify() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.verifyLocked()
}

// fetched reports when the memoized load ran — zero until the first
// get completes.
func (m *memo[T]) fetched() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fetchedAt
}

func (m *memo[T]) isSet() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.set
}

// reset returns the memo to its never-loaded state — items, err,
// loaded flag, fetchedAt AND any armed forceCS or active flight.
func (m *memo[T]) reset() {
	m.mu.Lock()
	m.resetLocked(false)
	m.mu.Unlock()
}

// verifyAndReset checks the load-time fingerprint under m.mu before releasing
// the memoized payload so mid-sweep slice release preserves mutation checks.
func (m *memo[T]) verifyAndReset() {
	m.mu.Lock()
	m.verifyLocked()
	m.resetLocked(false)
	m.mu.Unlock()
}

// resetForced is reset + arm in ONE critical section so the
// post-invalidate nodes read bypasses the informer cache.
func (m *memo[T]) resetForced() {
	m.mu.Lock()
	m.resetLocked(true)
	m.mu.Unlock()
}

func (m *memo[T]) resetLocked(forceCS bool) {
	var zero T
	m.items, m.err, m.set, m.forceCS, m.inflight = zero, nil, false, forceCS, nil
	m.fetchedAt = time.Time{}
	m.verifyHash = ""
}

type memoMember interface {
	reset()
	verify()
	setNow(func() time.Time)
	setWG(*sync.WaitGroup)
}

type obsTargetMemo struct {
	target   promq.ObsTarget
	detected bool
}

func (s *sweepSnapshot) promMemo(key string) *memo[[]promq.Sample] {
	s.promMu.Lock()
	defer s.promMu.Unlock()
	if s.promQueries == nil {
		s.promQueries = map[string]*memo[[]promq.Sample]{}
	}
	m, ok := s.promQueries[key]
	if !ok {
		m = &memo[[]promq.Sample]{now: s.nowFn, wg: &s.flightWG}
		s.promQueries[key] = m
	}
	return m
}

const promCircuitThreshold = 3

func (s *sweepSnapshot) promCircuitOpen() bool {
	s.promMu.Lock()
	defer s.promMu.Unlock()
	return s.promOpen
}

func (s *sweepSnapshot) promNoteResult(err error) {
	var te *promq.TransportError
	transportFail := err != nil && errors.As(err, &te)
	s.promMu.Lock()
	defer s.promMu.Unlock()
	if !transportFail {
		s.promFails = 0
		return
	}
	s.promFails++
	if s.promFails >= promCircuitThreshold {
		s.promOpen = true
	}
}

func (s *sweepSnapshot) derivedMemo(key any) *memo[any] {
	s.derivedMu.Lock()
	defer s.derivedMu.Unlock()
	if s.derived == nil {
		s.derived = map[any]*memo[any]{}
	}
	m, ok := s.derived[key]
	if !ok {
		m = &memo[any]{now: s.nowFn, wg: &s.flightWG}
		s.derived[key] = m
	}
	return m
}

func (s *sweepSnapshot) resetDerived() {
	s.derivedMu.Lock()
	if len(s.derived) == 0 {
		s.derivedMu.Unlock()
		return
	}
	memos := make([]*memo[any], 0, len(s.derived))
	for _, m := range s.derived {
		memos = append(memos, m)
	}
	s.derivedMu.Unlock()
	for _, m := range memos {
		m.reset()
	}
}
