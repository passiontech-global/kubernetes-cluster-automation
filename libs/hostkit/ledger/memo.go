package ledger

import (
	"context"
	"fmt"
	"sync"
)

type flightCall[T any] struct {
	done     chan struct{}
	epoch    uint64
	val      T
	err      error
	waiters  int
	detached bool
	cancel   context.CancelFunc
}

// Singleflight coalesces concurrent calls to Do into a single in-flight
// execution without caching completed results. Callers pass a context:
// if a waiter's or leader's context is cancelled before the flight
// finishes, that caller returns ctx.Err() without aborting the shared
// flight for sibling callers. Panics inside fn are recovered into an
// error so waiters never deadlock and subsequent calls start fresh.
// Zero values are ready to use.
type Singleflight[T any] struct {
	mu     sync.Mutex
	flight *flightCall[T]
}

// Do invokes fn once for all concurrent callers sharing the active
// flight and returns its (val, err). The fn receives a derived context
// detached from individual waiter cancellation as long as at least one
// waiter remains active; if all waiters cancel, the derived context is
// cancelled and the flight is detached.
func (s *Singleflight[T]) Do(ctx context.Context, fn func(context.Context) (T, error)) (T, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		var zero T
		return zero, err
	}

	s.mu.Lock()
	if f := s.flight; f != nil {
		f.waiters++
		s.mu.Unlock()
		return awaitFlight(ctx, &s.mu, f, func() {
			if s.flight == f {
				s.flight = nil
			}
		})
	}
	flightCtx, cancel := context.WithCancel(context.WithoutCancel(ctx)) //nolint:gosec // G118: cancel stored in flightCall.cancel and invoked in run defer / awaitFlight
	f := &flightCall[T]{
		done:    make(chan struct{}),
		waiters: 1,
		cancel:  cancel,
	}
	s.flight = f
	s.mu.Unlock()

	go s.run(flightCtx, f, fn)
	return awaitFlight(ctx, &s.mu, f, func() {
		if s.flight == f {
			s.flight = nil
		}
	})
}

func (s *Singleflight[T]) run(ctx context.Context, f *flightCall[T], fn func(context.Context) (T, error)) {
	var (
		val T
		err error
	)
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("ledger: singleflight panic: %v", r)
		}
		f.cancel()
		s.mu.Lock()
		f.val = val
		f.err = err
		if s.flight == f {
			s.flight = nil
		}
		s.mu.Unlock()
		close(f.done)
	}()
	val, err = fn(ctx)
}

func awaitFlight[T any](ctx context.Context, mu *sync.Mutex, f *flightCall[T], detachIfActive func()) (T, error) {
	select {
	case <-f.done:
		return f.val, f.err
	case <-ctx.Done():
		mu.Lock()
		f.waiters--
		var cancel context.CancelFunc
		if f.waiters == 0 {
			f.detached = true
			cancel = f.cancel
			if detachIfActive != nil {
				detachIfActive()
			}
		}
		mu.Unlock()
		if cancel != nil {
			cancel()
		}
		var zero T
		return zero, ctx.Err()
	}
}

// SweepMemo caches one sweep-scoped value under a mutex so concurrent
// or repeated callers inside a sweep invoke load at most once. Zero
// values are ready to use.
type SweepMemo[T any] struct {
	mu     sync.Mutex
	val    T
	err    error
	loaded bool
	epoch  uint64
	flight *flightCall[T]
}

// Get returns the memoized (val, err), calling load on the first call
// (including memoizing errors for uniform per-sweep failure behavior).
func (m *SweepMemo[T]) Get(load func() (T, error)) (T, error) {
	return m.GetCtx(context.Background(), func(context.Context) (T, error) {
		return load()
	})
}

// GetSuccess returns the cached value or invokes load until a call
// succeeds (err == nil); failed loads are not cached.
func (m *SweepMemo[T]) GetSuccess(load func() (T, error)) (T, error) {
	return m.GetLive(context.Background(), func(context.Context) (T, error) {
		return load()
	})
}

// GetCtx is the context-aware singleflight variant of Get: concurrent
// misses coalesce onto one flight, waiters respect ctx cancellation,
// and both values and errors are cached unless Reset is called.
func (m *SweepMemo[T]) GetCtx(ctx context.Context, load func(context.Context) (T, error)) (T, error) {
	return m.get(ctx, true, load)
}

// GetLive is the context-aware singleflight variant of GetSuccess:
// concurrent misses coalesce onto one flight, waiters respect ctx
// cancellation, and errors are NOT cached so subsequent callers retry.
func (m *SweepMemo[T]) GetLive(ctx context.Context, load func(context.Context) (T, error)) (T, error) {
	return m.get(ctx, false, load)
}

func (m *SweepMemo[T]) get(ctx context.Context, cacheErr bool, load func(context.Context) (T, error)) (T, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		var zero T
		return zero, err
	}

	m.mu.Lock()
	if m.loaded {
		val, err := m.val, m.err
		m.mu.Unlock()
		return val, err
	}
	if f := m.flight; f != nil {
		f.waiters++
		m.mu.Unlock()
		return awaitFlight(ctx, &m.mu, f, func() {
			if m.flight == f {
				m.flight = nil
			}
		})
	}
	flightCtx, cancel := context.WithCancel(context.WithoutCancel(ctx)) //nolint:gosec // G118: cancel stored in flightCall.cancel and invoked in run defer / awaitFlight
	f := &flightCall[T]{
		done:    make(chan struct{}),
		epoch:   m.epoch,
		waiters: 1,
		cancel:  cancel,
	}
	m.flight = f
	m.mu.Unlock()

	go m.runFlight(flightCtx, f, cacheErr, load)
	return awaitFlight(ctx, &m.mu, f, func() {
		if m.flight == f {
			m.flight = nil
		}
	})
}

func (m *SweepMemo[T]) runFlight(ctx context.Context, f *flightCall[T], cacheErr bool, load func(context.Context) (T, error)) {
	var (
		val      T
		err      error
		panicked bool
	)
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			err = fmt.Errorf("ledger: sweep memo panic: %v", r)
		}
		f.cancel()
		m.mu.Lock()
		f.val = val
		f.err = err
		if m.flight == f {
			m.flight = nil
		}
		if !panicked && !f.detached && m.epoch == f.epoch && (err == nil || cacheErr) {
			m.val = val
			m.err = err
			m.loaded = true
		}
		m.mu.Unlock()
		close(f.done)
	}()
	val, err = load(ctx)
}

// Reset clears any memoized result and detaches/cancels any in-flight
// load so subsequent callers start fresh without inheriting stale state.
func (m *SweepMemo[T]) Reset() {
	m.mu.Lock()
	var zero T
	m.val, m.err, m.loaded = zero, nil, false
	m.epoch++
	var cancel context.CancelFunc
	if f := m.flight; f != nil {
		f.detached = true
		cancel = f.cancel
		m.flight = nil
	}
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

type keyedMemoEntry[T any] struct {
	val T
	err error
}

// KeyedMemo caches per-key results with per-key ctx-aware singleflight
// coalescing. Loads for distinct keys run concurrently without holding
// the mutex across load. Zero values are ready to use and default to
// DefaultMaxEntries (10,000), evicting the oldest entry on overflow.
type KeyedMemo[K comparable, T any] struct {
	mu         sync.Mutex
	entries    map[K]keyedMemoEntry[T]
	order      fifoOrder[K]
	inflight   map[K]*flightCall[T]
	maxEntries int
	epoch      uint64
}

// SetMaxEntries sets the entry ceiling for m (n < 0 means unlimited;
// n == 0 restores DefaultMaxEntries). Excess oldest entries are evicted
// immediately.
func (m *KeyedMemo[K, T]) SetMaxEntries(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.maxEntries = normalizeMaxEntries(n)
	if limit := resolveMaxEntries(m.maxEntries); limit > 0 {
		for len(m.entries) > limit {
			if k, ok := m.order.popOldest(); ok {
				delete(m.entries, k)
			} else {
				break
			}
		}
		if len(m.entries) == 0 {
			m.entries = nil
			m.order.clear()
		}
	}
}

// Get returns the memoized (val, err) for key, invoking load on the
// first access and caching both values and errors.
func (m *KeyedMemo[K, T]) Get(key K, load func() (T, error)) (T, error) {
	return m.GetCtx(context.Background(), key, func(context.Context) (T, error) {
		return load()
	})
}

// GetCtx is the context-aware per-key singleflight variant of Get:
// concurrent misses for the same key coalesce onto one flight, waiters
// respect ctx cancellation, and both values and errors are cached.
func (m *KeyedMemo[K, T]) GetCtx(ctx context.Context, key K, load func(context.Context) (T, error)) (T, error) {
	return m.get(ctx, key, true, load)
}

// GetLive is the context-aware per-key singleflight variant that skips
// caching on error (err != nil), allowing subsequent calls to retry.
func (m *KeyedMemo[K, T]) GetLive(ctx context.Context, key K, load func(context.Context) (T, error)) (T, error) {
	return m.get(ctx, key, false, load)
}

func (m *KeyedMemo[K, T]) get(ctx context.Context, key K, cacheErr bool, load func(context.Context) (T, error)) (T, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		var zero T
		return zero, err
	}

	m.mu.Lock()
	if e, ok := m.entries[key]; ok {
		m.mu.Unlock()
		return e.val, e.err
	}
	if f := m.inflight[key]; f != nil {
		f.waiters++
		m.mu.Unlock()
		return awaitFlight(ctx, &m.mu, f, func() {
			if m.inflight[key] == f {
				delete(m.inflight, key)
				if len(m.inflight) == 0 {
					m.inflight = nil
				}
			}
		})
	}
	if m.inflight == nil {
		m.inflight = map[K]*flightCall[T]{}
	}
	flightCtx, cancel := context.WithCancel(context.WithoutCancel(ctx)) //nolint:gosec // G118: cancel stored in flightCall.cancel and invoked in run defer / awaitFlight
	f := &flightCall[T]{
		done:    make(chan struct{}),
		epoch:   m.epoch,
		waiters: 1,
		cancel:  cancel,
	}
	m.inflight[key] = f
	m.mu.Unlock()

	go m.runFlight(flightCtx, key, f, cacheErr, load)
	return awaitFlight(ctx, &m.mu, f, func() {
		if m.inflight[key] == f {
			delete(m.inflight, key)
			if len(m.inflight) == 0 {
				m.inflight = nil
			}
		}
	})
}

func (m *KeyedMemo[K, T]) runFlight(ctx context.Context, key K, f *flightCall[T], cacheErr bool, load func(context.Context) (T, error)) {
	var (
		val      T
		err      error
		panicked bool
	)
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			err = fmt.Errorf("ledger: keyed memo panic: %v", r)
		}
		f.cancel()
		m.mu.Lock()
		f.val = val
		f.err = err
		stillActive := m.inflight[key] == f
		if stillActive {
			delete(m.inflight, key)
			if len(m.inflight) == 0 {
				m.inflight = nil
			}
		}
		if !panicked && !f.detached && stillActive && m.epoch == f.epoch && (err == nil || cacheErr) {
			if m.entries == nil {
				m.entries = map[K]keyedMemoEntry[T]{}
			}
			if _, exists := m.entries[key]; !exists {
				if limit := resolveMaxEntries(m.maxEntries); limit > 0 {
					for len(m.entries) >= limit {
						if k, ok := m.order.popOldest(); ok {
							delete(m.entries, k)
						} else {
							break
						}
					}
				}
				m.order.push(key)
			}
			m.entries[key] = keyedMemoEntry[T]{val: val, err: err}
		}
		m.mu.Unlock()
		close(f.done)
	}()
	val, err = load(ctx)
}

// Forget removes key's cached entry and detaches/cancels any in-flight
// call for key so a stale flight will not repopulate the cache.
func (m *KeyedMemo[K, T]) Forget(key K) {
	m.mu.Lock()
	delete(m.entries, key)
	m.order.remove(key)
	if len(m.entries) == 0 {
		m.entries = nil
		m.order.clear()
	}
	var cancel context.CancelFunc
	if f := m.inflight[key]; f != nil {
		f.detached = true
		cancel = f.cancel
		delete(m.inflight, key)
		if len(m.inflight) == 0 {
			m.inflight = nil
		}
	}
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Len reports how many cached entries m currently holds.
func (m *KeyedMemo[K, T]) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

// Reset drops all cached entries and detaches/cancels any in-flight loads.
func (m *KeyedMemo[K, T]) Reset() {
	m.mu.Lock()
	m.entries = nil
	m.order.clear()
	var cancels []context.CancelFunc
	for _, f := range m.inflight {
		f.detached = true
		if f.cancel != nil {
			cancels = append(cancels, f.cancel)
		}
	}
	m.inflight = nil
	m.epoch++
	m.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}
