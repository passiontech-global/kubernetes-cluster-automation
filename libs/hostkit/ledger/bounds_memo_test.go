package ledger_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

func TestDefaultMaxEntriesLazyCeilingAndSetMaxEntries(t *testing.T) {
	if ledger.DefaultMaxEntries != 10_000 {
		t.Fatalf("DefaultMaxEntries = %d, want 10000", ledger.DefaultMaxEntries)
	}

	t0 := time.Unix(1_700_000_000, 0).UTC()

	t.Run("CooldownSet_default_ceiling_and_oldest_eviction", func(t *testing.T) {
		var c ledger.CooldownSet
		for i := range ledger.DefaultMaxEntries + 50 {
			c.Stamp(fmt.Sprintf("k-%05d", i), t0.Add(time.Duration(i)*time.Second))
		}
		if got := c.Len(); got != ledger.DefaultMaxEntries {
			t.Fatalf("CooldownSet.Len() = %d, want %d", got, ledger.DefaultMaxEntries)
		}
		if _, ok := c.Last("k-00000"); ok {
			t.Fatal("oldest key k-00000 should have been evicted")
		}
		if _, ok := c.Last("k-10049"); !ok {
			t.Fatal("newest key k-10049 should remain")
		}

		c.SetMaxEntries(10)
		if got := c.Len(); got != 10 {
			t.Fatalf("Len after SetMaxEntries(10) = %d, want 10", got)
		}
		c.SetMaxEntries(-1) // unlimited
		for i := range 25 {
			c.Stamp(fmt.Sprintf("u-%d", i), t0.Add(time.Duration(i)*time.Minute))
		}
		if got := c.Len(); got != 35 {
			t.Fatalf("Len after unlimited SetMaxEntries(-1) = %d, want 35", got)
		}
		c.SetMaxEntries(0) // restore DefaultMaxEntries
		c.SetMaxEntries(5)
		if got := c.Len(); got != 5 {
			t.Fatalf("Len after SetMaxEntries(5) = %d, want 5", got)
		}
	})

	t.Run("FirstSeenLedger_ceiling", func(t *testing.T) {
		var l ledger.FirstSeenLedger
		l.SetMaxEntries(3)
		l.Observe("a", t0)
		l.Observe("b", t0.Add(time.Second))
		l.Observe("c", t0.Add(2*time.Second))
		l.Observe("d", t0.Add(3*time.Second))
		if l.Len() != 3 {
			t.Fatalf("Len = %d, want 3", l.Len())
		}
		if _, ok := l.Seen("a", t0.Add(5*time.Second)); ok {
			t.Fatal("oldest key a should be evicted")
		}
		// Seed earlier than existing keeps within ceiling.
		l.Seed("e", t0.Add(-time.Minute))
		if l.Len() != 3 {
			t.Fatalf("Len after Seed = %d, want 3", l.Len())
		}
		if _, ok := l.Seen("b", t0.Add(5*time.Second)); ok {
			t.Fatal("oldest key b should be evicted on Seed")
		}
	})

	t.Run("SeenSet_ceiling_FIFO", func(t *testing.T) {
		var s ledger.SeenSet
		s.SetMaxEntries(3)
		s.Add("a")
		s.Add("b")
		s.Add("c")
		s.Add("d")
		if s.Len() != 3 || s.Has("a") || !s.Has("d") {
			t.Fatalf("unexpected SeenSet state: len=%d has(a)=%v has(d)=%v", s.Len(), s.Has("a"), s.Has("d"))
		}
	})

	t.Run("StreakLedger_ceiling_FIFO", func(t *testing.T) {
		var s ledger.StreakLedger
		s.SetMaxEntries(2)
		s.Hit("a")
		s.Hit("b")
		s.Set("c", 4)
		if s.Len() != 2 || s.Count("a") != 0 || s.Count("c") != 4 {
			t.Fatalf("unexpected StreakLedger state: len=%d count(a)=%d count(c)=%d", s.Len(), s.Count("a"), s.Count("c"))
		}
	})
}

func TestTimedSeenSetBehaviorAndExpiredFirstEviction(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0).UTC()
	var s ledger.TimedSeenSet
	s.SetMaxEntries(3)
	s.SetTTL(10 * time.Minute)

	if !s.Add("old-exp", t0) {
		t.Fatal("expected old-exp to be new")
	}
	if s.Add("old-exp", t0.Add(time.Minute)) {
		t.Fatal("expected non-expired duplicate Add to return false")
	}
	s.Add("live-1", t0.Add(15*time.Minute))
	s.Add("live-2", t0.Add(16*time.Minute))
	// Now old-exp (at t0) is expired at t0+20m while live-1/live-2 are fresh.
	// Adding live-3 must evict old-exp (expired) rather than live-1.
	if !s.Add("live-3", t0.Add(20*time.Minute)) {
		t.Fatal("expected live-3 to be new")
	}
	if s.Has("old-exp") {
		t.Fatal("expired entry old-exp should have been evicted first")
	}
	if !s.Has("live-1") || !s.Has("live-2") || !s.Has("live-3") {
		t.Fatal("live entries should have been preserved")
	}
	// Expired key re-added after TTL counts as new again.
	if !s.Add("live-1", t0.Add(30*time.Minute)) {
		t.Fatal("expired live-1 should re-arm as new")
	}
	if !s.HasFresh("live-1", t0.Add(31*time.Minute), 5*time.Minute) {
		t.Fatal("HasFresh expected true")
	}
	if s.HasFresh("live-2", t0.Add(31*time.Minute), 5*time.Minute) {
		t.Fatal("HasFresh expected false for stale key")
	}
	if at, ok := s.At("live-1"); !ok || !at.Equal(t0.Add(30*time.Minute)) {
		t.Fatalf("At(live-1) = (%v, %v)", at, ok)
	}
	if pruned := s.PruneExpired(t0.Add(31*time.Minute), 5*time.Minute); pruned != 2 {
		t.Fatalf("PruneExpired = %d, want 2", pruned)
	}
	s.Forget("live-1")
	if s.Len() != 0 {
		t.Fatalf("Len after Forget = %d, want 0", s.Len())
	}
	s.Add("x", t0)
	s.Clear()
	if s.Len() != 0 {
		t.Fatalf("Len after Clear = %d, want 0", s.Len())
	}
}

func TestConcurrentLedgersRace(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0).UTC()
	var fs ledger.ConcurrentFirstSeenLedger
	var ss ledger.ConcurrentSeenSet
	var st ledger.ConcurrentStreakLedger
	var ts ledger.TimedSeenSet
	ts.SetTTL(time.Minute)

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 100 {
				k := fmt.Sprintf("k-%d", (id+i)%12)
				now := t0.Add(time.Duration(i) * time.Second)
				fs.Observe(k, now)
				fs.Seed(k, now.Add(-time.Second))
				fs.Seen(k, now)
				ss.Add(k)
				ss.Has(k)
				st.Hit(k)
				st.Count(k)
				st.Max()
				ts.Add(k, now)
				ts.HasFresh(k, now, 30*time.Second)
				if i%20 == 0 {
					fs.PruneExpired(now, 30*time.Second)
					ts.PruneExpired(now, 30*time.Second)
					ss.Forget(k)
					st.Reset(k)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestSingleflightCtxWaiterCancelAndPanicRecovery(t *testing.T) {
	var sf ledger.Singleflight[string]
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32

	ctx1, cancel1 := context.WithCancel(context.Background())
	res1 := make(chan error, 1)
	go func() {
		_, err := sf.Do(ctx1, func(context.Context) (string, error) {
			calls.Add(1)
			close(entered)
			<-release
			return "ok", nil
		})
		res1 <- err
	}()
	<-entered

	type out struct {
		val string
		err error
	}
	res2 := make(chan out, 1)
	go func() {
		v, err := sf.Do(context.Background(), func(context.Context) (string, error) {
			calls.Add(1)
			return "unexpected", nil
		})
		res2 <- out{v, err}
	}()

	// Waiter 3 cancels before flight completes.
	ctx3, cancel3 := context.WithCancel(context.Background())
	res3 := make(chan error, 1)
	go func() {
		_, err := sf.Do(ctx3, func(context.Context) (string, error) {
			return "unexpected", nil
		})
		res3 <- err
	}()

	time.Sleep(20 * time.Millisecond)
	cancel1()
	cancel3()
	if err := <-res1; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader cancel err = %v, want context.Canceled", err)
	}
	if err := <-res3; !errors.Is(err, context.Canceled) {
		t.Fatalf("waiter3 cancel err = %v, want context.Canceled", err)
	}

	close(release)
	got2 := <-res2
	if got2.err != nil || got2.val != "ok" {
		t.Fatalf("waiter2 = (%q, %v), want (ok, nil)", got2.val, got2.err)
	}
	if calls.Load() != 1 {
		t.Fatalf("fn calls = %d, want 1", calls.Load())
	}

	// Panic recovery must turn panic into error and allow subsequent calls.
	_, err := sf.Do(context.Background(), func(context.Context) (string, error) {
		panic("boom")
	})
	if err == nil {
		t.Fatal("expected error from panicked Singleflight.Do")
	}
	v, err := sf.Do(context.Background(), func(context.Context) (string, error) {
		return "recovered", nil
	})
	if err != nil || v != "recovered" {
		t.Fatalf("post-panic Do = (%q, %v), want (recovered, nil)", v, err)
	}
}

func TestSweepMemoAndKeyedMemoGetLiveAndReset(t *testing.T) {
	t.Run("SweepMemo_GetLive_skips_cache_on_error", func(t *testing.T) {
		var m ledger.SweepMemo[int]
		var calls atomic.Int32
		boom := errors.New("transient")
		if _, err := m.GetLive(context.Background(), func(context.Context) (int, error) {
			calls.Add(1)
			return 0, boom
		}); !errors.Is(err, boom) {
			t.Fatalf("first GetLive err = %v, want boom", err)
		}
		v, err := m.GetLive(context.Background(), func(context.Context) (int, error) {
			calls.Add(1)
			return 7, nil
		})
		if err != nil || v != 7 || calls.Load() != 2 {
			t.Fatalf("second GetLive = (%d, %v) calls=%d, want (7, nil) calls=2", v, err, calls.Load())
		}
		v, err = m.GetLive(context.Background(), func(context.Context) (int, error) {
			calls.Add(1)
			return 99, nil
		})
		if err != nil || v != 7 || calls.Load() != 2 {
			t.Fatalf("cached GetLive = (%d, %v) calls=%d, want (7, nil) calls=2", v, err, calls.Load())
		}
	})

	t.Run("SweepMemo_Reset_during_inflight_skips_stale_cache", func(t *testing.T) {
		var m ledger.SweepMemo[string]
		entered := make(chan struct{})
		release := make(chan struct{})
		done := make(chan string, 1)

		go func() {
			v, _ := m.GetLive(context.Background(), func(context.Context) (string, error) {
				close(entered)
				<-release
				return "stale", nil
			})
			done <- v
		}()
		<-entered
		m.Reset()
		close(release)
		if got := <-done; got != "stale" {
			t.Fatalf("inflight caller got %q, want stale", got)
		}
		v, err := m.GetLive(context.Background(), func(context.Context) (string, error) {
			return "fresh", nil
		})
		if err != nil || v != "fresh" {
			t.Fatalf("post-Reset GetLive = (%q, %v), want (fresh, nil)", v, err)
		}
	})

	t.Run("KeyedMemo_GetLive_concurrent_and_bounded", func(t *testing.T) {
		var km ledger.KeyedMemo[string, int]
		km.SetMaxEntries(4)
		var calls atomic.Int32
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v, err := km.GetLive(context.Background(), "alpha", func(context.Context) (int, error) {
					calls.Add(1)
					time.Sleep(10 * time.Millisecond)
					return 42, nil
				})
				if err != nil || v != 42 {
					t.Errorf("GetLive = (%d, %v)", v, err)
				}
			}()
		}
		wg.Wait()
		if calls.Load() != 1 {
			t.Fatalf("concurrent KeyedMemo calls = %d, want 1", calls.Load())
		}

		// Errors are not cached on GetLive.
		_, err := km.GetLive(context.Background(), "err-key", func(context.Context) (int, error) {
			return 0, errors.New("fail")
		})
		if err == nil {
			t.Fatal("expected error")
		}
		v, err := km.GetLive(context.Background(), "err-key", func(context.Context) (int, error) {
			return 11, nil
		})
		if err != nil || v != 11 {
			t.Fatalf("retry GetLive = (%d, %v), want (11, nil)", v, err)
		}

		// Bounded ceiling eviction.
		for i := range 6 {
			_, _ = km.Get(fmt.Sprintf("k-%d", i), func() (int, error) { return i, nil })
		}
		if km.Len() != 4 {
			t.Fatalf("KeyedMemo.Len() = %d, want 4", km.Len())
		}
		km.Forget("k-5")
		if km.Len() != 3 {
			t.Fatalf("KeyedMemo.Len() after Forget = %d, want 3", km.Len())
		}
		km.Reset()
		if km.Len() != 0 {
			t.Fatalf("KeyedMemo.Len() after Reset = %d, want 0", km.Len())
		}
	})
}
