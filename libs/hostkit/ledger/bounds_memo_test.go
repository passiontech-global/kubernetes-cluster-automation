package ledger_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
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
	synctest.Test(t, func(t *testing.T) {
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

		synctest.Wait()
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
	})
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

func TestTimedSeenSetAddWithPruneAndSaturatedStress(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0).UTC()
	var s ledger.TimedSeenSet
	s.SetTTL(10 * time.Minute)
	s.SetMaxEntries(ledger.DefaultMaxEntries)

	if !s.AddWithPrune("old", t0) {
		t.Fatal("expected old to be new")
	}
	if s.AddWithPrune("old", t0.Add(5*time.Minute)) {
		t.Fatal("expected old to be duplicate within TTL")
	}
	// After TTL elapses, AddWithPrune periodically prunes expired entries.
	if !s.AddWithPrune("fresh", t0.Add(11*time.Minute)) {
		t.Fatal("expected fresh to be new")
	}
	if s.Has("old") {
		t.Fatal("expected expired entry old to be pruned by AddWithPrune")
	}

	s.Clear()
	// Stress saturated inserts under TTL: 20,000 unique inserts at cap=10,000
	// within 10m TTL must run in O(N log N) without O(N^2) map scans.
	const total = ledger.DefaultMaxEntries * 2
	for i := range total {
		k := fmt.Sprintf("sat-%05d", i)
		if !s.Add(k, t0.Add(time.Duration(i)*time.Millisecond)) {
			t.Fatalf("saturated Add(%s) = false", k)
		}
	}
	if s.Len() != ledger.DefaultMaxEntries {
		t.Fatalf("Len() = %d, want %d", s.Len(), ledger.DefaultMaxEntries)
	}
	if s.Has("sat-00000") || !s.Has(fmt.Sprintf("sat-%05d", total-1)) {
		t.Fatal("saturated eviction did not keep newest entries")
	}
}

func BenchmarkTimedSeenSetSaturatedAdd(b *testing.B) {
	t0 := time.Unix(1_700_000_000, 0).UTC()
	var s ledger.TimedSeenSet
	s.SetTTL(time.Hour)
	s.SetMaxEntries(ledger.DefaultMaxEntries)
	for i := range ledger.DefaultMaxEntries {
		s.Add(fmt.Sprintf("seed-%05d", i), t0.Add(time.Duration(i)*time.Millisecond))
	}
	b.ResetTimer()
	for i := range b.N {
		s.Add(fmt.Sprintf("bench-%d", i), t0.Add(time.Duration(ledger.DefaultMaxEntries+i)*time.Millisecond))
	}
}

func TestMemoAllWaitersCancelAndResetForgetCancellation(t *testing.T) {
	t.Run("Singleflight_all_waiters_cancelled_cancels_flight_and_detaches", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var sf ledger.Singleflight[string]
			started := make(chan struct{})
			flightCancelled := make(chan struct{})

			ctx1, cancel1 := context.WithCancel(context.Background())
			ctx2, cancel2 := context.WithCancel(context.Background())
			err1 := make(chan error, 1)
			err2 := make(chan error, 1)

			go func() {
				_, err := sf.Do(ctx1, func(flightCtx context.Context) (string, error) {
					close(started)
					<-flightCtx.Done()
					close(flightCancelled)
					return "", flightCtx.Err()
				})
				err1 <- err
			}()
			<-started

			go func() {
				_, err := sf.Do(ctx2, func(context.Context) (string, error) {
					return "unexpected", nil
				})
				err2 <- err
			}()
			synctest.Wait()

			// Cancel 1 of 2 waiters: flight must stay alive.
			cancel1()
			if err := <-err1; !errors.Is(err, context.Canceled) {
				t.Fatalf("waiter1 err = %v, want Canceled", err)
			}
			synctest.Wait()
			select {
			case <-flightCancelled:
				t.Fatal("flight cancelled while second waiter still active")
			default:
			}

			// Cancel last waiter: flightCtx must be cancelled and flight detached.
			cancel2()
			if err := <-err2; !errors.Is(err, context.Canceled) {
				t.Fatalf("waiter2 err = %v, want Canceled", err)
			}
			select {
			case <-flightCancelled:
			case <-time.After(time.Second):
				t.Fatal("flightCtx was not cancelled after all waiters cancelled")
			}

			// Fresh caller immediately starts a new uncancelled flight.
			v, err := sf.Do(context.Background(), func(flightCtx context.Context) (string, error) {
				if flightCtx.Err() != nil {
					return "", flightCtx.Err()
				}
				return "fresh", nil
			})
			if err != nil || v != "fresh" {
				t.Fatalf("fresh Do = (%q, %v), want (fresh, nil)", v, err)
			}
		})
	})

	t.Run("SweepMemo_all_waiters_cancel_and_Reset_cancels_flight", func(t *testing.T) {
		var m ledger.SweepMemo[string]
		started := make(chan struct{})
		cancelled := make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := m.GetCtx(ctx, func(flightCtx context.Context) (string, error) {
				close(started)
				<-flightCtx.Done()
				close(cancelled)
				return "", flightCtx.Err()
			})
			errCh <- err
		}()
		<-started
		cancel()
		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("GetCtx err = %v, want Canceled", err)
		}
		select {
		case <-cancelled:
		case <-time.After(time.Second):
			t.Fatal("SweepMemo flightCtx not cancelled on all-waiters cancel")
		}

		// Next GetCtx must NOT serve cached context.Canceled error.
		started2 := make(chan struct{})
		cancelled2 := make(chan struct{})
		done2 := make(chan error, 1)
		go func() {
			_, err := m.GetCtx(context.Background(), func(flightCtx context.Context) (string, error) {
				close(started2)
				<-flightCtx.Done()
				close(cancelled2)
				return "", flightCtx.Err()
			})
			done2 <- err
		}()
		<-started2
		m.Reset()
		select {
		case <-cancelled2:
		case <-time.After(time.Second):
			t.Fatal("SweepMemo.Reset did not cancel in-flight ctx")
		}
		<-done2

		v, err := m.GetCtx(context.Background(), func(context.Context) (string, error) {
			return "ok", nil
		})
		if err != nil || v != "ok" {
			t.Fatalf("post-Reset GetCtx = (%q, %v), want (ok, nil)", v, err)
		}
	})

	t.Run("KeyedMemo_Forget_Reset_and_all_waiters_cancel", func(t *testing.T) {
		var km ledger.KeyedMemo[string, string]
		startedA := make(chan struct{})
		cancelledA := make(chan struct{})
		startedB := make(chan struct{})
		cancelledB := make(chan struct{})
		releaseB := make(chan struct{})

		doneA := make(chan error, 1)
		go func() {
			_, err := km.GetCtx(context.Background(), "A", func(flightCtx context.Context) (string, error) {
				close(startedA)
				<-flightCtx.Done()
				close(cancelledA)
				return "", flightCtx.Err()
			})
			doneA <- err
		}()
		doneB := make(chan string, 1)
		go func() {
			v, _ := km.GetCtx(context.Background(), "B", func(flightCtx context.Context) (string, error) {
				close(startedB)
				select {
				case <-flightCtx.Done():
					close(cancelledB)
					return "", flightCtx.Err()
				case <-releaseB:
					return "val-B", nil
				}
			})
			doneB <- v
		}()
		<-startedA
		<-startedB

		// Forget("A") cancels only A's flightCtx, leaving B untouched.
		km.Forget("A")
		select {
		case <-cancelledA:
		case <-time.After(time.Second):
			t.Fatal("Forget(A) did not cancel A's flightCtx")
		}
		<-doneA
		select {
		case <-cancelledB:
			t.Fatal("Forget(A) cancelled unrelated key B")
		case <-time.After(15 * time.Millisecond):
		}
		close(releaseB)
		if gotB := <-doneB; gotB != "val-B" {
			t.Fatalf("key B = %q, want val-B", gotB)
		}

		// All waiters cancelling on key C cancels C's flightCtx and does not cache Canceled.
		ctxC, cancelC := context.WithCancel(context.Background())
		startedC := make(chan struct{})
		cancelledC := make(chan struct{})
		doneC := make(chan error, 1)
		go func() {
			_, err := km.GetCtx(ctxC, "C", func(flightCtx context.Context) (string, error) {
				close(startedC)
				<-flightCtx.Done()
				close(cancelledC)
				return "", flightCtx.Err()
			})
			doneC <- err
		}()
		<-startedC
		cancelC()
		<-doneC
		select {
		case <-cancelledC:
		case <-time.After(time.Second):
			t.Fatal("all-waiters cancel on key C did not cancel flightCtx")
		}

		// Reset cancels all remaining in-flight keys.
		startedD := make(chan struct{})
		cancelledD := make(chan struct{})
		doneD := make(chan error, 1)
		go func() {
			_, err := km.GetLive(context.Background(), "D", func(flightCtx context.Context) (string, error) {
				close(startedD)
				<-flightCtx.Done()
				close(cancelledD)
				return "", flightCtx.Err()
			})
			doneD <- err
		}()
		<-startedD
		km.Reset()
		select {
		case <-cancelledD:
		case <-time.After(time.Second):
			t.Fatal("Reset did not cancel in-flight key D")
		}
		<-doneD

		vC, err := km.GetCtx(context.Background(), "C", func(context.Context) (string, error) {
			return "fresh-C", nil
		})
		if err != nil || vC != "fresh-C" {
			t.Fatalf("post-cancel GetCtx(C) = (%q, %v), want (fresh-C, nil)", vC, err)
		}
	})

	t.Run("concurrent_memo_cancel_forget_reset_race", func(t *testing.T) {
		var sf ledger.Singleflight[int]
		var sm ledger.SweepMemo[int]
		var km ledger.KeyedMemo[int, int]
		var wg sync.WaitGroup
		for g := range 8 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for i := range 50 {
					ctx, cancel := context.WithTimeout(context.Background(), time.Duration((i%3)+1)*time.Millisecond)
					_, _ = sf.Do(ctx, func(fctx context.Context) (int, error) {
						select {
						case <-fctx.Done():
							return 0, fctx.Err()
						case <-time.After(2 * time.Millisecond):
							return i, nil
						}
					})
					_, _ = sm.GetLive(ctx, func(fctx context.Context) (int, error) {
						select {
						case <-fctx.Done():
							return 0, fctx.Err()
						case <-time.After(2 * time.Millisecond):
							return i, nil
						}
					})
					_, _ = km.GetCtx(ctx, (id+i)%5, func(fctx context.Context) (int, error) {
						select {
						case <-fctx.Done():
							return 0, fctx.Err()
						case <-time.After(2 * time.Millisecond):
							return i, nil
						}
					})
					cancel()
					if i%10 == 0 {
						sm.Reset()
						km.Forget((id + i) % 5)
					}
					if i%25 == 0 {
						km.Reset()
					}
				}
			}(g)
		}
		wg.Wait()
	})
}

func TestMemoNilContextDefaultsToBackground(t *testing.T) {
	var sf ledger.Singleflight[int]
	//nolint:staticcheck // intentionally testing nil context normalization
	v, err := sf.Do(nil, func(ctx context.Context) (int, error) {
		if ctx == nil {
			t.Fatal("expected non-nil flight context")
		}
		return 1, nil
	})
	if err != nil || v != 1 {
		t.Fatalf("Singleflight.Do(nil) = (%d, %v), want (1, nil)", v, err)
	}

	var sm ledger.SweepMemo[int]
	//nolint:staticcheck // intentionally testing nil context normalization
	v, err = sm.GetCtx(nil, func(ctx context.Context) (int, error) {
		if ctx == nil {
			t.Fatal("expected non-nil memo context")
		}
		return 2, nil
	})
	if err != nil || v != 2 {
		t.Fatalf("SweepMemo.GetCtx(nil) = (%d, %v), want (2, nil)", v, err)
	}

	var km ledger.KeyedMemo[string, int]
	//nolint:staticcheck // intentionally testing nil context normalization
	v, err = km.GetCtx(nil, "k", func(ctx context.Context) (int, error) {
		if ctx == nil {
			t.Fatal("expected non-nil keyed memo context")
		}
		return 3, nil
	})
	if err != nil || v != 3 {
		t.Fatalf("KeyedMemo.GetCtx(nil) = (%d, %v), want (3, nil)", v, err)
	}
}
