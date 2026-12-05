package poolx

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestForEachBoundedOrderAndConcurrencyLimit(t *testing.T) {
	t.Parallel()

	items := make([]int, 24)
	for i := range items {
		items[i] = i
	}

	var cur atomic.Int32
	var maxSeen atomic.Int32
	results := ForEachBounded(t.Context(), 3, items, func(_ context.Context, v int) (int, error) {
		n := cur.Add(1)
		for {
			prev := maxSeen.Load()
			if n <= prev || maxSeen.CompareAndSwap(prev, n) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		cur.Add(-1)
		if v%7 == 0 {
			return 0, errors.New("divisible by 7")
		}
		return v * 10, nil
	})

	if len(results) != len(items) {
		t.Fatalf("len(results) = %d, want %d", len(results), len(items))
	}
	if maxSeen.Load() > 3 || maxSeen.Load() < 2 {
		t.Fatalf("max concurrent workers = %d, want in [2, 3]", maxSeen.Load())
	}
	for i, r := range results {
		if i%7 == 0 {
			if r.Err == nil || r.Panicked {
				t.Fatalf("slot %d expected normal error, got %+v", i, r)
			}
			continue
		}
		if r.Err != nil || r.Value != i*10 {
			t.Fatalf("slot %d = %+v, want Value=%d Err=nil", i, r, i*10)
		}
	}
}

func TestForEachBoundedPanicRecovery(t *testing.T) {
	t.Parallel()

	items := []string{"ok-0", "boom-1", "panic-nil-2", "ok-3", "ok-4"}
	results := ForEachBounded(t.Context(), 2, items, func(_ context.Context, s string) (string, error) {
		switch s {
		case "boom-1":
			panic("kaboom")
		case "panic-nil-2":
			panic(nil)
		default:
			return strings.ToUpper(s), nil
		}
	})

	if len(results) != len(items) {
		t.Fatalf("len(results) = %d, want %d", len(results), len(items))
	}
	if results[0].Err != nil || results[0].Value != "OK-0" {
		t.Fatalf("slot 0 = %+v", results[0])
	}
	if !results[1].Panicked || results[1].PanicVal != "kaboom" || len(results[1].Stack) == 0 {
		t.Fatalf("slot 1 expected panic details, got %+v", results[1])
	}
	var pe *PanicError
	if !errors.As(results[1].Err, &pe) || !strings.Contains(pe.Error(), "kaboom") {
		t.Fatalf("slot 1 Err = %v, want *PanicError wrapping kaboom", results[1].Err)
	}
	if !results[2].Panicked || results[2].Err == nil {
		t.Fatalf("slot 2 (panic(nil)) expected Panicked=true and non-nil Err, got %+v", results[2])
	}
	if results[3].Err != nil || results[3].Value != "OK-3" || results[4].Err != nil || results[4].Value != "OK-4" {
		t.Fatalf("sibling items failed after panic: %+v %+v", results[3], results[4])
	}
}

func TestForEachBoundedContextCancellationAndClamping(t *testing.T) {
	t.Parallel()

	// Empty items.
	if got := ForEachBounded[int, int](t.Context(), 4, nil, nil); got != nil {
		t.Fatalf("empty items got %v, want nil", got)
	}

	// Pre-cancelled context skips fn completely.
	cancelledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	var invoked atomic.Int32
	preCancelled := ForEachBounded(cancelledCtx, 4, []int{1, 2, 3}, func(context.Context, int) (int, error) {
		invoked.Add(1)
		return 1, nil
	})
	if invoked.Load() != 0 {
		t.Fatalf("pre-cancelled context invoked fn %d times", invoked.Load())
	}
	for i, r := range preCancelled {
		if !errors.Is(r.Err, context.Canceled) {
			t.Fatalf("pre-cancelled slot %d err = %v, want context.Canceled", i, r.Err)
		}
	}

	// Mid-flight cancellation skips remaining items and populates ctx.Err() in their slots.
	midCtx, midCancel := context.WithCancel(t.Context())
	started := make(chan struct{})
	var midCalls atomic.Int32
	midRes := ForEachBounded(midCtx, 1, []int{0, 1, 2, 3, 4}, func(_ context.Context, i int) (int, error) {
		midCalls.Add(1)
		if i == 0 {
			close(started)
			midCancel()
		}
		return i + 100, nil
	})
	<-started
	if midCalls.Load() != 1 {
		t.Fatalf("mid-cancelled pool invoked fn %d times, want 1", midCalls.Load())
	}
	if midRes[0].Value != 100 || midRes[0].Err != nil {
		t.Fatalf("slot 0 = %+v, want Value=100 Err=nil", midRes[0])
	}
	for i := 1; i < len(midRes); i++ {
		if !errors.Is(midRes[i].Err, context.Canceled) {
			t.Fatalf("slot %d err = %v, want context.Canceled", i, midRes[i].Err)
		}
	}

	// Non-positive limit clamps to 1; nil ctx treated as Background; nil fn returns error.
	var nilCtx context.Context
	clamped := ForEachBounded(nilCtx, 0, []int{1, 2}, func(_ context.Context, v int) (int, error) {
		return v * 2, nil
	})
	if clamped[0].Value != 2 || clamped[1].Value != 4 {
		t.Fatalf("clamped limit=0 results = %+v", clamped)
	}

	nilFnRes := ForEachBounded[int, int](t.Context(), 2, []int{1}, nil)
	if nilFnRes[0].Err == nil {
		t.Fatal("expected error for nil worker func")
	}

	// RunBounded convenience wrapper.
	errs := RunBounded(t.Context(), 100, []string{"a", "b"}, func(_ context.Context, s string) error {
		if s == "b" {
			return errors.New("bad b")
		}
		return nil
	})
	if len(errs) != 2 || errs[0] != nil || errs[1] == nil {
		t.Fatalf("RunBounded = %v", errs)
	}
	if got := RunBounded[string](t.Context(), 2, nil, nil); got != nil {
		t.Fatalf("RunBounded empty = %v, want nil", got)
	}
}
