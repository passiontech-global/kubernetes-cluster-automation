package cycle

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestName(t *testing.T) {
	r := Every("probe", time.Minute, func(context.Context) {})
	if got := r.Name(); got != "probe" {
		t.Fatalf("Name()=%q want %q", got, "probe")
	}
}

func TestEveryRunsImmediately(t *testing.T) {
	called := make(chan struct{}, 1)
	r := Every("immediate", time.Hour, func(context.Context) {
		select {
		case called <- struct{}{}:
		default:
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	// Interval is an hour — only the up-front call can have run.
	deadline := time.After(5 * time.Second)
	select {
	case <-called:
	case <-deadline:
		t.Fatal("fn never ran")
	}
	cancel()
	select {
	case <-done:
	case <-deadline:
		t.Fatal("Run did not return after cancel")
	}
}

func TestEveryTicksAtInterval(t *testing.T) {
	var calls atomic.Int64
	reached := make(chan struct{})
	r := Every("ticks", 20*time.Millisecond, func(context.Context) {
		if calls.Add(1) == 3 {
			close(reached)
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not return after cancel")
		}
	}()

	// Immediate call + at least two ticks (~40ms) — generous deadline
	// for slow CI.
	select {
	case <-reached:
	case <-time.After(5 * time.Second):
		t.Fatalf("fn ran %d times, want >=3 (immediate + ticks)",
			calls.Load())
	}
}

func TestEveryStopsTickingAfterCancel(t *testing.T) {
	var calls atomic.Int64
	first := make(chan struct{}, 1)
	r := Every("stop", 10*time.Millisecond, func(context.Context) {
		calls.Add(1)
		select {
		case first <- struct{}{}:
		default:
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	deadline := time.After(5 * time.Second)
	select {
	case <-first:
	case <-deadline:
		t.Fatal("fn never ran")
	}
	cancel()
	select {
	case <-done:
	case <-deadline:
		t.Fatal("Run did not return after cancel")
	}
	// Run has already returned; drain any buffered first-call signal and
	// confirm no residual tick fires after cancel.
	select {
	case <-first:
	default:
	}
	got := calls.Load()
	select {
	case <-first:
		t.Fatalf("fn kept running after cancel: %d → %d", got, calls.Load())
	case <-time.After(25 * time.Millisecond):
	}
	if calls.Load() != got {
		t.Fatalf("fn kept running after cancel: %d → %d", got, calls.Load())
	}
}

func TestIdleBlocksUntilCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { Idle(ctx); close(done) }()

	select {
	case <-done:
		t.Fatal("Idle returned before ctx cancel")
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Idle did not return after cancel")
	}
}
