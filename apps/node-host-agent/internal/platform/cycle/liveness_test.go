// liveness_test.go — unit tests for Beat.StaleAfter, Liveness
// child Attach/detach, Exempt propagation, and Fallbacks aggregation.
package cycle

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestBeatStaleAfter(t *testing.T) {
	var nilBeat *Beat
	if got := nilBeat.StaleAfter(); got != 0 {
		t.Fatalf("nil Beat.StaleAfter() = %v, want 0", got)
	}
	var b Beat
	if got := b.StaleAfter(); got != 0 {
		t.Fatalf("unset StaleAfter() = %v, want 0", got)
	}
	l := NewLiveness()
	reg := l.RegisterLoop("slow", time.Hour, time.Minute)
	want := 3*time.Hour + time.Minute
	if got := reg.StaleAfter(); got != want {
		t.Fatalf("StaleAfter() = %v, want %v", got, want)
	}
}

func TestLivenessAttachAndDetach(t *testing.T) {
	parent := NewLiveness()
	child := NewLiveness()

	b1 := parent.RegisterLoop("parent", time.Minute, time.Minute)
	b2 := child.RegisterLoop("child", time.Hour, time.Minute)

	detach := parent.Attach(child)
	// Attaching the same child twice is a no-op.
	dupDetach := parent.Attach(child)

	if got := parent.LoopCount(); got != 2 {
		t.Fatalf("LoopCount() = %d, want 2", got)
	}
	beats := parent.LoopBeats()
	if len(beats) != 2 || beats[0] != b1 || beats[1] != b2 {
		t.Fatalf("LoopBeats() = %v, want [%p, %p]", beats, b1, b2)
	}

	// Duplicate detach must not remove the child.
	dupDetach()
	if got := parent.LoopCount(); got != 2 {
		t.Fatalf("LoopCount() after dupDetach = %d, want 2", got)
	}

	// Real detach removes the child.
	detach()
	if got := parent.LoopCount(); got != 1 {
		t.Fatalf("LoopCount() after detach = %d, want 1", got)
	}
}

func TestLivenessExempt(t *testing.T) {
	parent := NewLiveness()
	child := NewLiveness()
	parent.RegisterLoop("p", time.Minute, time.Minute)
	child.RegisterLoop("c", time.Minute, time.Minute)
	parent.Attach(child)

	if parent.IsExempt() || child.IsExempt() {
		t.Fatal("new registries must not be exempt")
	}

	// Exempting child hides only child's loops.
	child.Exempt()
	if !child.IsExempt() {
		t.Fatal("child.IsExempt() = false after Exempt()")
	}
	if got := parent.LoopCount(); got != 1 {
		t.Fatalf("LoopCount() with exempt child = %d, want 1", got)
	}

	// Exempting parent hides the entire subtree.
	Exempt(WithLiveness(context.Background(), parent))
	if !parent.IsExempt() {
		t.Fatal("parent.IsExempt() = false after Exempt(ctx)")
	}
	if got := parent.LoopCount(); got != 0 {
		t.Fatalf("LoopCount() with exempt parent = %d, want 0", got)
	}
	if beats := parent.LoopBeats(); beats != nil {
		t.Fatalf("LoopBeats() with exempt parent = %v, want nil", beats)
	}
	// Exempt(plainCtx) is a safe no-op.
	Exempt(context.Background())
}

func TestLivenessFallbacks(t *testing.T) {
	// Empty registry returns its own fallback beat.
	root := NewLiveness()
	if fbs := root.Fallbacks(); len(fbs) != 1 || fbs[0] != root.Fallback() {
		t.Fatalf("empty root Fallbacks() = %v, want [%p]", fbs, root.Fallback())
	}

	// Child with no loops + empty root: root has attached children so it
	// recurses into childNoLoop (whose fallback beat is what Heartbeat(ctx)
	// inside that child actually stamps — returning root.Fallback() would
	// falsely report 503 after 15m when all children are bare-Heartbeat loopers).
	childNoLoop := NewLiveness()
	root.Attach(childNoLoop)
	if fbs := root.Fallbacks(); len(fbs) != 1 || fbs[0] != childNoLoop.Fallback() {
		t.Fatalf("root+empty child Fallbacks() = %v, want [%p]", fbs, childNoLoop.Fallback())
	}

	// Add a second child WITH a loop: now root has childLoops > 0, so
	// root recurses — childWithLoop has a loop (no fallback),
	// childNoLoop has no loops (its fallback is returned).
	childWithLoop := NewLiveness()
	childWithLoop.RegisterLoop("worker", time.Minute, time.Minute)
	root.Attach(childWithLoop)
	fbs := root.Fallbacks()
	if len(fbs) != 1 || fbs[0] != childNoLoop.Fallback() {
		t.Fatalf("mixed children Fallbacks() = %v, want [%p]", fbs, childNoLoop.Fallback())
	}

	// Exempt childNoLoop -> skipped, no fallbacks left.
	childNoLoop.Exempt()
	if fbs := root.Fallbacks(); len(fbs) != 0 {
		t.Fatalf("after childNoLoop.Exempt(), Fallbacks() = %v, want empty", fbs)
	}
}

func TestLivenessUnregister(t *testing.T) {
	l := NewLiveness()
	l.Unregister(nil) // safe no-op
	b := l.RegisterLoop("a", time.Minute, time.Minute)
	if l.LoopCount() != 1 {
		t.Fatalf("LoopCount() = %d, want 1", l.LoopCount())
	}
	l.Unregister(b)
	if l.LoopCount() != 0 {
		t.Fatalf("LoopCount() after Unregister = %d, want 0", l.LoopCount())
	}
	// Double-unregister is a safe no-op.
	l.Unregister(b)
}

func TestEveryExemptAndRunWithHeartbeat(t *testing.T) {
	l := NewLiveness()
	ctx, cancel := context.WithCancel(WithLiveness(context.Background(), l))
	defer cancel()

	// Heartbeat outside/inside liveness ctx.
	Heartbeat(context.Background()) // no-op
	Heartbeat(ctx)

	var ran bool
	RunWithHeartbeat(ctx, 5*time.Millisecond, func(c context.Context) {
		time.Sleep(15 * time.Millisecond)
		ran = true
	})
	if !ran {
		t.Fatal("RunWithHeartbeat did not run fn")
	}

	var calls int
	looper := EveryExempt("aux-watch", time.Hour, func(context.Context) {
		calls++
		cancel()
	})
	looper.Run(ctx)
	if calls != 1 {
		t.Fatalf("EveryExempt calls = %d, want 1", calls)
	}
	if !l.IsExempt() {
		t.Fatal("EveryExempt.Run did not exempt ctx liveness")
	}
}

func TestBeatTimexDelegationAndStale(t *testing.T) {
	var clk atomic.Int64
	l := NewLivenessWithClock(func() time.Duration {
		return time.Duration(clk.Load())
	})
	b := l.RegisterLoop("unit", time.Minute, time.Minute)
	if b.Stamped() {
		t.Fatal("new Beat must report Stamped()=false")
	}
	if b.Stale(time.Minute) {
		t.Fatal("never-stamped Beat must not report Stale")
	}
	b.Stamp()
	if !b.Stamped() || b.Age() != 0 {
		t.Fatalf("fresh Beat Stamped=%v Age=%v, want true, 0", b.Stamped(), b.Age())
	}
	clk.Add(int64(LivenessFloor + time.Second))
	if b.Age() != LivenessFloor+time.Second {
		t.Fatalf("Beat.Age() = %v, want %v", b.Age(), LivenessFloor+time.Second)
	}
	if !b.Stale(time.Minute) {
		t.Fatal("expired Beat must report Stale()=true")
	}
	b.Stamp()
	if b.Stale(time.Minute) || b.Age() != 0 {
		t.Fatalf("re-stamped Beat Stale=%v Age=%v", b.Stale(time.Minute), b.Age())
	}

	// Nil safety.
	var nilBeat *Beat
	nilBeat.Stamp()
	if nilBeat.Stamped() || nilBeat.Age() != 0 || nilBeat.Stale(time.Minute) {
		t.Fatal("nil Beat methods must stay false/zero")
	}
}

func TestRunnerAttachesBeatForHeartbeatAndRunWithHeartbeat(t *testing.T) {
	var clk atomic.Int64
	l := NewLivenessWithClock(func() time.Duration {
		return time.Duration(clk.Load())
	})
	ctx, cancel := context.WithCancel(WithLiveness(context.Background(), l))
	defer cancel()

	var initialAge, afterHeartbeat, afterRunWithHB time.Duration
	r := Every("long-op", time.Hour, func(c context.Context) {
		beats := l.LoopBeats()
		if len(beats) != 1 {
			t.Fatalf("LoopBeats() len = %d, want 1", len(beats))
		}
		// Advance clock by 1h to observe Heartbeat and RunWithHeartbeat resetting Age to 0.
		clk.Add(int64(time.Hour))
		initialAge = beats[0].Age()

		Heartbeat(c)
		afterHeartbeat = beats[0].Age()

		clk.Add(int64(time.Hour))
		RunWithHeartbeat(c, 5*time.Millisecond, func(context.Context) {
			deadline := time.Now().Add(time.Second)
			for beats[0].Age() > 0 {
				if time.Now().After(deadline) {
					t.Fatal("RunWithHeartbeat did not reset Runner loop beat Age")
				}
				time.Sleep(2 * time.Millisecond)
			}
			afterRunWithHB = beats[0].Age()
		})
		cancel()
	})
	r.Run(ctx)

	if initialAge != time.Hour || afterHeartbeat != 0 {
		t.Fatalf("Heartbeat(ctx) inside Runner.Run did not refresh loop beat: initialAge=%v after=%v", initialAge, afterHeartbeat)
	}
	if afterRunWithHB != 0 {
		t.Fatalf("RunWithHeartbeat did not refresh loop beat: age=%v", afterRunWithHB)
	}
	if l.Fallback().Stamped() {
		t.Fatal("l.Fallback().Stamped() = true, want false (Runner must stamp loop beat, not fallback)")
	}
}

type funcLooper struct {
	name string
	fn   func(context.Context)
}

func (f funcLooper) Name() string            { return f.name }
func (f funcLooper) Run(ctx context.Context) { f.fn(ctx) }

func TestWithLivenessClearsOuterRunnerBeat(t *testing.T) {
	var clk atomic.Int64
	now := func() time.Duration { return time.Duration(clk.Load()) }
	parent := NewLivenessWithClock(now)
	ctx, cancel := context.WithCancel(WithLiveness(context.Background(), parent))
	defer cancel()

	r := Every("outer", time.Hour, func(outerCtx context.Context) {
		beats := parent.LoopBeats()
		if len(beats) != 1 {
			t.Fatalf("outer LoopBeats() len = %d, want 1", len(beats))
		}
		outerBeat := beats[0]

		// Direct WithLiveness inside Runner must stamp child fallback, not outerBeat.
		clk.Add(int64(time.Hour))
		child := NewLivenessWithClock(now)
		Heartbeat(WithLiveness(outerCtx, child))
		if !child.Fallback().Stamped() || child.Fallback().Age() != 0 {
			t.Fatal("WithLiveness child fallback was not stamped by Heartbeat")
		}
		if outerBeat.Age() != time.Hour {
			t.Fatalf("Heartbeat on WithLiveness child misrouted to outer Runner Beat (age=%v)", outerBeat.Age())
		}

		// Nested RunAll custom Looper inside Runner must stamp its own child Liveness, not outerBeat.
		RunAll(outerCtx, funcLooper{
			name: "nested-custom",
			fn: func(cctx context.Context) {
				defer cancel()
				cl := LivenessFrom(cctx)
				if cl == nil {
					t.Fatal("RunAll child missing LivenessFrom(ctx)")
				}
				Heartbeat(cctx)
				if !cl.Fallback().Stamped() {
					t.Fatal("nested RunAll custom looper Heartbeat did not stamp its own child fallback")
				}
			},
		})
		if outerBeat.Age() != time.Hour {
			t.Fatalf("nested RunAll custom looper Heartbeat misrouted to outer Runner Beat (age=%v)", outerBeat.Age())
		}
	})
	r.Run(ctx)
}
