// liveness_test.go — the /healthz liveness contracts behind NHA-2:
// (1) a cycle.Runner beat cannot outlive its loop — Run
// unregisters it on exit, while a loop hung INSIDE fn keeps its
// beat and stays a genuine liveness failure; (2) the supervisor
// renews the whole Liveness registry before every Run attempt, so
// a panic-recovered restart starts from fresh stamps instead of
// inheriting the dead run's age.
package agent

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
)

func TestRunnerBeatUnregisteredOnLoopExit(t *testing.T) {
	l := cycle.NewLiveness()
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	hung := make(chan struct{})
	done := make(chan struct{})
	r := cycle.Every("wedged-loop", time.Hour, func(context.Context) {
		close(started)
		<-hung
	})
	go func() {
		r.Run(cycle.WithLiveness(ctx, l))
		close(done)
	}()
	<-started

	// Inside fn the beat is registered with the loop's own budget —
	// a slow or hung cycle must stay judged, never silently exempt.
	if got := len(l.LoopBeats()); got != 1 {
		t.Fatalf("LoopBeats() during run=%d want 1", got)
	}

	// ctx cancelled while the loop is hung INSIDE fn: Run cannot
	// reach the unregister defer, so the beat must REMAIN — a
	// genuinely hung loop is exactly what /healthz exists to catch.
	cancel()
	if got := len(l.LoopBeats()); got != 1 {
		t.Fatalf("LoopBeats() after cancel with fn still hung=%d want 1", got)
	}

	close(hung)
	<-done
	// Exit → beat gone. An orphaned beat keeps its last stamp
	// forever and would hold /healthz at 503 permanently after the
	// staleness budget, getting a healthy agent killed.
	if got := len(l.LoopBeats()); got != 0 {
		t.Fatalf("LoopBeats() after Run exit=%d want 0 — an "+
			"orphaned beat wedges /healthz permanently", got)
	}
}

func TestUnregisterUnknownBeatIsNoop(t *testing.T) {
	l := cycle.NewLiveness()
	beat := l.RegisterLoop("once", time.Minute, time.Minute)
	l.Unregister(beat)
	l.Unregister(beat) // double unregister — race-safe no-op
	l.Unregister(nil)
	if got := l.LoopCount(); got != 0 {
		t.Fatalf("LoopCount()=%d want 0 after unregister", got)
	}
	// The fallback beat survives — bare Heartbeat callers judge on
	// it for the registry's whole lifetime.
	if l.Fallback() == nil {
		t.Fatal("Fallback() must never be nil")
	}
}

func TestSuperviseRenewsLivenessPerRestart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	sub := &earlyReturnSubsystem{ran: make(chan struct{})}
	a := New(Config{Subsystems: []Subsystem{sub}})
	a.backoffInitial = 50 * time.Millisecond
	var wg sync.WaitGroup
	a.supervise(ctx, &wg)
	defer func() {
		cancel()
		wg.Wait()
	}()

	var sb *subBeat
	waitFor(t, "subBeat registered", func() bool {
		a.beats.Range(func(_, v any) bool {
			if b, ok := v.(*subBeat); ok {
				sb = b
				return false
			}
			return true
		})
		return sb != nil
	})

	// Attempt 1: fresh registry stamped at run entry.
	var first *cycle.Liveness
	waitFor(t, "first liveness installed", func() bool {
		first = sb.live.Load()
		return first != nil
	})
	waitFor(t, "first entry stamp", func() bool {
		return first.Fallback().Stamped()
	})

	// Run returned while ctx is live → restart counted → attempt 2
	// must get a NEW registry. The bug this pins: one registry kept
	// for the supervisor goroutine's whole life means the dead
	// run's stamps age forever — /healthz goes 503 permanently
	// ~15 minutes after ANY recovery and the kubelet/systemd
	// watchdog kills an agent whose loops are fine.
	waitFor(t, "restart counted", func() bool {
		return testutil.ToFloat64(
			a.restarts.WithLabelValues("early-return")) >= 1
	})
	var second *cycle.Liveness
	waitFor(t, "liveness renewed per restart", func() bool {
		second = sb.live.Load()
		return second != nil && second != first
	})

	// The renewed registry carries no dead beats and gets a fresh
	// run-entry stamp on the new attempt.
	waitFor(t, "renewed entry stamp", func() bool {
		return second.Fallback().Stamped()
	})
	if got := len(second.LoopBeats()); got != 0 {
		t.Fatalf("renewed registry carries %d loop beats want 0", got)
	}
}

func TestRunnerRunWithHeartbeatKeepsLivenessHealthy(t *testing.T) {
	a := &Agent{}
	sb := &subBeat{}
	sb.active.Store(true)
	var clk atomic.Int64
	live := cycle.NewLivenessWithClock(func() time.Duration {
		return time.Duration(clk.Load())
	})
	sb.live.Store(live)
	a.beats.Store("kinedb", sb)

	ctx, cancel := context.WithCancel(cycle.WithLiveness(context.Background(), live))
	defer cancel()

	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	r := cycle.Every("repack", time.Hour, func(c context.Context) {
		cycle.RunWithHeartbeat(c, 5*time.Millisecond, func(context.Context) {
			close(entered)
			<-release
		})
	})
	go func() {
		r.Run(ctx)
		close(done)
	}()

	<-entered
	beats := live.LoopBeats()
	if len(beats) != 1 {
		t.Fatalf("LoopBeats() len = %d, want 1", len(beats))
	}
	// Advance clock by 24h so the initial entry beat exceeds its staleness budget;
	// RunWithHeartbeat inside Runner.Run must stamp THIS loop beat (not l.fallback)
	// so livenessWedged recovers to false.
	clk.Add(int64(24 * time.Hour))
	waitFor(t, "RunWithHeartbeat refreshes loop beat", func() bool {
		return !a.livenessWedged()
	})

	cancel()
	close(release)
	<-done
}

func TestSupervisorBeatsDistinctOnDuplicateSubsystemNames(t *testing.T) {
	s1 := &earlyReturnSubsystem{ran: make(chan struct{})}
	s2 := &earlyReturnSubsystem{ran: make(chan struct{})}
	a := New(Config{Subsystems: []Subsystem{s1, s2}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	a.supervise(ctx, &wg)
	defer wg.Wait()

	waitFor(t, "both duplicate-name subBeats stored", func() bool {
		var count int
		a.beats.Range(func(_, _ any) bool { count++; return true })
		return count == 2
	})
	cancel()
}
