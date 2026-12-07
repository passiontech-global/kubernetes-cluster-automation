// Package cycle is the shared periodic-runner every agent subsystem
// used to hand-roll: invoke fn immediately, then every interval,
// until ctx is cancelled.
//
// Runner deliberately does NOT import internal/agent — platform
// packages must stay a leaf. Its Name/Run pair structurally
// satisfies agent.Subsystem, so a *Runner (or a subsystem delegating
// to one) can be appended to agent.Config.Subsystems as-is.
package cycle

import (
	"context"
	"runtime/debug"
	"time"
)

// Runner drives fn on a fixed cadence. Construct via Every.
type Runner struct {
	name     string
	interval time.Duration
	budget   time.Duration
	fn       func(context.Context)
	stretch  func(time.Time) bool
}

// WithStretch configures an optional adaptive stretch predicate. While
// stretch(time.Now()) returns true, the wait between ticks doubles (2x) so
// non-emergency pollers shed API load during pressure.
func (r *Runner) WithStretch(stretch func(time.Time) bool) *Runner {
	r.stretch = stretch
	return r
}

// Every returns a Runner that calls fn once up front, then on every
// interval tick, until ctx is cancelled. The immediate first call is
// the run-immediately contract every converted loop kept (first sweep
// at pod start, then sleep). interval must be > 0 — a non-positive
// interval panics in time.NewTicker, same as the hand-rolled loops
// this replaces.
func Every(name string, interval time.Duration, fn func(context.Context)) *Runner {
	return &Runner{name: name, interval: interval,
		budget: DefaultCycleBudget, fn: fn}
}

// EverySafe is Every with per-tick panic recovery — the safeCycle
// shape kinedb hand-rolled: a panicking fn is recovered and logged,
// then the loop keeps ticking instead of the goroutine unwinding
// past the ticker. Prefer plain Every when a defect SHOULD unwind
// Run to the supervisor's recover + restart backoff.
//
// onPanic, when non-nil, runs inside the recover so the caller can
// count the panic in its own metrics (kinedb's
// cycles{loop,"panic"}); nil means the log line alone suffices.
func EverySafe(name string, interval time.Duration,
	fn func(context.Context), onPanic func(name string, recovered any)) *Runner {
	return &Runner{name: name, interval: interval,
		budget: DefaultCycleBudget, fn: func(ctx context.Context) {
			defer func() {
				if r := recover(); r != nil {
					logger().Error(name+" tick panicked — cycle "+
						"skipped, loop keeps ticking",
						"panic", r,
						"stack", string(debug.Stack()))
					if onPanic != nil {
						onPanic(name, r)
					}
				}
			}()
			fn(ctx)
		}}
}

// exemptRunner wraps a *Runner so RunAll's `l.(*Runner)` type
// check fails — the loop gets a CHILD Liveness registry instead of
// sharing the subsystem's, and Run exempts that child up front.
// Exempt is registry-wide, so this is the only way to hide ONE
// auxiliary loop's beats from /healthz without blinding the whole
// subsystem: a wedged file-watch poll must never kill the agent —
// the interval converge is the load-bearing loop.
type exemptRunner struct{ *Runner }

// Run exempts the child registry RunAll installed, then drives the
// wrapped Runner normally.
func (e exemptRunner) Run(ctx context.Context) {
	Exempt(ctx)
	e.Runner.Run(ctx)
}

// EveryExempt is Every for auxiliary loops whose wedge must never
// reach /healthz (hostconfig-watch's vars/certs poller). The
// returned Looper is deliberately NOT a *Runner — see exemptRunner.
func EveryExempt(name string, interval time.Duration,
	fn func(context.Context)) Looper {
	return exemptRunner{Every(name, interval, fn)}
}

// Name identifies the runner for logging.
func (r *Runner) Name() string { return r.name }

// Run blocks until ctx is cancelled: fn runs once before the ticker
// is created, then once per interval. It never returns an error —
// transient failures are the fn's problem (log and retry next tick),
// matching the agent.Subsystem contract.
//
// Liveness: under an agent-supervised ctx (WithLiveness) the runner
// registers its own Beat with a staleness budget of
// max(3*interval + budget, LivenessFloor) and stamps it at the START
// and END of every run — the start stamp is the startup grace that
// lets a legitimately long first cycle finish, the end stamp keeps
// the cadence honest. The beat is unregistered when Run returns, so
// a restarted loop's replacement beat starts fresh instead of
// inheriting the dead run's last stamp. A hung fn stops stamping and
// /healthz reports 503 once ITS OWN budget is exceeded (a panicking
// fn under EverySafe is recovered inside fn, so the stamp still
// lands: a crash-looping cycle is alive, a wedged one is not).
// Outside a supervised ctx the beat is nil and stamping is a no-op.
func (r *Runner) Run(ctx context.Context) {
	var beat *Beat
	if l := LivenessFrom(ctx); l != nil {
		regInterval := r.interval
		if r.stretch != nil {
			regInterval *= 2
		}
		beat = l.RegisterLoop(r.name, regInterval, r.budget)
		// The beat must not outlive the loop: Run exits on ctx
		// cancel (shutdown) or — under the supervisor's restart —
		// on a fn panic unwinding past the ticker, and a beat left
		// registered keeps its last stamp forever. Unregistering on
		// the way out keeps exactly the wedged case 503: a loop
		// hung INSIDE fn never reaches this defer.
		defer l.Unregister(beat)
	}
	runCtx := ctx
	if beat != nil {
		runCtx = withBeat(ctx, beat)
	}
	stampLoop(beat)
	r.fn(runCtx)
	stampLoop(beat)
	if r.stretch == nil {
		t := time.NewTicker(r.interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				stampLoop(beat)
				r.fn(runCtx)
				stampLoop(beat)
			}
		}
	}
	for {
		wait := r.interval
		if r.stretch(time.Now()) {
			wait *= 2
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
			stampLoop(beat)
			r.fn(runCtx)
			stampLoop(beat)
		}
	}
}

// Idle blocks until ctx is cancelled — the body for a subsystem that
// is constructed but disabled. Run must NOT return while ctx is live:
// agent.Run restarts a returned Run after a backoff, so a disabled
// subsystem parks here instead of exiting. The parked loop is alive
// by definition, so Idle exempts the ctx's liveness registry from
// the /healthz staleness check — otherwise the run-entry stamp would
// go stale 15 minutes in and kubelet would kill a perfectly healthy
// agent for doing nothing.
func Idle(ctx context.Context) {
	Exempt(ctx)
	<-ctx.Done()
}
