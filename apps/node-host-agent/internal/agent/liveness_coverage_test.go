package agent

import (
	"context"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
)

func TestLivenessWedgedScenarios(t *testing.T) {
	a := &Agent{}
	var clk time.Duration
	now := func() time.Duration { return clk }

	// 1. Inactive subBeat with stale fallback -> not wedged.
	inactive := &subBeat{}
	liveInactive := cycle.NewLivenessWithClock(now)
	liveInactive.Fallback().Stamp()
	inactive.live.Store(liveInactive)
	a.beats.Store("inactive", inactive)

	// 2. Active but exempt subBeat with stale fallback -> not wedged.
	exempt := &subBeat{}
	exempt.active.Store(true)
	liveExempt := cycle.NewLivenessWithClock(now)
	cycle.Exempt(cycle.WithLiveness(context.Background(), liveExempt))
	liveExempt.Fallback().Stamp()
	exempt.live.Store(liveExempt)
	a.beats.Store("exempt", exempt)

	// Advance clock by 1h so both stamped fallbacks become stale.
	clk += time.Hour
	if a.livenessWedged() {
		t.Fatal("inactive and exempt subsystems should not be reported wedged")
	}

	// 3. Active loop beat within budget -> not wedged.
	fresh := &subBeat{}
	fresh.active.Store(true)
	liveFresh := cycle.NewLivenessWithClock(now)
	lb := liveFresh.RegisterLoop("fast", time.Minute, time.Minute)
	lb.Stamp()
	fresh.live.Store(liveFresh)
	a.beats.Store("fresh", fresh)
	if a.livenessWedged() {
		t.Fatal("fresh loop beat should not be reported wedged")
	}

	// 4. Advance clock past loop budget -> wedged.
	clk += time.Hour
	if !a.livenessWedged() {
		t.Fatal("stale loop beat should be reported wedged")
	}

	// 5. Clear stale loop beat, add stale fallback beat on subsystem with no loops -> wedged.
	a.beats.Delete("fresh")
	fb := &subBeat{}
	fb.active.Store(true)
	liveFB := cycle.NewLivenessWithClock(now)
	liveFB.Fallback().Stamp()
	fb.live.Store(liveFB)
	a.beats.Store("fallback", fb)
	clk += time.Hour
	if !a.livenessWedged() {
		t.Fatal("stale fallback beat should be reported wedged")
	}
}
