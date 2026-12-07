package clusterhealthprobes

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
)

type countingCheck struct {
	runs *atomic.Int32
	pass atomic.Bool
}

func (c *countingCheck) Run(context.Context) probefw.Result {
	c.runs.Add(1)
	return probefw.Result{Pass: c.pass.Load()}
}

func TestShedTierAdaptiveThrottlingBehavior(t *testing.T) {
	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)
	tracker := kube.NewAPIPressureTracker(kube.APIPressureConfig{
		Enabled:          true,
		Window:           time.Minute,
		P99Threshold:     2 * time.Second,
		CalmWindowsClear: 2,
		Now:              func() time.Time { return now },
	})

	var tier0Runs, tier1ARuns, tier1BRuns, tier2Runs atomic.Int32
	c0 := &countingCheck{runs: &tier0Runs}
	c0.pass.Store(true)
	c1a := &countingCheck{runs: &tier1ARuns}
	c1a.pass.Store(true)
	c1b := &countingCheck{runs: &tier1BRuns}
	c1b.pass.Store(true)
	c2 := &countingCheck{runs: &tier2Runs}
	c2.pass.Store(false) // Previously failing Tier2 check must stay FAIL when shed!

	cs := fake.NewSimpleClientset()
	dyn := probetest.OpDyn()
	p, err := newClusterHealthProber(shared.Deps{
		Name: "cluster-health-probes",
		CS:   cs,
		Dyn:  dyn,
		CheckRegs: []shared.CheckReg{
			{Name: "apf-selfheal-shield", New: func(*probefw.Deps) probefw.Check { return c0 }},
			{Name: "pod-restarts", New: func(*probefw.Deps) probefw.Check { return c1a }},
			{Name: "pod-status-check", New: func(*probefw.Deps) probefw.Check { return c1b }},
			{Name: "imagepull-secret-auditor", New: func(*probefw.Deps) probefw.Check { return c2 }},
		},
	}, probetest.NewDeps(cs, dyn).Cfg)
	if err != nil {
		t.Fatalf("newClusterHealthProber: %v", err)
	}
	p.Deps.Now = func() time.Time { return now }
	p.Deps.APIPressure = tracker

	errCount := func() float64 {
		m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
			map[string]string{"queue": p.Name})
		if m == nil {
			return 0
		}
		return m.GetCounter().GetValue()
	}
	beforeErrs := errCount()

	// Sweep 1 (calm): all 4 checks execute.
	if err := p.run(t.Context()); err != nil {
		t.Fatalf("sweep 1: %v", err)
	}
	if tier0Runs.Load() != 1 || tier1ARuns.Load() != 1 || tier1BRuns.Load() != 1 || tier2Runs.Load() != 1 {
		t.Fatalf("calm sweep counts = (%d,%d,%d,%d), want (1,1,1,1)",
			tier0Runs.Load(), tier1ARuns.Load(), tier1BRuns.Load(), tier2Runs.Load())
	}

	// Trigger HTTP 429 pressure.
	tracker.RecordResponse(http.StatusTooManyRequests, 10*time.Millisecond, false, now)

	// Sweep 2 & 3 (under pressure):
	// - Tier0 runs every sweep (total 3)
	// - Tier2 is shed on both pressure sweeps (total stays 1) and preserves prior FAIL without InfraErr
	// - Tier1 stretches to 2x cadence (each runs 1 of 2 pressure sweeps -> total 2 each)
	now = now.Add(10 * time.Second)
	if err := p.run(t.Context()); err != nil {
		t.Fatalf("sweep 2: %v", err)
	}
	// Prior FAIL on imagepull-secret-auditor must be carried forward cleanly without InfraErr.
	if v, ok := probetest.HealthGauge(t, "imagepull-secret-auditor", "FAIL"); !ok || v != 1 {
		t.Fatalf("expected shed Tier2 check to preserve FAIL=1, got %v,%v", v, ok)
	}
	if got := errCount() - beforeErrs; got != 0 {
		t.Fatalf("shedding must not emit InfraErr / IncError, got delta %v", got)
	}

	now = now.Add(10 * time.Second)
	if err := p.run(t.Context()); err != nil {
		t.Fatalf("sweep 3: %v", err)
	}

	if got := tier0Runs.Load(); got != 3 {
		t.Fatalf("Tier0Emergency runs = %d, want 3 (never shed)", got)
	}
	if got := tier2Runs.Load(); got != 1 {
		t.Fatalf("Tier2Posture runs = %d, want 1 (shed during both pressure sweeps)", got)
	}
	if got := tier1ARuns.Load(); got != 2 {
		t.Fatalf("Tier1Core A runs = %d, want 2 (1 calm + 1 of 2 pressure sweeps)", got)
	}
	if got := tier1BRuns.Load(); got != 2 {
		t.Fatalf("Tier1Core B runs = %d, want 2 (1 calm + 1 of 2 pressure sweeps)", got)
	}

	// After 2 consecutive calm windows, Tier2 resumes.
	now = now.Add(2 * time.Minute)
	_ = p.run(t.Context()) // calm window 1 -> still shedding
	if got := tier2Runs.Load(); got != 1 {
		t.Fatalf("expected Tier2 still shed on calm window 1, got %d", got)
	}
	now = now.Add(2 * time.Minute)
	_ = p.run(t.Context()) // calm window 2 -> pressure cleared, Tier2 runs!
	if got := tier2Runs.Load(); got != 2 {
		t.Fatalf("expected Tier2 resumed after 2 calm windows, got %d", got)
	}
}
