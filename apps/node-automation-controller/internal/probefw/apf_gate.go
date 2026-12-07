// apf_gate.go — shared APF storm/budget gate helpers for
// internal/health/watchdogs/apiserver checks (apf-quarantine-breaker,
// apiserver-relist-storm-breaker, apiserver-write-storm-breaker).
package probefw

import (
	"context"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

// APFBudgetGate coordinates one fleet heal-budget grant across a batch of
// APF/apiserver remediation writes (e.g. PLC + FlowSchemas in
// apf-quarantine-breaker). Acquire checks HealAllowed at most once per batch;
// Finish refunds the grant if no write actually executed or suffered a
// non-benign failure.
type APFBudgetGate struct {
	deps      *Deps
	checkName string
	now       time.Time
	checked   bool
	granted   bool
	spent     bool
}

// NewAPFBudgetGate constructs an APFBudgetGate for checkName at timestamp now.
func NewAPFBudgetGate(d *Deps, checkName string, now time.Time) *APFBudgetGate {
	return &APFBudgetGate{
		deps:      d,
		checkName: checkName,
		now:       now,
	}
}

// Acquire evaluates Deps.HealAllowed once per gate lifecycle for target and
// caches whether the batch may mutate APF objects.
func (g *APFBudgetGate) Acquire(ctx context.Context, log logr.Logger, target string) bool {
	if g == nil || g.deps == nil {
		return false
	}
	if g.checked {
		return g.granted
	}
	g.checked = true
	proceed, unverifiable := g.deps.HealAllowed(ctx, log, heal.GateOpts{
		Key: SelfHealKey(g.checkName, target),
		Now: g.now,
	})
	if unverifiable {
		g.deps.IncError(ctx)
		return false
	}
	g.granted = proceed
	return g.granted
}

// RecordWriteResult marks the acquired budget grant as spent when a write
// executed or returned a non-benign error (ignoring Forbidden, AlreadyExists,
// Conflict, and NotFound).
func (g *APFBudgetGate) RecordWriteResult(executed bool, err error) {
	if g == nil {
		return
	}
	if executed || (err != nil && !apierrors.IsForbidden(err) && !apierrors.IsAlreadyExists(err) &&
		!apierrors.IsConflict(err) && !apierrors.IsNotFound(err)) {
		g.spent = true
	}
}

// Finish refunds the acquired budget grant if no write spent it.
func (g *APFBudgetGate) Finish(ctx context.Context) {
	if g == nil || g.deps == nil {
		return
	}
	if g.granted && !g.spent {
		g.deps.RefundGrant(ctx, g.now)
	}
}

// SumPromSamples totals a PromQuery sample slice (returning 0 on empty).
func SumPromSamples(samples []promq.Sample) float64 {
	total := 0.0
	for _, s := range samples {
		total += s.Value
	}
	return total
}
