// policy.go — injectable Policy bundle encapsulating process-global heal
// policy state (Budget, TargetBreaker, FluxConflictLoop, DryRunConfig)
// so tests can isolate policy state per test case and run with t.Parallel(),
// while production code shares DefaultPolicy() wired at boot.
package heal

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

type policyCtxKey struct{}

// Policy encapsulates the configurable heal policy state: fleet heal budget,
// per-target circuit breaker, Flux SSA conflict-loop detector, and dry-run
// configuration/event rate-limiter.
//
// A nil *Policy falls back to DefaultPolicy() through ResolvePolicy. Tests
// construct isolated instances with NewPolicy() and inject them via
// GateOpts.Policy, MutationOpts.Policy, probefw.Deps.Policy, or WithPolicy.
type Policy struct {
	budget          atomic.Pointer[Budget]
	budgetExhausted atomic.Pointer[func()]

	breakerMu     sync.Mutex
	breaker       atomic.Pointer[TargetBreaker]
	breakerOpen   func(module, target, reason string)
	breakerForget func(module, target string)

	stateMu         sync.Mutex
	stateChangeHook func()

	partitionMu   sync.Mutex
	partition     atomic.Pointer[PartitionGuard]
	partitionHook func(PartitionGuardSignal)

	fluxConflicts atomic.Pointer[fluxConflictLoop]
	fluxHook      atomic.Pointer[func(FluxConflictSignal)]

	dryRunConfig       atomic.Pointer[dryRunConfig]
	dryRunHook         atomic.Pointer[func(DryRunSignal)]
	dryRunEventCS      atomic.Pointer[kubernetes.Interface]
	dryRunEventLimiter state.CooldownSet

	escalationMu         sync.Mutex
	escalation           atomic.Pointer[escalationClient]
	escalationDropHook   atomic.Pointer[func(reason string)]
	escalationNodeReader atomic.Pointer[EscalationNodeReader]

	registryFreezeMu sync.Mutex
	registryFreeze   atomic.Pointer[registryFreezeState]

	statefulQuorum StatefulQuorumGate

	safetyMu sync.Mutex
	safety   crossProcessSafetyState

	disruptionMu           sync.Mutex
	disruption             atomic.Pointer[globalDisruptionBudget]
	disruptionReadyWorkers int
	disruptionBudgetHook   func(GlobalDisruptionBudgetSignal)
	disruptionOscHook      func(CrossControllerOscillationSignal)
}

var defaultPolicy Policy

// NewPolicy returns an isolated empty Policy with no budget, target breaker,
// Flux conflict loop, or dry-run allowlist configured.
func NewPolicy() *Policy {
	return &Policy{}
}

// DefaultPolicy returns the process-wide Policy wired at boot.
func DefaultPolicy() *Policy {
	return &defaultPolicy
}

// WithPolicy attaches p to ctx so heal gates and mutations running under ctx
// resolve p via ResolvePolicy without mutating process-wide globals.
func WithPolicy(ctx context.Context, p *Policy) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if p == nil {
		return ctx
	}
	return context.WithValue(ctx, policyCtxKey{}, p)
}

// PolicyFromContext returns the *Policy attached to ctx via WithPolicy, or nil.
func PolicyFromContext(ctx context.Context) *Policy {
	if ctx == nil {
		return nil
	}
	p, _ := ctx.Value(policyCtxKey{}).(*Policy)
	return p
}

// ResolvePolicy returns explicit when non-nil, else the ctx-carried Policy,
// else DefaultPolicy().
func ResolvePolicy(ctx context.Context, explicit *Policy) *Policy {
	if explicit != nil {
		return explicit
	}
	if p := PolicyFromContext(ctx); p != nil {
		return p
	}
	return &defaultPolicy
}

// ConfigureBudget installs a sliding-window fleet heal limiter on p.
// max <= 0 or window <= 0 clears it.
func (p *Policy) ConfigureBudget(max int, window time.Duration) {
	p.stateMu.Lock()
	hook := p.stateChangeHook
	if max <= 0 || window <= 0 {
		p.budget.Store(nil)
		p.stateMu.Unlock()
		return
	}
	b := NewBudget(max, window)
	if hook != nil {
		b.SetChangeHook(hook)
	}
	p.budget.Store(b)
	p.stateMu.Unlock()
}

// SetBudgetExhaustedHook registers fn to run once per budget-denied grant on p.
func (p *Policy) SetBudgetExhaustedHook(fn func()) {
	p.budgetExhausted.Store(&fn)
}

func (p *Policy) budgetGate(now time.Time) bool {
	b := p.budget.Load()
	if b == nil {
		return true
	}
	if b.Allow(now) {
		return true
	}
	if h := p.budgetExhausted.Load(); h != nil && *h != nil {
		(*h)()
	}
	return false
}

func (p *Policy) refundFleetBudgetOnly(now time.Time) {
	if b := p.budget.Load(); b != nil {
		b.Refund(now)
	}
}

// RefundFleetBudget hands one grant back to p's fleet budget at now
// (no-op under dry-run context where heal.Allowed consumed no grant).
func (p *Policy) RefundFleetBudget(ctx context.Context, now time.Time) {
	if p == nil {
		p = &defaultPolicy
	}
	if p.IsDryRunContext(ctx) {
		return
	}
	p.refundFleetBudgetOnly(now)
}

// RefundGrant hands one grant back to p's fleet budget and workload
// disruption budget at now (no-op when p has global dry-run enabled).
// Callers with a context should prefer RefundGrantForAction(ctx, action, now)
// or RefundFleetBudget(ctx, now) so module-scoped dry-run and cordon/recovery
// buckets are respected.
func (p *Policy) RefundGrant(now time.Time) {
	if p == nil {
		p = &defaultPolicy
	}
	if p.IsDryRunModule("") {
		return
	}
	p.refundFleetBudgetOnly(now)
	p.RefundGlobalDisruptionBudget(DisruptionKindWorkload, now)
}

// RefundGrantForAction hands one grant back to p's fleet budget and the
// unified disruption budget bucket matching action (no-op under dry-run
// context where heal.Allowed consumed no grant). For Tier-0 emergency
// contexts or recovery uncordon/untaint actions (which skip
// CheckGlobalDisruptionBudget in heal.Allowed), only the fleet budget is
// refunded. Never crosses buckets: cordon/taint actions refund only
// DisruptionKindNodeCordon; all other actions refund only
// DisruptionKindWorkload.
func (p *Policy) RefundGrantForAction(ctx context.Context, action string, now time.Time) {
	if p == nil {
		p = &defaultPolicy
	}
	if p.IsDryRunContext(ctx) {
		return
	}
	p.refundFleetBudgetOnly(now)
	if IsTier0Emergency(ctx) || isNodeRecoveryAction(action) {
		return
	}
	if isNodeCordonOrTaintAction(action) {
		p.RefundGlobalDisruptionBudget(DisruptionKindNodeCordon, now)
		return
	}
	p.RefundGlobalDisruptionBudget(DisruptionKindWorkload, now)
}

// ConfigureTargetBreaker installs a per-(module,targetKey) circuit breaker on p.
func (p *Policy) ConfigureTargetBreaker(limit int, window time.Duration) {
	p.breakerMu.Lock()
	defer p.breakerMu.Unlock()
	if limit <= 0 || window <= 0 {
		p.breakerOpen = nil
		p.breakerForget = nil
		p.breaker.Store(nil)
		return
	}
	b := NewTargetBreaker(limit, window)
	if p.breakerOpen != nil {
		b.SetOpenHook(p.breakerOpen)
	}
	if p.breakerForget != nil {
		b.SetForgetHook(p.breakerForget)
	}
	p.stateMu.Lock()
	hook := p.stateChangeHook
	p.stateMu.Unlock()
	if hook != nil {
		b.SetChangeHook(hook)
	}
	p.breaker.Store(b)
}

// SetStateChangeHook registers fn to run whenever p's Budget or
// TargetBreaker state mutates (Allow, Refund, TryAcquireTarget,
// RecordTargetHealthy). Passing nil clears it.
func (p *Policy) SetStateChangeHook(fn func()) {
	p.stateMu.Lock()
	p.stateChangeHook = fn
	b := p.budget.Load()
	br := p.breaker.Load()
	p.stateMu.Unlock()
	if b != nil {
		b.SetChangeHook(fn)
	}
	if br != nil {
		br.SetChangeHook(fn)
	}
}

// ConfigurePartitionGuard installs the centralized cluster partition
// freeze guard on p.
func (p *Policy) ConfigurePartitionGuard(cfg PartitionGuardConfig) {
	p.partitionMu.Lock()
	defer p.partitionMu.Unlock()
	if !cfg.Enabled {
		p.partition.Store(nil)
		return
	}
	g := NewPartitionGuard(cfg)
	if p.partitionHook != nil {
		g.SetHook(p.partitionHook)
	}
	p.partition.Store(g)
}

// SetPartitionGuardHook registers fn to run on partition guard trip and
// clear transitions on p.
func (p *Policy) SetPartitionGuardHook(fn func(PartitionGuardSignal)) {
	p.partitionMu.Lock()
	defer p.partitionMu.Unlock()
	p.partitionHook = fn
	if g := p.partition.Load(); g != nil {
		g.SetHook(fn)
	}
}

// ObserveClusterNodes feeds a live node snapshot into p's partition guard
// and updates the Ready worker count used by the unified disruption budget.
func (p *Policy) ObserveClusterNodes(nodes []corev1.Node, now time.Time) {
	if g := p.partition.Load(); g != nil {
		g.ObserveNodes(nodes, now)
	}
	_, ready := FleetCapacityFromNodes(nodes)
	p.disruptionMu.Lock()
	p.disruptionReadyWorkers = ready
	dg := p.disruption.Load()
	p.disruptionMu.Unlock()
	if dg != nil {
		dg.setReadyWorkers(ready)
		// Proactively clear an expired cool-off so GlobalDisruptionBudgetExhausted
		// resets to 0 on node observation sweeps even when no new heals execute.
		dg.status(now)
	}
}

// PartitionFrozen reports whether p's partition guard currently freezes
// destructive heals cluster-wide (failing closed in -mode=healer when
// cross-process safety verdicts are stale or unreadable).
func (p *Policy) PartitionFrozen() (bool, string) {
	g := p.partition.Load()
	now := time.Now()
	if g != nil {
		now = g.nowTime()
	}
	if !p.IsCrossProcessSafetyFresh(now) {
		return true, ReasonSafetyVerdictsStale
	}
	if g != nil {
		return g.Status()
	}
	return false, ""
}

// CurrentPartitionFrozen returns the last computed frozen state of p's
// partition guard (including fail-closed cross-process safety staleness in
// -mode=healer) without recomputing TTL expiries or invoking hooks.
// Safe to call from inside a PartitionGuardHook without re-entrant deadlocks.
func (p *Policy) CurrentPartitionFrozen() (bool, string) {
	g := p.partition.Load()
	now := time.Now()
	if g != nil {
		now = g.nowTime()
		if frozen, reason := g.CurrentFrozen(); frozen {
			return true, reason
		}
	}
	if !p.isCrossProcessSafetyFreshNoNotify(now) {
		return true, ReasonSafetyVerdictsStale
	}
	return false, ""
}

// SetTargetCircuitOpenHook registers fn to run once per open transition on p.
func (p *Policy) SetTargetCircuitOpenHook(fn func(module, target, reason string)) {
	p.breakerMu.Lock()
	defer p.breakerMu.Unlock()
	p.breakerOpen = fn
	if b := p.breaker.Load(); b != nil {
		b.SetOpenHook(fn)
	}
}

// SetTargetCircuitForgetHook registers fn to run once per forget on p.
func (p *Policy) SetTargetCircuitForgetHook(fn func(module, target string)) {
	p.breakerMu.Lock()
	defer p.breakerMu.Unlock()
	p.breakerForget = fn
	if b := p.breaker.Load(); b != nil {
		b.SetForgetHook(fn)
	}
}

// TryAcquireTarget checks/records a target breaker grant on p.
func (p *Policy) TryAcquireTarget(module, targetKey string, now time.Time) (bool, string) {
	if b := p.breaker.Load(); b != nil {
		return b.TryAcquireTarget(module, targetKey, now)
	}
	return true, ""
}

// RecordTargetHealthy clears target history on p's breaker.
func (p *Policy) RecordTargetHealthy(module, targetKey string) {
	if b := p.breaker.Load(); b != nil {
		b.RecordTargetHealthy(module, targetKey)
	}
}

// RefundTarget hands back one target breaker grant at now on p.
func (p *Policy) RefundTarget(module, targetKey string, now time.Time) {
	if b := p.breaker.Load(); b != nil {
		b.Refund(module, targetKey, now)
	}
}

// WithTargetBreaker acquires a target grant on p, runs fn, and refunds when keepGrant=false.
func (p *Policy) WithTargetBreaker(module, targetKey string, now time.Time,
	fn func() (keepGrant bool, err error)) (allowed bool, reason string, err error) {
	allowed, reason = p.TryAcquireTarget(module, targetKey, now)
	if !allowed {
		return false, reason, nil
	}
	keepGrant, err := fn()
	if !keepGrant {
		p.RefundTarget(module, targetKey, now)
	}
	return true, "", err
}

// ConfigureFluxConflictLoop installs the Flux SSA conflict loop detector on p.
func (p *Policy) ConfigureFluxConflictLoop(max int, window time.Duration) {
	if max <= 0 || window <= 0 {
		p.fluxConflicts.Store(nil)
		return
	}
	p.fluxConflicts.Store(&fluxConflictLoop{
		max:    max,
		window: window,
		hits:   map[string][]time.Time{},
	})
}

// SetFluxConflictHook registers fn to run once per Flux conflict denial on p.
func (p *Policy) SetFluxConflictHook(fn func(FluxConflictSignal)) {
	if fn == nil {
		p.fluxHook.Store(nil)
		return
	}
	p.fluxHook.Store(&fn)
}

// FluxPatchGate evaluates whether a desired-state heal patch may write obj under p.
func (p *Policy) FluxPatchGate(kind string, obj metav1.Object, key string, now time.Time) bool {
	if isNilObject(obj) {
		return true
	}
	loop := p.fluxConflicts.Load()
	if loop == nil {
		return true
	}
	manager := FluxManagerOf(obj)
	if manager == "" {
		loop.forget(key)
		return true
	}
	if !loop.allow(key, now) {
		if fn := p.fluxHook.Load(); fn != nil && *fn != nil {
			(*fn)(FluxConflictSignal{
				Kind: kind, Namespace: obj.GetNamespace(),
				Name: obj.GetName(), Manager: manager, Key: key,
			})
		}
		return false
	}
	return true
}
