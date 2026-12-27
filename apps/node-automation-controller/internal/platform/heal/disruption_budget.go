// disruption_budget.go — Wave 3 unified fleet-wide remediation disruption
// budget and cross-controller managedFields revert-war guard.
//
// Even when each of the 34 modules and 161+ health checks has its own
// per-check cooldown, TargetBreaker, and PartitionGuard, a cluster-wide gray
// failure can simultaneously trigger many independent checks — each taking 1
// action — causing a fleet-wide churn storm or fighting Flux/ArgoCD/Karpenter
// over the same object.
//
// Defaults are strictly observe-only (Enforce=false): tripping emits the
// node_automation_global_disruption_budget_exhausted gauge, Warning Event, and
// a single GlobalRemediationBudgetTripped escalation per cool-off window.
// Setting NODE_AUTOMATION_GLOBAL_DISRUPTION_BUDGET_ENFORCE_ENABLED=true fails
// closed all non-Tier-0 mutations during the cool-off window.
package heal

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	// DefaultGlobalDisruptionMaxMutations is the default rolling 15m fleet cap
	// for Tier-1/2 workload mutations (evictions, deletes, restarts, patches).
	DefaultGlobalDisruptionMaxMutations = 10
	// DefaultGlobalDisruptionWindow is the rolling window for the unified
	// disruption budget.
	DefaultGlobalDisruptionWindow = 15 * time.Minute
	// DefaultGlobalDisruptionCordonPct is the percentage of Ready worker nodes
	// permitted to be cordoned in one rolling window (subject to min floor 2).
	DefaultGlobalDisruptionCordonPct = 5
	// DefaultGlobalDisruptionMinCordons is the minimum cordon budget floor.
	DefaultGlobalDisruptionMinCordons = 2
	// DefaultGlobalDisruptionCoolOff is how long the tripped state stays active.
	DefaultGlobalDisruptionCoolOff = 15 * time.Minute
	// DefaultRevertWarWindow bounds how recently an external controller write
	// after our own mutation counts as a cross-controller oscillation.
	DefaultRevertWarWindow = 10 * time.Minute

	maxTrackedRevertObjects = 4096
)

// DisruptionKind distinguishes workload mutations from node cordons/taints.
type DisruptionKind string

const (
	DisruptionKindWorkload   DisruptionKind = "workload"
	DisruptionKindNodeCordon DisruptionKind = "node_cordon"
)

type tier0EmergencyCtxKey struct{}

// WithTier0Emergency marks ctx as a Tier-0 emergency safety breaker (exempt
// from the unified Tier-1/2 global disruption budget).
func WithTier0Emergency(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, tier0EmergencyCtxKey{}, true)
}

// IsTier0Emergency reports whether ctx carries the Tier-0 emergency exemption.
func IsTier0Emergency(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(tier0EmergencyCtxKey{}).(bool)
	return v
}

// GlobalDisruptionBudgetConfig configures the unified fleet-wide disruption
// budget and cross-controller revert-war guard.
type GlobalDisruptionBudgetConfig struct {
	Enabled         bool
	Enforce         bool // default false (observe-only)
	MaxMutations    int
	Window          time.Duration
	CordonPct       int
	MinCordonFloor  int
	CoolOff         time.Duration
	RevertWarWindow time.Duration
}

// DefaultGlobalDisruptionBudgetConfig returns the default observe-only config.
func DefaultGlobalDisruptionBudgetConfig() GlobalDisruptionBudgetConfig {
	return GlobalDisruptionBudgetConfig{
		Enabled:         true,
		Enforce:         false,
		MaxMutations:    DefaultGlobalDisruptionMaxMutations,
		Window:          DefaultGlobalDisruptionWindow,
		CordonPct:       DefaultGlobalDisruptionCordonPct,
		MinCordonFloor:  DefaultGlobalDisruptionMinCordons,
		CoolOff:         DefaultGlobalDisruptionCoolOff,
		RevertWarWindow: DefaultRevertWarWindow,
	}
}

func normalizeGlobalDisruptionConfig(cfg GlobalDisruptionBudgetConfig) GlobalDisruptionBudgetConfig {
	if cfg.MaxMutations <= 0 {
		cfg.MaxMutations = DefaultGlobalDisruptionMaxMutations
	}
	if cfg.Window <= 0 {
		cfg.Window = DefaultGlobalDisruptionWindow
	}
	if cfg.CordonPct <= 0 || cfg.CordonPct > 100 {
		cfg.CordonPct = DefaultGlobalDisruptionCordonPct
	}
	if cfg.MinCordonFloor <= 0 {
		cfg.MinCordonFloor = DefaultGlobalDisruptionMinCordons
	}
	if cfg.CoolOff <= 0 {
		cfg.CoolOff = DefaultGlobalDisruptionCoolOff
	}
	if cfg.RevertWarWindow <= 0 {
		cfg.RevertWarWindow = DefaultRevertWarWindow
	}
	return cfg
}

// GlobalDisruptionBudgetSignal is delivered to the wired hook when the global
// disruption budget trips or clears.
type GlobalDisruptionBudgetSignal struct {
	Exhausted        bool
	Enforced         bool
	Kind             DisruptionKind
	Module           string
	Target           string
	WindowCount      int
	WindowLimit      int
	ReadyWorkers     int
	Reason           string
	CoolOffRemaining time.Duration
}

// CrossControllerOscillationSignal is delivered when managedFields indicate
// an external controller reverted an object shortly after our mutation.
type CrossControllerOscillationSignal struct {
	Enforced  bool
	Module    string
	Key       string
	Namespace string
	Name      string
	Manager   string
	Obj       metav1.Object
}

type globalDisruptionBudget struct {
	cfg GlobalDisruptionBudgetConfig

	mu            sync.Mutex
	workloadHits  []time.Time
	cordonHits    []time.Time
	coolOffUntil  time.Time
	tripped       bool
	tripReason    string
	readyWorkers  int
	lastMutatedAt map[string]time.Time
	budgetHook    func(GlobalDisruptionBudgetSignal)
	oscHook       func(CrossControllerOscillationSignal)
}

func newGlobalDisruptionBudget(cfg GlobalDisruptionBudgetConfig) *globalDisruptionBudget {
	return &globalDisruptionBudget{
		cfg:           normalizeGlobalDisruptionConfig(cfg),
		lastMutatedAt: make(map[string]time.Time),
	}
}

func (g *globalDisruptionBudget) cordonLimitLocked() int {
	pctLimit := (g.readyWorkers * g.cfg.CordonPct) / 100
	return max(g.cfg.MinCordonFloor, pctLimit)
}

func (g *globalDisruptionBudget) setReadyWorkers(ready int) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.readyWorkers = max(0, ready)
	g.mu.Unlock()
}

func (g *globalDisruptionBudget) status(now time.Time) (exhausted bool, reason string) {
	if g == nil || !g.cfg.Enabled {
		return false, ""
	}
	if now.IsZero() {
		now = time.Now()
	}
	g.mu.Lock()
	var clearSig *GlobalDisruptionBudgetSignal
	if g.tripped && !g.coolOffUntil.IsZero() && !now.Before(g.coolOffUntil) {
		g.tripped = false
		g.tripReason = ""
		g.coolOffUntil = time.Time{}
		clearSig = &GlobalDisruptionBudgetSignal{
			Exhausted: false,
			Enforced:  g.cfg.Enforce,
		}
	}
	exhausted, reason = g.tripped, g.tripReason
	hook := g.budgetHook
	g.mu.Unlock()
	if clearSig != nil && hook != nil {
		hook(*clearSig)
	}
	return exhausted, reason
}

// checkAndRecord evaluates the rolling 15m fleet budget for kind and records
// the mutation timestamp. Returns allow=false ONLY when Enforce=true and the
// budget is exhausted; recorded=true ONLY when a hit was actually appended to
// kind's sliding window.
func (g *globalDisruptionBudget) checkAndRecord(
	ctx context.Context,
	kind DisruptionKind,
	module, target string,
	now time.Time,
) (allow bool, recorded bool, exhausted bool, reason string) {
	if g == nil || !g.cfg.Enabled {
		return true, false, false, ""
	}
	if IsTier0Emergency(ctx) {
		return true, false, false, ""
	}
	if now.IsZero() {
		now = time.Now()
	}
	if module == "" {
		module = ModuleFromContext(ctx)
	}

	g.mu.Lock()
	cut := now.Add(-g.cfg.Window)
	g.workloadHits = trimWindow(g.workloadHits, cut)
	g.cordonHits = trimWindow(g.cordonHits, cut)

	// Clear expired cool-off before evaluating the new mutation.
	var clearSig *GlobalDisruptionBudgetSignal
	if g.tripped && !g.coolOffUntil.IsZero() && !now.Before(g.coolOffUntil) {
		g.tripped = false
		g.tripReason = ""
		g.coolOffUntil = time.Time{}
		clearSig = &GlobalDisruptionBudgetSignal{
			Exhausted: false,
			Enforced:  g.cfg.Enforce,
		}
	}

	// Already inside active cool-off window?
	if g.tripped && now.Before(g.coolOffUntil) {
		enforced := g.cfg.Enforce
		r := g.tripReason
		hook := g.budgetHook
		g.mu.Unlock()
		if clearSig != nil && hook != nil {
			hook(*clearSig)
		}
		if enforced {
			return false, false, true, r
		}
		return true, false, true, r
	}

	var count, limit int
	if kind == DisruptionKindNodeCordon {
		limit = g.cordonLimitLocked()
		count = len(g.cordonHits)
	} else {
		limit = g.cfg.MaxMutations
		count = len(g.workloadHits)
	}

	if count >= limit {
		r := fmt.Sprintf("global_%s_disruption_budget_exhausted(%d/%d_in_%s)", kind, count, limit, g.cfg.Window)
		g.tripped = true
		g.tripReason = r
		g.coolOffUntil = now.Add(g.cfg.CoolOff)
		tripSig := GlobalDisruptionBudgetSignal{
			Exhausted:        true,
			Enforced:         g.cfg.Enforce,
			Kind:             kind,
			Module:           module,
			Target:           target,
			WindowCount:      count,
			WindowLimit:      limit,
			ReadyWorkers:     g.readyWorkers,
			Reason:           r,
			CoolOffRemaining: g.cfg.CoolOff,
		}
		enforced := g.cfg.Enforce
		hook := g.budgetHook
		g.mu.Unlock()
		if hook != nil {
			hook(tripSig)
		}
		if enforced {
			return false, false, true, r
		}
		return true, false, true, r
	}

	if kind == DisruptionKindNodeCordon {
		g.cordonHits = append(g.cordonHits, now)
	} else {
		g.workloadHits = append(g.workloadHits, now)
	}
	hook := g.budgetHook
	g.mu.Unlock()
	if clearSig != nil && hook != nil {
		hook(*clearSig)
	}
	return true, true, false, ""
}

func (g *globalDisruptionBudget) refund(kind DisruptionKind, now time.Time) bool {
	if g == nil || !g.cfg.Enabled {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	hits := g.workloadHits
	if kind == DisruptionKindNodeCordon {
		hits = g.cordonHits
	}
	removed := false
	for i := len(hits) - 1; i >= 0; i-- {
		if hits[i].Equal(now) {
			hits = append(hits[:i], hits[i+1:]...)
			removed = true
			break
		}
	}
	if kind == DisruptionKindNodeCordon {
		g.cordonHits = hits
	} else {
		g.workloadHits = hits
	}
	return removed
}

func (g *globalDisruptionBudget) refundAny(now time.Time) {
	if g == nil || !g.cfg.Enabled {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for i := len(g.workloadHits) - 1; i >= 0; i-- {
		if g.workloadHits[i].Equal(now) {
			g.workloadHits = append(g.workloadHits[:i], g.workloadHits[i+1:]...)
			return
		}
	}
	for i := len(g.cordonHits) - 1; i >= 0; i-- {
		if g.cordonHits[i].Equal(now) {
			g.cordonHits = append(g.cordonHits[:i], g.cordonHits[i+1:]...)
			return
		}
	}
}

// isNodeRecoveryAction reports whether action is a recovery uncordon/untaint
// restoring capacity rather than introducing node disruption.
func isNodeRecoveryAction(action string) bool {
	lower := strings.ToLower(strings.TrimSpace(action))
	return strings.Contains(lower, "uncordon") || strings.Contains(lower, "untaint")
}

// isNodeCordonOrTaintAction reports whether action is an isolating node
// cordon or taint (explicitly excluding recovery uncordons/untaints and
// non-cordon node label/condition patches).
func isNodeCordonOrTaintAction(action string) bool {
	lower := strings.ToLower(strings.TrimSpace(action))
	if lower == "" || isNodeRecoveryAction(lower) {
		return false
	}
	return strings.Contains(lower, "cordon") || strings.Contains(lower, "taint")
}

// externalOscillationManagers matches GitOps/autoscaling controllers that can
// engage in a field-level revert war with node-automation-controller.
var externalOscillationManagers = []string{
	"helm-controller",
	"kustomize-controller",
	"argocd-controller",
	"argocd-application-controller",
	"karpenter",
	"cluster-autoscaler",
	"descheduler",
}

func isExternalOscillationManager(manager string) bool {
	m := strings.ToLower(strings.TrimSpace(manager))
	if m == "" || strings.Contains(m, "node-automation-controller") {
		return false
	}
	return slices.ContainsFunc(externalOscillationManagers, func(pat string) bool {
		return strings.Contains(m, pat)
	})
}

func objectOscillationKey(obj metav1.Object, fallback string) string {
	if !isNilObject(obj) {
		if uid := string(obj.GetUID()); uid != "" {
			return "uid:" + uid
		}
		if ns := obj.GetNamespace(); ns != "" {
			return ns + "/" + obj.GetName()
		}
		if name := obj.GetName(); name != "" {
			return name
		}
	}
	return fallback
}

// checkRevertWar inspects obj.GetManagedFields() to detect whether an external
// controller wrote to obj AFTER our last recorded mutation within RevertWarWindow.
// Returns allow=false ONLY when Enforce=true and a revert war is detected.
func (g *globalDisruptionBudget) checkRevertWar(
	ctx context.Context,
	obj metav1.Object,
	key string,
	now time.Time,
) (allow bool, manager string) {
	if g == nil || !g.cfg.Enabled || isNilObject(obj) {
		return true, ""
	}
	if IsTier0Emergency(ctx) {
		return true, ""
	}
	if now.IsZero() {
		now = time.Now()
	}
	k := objectOscillationKey(obj, key)
	if k == "" {
		return true, ""
	}

	g.mu.Lock()
	lastOwn, seen := g.lastMutatedAt[k]
	enforced := g.cfg.Enforce
	win := g.cfg.RevertWarWindow
	hook := g.oscHook
	g.mu.Unlock()

	if !seen || now.Sub(lastOwn) > win {
		return true, ""
	}
	var conflictMgr string
	for _, mf := range obj.GetManagedFields() {
		if !isExternalOscillationManager(mf.Manager) {
			continue
		}
		if mf.Time != nil && mf.Time.Time.After(lastOwn) && now.Sub(mf.Time.Time) <= win {
			conflictMgr = mf.Manager
			break
		}
	}
	if conflictMgr == "" {
		return true, ""
	}
	sig := CrossControllerOscillationSignal{
		Enforced:  enforced,
		Module:    ModuleFromContext(ctx),
		Key:       k,
		Namespace: obj.GetNamespace(),
		Name:      obj.GetName(),
		Manager:   conflictMgr,
		Obj:       obj,
	}
	if hook != nil {
		hook(sig)
	}
	if enforced {
		return false, conflictMgr
	}
	return true, conflictMgr
}

func (g *globalDisruptionBudget) recordOwnMutation(obj metav1.Object, key string, now time.Time) {
	if g == nil || !g.cfg.Enabled {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	k := objectOscillationKey(obj, key)
	if k == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.lastMutatedAt == nil {
		g.lastMutatedAt = make(map[string]time.Time)
	}
	g.lastMutatedAt[k] = now
	if len(g.lastMutatedAt) > maxTrackedRevertObjects {
		cut := now.Add(-g.cfg.RevertWarWindow)
		for mk, ts := range g.lastMutatedAt {
			if ts.Before(cut) {
				delete(g.lastMutatedAt, mk)
			}
		}
		if len(g.lastMutatedAt) > maxTrackedRevertObjects {
			type trackedEntry struct {
				k  string
				ts time.Time
			}
			entries := make([]trackedEntry, 0, len(g.lastMutatedAt))
			for mk, ts := range g.lastMutatedAt {
				entries = append(entries, trackedEntry{k: mk, ts: ts})
			}
			slices.SortFunc(entries, func(a, b trackedEntry) int {
				if a.ts.Before(b.ts) {
					return -1
				}
				if a.ts.After(b.ts) {
					return 1
				}
				return strings.Compare(a.k, b.k)
			})
			targetSize := maxTrackedRevertObjects - maxTrackedRevertObjects/8
			toEvict := len(entries) - targetSize
			for i := 0; i < toEvict && i < len(entries); i++ {
				delete(g.lastMutatedAt, entries[i].k)
			}
		}
	}
}

// ConfigureGlobalDisruptionBudget installs the unified fleet-wide disruption
// budget and cross-controller revert-war guard on p.
func (p *Policy) ConfigureGlobalDisruptionBudget(cfg GlobalDisruptionBudgetConfig) {
	if p == nil {
		p = &defaultPolicy
	}
	p.disruptionMu.Lock()
	defer p.disruptionMu.Unlock()
	if !cfg.Enabled {
		p.disruption.Store(nil)
		return
	}
	g := newGlobalDisruptionBudget(cfg)
	g.readyWorkers = p.disruptionReadyWorkers
	g.budgetHook = p.disruptionBudgetHook
	g.oscHook = p.disruptionOscHook
	p.disruption.Store(g)
}

// SetGlobalDisruptionBudgetHook installs the callback fired when the global
// disruption budget trips or clears on p.
func (p *Policy) SetGlobalDisruptionBudgetHook(fn func(GlobalDisruptionBudgetSignal)) {
	if p == nil {
		p = &defaultPolicy
	}
	p.disruptionMu.Lock()
	defer p.disruptionMu.Unlock()
	p.disruptionBudgetHook = fn
	if g := p.disruption.Load(); g != nil {
		g.mu.Lock()
		g.budgetHook = fn
		g.mu.Unlock()
	}
}

// SetCrossControllerOscillationHook installs the callback fired when a
// managedFields revert war is detected on p.
func (p *Policy) SetCrossControllerOscillationHook(fn func(CrossControllerOscillationSignal)) {
	if p == nil {
		p = &defaultPolicy
	}
	p.disruptionMu.Lock()
	defer p.disruptionMu.Unlock()
	p.disruptionOscHook = fn
	if g := p.disruption.Load(); g != nil {
		g.mu.Lock()
		g.oscHook = fn
		g.mu.Unlock()
	}
}

// GlobalDisruptionBudgetStatus reports whether the global disruption budget on
// p is currently in cool-off.
func (p *Policy) GlobalDisruptionBudgetStatus(now time.Time) (bool, string) {
	if p == nil {
		p = &defaultPolicy
	}
	if g := p.disruption.Load(); g != nil {
		return g.status(now)
	}
	return false, ""
}

// CheckGlobalDisruptionBudget evaluates and records a Tier-1/2 disruption
// mutation on p. In observe-only mode (default), returns allow=true even when
// tripped (after emitting metrics/events/escalation). recorded is true ONLY
// when a hit was actually appended to kind's sliding window.
func (p *Policy) CheckGlobalDisruptionBudget(
	ctx context.Context,
	kind DisruptionKind,
	module, target string,
	now time.Time,
) (allow bool, recorded bool) {
	if p == nil {
		p = &defaultPolicy
	}
	if p.IsDryRunContext(ctx) {
		return true, false
	}
	g := p.disruption.Load()
	if g == nil {
		return true, false
	}
	allow, recorded, exhausted, reason := g.checkAndRecord(ctx, kind, module, target, now)
	if exhausted {
		logf.FromContext(ctx).Info("GlobalRemediationBudgetTripped",
			"module", module, "kind", kind, "target", target,
			"enforced", !allow, "reason", reason)
	}
	return allow, recorded
}

// RefundGlobalDisruptionBudget refunds a previously recorded disruption hit on p
// and reports whether a matching hit was removed from kind's bucket.
func (p *Policy) RefundGlobalDisruptionBudget(kind DisruptionKind, now time.Time) bool {
	if p == nil {
		p = &defaultPolicy
	}
	if g := p.disruption.Load(); g != nil {
		return g.refund(kind, now)
	}
	return false
}

func (p *Policy) refundGlobalDisruptionAny(now time.Time) {
	if p == nil {
		p = &defaultPolicy
	}
	if g := p.disruption.Load(); g != nil {
		g.refundAny(now)
	}
}

// CheckExternalRevertWar checks obj.GetManagedFields() against p's recent
// mutation history and returns true if the mutation may proceed.
func (p *Policy) CheckExternalRevertWar(ctx context.Context, _ kubernetes.Interface, obj metav1.Object, key string, now time.Time) bool {
	if p == nil {
		p = &defaultPolicy
	}
	g := p.disruption.Load()
	if g == nil {
		return true
	}
	allow, mgr := g.checkRevertWar(ctx, obj, key, now)
	if mgr != "" {
		logf.FromContext(ctx).Info("CrossControllerOscillationDetected: external controller reverted recently mutated object",
			"module", ModuleFromContext(ctx), "key", key, "manager", mgr, "enforced", !allow)
	}
	return allow
}

// RecordDisruptionObjectMutation records that node-automation-controller
// mutated obj at now for future managedFields revert-war detection.
func (p *Policy) RecordDisruptionObjectMutation(obj metav1.Object, key string, now time.Time) {
	if p == nil {
		p = &defaultPolicy
	}
	if g := p.disruption.Load(); g != nil {
		g.recordOwnMutation(obj, key, now)
	}
}

// ConfigureGlobalDisruptionBudget configures DefaultPolicy()'s unified budget.
func ConfigureGlobalDisruptionBudget(cfg GlobalDisruptionBudgetConfig) {
	defaultPolicy.ConfigureGlobalDisruptionBudget(cfg)
}

// SetGlobalDisruptionBudgetHook installs the trip/clear hook on DefaultPolicy().
func SetGlobalDisruptionBudgetHook(fn func(GlobalDisruptionBudgetSignal)) {
	defaultPolicy.SetGlobalDisruptionBudgetHook(fn)
}

// SetCrossControllerOscillationHook installs the revert-war hook on DefaultPolicy().
func SetCrossControllerOscillationHook(fn func(CrossControllerOscillationSignal)) {
	defaultPolicy.SetCrossControllerOscillationHook(fn)
}
