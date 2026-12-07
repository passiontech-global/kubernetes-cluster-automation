// managed_check.go — ManagedCheck, CheckSpec, and SweepContext: shared
// orchestration wrapper for health checks using GaugeLedger, FirstSeenLedger,
// kube.EventEmitter, HeavyCadence, and PromSweep without sacrificing explicit
// early-abort safety or ops contracts.
package probefw

import (
	"cmp"
	"context"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// CheckSpec configures a ManagedCheck.
//
// Zero values for optional fields disable those features cleanly:
//   - Gauge / Delete: when both are nil, Finish reconciles with a no-op deleter.
//   - EventCooldown / EventMaxSweep: when both are zero, SweepContext.Events is nil
//     unless explicitly constructed or configured.
//   - HeavyCadence: when nil (or Interval <= 0 && Cycles <= 0), every Run executes.
type CheckSpec struct {
	// Name is the fallback check name used when Deps.Name is unset
	// (EventEmitter, HeavyCadence StaggerKey fallback, PromSweep logging).
	Name string

	// Gauge is the primary GaugeVec reconciled on Finish. If Delete is nil
	// and Gauge is non-nil, Gauge.DeleteLabelValues is used automatically.
	Gauge  *prometheus.GaugeVec
	Delete func(labelValues ...string) bool

	// WhyPrefix and JoinSep configure SweepReport.Result on Finish.
	// JoinSep defaults to ", " when empty.
	WhyPrefix string
	JoinSep   string

	// EventCooldown and EventMaxSweep configure SweepContext.Events when
	// either is positive.
	EventCooldown time.Duration
	EventMaxSweep int

	// FirstSeenMinAge sets the default persistence duration used by
	// SweepContext.Persisted when no override duration is passed.
	FirstSeenMinAge time.Duration

	// HeavyCadence optionally throttles full sweeps using HeavyCadence.RunIn.
	HeavyCadence *HeavyCadence

	// Run executes one non-skipped sweep.
	//
	// Call sc.Finish() when returning the completed sweep verdict so
	// FirstSeenLedger and GaugeLedger are pruned/reconciled. Returning early
	// without sc.Finish() (for example on a list failure) preserves both
	// ledgers untouched so stale series are not deleted on an incomplete sweep.
	Run func(ctx context.Context, sc *SweepContext) Result
}

// ManagedCheck wraps Deps and shared per-check ledgers behind CheckSpec.
type ManagedCheck struct {
	deps *Deps
	spec CheckSpec

	emitted       state.GaugeLedger[string]
	firstSeen     state.FirstSeenLedger
	eventCooldown state.CooldownSet
}

// NewManagedCheck constructs a Check backed by spec and d.
func NewManagedCheck(d *Deps, spec CheckSpec) *ManagedCheck {
	return &ManagedCheck{
		deps: d,
		spec: spec,
	}
}

// Deps returns the shared probe dependencies passed at construction.
func (c *ManagedCheck) Deps() *Deps { return c.deps }

// Emitted exposes the check's GaugeLedger for tests or custom carry logic.
func (c *ManagedCheck) Emitted() *state.GaugeLedger[string] { return &c.emitted }

// FirstSeen exposes the check's FirstSeenLedger.
func (c *ManagedCheck) FirstSeen() *state.FirstSeenLedger { return &c.firstSeen }

// EventCooldown exposes the check's EventEmitter CooldownSet.
func (c *ManagedCheck) EventCooldown() *state.CooldownSet { return &c.eventCooldown }

// CheckName returns Deps.Name if non-empty, otherwise spec.Name.
func (c *ManagedCheck) CheckName() string {
	if c.deps != nil && c.deps.Name != "" {
		return c.deps.Name
	}
	return c.spec.Name
}

// SpecName returns spec.Name when non-empty, falling back to CheckName().
// Checks running under the shared cluster-health-probes sweep use SpecName
// for metric check labels, cooldown/TargetBreaker keys, and escalations so
// they do not collide under Deps.Name ("cluster-health-probes").
func (c *ManagedCheck) SpecName() string {
	return cmp.Or(c.spec.Name, c.CheckName())
}

// Run satisfies Check, applying HeavyCadence (if configured) before delegating
// to spec.Run.
func (c *ManagedCheck) Run(ctx context.Context) Result {
	now := c.now()
	if c.spec.HeavyCadence != nil && (c.spec.HeavyCadence.Interval > 0 || c.spec.HeavyCadence.Cycles > 0) {
		return c.spec.HeavyCadence.RunIn(ctx, now, func() Result {
			return c.runOnce(ctx, now)
		})
	}
	return c.runOnce(ctx, now)
}

func (c *ManagedCheck) now() time.Time {
	if c.deps != nil {
		return c.deps.Now()
	}
	return time.Now()
}

func (c *ManagedCheck) runOnce(ctx context.Context, now time.Time) Result {
	if c.spec.Run == nil {
		return Result{Pass: true}
	}
	log := logf.FromContext(ctx)
	sc := &SweepContext{
		Check:  c,
		Deps:   c.deps,
		Now:    now,
		Log:    log,
		Events: c.newEmitter(log, now),
	}
	return c.spec.Run(ctx, sc)
}

func (c *ManagedCheck) newEmitter(log logr.Logger, now time.Time) *k8sevents.EventEmitter {
	if c.spec.EventCooldown <= 0 && c.spec.EventMaxSweep <= 0 {
		return nil
	}
	if c.deps == nil {
		return nil
	}
	return k8sevents.NewEventEmitter(
		c.deps.CS,
		log,
		&c.eventCooldown,
		c.spec.EventCooldown,
		c.spec.EventMaxSweep,
		c.CheckName(),
		now,
	)
}

// SweepContext holds per-sweep state for CheckSpec.Run.
type SweepContext struct {
	Check  *ManagedCheck
	Deps   *Deps
	Now    time.Time
	Log    logr.Logger
	Report SweepReport
	Events *k8sevents.EventEmitter

	liveFirstSeen map[string]bool
}

// Emit writes val=1 to CheckSpec.Gauge, records key/labelValues into Report,
// and appends detail when non-empty.
func (sc *SweepContext) Emit(key string, labelValues []string, detail string) {
	sc.Report.Emit(sc.Check.spec.Gauge, key, labelValues, detail)
}

// EmitGauge writes val=1 to g instead of CheckSpec.Gauge while recording into
// the shared SweepReport.
func (sc *SweepContext) EmitGauge(g *prometheus.GaugeVec, key string, labelValues []string, detail string) {
	sc.Report.Emit(g, key, labelValues, detail)
}

// Flag writes val=1 to CheckSpec.Gauge and tracks key/labelValues without
// adding a finding line to Report.Why.
func (sc *SweepContext) Flag(key string, labelValues ...string) {
	sc.Report.Flag(sc.Check.spec.Gauge, key, labelValues)
}

// Set writes val to CheckSpec.Gauge and tracks key/labelValues without adding
// a finding line to Report.Why.
func (sc *SweepContext) Set(val float64, key string, labelValues ...string) {
	sc.Report.Set(sc.Check.spec.Gauge, val, key, labelValues)
}

// CarryLedger copies previously emitted tuples into Report and preserves
// failure verdict via SweepReport.CarryLedger.
func (sc *SweepContext) CarryLedger(reason string) {
	sc.Report.CarryLedger(&sc.Check.emitted, reason)
}

// CarryLedgerWhere carries forward matching previously emitted tuples.
func (sc *SweepContext) CarryLedgerWhere(reason string, pred func(key string, lv []string) bool) {
	sc.Report.CarryLedgerWhere(&sc.Check.emitted, reason, pred)
}

// CarryAsInfra carries forward previously emitted tuples with Infra=err.
func (sc *SweepContext) CarryAsInfra(reason string, err error) {
	sc.Report.CarryAsInfra(&sc.Check.emitted, reason, err)
}

// Last returns a copy-reference to the previously reconciled GaugeLedger map.
func (sc *SweepContext) Last() map[string][]string {
	return sc.Check.emitted.Last()
}

// TrackFirstSeen marks key as still live in this sweep so Finish retains it
// when pruning FirstSeenLedger.
func (sc *SweepContext) TrackFirstSeen(key string) {
	if sc.liveFirstSeen == nil {
		sc.liveFirstSeen = make(map[string]bool)
	}
	sc.liveFirstSeen[key] = true
}

// Persisted tracks key as live, stamps or evaluates FirstSeenLedger at sc.Now,
// logs on first sight via sc.Log, and reports whether key has persisted for at
// least minAge (defaulting to CheckSpec.FirstSeenMinAge when omitted).
func (sc *SweepContext) Persisted(key string, minAge ...time.Duration) bool {
	return sc.persistedWithLog(key, sc.Log, minAge...)
}

// PersistedSilent behaves like Persisted without logging "tracking first-seen".
func (sc *SweepContext) PersistedSilent(key string, minAge ...time.Duration) bool {
	return sc.persistedWithLog(key, logr.Discard(), minAge...)
}

func (sc *SweepContext) persistedWithLog(key string, log logr.Logger, minAge ...time.Duration) bool {
	age := sc.Check.spec.FirstSeenMinAge
	if len(minAge) > 0 {
		age = minAge[0]
	}
	sc.TrackFirstSeen(key)
	return Persisted(&sc.Check.firstSeen, key, sc.Now, age, log)
}

// PromSweep runs PromSweep against sc.Deps with the supplied options.
func (sc *SweepContext) PromSweep(ctx context.Context, opts PromSweepOpts) PromSweepResult {
	return PromSweep(ctx, sc.Deps, opts)
}

// PromSweepManaged runs PromSweep wired to sc.Report and the check's
// GaugeLedger so failed/skipped Prometheus scrapes carry forward and set Infra.
func (sc *SweepContext) PromSweepManaged(ctx context.Context, opts PromSweepOpts) PromSweepResult {
	if opts.Report == nil {
		opts.Report = &sc.Report
	}
	if opts.Ledger == nil {
		opts.Ledger = &sc.Check.emitted
	}
	return PromSweep(ctx, sc.Deps, opts)
}

// Finish prunes FirstSeenLedger against TrackFirstSeen/Persisted keys and
// reconciles GaugeLedger + SweepReport into a Result.
func (sc *SweepContext) Finish() Result {
	sc.Check.firstSeen.Prune(func(k string) bool {
		return sc.liveFirstSeen[k]
	})
	return sc.reconcileReport()
}

// CarryFinish carries forward previously emitted GaugeLedger tuples with reason
// and reconciles GaugeLedger without pruning FirstSeenLedger (for skipped or
// inconclusive sweeps).
func (sc *SweepContext) CarryFinish(reason string) Result {
	sc.CarryLedger(reason)
	return sc.reconcileReport()
}

// CarryInfraFinish carries forward previously emitted GaugeLedger tuples with
// Infra=err and reconciles GaugeLedger without pruning FirstSeenLedger.
func (sc *SweepContext) CarryInfraFinish(reason string, err error) Result {
	sc.CarryAsInfra(reason, err)
	return sc.reconcileReport()
}

func (sc *SweepContext) reconcileReport() Result {
	del := sc.Check.spec.Delete
	if del == nil {
		if sc.Check.spec.Gauge != nil {
			del = sc.Check.spec.Gauge.DeleteLabelValues
		} else {
			del = func(...string) bool { return false }
		}
	}
	joinSep := cmp.Or(sc.Check.spec.JoinSep, ", ")
	return sc.Report.Result(&sc.Check.emitted, del, sc.Check.spec.WhyPrefix, joinSep)
}
