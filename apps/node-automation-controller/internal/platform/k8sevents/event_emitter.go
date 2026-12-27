// event_emitter.go — cooldown-deduplicated, per-sweep-capped Kubernetes
// Warning Event emitter built on ledger.CooldownSet, TruncatedEventName,
// and EmitWarningEvent.
package k8sevents

import (
	"context"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

// EventEmitter manages cooldown pruning/checking/stamping, per-sweep event
// capping, truncated Event naming, and RBAC-tolerant error logging for
// Warning Event emissions across a sweep.
type EventEmitter struct {
	CS       kubernetes.Interface
	Log      logr.Logger
	Cooldown *ledger.CooldownSet
	Window   time.Duration
	MaxSweep int
	Check    string
	Now      time.Time
	OnError  func() // optional hook invoked when EmitWarningEvent fails

	emitted int
	capped  bool
}

// NewEventEmitter builds a per-sweep EventEmitter and prunes expired stamps
// from cooldown when non-nil and window > 0. maxSweep <= 0 disables the
// per-sweep cap.
func NewEventEmitter(
	cs kubernetes.Interface,
	log logr.Logger,
	cooldown *ledger.CooldownSet,
	window time.Duration,
	maxSweep int,
	check string,
	now time.Time,
) *EventEmitter {
	if now.IsZero() {
		now = time.Now()
	}
	if cooldown != nil && window > 0 {
		cooldown.PruneExpired(now, window)
	}
	return &EventEmitter{
		CS:       cs,
		Log:      log,
		Cooldown: cooldown,
		Window:   window,
		MaxSweep: maxSweep,
		Check:    check,
		Now:      now,
	}
}

// Emitted returns how many Warning Events have been successfully created in
// this sweep.
func (e *EventEmitter) Emitted() int {
	if e == nil {
		return 0
	}
	return e.emitted
}

// Capped reports whether MaxSweep has been reached in this sweep.
func (e *EventEmitter) Capped() bool {
	if e == nil {
		return false
	}
	return e.MaxSweep > 0 && e.emitted >= e.MaxSweep
}

// Emit emits we at most once per (Cooldown, cooldownKey, Window) and at most
// MaxSweep events total on this EventEmitter. Empty we.Name defaults to
// TruncatedEventName(cooldownKey, cooldownKey, now); zero we.Now defaults to
// e.Now; empty we.ReportingInstance defaults to e.Check. Returns true only
// when the API Event creation succeeded (and stamped Cooldown).
func (e *EventEmitter) Emit(ctx context.Context, cooldownKey string, we WarningEvent) bool {
	if e == nil {
		return false
	}
	now := e.Now
	if now.IsZero() {
		now = time.Now()
	}
	if e.MaxSweep > 0 && e.emitted >= e.MaxSweep {
		if !e.capped {
			e.capped = true
			if e.Check != "" {
				e.Log.Info("SKIP rest: "+e.Check+" event cap reached", "cap", e.MaxSweep)
			} else {
				e.Log.Info("SKIP rest: event cap reached", "cap", e.MaxSweep)
			}
		}
		return false
	}
	if e.Cooldown != nil && e.Cooldown.CooledDown(cooldownKey, e.Window, now) {
		return false
	}
	if we.Name == "" {
		we.Name = TruncatedEventName(cooldownKey, cooldownKey, now)
	}
	if we.Now.IsZero() {
		we.Now = now
	}
	if we.ReportingInstance == "" && e.Check != "" {
		we.ReportingInstance = e.Check
	}
	if err := EmitWarningEvent(ctx, e.CS, we); err != nil {
		if apierrors.IsForbidden(err) {
			e.Log.V(1).Info("skip: "+we.Reason+" event create forbidden (403) — read-only RBAC",
				"key", cooldownKey)
			return false
		}
		e.Log.Info("WARN: "+we.Reason+" event create failed (RBAC?)",
			"key", cooldownKey, "error", err)
		if e.OnError != nil {
			e.OnError()
		}
		return false
	}
	if e.Cooldown != nil {
		e.Cooldown.Stamp(cooldownKey, now)
	}
	e.emitted++
	e.Log.Info("EVENT: "+we.Reason, "key", cooldownKey)
	return true
}
