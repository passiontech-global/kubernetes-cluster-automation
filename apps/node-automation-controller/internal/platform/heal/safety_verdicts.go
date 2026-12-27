// safety_verdicts.go — ADR-108 cross-process safety verdict persistence and
// fail-closed hydration bridging -mode=auditor (producer of the 4 safety gates)
// and -mode=healer (consumer of the 4 safety gates) via a shared sibling Lease:
//  1. StatefulQuorumGate (stateful-quorum-maintenance-gate -> node-reboot-orchestrator)
//  2. RegistryAuthFreeze (image-pull-storm -> heal.Allowed / DeletePod / EvictPod)
//  3. External etcd ControlPlaneFreeze trips (etcd-cluster-health-guard -> PartitionGuard)
//  4. RecoveryPacer storm signals (apiserver-relist-storm / image-pull-storm / coredns-forward-saturation -> dead-node-sweeper)
//
// In -mode=all (default single-binary), RequireCrossProcessSafety stays false
// so all four gates operate purely in-process with zero behavior change.
// In -mode=healer, RequireCrossProcessSafety(maxAge) arms fail-closed posture:
// whenever synced verdicts are absent, unreadable, or older than maxAge, all
// four gates fail closed rather than allowing blind mutations/reboots/recoveries.
package heal

import (
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	// MaxPersistedSafetyVerdictsBytes bounds the sibling Lease annotation payload.
	MaxPersistedSafetyVerdictsBytes = 16384
	persistedSafetyVerdictsVersion  = 1

	// ReasonSafetyVerdictsStale is the canonical fail-closed reason used when
	// -mode=healer cannot read fresh cross-process safety verdicts from auditor.
	ReasonSafetyVerdictsStale = "cross_process_safety_verdicts_stale"
	// ReasonStatefulQuorumUnobserved is the fail-closed reason used when
	// -mode=auditor published safety verdicts before P07
	// (stateful-quorum-maintenance-gate) has completed its first sweep.
	ReasonStatefulQuorumUnobserved = "stateful_quorum_unobserved"
	// StormSignalSafetyVerdictsStale pauses RecoveryPacer waves in -mode=healer
	// when cross-process safety verdicts are stale or unreadable.
	StormSignalSafetyVerdictsStale = "safety-verdicts-stale"
)

// PersistedStatefulQuorum serializes StatefulQuorumStatus.
type PersistedStatefulQuorum struct {
	Safe      bool     `json:"s"`
	Reasons   []string `json:"r,omitempty"`
	UpdatedAt int64    `json:"u,omitempty"`
	Observed  bool     `json:"o,omitempty"`
}

// PersistedCPTrip serializes one external PartitionGuard control-plane trip.
type PersistedCPTrip struct {
	Reason    string `json:"r"`
	TrippedAt int64  `json:"t"`
	ExpiresAt int64  `json:"e"`
}

// PersistedSafetyVerdicts is the compact JSON envelope stored in
// kube.AnnoSafetyVerdicts on the sibling safety-verdicts Lease.
type PersistedSafetyVerdicts struct {
	Version          int                     `json:"v"`
	PublishedAt      int64                   `json:"p"`
	StatefulQuorum   PersistedStatefulQuorum `json:"q"`
	RegistryDegraded map[string]int64        `json:"reg,omitempty"`
	CPTrips          []PersistedCPTrip       `json:"cp,omitempty"`
	Storms           []string                `json:"st,omitempty"`
}

type crossProcessSafetyState struct {
	required    bool
	maxAge      time.Duration
	hasSync     bool
	publishedAt time.Time
	storms      []string
	hook        func(fresh bool)
	notified    bool
	lastFresh   bool
}

// SetCrossProcessSafetyHook registers fn to run whenever p's cross-process
// safety verdict freshness changes (fresh=false when failing closed on stale
// or unreadable verdicts in -mode=healer; fresh=true when hydrated/disabled).
func (p *Policy) SetCrossProcessSafetyHook(fn func(fresh bool)) {
	if p == nil {
		p = &defaultPolicy
	}
	p.safetyMu.Lock()
	p.safety.hook = fn
	p.safety.notified = false
	p.safetyMu.Unlock()
}

// SetCrossProcessSafetyHook registers fn on DefaultPolicy().
func SetCrossProcessSafetyHook(fn func(fresh bool)) {
	defaultPolicy.SetCrossProcessSafetyHook(fn)
}

func (p *Policy) isCrossProcessSafetyFreshLocked(now time.Time) bool {
	if !p.safety.required {
		return true
	}
	if !p.safety.hasSync || p.safety.publishedAt.IsZero() {
		return false
	}
	age := now.Sub(p.safety.publishedAt)
	if age < -2*time.Minute {
		return false
	}
	return age <= p.safety.maxAge
}

func (p *Policy) isCrossProcessSafetyFreshNoNotify(now time.Time) bool {
	if p == nil {
		p = &defaultPolicy
	}
	if now.IsZero() {
		now = time.Now()
	}
	p.safetyMu.Lock()
	defer p.safetyMu.Unlock()
	return p.isCrossProcessSafetyFreshLocked(now)
}

func (p *Policy) notifyCrossProcessSafetyFreshness(now time.Time) bool {
	if p == nil {
		p = &defaultPolicy
	}
	if now.IsZero() {
		now = time.Now()
	}
	p.safetyMu.Lock()
	fresh := p.isCrossProcessSafetyFreshLocked(now)
	var hook func(bool)
	if p.safety.hook != nil && (!p.safety.notified || p.safety.lastFresh != fresh) {
		p.safety.notified = true
		p.safety.lastFresh = fresh
		hook = p.safety.hook
	}
	p.safetyMu.Unlock()
	if hook != nil {
		hook(fresh)
	}
	return fresh
}

// RequireCrossProcessSafety arms fail-closed cross-process safety verdict
// enforcement on p (used by -mode=healer). Passing maxAge <= 0 defaults to
// DefaultStatefulQuorumMaxAge (15m).
func (p *Policy) RequireCrossProcessSafety(maxAge time.Duration) {
	if p == nil {
		p = &defaultPolicy
	}
	if maxAge <= 0 {
		maxAge = DefaultStatefulQuorumMaxAge
	}
	now := time.Now()
	if g := p.partition.Load(); g != nil {
		now = g.nowTime()
	}
	p.safetyMu.Lock()
	p.safety.required = true
	p.safety.maxAge = maxAge
	p.safetyMu.Unlock()
	p.notifyCrossProcessSafetyFreshness(now)
}

// DisableCrossProcessSafetyRequirement clears cross-process safety enforcement
// (used by tests to reset DefaultPolicy).
func (p *Policy) DisableCrossProcessSafetyRequirement() {
	if p == nil {
		p = &defaultPolicy
	}
	p.safetyMu.Lock()
	hook := p.safety.hook
	wasStale := p.safety.notified && !p.safety.lastFresh
	p.safety = crossProcessSafetyState{hook: hook}
	if hook != nil && wasStale {
		p.safety.notified = true
		p.safety.lastFresh = true
	}
	p.safetyMu.Unlock()
	if hook != nil && wasStale {
		hook(true)
	}
}

// CrossProcessSafetyRequired reports whether p requires fresh cross-process
// safety verdicts to allow heals/drains/recoveries.
func (p *Policy) CrossProcessSafetyRequired() bool {
	if p == nil {
		p = &defaultPolicy
	}
	p.safetyMu.Lock()
	defer p.safetyMu.Unlock()
	return p.safety.required
}

// IsCrossProcessSafetyFresh reports whether cross-process safety verdicts are
// either not required (single-binary -mode=all) or have been synced within
// maxAge as of now (rejecting future clock skew beyond 2m).
func (p *Policy) IsCrossProcessSafetyFresh(now time.Time) bool {
	return p.notifyCrossProcessSafetyFreshness(now)
}

// MarkCrossProcessSafetyUnreadable records that the latest read of the sibling
// safety-verdicts Lease failed. If no prior fresh sync exists (cold start) or
// the prior sync has aged past maxAge, IsCrossProcessSafetyFresh returns false
// and all 4 gates fail closed.
func (p *Policy) MarkCrossProcessSafetyUnreadable(now time.Time) {
	if p == nil {
		p = &defaultPolicy
	}
	if now.IsZero() {
		now = time.Now()
	}
	p.safetyMu.Lock()
	if p.safety.hasSync && now.Sub(p.safety.publishedAt) > p.safety.maxAge {
		p.safety.hasSync = false
	}
	p.safetyMu.Unlock()
	p.notifyCrossProcessSafetyFreshness(now)
}

// MarshalSafetyVerdicts serializes all 4 safety gate verdicts on p at now
// (combining localStorms with any synced storm signals) into compact JSON.
func (p *Policy) MarshalSafetyVerdicts(now time.Time, localStorms []string) ([]byte, error) {
	if p == nil {
		p = &defaultPolicy
	}
	if now.IsZero() {
		now = time.Now()
	}

	sq := p.StatefulQuorumStatus()
	psq := PersistedStatefulQuorum{
		Safe:     sq.Safe,
		Reasons:  slices.Clone(sq.Reasons),
		Observed: sq.Observed,
	}
	if !sq.UpdatedAt.IsZero() {
		psq.UpdatedAt = sq.UpdatedAt.UTC().UnixNano()
	}

	regMap := p.snapshotDegradedRegistries(now)
	var cpTrips []PersistedCPTrip
	if g := p.partition.Load(); g != nil {
		cpTrips = g.SnapshotCPTrips(now)
	}

	var storms []string
	if len(localStorms) > 0 {
		storms = slices.Clone(localStorms)
		slices.Sort(storms)
		storms = slices.Compact(storms)
	}

	env := PersistedSafetyVerdicts{
		Version:          persistedSafetyVerdictsVersion,
		PublishedAt:      now.UTC().UnixNano(),
		StatefulQuorum:   psq,
		RegistryDegraded: regMap,
		CPTrips:          cpTrips,
		Storms:           storms,
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("marshal safety verdicts: %w", err)
	}
	for len(raw) >= MaxPersistedSafetyVerdictsBytes && len(env.StatefulQuorum.Reasons) > 1 {
		env.StatefulQuorum.Reasons = env.StatefulQuorum.Reasons[:len(env.StatefulQuorum.Reasons)-1]
		raw, err = json.Marshal(env)
		if err != nil {
			return nil, fmt.Errorf("marshal bounded safety verdicts: %w", err)
		}
	}
	return raw, nil
}

// HydrateSafetyVerdicts parses a PersistedSafetyVerdicts payload written by
// -mode=auditor and updates all 4 safety gates on p.
func (p *Policy) HydrateSafetyVerdicts(data []byte, now time.Time) error {
	if len(data) == 0 {
		return errors.New("empty safety verdicts payload")
	}
	if now.IsZero() {
		now = time.Now()
	}
	var env PersistedSafetyVerdicts
	if err := json.Unmarshal(data, &env); err != nil {
		return fmt.Errorf("unmarshal safety verdicts: %w", err)
	}
	if env.Version != persistedSafetyVerdictsVersion {
		return fmt.Errorf("unsupported safety verdicts version %d", env.Version)
	}
	if env.PublishedAt <= 0 {
		return errors.New("safety verdicts missing published timestamp")
	}
	if p == nil {
		p = &defaultPolicy
	}

	pubAt := time.Unix(0, env.PublishedAt).UTC()

	// 1. StatefulQuorumGate: never fabricate Safe=true before auditor's P07
	// sweep has actually observed stateful quorum state.
	if env.StatefulQuorum.Observed {
		sqAt := pubAt
		if env.StatefulQuorum.UpdatedAt > 0 {
			sqAt = time.Unix(0, env.StatefulQuorum.UpdatedAt).UTC()
		}
		p.statefulQuorum.Set(env.StatefulQuorum.Safe, env.StatefulQuorum.Reasons, sqAt)
	} else {
		p.statefulQuorum.Set(false, []string{ReasonStatefulQuorumUnobserved}, pubAt)
	}

	// 2. RegistryAuthFreeze
	p.hydrateDegradedRegistries(env.RegistryDegraded, now)

	// 3. External etcd ControlPlaneFreeze trips
	if g := p.partition.Load(); g != nil {
		g.SyncExternalCPTrips(env.CPTrips, now)
	}

	// 4. RecoveryPacer storm signals + sync freshness watermark
	var storms []string
	if len(env.Storms) > 0 {
		storms = slices.Clone(env.Storms)
		slices.Sort(storms)
		storms = slices.Compact(storms)
	}
	p.safetyMu.Lock()
	p.safety.hasSync = true
	p.safety.publishedAt = pubAt
	p.safety.storms = storms
	p.safetyMu.Unlock()
	p.notifyCrossProcessSafetyFreshness(now)
	return nil
}

// ActiveStormSignals returns the sorted union of local Prometheus storm signals
// and synced remote auditor storm signals. When RequireCrossProcessSafety is
// enabled and synced verdicts are stale/unreadable, StormSignalSafetyVerdictsStale
// is included so RecoveryPacer fails closed.
func (p *Policy) ActiveStormSignals(now time.Time) []string {
	if p == nil {
		p = &defaultPolicy
	}
	if now.IsZero() {
		now = time.Now()
	}
	active := make(map[string]bool)
	for _, s := range LocalActiveStormSignals() {
		active[s] = true
	}

	p.safetyMu.Lock()
	required := p.safety.required
	fresh := !required || (p.safety.hasSync && !p.safety.publishedAt.IsZero() &&
		now.Sub(p.safety.publishedAt) <= p.safety.maxAge &&
		now.Sub(p.safety.publishedAt) >= -2*time.Minute)
	if fresh {
		for _, s := range p.safety.storms {
			if s != "" {
				active[s] = true
			}
		}
	}
	p.safetyMu.Unlock()

	if required && !fresh {
		active[StormSignalSafetyVerdictsStale] = true
	}
	if len(active) == 0 {
		return nil
	}
	out := make([]string, 0, len(active))
	for s := range active {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}
