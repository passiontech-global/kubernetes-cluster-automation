// stateful_quorum.go — cluster-wide stateful drain-safety verdict published by
// P07 (stateful-quorum-maintenance-gate) and consumed by P13
// (node-reboot-orchestrator) without introducing cross-package dependencies.
package heal

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"time"
)

// DefaultStatefulQuorumMaxAge bounds how long a Safe=true stateful quorum
// verdict remains valid without a fresh P07 sweep update before failing closed.
const DefaultStatefulQuorumMaxAge = 15 * time.Minute

// StatefulQuorumStatus captures the latest cluster-wide stateful quorum
// drain-safety verdict published by P07.
type StatefulQuorumStatus struct {
	Safe      bool
	Reasons   []string
	UpdatedAt time.Time
	Observed  bool
}

// StatefulQuorumGate holds thread-safe stateful drain-safety state. A zero-value
// gate defaults to Safe=true (Observed=false) until a veto is published.
type StatefulQuorumGate struct {
	state atomic.Pointer[StatefulQuorumStatus]
}

// Set updates g with the latest stateful drain-safety verdict at now.
func (g *StatefulQuorumGate) Set(safe bool, reasons []string, now time.Time) {
	if g == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	var copiedReasons []string
	if len(reasons) > 0 {
		copiedReasons = slices.Clone(reasons)
	}
	g.state.Store(&StatefulQuorumStatus{
		Safe:      safe,
		Reasons:   copiedReasons,
		UpdatedAt: now,
		Observed:  true,
	})
}

// Status returns a snapshot of the current stateful quorum status.
func (g *StatefulQuorumGate) Status() StatefulQuorumStatus {
	if g == nil {
		return StatefulQuorumStatus{Safe: true}
	}
	st := g.state.Load()
	if st == nil {
		return StatefulQuorumStatus{Safe: true}
	}
	out := *st
	if len(st.Reasons) > 0 {
		out.Reasons = slices.Clone(st.Reasons)
	}
	return out
}

// IsSafe reports whether stateful clusters are currently drain-safe along with
// any active blocking reasons when unsafe.
func (g *StatefulQuorumGate) IsSafe() (bool, []string) {
	st := g.Status()
	return st.Safe, st.Reasons
}

// IsSafeAt reports whether stateful clusters are drain-safe at now, failing
// closed when an observed Safe=true verdict is older than maxAge.
func (g *StatefulQuorumGate) IsSafeAt(now time.Time, maxAge time.Duration) (bool, []string) {
	st := g.Status()
	if !st.Observed {
		return true, nil // P07 not enabled / never ran
	}
	if now.IsZero() {
		now = time.Now()
	}
	if st.Safe && maxAge > 0 && now.Sub(st.UpdatedAt) > maxAge {
		return false, []string{fmt.Sprintf("stateful_quorum_verdict_stale(%s)", now.Sub(st.UpdatedAt).Truncate(time.Second))}
	}
	return st.Safe, st.Reasons
}

// StatefulQuorumGate returns the StatefulQuorumGate embedded on p, falling back
// to the process-wide default Policy's gate when p is nil.
func (p *Policy) StatefulQuorumGate() *StatefulQuorumGate {
	if p == nil {
		return &defaultPolicy.statefulQuorum
	}
	return &p.statefulQuorum
}

// SetStatefulDrainSafe publishes the stateful drain-safety verdict onto p.
func (p *Policy) SetStatefulDrainSafe(safe bool, reasons []string, now time.Time) {
	p.StatefulQuorumGate().Set(safe, reasons, now)
}

// IsStatefulDrainSafe reports whether p considers stateful workloads drain-safe.
func (p *Policy) IsStatefulDrainSafe() (bool, []string) {
	if !p.IsCrossProcessSafetyFresh(time.Now()) {
		return false, []string{ReasonSafetyVerdictsStale}
	}
	if p.CrossProcessSafetyRequired() && !p.StatefulQuorumGate().Status().Observed {
		return false, []string{ReasonStatefulQuorumUnobserved}
	}
	return p.StatefulQuorumGate().IsSafe()
}

// IsStatefulDrainSafeAt reports whether p considers stateful workloads
// drain-safe at now within maxAge, failing closed when cross-process safety
// verdicts are required (-mode=healer) and stale, unreadable, or unobserved.
func (p *Policy) IsStatefulDrainSafeAt(now time.Time, maxAge time.Duration) (bool, []string) {
	if now.IsZero() {
		now = time.Now()
	}
	if !p.IsCrossProcessSafetyFresh(now) {
		return false, []string{ReasonSafetyVerdictsStale}
	}
	if p.CrossProcessSafetyRequired() && !p.StatefulQuorumGate().Status().Observed {
		return false, []string{ReasonStatefulQuorumUnobserved}
	}
	return p.StatefulQuorumGate().IsSafeAt(now, maxAge)
}

// StatefulQuorumStatus returns the full stateful quorum status snapshot on p.
func (p *Policy) StatefulQuorumStatus() StatefulQuorumStatus {
	return p.StatefulQuorumGate().Status()
}

// SetClusterStatefulDrainSafe publishes the cluster-wide stateful drain-safety
// verdict on the process-default Policy.
func SetClusterStatefulDrainSafe(safe bool, reasons []string, now time.Time) {
	defaultPolicy.statefulQuorum.Set(safe, reasons, now)
}

// IsClusterStatefulDrainSafe reports whether the process-default Policy
// considers stateful workloads drain-safe.
func IsClusterStatefulDrainSafe() (bool, []string) {
	return defaultPolicy.IsStatefulDrainSafe()
}

// IsClusterStatefulDrainSafeAt reports whether the process-default Policy
// considers stateful workloads drain-safe at now within maxAge.
func IsClusterStatefulDrainSafeAt(now time.Time, maxAge time.Duration) (bool, []string) {
	return defaultPolicy.IsStatefulDrainSafeAt(now, maxAge)
}

// ClusterStatefulQuorumStatus returns the full stateful quorum status snapshot
// on the process-default Policy.
func ClusterStatefulQuorumStatus() StatefulQuorumStatus {
	return defaultPolicy.statefulQuorum.Status()
}

// SetStatefulDrainSafe publishes the verdict onto the resolved Policy for
// (ctx, explicit).
func SetStatefulDrainSafe(ctx context.Context, explicit *Policy, safe bool, reasons []string, now time.Time) {
	ResolvePolicy(ctx, explicit).SetStatefulDrainSafe(safe, reasons, now)
}

// IsStatefulDrainSafe reads the verdict from the resolved Policy for
// (ctx, explicit).
func IsStatefulDrainSafe(ctx context.Context, explicit *Policy) (bool, []string) {
	return ResolvePolicy(ctx, explicit).IsStatefulDrainSafe()
}
