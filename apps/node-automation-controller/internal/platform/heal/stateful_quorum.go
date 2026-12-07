// stateful_quorum.go — cluster-wide stateful drain-safety verdict published by
// P07 (stateful-quorum-maintenance-gate) and consumed by P13
// (node-reboot-orchestrator) without introducing cross-package dependencies or
// modifying policy.go.
package heal

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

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

var (
	defaultStatefulQuorumGate StatefulQuorumGate
	policyStatefulQuorumGates sync.Map // *Policy -> *StatefulQuorumGate
)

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

// StatefulQuorumGate returns the StatefulQuorumGate bound to p, falling back
// to the process-wide default gate when p is nil or DefaultPolicy().
func (p *Policy) StatefulQuorumGate() *StatefulQuorumGate {
	if p == nil || p == &defaultPolicy {
		return &defaultStatefulQuorumGate
	}
	if existing, ok := policyStatefulQuorumGates.Load(p); ok {
		return existing.(*StatefulQuorumGate)
	}
	created := &StatefulQuorumGate{}
	actual, _ := policyStatefulQuorumGates.LoadOrStore(p, created)
	return actual.(*StatefulQuorumGate)
}

// SetStatefulDrainSafe publishes the stateful drain-safety verdict onto p.
func (p *Policy) SetStatefulDrainSafe(safe bool, reasons []string, now time.Time) {
	p.StatefulQuorumGate().Set(safe, reasons, now)
}

// IsStatefulDrainSafe reports whether p considers stateful workloads drain-safe.
func (p *Policy) IsStatefulDrainSafe() (bool, []string) {
	return p.StatefulQuorumGate().IsSafe()
}

// StatefulQuorumStatus returns the full stateful quorum status snapshot on p.
func (p *Policy) StatefulQuorumStatus() StatefulQuorumStatus {
	return p.StatefulQuorumGate().Status()
}

// SetClusterStatefulDrainSafe publishes the cluster-wide stateful drain-safety
// verdict on the process-default Policy.
func SetClusterStatefulDrainSafe(safe bool, reasons []string, now time.Time) {
	defaultStatefulQuorumGate.Set(safe, reasons, now)
}

// IsClusterStatefulDrainSafe reports whether the process-default Policy
// considers stateful workloads drain-safe.
func IsClusterStatefulDrainSafe() (bool, []string) {
	return defaultStatefulQuorumGate.IsSafe()
}

// ClusterStatefulQuorumStatus returns the full stateful quorum status snapshot
// on the process-default Policy.
func ClusterStatefulQuorumStatus() StatefulQuorumStatus {
	return defaultStatefulQuorumGate.Status()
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
