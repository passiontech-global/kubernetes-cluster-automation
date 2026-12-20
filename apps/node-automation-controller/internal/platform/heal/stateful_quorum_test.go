// stateful_quorum_test.go — tests for StatefulQuorumGate and Policy/default
// stateful drain-safety verdict publishing.
package heal

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestStatefulQuorumGateZeroAndTransitions(t *testing.T) {
	t.Parallel()

	var g StatefulQuorumGate
	if safe, reasons := g.IsSafe(); !safe || len(reasons) != 0 {
		t.Fatalf("zero gate = (%v, %v), want (true, nil)", safe, reasons)
	}
	if st := g.Status(); !st.Safe || st.Observed {
		t.Fatalf("zero status = %+v, want Safe=true Observed=false", st)
	}

	now := time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC)
	inputReasons := []string{"cnpg:prod/db(under_replicated)"}
	g.Set(false, inputReasons, now)
	// Mutating caller slice must not corrupt stored state.
	inputReasons[0] = "mutated"

	safe, reasons := g.IsSafe()
	if safe {
		t.Fatal("expected safe=false after Set(false, ...)")
	}
	if !slices.Equal(reasons, []string{"cnpg:prod/db(under_replicated)"}) {
		t.Fatalf("reasons = %v, want [cnpg:prod/db(under_replicated)]", reasons)
	}
	// Mutating returned slice must not corrupt stored state.
	reasons[0] = "caller-mutated"
	_, reasons2 := g.IsSafe()
	if !slices.Equal(reasons2, []string{"cnpg:prod/db(under_replicated)"}) {
		t.Fatalf("stored reasons mutated through returned slice: %v", reasons2)
	}

	st := g.Status()
	if !st.Observed || st.Safe || !st.UpdatedAt.Equal(now) {
		t.Fatalf("status = %+v", st)
	}

	later := now.Add(10 * time.Minute)
	g.Set(true, nil, later)
	if safe, reasons := g.IsSafe(); !safe || len(reasons) != 0 {
		t.Fatalf("recovered gate = (%v, %v), want (true, nil)", safe, reasons)
	}
}

func TestPolicyStatefulQuorumIsolation(t *testing.T) {
	t.Parallel()

	p1 := NewPolicy()
	p2 := NewPolicy()
	now := time.Date(2026, 12, 7, 8, 30, 0, 0, time.UTC)

	ctx1 := WithPolicy(context.Background(), p1)
	SetStatefulDrainSafe(ctx1, nil, false, []string{"rook-ceph:rook-ceph/rook-ceph(HEALTH_ERR)"}, now)

	if safe, reasons := IsStatefulDrainSafe(ctx1, nil); safe || len(reasons) != 1 {
		t.Fatalf("p1 via ctx = (%v, %v), want unsafe with 1 reason", safe, reasons)
	}
	if safe, _ := p2.IsStatefulDrainSafe(); !safe {
		t.Fatal("p2 leaked p1 stateful quorum state")
	}

	p1.SetStatefulDrainSafe(true, nil, now.Add(11*time.Minute))
	if safe, _ := p1.IsStatefulDrainSafe(); !safe {
		t.Fatal("expected p1 safe after clear")
	}
}

func TestStatefulQuorumDefaultAndConcurrency(t *testing.T) {
	// Exercises process-default helpers and concurrent access without panics.
	now := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		SetClusterStatefulDrainSafe(true, nil, now)
	})

	SetClusterStatefulDrainSafe(false, []string{"etcd:kube-system/cp1"}, now)
	if safe, reasons := IsClusterStatefulDrainSafe(); safe || len(reasons) != 1 {
		t.Fatalf("default gate = (%v, %v), want (false, 1 reason)", safe, reasons)
	}
	if st := ClusterStatefulQuorumStatus(); !st.Observed || st.Safe {
		t.Fatalf("default status = %+v", st)
	}

	var g StatefulQuorumGate
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := range 50 {
				g.Set((idx+j)%2 == 0, []string{"test"}, now.Add(time.Duration(j)*time.Second))
				_, _ = g.IsSafe()
				_ = g.Status()
			}
		}(i)
	}
	wg.Wait()
}

func TestStatefulQuorumStalenessFailClosed(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)

	// Unobserved zero-value gate stays safe=true regardless of age.
	var g StatefulQuorumGate
	if safe, reasons := g.IsSafeAt(now.Add(2*time.Hour), DefaultStatefulQuorumMaxAge); !safe || len(reasons) != 0 {
		t.Fatalf("unobserved gate = (%v, %v), want (true, nil)", safe, reasons)
	}

	// Fresh Safe=true within maxAge -> safe=true.
	g.Set(true, nil, now)
	if safe, reasons := g.IsSafeAt(now.Add(DefaultStatefulQuorumMaxAge), DefaultStatefulQuorumMaxAge); !safe || len(reasons) != 0 {
		t.Fatalf("fresh gate at boundary = (%v, %v), want (true, nil)", safe, reasons)
	}

	// Stale Safe=true beyond maxAge -> fails closed!
	safe, reasons := g.IsSafeAt(now.Add(DefaultStatefulQuorumMaxAge+time.Second), DefaultStatefulQuorumMaxAge)
	if safe || len(reasons) != 1 || reasons[0] == "" {
		t.Fatalf("stale gate = (%v, %v), want (false, [stateful_quorum_verdict_stale(...)])", safe, reasons)
	}

	// Process-default helper respects staleness too.
	SetClusterStatefulDrainSafe(true, nil, now)
	if defSafe, _ := IsClusterStatefulDrainSafeAt(now.Add(DefaultStatefulQuorumMaxAge+time.Minute), DefaultStatefulQuorumMaxAge); defSafe {
		t.Fatal("expected IsClusterStatefulDrainSafeAt to fail closed when stale")
	}
	SetClusterStatefulDrainSafe(true, nil, time.Now())
}

func TestPolicyStatefulQuorumGateEmbeddedDirectly(t *testing.T) {
	t.Parallel()

	p := NewPolicy()
	if got := p.StatefulQuorumGate(); got != &p.statefulQuorum {
		t.Fatalf("p.StatefulQuorumGate() = %p, want embedded &p.statefulQuorum (%p)", got, &p.statefulQuorum)
	}
	var nilPolicy *Policy
	if got := nilPolicy.StatefulQuorumGate(); got != &defaultPolicy.statefulQuorum {
		t.Fatalf("nil.StatefulQuorumGate() = %p, want &defaultPolicy.statefulQuorum (%p)", got, &defaultPolicy.statefulQuorum)
	}
}
