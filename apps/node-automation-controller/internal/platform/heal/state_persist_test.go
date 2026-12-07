package heal

import (
	json "encoding/json/v2"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

func TestPolicyStateSerializeHydrateRoundTripAndMutationPersistence(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	p1 := NewPolicy()
	p1.ConfigureBudget(10, 5*time.Minute)
	p1.ConfigureTargetBreaker(3, 3*time.Hour)

	var changes atomic.Int32
	p1.SetStateChangeHook(func() { changes.Add(1) })

	// Consume 7 budget grants and 3 breaker grants for mod-a/node-1 (opening circuit),
	// plus 2 breaker grants for mod-b/node-2, then refund 1 budget grant and clear mod-b/node-2.
	for i := range 7 {
		ts := now.Add(time.Duration(i) * time.Second)
		if !p1.budgetGate(ts) {
			t.Fatalf("budget grant %d denied unexpectedly", i)
		}
	}
	refundAt := now.Add(6 * time.Second)
	p1.RefundGrant(refundAt) // net 6 grants in budget

	for i := range 3 {
		ok, _ := p1.TryAcquireTarget("mod-a", "node-1", now.Add(time.Duration(i)*time.Minute))
		if !ok {
			t.Fatalf("mod-a/node-1 grant %d denied", i)
		}
	}
	if ok, _ := p1.TryAcquireTarget("mod-a", "node-1", now.Add(4*time.Minute)); ok {
		t.Fatal("mod-a/node-1 4th grant should open circuit")
	}

	if ok, _ := p1.TryAcquireTarget("mod-b", "node-2", now); !ok {
		t.Fatal("mod-b/node-2 grant denied")
	}
	if ok, _ := p1.TryAcquireTarget("mod-b", "node-2", now.Add(time.Second)); !ok {
		t.Fatal("mod-b/node-2 2nd grant denied")
	}
	p1.RecordTargetHealthy("mod-b", "node-2")

	// Add and refund one stamp on mod-c/node-3.
	cAt := now.Add(2 * time.Minute)
	if ok, _ := p1.TryAcquireTarget("mod-c", "node-3", cAt); !ok {
		t.Fatal("mod-c/node-3 grant denied")
	}
	p1.RefundTarget("mod-c", "node-3", cAt)

	if changes.Load() == 0 {
		t.Fatal("expected state change hook to fire on mutations")
	}

	raw, err := p1.MarshalState(now.Add(4 * time.Minute))
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	if len(raw) >= MaxPersistedStateBytes {
		t.Fatalf("payload len=%d, want <%d", len(raw), MaxPersistedStateBytes)
	}

	// Hydrate into a fresh Policy (simulating leader failover).
	p2 := NewPolicy()
	p2.ConfigureBudget(10, 5*time.Minute)
	p2.ConfigureTargetBreaker(3, 3*time.Hour)
	var p2Changes atomic.Int32
	p2.SetStateChangeHook(func() { p2Changes.Add(1) })

	var openHookFired atomic.Int32
	p2.SetTargetCircuitOpenHook(func(module, target, reason string) {
		openHookFired.Add(1)
	})

	if err := p2.HydrateState(raw, now.Add(4*time.Minute)); err != nil {
		t.Fatalf("HydrateState: %v", err)
	}
	if p2Changes.Load() != 0 {
		t.Fatalf("HydrateState must not fire state change hook, got %d", p2Changes.Load())
	}

	// Budget should have 6 grants consumed, so 4 more succeed and 5th fails.
	for i := range 4 {
		if !p2.budgetGate(now.Add(4*time.Minute + time.Duration(i)*time.Second)) {
			t.Fatalf("p2 remaining budget grant %d denied", i)
		}
	}
	if p2.budgetGate(now.Add(4*time.Minute + 10*time.Second)) {
		t.Fatal("p2 11th budget grant should be denied after hydrating 6 grants")
	}

	// mod-a/node-1 should remain open on p2 without re-firing the open hook.
	if ok, reason := p2.TryAcquireTarget("mod-a", "node-1", now.Add(5*time.Minute)); ok || reason != ReasonTargetNonConvergentCircuitOpen {
		t.Fatalf("p2 mod-a/node-1 = (%v, %q), want (false, %q)", ok, reason, ReasonTargetNonConvergentCircuitOpen)
	}
	if openHookFired.Load() != 0 {
		t.Fatalf("open hook fired %d times on already-open hydrated circuit, want 0", openHookFired.Load())
	}

	// mod-b/node-2 (cleared via RecordTargetHealthy) and mod-c/node-3 (refunded)
	// should have full 3 grants available.
	for i := range 3 {
		if ok, _ := p2.TryAcquireTarget("mod-b", "node-2", now.Add(5*time.Minute+time.Duration(i)*time.Second)); !ok {
			t.Fatalf("p2 mod-b/node-2 grant %d denied after RecordTargetHealthy", i)
		}
		if ok, _ := p2.TryAcquireTarget("mod-c", "node-3", now.Add(5*time.Minute+time.Duration(i)*time.Second)); !ok {
			t.Fatalf("p2 mod-c/node-3 grant %d denied after Refund", i)
		}
	}
}

func TestPolicyMarshalStateBoundedUnder4KiB(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	p := NewPolicy()
	p.ConfigureBudget(10, 5*time.Minute)
	p.ConfigureTargetBreaker(3, 3*time.Hour)

	for i := range 200 {
		p.TryAcquireTarget("module-very-long-name", fmt.Sprintf("worker-node-%03d", i), now.Add(time.Duration(i)*time.Millisecond))
	}
	raw, err := p.MarshalState(now.Add(time.Second))
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	if len(raw) >= MaxPersistedStateBytes {
		t.Fatalf("bounded payload len=%d, want <%d", len(raw), MaxPersistedStateBytes)
	}
}

func TestPolicyMarshalStateTrimsOldestBudgetStampsWhenOutOfOrder(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	p := NewPolicy()
	p.ConfigureBudget(500, time.Hour)
	// Seed oldest stamp AFTER a newer stamp (out-of-order clock) + enough grants
	// to exceed MaxPersistedStateBytes so MarshalState trims from the front.
	for i := 1; i < 250; i++ {
		p.budgetGate(now.Add(time.Duration(i) * time.Second))
	}
	oldest := now // out-of-order oldest stamp inserted last
	p.budgetGate(oldest)

	raw, err := p.MarshalState(now.Add(300 * time.Second))
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	if len(raw) >= MaxPersistedStateBytes {
		t.Fatalf("bounded payload len=%d, want <%d", len(raw), MaxPersistedStateBytes)
	}
	var st PersistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(st.Budget) == 0 {
		t.Fatal("expected non-empty trimmed Budget stamps")
	}
	if st.Budget[0] <= oldest.UnixNano() {
		t.Fatalf("expected out-of-order oldest stamp %d trimmed first, min kept=%d", oldest.UnixNano(), st.Budget[0])
	}
	for i := 1; i < len(st.Budget); i++ {
		if st.Budget[i] < st.Budget[i-1] {
			t.Fatalf("persisted Budget stamps not sorted ascending at index %d", i)
		}
	}
}
