// haproxy_drain_ledger_r2_test.go — Round 2 regression tests for atomic
// HAProxyDrainLedger.ReleaseIfForeignHeld (TOCTOU race prevention).
package hoststate

import (
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

func TestHAProxyDrainLedgerReleaseIfForeignHeld(t *testing.T) {
	l := NewHAProxyDrainLedger(t.TempDir())
	if err := l.EnterFrom("konn_back", "hub1", HAProxyOwnerAPIProber); err != nil {
		t.Fatal(err)
	}
	// Sole owner must NOT be released by ReleaseIfForeignHeld.
	released, err := l.ReleaseIfForeignHeld("konn_back", "hub1", HAProxyOwnerAPIProber)
	if err != nil || released {
		t.Fatalf("sole owner ReleaseIfForeignHeld = (%v, %v), want (false, nil)", released, err)
	}
	if got := l.Owners("konn_back", "hub1"); !slices.Equal(got, []string{HAProxyOwnerAPIProber}) {
		t.Fatalf("sole owner lost: %v", got)
	}

	// Add foreign owner -> ReleaseIfForeignHeld atomically removes only self.
	if err := l.EnterFrom("konn_back", "hub1", HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatal(err)
	}
	released, err = l.ReleaseIfForeignHeld("konn_back", "hub1", HAProxyOwnerAPIProber)
	if err != nil || !released {
		t.Fatalf("shared ReleaseIfForeignHeld = (%v, %v), want (true, nil)", released, err)
	}
	if got := l.Owners("konn_back", "hub1"); !slices.Equal(got, []string{HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("remaining owners = %v, want [ccm_lease_loss]", got)
	}
}

func TestHAProxyDrainLedgerReleaseIfForeignHeldNoOrphanRace(t *testing.T) {
	l := NewHAProxyDrainLedger(t.TempDir())
	for range 50 {
		if err := l.EnterFrom("konn_back", "hub1", HAProxyOwnerAPIProber); err != nil {
			t.Fatal(err)
		}
		if err := l.EnterFrom("konn_back", "hub1", HAProxyOwnerCCMLeaseLoss); err != nil {
			t.Fatal(err)
		}

		var enabled atomic.Int32
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = l.ReleaseIfForeignHeld("konn_back", "hub1", HAProxyOwnerAPIProber)
		}()
		go func() {
			defer wg.Done()
			res, err := l.ArbitrateEnable("konn_back", "hub1", HAProxyOwnerCCMLeaseLoss, func() (bool, error) {
				enabled.Add(1)
				return true, nil
			})
			if err != nil {
				t.Errorf("ArbitrateEnable error: %v", err)
			}
			_ = res
		}()
		wg.Wait()

		owners := l.Owners("konn_back", "hub1")
		// Invariant: it is IMPOSSIBLE to end up with 0 owners AND 0 enables
		// (orphaned MAINT). Either ccm_lease_loss ran after apiprober released
		// (enabled==1, owners==0) OR ccm_lease_loss ran first so apiprober
		// stayed sole owner (enabled==0, owners==[apiprober]).
		if len(owners) == 0 && enabled.Load() == 0 {
			t.Fatal("TOCTOU race orphaned konn_back/hub1 in MAINT: 0 owners and 0 enables")
		}
		// Clean up for next iteration.
		_, _, _ = l.ExitFrom("konn_back", "hub1", HAProxyOwnerAPIProber)
		_, _, _ = l.ExitFrom("konn_back", "hub1", HAProxyOwnerCCMLeaseLoss)
	}
}
